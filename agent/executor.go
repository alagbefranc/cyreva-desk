package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// Result details the platform may match on.
const (
	DetailNotSupported = "not supported by this agent version"
	DetailInterrupted  = "interrupted before completion"
	DetailObserve      = "observe mode: nothing was changed"
)

// DefaultStepTimeout bounds each program an action runs.
const DefaultStepTimeout = 30 * time.Second

// Runner runs one program. It reports the exit code, or an error if the
// program could not be started or did not finish in time. Implementations
// must not use a shell and must not return the program's output.
type Runner interface {
	Run(ctx context.Context, argv []string, stdin string) (exitCode int, err error)
}

// ExecRunner runs programs with os/exec. Their output is discarded.
type ExecRunner struct{}

func (ExecRunner) Run(ctx context.Context, argv []string, stdin string) (int, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	err := cmd.Run()
	var exit *exec.ExitError
	if ctx.Err() != nil {
		return 0, ctx.Err()
	}
	if errors.As(err, &exit) && exit.Exited() {
		return exit.ExitCode(), nil
	}
	return 0, err
}

// Executor carries out allow-listed commands. The zero Enforce value is
// observe mode: every decision is made and reported, nothing is run.
type Executor struct {
	Enforce bool
	GOOS    string
	// Gateway stays reachable during isolation; see GatewayHost.
	Gateway     AllowList
	Runner      Runner
	Resolver    Resolver
	StepTimeout time.Duration
}

// NewExecutor returns an executor for this machine. enforce false means
// observe mode.
func NewExecutor(goos, gatewayURL string, enforce bool) (*Executor, error) {
	gw, err := GatewayHost(gatewayURL)
	if err != nil {
		return nil, err
	}
	return &Executor{
		Enforce: enforce, GOOS: goos, Gateway: gw,
		Runner: ExecRunner{}, Resolver: net.DefaultResolver, StepTimeout: DefaultStepTimeout,
	}, nil
}

// Mode names the executor's mode for logs.
func (e *Executor) Mode() string {
	if e.Enforce {
		return "enforce"
	}
	return "observe"
}

// Execute decides and, in enforce mode, carries out one command. It always
// returns a final result and never includes program output in it.
func (e *Executor) Execute(ctx context.Context, cmd protocol.Command) protocol.CommandResult {
	status, detail := e.execute(ctx, cmd)
	return protocol.CommandResult{ID: cmd.ID, Status: status, Detail: sanitiseDetail(detail)}
}

func (e *Executor) execute(ctx context.Context, cmd protocol.Command) (status, detail string) {
	var allow AllowList
	switch cmd.Action {
	case ActionRestart, ActionLock, ActionRelease:
		if len(cmd.Params) != 0 {
			return protocol.ResultRefused, "invalid parameters: this action takes none"
		}
	case ActionIsolate:
		for k := range cmd.Params {
			if k != "allow" {
				return protocol.ResultRefused, "invalid parameters: only \"allow\" is accepted"
			}
		}
		var err error
		if allow, err = ParseAllowList(cmd.Params["allow"]); err != nil {
			return protocol.ResultRefused, "invalid parameters: " + err.Error()
		}
	default:
		return protocol.ResultRefused, DetailNotSupported
	}
	// Built without targets first: it shows whether the platform can do
	// the action at all, before anything is resolved or run.
	if _, err := e.plan(cmd.Action, IsolationTargets{}); err != nil {
		return protocol.ResultRefused, "not supported on " + e.GOOS
	}
	if !e.Enforce {
		return protocol.ResultSimulated, DetailObserve
	}

	var targets IsolationTargets
	if cmd.Action == ActionIsolate {
		rctx, cancel := context.WithTimeout(ctx, e.stepTimeout())
		var err error
		targets, err = ResolveTargets(rctx, e.Resolver, e.Gateway, allow)
		cancel()
		if err != nil {
			return protocol.ResultFailed, err.Error() + "; nothing was changed"
		}
	}
	plan, err := e.plan(cmd.Action, targets)
	if err != nil {
		return protocol.ResultRefused, "not supported on " + e.GOOS
	}
	if failure := e.run(ctx, plan.Steps); failure != "" {
		if len(plan.Undo) == 0 {
			if cmd.Action == ActionIsolate {
				failure += "; isolation may be partly applied and any earlier isolation was kept"
			}
			return protocol.ResultFailed, failure
		}
		// Not ctx: the undo must run even if the agent is shutting down.
		if e.run(context.WithoutCancel(ctx), plan.Undo) != "" {
			return protocol.ResultFailed, failure + "; undoing the partial change also failed"
		}
		return protocol.ResultFailed, failure + "; the partial change was undone"
	}
	return protocol.ResultSucceeded, plan.Done
}

func (e *Executor) plan(action string, t IsolationTargets) (Plan, error) {
	switch action {
	case ActionRestart:
		return planRestart(e.GOOS)
	case ActionLock:
		return planLock(e.GOOS)
	case ActionIsolate:
		return planIsolate(e.GOOS, t)
	case ActionRelease:
		return planRelease(e.GOOS)
	}
	return Plan{}, errNotOnPlatform
}

func (e *Executor) stepTimeout() time.Duration {
	if e.StepTimeout > 0 {
		return e.StepTimeout
	}
	return DefaultStepTimeout
}

// run executes steps in order and stops at the first that does not end as
// expected. It returns "" on success, otherwise a description that names
// the step and program but carries none of its output.
func (e *Executor) run(ctx context.Context, steps []Step) string {
	for i, s := range steps {
		sctx, cancel := context.WithTimeout(ctx, e.stepTimeout())
		code, err := e.Runner.Run(sctx, s.Argv, s.Stdin)
		timedOut := sctx.Err() == context.DeadlineExceeded
		cancel()
		where := fmt.Sprintf("step %d of %d (%s)", i+1, len(steps), s.Argv[0])
		switch {
		case timedOut:
			return where + " timed out"
		case err != nil:
			return where + " could not be run"
		case s.Expect == mustSucceed && code != 0:
			return fmt.Sprintf("%s ended with exit code %d", where, code)
		case s.Expect == mustFail && code == 0:
			return where + " found leftovers"
		}
	}
	return ""
}

// sanitiseDetail keeps a result detail short and plain: a small set of
// printable ASCII characters, at most protocol.MaxResultDetailBytes.
func sanitiseDetail(s string) string {
	if len(s) > protocol.MaxResultDetailBytes {
		s = s[:protocol.MaxResultDetailBytes]
	}
	b := []byte(s)
	for i, c := range b {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			strings.IndexByte(" .,:;()/_-'\"", c) >= 0
		if !ok {
			b[i] = '?'
		}
	}
	return string(b)
}
