package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// fakeRunner records what it is asked to run and answers from a script.
type fakeRunner struct {
	calls [][]string
	stdin []string
	// exit maps "program verb" (e.g. "netsh delete", "nft") to an exit code.
	exit map[string]int
	err  map[string]error
	hook func(argv []string)
}

func (r *fakeRunner) key(argv []string) string {
	if argv[0] == "netsh" {
		return "netsh " + argv[3]
	}
	return argv[0]
}

func (r *fakeRunner) Run(ctx context.Context, argv []string, stdin string) (int, error) {
	r.calls = append(r.calls, argv)
	r.stdin = append(r.stdin, stdin)
	if r.hook != nil {
		r.hook(argv)
	}
	return r.exit[r.key(argv)], r.err[r.key(argv)]
}

func testExecutor(goos string, enforce bool) (*Executor, *fakeRunner, *fakeResolver) {
	run := &fakeRunner{exit: map[string]int{}, err: map[string]error{}}
	res := &fakeResolver{hosts: map[string][]string{"gw.example": {"198.51.100.9"}, "ehr.example.ca": {"203.0.113.7"}}}
	return &Executor{
		Enforce: enforce, GOOS: goos, Runner: run, Resolver: res,
		Gateway: AllowList{Hosts: []string{"gw.example"}},
	}, run, res
}

func cmd(action string, params map[string]string) protocol.Command {
	return protocol.Command{ID: "c1", Action: action, Params: params}
}

func TestObserveModeIsTheDefaultAndChangesNothing(t *testing.T) {
	var zero Executor
	if zero.Enforce || zero.Mode() != "observe" {
		t.Fatal("the zero executor must be in observe mode")
	}
	for _, goos := range []string{"windows", "linux", "darwin"} {
		ex, run, res := testExecutor(goos, false)
		for _, action := range []string{ActionRestart, ActionIsolate, ActionRelease} {
			got := ex.Execute(context.Background(), cmd(action, nil))
			if got.ID != "c1" || got.Status != protocol.ResultSimulated || got.Detail != sanitiseDetail(DetailObserve) {
				t.Errorf("%s %s: %+v", goos, action, got)
			}
		}
		got := ex.Execute(context.Background(), cmd(ActionIsolate, map[string]string{"allow": "ehr.example.ca"}))
		if got.Status != protocol.ResultSimulated {
			t.Errorf("%s isolate with allow-list: %+v", goos, got)
		}
		if len(run.calls) != 0 || len(res.calls) != 0 {
			t.Errorf("%s: observe mode ran %v and resolved %v", goos, run.calls, res.calls)
		}
	}
}

func TestOnlyAllowListedActionsRunEverythingElseIsRefused(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		ex, run, _ := testExecutor("linux", enforce)
		for _, action := range []string{"device.wipe", "device.patch", "device.shell", "", "DEVICE.RESTART", "device.restart ", "sh -c reboot"} {
			got := ex.Execute(context.Background(), cmd(action, nil))
			if got.Status != protocol.ResultRefused || got.Detail != "not supported by this agent version" {
				t.Errorf("enforce=%v %q: %+v", enforce, action, got)
			}
		}
		if len(run.calls) != 0 {
			t.Errorf("enforce=%v: a refused action ran %v", enforce, run.calls)
		}
	}
}

func TestParamsAreValidatedBeforeAnythingRuns(t *testing.T) {
	bad := []protocol.Command{
		cmd(ActionRestart, map[string]string{"delay": "0"}),
		cmd(ActionLock, map[string]string{"allow": "10.0.0.1"}),
		cmd(ActionRelease, map[string]string{"x": ""}),
		cmd(ActionIsolate, map[string]string{"allow": "10.0.0.1", "also": "x"}),
		cmd(ActionIsolate, map[string]string{"Allow": "10.0.0.1"}),
		cmd(ActionIsolate, map[string]string{"allow": "10.0.0.1; reboot"}),
		cmd(ActionIsolate, map[string]string{"allow": "0.0.0.0/0"}),
	}
	for _, enforce := range []bool{false, true} {
		ex, run, res := testExecutor("linux", enforce)
		for _, c := range bad {
			got := ex.Execute(context.Background(), c)
			if got.Status != protocol.ResultRefused || !strings.HasPrefix(got.Detail, "invalid parameters") {
				t.Errorf("enforce=%v %s %v: %+v", enforce, c.Action, c.Params, got)
			}
			if strings.Contains(got.Detail, "reboot") {
				t.Errorf("detail echoes the parameter: %q", got.Detail)
			}
		}
		if len(run.calls)+len(res.calls) != 0 {
			t.Errorf("enforce=%v: invalid parameters reached the runner or resolver", enforce)
		}
	}
}

func TestEnforceRunsThePlanAndReportsSuccess(t *testing.T) {
	ex, run, _ := testExecutor("linux", true)
	got := ex.Execute(context.Background(), cmd(ActionRestart, nil))
	if got.Status != protocol.ResultSucceeded || got.Detail != "restart scheduled in 60 seconds" {
		t.Fatalf("%+v", got)
	}
	if !reflect.DeepEqual(run.calls, [][]string{{"shutdown", "-r", "+1"}}) {
		t.Fatalf("ran %v", run.calls)
	}
}

func TestLockIsRefusedWhereThereIsNoCommand(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		ex, run, _ := testExecutor("darwin", enforce)
		got := ex.Execute(context.Background(), cmd(ActionLock, nil))
		if got.Status != protocol.ResultRefused || got.Detail != "not supported on darwin" || len(run.calls) != 0 {
			t.Errorf("enforce=%v: %+v, ran %v", enforce, got, run.calls)
		}
	}
}

func TestIsolateKeepsGatewayAndAllowListReachable(t *testing.T) {
	ex, run, res := testExecutor("linux", true)
	got := ex.Execute(context.Background(), cmd(ActionIsolate, map[string]string{"allow": "ehr.example.ca,10.20.0.0/16"}))
	if got.Status != protocol.ResultSucceeded || got.Detail != "isolated; 3 allowed network(s) besides loopback, DHCP and DNS" {
		t.Fatalf("%+v", got)
	}
	if !reflect.DeepEqual(res.calls, []string{"gw.example", "ehr.example.ca"}) {
		t.Fatalf("resolved %v", res.calls)
	}
	if len(run.calls) != 1 {
		t.Fatalf("ran %v", run.calls)
	}
	// 198.51.100.9 is the gateway, taken from the agent's own configuration.
	want := "ip daddr { 10.20.0.0/16, 198.51.100.9, 203.0.113.7 } accept"
	if !strings.Contains(run.calls[0][1], want) {
		t.Fatalf("script lacks %q:\n%s", want, run.calls[0][1])
	}
}

func TestIsolateDoesNothingIfAHostCannotBeResolved(t *testing.T) {
	ex, run, _ := testExecutor("linux", true)
	got := ex.Execute(context.Background(), cmd(ActionIsolate, map[string]string{"allow": "gone.example.ca"}))
	if got.Status != protocol.ResultFailed || !strings.Contains(got.Detail, "nothing was changed") || len(run.calls) != 0 {
		t.Fatalf("%+v, ran %v", got, run.calls)
	}
}

func TestFailedIsolationKeepsAnEarlierIsolationAndReportsNoOutput(t *testing.T) {
	for _, goos := range []string{"windows", "linux", "darwin"} {
		ex, run, _ := testExecutor(goos, true)
		// Every program fails; "netsh delete" failing is normal (no rule yet).
		for _, k := range []string{"netsh add", "netsh delete", "nft", "pfctl"} {
			run.exit[k] = 1
		}
		got := ex.Execute(context.Background(), cmd(ActionIsolate, nil))
		if got.Status != protocol.ResultFailed ||
			!strings.Contains(got.Detail, "ended with exit code 1") ||
			!strings.HasSuffix(got.Detail, "any earlier isolation was kept") {
			t.Fatalf("%s: %+v", goos, got)
		}
		// Nothing that removes the live isolation may have run: no release
		// step, and no delete of the live Windows rule name.
		rel, _ := planRelease(goos)
		for _, c := range run.calls {
			line := strings.Join(c, " ")
			for _, r := range rel.Steps {
				if line == strings.Join(r.Argv, " ") && goos != "windows" {
					t.Errorf("%s: a failed isolation ran the release step %q", goos, line)
				}
			}
			if strings.HasSuffix(line, "delete rule name="+windowsRuleName) {
				t.Errorf("%s: a failed isolation ran %q", goos, line)
			}
		}
	}
}

func TestWindowsReleaseSucceedsOnlyIfNoRuleIsLeft(t *testing.T) {
	ex, run, _ := testExecutor("windows", true)
	// Not isolated: delete finds nothing (exit 1), show finds nothing (exit 1).
	run.exit["netsh delete"], run.exit["netsh show"] = 1, 1
	if got := ex.Execute(context.Background(), cmd(ActionRelease, nil)); got.Status != protocol.ResultSucceeded || got.Detail != "isolation removed" {
		t.Fatalf("release of a device that is not isolated: %+v", got)
	}
	// A rule is still there afterwards.
	run.exit["netsh show"] = 0
	if got := ex.Execute(context.Background(), cmd(ActionRelease, nil)); got.Status != protocol.ResultFailed {
		t.Fatalf("leftover rule not reported: %+v", got)
	}
	// netsh cannot be started at all: that is a failure, not "nothing left".
	run.exit["netsh show"] = 1
	run.err["netsh delete"], run.err["netsh show"] = exec.ErrNotFound, exec.ErrNotFound
	if got := ex.Execute(context.Background(), cmd(ActionRelease, nil)); got.Status != protocol.ResultFailed || !strings.Contains(got.Detail, "could not be run") {
		t.Fatalf("missing program reported as success: %+v", got)
	}
}

type slowRunner struct{}

func (slowRunner) Run(ctx context.Context, _ []string, _ string) (int, error) {
	<-ctx.Done()
	return 0, ctx.Err()
}

func TestStepsHaveATimeout(t *testing.T) {
	ex := &Executor{Enforce: true, GOOS: "linux", Runner: slowRunner{}, StepTimeout: 20 * time.Millisecond}
	start := time.Now()
	got := ex.Execute(context.Background(), cmd(ActionRestart, nil))
	if got.Status != protocol.ResultFailed || got.Detail != "step 1 of 1 (shutdown) timed out" {
		t.Fatalf("%+v", got)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("timeout not applied")
	}
}

func TestDetailIsShortAndPlain(t *testing.T) {
	got := sanitiseDetail("ok\x00\n<script>&\u00e9$(id)`x` " + strings.Repeat("a", 600))
	if len(got) != protocol.MaxResultDetailBytes {
		t.Fatalf("length %d", len(got))
	}
	if !strings.HasPrefix(got, "ok???script?????(id)?x? aaa") {
		t.Fatalf("%q", got[:40])
	}
}

// The real runner, driven with this test binary as the program.
func TestMain(m *testing.M) {
	switch os.Getenv("CYREVA_TEST_HELPER") {
	case "":
		os.Exit(m.Run())
	case "exit3":
		os.Stdout.WriteString("secret output\n")
		os.Exit(3)
	case "sleep":
		time.Sleep(time.Minute)
	case "record":
		// Writes its last argument and its stdin to the file named first.
		in := make([]byte, 64)
		n, _ := os.Stdin.Read(in)
		os.WriteFile(os.Args[1], []byte(os.Args[len(os.Args)-1]+"|"+string(in[:n])), 0o600)
	case "nft-namespace":
		os.Exit(nftNamespaceChild())
	}
	os.Exit(0)
}

func TestExecRunnerPassesArgvWithoutAShell(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	t.Setenv("CYREVA_TEST_HELPER", "exit3")
	if code, err := (ExecRunner{}).Run(ctx, []string{self}, ""); code != 3 || err != nil {
		t.Fatalf("exit code %d, err %v", code, err)
	}

	// A shell would expand or split this argument; argv delivers it as is.
	t.Setenv("CYREVA_TEST_HELPER", "record")
	dir := t.TempDir()
	out, canary := filepath.Join(dir, "out"), filepath.Join(dir, "canary")
	nasty := "$(touch " + canary + "); `touch " + canary + "` > " + canary + " && * 'x' \"y\""
	if code, err := (ExecRunner{}).Run(ctx, []string{self, out, nasty}, "fed on stdin"); code != 0 || err != nil {
		t.Fatalf("exit code %d, err %v", code, err)
	}
	got, _ := os.ReadFile(out)
	if string(got) != nasty+"|fed on stdin" {
		t.Fatalf("program received %q", got)
	}
	if _, err := os.Stat(canary); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the argument was interpreted by a shell")
	}

	t.Setenv("CYREVA_TEST_HELPER", "sleep")
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (ExecRunner{}).Run(short, []string{self}, ""); err == nil || time.Since(start) > 10*time.Second {
		t.Fatalf("a program past its deadline was not stopped (err %v after %v)", err, time.Since(start))
	}

	if _, err := (ExecRunner{}).Run(ctx, []string{filepath.Join(dir, "no-such-program")}, ""); err == nil {
		t.Fatal("a missing program was reported as having run")
	}
}

// With the real runner, a failed program's output never reaches the result.
func TestProgramOutputIsNotReported(t *testing.T) {
	self, _ := os.Executable()
	t.Setenv("CYREVA_TEST_HELPER", "exit3")
	ex := &Executor{Enforce: true, GOOS: "linux", Runner: selfRunner{self}}
	got := ex.Execute(context.Background(), cmd(ActionRestart, nil))
	if got.Status != protocol.ResultFailed || got.Detail != "step 1 of 1 (shutdown) ended with exit code 3" {
		t.Fatalf("%+v", got)
	}
}

// selfRunner runs this test binary in place of the planned program.
type selfRunner struct{ self string }

func (r selfRunner) Run(ctx context.Context, _ []string, stdin string) (int, error) {
	return ExecRunner{}.Run(ctx, []string{r.self}, stdin)
}
