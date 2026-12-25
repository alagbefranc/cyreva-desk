package agent

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// Loop ties the check-in, the inbox file and the executor together.
type Loop struct {
	Client    *Client
	Identity  *Identity
	Inbox     *Inbox
	InboxPath string
	Executor  *Executor
	// Facts gathers the inventory for a check-in; nil sends none.
	Facts func(context.Context) map[string]json.RawMessage
	Logf  func(format string, args ...any)
	// Decoys places and watches the decoy files; nil means none. See Run.
	Decoys *DecoyWatcher
	// DecoysOff says why Decoys is nil, for the check-in: "off" (-no-decoys)
	// or "failed" (the decoy state could not be read). Empty sends nothing.
	DecoysOff string
}

// Names of the facts that tell the platform whether this device has decoys.
// A device that reports decoys.watched 0 has no tripwire, whatever the reason.
const (
	FactDecoyState        = "decoys.state"         // watching, none, removed, off or failed
	FactDecoysWatched     = "decoys.watched"       // files looked at: decoys in place, and changed files watched again since a release
	FactDecoyDirsUnusable = "decoys.dirs_unusable" // configured directories without a watched decoy
	// FactDecoyStaffDirs is how many directories other than the default one
	// hold a watched decoy. With 0 the only decoys are the agent's own
	// account's, and nothing running as a member of staff can trip one.
	FactDecoyStaffDirs = "decoys.staff_dirs"
)

// decoyFacts adds the state of the decoys to the facts of a check-in.
func (l *Loop) decoyFacts(facts map[string]json.RawMessage) map[string]json.RawMessage {
	var s DecoyStatus
	switch {
	case l.Decoys != nil:
		s = l.Decoys.Status()
	case l.DecoysOff != "":
		s = DecoyStatus{State: l.DecoysOff}
	default:
		return facts
	}
	if facts == nil {
		facts = map[string]json.RawMessage{}
	}
	for k, v := range map[string]any{FactDecoyState: s.State, FactDecoysWatched: s.Watched, FactDecoyDirsUnusable: s.DirsUnusable, FactDecoyStaffDirs: s.StaffDirs} {
		if b, err := json.Marshal(v); err == nil {
			facts[k] = b
		}
	}
	return facts
}

func (l *Loop) logf(format string, args ...any) {
	if l.Logf != nil {
		l.Logf(format, args...)
	}
}

// Recover reports commands that a previous run started and never finished
// as failed, and saves that. Call it once, before the first Cycle.
func (l *Loop) Recover() {
	cut := l.Inbox.FailInterrupted()
	if len(cut) == 0 {
		return
	}
	for _, st := range cut {
		l.logf("command %s: %s was started by an earlier run and has no result; reporting it as failed, not running it again", st.ID, st.Action)
	}
	if err := l.Inbox.Save(l.InboxPath); err != nil {
		l.logf("could not save inbox: %v", err)
	}
}

// Cycle does one check-in, reporting waiting results and acknowledgements,
// then runs the commands that are queued. The error is the check-in's.
func (l *Loop) Cycle(ctx context.Context) error {
	acks, results := l.Inbox.Acks(), l.Inbox.Results()
	var facts map[string]json.RawMessage
	if l.Facts != nil {
		facts = l.Facts(ctx)
	}
	facts = l.decoyFacts(facts)
	cmds, err := l.Client.CheckinWithResults(ctx, l.Identity, facts, acks, results)
	if err != nil {
		// Results and acknowledgements stay in the inbox for the next try.
		l.logf("check-in failed: %v", err)
	} else {
		l.Inbox.ResultsAccepted(results)
		fresh := l.Inbox.Receive(acks, cmds)
		// Save before anything runs: a command recorded as seen is never
		// taken as new again, and it is in the queue until it has run.
		if serr := l.Inbox.Save(l.InboxPath); serr != nil {
			// Not on disk means not received: do not acknowledge or run
			// them, and let the gateway send them again.
			l.Inbox.Forget(fresh)
			l.logf("could not save inbox; %d new command(s) set aside until the gateway re-sends them: %v", len(fresh), serr)
			fresh = nil
		}
		l.logf("checked in; %d acknowledged, %d result(s) reported, %d new command(s), %d acknowledgement(s) and %d result(s) waiting",
			len(acks), len(results), len(fresh), l.Inbox.PendingAcks(), l.Inbox.PendingResults())
	}
	// Also after a failed check-in: commands queued by an earlier run still run.
	l.RunQueued(ctx)
	return err
}

// RunQueued runs every queued command at most once. A command is written to
// the inbox file as started BEFORE it runs; if that write fails it is not
// run now. If the agent dies while one runs, Recover reports it as failed
// at the next start and it is not run again.
func (l *Loop) RunQueued(ctx context.Context) {
	for ctx.Err() == nil {
		q, ok := l.Inbox.Start()
		if !ok {
			if n := l.Inbox.Queued(); n > 0 {
				l.logf("%d command(s) wait until the gateway has accepted earlier results", n)
			}
			return
		}
		if err := l.Inbox.Save(l.InboxPath); err != nil {
			l.Inbox.Unstart(q)
			l.logf("command %s: %s not run: could not record its start: %v", q.ID, q.Action, err)
			return
		}
		var res protocol.CommandResult
		if q.TooLarge {
			res = protocol.CommandResult{ID: q.ID, Status: protocol.ResultRefused, Detail: "parameters too large"}
		} else {
			res = l.Executor.Execute(ctx, protocol.Command{ID: q.ID, Action: q.Action, Params: q.Params})
		}
		if q.Action == ActionRelease && l.Decoys != nil &&
			(res.Status == protocol.ResultSucceeded || res.Status == protocol.ResultSimulated) {
			// A person lifted the isolation. Whatever touches a decoy from
			// here on is reported afresh, so that an attack that goes on
			// gets the device isolated again.
			l.Decoys.Rearm()
		}
		l.Inbox.Finish(res)
		l.logf("command %s: %s", q.ID, describe(q.Action, l.Executor.Mode(), res))
		if err := l.Inbox.Save(l.InboxPath); err != nil {
			// The result is still reported from memory. If the agent stops
			// first, the next run reports the command as interrupted.
			l.logf("could not save the result of command %s: %v", q.ID, err)
		}
	}
}

func describe(action, mode string, r protocol.CommandResult) string {
	return fmt.Sprintf("%s -> %s [%s mode]: %s", sanitiseDetail(action), r.Status, mode, r.Detail)
}
