package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// Tests for the defects found in the second review of the decoys. Each of
// them fails on the code as it was reviewed.

// markerOf returns the name of the marker directory the agent made in dir.
func markerOf(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.IsDir() && decoyMarkerShape.MatchString(e.Name()) {
			return e.Name()
		}
	}
	t.Fatalf("no marker directory in %v", entries)
	return ""
}

func stateOf(w *DecoyWatcher, path string) string {
	for _, r := range w.Records() {
		if r.Path == path {
			return r.State
		}
	}
	return ""
}

// After a release the agent used to stay silent for the rest of the
// incident's 45 minutes: the incident had sent its six reports, and a
// changed decoy was not looked at again. Nothing isolated a released device
// that was still under attack.
//
// End to end, with the real gateway handler, the loop and an executor in
// enforce mode: contained, six reports, released, and then a decoy that had
// never been touched, and one that had.
func TestAfterAReleaseAnAttackThatGoesOnIsReportedAfreshAndIsolatesAgain(t *testing.T) {
	f := newDecoyFixture(t)
	base := realTempDir(t)
	wards := []string{filepath.Join(base, "one"), filepath.Join(base, "two")}
	for _, d := range wards {
		mustMkdir(t, d)
	}
	// The platform's part: every new alert gets one isolate for the device.
	isolates := 0
	answered := map[string]bool{}
	f.set(func() {
		f.onAlert = func() {
			for _, a := range f.store.Alerts(f.id.DeviceID) {
				if !answered[a.ID] {
					answered[a.ID] = true
					isolates++
					f.store.QueueCommand(f.id.DeviceID, protocol.Command{
						ID:     fmt.Sprintf("00000000-0000-4000-8000-%012d", isolates),
						Action: ActionIsolate, Params: map[string]string{"allow": "ehr.example.ca"},
					})
				}
			}
		}
	})
	isolated := func(n int) func() bool {
		return func() bool {
			res, ok := f.store.Result(f.id.DeviceID, fmt.Sprintf("00000000-0000-4000-8000-%012d", n))
			return ok && res.Status == protocol.ResultSucceeded
		}
	}
	ex, _, _ := testExecutor("linux", true)
	w := f.watcher(wards...)
	loop := &Loop{
		Client: f.client, Identity: f.id, Inbox: NewInbox(), InboxPath: InboxPath(f.idPath),
		Executor: ex, Logf: f.logf, Decoys: w,
	}
	schedule := Schedule{
		Interval: 150 * time.Millisecond, DecoyInterval: 20 * time.Millisecond, ResultDelay: 50 * time.Millisecond,
		AlertCheckinDelay: 50 * time.Millisecond, MinCheckinGap: 50 * time.Millisecond, PromptWindow: time.Second,
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx, schedule) }()
	defer func() { cancel(); <-done }()
	waitFor(t, "the decoys", func() bool { return len(w.Watched()) == 9 })

	names := []string{"Passwords.txt", "Patient_Export.csv", "Insurance_Claims_Backup.csv"}
	overwrite := func(path, with string) {
		t.Helper()
		mustWrite(t, path, with)
		waitFor(t, "the change of "+filepath.Base(path)+" to be seen", func() bool { return stateOf(w, path) == decoyTouched })
	}

	// 1. One decoy is overwritten: alert, isolate, contained.
	first := decoyPath(f, names[0])
	overwrite(first, "ciphertext")
	waitFor(t, "the first isolate", isolated(1))

	// 2. Six more, one look apart: the incident sends six reports in all
	// and counts the seventh change in its own file.
	for _, p := range []string{decoyPath(f, names[1]), decoyPath(f, names[2]),
		filepath.Join(wards[0], names[0]), filepath.Join(wards[0], names[1]), filepath.Join(wards[0], names[2]),
		filepath.Join(wards[1], names[0])} {
		overwrite(p, "ciphertext")
	}
	waitFor(t, "the six reports", func() bool {
		got := f.alerts()
		return len(got) == 1 && got[0].Count == maxIncidentReports && w.PendingAlerts() == 0
	})
	if !f.logged("counted here and not sent") {
		t.Fatalf("the seventh change was not kept back: %v", f.logs)
	}

	// 3. A person releases the device.
	const release = "00000000-0000-4000-8000-0000000000ff"
	f.store.QueueCommand(f.id.DeviceID, protocol.Command{ID: release, Action: ActionRelease})
	waitFor(t, "the release", func() bool {
		res, ok := f.store.Result(f.id.DeviceID, release)
		return ok && res.Status == protocol.ResultSucceeded
	})

	// 4. The attack goes on: a decoy that was never touched. It is a new
	// alert under a new key, and the platform isolates again.
	overwrite(filepath.Join(wards[1], names[1]), "ciphertext")
	waitFor(t, "a new alert after the release", func() bool { return len(f.alerts()) == 2 })
	got := f.alerts()
	if got[1].DedupKey == got[0].DedupKey || got[1].Severity != protocol.SeverityHigh || got[0].Count != maxIncidentReports {
		t.Fatalf("alerts %+v, want a second one at high under a new key and nothing more on the first", got)
	}
	waitFor(t, "the second isolate", isolated(2))

	// 5. And a file that had been reported as changed is changed further.
	if stateOf(w, first) != decoyRearmed {
		t.Fatalf("the changed decoy is %q after the release, want it watched again", stateOf(w, first))
	}
	overwrite(first, "ciphertext, encrypted once more")
	waitFor(t, "the further change to be reported", func() bool {
		got := f.alerts()
		return len(got) == 2 && got[1].Count == 2
	})
}

// What re-arming does to each kind of touched decoy, and that a release an
// agent in observe mode only simulates re-arms as well, while one that was
// refused does not.
func TestRearmWatchesChangedFilesAgainAndPlacesMissingDecoysAgain(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	changed, deleted, intact := decoyPath(f, "Passwords.txt"), decoyPath(f, "Patient_Export.csv"), decoyPath(f, "Insurance_Claims_Backup.csv")
	mustWrite(t, changed, "ciphertext")
	if err := os.Remove(deleted); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 2 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	before := f.stateOnDisk().Incident
	if before == nil || len(w.Watched()) != 1 {
		t.Fatalf("incident %+v, %d watched", before, len(w.Watched()))
	}
	ex, _, _ := testExecutor("linux", false) // observe mode: the release is simulated
	loop := &Loop{
		Client: f.client, Identity: f.id, Inbox: NewInbox(), InboxPath: InboxPath(f.idPath),
		Executor: ex, Logf: f.logf, Decoys: w,
	}
	run := func(c protocol.Command) {
		t.Helper()
		f.store.QueueCommand(f.id.DeviceID, c)
		if err := loop.Cycle(bg); err != nil {
			t.Fatal(err)
		}
	}
	// A release the agent refuses lifts nothing and re-arms nothing.
	run(protocol.Command{ID: "00000000-0000-4000-8000-0000000000a0", Action: ActionRelease, Params: map[string]string{"x": "y"}})
	if stateOf(w, changed) != decoyTouched || f.stateOnDisk().Incident == nil {
		t.Fatal("a refused release re-armed the decoys")
	}
	run(protocol.Command{ID: "00000000-0000-4000-8000-0000000000a1", Action: ActionRelease})
	if st := f.stateOnDisk(); st.Incident != nil {
		t.Fatalf("the incident did not end with the release: %+v", st.Incident)
	}
	// The changed file is watched as it is and was not overwritten; the
	// deleted decoy is placed again; nothing of this is a touch.
	if mustRead(t, changed) != "ciphertext" || stateOf(w, changed) != decoyRearmed {
		t.Fatalf("changed file: %q, state %q", mustRead(t, changed), stateOf(w, changed))
	}
	if stateOf(w, deleted) != decoyPlanted || !strings.HasPrefix(mustRead(t, deleted), decoyNotice) {
		t.Fatalf("the deleted decoy was not placed again: state %q", stateOf(w, deleted))
	}
	// The changed file is looked at again, so it counts as watched (it did
	// not, and a device watching only such files said "none").
	if s := w.Status(); s.Watched != 3 || len(w.Watched()) != 2 {
		t.Fatalf("status %+v, %d decoys in place; want three files watched, two of them decoys in place", s, len(w.Watched()))
	}
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("re-arming was taken for %d change(s): %v", n, f.logs)
	}
	// A restart keeps all of it.
	w = f.watcher()
	w.Start()
	if n := w.Poll(bg); n != 0 || stateOf(w, changed) != decoyRearmed || mustRead(t, changed) != "ciphertext" {
		t.Fatalf("after a restart: %d change(s), state %q", n, stateOf(w, changed))
	}
	// A further change of the changed file is a touch, under a new key.
	mustWrite(t, changed, "ciphertext again")
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the further change", n)
	}
	got := f.alerts()
	if len(got) != 2 || got[1].Severity != protocol.SeverityHigh || got[1].DedupKey == before.Key || got[1].Detail["operation"] != protocol.AlertOpWrite {
		t.Fatalf("alerts %+v, want a second one at high under a new key", got)
	}
	_ = intact
}

// Clearing the changed files away after an incident is what a technician
// does next. It is reported, and it does not isolate the computer again.
func TestDeletingAChangedFileAfterAReleaseIsMediumNotAnIsolation(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	changed := decoyPath(f, "Passwords.txt")
	mustWrite(t, changed, "ciphertext")
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	w.Rearm()
	if err := os.Remove(changed); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the deletion: %v", n, f.logs)
	}
	got := f.alerts()
	if len(got) != 2 || got[1].Severity != protocol.SeverityMedium || got[1].Detail["operation"] != protocol.AlertOpDelete {
		t.Fatalf("alerts %+v, want the deletion of the changed file at medium", got)
	}
	// A decoy that is still a decoy, deleted, is an attack as before.
	if err := os.Remove(decoyPath(f, "Patient_Export.csv")); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	if got := f.alerts(); len(got) != 2 || got[1].Severity != protocol.SeverityHigh {
		t.Fatalf("alerts %+v, want the second raised to high", got)
	}
}

// A low report was with the gateway when an attack was found. The gateway
// then refused the low one with ten minutes to wait, and that pause used to
// be put on the whole queue: the critical report was not tried at all.
// (Since the third review the low request is ended when the attack is
// found, so the critical one does not wait for its answer either; the low
// report is then sent again and it is that try the gateway refuses here.)
func TestAnUrgentReportDoesNotWaitOutThePauseOfALowReportThatWasInFlight(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	path := decoyPath(f, "Passwords.txt")
	when := time.Now().Add(-3 * time.Hour).Add(-7 * time.Minute)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 {
		t.Fatalf("look found %d changes, want the moved time", n)
	}
	// The gateway holds the low report, and answers the report that comes
	// after the critical one (the low one, sent again) 429 with
	// Retry-After 600.
	arrived, answer := make(chan struct{}), make(chan struct{})
	first := true
	f.set(func() {
		f.onAlert = func() {
			f.mu.Lock()
			f.limited, f.onAlert = 1, nil
			f.mu.Unlock()
		}
		f.beforeAlert = func() {
			f.mu.Lock()
			hold := first
			first = false
			f.mu.Unlock()
			if hold {
				close(arrived)
				<-answer
			}
		}
	})
	flushed := make(chan struct{})
	go func() { defer close(flushed); w.Flush(bg) }()
	<-arrived
	// The attack, found while that request is open.
	mustWrite(t, path, "ciphertext")
	mustWrite(t, decoyPath(f, "Patient_Export.csv"), "ciphertext")
	if n := w.Poll(bg); n != 2 || w.PendingAlerts() != 2 {
		t.Fatalf("look found %d changes, %d reports wait; want 2 and 2", n, w.PendingAlerts())
	}
	start := time.Now()
	<-flushed
	close(answer)
	// The critical report went out in the same pass, without waiting out
	// the ten minutes the low one was given.
	got := f.alerts()
	if len(got) != 1 || got[0].Severity != protocol.SeverityCritical {
		t.Fatalf("alerts %+v after %s, want the critical report accepted at once: %v", got, time.Since(start), f.logs)
	}
	// The low one keeps its place and its own pause.
	if wait, waiting := w.RetryIn(); !waiting || w.PendingAlerts() != 1 || wait < 9*time.Minute {
		t.Fatalf("%d report(s) wait, next try in %s; want the refused low one, in ten minutes", w.PendingAlerts(), wait)
	}
}

// Everything in a decoy directory removed in one go, the agent's marker
// included, is what another filesystem mounted at the same place looks like
// when it carries the same filesystem and inode numbers (the next test does
// that for real where it can). It used to be three deletions at critical.
func TestADirectoryThatNothingTiesToTheOneThatWasPlantedInIsNotThreeDeletions(t *testing.T) {
	f := newDecoyFixture(t)
	drive := filepath.Join(realTempDir(t), "drive")
	mustMkdir(t, drive)
	w := f.watcher(drive)
	w.Start()
	if n := w.Poll(bg); n != 0 || len(w.Watched()) != 6 {
		t.Fatalf("%d changes, %d watched", n, len(w.Watched()))
	}
	marker := markerOf(t, drive)
	// Same directory, same numbers, nothing in it.
	for _, tpl := range decoyTemplates {
		if err := os.Remove(filepath.Join(drive, tpl.file)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(drive, marker)); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the one directory: %v", n, f.logs)
	}
	got := f.alerts()
	if len(got) != 1 || got[0].Severity != protocol.SeverityMedium || got[0].Detail["decoy"] != decoyDirName || got[0].Detail["operation"] != protocol.AlertOpOther {
		t.Fatalf("alerts %+v, want one at medium for the directory", got)
	}
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("said again: %d", n)
	}
}

// The other side of the same rule: with the marker in place the directory is
// the one the agent planted in, and its decoys deleted or renamed away are
// an attack, as they were. Ransomware that renames every file it encrypts
// leaves exactly this.
func TestEveryDecoyGoneFromADirectoryTheMarkerTiesIsStillCritical(t *testing.T) {
	f := newDecoyFixture(t)
	docs := filepath.Join(realTempDir(t), "Documents")
	mustMkdir(t, docs)
	w := f.watcher(docs)
	w.Start()
	w.Poll(bg)
	for _, tpl := range decoyTemplates {
		p := filepath.Join(docs, tpl.file)
		mustWrite(t, p+".locked", "ciphertext of "+tpl.file)
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.Poll(bg); n != 3 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the three decoys: %v", n, f.logs)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityCritical || got[0].Detail["operation"] != protocol.AlertOpDelete {
		t.Fatalf("alerts %+v, want one at critical", got)
	}
}

// A marker that is gone is made again at the next start, but only where a
// decoy still says the directory is the right one.
func TestAMissingMarkerIsMadeAgainOnlyWhereADecoyIsIntact(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	dir := DefaultDecoyDir(f.idPath)
	old := markerOf(t, dir)
	if err := os.Remove(filepath.Join(dir, old)); err != nil {
		t.Fatal(err)
	}
	w = f.watcher()
	w.Start()
	if again := markerOf(t, dir); again == old {
		t.Fatal("the marker has its old name")
	}
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("%d changes", n)
	}
	// A state file cannot make "decoys remove" delete a directory of
	// another name: a marker name of any other shape is not kept.
	victim := filepath.Join(filepath.Dir(dir), "victim")
	mustMkdir(t, victim)
	st := f.stateOnDisk()
	st.Dirs[0].Marker = "../victim"
	data, err := jsonMarshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(DecoyStatePath(f.idPath), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := RemoveDecoys(f.idPath); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatal("decoys remove deleted a directory the state file named as a marker")
	}
}

// Taking the agent's access to a decoy directory away (an administrator
// tightening a share, a share that answers with errors) used to be each
// decoy "cannot be read" and, three looks later, three touches at critical.
func TestEveryDecoyOfADirectoryFailingAtOnceIsTheDirectoryUnavailable(t *testing.T) {
	f := newDecoyFixture(t)
	share := filepath.Join(realTempDir(t), "share")
	mustMkdir(t, share)
	w := f.watcher(share)
	w.Start()
	w.Poll(bg)
	real := openDecoy
	failing := true
	openDecoy = func(p string) (*os.File, error) {
		if failing && filepath.Dir(p) == share {
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}
		return real(p)
	}
	t.Cleanup(func() { openDecoy = real })
	total := 0
	for i := 0; i < decoyUnreadableLooks+1; i++ {
		total += w.Poll(bg)
		w.Flush(bg)
	}
	got := f.alerts()
	if total != 1 || len(got) != 1 || got[0].Severity != protocol.SeverityMedium || got[0].Count != 1 ||
		got[0].Detail["decoy"] != decoyDirName || got[0].Detail["operation"] != protocol.AlertOpOther {
		t.Fatalf("%d change(s), alerts %+v; want one report at medium for the directory: %v", total, got, f.logs)
	}
	if s := w.Status(); s.Watched != 3 || s.DirsUnusable != 1 || len(w.Watched()) != 6 {
		t.Fatalf("status %+v, %d on record", s, len(w.Watched()))
	}
	// Access is back and nothing was done to the decoys: nothing to report.
	failing = false
	if n := w.Poll(bg); n != 0 || w.Status().Watched != 6 || !f.logged("is back") {
		t.Fatalf("after access came back: %d changes, status %+v", n, w.Status())
	}
	// One decoy that cannot be read, in a directory that can be listed, is
	// still a touch after three looks.
	one := filepath.Join(share, "Passwords.txt")
	openDecoy = func(p string) (*os.File, error) {
		if p == one {
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}
		return real(p)
	}
	total = 0
	for i := 0; i < decoyUnreadableLooks; i++ {
		total += w.Poll(bg)
	}
	w.Flush(bg)
	if got := f.alerts(); total != 1 || len(got) != 1 || got[0].Severity != protocol.SeverityHigh {
		t.Fatalf("%d change(s), alerts %+v; want the one decoy reported at high", total, got)
	}
}

// With real permissions, where the test does not run as root: the directory
// can be seen and not entered.
func TestADecoyDirectoryTheAgentMayNoLongerEnterIsUnavailableNotTouched(t *testing.T) {
	if os.Geteuid() <= 0 {
		t.Skip("needs an account that file permissions apply to (not root, not Windows)")
	}
	f := newDecoyFixture(t)
	share := filepath.Join(realTempDir(t), "share")
	mustMkdir(t, share)
	w := f.watcher(share)
	w.Start()
	w.Poll(bg)
	if err := os.Chmod(share, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(share, 0o755) })
	total := 0
	for i := 0; i < decoyUnreadableLooks+1; i++ {
		total += w.Poll(bg)
		w.Flush(bg)
	}
	got := f.alerts()
	if total != 1 || len(got) != 1 || got[0].Severity != protocol.SeverityMedium || got[0].Detail["decoy"] != decoyDirName {
		t.Fatalf("%d change(s), alerts %+v; want one report at medium for the directory: %v", total, got, f.logs)
	}
	if err := os.Chmod(share, 0o755); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 0 || w.Status().Watched != 6 {
		t.Fatalf("after access came back: %d changes, status %+v", n, w.Status())
	}
}

// Two computers can write to a shared folder. Changing the decoys one of
// them placed there used to get that one isolated, whichever of them did it.
func TestATouchInASharedDirectoryIsMediumAndMarkedShared(t *testing.T) {
	f := newDecoyFixture(t)
	base := realTempDir(t)
	shared, local := filepath.Join(base, "shared"), filepath.Join(base, "Documents")
	mustMkdir(t, shared)
	mustMkdir(t, local)
	w, err := LoadDecoysShared(f.idPath, []string{local}, []string{shared}, f.client, f.id, f.logf)
	if err != nil {
		t.Fatal(err)
	}
	w.Start()
	if n := w.Poll(bg); n != 0 || len(w.Watched()) != 9 {
		t.Fatalf("%d changes, %d watched", n, len(w.Watched()))
	}
	// What ransomware on another computer does to the shared folder.
	mustWrite(t, filepath.Join(shared, "Passwords.txt"), "ciphertext")
	mustWrite(t, filepath.Join(shared, "Patient_Export.csv"), "ciphertext")
	if err := os.Rename(filepath.Join(shared, "Insurance_Claims_Backup.csv"), filepath.Join(shared, "x.locked")); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 3 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want 3: %v", n, f.logs)
	}
	got := f.alerts()
	if len(got) != 1 || got[0].Severity != protocol.SeverityMedium || got[0].Count != 1 ||
		!strings.HasPrefix(got[0].Detail["decoy"], sharedDecoyPrefix) || got[0].Detail["operation"] != protocol.AlertOpWrite {
		t.Fatalf("alerts %+v, want one at medium with the decoy marked shared", got)
	}
	// The same on this computer's own storage is this computer's, as before.
	mustWrite(t, filepath.Join(local, "Passwords.txt"), "ciphertext")
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityHigh {
		t.Fatalf("alerts %+v, want the alert raised to high by the local decoy", got)
	}
	// A shared directory that is gone says so with the same mark.
	f2 := newDecoyFixture(t)
	w2, err := LoadDecoysShared(f2.idPath, nil, []string{shared + "2"}, f2.client, f2.id, f2.logf)
	if err != nil {
		t.Fatal(err)
	}
	mustMkdir(t, shared+"2")
	w2.Start()
	w2.Poll(bg)
	if err := os.Rename(shared+"2", shared+"3"); err != nil {
		t.Fatal(err)
	}
	if n := w2.Poll(bg); n != 1 || !w2.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	if got := f2.alerts(); len(got) != 1 || got[0].Detail["decoy"] != sharedDecoyPrefix+decoyDirName || got[0].Severity != protocol.SeverityMedium {
		t.Fatalf("alerts %+v", got)
	}
}

// A -decoy-dir on a network filesystem is a shared folder whatever the flag
// said, and is treated as one.
func TestADecoyDirOnANetworkFilesystemIsTreatedAsShared(t *testing.T) {
	f := newDecoyFixture(t)
	mount := filepath.Join(realTempDir(t), "mnt")
	mustMkdir(t, mount)
	real := networkFS
	networkFS = func(dir string) (string, bool) {
		if dir == mount {
			return "nfs", true
		}
		return real(dir)
	}
	t.Cleanup(func() { networkFS = real })
	w := f.watcher(mount) // given as -decoy-dir
	w.Start()
	if !f.logged("is on a network filesystem (nfs)") || !f.logged("isolates nobody") {
		t.Fatalf("the log does not say the directory is treated as shared: %v", f.logs)
	}
	mustWrite(t, filepath.Join(mount, "Passwords.txt"), "ciphertext")
	mustWrite(t, filepath.Join(mount, "Patient_Export.csv"), "ciphertext")
	if n := w.Poll(bg); n != 2 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityMedium || !strings.HasPrefix(got[0].Detail["decoy"], sharedDecoyPrefix) {
		t.Fatalf("alerts %+v, want one at medium marked shared", got)
	}
	// The default directory, on a local disk, is not caught by this.
	if _, onNet := networkFSOf(DefaultDecoyDir(f.idPath)); onNet {
		t.Skip("the temporary directory is on a network filesystem")
	}
	mustWrite(t, decoyPath(f, "Passwords.txt"), "ciphertext")
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityHigh {
		t.Fatalf("alerts %+v, want it raised to high by the local decoy", got)
	}
}

// A share went away (reported), and what came back at its path has other
// numbers and other content under every decoy's name. That used to stay
// "gone" for good and nothing more was said.
func TestAShareThatComesBackWithEveryDecoyChangedIsReportedOnceAndApart(t *testing.T) {
	f := newDecoyFixture(t)
	base := realTempDir(t)
	share, away := filepath.Join(base, "share"), filepath.Join(base, "away")
	mustMkdir(t, share)
	w := f.watcher(share)
	w.Start()
	w.Poll(bg)
	if !idOf(mustLstat(t, share)).ok {
		t.Skip("no inode numbers on this platform")
	}
	if err := os.Rename(share, away); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the directory gone", n)
	}
	// Another directory at the path, with something else under the names.
	mustMkdir(t, share)
	for _, tpl := range decoyTemplates {
		mustWrite(t, filepath.Join(share, tpl.file), "something else")
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the one report: %v", n, f.logs)
	}
	sent := f.reports()
	if len(sent) != 2 || sent[1].Severity != protocol.SeverityMedium ||
		sent[1].Detail["decoy"] != decoyDirName || sent[1].Detail["operation"] != protocol.AlertOpWrite || sent[1].Detail["path"] != share {
		t.Fatalf("reports %+v, want a second one at medium that says the directory holds other files", sent)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Count != 2 || got[0].Severity != protocol.SeverityMedium {
		t.Fatalf("alerts %+v", got)
	}
	// Once, also over a restart; and the decoys stay on record.
	for _, again := range []*DecoyWatcher{w, f.watcher(share)} {
		again.Start()
		if n := again.Poll(bg); n != 0 || again.Flush(bg) || len(again.Watched()) != 6 {
			t.Fatalf("said again: %d changes, %d on record", n, len(again.Watched()))
		}
	}
	for _, tpl := range decoyTemplates {
		if mustRead(t, filepath.Join(share, tpl.file)) != "something else" {
			t.Fatal("a file in the other directory was written to")
		}
	}
	// The real one returns with its decoys changed while it was away: the
	// marker says it is the one, and that is an attack.
	if err := os.RemoveAll(share); err != nil {
		t.Fatal(err)
	}
	for _, tpl := range decoyTemplates {
		mustWrite(t, filepath.Join(away, tpl.file), "ciphertext")
	}
	if err := os.Rename(away, share); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 3 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the three decoys: %v", n, f.logs)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityCritical {
		t.Fatalf("alerts %+v, want it raised to critical", got)
	}
}

// The count the documents give: whatever is found, in whatever order, one
// incident sends at most eight reports: six below high (three kinds at low,
// then three at medium), then the rise to high and the rise to critical.
func TestOneIncidentSendsAtMostEightReports(t *testing.T) {
	f := newDecoyFixture(t)
	type found struct{ severity, class string }
	kinds := []found{
		{protocol.SeverityLow, classMetadata}, {protocol.SeverityLow, classMarker},
		{protocol.SeverityLow, classRestored}, {protocol.SeverityMedium, classDirGone},
		{protocol.SeverityMedium, classDirForeign}, {protocol.SeverityMedium, classShared},
		{protocol.SeverityMedium, classTidied}, {protocol.SeverityHigh, ""}, {protocol.SeverityCritical, ""},
	}
	rng := rand.New(rand.NewSource(1))
	most := 0
	for round := 0; round < 2000; round++ {
		w := f.watcher()
		w.st.Incident, w.st.Queue = nil, nil
		sent := 0
		for i := 0; i < 60; i++ {
			k := kinds[rng.Intn(len(kinds))]
			if round%2 == 1 && i < 2*len(kinds) {
				k = kinds[i/2] // the slow climb, the worst there is
			}
			w.enqueue(k.severity, k.class, decoyDetail("passwords", protocol.AlertOpWrite, "/x"), 1)
			// Every report is sent before the next change is found.
			sent += len(w.st.Queue)
			w.st.Queue = nil
		}
		most = max(most, sent)
	}
	if most != 8 {
		t.Fatalf("an incident sent %d reports at most, the documents say 8", most)
	}
}

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }
