package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// Tests for the defects found in the third review of the decoys. Each of
// them fails on the code as it was reviewed.

func (f *decoyFixture) sharedWatcher(local, shared []string) *DecoyWatcher {
	f.t.Helper()
	w, err := LoadDecoysShared(f.idPath, local, shared, f.client, f.id, f.logf)
	if err != nil {
		f.t.Fatal(err)
	}
	return w
}

func (f *decoyFixture) dirOnDisk(path string) decoyDirRecord {
	f.t.Helper()
	for _, d := range f.stateOnDisk().Dirs {
		if d.Path == path {
			return d
		}
	}
	f.t.Fatalf("no record of the directory")
	return decoyDirRecord{}
}

// standInNetworkFS lets a test say which directories are on a network
// filesystem; the answer can be changed while the test runs.
func standInNetworkFS(t *testing.T) (set func(dir string, onNet bool)) {
	t.Helper()
	real := networkFS
	on := map[string]bool{}
	networkFS = func(dir string) (string, bool) {
		if on[dir] {
			return "nfs", true
		}
		return "", false
	}
	t.Cleanup(func() { networkFS = real })
	return func(dir string, onNet bool) { on[dir] = onNet }
}

// The marker directory could be removed without a word (a "remove empty
// folders" clean-up does it), and was made again only at a start. After
// that, every decoy of the directory encrypted and renamed was "the
// directory is not available" at medium, and nothing was isolated.
func TestARemovedMarkerIsMadeAgainAtTheNextLookAndReportedOnce(t *testing.T) {
	f := newDecoyFixture(t)
	docs := filepath.Join(realTempDir(t), "docs")
	mustMkdir(t, docs)
	w := f.watcher(docs)
	w.Start()
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("%d changes", n)
	}
	old := markerOf(t, docs)
	if err := os.Remove(filepath.Join(docs, old)); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the removed marker: %v", n, f.logs)
	}
	again := markerOf(t, docs) // fails the test if there is none
	if again == old || f.dirOnDisk(docs).Marker != again {
		t.Fatalf("marker %q, on record %q, was %q", again, f.dirOnDisk(docs).Marker, old)
	}
	if !f.logged("marker directory of directory 2 of 2 was removed") {
		t.Fatalf("the log does not say the marker was removed: %v", f.logs)
	}
	got := f.alerts()
	if len(got) != 1 || got[0].Severity != protocol.SeverityLow ||
		got[0].Detail["decoy"] != decoyMarkerName || got[0].Detail["operation"] != protocol.AlertOpDelete {
		t.Fatalf("alerts %+v, want the removal of the marker at low", got)
	}
	// Removed again in the same incident: made again, and not sent again.
	if err := os.Remove(filepath.Join(docs, again)); err != nil {
		t.Fatal(err)
	}
	w.Poll(bg)
	if w.Flush(bg) || len(f.reports()) != 1 {
		t.Fatalf("%d reports, want the removal said once", len(f.reports()))
	}
	markerOf(t, docs)
	// A clean-up that takes the marker away before every look: it is made
	// again each time, and the log says so at the first of the incident
	// and at every hundredth, not at every look.
	for i := 0; i < 120; i++ {
		if err := os.Remove(filepath.Join(docs, markerOf(t, docs))); err != nil {
			t.Fatal(err)
		}
		w.Poll(bg)
	}
	said := 0
	f.set(func() {
		for _, l := range f.logs {
			if strings.Contains(l, "marker directory of directory 2 of 2 was removed") {
				said++
			}
		}
	})
	if said != 2 { // 122 removals in this incident: the 1st and the 100th
		t.Fatalf("the log says %d times that the marker was removed, want 2 for 122 removals", said)
	}
	if w.Flush(bg) || len(f.reports()) != 1 {
		t.Fatalf("%d reports, want the removal said once", len(f.reports()))
	}
	markerOf(t, docs)
	// What the removal was for: the three decoys encrypted and renamed.
	// With the marker back that is an attack, not a directory gone.
	for _, tpl := range decoyTemplates {
		mustWrite(t, filepath.Join(docs, tpl.file+".locked"), "ciphertext")
		if err := os.Remove(filepath.Join(docs, tpl.file)); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.Poll(bg); n != 3 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the three decoys: %v", n, f.logs)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityCritical {
		t.Fatalf("alerts %+v, want the incident raised to critical", got)
	}
}

// The agent started while a share was not mounted: the empty mount point is
// on a local disk, and that answer used to be written over the recorded
// "shared". When the share was back its decoys were local ones, and a
// change made from another computer was critical and isolated this one.
func TestAShareThatIsNotMountedWhenTheAgentStartsStaysShared(t *testing.T) {
	f := newDecoyFixture(t)
	base := realTempDir(t)
	mount, away := filepath.Join(base, "mnt"), filepath.Join(base, "away")
	mustMkdir(t, mount)
	onNet := standInNetworkFS(t)
	onNet(mount, true)
	w := f.watcher(mount) // given as -decoy-dir
	w.Start()
	if n := w.Poll(bg); n != 0 || !f.dirOnDisk(mount).Shared {
		t.Fatalf("%d changes, shared %v", n, f.dirOnDisk(mount).Shared)
	}
	// Not mounted: the mount point is an empty local directory.
	if err := os.Rename(mount, away); err != nil {
		t.Fatal(err)
	}
	mustMkdir(t, mount)
	onNet(mount, false)
	w = f.watcher(mount)
	w.Start()
	if !f.dirOnDisk(mount).Shared {
		t.Fatal("a start with the share not mounted made its decoys local ones")
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the directory gone", n)
	}
	// Mounted again, and two decoys changed from somewhere.
	if err := os.Remove(mount); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(away, mount); err != nil {
		t.Fatal(err)
	}
	onNet(mount, true)
	mustWrite(t, filepath.Join(mount, "Passwords.txt"), "ciphertext")
	mustWrite(t, filepath.Join(mount, "Patient_Export.csv"), "ciphertext")
	if n := w.Poll(bg); n != 2 || !w.Flush(bg) {
		t.Fatalf("look found %d changes: %v", n, f.logs)
	}
	for _, r := range f.reports() {
		if r.Severity != protocol.SeverityMedium || !strings.HasPrefix(r.Detail["decoy"], sharedDecoyPrefix) {
			t.Fatalf("report %+v, want every report at medium and marked shared", r)
		}
	}
}

// A directory recorded as local turns out to be on a network filesystem
// when it comes back (it was recorded while the question could not be
// answered, or by an earlier version). The filesystem is asked again at
// that moment, before the decoys in it are judged.
func TestTheFilesystemIsAskedAgainWhenADirectoryComesBack(t *testing.T) {
	f := newDecoyFixture(t)
	base := realTempDir(t)
	mount, away := filepath.Join(base, "mnt"), filepath.Join(base, "away")
	mustMkdir(t, mount)
	onNet := standInNetworkFS(t)
	w := f.watcher(mount)
	w.Start()
	if n := w.Poll(bg); n != 0 || f.dirOnDisk(mount).Shared {
		t.Fatalf("%d changes, shared %v", n, f.dirOnDisk(mount).Shared)
	}
	if err := os.Rename(mount, away); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 {
		t.Fatalf("look found %d changes, want the directory gone", n)
	}
	mustWrite(t, filepath.Join(away, "Passwords.txt"), "ciphertext")
	mustWrite(t, filepath.Join(away, "Patient_Export.csv"), "ciphertext")
	if err := os.Rename(away, mount); err != nil {
		t.Fatal(err)
	}
	onNet(mount, true)
	if n := w.Poll(bg); n != 2 || !w.Flush(bg) {
		t.Fatalf("look found %d changes: %v", n, f.logs)
	}
	if !f.logged("is on a network filesystem (nfs)") || !f.dirOnDisk(mount).Shared {
		t.Fatalf("the directory was not found to be shared when it came back: %v", f.logs)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityMedium {
		t.Fatalf("alerts %+v, want nothing above medium", got)
	}
}

// A folder recorded as local is given with -decoy-shared-dir at a start at
// which it is missing. It used to stay local until the 30 second retry, and
// a change found before that was critical.
func TestAFolderGivenAsSharedWhileItIsMissingIsSharedWhenItReturns(t *testing.T) {
	f := newDecoyFixture(t)
	base := realTempDir(t)
	folder, away := filepath.Join(base, "folder"), filepath.Join(base, "away")
	mustMkdir(t, folder)
	w := f.watcher(folder)
	w.Start()
	w.Poll(bg)
	if err := os.Rename(folder, away); err != nil {
		t.Fatal(err)
	}
	w = f.sharedWatcher(nil, []string{folder})
	w.Start()
	w.Poll(bg)
	mustWrite(t, filepath.Join(away, "Passwords.txt"), "ciphertext")
	mustWrite(t, filepath.Join(away, "Patient_Export.csv"), "ciphertext")
	if err := os.Rename(away, folder); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 2 || !w.Flush(bg) {
		t.Fatalf("look found %d changes: %v", n, f.logs)
	}
	for _, r := range f.reports() {
		if r.Severity != protocol.SeverityMedium || !strings.HasPrefix(r.Detail["decoy"], sharedDecoyPrefix) {
			t.Fatalf("report %+v, want every report at medium and marked shared", r)
		}
	}
}

// After an incident and a release the folder is restored from a backup,
// which holds the decoys as they were when it was made. They overwrite the
// new decoys and the changed files, and that used to be three writes at
// critical: a new alert and a new isolation of the computer just released.
func TestRestoringAFolderFromABackupAfterAReleaseIsLowAndIsolatesNothing(t *testing.T) {
	f := newDecoyFixture(t)
	docs := filepath.Join(realTempDir(t), "docs")
	mustMkdir(t, docs)
	w := f.watcher(docs)
	w.Start()
	w.Poll(bg)
	backup := map[string]string{}
	for _, tpl := range decoyTemplates {
		backup[tpl.file] = mustRead(t, filepath.Join(docs, tpl.file))
	}
	// One encrypted in place, two encrypted and renamed away.
	mustWrite(t, filepath.Join(docs, "Passwords.txt"), "ciphertext, and longer than the decoy was, so that the size differs too: "+strings.Repeat("x", 400))
	for _, name := range []string{"Patient_Export.csv", "Insurance_Claims_Backup.csv"} {
		mustWrite(t, filepath.Join(docs, name+".locked"), "ciphertext")
		if err := os.Remove(filepath.Join(docs, name)); err != nil {
			t.Fatal(err)
		}
	}
	if n := w.Poll(bg); n != 3 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityCritical {
		t.Fatalf("alerts %+v, want the attack at critical", got)
	}
	w.Rearm()
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("%d changes after the release: %v", n, f.logs)
	}
	// The restore.
	for name, content := range backup {
		mustWrite(t, filepath.Join(docs, name), content)
	}
	if n := w.Poll(bg); n != 3 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the three restored decoys: %v", n, f.logs)
	}
	got := f.alerts()
	if len(got) != 2 || got[1].Severity != protocol.SeverityLow || got[1].Detail["operation"] != protocol.AlertOpWrite {
		t.Fatalf("alerts %+v, want a second one at low for the restore", got)
	}
	if !f.logged("restored from a backup") {
		t.Fatalf("the log does not say what was found: %v", f.logs)
	}
	for name, content := range backup {
		path := filepath.Join(docs, name)
		if stateOf(w, path) != decoyPlanted || mustRead(t, path) != content {
			t.Fatalf("%s: state %q, want it taken as the decoy again", name, stateOf(w, path))
		}
	}
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("%d changes at the next look", n)
	}
	// They are tripwires again: content that is no decoy is an attack.
	mustWrite(t, filepath.Join(docs, "Passwords.txt"), "ciphertext")
	mustWrite(t, filepath.Join(docs, "Patient_Export.csv"), "ciphertext")
	if n := w.Poll(bg); n != 2 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	if got := f.alerts(); len(got) != 2 || got[1].Severity != protocol.SeverityCritical {
		t.Fatalf("alerts %+v, want the second raised to critical", got)
	}
}

// A file that only has a decoy's size, or a decoy's first line, is not a
// decoy restored: only the exact shape the agent writes is.
func TestContentThatOnlyResemblesADecoyIsStillATouch(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	path := decoyPath(f, "Passwords.txt")
	body := mustRead(t, path)
	mustWrite(t, path, decoyNotice+"\n"+strings.Repeat("z", len(body)-len(decoyNotice)-1))
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityHigh {
		t.Fatalf("alerts %+v, want a touch at high", got)
	}
}

// A default installation watches three decoys only the agent's own account
// can reach. It said "watching 3" and nothing told it apart from a device
// with decoys where staff work.
func TestCheckinSaysInHowManyDirectoriesStaffCanTripADecoy(t *testing.T) {
	const loud = "NO DECOY WHERE STAFF CAN WRITE"
	fact := func(f *decoyFixture, w *DecoyWatcher) string {
		t.Helper()
		ex, _, _ := testExecutor("linux", false)
		loop := &Loop{Client: f.client, Identity: f.id, Inbox: NewInbox(), InboxPath: InboxPath(f.idPath), Executor: ex, Logf: f.logf, Decoys: w}
		if err := loop.Cycle(bg); err != nil {
			t.Fatal(err)
		}
		return string(f.store.Facts(f.id.DeviceID)[FactDecoyStaffDirs])
	}
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	if got := fact(f, w); got != "0" || w.Status().Watched != 3 || !f.logged(loud) {
		t.Fatalf("default installation: %s %q, status %+v, log %v", FactDecoyStaffDirs, got, w.Status(), f.logs)
	}
	f = newDecoyFixture(t)
	base := realTempDir(t)
	docs, share := filepath.Join(base, "docs"), filepath.Join(base, "share")
	mustMkdir(t, docs)
	mustMkdir(t, share)
	w = f.sharedWatcher([]string{docs, filepath.Join(base, "not-there")}, []string{share})
	w.Start()
	if got := fact(f, w); got != "2" || f.logged(loud) {
		t.Fatalf("with two usable directories staff can write to: %s %q, log %v", FactDecoyStaffDirs, got, f.logs)
	}
	// One of them goes away.
	if err := os.Rename(docs, docs+".away"); err != nil {
		t.Fatal(err)
	}
	w.Poll(bg)
	if got := fact(f, w); got != "1" {
		t.Fatalf("with one of them gone: %s %q", FactDecoyStaffDirs, got)
	}
}

// A low report is with a gateway that does not answer it. The critical
// report found meanwhile used to wait until the client gave up on the low
// one, 30 seconds later.
func TestAnUrgentReportDoesNotWaitForALowReportTheGatewayDoesNotAnswer(t *testing.T) {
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
	arrived, never := make(chan struct{}), make(chan struct{})
	first := true
	f.set(func() {
		f.beforeAlert = func() {
			f.mu.Lock()
			hold := first
			first = false
			f.mu.Unlock()
			if hold {
				close(arrived)
				<-never
			}
		}
	})
	t.Cleanup(func() { close(never) }) // runs before the server is closed
	flushed := make(chan struct{})
	go func() { defer close(flushed); w.Flush(bg) }()
	<-arrived
	mustWrite(t, path, "ciphertext")
	mustWrite(t, decoyPath(f, "Patient_Export.csv"), "ciphertext")
	start := time.Now()
	if n := w.Poll(bg); n != 2 {
		t.Fatalf("look found %d changes", n)
	}
	select {
	case <-flushed:
	case <-time.After(10 * time.Second):
		t.Fatalf("the critical report still waits behind the unanswered low one after 10 s: %v", f.logs)
	}
	took := time.Since(start)
	got := f.alerts()
	if len(got) != 1 || got[0].Severity != protocol.SeverityCritical || took > 5*time.Second {
		t.Fatalf("alerts %+v after %s, want the critical report accepted at once: %v", got, took, f.logs)
	}
	// The low report was not lost: it was sent again after the critical
	// one, and nothing waits.
	// (The request that is still held is not among the ones recorded.)
	sent := f.reports()
	if w.PendingAlerts() != 0 || len(sent) != 2 || sent[0].Severity != protocol.SeverityCritical || sent[1].Severity != protocol.SeverityLow {
		t.Fatalf("%d report(s) wait, requests %+v; want the critical one and then the low one again", w.PendingAlerts(), sent)
	}
}

// After a release, the technician deletes a changed file or renames it to
// keep it. Deleting left the path empty until the next start, so a device
// could end up watching nothing; renaming was "rename" at high and isolated
// the computer again.
func TestClearingAChangedFileAwayAfterAReleaseIsMediumAndANewDecoyIsPlaced(t *testing.T) {
	for _, how := range []string{protocol.AlertOpDelete, protocol.AlertOpRename} {
		t.Run(how, func(t *testing.T) {
			f := newDecoyFixture(t)
			w := f.watcher()
			w.Start()
			for _, tpl := range decoyTemplates {
				mustWrite(t, decoyPath(f, tpl.file), "ciphertext of "+tpl.id)
			}
			if n := w.Poll(bg); n != 3 || !w.Flush(bg) {
				t.Fatalf("look found %d changes", n)
			}
			w.Rearm()
			for _, tpl := range decoyTemplates {
				var err error
				if how == protocol.AlertOpDelete {
					err = os.Remove(decoyPath(f, tpl.file))
				} else {
					err = os.Rename(decoyPath(f, tpl.file), decoyPath(f, tpl.file+".evidence"))
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if n := w.Poll(bg); n != 3 || !w.Flush(bg) {
				t.Fatalf("look found %d changes: %v", n, f.logs)
			}
			got := f.alerts()
			if len(got) != 2 || got[1].Severity != protocol.SeverityMedium || got[1].Detail["operation"] != how {
				t.Fatalf("alerts %+v, want a second one at medium with operation %s", got, how)
			}
			for _, tpl := range decoyTemplates {
				path := decoyPath(f, tpl.file)
				if stateOf(w, path) != decoyPlanted || !tpl.shape.MatchString(mustRead(t, path)) {
					t.Fatalf("%s: state %q; want a new decoy at the freed path", tpl.id, stateOf(w, path))
				}
				if how == protocol.AlertOpRename && mustRead(t, path+".evidence") != "ciphertext of "+tpl.id {
					t.Fatal("the file that was kept was written to")
				}
			}
			if s := w.Status(); s.Watched != 3 || s.State != "watching" {
				t.Fatalf("status %+v, want three decoys watched", s)
			}
			if n := w.Poll(bg); n != 0 {
				t.Fatalf("placing the new decoys was taken for %d change(s)", n)
			}
		})
	}
}

// One decoy overwritten and another decoy directory taken away before the
// same look. The look's one report is the decoy's; the directory used to be
// marked as reported all the same, and never was.
func TestADirectoryThatGoesAwayInTheSameLookAsAnotherChangeIsReportedAtTheNext(t *testing.T) {
	f := newDecoyFixture(t)
	ward := filepath.Join(realTempDir(t), "ward")
	mustMkdir(t, ward)
	w := f.watcher(ward)
	w.Start()
	w.Poll(bg)
	mustWrite(t, decoyPath(f, "Passwords.txt"), "ciphertext")
	if err := os.Rename(ward, ward+".away"); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d changes, want the decoy's", n)
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("the next look found %d changes, want the directory that is gone: %v", n, f.logs)
	}
	sent := f.reports()
	if len(sent) != 2 || sent[0].Severity != protocol.SeverityHigh ||
		sent[1].Detail["decoy"] != decoyDirName || sent[1].Detail["operation"] != protocol.AlertOpOther {
		t.Fatalf("reports %+v, want the decoy at high and then the directory", sent)
	}
	if !f.dirOnDisk(ward).Gone {
		t.Fatal("the directory is not on record as gone")
	}
	// Said once.
	if n := w.Poll(bg); n != 0 || w.Flush(bg) {
		t.Fatalf("said again: %d changes", n)
	}
}

// After a release with every decoy changed in place the agent watches the
// three changed files and reports a further change at high, while its log
// said "NO DECOY IS WATCHED" and the check-in said none and 0.
func TestChangedFilesWatchedAgainAfterAReleaseCountAsWatched(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	for _, tpl := range decoyTemplates {
		mustWrite(t, decoyPath(f, tpl.file), "ciphertext")
	}
	if n := w.Poll(bg); n != 3 || !w.Flush(bg) {
		t.Fatalf("look found %d changes", n)
	}
	if s := w.Status(); s.Watched != 0 || s.State != "none" {
		t.Fatalf("status %+v before the release, want nothing watched", s)
	}
	w.Rearm()
	if s := w.Status(); s.Watched != 3 || s.State != "watching" {
		t.Fatalf("status %+v after the release, want the three files watched", s)
	}
	if f.logged("NO DECOY IS WATCHED") {
		t.Fatalf("the log says nothing is watched: %v", f.logs)
	}
	// And over a restart.
	w = f.watcher()
	w.Start()
	if s := w.Status(); s.Watched != 3 || f.logged("NO DECOY IS WATCHED") {
		t.Fatalf("status %+v after a restart: %v", s, f.logs)
	}
}
