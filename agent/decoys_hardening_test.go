package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// Tests for the defects found in review of the decoys. Each of them fails on
// the code as it was reviewed.

func decoyPath(f *decoyFixture, name string) string {
	return filepath.Join(DefaultDecoyDir(f.idPath), name)
}

func (f *decoyFixture) logged(part string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, line := range f.logs {
		if strings.Contains(line, part) {
			return true
		}
	}
	return false
}

// Thirty-odd `touch` calls on a decoy used to be thirty-odd reports, which
// used up the device's allowance at the gateway (30 an hour), so that the
// report of the real attack was answered 429 and waited.
func TestModificationTimeTouchesDoNotUseUpTheAllowanceForTheRealAlert(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	path := decoyPath(f, "Passwords.txt")
	for i := 1; i <= 34; i++ {
		when := time.Now().Add(-time.Duration(i) * 37 * time.Minute)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
		if n := w.Poll(bg); n != 1 {
			t.Fatalf("touch %d: look found %d changes", i, n)
		}
		w.Flush(bg)
	}
	got := f.alerts()
	if f.requests() != 1 || len(got) != 1 || got[0].Count != 1 || got[0].Severity != protocol.SeverityLow {
		t.Fatalf("34 touches made %d request(s) and alerts %+v, want one report at low", f.requests(), got)
	}
	if st := f.stateOnDisk(); st.Incident == nil || st.Incident.Local != 33 {
		t.Fatalf("the other touches are not counted in the state file: %+v", st.Incident)
	}
	// The attack: it is reported at once, on the same alert, and accepted.
	mustWrite(t, path, "ciphertext")
	mustWrite(t, decoyPath(f, "Patient_Export.csv"), "ciphertext")
	if n := w.Poll(bg); n != 2 {
		t.Fatalf("look found %d changes, want 2", n)
	}
	if !w.Flush(bg) {
		t.Fatalf("the report of the attack was not accepted: %v", f.logs)
	}
	got = f.alerts()
	if len(got) != 1 || got[0].Severity != protocol.SeverityCritical || got[0].Count != 2 || f.requests() != 2 {
		t.Fatalf("alerts %+v after %d request(s), want the one alert raised to critical by a second report", got, f.requests())
	}
}

// A low or medium report that the gateway told to wait ten minutes used to
// hold back the report of an attack merged into it.
func TestAWaitingReportThatBecomesHighIsSentAtOnce(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	now := time.Now()
	w.Now = func() time.Time { return now }
	f.set(func() { f.limited = 1 })
	path := decoyPath(f, "Passwords.txt")
	when := now.Add(-90 * time.Minute)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || w.Flush(bg) || f.requests() != 1 {
		t.Fatalf("look found %d, %d request(s)", n, f.requests())
	}
	if wait := w.notBefore.Sub(now); wait != 10*time.Minute {
		t.Fatalf("a low report waits %s after a 429 with Retry-After 600, want 10m", wait)
	}
	mustWrite(t, path, "ciphertext")
	if n := w.Poll(bg); n != 1 {
		t.Fatalf("look found %d changes", n)
	}
	if !w.Flush(bg) || f.requests() != 2 {
		t.Fatalf("the report that became high was not sent at once (%d requests): %v", f.requests(), f.logs)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityHigh || got[0].Count != 1 {
		t.Fatalf("alerts %+v, want one at high", got)
	}
	// A report at high that is itself told to wait ten minutes waits thirty
	// seconds at most.
	f.set(func() { f.limited = 1 })
	mustWrite(t, decoyPath(f, "Patient_Export.csv"), "ciphertext")
	if n := w.Poll(bg); n != 1 || w.Flush(bg) {
		t.Fatalf("look found %d", n)
	}
	if wait := w.notBefore.Sub(now); wait != alertUrgentRetryMax {
		t.Fatalf("a high report waits %s after a 429, want %s", wait, alertUrgentRetryMax)
	}
	now = now.Add(alertUrgentRetryMax)
	if !w.Flush(bg) || f.alerts()[0].Count != 2 {
		t.Fatalf("not delivered after the pause: %+v", f.alerts())
	}
}

// A report at high is not kept behind an older, lower one that the gateway
// does not take.
func TestAHighReportIsSentBeforeAnOlderLowOne(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	w.mu.Lock()
	w.st.Queue = []QueuedAlert{
		{Kind: protocol.AlertDecoyTouched, Severity: protocol.SeverityLow, DedupKey: "decoy:old"},
		{Kind: protocol.AlertDecoyTouched, Severity: protocol.SeverityCritical, DedupKey: "decoy:new"},
	}
	w.mu.Unlock()
	var order []string
	f.set(func() {
		f.onAlert = func() {
			got := f.store.Alerts(f.id.DeviceID)
			f.mu.Lock()
			defer f.mu.Unlock()
			order = append(order, got[len(got)-1].DedupKey)
		}
	})
	accepted := w.Flush(bg)
	f.mu.Lock()
	defer f.mu.Unlock()
	if !accepted || fmt.Sprint(order) != "[decoy:new decoy:old]" {
		t.Fatalf("sent in the order %v", order)
	}
}

// unreadableTo makes the agent unable to open the path, as it is for an
// agent that is not root when a file with no permissions is moved over a
// decoy. (The test may run as root, which can read anything.)
func unreadableTo(t *testing.T, path string) {
	t.Helper()
	real := openDecoy
	openDecoy = func(p string) (*os.File, error) {
		if p == path {
			return nil, &fs.PathError{Op: "open", Path: p, Err: fs.ErrPermission}
		}
		return real(p)
	}
	t.Cleanup(func() { openDecoy = real })
}

// A decoy replaced by a file the agent may not read used to be skipped with
// a log line ("nothing is reported until it can"), at every look and after
// every restart: the decoy was disarmed and nobody was told.
func TestADecoyReplacedByAnUnreadableFileIsReported(t *testing.T) {
	replace := func(t *testing.T, path, content string) {
		t.Helper()
		other := filepath.Join(filepath.Dir(path), ".x")
		if err := os.WriteFile(other, []byte(content), 0); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(other, path); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		swap func(t *testing.T, path string)
		// looks is how many looks it takes.
		looks int
		op    string
	}{
		{"another size", func(t *testing.T, p string) { replace(t, p, "ENCRYPTED\n") }, 1, protocol.AlertOpWrite},
		{"the same size", func(t *testing.T, p string) {
			if !idOf(mustLstat(t, p)).ok {
				t.Skip("no inode numbers on this platform; a same-size file that cannot be read is reported after several looks")
			}
			replace(t, p, strings.Repeat("E", len(mustRead(t, p))))
		}, 1, protocol.AlertOpWrite},
		{"the decoy itself made unreadable", func(*testing.T, string) {}, decoyUnreadableLooks, protocol.AlertOpOther},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDecoyFixture(t)
			w := f.watcher()
			w.Start()
			path := decoyPath(f, "Passwords.txt")
			tc.swap(t, path)
			unreadableTo(t, path)
			for look := 1; look <= tc.looks; look++ {
				want := 0
				if look == tc.looks {
					want = 1
				}
				if n := w.Poll(bg); n != want {
					t.Fatalf("look %d found %d changes, want %d: %v", look, n, want, f.logs)
				}
			}
			if !w.Flush(bg) {
				t.Fatalf("not reported: %v", f.logs)
			}
			got := f.alerts()
			if len(got) != 1 || got[0].Severity != protocol.SeverityHigh || got[0].Detail["operation"] != tc.op {
				t.Fatalf("alerts %+v, want one at high with operation %s", got, tc.op)
			}
			if n := w.Poll(bg); n != 0 || len(w.Watched()) != 2 {
				t.Fatalf("reported again (%d), or still watched: %v", n, w.Watched())
			}
		})
	}
}

func mustMkdir(t *testing.T, path string) {
	t.Helper()
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func mustLstat(t *testing.T, path string) fs.FileInfo {
	t.Helper()
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	return fi
}

// The same for a single run with -once, which looks only as often as it
// takes to settle an unreadable decoy.
func TestRunOnceReportsADecoyThatCannotBeRead(t *testing.T) {
	f := newDecoyFixture(t)
	f.watcher().Start()
	unreadableTo(t, decoyPath(f, "Passwords.txt"))
	ex, _, _ := testExecutor("linux", false)
	loop := &Loop{
		Client: f.client, Identity: f.id, Inbox: NewInbox(), InboxPath: InboxPath(f.idPath),
		Executor: ex, Logf: f.logf, Decoys: f.watcher(),
	}
	if err := loop.RunOnce(bg, Schedule{AlertCheckinDelay: time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityHigh {
		t.Fatalf("alerts %+v, want one at high: %v", got, f.logs)
	}
}

// With real permissions, where the test does not run as root.
func TestADecoyTheAgentMayNoLongerReadIsReported(t *testing.T) {
	if os.Geteuid() <= 0 {
		t.Skip("needs an account that file permissions apply to (not root, not Windows)")
	}
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	path := decoyPath(f, "Passwords.txt")
	other := filepath.Join(filepath.Dir(path), ".x")
	if err := os.WriteFile(other, []byte("ENCRYPTED\n"), 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(other, 0); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(other, path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(decoyPath(f, "Patient_Export.csv"), 0); err != nil {
		t.Fatal(err)
	}
	// The replaced one is reported at the first look, the other when it
	// has stayed unreadable for a few.
	total := 0
	for i := 0; i < decoyUnreadableLooks; i++ {
		total += w.Poll(bg)
		w.Flush(bg)
	}
	if total != 2 {
		t.Fatalf("%d changes found, want 2: %v", total, f.logs)
	}
	if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityHigh || got[0].Count != 2 {
		t.Fatalf("alerts %+v", got)
	}
}

// A -decoy-dir that is a symbolic link used to be followed: an agent running
// as root created its files, writable by everyone, wherever the owner of the
// link pointed it.
func TestADecoyDirThatIsOrIsReachedThroughALinkIsRefused(t *testing.T) {
	base := realTempDir(t)
	elsewhere := filepath.Join(base, "rootonly")
	home := filepath.Join(base, "home")
	for _, d := range []string{elsewhere, filepath.Join(elsewhere, "sub"), home} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	documents := filepath.Join(home, "Documents")
	if err := os.Symlink(elsewhere, documents); err != nil {
		t.Skip("no symbolic links here")
	}
	if err := os.Symlink(elsewhere, filepath.Join(base, "via")); err != nil {
		t.Fatal(err)
	}
	through := filepath.Join(base, "via", "sub")

	f := newDecoyFixture(t)
	w := f.watcher(documents, through)
	w.Start()
	for _, dir := range []string{elsewhere, filepath.Join(elsewhere, "sub")} {
		if entries, _ := os.ReadDir(dir); len(entries) > 1 || len(entries) == 1 && entries[0].Name() != "sub" {
			t.Fatalf("files were created behind a link: %v", entries)
		}
	}
	if len(w.Watched()) != 3 {
		t.Fatalf("watched %v, want only the default directory's decoys", w.Watched())
	}
	if s := w.Status(); s.Watched != 3 || s.DirsUnusable != 2 || s.State != "watching" {
		t.Fatalf("status %+v", s)
	}
	if !f.logged("NO DECOYS in directory 2 of 3: it is a symbolic link") || !f.logged("NO DECOYS in directory 3 of 3: it is reached through a symbolic link") {
		t.Fatalf("the refusals are not in the log: %v", f.logs)
	}
	for _, line := range f.logs {
		if strings.Contains(line, base) {
			t.Errorf("log line holds a path: %s", line)
		}
	}
	// A link in a decoy's own place is not followed either, and what it
	// points at is not written to.
	target := filepath.Join(base, "target")
	mustWrite(t, target, "somebody's file\n")
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(real, "Passwords.txt")); err != nil {
		t.Fatal(err)
	}
	w = f.watcher(real)
	w.Start()
	if mustRead(t, target) != "somebody's file\n" || len(w.Watched()) != 5 {
		t.Fatalf("a link at a decoy's path was followed or watched: %v", w.Watched())
	}
}

// A decoy directory that is gone as a whole used to be reported as each of
// its decoys deleted: critical, and with autonomy granted the computer was
// isolated because a share dropped or a drive was unplugged.
func TestADecoyDirectoryThatIsGoneIsNotReportedAsDeletedDecoys(t *testing.T) {
	for _, leaves := range []string{"nothing", "an empty directory, as an unmounted drive does"} {
		t.Run("leaving "+leaves, func(t *testing.T) {
			f := newDecoyFixture(t)
			base := realTempDir(t)
			drive, away := filepath.Join(base, "drive"), filepath.Join(base, "unplugged")
			if err := os.Mkdir(drive, 0o755); err != nil {
				t.Fatal(err)
			}
			w := f.watcher(drive)
			w.Start()
			if n := w.Poll(bg); n != 0 || len(w.Watched()) != 6 {
				t.Fatalf("%d changes, %d watched", n, len(w.Watched()))
			}
			if err := os.Rename(drive, away); err != nil {
				t.Fatal(err)
			}
			if leaves != "nothing" {
				if !idOf(mustLstat(t, away)).ok {
					t.Skip("no inode numbers on this platform: an empty directory in its place is taken as its decoys deleted")
				}
				if err := os.Mkdir(drive, 0o755); err != nil {
					t.Fatal(err)
				}
			}
			if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
				t.Fatalf("look found %d changes, want the one directory: %v", n, f.logs)
			}
			got := f.alerts()
			want := map[string]string{"decoy": "directory", "operation": protocol.AlertOpOther, "path": drive}
			if len(got) != 1 || got[0].Severity != protocol.SeverityMedium || got[0].Count != 1 || fmt.Sprint(got[0].Detail) != fmt.Sprint(want) {
				t.Fatalf("alerts %+v, want one at medium with detail %v", got, want)
			}
			if s := w.Status(); s.Watched != 3 || s.DirsUnusable != 1 {
				t.Fatalf("status %+v, want 3 watched and one directory unusable", s)
			}
			// Said once, not at every look and not again after a restart,
			// and the decoys stay on record.
			for _, again := range []*DecoyWatcher{w, f.watcher(drive)} {
				again.Start()
				if n := again.Poll(bg); n != 0 || again.Flush(bg) || len(again.Watched()) != 6 {
					t.Fatalf("after the report: %d changes, %d on record: %v", n, len(again.Watched()), f.logs)
				}
			}
			if entries, _ := os.ReadDir(drive); len(entries) != 0 {
				t.Fatalf("decoys were placed in the empty directory left behind: %v", entries)
			}
			// The drive is back: nothing to report, and its decoys work.
			if leaves != "nothing" {
				if err := os.Remove(drive); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Rename(away, drive); err != nil {
				t.Fatal(err)
			}
			if n := w.Poll(bg); n != 0 || w.Status().Watched != 6 || !f.logged("is back") {
				t.Fatalf("after its return: %d changes, status %+v", n, w.Status())
			}
			// Files deleted inside a directory that is still there are an attack.
			for _, name := range []string{"Passwords.txt", "Patient_Export.csv"} {
				if err := os.Remove(filepath.Join(drive, name)); err != nil {
					t.Fatal(err)
				}
			}
			if n := w.Poll(bg); n != 2 || !w.Flush(bg) {
				t.Fatalf("look found %d changes, want 2", n)
			}
			if got := f.alerts(); len(got) != 1 || got[0].Severity != protocol.SeverityCritical || got[0].Count != 2 {
				t.Fatalf("alerts %+v, want the alert raised to critical", got)
			}
		})
	}
}

// More -decoy-dir flags than allowed used to switch all decoys off for the
// run, with the agent running on as if nothing were wrong.
func TestTooManyDecoyDirsIsAnErrorOfItsOwn(t *testing.T) {
	f := newDecoyFixture(t)
	var dirs []string
	for i := 0; i < MaxDecoyDirs; i++ {
		dirs = append(dirs, realTempDir(t))
	}
	w, err := LoadDecoys(f.idPath, dirs, f.client, f.id, f.logf)
	if w != nil || !errors.Is(err, ErrTooManyDecoyDirs) {
		t.Fatalf("watcher %v, error %v", w, err)
	}
	if w, err := LoadDecoys(f.idPath, dirs[1:], f.client, f.id, f.logf); w == nil || err != nil {
		t.Fatalf("seven directories: %v", err)
	}
}

// A -decoy-dir that did not exist at start was never looked at again.
func TestADecoyDirThatAppearsLaterIsUsed(t *testing.T) {
	f := newDecoyFixture(t)
	late := filepath.Join(realTempDir(t), "share")
	w := f.watcher(late)
	now := time.Now()
	w.Now = func() time.Time { return now }
	w.Start()
	if s := w.Status(); s.Watched != 3 || s.DirsUnusable != 1 || !f.logged("NO DECOYS in directory 2 of 2: it does not exist") {
		t.Fatalf("status %+v, logs %v", s, f.logs)
	}
	if err := os.Mkdir(late, 0o755); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 0 || len(w.Watched()) != 3 {
		t.Fatalf("tried again before %s had passed", decoyDirRetry)
	}
	now = now.Add(decoyDirRetry)
	if n := w.Poll(bg); n != 0 || len(w.Watched()) != 6 || w.Status().DirsUnusable != 0 {
		t.Fatalf("the directory was not used once it existed: %d changes, %v", n, w.Watched())
	}
	mustWrite(t, filepath.Join(late, "Passwords.txt"), "ciphertext")
	if n := w.Poll(bg); n != 1 {
		t.Fatalf("a touch there was not found (%d)", n)
	}
}

// A device with no decoys used to look to the platform like a quiet one.
func TestCheckinSaysHowManyDecoysAreWatched(t *testing.T) {
	f := newDecoyFixture(t)
	ex, _, _ := testExecutor("linux", false)
	loop := &Loop{Client: f.client, Identity: f.id, Inbox: NewInbox(), InboxPath: InboxPath(f.idPath), Executor: ex, Logf: f.logf}
	facts := func() string {
		t.Helper()
		if err := loop.Cycle(bg); err != nil {
			t.Fatal(err)
		}
		got := f.store.Facts(f.id.DeviceID)
		return fmt.Sprintf("%s %s %s", got[FactDecoyState], got[FactDecoysWatched], got[FactDecoyDirsUnusable])
	}
	missing := filepath.Join(realTempDir(t), "not-there")
	loop.Decoys = f.watcher(missing)
	loop.Decoys.Start()
	if got := facts(); got != `"watching" 3 1` {
		t.Fatalf("facts %s", got)
	}
	if _, _, _, err := RemoveDecoys(f.idPath); err != nil {
		t.Fatal(err)
	}
	loop.Decoys.Poll(bg)
	if got := facts(); got != `"removed" 0 2` {
		t.Fatalf("facts after removal %s", got)
	}
	loop.Decoys, loop.DecoysOff = nil, "off"
	if got := facts(); got != `"off" 0 0` {
		t.Fatalf("facts with decoys off %s", got)
	}
}

// "decoys remove" used to delete whatever the state file named: any file
// whose hash the record gave, and any file listed as a directory it made.
func TestRemoveDeletesOnlyWhatIsADecoy(t *testing.T) {
	f := newDecoyFixture(t)
	shared := realTempDir(t)
	f.watcher(shared).Start()
	other := realTempDir(t)
	victim, plain := filepath.Join(other, "victim.txt"), filepath.Join(other, "afile")
	mustWrite(t, victim, "payroll\n")
	mustWrite(t, plain, "notes\n")
	// A file with a decoy's name, in a directory the agent recorded, whose
	// content is not a decoy's; and a real decoy file in a directory the
	// agent never used.
	named := filepath.Join(shared, "Patient_Export.csv")
	mustWrite(t, named, "the real patient export\n")
	stray := filepath.Join(other, "Passwords.txt")
	mustWrite(t, stray, mustRead(t, filepath.Join(shared, "Passwords.txt")))

	st := f.stateOnDisk()
	record := func(decoy, path string) {
		_, sum, err := statAndHash(path)
		if err != nil {
			t.Fatal(err)
		}
		for i := range st.Decoys {
			if st.Decoys[i].Path == path {
				st.Decoys[i].SHA256 = sum
				return
			}
		}
		st.Decoys = append(st.Decoys, DecoyRecord{Decoy: decoy, Path: path, SHA256: sum, State: decoyPlanted})
	}
	record("passwords", victim)
	record("patient-export", named)
	record("passwords", stray)
	st.CreatedDirs = append(st.CreatedDirs, plain, other)
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(DecoyStatePath(f.idPath), data, 0o600); err != nil {
		t.Fatal(err)
	}
	removed, left, ignored, err := RemoveDecoys(f.idPath)
	if err != nil || removed != 5 || left != 1 || ignored != 4 {
		t.Fatalf("remove: %d removed, %d left, %d ignored, %v; want 5, 1 (the file that is not a decoy), 4", removed, left, ignored, err)
	}
	for path, want := range map[string]string{victim: "payroll\n", plain: "notes\n", named: "the real patient export\n"} {
		if got, err := os.ReadFile(path); err != nil || string(got) != want {
			t.Errorf("%s was deleted or changed (%v)", filepath.Base(path), err)
		}
	}
	if _, err := os.Stat(stray); err != nil {
		t.Error("a file outside the agent's directories was deleted")
	}
	if _, err := os.Stat(DefaultDecoyDir(f.idPath)); err == nil {
		t.Error("the default directory the agent made was left behind")
	}
	// The running agent does the same with what its state says.
	w := f.watcher(shared)
	w.Start()
	if !f.logged("named something that is not a decoy") {
		t.Fatalf("the running agent did not say what it ignored: %v", f.logs)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Error("the running agent deleted a file that is not a decoy")
	}
}

// A modification time that a filesystem rounds or shifts used to be a
// report at every decoy.
func TestRoundedOrShiftedModificationTimesAreNotTouches(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	path := decoyPath(f, "Passwords.txt")
	placed := mustLstat(t, path).ModTime()
	for _, shift := range []time.Duration{-1500 * time.Millisecond, time.Second, time.Hour, -time.Hour + time.Second, 5 * time.Hour} {
		when := placed.Add(shift)
		if err := os.Chtimes(path, when, when); err != nil {
			t.Fatal(err)
		}
		if n := w.Poll(bg); n != 0 || w.PendingAlerts() != 0 {
			t.Fatalf("a modification time moved by %s was taken as a touch", shift)
		}
		// Each is measured from the time on record, which did not follow.
		if err := os.Chtimes(path, placed, placed); err != nil {
			t.Fatal(err)
		}
		w.Poll(bg)
	}
	// The content is still compared: same size, a time within the slack.
	mustWrite(t, path, strings.Repeat("\x00", len(mustRead(t, path))))
	when := placed.Add(time.Second)
	if err := os.Chtimes(path, when, when); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) || f.alerts()[0].Severity != protocol.SeverityHigh {
		t.Fatalf("a rewrite inside the slack was missed (%d)", n)
	}
	for shift, same := range map[time.Duration]bool{
		0: true, 1999 * time.Millisecond: true, 2 * time.Second: false, 90 * time.Minute: false,
		24 * time.Hour: true, 25 * time.Hour: false, 48 * time.Hour: false, -3*time.Hour - time.Second: true,
	} {
		if got := sameModTime(int64(shift), 0); got != same {
			t.Errorf("sameModTime for a shift of %s is %v", shift, got)
		}
	}
}

// With everything on one goroutine, a gateway that accepted connections and
// never answered stopped the looks for up to the client's 30 seconds per
// request, and a report waited behind the check-in.
func TestAGatewayThatDoesNotAnswerStopsNeitherTheLooksNorTheReport(t *testing.T) {
	f := newDecoyFixture(t)
	release := make(chan struct{})
	hangAlerts := make(chan struct{})
	real := f.srv.Config.Handler
	hung := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/checkin":
			select {
			case <-release:
			case <-r.Context().Done():
			}
			http.Error(w, "gone", http.StatusServiceUnavailable)
			return
		case "/v1/alerts":
			select {
			case <-hangAlerts:
			case <-release:
			case <-r.Context().Done():
			}
		}
		real.ServeHTTP(w, r)
	}))
	defer hung.Close()
	client := NewClient(hung.URL)
	w, err := LoadDecoys(f.idPath, nil, client, f.id, f.logf)
	if err != nil {
		t.Fatal(err)
	}
	ex, _, _ := testExecutor("linux", false)
	loop := &Loop{
		Client: client, Identity: f.id, Inbox: NewInbox(), InboxPath: InboxPath(f.idPath),
		Executor: ex, Logf: f.logf, Decoys: w,
	}
	schedule := Schedule{
		Interval: time.Hour, DecoyInterval: 20 * time.Millisecond, ResultDelay: time.Second,
		AlertCheckinDelay: time.Second, MinCheckinGap: time.Second, PromptWindow: time.Second,
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx, schedule) }()
	defer func() { cancel(); close(release); <-done }()

	touched := func(name string) func() bool {
		return func() bool {
			for _, r := range w.Records() {
				if r.Path == decoyPath(f, name) {
					return r.State == decoyTouched
				}
			}
			return false
		}
	}
	waitFor(t, "the decoys", func() bool { return len(w.Watched()) == 3 })
	// The first check-in hangs from here on, and so does the first alert.
	mustWrite(t, decoyPath(f, "Passwords.txt"), "ciphertext")
	start := time.Now()
	waitFor(t, "the first touch to be seen while the check-in hangs", touched("Passwords.txt"))
	waitFor(t, "the alert request", func() bool { return f.requests() == 0 && w.PendingAlerts() == 1 && sendingNow(w) })
	mustWrite(t, decoyPath(f, "Patient_Export.csv"), "ciphertext")
	waitFor(t, "the second touch to be seen while the alert request hangs", touched("Patient_Export.csv"))
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("the looks took %s with a gateway that does not answer", took)
	}
	// The gateway answers alerts again; the check-in still hangs.
	close(hangAlerts)
	waitFor(t, "both reports", func() bool {
		got := f.alerts()
		return len(got) == 1 && got[0].Count == 2 && w.PendingAlerts() == 0
	})
}

// sendingNow reports whether the oldest waiting report is with the gateway.
func sendingNow(w *DecoyWatcher) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.st.Queue) > 0 && w.st.Queue[0].inFlight
}
