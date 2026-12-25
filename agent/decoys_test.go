package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
	"github.com/alagbefranc/cyreva-desk/services/gateway"
)

// decoyFixture is the real gateway on an in-memory store, one enrolled
// device, and switches for what the gateway does with an alert.
type decoyFixture struct {
	t      *testing.T
	store  *gateway.MemoryStore
	srv    *httptest.Server
	id     *Identity
	idPath string
	client *Client

	mu sync.Mutex
	// busy is how many alert requests are still answered 503.
	busy int
	// limited is how many alert requests are still answered 429 with the
	// gateway's Retry-After of ten minutes.
	limited int
	// loseAnswers is how many alerts are recorded and then answered 500.
	loseAnswers int
	// alertRequests counts requests to /v1/alerts.
	alertRequests int
	// onAlert runs after the gateway accepted an alert.
	onAlert func()
	// beforeAlert runs when an alert request has arrived, before anything
	// is done with it.
	beforeAlert func()
	// sent holds every alert request as the agent sent it.
	sent []protocol.AlertRequest
	logs []string
}

func newDecoyFixture(t *testing.T) *decoyFixture {
	t.Helper()
	f := &decoyFixture{t: t, store: gateway.NewMemoryStore()}
	real := gateway.NewServer(f.store).Handler()
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/alerts" {
			real.ServeHTTP(w, r)
			return
		}
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		var req protocol.AlertRequest
		_ = json.Unmarshal(body, &req)
		f.mu.Lock()
		before := f.beforeAlert
		f.mu.Unlock()
		if before != nil {
			before()
		}
		f.mu.Lock()
		f.alertRequests++
		f.sent = append(f.sent, req)
		busy, lose, limited := f.busy > 0, false, false
		if busy {
			f.busy--
		} else if f.limited > 0 {
			f.limited--
			limited = true
		} else if f.loseAnswers > 0 {
			f.loseAnswers--
			lose = true
		}
		hook := f.onAlert
		f.mu.Unlock()
		switch {
		case busy:
			w.Header().Set("Retry-After", "5")
			http.Error(w, `{"error":"busy, try again"}`, http.StatusServiceUnavailable)
		case limited:
			w.Header().Set("Retry-After", "600")
			http.Error(w, `{"error":"too many alerts from this device"}`, http.StatusTooManyRequests)
		case lose:
			real.ServeHTTP(httptest.NewRecorder(), r)
			http.Error(w, "answer lost", http.StatusInternalServerError)
		default:
			rec := httptest.NewRecorder()
			real.ServeHTTP(rec, r)
			if rec.Code/100 == 2 && hook != nil {
				hook()
			}
			for k, v := range rec.Header() {
				w.Header()[k] = v
			}
			w.WriteHeader(rec.Code)
			_, _ = w.Write(rec.Body.Bytes())
		}
	}))
	t.Cleanup(f.srv.Close)
	f.client = NewClient(f.srv.URL)
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	token := f.store.IssueToken("clinic-a", time.Hour, time.Now())
	if err := f.client.Enrol(context.Background(), id, token, "front-desk-1", "linux"); err != nil {
		t.Fatal(err)
	}
	f.id, f.idPath = id, filepath.Join(t.TempDir(), "state", "id.json")
	if err := id.Save(f.idPath); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *decoyFixture) logf(format string, args ...any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.logs = append(f.logs, fmt.Sprintf(format, args...))
}

func (f *decoyFixture) requests() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.alertRequests
}

func (f *decoyFixture) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// watcher loads the decoy state from disk, as a start of the agent does.
func (f *decoyFixture) watcher(extraDirs ...string) *DecoyWatcher {
	f.t.Helper()
	w, err := LoadDecoys(f.idPath, extraDirs, f.client, f.id, f.logf)
	if err != nil {
		f.t.Fatal(err)
	}
	return w
}

// reports returns the alert requests the agent has sent so far.
func (f *decoyFixture) reports() []protocol.AlertRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]protocol.AlertRequest(nil), f.sent...)
}

func (f *decoyFixture) alerts() []gateway.StoredAlert { return f.store.Alerts(f.id.DeviceID) }

// stateOnDisk reads the decoy state file.
func (f *decoyFixture) stateOnDisk() decoyState {
	f.t.Helper()
	data, err := os.ReadFile(DecoyStatePath(f.idPath))
	if err != nil {
		f.t.Fatal(err)
	}
	var st decoyState
	if err := json.Unmarshal(data, &st); err != nil {
		f.t.Fatal(err)
	}
	return st
}

func mustRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

var bg = context.Background()

// realTempDir is a temporary directory by its real path: a -decoy-dir that
// is reached through a symbolic link is refused, and on some systems the
// temporary directory is.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestDecoysArePlantedOnceAndPlantingAgainChangesNothing(t *testing.T) {
	f := newDecoyFixture(t)
	shared := realTempDir(t)
	w := f.watcher(shared, shared) // a directory given twice counts once
	w.Start()
	def := DefaultDecoyDir(f.idPath)
	type placed struct {
		body string
		mod  time.Time
	}
	before := map[string]placed{}
	for _, dir := range []string{def, shared} {
		for _, name := range []string{"Patient_Export.csv", "Passwords.txt", "Insurance_Claims_Backup.csv"} {
			path := filepath.Join(dir, name)
			body := mustRead(t, path)
			if !strings.HasPrefix(body, decoyNotice+"\n") || len(body) > 1024 {
				t.Errorf("%s: unexpected content (%d bytes)", name, len(body))
			}
			fi, _ := os.Stat(path)
			before[path] = placed{body, fi.ModTime()}
		}
	}
	if got := len(w.Watched()); got != 6 {
		t.Fatalf("%d decoys watched, want 6", got)
	}
	// Each decoy is generated on this machine: no two are the same.
	seen := map[string]bool{}
	for _, p := range before {
		if seen[p.body] {
			t.Error("two decoys have the same content")
		}
		seen[p.body] = true
	}
	st := f.stateOnDisk()
	if len(st.Decoys) != 6 || st.DeviceID != f.id.DeviceID {
		t.Fatalf("state file: %+v", st)
	}
	for _, r := range st.Decoys {
		if r.State != decoyPlanted || len(r.SHA256) != 64 || r.Size != int64(len(before[r.Path].body)) {
			t.Errorf("record %+v", r)
		}
	}
	if info, _ := os.Stat(DecoyStatePath(f.idPath)); info.Mode().Perm() != 0o600 {
		t.Errorf("state file mode %o", info.Mode().Perm())
	}

	// A second start, and looks before and after it, change no file and
	// report nothing.
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("first look found %d touches", n)
	}
	time.Sleep(20 * time.Millisecond)
	w2 := f.watcher(shared)
	w2.Start()
	if n := w2.Poll(bg); n != 0 || w2.Flush(bg) {
		t.Fatalf("look after a restart found %d touches", n)
	}
	for path, p := range before {
		fi, err := os.Stat(path)
		if err != nil || mustRead(t, path) != p.body || !fi.ModTime().Equal(p.mod) {
			t.Errorf("%s was rewritten by the second start", path)
		}
	}
	if len(f.alerts()) != 0 || f.requests() != 0 || len(w2.Watched()) != 6 {
		t.Fatalf("planting raised %d alert(s) in %d request(s)", len(f.alerts()), f.requests())
	}
}

func TestAFileTheAgentDidNotCreateIsNeverOverwrittenWatchedOrRemoved(t *testing.T) {
	f := newDecoyFixture(t)
	shared := realTempDir(t)
	mine := filepath.Join(shared, "Passwords.txt")
	mustWrite(t, mine, "the practice manager's own file\n")
	w := f.watcher(shared)
	w.Start()
	if got := mustRead(t, mine); got != "the practice manager's own file\n" {
		t.Fatalf("existing file was overwritten: %q", got)
	}
	for _, p := range w.Watched() {
		if p == mine {
			t.Fatal("a file the agent did not create is watched")
		}
	}
	if len(w.Watched()) != 5 {
		t.Fatalf("%d watched, want the 5 the agent created", len(w.Watched()))
	}
	// Its owner changing it is nobody's business.
	mustWrite(t, mine, "changed by its owner\n")
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("a change to a foreign file was taken as %d touch(es)", n)
	}
	// A restart does not adopt it either.
	w = f.watcher(shared)
	w.Start()
	if got := mustRead(t, mine); got != "changed by its owner\n" {
		t.Fatalf("existing file was overwritten at restart: %q", got)
	}
	removed, left, _, err := RemoveDecoys(f.idPath)
	if err != nil || removed != 5 || left != 0 {
		t.Fatalf("remove: %d removed, %d left, %v", removed, left, err)
	}
	if got := mustRead(t, mine); got != "changed by its owner\n" {
		t.Fatalf("remove touched the foreign file: %q", got)
	}
	if len(f.alerts()) != 0 {
		t.Fatal("an alert was raised")
	}
}

func TestEachKindOfTouchIsDetected(t *testing.T) {
	cases := []struct {
		name     string
		touch    func(t *testing.T, path string)
		op       string
		severity string
		// stillWatched: the decoy is intact and stays watched.
		stillWatched bool
	}{
		{"modified", func(t *testing.T, p string) {
			fh, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			fh.WriteString("x")
			fh.Close()
		}, protocol.AlertOpWrite, protocol.SeverityHigh, false},
		{"encrypted in place keeping size and time", func(t *testing.T, p string) {
			fi, _ := os.Stat(p)
			mustWrite(t, p, strings.Repeat("\x00", int(fi.Size())))
			if err := os.Chtimes(p, fi.ModTime(), fi.ModTime()); err != nil {
				t.Fatal(err)
			}
		}, protocol.AlertOpWrite, protocol.SeverityHigh, false},
		{"deleted", func(t *testing.T, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		}, protocol.AlertOpDelete, protocol.SeverityHigh, false},
		{"renamed", func(t *testing.T, p string) {
			if err := os.Rename(p, p+".locked"); err != nil {
				t.Fatal(err)
			}
		}, protocol.AlertOpRename, protocol.SeverityHigh, false},
		{"renamed and encrypted", func(t *testing.T, p string) {
			if err := os.Rename(p, p+".locked"); err != nil {
				t.Fatal(err)
			}
			mustWrite(t, p+".locked", "ciphertext")
		}, protocol.AlertOpDelete, protocol.SeverityHigh, false},
		{"replaced by another file", func(t *testing.T, p string) {
			other := filepath.Join(filepath.Dir(p), "other.tmp")
			mustWrite(t, other, "a ransom note")
			if err := os.Rename(other, p); err != nil {
				t.Fatal(err)
			}
		}, protocol.AlertOpWrite, protocol.SeverityHigh, false},
		{"replaced by a directory", func(t *testing.T, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(p, 0o755); err != nil {
				t.Fatal(err)
			}
		}, protocol.AlertOpOther, protocol.SeverityHigh, false},
		{"replaced by a link to another file", func(t *testing.T, p string) {
			target := filepath.Join(t.TempDir(), "elsewhere")
			mustWrite(t, target, "not a decoy")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, p); err != nil {
				t.Skip("no symbolic links here")
			}
		}, protocol.AlertOpOther, protocol.SeverityHigh, false},
		{"only its modification time moved", func(t *testing.T, p string) {
			when := time.Now().Add(-48 * time.Hour)
			if err := os.Chtimes(p, when, when); err != nil {
				t.Fatal(err)
			}
		}, protocol.AlertOpMetadata, protocol.SeverityLow, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newDecoyFixture(t)
			w := f.watcher()
			w.Start()
			path := filepath.Join(DefaultDecoyDir(f.idPath), "Passwords.txt")
			tc.touch(t, path)
			if n := w.Poll(bg); n != 1 {
				t.Fatalf("look found %d touches, want 1", n)
			}
			if !w.Flush(bg) {
				t.Fatalf("alert not accepted: %v", f.logs)
			}
			got := f.alerts()
			if len(got) != 1 {
				t.Fatalf("%d alerts, want 1", len(got))
			}
			a := got[0]
			want := map[string]string{"decoy": "passwords", "operation": tc.op, "path": path}
			if a.Kind != protocol.AlertDecoyTouched || a.Severity != tc.severity || a.Count != 1 ||
				fmt.Sprint(a.Detail) != fmt.Sprint(want) || !strings.HasPrefix(a.DedupKey, "decoy:") {
				t.Fatalf("alert %+v, want severity %s and detail %v", a, tc.severity, want)
			}
			// It is reported once, not at every look, also after a restart.
			for _, again := range []*DecoyWatcher{w, f.watcher()} {
				if n := again.Poll(bg); n != 0 || again.Flush(bg) {
					t.Fatalf("the same touch was found again (%d)", n)
				}
			}
			if f.requests() != 1 {
				t.Fatalf("%d alert requests, want 1", f.requests())
			}
			watched := false
			for _, p := range w.Watched() {
				watched = watched || p == path
			}
			if watched != tc.stillWatched || len(w.Watched()) != map[bool]int{true: 3, false: 2}[tc.stillWatched] {
				t.Fatalf("watched after the touch: %v", w.Watched())
			}
			// The agent's log names the decoy and never its path.
			for _, line := range f.logs {
				if strings.Contains(line, path) || strings.Contains(line, filepath.Dir(path)) {
					t.Errorf("log line holds a path: %s", line)
				}
			}
		})
	}
}

func TestSeveralDecoysInOneLookAreCriticalAndOneIncidentIsOneAlert(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	dir := DefaultDecoyDir(f.idPath)
	mustWrite(t, filepath.Join(dir, "Passwords.txt"), "ciphertext")
	if err := os.Remove(filepath.Join(dir, "Patient_Export.csv")); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 2 || !w.Flush(bg) {
		t.Fatalf("look found %d touches: %v", n, f.logs)
	}
	got := f.alerts()
	if len(got) != 1 || got[0].Severity != protocol.SeverityCritical || got[0].Count != 1 {
		t.Fatalf("alerts %+v, want one at critical", got)
	}
	// The third decoy goes a moment later: the same incident, so the same
	// key, and the platform counts it on the same alert.
	mustWrite(t, filepath.Join(dir, "Insurance_Claims_Backup.csv"), "ciphertext")
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) {
		t.Fatalf("look found %d touches", n)
	}
	got = f.alerts()
	if len(got) != 1 || got[0].Count != 2 || got[0].Severity != protocol.SeverityCritical {
		t.Fatalf("alerts %+v, want the one alert counted twice", got)
	}
	// After the incident window a new touch is a new incident.
	w = f.watcher()
	w.Start() // nothing is placed over the changed files
	if len(w.Watched()) != 1 {
		t.Fatalf("watched %v, want only the decoy whose path was free", w.Watched())
	}
	key := w.st.Incident.Key
	w.Now = func() time.Time { return time.Now().Add(decoyIncidentWindow + time.Minute) }
	if err := os.Remove(filepath.Join(dir, "Patient_Export.csv")); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 || w.st.Incident.Key == key {
		t.Fatalf("touches %d, key reused: %v", n, w.st.Incident.Key == key)
	}
}

func TestTheAgentsOwnActionsRaiseNoAlert(t *testing.T) {
	f := newDecoyFixture(t)
	shared := realTempDir(t)
	w := f.watcher(shared)
	w.Start()
	quiet := func(what string) {
		t.Helper()
		if n := w.Poll(bg); n != 0 || w.Flush(bg) || w.PendingAlerts() != 0 || len(f.alerts()) != 0 || f.requests() != 0 {
			t.Fatalf("%s raised an alert: %d touches, logs %v", what, n, f.logs)
		}
	}
	quiet("planting")

	// The executor isolating and releasing this device, for real as far as
	// the agent can tell.
	ex, run, _ := testExecutor("linux", true)
	inbox := NewInbox()
	loop := &Loop{Client: f.client, Identity: f.id, Inbox: inbox, InboxPath: InboxPath(f.idPath), Executor: ex, Decoys: w}
	inbox.Receive(nil, []protocol.Command{
		{ID: "c-isolate", Action: ActionIsolate, Params: map[string]string{"allow": "ehr.example.ca"}},
		{ID: "c-release", Action: ActionRelease},
	})
	loop.RunQueued(bg)
	if len(run.calls) == 0 {
		t.Fatal("the executor ran nothing")
	}
	quiet("isolating and releasing")

	// "decoys remove" while the agent runs: every file goes, nothing is reported.
	removed, left, _, err := RemoveDecoys(f.idPath)
	if err != nil || removed != 6 || left != 0 {
		t.Fatalf("remove: %d removed, %d left, %v", removed, left, err)
	}
	quiet("removing")
	if len(w.Watched()) != 0 || len(f.stateOnDisk().Decoys) != 0 {
		t.Fatal("removed decoys are still on record")
	}
	if _, err := os.Stat(DefaultDecoyDir(f.idPath)); err == nil {
		t.Error("the directory the agent made was left behind")
	}
	if _, err := os.Stat(shared); err != nil {
		t.Error("a directory the agent did not make was removed")
	}
	// Removed stays removed, over looks and restarts, until "decoys plant".
	quiet("a look after removal")
	w = f.watcher(shared)
	w.Start()
	quiet("a restart after removal")
	if entries, _ := os.ReadDir(shared); len(entries) != 0 {
		t.Fatalf("decoys were placed again after removal: %v", entries)
	}
	if err := PlantDecoys(f.idPath); err != nil {
		t.Fatal(err)
	}
	quiet("placing again")
	if len(w.Watched()) != 6 {
		t.Fatalf("%d watched after \"decoys plant\", want 6", len(w.Watched()))
	}
	quiet("a look after placing again")
}

func TestRemoveLeavesADecoySomethingElseHasChanged(t *testing.T) {
	f := newDecoyFixture(t)
	f.watcher().Start()
	changed := filepath.Join(DefaultDecoyDir(f.idPath), "Passwords.txt")
	mustWrite(t, changed, "someone typed real notes into the decoy")
	removed, left, _, err := RemoveDecoys(f.idPath)
	if err != nil || removed != 2 || left != 1 {
		t.Fatalf("remove: %d removed, %d left, %v", removed, left, err)
	}
	if got := mustRead(t, changed); got != "someone typed real notes into the decoy" {
		t.Fatalf("a changed file was deleted or rewritten: %q", got)
	}
}

func TestAQueuedReportSurvivesARestartAndIsRetriedAfter503(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	f.set(func() { f.busy = 2 })
	if err := os.Remove(filepath.Join(DefaultDecoyDir(f.idPath), "Passwords.txt")); err != nil {
		t.Fatal(err)
	}
	if n := w.Poll(bg); n != 1 {
		t.Fatalf("%d touches", n)
	}
	// It is on disk before anything is sent.
	if st := f.stateOnDisk(); len(st.Queue) != 1 || st.Queue[0].Attempts != 0 {
		t.Fatalf("queue on disk before sending: %+v", st.Queue)
	}
	if w.Flush(bg) || len(f.alerts()) != 0 || f.requests() != 1 {
		t.Fatalf("a 503 was taken as accepted (%d requests)", f.requests())
	}
	// The gateway said to wait 5 seconds: no second request before that.
	if wait := time.Until(w.notBefore); wait < 4*time.Second || wait > 6*time.Second {
		t.Fatalf("waiting %s after a 503 with Retry-After 5", wait)
	}
	if w.Flush(bg) || f.requests() != 1 {
		t.Fatal("retried without waiting")
	}
	st := f.stateOnDisk()
	if len(st.Queue) != 1 || st.Queue[0].Attempts != 1 || st.Queue[0].Severity != protocol.SeverityHigh {
		t.Fatalf("queue on disk after a 503: %+v", st.Queue)
	}

	// The agent stops and starts again: the report is still there, the
	// touch is not found a second time, and it is sent again.
	w = f.watcher()
	w.Start()
	if w.PendingAlerts() != 1 || w.Poll(bg) != 0 || w.PendingAlerts() != 1 {
		t.Fatalf("after a restart %d report(s) wait", w.PendingAlerts())
	}
	if w.Flush(bg) || f.requests() != 2 || f.stateOnDisk().Queue[0].Attempts != 2 {
		t.Fatalf("second 503: %d requests", f.requests())
	}
	later := time.Now().Add(time.Minute)
	w.Now = func() time.Time { return later }
	if !w.Flush(bg) {
		t.Fatalf("not accepted once the gateway had room: %v", f.logs)
	}
	got := f.alerts()
	if len(got) != 1 || got[0].Count != 1 || f.requests() != 3 {
		t.Fatalf("alerts %+v after %d requests, want exactly one, reported once", got, f.requests())
	}
	if w.PendingAlerts() != 0 || len(f.stateOnDisk().Queue) != 0 {
		t.Fatal("an accepted report is still queued")
	}
	if w.Flush(bg) || f.requests() != 3 {
		t.Fatal("an accepted report was sent again")
	}
}

func TestAnUnreachableGatewayIsRetriedWithGrowingPauses(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	live := w.Client
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	w.Client = NewClient(dead.URL)
	now := time.Now()
	w.Now = func() time.Time { return now }
	mustWrite(t, filepath.Join(DefaultDecoyDir(f.idPath), "Passwords.txt"), "ciphertext")
	w.Poll(bg)
	for attempt, want := range []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second} {
		if w.Flush(bg) {
			t.Fatal("accepted by a gateway that is not there")
		}
		if got := w.notBefore.Sub(now); got != want {
			t.Fatalf("pause after attempt %d is %s, want %s", attempt+1, got, want)
		}
		now = now.Add(want - time.Millisecond)
		if w.Flush(bg) || w.st.Queue[0].Attempts != attempt+1 {
			t.Fatalf("attempt %d: tried again before the pause was over", attempt+1)
		}
		now = now.Add(time.Millisecond)
	}
	w.st.Queue[0].Attempts = 40
	w.Flush(bg)
	// A report at high is the one an isolation hangs on: it never waits long.
	if got := w.notBefore.Sub(now); got != alertUrgentRetryMax {
		t.Fatalf("pause after many attempts is %s, want %s", got, alertUrgentRetryMax)
	}
	now = now.Add(alertUrgentRetryMax)
	w.Client = live
	if !w.Flush(bg) || len(f.alerts()) != 1 {
		t.Fatalf("not delivered once the gateway was back: %v", f.logs)
	}
}

func TestALostAnswerDoesNotMakeASecondAlert(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	f.set(func() { f.loseAnswers = 1 })
	mustWrite(t, filepath.Join(DefaultDecoyDir(f.idPath), "Passwords.txt"), "ciphertext")
	w.Poll(bg)
	if w.Flush(bg) || len(f.alerts()) != 1 || w.PendingAlerts() != 1 {
		t.Fatalf("the gateway recorded %d alert(s); %d wait", len(f.alerts()), w.PendingAlerts())
	}
	// Also across a restart: the key is in the file.
	w = f.watcher()
	w.Start()
	if !w.Flush(bg) {
		t.Fatalf("not accepted: %v", f.logs)
	}
	got := f.alerts()
	if len(got) != 1 || got[0].Count != 2 {
		t.Fatalf("alerts %+v, want the one alert, counted twice", got)
	}
}

func TestAnAlertTheGatewayRefusesIsDroppedNotRetriedForever(t *testing.T) {
	f := newDecoyFixture(t)
	w := f.watcher()
	w.Start()
	w.st.Queue = []QueuedAlert{
		{Kind: "decoy.unknown", Severity: protocol.SeverityHigh, DedupKey: "decoy:a"},
		{Kind: protocol.AlertDecoyTouched, Severity: protocol.SeverityHigh, DedupKey: "decoy:b"},
	}
	if !w.Flush(bg) || w.PendingAlerts() != 0 {
		t.Fatalf("%d wait", w.PendingAlerts())
	}
	if got := f.alerts(); len(got) != 1 || got[0].DedupKey != "decoy:b" || f.requests() != 1 {
		t.Fatalf("alerts %+v in %d requests", got, f.requests())
	}
}

// A corrupt state file used to leave the device with files nobody watched,
// for good. The default directory is the agent's alone, so what is in it and
// is exactly what the agent writes is watched again; a directory staff can
// write to gets no such trust.
func TestACorruptStateFileBringsBackTheDefaultDecoysAndLeavesOthersAlone(t *testing.T) {
	f := newDecoyFixture(t)
	shared := realTempDir(t)
	f.watcher(shared).Start()
	path := filepath.Join(DefaultDecoyDir(f.idPath), "Passwords.txt")
	body := mustRead(t, path)
	sharedBody := mustRead(t, filepath.Join(shared, "Passwords.txt"))
	// One of the default decoys has had something typed under its notice:
	// it is not what the agent writes any more.
	edited := filepath.Join(DefaultDecoyDir(f.idPath), "Patient_Export.csv")
	mustWrite(t, edited, mustRead(t, edited)+"a note\n")
	mustWrite(t, DecoyStatePath(f.idPath), "{not json")
	w, err := LoadDecoys(f.idPath, []string{shared}, f.client, f.id, f.logf)
	if w == nil || err == nil {
		t.Fatalf("watcher %v, error %v", w, err)
	}
	w.Start()
	if mustRead(t, path) != body || mustRead(t, filepath.Join(shared, "Passwords.txt")) != sharedBody {
		t.Fatal("files placed under the lost state were rewritten")
	}
	watched := w.Watched()
	if len(watched) != 2 {
		t.Fatalf("watched %v, want the two intact decoys of the default directory", watched)
	}
	for _, p := range watched {
		if filepath.Dir(p) != DefaultDecoyDir(f.idPath) || p == edited {
			t.Fatalf("%s was taken back", p)
		}
	}
	if n := w.Poll(bg); n != 0 {
		t.Fatalf("taking decoys back raised %d touch(es)", n)
	}
	// And they work: a touch is reported, which it was not before.
	mustWrite(t, path, "ciphertext")
	if n := w.Poll(bg); n != 1 || !w.Flush(bg) || len(f.alerts()) != 1 || f.alerts()[0].Severity != protocol.SeverityHigh {
		t.Fatalf("touch of a decoy taken back: %d touch(es), alerts %+v", n, f.alerts())
	}
}

// platform plays the platform's part: when the gateway accepts an alert it
// queues an isolate command for the device, as the responder would.
func (f *decoyFixture) platform(commandID string) {
	f.set(func() {
		f.onAlert = func() {
			f.store.QueueCommand(f.id.DeviceID, protocol.Command{
				ID: commandID, Action: ActionIsolate, Params: map[string]string{"allow": "ehr.example.ca"},
			})
		}
	})
}

func TestAfterAnAlertTheAgentChecksInPromptlyAndOnlyTheCommandIsolates(t *testing.T) {
	f := newDecoyFixture(t)
	const commandID = "11111111-1111-4111-8111-111111111111"
	ex, run, _ := testExecutor("linux", true)
	var ran atomic.Int32
	run.hook = func([]string) { ran.Add(1) }
	w := f.watcher()
	loop := &Loop{
		Client: f.client, Identity: f.id, Inbox: NewInbox(), InboxPath: InboxPath(f.idPath),
		Executor: ex, Logf: f.logf, Decoys: w,
	}
	// A check-in every hour: only the prompt check-in can bring the command.
	schedule := Schedule{
		Interval: time.Hour, DecoyInterval: 20 * time.Millisecond, ResultDelay: 100 * time.Millisecond,
		AlertCheckinDelay: 300 * time.Millisecond, MinCheckinGap: 100 * time.Millisecond, PromptWindow: 2 * time.Second,
	}
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { defer close(done); loop.Run(ctx, schedule) }()
	defer func() { cancel(); <-done }()

	path := filepath.Join(DefaultDecoyDir(f.idPath), "Passwords.txt")
	waitFor(t, "the first check-in and the decoys", func() bool {
		d, _ := f.store.Device(bg, f.id.DeviceID)
		_, err := os.Stat(path)
		return !d.LastSeen.IsZero() && err == nil
	})
	time.Sleep(100 * time.Millisecond)

	// No platform yet: the alert is reported, and the agent does nothing
	// to this machine by its own decision.
	mustWrite(t, path, "ciphertext")
	waitFor(t, "the alert", func() bool { return len(f.alerts()) == 1 })
	time.Sleep(600 * time.Millisecond) // past the prompt check-in
	if n := ran.Load(); n != 0 {
		t.Fatalf("the agent ran %d program(s) after its own alert, with no command", n)
	}

	// With a platform that answers: the command comes back within the
	// prompt delay, not an hour later.
	f.platform(commandID)
	mustWrite(t, filepath.Join(DefaultDecoyDir(f.idPath), "Patient_Export.csv"), "ciphertext")
	start := time.Now()
	waitFor(t, "the isolate result", func() bool {
		res, ok := f.store.Result(f.id.DeviceID, commandID)
		return ok && res.Status == protocol.ResultSucceeded
	})
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("isolate result after %s", took)
	}
	if ran.Load() == 0 {
		t.Fatal("the isolate command ran nothing")
	}
	if got := f.alerts(); len(got) != 1 || got[0].Count != 2 {
		t.Fatalf("alerts %+v, want one alert counted twice", got)
	}
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestRunOnceFindsWhatHappenedWhileTheAgentWasNotRunning(t *testing.T) {
	f := newDecoyFixture(t)
	const commandID = "22222222-2222-4222-8222-222222222222"
	f.platform(commandID)
	schedule := Schedule{AlertCheckinDelay: 10 * time.Millisecond}
	run := func() *Loop {
		inbox, err := LoadInbox(InboxPath(f.idPath), f.id.DeviceID)
		if err != nil {
			t.Fatal(err)
		}
		ex, _, _ := testExecutor("linux", false) // observe mode
		loop := &Loop{
			Client: f.client, Identity: f.id, Inbox: inbox, InboxPath: InboxPath(f.idPath),
			Executor: ex, Logf: f.logf, Decoys: f.watcher(),
		}
		if err := loop.RunOnce(bg, schedule); err != nil {
			t.Fatal(err)
		}
		return loop
	}
	run() // observe mode: decoys are placed all the same
	path := filepath.Join(DefaultDecoyDir(f.idPath), "Insurance_Claims_Backup.csv")
	if _, err := os.Stat(path); err != nil {
		t.Fatal("no decoys in observe mode")
	}
	if len(f.alerts()) != 0 {
		t.Fatal("alert at first run")
	}
	if err := os.Rename(path, path+".enc"); err != nil {
		t.Fatal(err)
	}
	loop := run()
	got := f.alerts()
	if len(got) != 1 || got[0].Detail["operation"] != protocol.AlertOpRename {
		t.Fatalf("alerts %+v", got)
	}
	// The command came back in the same run and was simulated, not carried out.
	if loop.Inbox.PendingResults() != 1 {
		t.Fatalf("%d result(s) wait, want the isolate's", loop.Inbox.PendingResults())
	}
	run()
	if res, ok := f.store.Result(f.id.DeviceID, commandID); !ok || res.Status != protocol.ResultSimulated {
		t.Fatalf("result %+v %v", res, ok)
	}
	if len(f.alerts()) != 1 {
		t.Fatal("the touch was reported again at the next run")
	}
}
