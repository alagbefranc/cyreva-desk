package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alagbefranc/cyreva-desk/agent"
)

// agentRun starts the real binary with the fixture's gateway and identity.
func (f *ticketFixture) agentRun(t *testing.T, args ...string) (string, bool) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, args...)
	cmd.Env = append(os.Environ(), "CYREVA_AGENT_RUN_MAIN=1")
	out, err := cmd.CombinedOutput()
	return string(out), err == nil
}

func decoyFiles(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var names []string
	for _, e := range entries {
		if !isMarker(e) {
			names = append(names, e.Name())
		}
	}
	return names
}

// isMarker reports whether a directory entry is the empty directory the
// agent makes in a decoy directory to know it again.
func isMarker(e os.DirEntry) bool {
	return e.IsDir() && strings.HasPrefix(e.Name(), ".cyreva-decoys-")
}

func markers(t *testing.T, dir string) int {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	n := 0
	for _, e := range entries {
		if isMarker(e) {
			n++
		}
	}
	return n
}

func TestObserveModePlacesDecoysAndNoDecoysTurnsThemOff(t *testing.T) {
	f := newTicketFixture(t)
	dir := agent.DefaultDecoyDir(f.identity)
	out, ok := f.agentRun(t, "-gateway", f.url, "-identity", f.identity, "-once", "-no-decoys")
	if !ok || len(decoyFiles(t, dir)) != 0 {
		t.Fatalf("-no-decoys placed %v:\n%s", decoyFiles(t, dir), out)
	}
	if _, err := os.Stat(agent.DecoyStatePath(f.identity)); err == nil {
		t.Fatal("-no-decoys wrote a decoy state file")
	}
	// A second -once run, so the gateway must not hold a minimum interval here.
	extra, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	out, ok = f.agentRun(t, "-gateway", f.url, "-identity", f.identity, "-once", "-decoy-dir", extra)
	if !ok || !strings.Contains(out, "OBSERVE MODE") {
		t.Fatalf("run failed:\n%s", out)
	}
	if got := decoyFiles(t, dir); len(got) != 3 {
		t.Fatalf("default directory holds %v, want the three decoys", got)
	}
	if got := decoyFiles(t, extra); len(got) != 3 {
		t.Fatalf("-decoy-dir holds %v, want the three decoys", got)
	}
	if markers(t, dir) != 1 || markers(t, extra) != 1 {
		t.Fatalf("want one marker directory beside the decoys in each directory, have %d and %d", markers(t, dir), markers(t, extra))
	}
	if strings.Contains(out, extra) || strings.Contains(out, dir) {
		t.Fatalf("the log names a decoy path:\n%s", out)
	}
	if got := f.store.Alerts(f.deviceID); len(got) != 0 {
		t.Fatalf("placing decoys raised %d alert(s)", len(got))
	}
}

func TestDecoysSubcommandRemovesAndAllowsAgain(t *testing.T) {
	f := newTicketFixture(t)
	dir := agent.DefaultDecoyDir(f.identity)
	run := func() string {
		t.Helper()
		out, ok := f.agentRun(t, "-gateway", f.url, "-identity", f.identity, "-once")
		if !ok {
			t.Fatalf("run failed:\n%s", out)
		}
		return out
	}
	run()
	// Someone wrote into one decoy: that file is no longer the agent's.
	changed := filepath.Join(dir, "Passwords.txt")
	if err := os.WriteFile(changed, []byte("notes"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, ok := f.agentRun(t, "decoys", "remove", "-identity", f.identity)
	if !ok || !strings.Contains(out, "2 decoy file(s) deleted") || !strings.Contains(out, "1 left in place") {
		t.Fatalf("decoys remove:\n%s", out)
	}
	if got := decoyFiles(t, dir); len(got) != 1 || got[0] != "Passwords.txt" || markers(t, dir) != 0 {
		t.Fatalf("after remove the directory holds %v and %d marker(s)", got, markers(t, dir))
	}
	// The removal is not an attack, and nothing is placed again.
	run()
	if got := f.store.Alerts(f.deviceID); len(got) != 0 {
		t.Fatalf("removing decoys raised %d alert(s)", len(got))
	}
	if got := decoyFiles(t, dir); len(got) != 1 {
		t.Fatalf("decoys were placed again after remove: %v", got)
	}
	if out, ok := f.agentRun(t, "decoys", "plant", "-identity", f.identity); !ok {
		t.Fatalf("decoys plant:\n%s", out)
	}
	run()
	if got := decoyFiles(t, dir); len(got) != 3 {
		t.Fatalf("after plant the directory holds %v", got)
	}
	if data, _ := os.ReadFile(changed); string(data) != "notes" {
		t.Fatal("the changed file was overwritten")
	}
	for _, bad := range [][]string{{"decoys"}, {"decoys", "wipe"}, {"decoys", "remove", "extra"}} {
		if out, ok := f.agentRun(t, bad...); ok || !strings.Contains(out, "usage:") {
			t.Fatalf("%v: %s", bad, out)
		}
	}
}

// -decoy-shared-dir is for a folder other computers can write to: what is
// done to the decoys there is recorded at medium, which isolates nobody.
// There used to be only -decoy-dir, and the README gave a shared folder as
// its example.
func TestDecoySharedDirReportsAtMedium(t *testing.T) {
	f := newTicketFixture(t)
	shared, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	run := func() string {
		t.Helper()
		out, ok := f.agentRun(t, "-gateway", f.url, "-identity", f.identity, "-once", "-decoy-shared-dir", shared)
		if !ok {
			t.Fatalf("run failed:\n%s", out)
		}
		return out
	}
	run()
	if got := decoyFiles(t, shared); len(got) != 3 {
		t.Fatalf("-decoy-shared-dir holds %v, want the three decoys", got)
	}
	for _, name := range []string{"Passwords.txt", "Patient_Export.csv"} {
		if err := os.WriteFile(filepath.Join(shared, name), []byte("ciphertext"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := run()
	got := f.store.Alerts(f.deviceID)
	if len(got) != 1 || got[0].Severity != "medium" || !strings.HasPrefix(got[0].Detail["decoy"], "shared:") {
		t.Fatalf("alerts %+v, want one at medium marked shared:\n%s", got, out)
	}
	// Both flags count towards the seven.
	args := []string{"-gateway", f.url, "-identity", f.identity, "-once"}
	for i := 0; i < 4; i++ {
		args = append(args, "-decoy-dir", t.TempDir(), "-decoy-shared-dir", t.TempDir())
	}
	if out, ok := f.agentRun(t, args...); ok || !strings.Contains(out, "at most 7 decoy directories") {
		t.Fatalf("eight directories over both flags: ok=%v\n%s", ok, out)
	}
}

// More -decoy-dir flags than allowed used to be logged and survived: the
// agent ran on with no decoys at all and exit status 0.
func TestTooManyDecoyDirsStopsTheAgent(t *testing.T) {
	f := newTicketFixture(t)
	args := []string{"-gateway", f.url, "-identity", f.identity, "-once"}
	for i := 0; i < agent.MaxDecoyDirs; i++ {
		args = append(args, "-decoy-dir", t.TempDir())
	}
	out, ok := f.agentRun(t, args...)
	if ok || !strings.Contains(out, "at most 7 decoy directories") || strings.Contains(out, "checked in") {
		t.Fatalf("eight -decoy-dir flags: ok=%v\n%s", ok, out)
	}
	if got := decoyFiles(t, agent.DefaultDecoyDir(f.identity)); len(got) != 0 {
		t.Fatalf("decoys were placed all the same: %v", got)
	}
}

// With no decoys the agent says so where it cannot be missed, and tells
// the platform at the check-in.
func TestAnAgentWithoutDecoysSaysSoAtCheckin(t *testing.T) {
	f := newTicketFixture(t)
	// The state path is taken by a directory: the state cannot be read.
	if err := os.Mkdir(agent.DecoyStatePath(f.identity), 0o700); err != nil {
		t.Fatal(err)
	}
	out, ok := f.agentRun(t, "-gateway", f.url, "-identity", f.identity, "-once")
	if !ok || !strings.Contains(out, "*** NO DECOYS") {
		t.Fatalf("ok=%v\n%s", ok, out)
	}
	facts := f.store.Facts(f.deviceID)
	if string(facts[agent.FactDecoyState]) != `"failed"` || string(facts[agent.FactDecoysWatched]) != "0" {
		t.Fatalf("facts %s %s", facts[agent.FactDecoyState], facts[agent.FactDecoysWatched])
	}
}
