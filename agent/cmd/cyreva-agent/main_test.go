package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// With CYREVA_AGENT_RUN_MAIN set, the test binary is the agent itself.
func TestMain(m *testing.M) {
	if os.Getenv("CYREVA_AGENT_RUN_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// runAgent starts the agent with a fresh identity and no enrolment token,
// so it stops right after announcing its mode.
func runAgent(t *testing.T, args ...string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	args = append([]string{"-identity", filepath.Join(t.TempDir(), "id.json"), "-once"}, args...)
	cmd := exec.Command(self, args...)
	cmd.Env = append(os.Environ(), "CYREVA_AGENT_RUN_MAIN=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "not enrolled") {
		t.Fatalf("agent did not stop at enrolment: %v\n%s", err, out)
	}
	return string(out)
}

func TestModeIsAnnouncedAtStartAndObserveIsTheDefault(t *testing.T) {
	out := runAgent(t)
	if !strings.Contains(out, "*** OBSERVE MODE") || !strings.Contains(out, "NOTHING is changed") || strings.Contains(out, "ENFORCE MODE") {
		t.Fatalf("default mode not announced as observe:\n%s", out)
	}
	out = runAgent(t, "-enforce")
	if !strings.Contains(out, "*** ENFORCE MODE") || !strings.Contains(out, "WILL be carried out") || strings.Contains(out, "OBSERVE MODE") {
		t.Fatalf("-enforce not announced:\n%s", out)
	}
}

func TestUnusableGatewayURLIsRefusedAtStart(t *testing.T) {
	self, _ := os.Executable()
	cmd := exec.Command(self, "-gateway", "not a url", "-identity", filepath.Join(t.TempDir(), "id.json"), "-once")
	cmd.Env = append(os.Environ(), "CYREVA_AGENT_RUN_MAIN=1")
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "-gateway") || strings.Contains(string(out), "MODE") {
		t.Fatalf("%v\n%s", err, out)
	}
}
