package agent

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/alagbefranc/cyreva-desk/internal/protocol"
)

// TestIsolationOnRealNftables runs isolate and release with the real runner
// against the real nft, inside a new network namespace so the machine's own
// firewall is never touched. It needs root, nft and unshare, and is skipped
// without them. It proves the rules load; it does not send traffic.
func TestIsolationOnRealNftables(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, tool := range []string{"nft", "unshare"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("needs %s", tool)
		}
	}
	if err := exec.Command("unshare", "-n", "nft", "list", "tables").Run(); err != nil {
		t.Skipf("cannot use nft in a new network namespace: %v", err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	child := exec.Command("unshare", "-n", self)
	child.Env = append(os.Environ(), "CYREVA_TEST_HELPER=nft-namespace")
	out, err := child.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// nftNamespaceChild runs inside the new namespace; see TestMain.
func nftNamespaceChild() int {
	fail := func(format string, a ...any) int {
		fmt.Printf(format+"\n", a...)
		return 1
	}
	tables := func() string {
		out, _ := exec.Command("nft", "list", "ruleset").Output()
		return string(out)
	}
	ctx := context.Background()
	ex := &Executor{
		Enforce: true, GOOS: "linux", Runner: ExecRunner{},
		Resolver: &fakeResolver{},
		Gateway:  AllowList{Prefixes: mustPrefixes("198.51.100.9/32")},
	}
	// Somebody else's table must survive both isolate and release.
	if err := exec.Command("nft", "add table inet clinic_own; add chain inet clinic_own c; add rule inet clinic_own c counter").Run(); err != nil {
		return fail("setup: %v", err)
	}
	before := tables()

	release := protocol.Command{ID: "r", Action: ActionRelease}
	if got := ex.Execute(ctx, release); got.Status != protocol.ResultSucceeded {
		return fail("release when not isolated: %+v", got)
	}
	if tables() != before {
		return fail("release changed a ruleset it did not create:\n%s", tables())
	}

	isolate := protocol.Command{ID: "i", Action: ActionIsolate, Params: map[string]string{"allow": "203.0.113.7,10.20.0.0/16,2001:db8::5"}}
	if got := ex.Execute(ctx, isolate); got.Status != protocol.ResultSucceeded {
		return fail("isolate: %+v", got)
	}
	first := tables()
	for _, want := range []string{
		"table inet cyreva_isolation", "table inet clinic_own",
		"hook input priority filter; policy drop;", "hook output priority filter; policy drop;",
		"ip daddr { 10.20.0.0/16, 198.51.100.9, 203.0.113.7 } accept", "ip6 daddr 2001:db8::5 accept",
	} {
		if !strings.Contains(first, want) {
			return fail("after isolate, ruleset lacks %q:\n%s", want, first)
		}
	}

	// Idempotent: a second isolate leaves one table with the same rules.
	if got := ex.Execute(ctx, isolate); got.Status != protocol.ResultSucceeded {
		return fail("second isolate: %+v", got)
	}
	if tables() != first {
		return fail("second isolate changed the ruleset:\n%s", tables())
	}

	// A fresh executor, as after an agent restart, can release.
	again := &Executor{Enforce: true, GOOS: "linux", Runner: ExecRunner{}, Resolver: &fakeResolver{}}
	if got := again.Execute(ctx, release); got.Status != protocol.ResultSucceeded {
		return fail("release: %+v", got)
	}
	if tables() != before {
		return fail("after release the ruleset is not what it was before isolation:\n%s", tables())
	}
	return 0
}
