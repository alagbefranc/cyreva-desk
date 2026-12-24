package agent

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func testTargets() IsolationTargets {
	return IsolationTargets{
		V4: []netip.Prefix{netip.MustParsePrefix("10.20.0.0/16"), netip.MustParsePrefix("203.0.113.7/32")},
		V6: []netip.Prefix{netip.MustParsePrefix("2001:db8::5/128")},
	}
}

func argvs(steps []Step) [][]string {
	var out [][]string
	for _, s := range steps {
		out = append(out, s.Argv)
	}
	return out
}

func TestRestartIsDelayedOnEveryPlatform(t *testing.T) {
	want := map[string][]string{
		"windows": {"shutdown", "/r", "/t", "60"},
		"linux":   {"shutdown", "-r", "+1"},
		"darwin":  {"shutdown", "-r", "+1"},
	}
	for goos, argv := range want {
		p, err := planRestart(goos)
		if err != nil || !reflect.DeepEqual(argvs(p.Steps), [][]string{argv}) {
			t.Errorf("%s: %v %v", goos, argvs(p.Steps), err)
		}
	}
	if _, err := planRestart("plan9"); err == nil {
		t.Error("restart planned for an unknown platform")
	}
}

func TestLockPlans(t *testing.T) {
	p, err := planLock("windows")
	if err != nil || !reflect.DeepEqual(argvs(p.Steps), [][]string{{"rundll32.exe", "user32.dll,LockWorkStation"}}) {
		t.Errorf("windows: %v %v", argvs(p.Steps), err)
	}
	// The result must not claim the user's session was locked.
	if !strings.Contains(p.Done, "cannot lock the user's session") {
		t.Errorf("windows lock result overstates what happened: %q", p.Done)
	}
	p, err = planLock("linux")
	if err != nil || !reflect.DeepEqual(argvs(p.Steps), [][]string{{"loginctl", "lock-sessions"}}) {
		t.Errorf("linux: %v %v", argvs(p.Steps), err)
	}
	if _, err := planLock("darwin"); err == nil {
		t.Error("macOS has no lock command from a service; it must be refused")
	}
}

const wantNftIsolate = `add table inet cyreva_isolation
delete table inet cyreva_isolation
add table inet cyreva_isolation
add chain inet cyreva_isolation input { type filter hook input priority 0; policy drop; }
add chain inet cyreva_isolation forward { type filter hook forward priority 0; policy drop; }
add chain inet cyreva_isolation output { type filter hook output priority 0; policy drop; }
add rule inet cyreva_isolation input iifname "lo" accept
add rule inet cyreva_isolation input ct state established,related accept
add rule inet cyreva_isolation input udp sport 67 udp dport 68 accept
add rule inet cyreva_isolation input udp sport 547 udp dport 546 accept
add rule inet cyreva_isolation input icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
add rule inet cyreva_isolation output oifname "lo" accept
add rule inet cyreva_isolation output udp dport { 53, 67, 547 } accept
add rule inet cyreva_isolation output tcp dport 53 accept
add rule inet cyreva_isolation output icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept
add rule inet cyreva_isolation input ip saddr { 10.20.0.0/16, 203.0.113.7 } accept
add rule inet cyreva_isolation output ip daddr { 10.20.0.0/16, 203.0.113.7 } accept
add rule inet cyreva_isolation input ip6 saddr { 2001:db8::5 } accept
add rule inet cyreva_isolation output ip6 daddr { 2001:db8::5 } accept
`

func TestIsolateOnLinuxIsOneNftTransactionInOneTable(t *testing.T) {
	p, err := planIsolate("linux", testTargets())
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Steps) != 1 || len(p.Steps[0].Argv) != 2 || p.Steps[0].Argv[0] != "nft" || p.Steps[0].Stdin != "" {
		t.Fatalf("steps: %+v", p.Steps)
	}
	if got := p.Steps[0].Argv[1]; got != wantNftIsolate {
		t.Fatalf("nft script:\n%s", got)
	}
	// With nothing allowed there must be no empty set, which nft rejects.
	if s := nftIsolationScript(IsolationTargets{}); strings.Contains(s, "addr") {
		t.Fatalf("address rule without addresses:\n%s", s)
	}
}

const wantPfIsolate = `pass quick on lo0 all
pass out quick proto { tcp, udp } from any to any port 53
pass out quick inet proto udp from any port 68 to any port 67
pass in quick inet proto udp from any port 67 to any port 68
pass out quick inet6 proto udp from any port 546 to any port 547
pass in quick inet6 proto udp from any port 547 to any port 546
pass quick inet6 proto icmp6 all icmp6-type { neighbrsol, neighbradv, routersol, routeradv }
pass out quick inet from any to { 10.20.0.0/16, 203.0.113.7 }
pass in quick inet from { 10.20.0.0/16, 203.0.113.7 } to any
pass out quick inet6 from any to { 2001:db8::5 }
pass in quick inet6 from { 2001:db8::5 } to any
block drop quick all
`

func TestIsolateOnMacLoadsAPfAnchorFromStdin(t *testing.T) {
	p, err := planIsolate("darwin", testTargets())
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"pfctl", "-a", "com.apple/cyreva_isolation", "-f", "-"}, {"pfctl", "-E"}, {"pfctl", "-F", "states"}}
	if !reflect.DeepEqual(argvs(p.Steps), want) {
		t.Fatalf("argv: %v", argvs(p.Steps))
	}
	if p.Steps[0].Stdin != wantPfIsolate {
		t.Fatalf("pf rules:\n%s", p.Steps[0].Stdin)
	}
	if s := pfIsolationRules(IsolationTargets{}); strings.Contains(s, "{  }") || !strings.HasSuffix(s, "block drop quick all\n") {
		t.Fatalf("rules without targets:\n%s", s)
	}
}

func TestIsolateOnWindowsBlocksTheComplementUnderOneRuleName(t *testing.T) {
	p, err := planIsolate("windows", testTargets())
	if err != nil {
		t.Fatal(err)
	}
	const (
		b4  = "0.0.0.0-10.19.255.255,10.21.0.0-126.255.255.255,128.0.0.0-203.0.113.6,203.0.113.8-255.255.255.255"
		b6  = "::,::2-2001:db8::4,2001:db8::6-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
		nd6 = "::,::2-2001:db8::4,2001:db8::6-fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff,fec0::-ff01:ffff:ffff:ffff:ffff:ffff:ffff:ffff,ff03::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
	)
	rule := func(dir, proto, ip string, extra ...string) []string {
		return append([]string{"netsh", "advfirewall", "firewall", "add", "rule", "name=CyrevaIsolationNew",
			"dir=" + dir, "action=block", "protocol=" + proto, "remoteip=" + ip}, extra...)
	}
	want := [][]string{
		{"netsh", "advfirewall", "firewall", "delete", "rule", "name=CyrevaIsolationNew"},
		rule("out", "TCP", b4, "remoteport=1-52,54-65535"),
		rule("out", "UDP", b4, "remoteport=1-52,54-66,68-546,548-65535"),
		rule("in", "TCP", b4),
		rule("in", "UDP", b4, "localport=1-67,69-545,547-65535"),
		rule("out", "TCP", b6, "remoteport=1-52,54-65535"),
		rule("out", "UDP", b6, "remoteport=1-52,54-66,68-546,548-65535"),
		rule("in", "TCP", b6),
		rule("in", "UDP", b6, "localport=1-67,69-545,547-65535"),
		rule("out", "icmpv4", b4),
		rule("out", "icmpv6", nd6),
		rule("in", "icmpv4", b4),
		rule("in", "icmpv6", nd6),
		// Only now do the old rules go and the new ones take their name.
		{"netsh", "advfirewall", "firewall", "delete", "rule", "name=CyrevaIsolation"},
		{"netsh", "advfirewall", "firewall", "set", "rule", "name=CyrevaIsolationNew", "new", "name=CyrevaIsolation"},
	}
	got := argvs(p.Steps)
	if len(got) != len(want) {
		t.Fatalf("%d steps, want %d", len(got), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(got[i], want[i]) {
			t.Errorf("step %d:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
	// Deleting rules that are not there yet must not stop the isolation.
	if p.Steps[0].Expect != anyExit {
		t.Error("the initial delete must tolerate a non-zero exit")
	}
	for n, s := range p.Steps[1:] {
		if n == len(p.Steps)-3 { // deleting the old rules: there may be none
			if s.Expect != anyExit {
				t.Error("deleting the old rules must tolerate a non-zero exit")
			}
			continue
		}
		if s.Expect != mustSucceed {
			t.Errorf("a failed add would go unnoticed: %q", s.Argv)
		}
	}
}

func TestReleaseRemovesOnlyWhatIsolateAdded(t *testing.T) {
	want := map[string][][]string{
		"linux":  {{"nft", "add table inet cyreva_isolation\ndelete table inet cyreva_isolation\n"}},
		"darwin": {{"pfctl", "-a", "com.apple/cyreva_isolation", "-F", "all"}},
		"windows": {
			{"netsh", "advfirewall", "firewall", "delete", "rule", "name=CyrevaIsolation"},
			{"netsh", "advfirewall", "firewall", "delete", "rule", "name=CyrevaIsolationNew"},
			{"netsh", "advfirewall", "firewall", "show", "rule", "name=CyrevaIsolation"},
			{"netsh", "advfirewall", "firewall", "show", "rule", "name=CyrevaIsolationNew"},
		},
	}
	for goos, argv := range want {
		rel, err := planRelease(goos)
		if err != nil || !reflect.DeepEqual(argvs(rel.Steps), argv) {
			t.Errorf("%s: %q %v", goos, argvs(rel.Steps), err)
		}
		// A failed isolation must never run a release: it would remove an
		// isolation that was already in place.
		iso, _ := planIsolate(goos, testTargets())
		if len(iso.Undo) != 0 {
			t.Errorf("%s: a failed isolation would run %+v", goos, iso.Undo)
		}
	}
	rel, _ := planRelease("windows")
	if rel.Steps[0].Expect != anyExit || rel.Steps[1].Expect != anyExit || rel.Steps[2].Expect != mustFail || rel.Steps[3].Expect != mustFail {
		t.Errorf("windows release must tolerate a missing rule and then check none is left: %+v", rel.Steps)
	}
	if _, err := planRelease("plan9"); err == nil {
		t.Error("release planned for an unknown platform")
	}
	if _, err := planIsolate("plan9", testTargets()); err == nil {
		t.Error("isolation planned for an unknown platform")
	}
}

// No plan may start a shell or an interpreter, on any platform.
func TestPlansOnlyRunKnownProgramsAndNeverAShell(t *testing.T) {
	known := map[string]bool{"shutdown": true, "rundll32.exe": true, "loginctl": true, "nft": true, "pfctl": true, "netsh": true}
	for _, goos := range []string{"windows", "linux", "darwin"} {
		var steps []Step
		for _, plan := range []func() (Plan, error){
			func() (Plan, error) { return planRestart(goos) },
			func() (Plan, error) { return planLock(goos) },
			func() (Plan, error) { return planIsolate(goos, testTargets()) },
			func() (Plan, error) { return planRelease(goos) },
		} {
			if p, err := plan(); err == nil {
				steps = append(append(steps, p.Steps...), p.Undo...)
			}
		}
		if len(steps) < 4 {
			t.Fatalf("%s: only %d steps planned", goos, len(steps))
		}
		for _, s := range steps {
			if !known[s.Argv[0]] {
				t.Errorf("%s runs %q", goos, s.Argv[0])
			}
		}
	}
}

func mustPrefixes(s ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range s {
		out = append(out, netip.MustParsePrefix(x))
	}
	return out
}
