package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// The closed list of actions this agent version can carry out. Anything
// else, including device.wipe and device.patch, is refused.
const (
	ActionRestart = "device.restart"
	ActionLock    = "device.lock"
	ActionIsolate = "device.isolate"
	ActionRelease = "device.release"
)

// Names of what device.isolate creates. device.release removes exactly
// these, so they must never change between agent versions without a
// migration: a device isolated by an old version must stay releasable.
const (
	nftTable        = "cyreva_isolation"
	pfAnchor        = "com.apple/cyreva_isolation"
	windowsRuleName = "CyrevaIsolation"
	// windowsStagingRuleName holds a new rule set until it is complete.
	windowsStagingRuleName = "CyrevaIsolationNew"
)

// What a step's exit status must be for the plan to go on.
const (
	mustSucceed = iota
	anyExit     // e.g. deleting rules that may not exist
	mustFail    // e.g. "show rule" after a delete: finding one is the failure
)

// Step is one program to run. Argv is passed to the operating system as an
// argument vector; nothing is ever interpreted by a shell.
type Step struct {
	Argv   []string
	Stdin  string // fed to the program's standard input, if not empty
	Expect int    // mustSucceed, anyExit or mustFail
}

// Plan is what an action does on one platform.
type Plan struct {
	Steps []Step
	// Undo runs if a step fails, so a failed action leaves nothing behind.
	Undo []Step
	// Done is the result detail reported when every step worked.
	Done string
}

// errNotOnPlatform marks an action this agent cannot do on this platform.
var errNotOnPlatform = errors.New("not supported on this platform")

// planRestart schedules a restart about a minute ahead, so the agent can
// report the result at its next check-in before the machine goes down.
func planRestart(goos string) (Plan, error) {
	done := "restart scheduled in 60 seconds"
	switch goos {
	case "windows":
		return Plan{Steps: []Step{{Argv: []string{"shutdown", "/r", "/t", "60"}}}, Done: done}, nil
	case "linux", "darwin":
		return Plan{Steps: []Step{{Argv: []string{"shutdown", "-r", "+1"}}}, Done: done}, nil
	}
	return Plan{}, errNotOnPlatform
}

// planLock locks the interactive session.
func planLock(goos string) (Plan, error) {
	switch goos {
	case "windows":
		// LockWorkStation only locks the session the caller runs in. An
		// agent installed as a service runs in session 0 and cannot lock
		// the user's session this way; that needs the user-session helper,
		// which is not built. The result detail says so.
		return Plan{
			Steps: []Step{{Argv: []string{"rundll32.exe", "user32.dll,LockWorkStation"}}},
			Done:  "lock requested for the agent's own session only; a service cannot lock the user's session",
		}, nil
	case "linux":
		return Plan{
			Steps: []Step{{Argv: []string{"loginctl", "lock-sessions"}}},
			Done:  "lock requested for all sessions",
		}, nil
	}
	// macOS has no supported command that locks the screen from a system
	// service; putting the display to sleep only locks if the user set it to.
	return Plan{}, errNotOnPlatform
}

// planIsolate blocks all traffic in both directions except loopback, DHCP,
// DNS and the networks in t (the gateway and the clinic's allow-list).
// Running it again replaces the previous isolation.
func planIsolate(goos string, t IsolationTargets) (Plan, error) {
	done := fmt.Sprintf("isolated; %d allowed network(s) besides loopback, DHCP and DNS", t.Count())
	// No Undo on any platform: a failed isolation must never remove one that
	// was already in place. Every rule set keeps the gateway reachable, so a
	// partly applied isolation can still be cleared with device.release.
	switch goos {
	case "linux":
		// nft loads the script as one transaction.
		return Plan{Steps: []Step{{Argv: []string{"nft", nftIsolationScript(t)}}}, Done: done}, nil
	case "darwin":
		return Plan{
			Steps: []Step{
				{Argv: []string{"pfctl", "-a", pfAnchor, "-f", "-"}, Stdin: pfIsolationRules(t)},
				// -E enables pf if it is off and is harmless if it is on.
				{Argv: []string{"pfctl", "-E"}},
				// pf keeps passing connections that already have a state;
				// drop them so existing sessions are cut as well.
				{Argv: []string{"pfctl", "-F", "states"}},
			},
			Done: done,
		}, nil
	case "windows":
		return Plan{Steps: windowsIsolationSteps(t), Done: done}, nil
	}
	return Plan{}, errNotOnPlatform
}

// planRelease removes what planIsolate added and nothing else. It needs no
// saved state, so it works after an agent restart, and it succeeds on a
// device that is not isolated.
func planRelease(goos string) (Plan, error) {
	done := "isolation removed"
	switch goos {
	case "linux":
		// "add" first so the delete cannot fail on a missing table; nft
		// applies the two as one transaction.
		script := "add table inet " + nftTable + "\ndelete table inet " + nftTable + "\n"
		return Plan{Steps: []Step{{Argv: []string{"nft", script}}}, Done: done}, nil
	case "darwin":
		// pf itself stays enabled: the agent cannot tell whether it was on
		// before isolation.
		return Plan{Steps: []Step{{Argv: []string{"pfctl", "-a", pfAnchor, "-F", "all"}}}, Done: done}, nil
	case "windows":
		return Plan{Steps: []Step{
			// netsh exits non-zero when no rule has the name.
			{Argv: windowsNetsh("delete", "rule", "name="+windowsRuleName), Expect: anyExit},
			{Argv: windowsNetsh("delete", "rule", "name="+windowsStagingRuleName), Expect: anyExit},
			// So check the outcome instead: no rule of ours may remain.
			{Argv: windowsNetsh("show", "rule", "name="+windowsRuleName), Expect: mustFail},
			{Argv: windowsNetsh("show", "rule", "name="+windowsStagingRuleName), Expect: mustFail},
		}, Done: done}, nil
	}
	return Plan{}, errNotOnPlatform
}

// nftIsolationScript is one nft transaction that replaces the isolation
// table. The chains drop by default; a drop here cannot be overridden by an
// accept in another table.
func nftIsolationScript(t IsolationTargets) string {
	var b strings.Builder
	tbl := "inet " + nftTable
	line := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	line("add table %s", tbl)
	line("delete table %s", tbl)
	line("add table %s", tbl)
	for _, hook := range []string{"input", "forward", "output"} {
		line("add chain %s %s { type filter hook %s priority 0; policy drop; }", tbl, hook, hook)
	}
	in := func(rule string) { line("add rule %s input %s", tbl, rule) }
	out := func(rule string) { line("add rule %s output %s", tbl, rule) }
	in(`iifname "lo" accept`)
	// Replies to what the output chain let out, such as DNS answers.
	in("ct state established,related accept")
	in("udp sport 67 udp dport 68 accept")
	in("udp sport 547 udp dport 546 accept")
	in("icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept")
	// No "established" rule on output: connections opened before isolation
	// to anything not allowed must stop.
	out(`oifname "lo" accept`)
	out("udp dport { 53, 67, 547 } accept")
	out("tcp dport 53 accept")
	out("icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept")
	if len(t.V4) > 0 {
		in("ip saddr { " + joinPrefixes(t.V4) + " } accept")
		out("ip daddr { " + joinPrefixes(t.V4) + " } accept")
	}
	if len(t.V6) > 0 {
		in("ip6 saddr { " + joinPrefixes(t.V6) + " } accept")
		out("ip6 daddr { " + joinPrefixes(t.V6) + " } accept")
	}
	return b.String()
}

// pfIsolationRules is the rule set loaded into the pf anchor. Every rule
// is "quick", so later rules in the main rule set cannot reopen anything.
func pfIsolationRules(t IsolationTargets) string {
	var b strings.Builder
	line := func(s string) { b.WriteString(s + "\n") }
	line("pass quick on lo0 all")
	line("pass out quick proto { tcp, udp } from any to any port 53")
	line("pass out quick inet proto udp from any port 68 to any port 67")
	line("pass in quick inet proto udp from any port 67 to any port 68")
	line("pass out quick inet6 proto udp from any port 546 to any port 547")
	line("pass in quick inet6 proto udp from any port 547 to any port 546")
	line("pass quick inet6 proto icmp6 all icmp6-type { neighbrsol, neighbradv, routersol, routeradv }")
	for _, fam := range []struct {
		name string
		nets []netip.Prefix
	}{{"inet", t.V4}, {"inet6", t.V6}} {
		if len(fam.nets) == 0 {
			continue
		}
		set := "{ " + joinPrefixes(fam.nets) + " }"
		line("pass out quick " + fam.name + " from any to " + set)
		line("pass in quick " + fam.name + " from " + set + " to any")
	}
	line("block drop quick all")
	return b.String()
}

func windowsNetsh(verb string, rest ...string) []string {
	return append([]string{"netsh", "advfirewall", "firewall", verb}, rest...)
}

// windowsIsolationSteps builds block rules that all carry one fixed name.
// In Windows Firewall a block rule beats any allow rule, so the rules block
// every address EXCEPT the allowed ones, by listing the complement ranges.
// Existing rules and the firewall's default policy are left untouched.
//
// Only TCP, UDP and ICMP are blocked: netsh cannot express "every other
// protocol", so other IP protocols (GRE, ESP and so on) are not covered.
func windowsIsolationSteps(t IsolationTargets) []Step {
	keep4 := append([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, t.V4...)
	keep6 := append([]netip.Prefix{netip.MustParsePrefix("::1/128")}, t.V6...)
	// IPv6 stops working without neighbour discovery on link-local and
	// link-local multicast addresses; that is allowed for ICMPv6 only.
	nd6 := append([]netip.Prefix{netip.MustParsePrefix("fe80::/10"), netip.MustParsePrefix("ff02::/16")}, keep6...)
	block4 := joinRanges(complementRanges(keep4, false))
	block6 := joinRanges(complementRanges(keep6, true))
	blockND6 := joinRanges(complementRanges(nd6, true))

	// The new rules go in under a staging name and replace the old ones only
	// once all of them exist, so a failure part-way never leaves the device
	// less isolated than before. Block rules only add up, so both sets
	// together are never looser than either.
	steps := []Step{{Argv: windowsNetsh("delete", "rule", "name="+windowsStagingRuleName), Expect: anyExit}}
	add := func(dir, protocol, remoteIP string, extra ...string) {
		argv := windowsNetsh("add", "rule", "name="+windowsStagingRuleName, "dir="+dir, "action=block",
			"protocol="+protocol, "remoteip="+remoteIP)
		steps = append(steps, Step{Argv: append(argv, extra...)})
	}
	for _, ip := range []string{block4, block6} {
		// Outbound: everything but DNS (53), DHCP (67) and DHCPv6 (547).
		add("out", "TCP", ip, "remoteport=1-52,54-65535")
		add("out", "UDP", ip, "remoteport=1-52,54-66,68-546,548-65535")
		// Inbound: everything but DHCP (68) and DHCPv6 (546) answers.
		add("in", "TCP", ip)
		add("in", "UDP", ip, "localport=1-67,69-545,547-65535")
	}
	for _, dir := range []string{"out", "in"} {
		add(dir, "icmpv4", block4)
		add(dir, "icmpv6", blockND6)
	}
	steps = append(steps,
		Step{Argv: windowsNetsh("delete", "rule", "name="+windowsRuleName), Expect: anyExit},
		Step{Argv: windowsNetsh("set", "rule", "name="+windowsStagingRuleName, "new", "name="+windowsRuleName)})
	return steps
}
