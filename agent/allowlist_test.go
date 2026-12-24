package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

type fakeResolver struct {
	hosts map[string][]string
	calls []string
}

func (r *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.calls = append(r.calls, host)
	ips, ok := r.hosts[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	var out []netip.Addr
	for _, ip := range ips {
		out = append(out, netip.MustParseAddr(ip))
	}
	return out, nil
}

func TestAllowListAcceptsHostsAddressesAndNetworks(t *testing.T) {
	got, err := ParseAllowList("EHR.example.ca, 203.0.113.7,2001:db8::5 ,10.20.0.0/16,2001:db8:1::/48,booking")
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(got.Hosts) != "[ehr.example.ca booking]" {
		t.Fatalf("hosts: %v", got.Hosts)
	}
	if fmt.Sprint(got.Prefixes) != "[203.0.113.7/32 2001:db8::5/128 10.20.0.0/16 2001:db8:1::/48]" {
		t.Fatalf("prefixes: %v", got.Prefixes)
	}
	if empty, err := ParseAllowList(""); err != nil || len(empty.Hosts)+len(empty.Prefixes) != 0 {
		t.Fatalf("empty list: %v %v", empty, err)
	}
}

func TestAllowListRejectsEverythingElse(t *testing.T) {
	bad := map[string]string{
		"shell metacharacters": "ehr.example.ca; rm -rf /",
		"command substitution": "$(id)",
		"backticks":            "`id`",
		"space inside":         "ehr example",
		"quote":                `ehr"`,
		"nft set break-out":    "10.0.0.1 } accept",
		"url":                  "https://ehr.example.ca",
		"host with port":       "ehr.example.ca:443",
		"underscore":           "ehr_server",
		"leading hyphen":       "-ehr.example.ca",
		"empty label":          "ehr..example.ca",
		"trailing comma":       "10.0.0.1,",
		"only a comma":         ",",
		"everything v4":        "0.0.0.0/0",
		"everything v6":        "::/0",
		"too wide v4":          "10.0.0.0/7",
		"too wide v6":          "2001:db8::/31",
		"host bits set":        "10.1.2.3/16",
		"unspecified":          "0.0.0.0",
		"multicast":            "224.0.0.1",
		"zone":                 "fe80::1%eth0",
		"v4-mapped":            "::ffff:10.0.0.1",
		"numeric last label":   "10.0.0",
		"bad address":          "300.1.1.1",
		"range":                "10.0.0.1-10.0.0.9",
		"newline":              "10.0.0.1\n10.0.0.2",
		"non-ascii":            "ehr.exämple.ca",
		"label over 63 bytes":  strings.Repeat("a", 64) + ".ca",
		"name over 253 bytes":  strings.Repeat("a.", 127) + "ca",
	}
	for name, in := range bad {
		if got, err := ParseAllowList(in); err == nil {
			t.Errorf("%s: %q accepted as %+v", name, in, got)
		} else if strings.ContainsAny(err.Error(), ";$`\"\n") {
			t.Errorf("%s: error echoes the input: %q", name, err)
		}
	}
}

func TestAllowListLengthIsCapped(t *testing.T) {
	entries := make([]string, MaxAllowEntries)
	for i := range entries {
		entries[i] = fmt.Sprintf("10.0.0.%d", i+1)
	}
	if _, err := ParseAllowList(strings.Join(entries, ",")); err != nil {
		t.Fatalf("%d entries refused: %v", MaxAllowEntries, err)
	}
	if _, err := ParseAllowList(strings.Join(append(entries, "10.0.1.1"), ",")); err == nil {
		t.Fatalf("%d entries accepted", MaxAllowEntries+1)
	}
}

func TestGatewayHostComesFromTheURL(t *testing.T) {
	cases := map[string]string{
		"http://127.0.0.1:8443":             "127.0.0.1/32",
		"https://gw.cyreva.example/":        "gw.cyreva.example",
		"https://GW.cyreva.example:8443/v1": "gw.cyreva.example",
		"https://[2001:db8::9]:8443":        "2001:db8::9/128",
		"https://203.0.113.9":               "203.0.113.9/32",
	}
	for in, want := range cases {
		got, err := GatewayHost(in)
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		have := fmt.Sprint(append(got.Hosts, prefixStrings(got.Prefixes)...))
		if have != "["+want+"]" {
			t.Errorf("%s: got %s, want %s", in, have, want)
		}
	}
	for _, in := range []string{"", "gateway", "http://", "http://bad host/", "http://ex_ample.ca", "http://a;b/"} {
		if got, err := GatewayHost(in); err == nil {
			t.Errorf("%q accepted as %+v", in, got)
		}
	}
}

func prefixStrings(ps []netip.Prefix) []string {
	var s []string
	for _, p := range ps {
		s = append(s, p.String())
	}
	return s
}

func TestResolveTargetsMergesSortsAndDeduplicates(t *testing.T) {
	r := &fakeResolver{hosts: map[string][]string{
		"ehr.example.ca": {"203.0.113.7", "2001:db8::5", "::ffff:203.0.113.8"},
		"gw.example":     {"203.0.113.7", "10.20.3.4"},
	}}
	gw := AllowList{Hosts: []string{"gw.example"}}
	allow, _ := ParseAllowList("ehr.example.ca,10.20.0.0/16,198.51.100.1")
	got, err := ResolveTargets(context.Background(), r, gw, allow)
	if err != nil {
		t.Fatal(err)
	}
	// 10.20.3.4 is inside 10.20.0.0/16 and is dropped; the mapped address is unmapped.
	if fmt.Sprint(got.V4) != "[10.20.0.0/16 198.51.100.1/32 203.0.113.7/32 203.0.113.8/32]" {
		t.Fatalf("v4: %v", got.V4)
	}
	if fmt.Sprint(got.V6) != "[2001:db8::5/128]" || got.Count() != 5 {
		t.Fatalf("v6: %v", got.V6)
	}
}

func TestResolveTargetsFailsRatherThanIsolateWithoutAHost(t *testing.T) {
	r := &fakeResolver{hosts: map[string][]string{"ok.example": {"203.0.113.7"}, "zero.example": {"0.0.0.0"}, "none.example": {}}}
	for _, host := range []string{"missing.example", "zero.example", "none.example"} {
		if got, err := ResolveTargets(context.Background(), r, AllowList{Hosts: []string{"ok.example", host}}); err == nil {
			t.Errorf("%s: resolved to %+v", host, got)
		}
	}
	many := make([]string, MaxAllowAddresses+1)
	for i := range many {
		many[i] = fmt.Sprintf("198.51.100.%d", i+1)
	}
	r.hosts["many.example"] = many
	if _, err := ResolveTargets(context.Background(), r, AllowList{Hosts: []string{"many.example"}}); err == nil {
		t.Fatal("more addresses than the cap were accepted")
	}
}

func TestComplementRanges(t *testing.T) {
	p := func(s ...string) []netip.Prefix {
		var out []netip.Prefix
		for _, x := range s {
			out = append(out, netip.MustParsePrefix(x))
		}
		return out
	}
	cases := []struct {
		name string
		keep []netip.Prefix
		v6   bool
		want string
	}{
		{"nothing kept", nil, false, "0.0.0.0-255.255.255.255"},
		{"one host", p("10.0.0.5/32"), false, "0.0.0.0-10.0.0.4,10.0.0.6-255.255.255.255"},
		{"unsorted, adjacent and nested", p("127.0.0.0/8", "10.0.0.0/24", "10.0.1.0/24", "10.0.0.7/32"), false,
			"0.0.0.0-9.255.255.255,10.0.2.0-126.255.255.255,128.0.0.0-255.255.255.255"},
		{"touches both ends", p("0.0.0.0/8", "255.0.0.0/8"), false, "1.0.0.0-254.255.255.255"},
		{"single-address gap", p("10.0.0.0/32", "10.0.0.2/32"), false, "0.0.0.0-9.255.255.255,10.0.0.1,10.0.0.3-255.255.255.255"},
		{"other family ignored", p("2001:db8::/32"), false, "0.0.0.0-255.255.255.255"},
		{"v6", p("::1/128", "2001:db8::/32", "10.0.0.1/32"), true,
			"::,::2-2001:db7:ffff:ffff:ffff:ffff:ffff:ffff,2001:db9::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"v6 up to the last address", p("ff00::/8"), true, "::-feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
	}
	for _, c := range cases {
		if got := joinRanges(complementRanges(c.keep, c.v6)); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
}
