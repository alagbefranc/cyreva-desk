package agent

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"sort"
	"strings"
)

const (
	// MaxAllowEntries caps the "allow" parameter of device.isolate.
	MaxAllowEntries = 32
	// MaxAllowAddresses caps the addresses left reachable once host names
	// are resolved, so the generated firewall arguments stay small.
	MaxAllowAddresses = 64

	maxHostnameBytes = 253
	// Shortest network prefixes accepted in an allow-list. A wider one
	// would undo the isolation.
	minAllowBitsV4 = 8
	minAllowBitsV6 = 32
)

// AllowList is a validated isolation allow-list: networks given literally
// and host names still to be resolved.
type AllowList struct {
	Prefixes []netip.Prefix
	Hosts    []string
}

// ParseAllowList validates a comma-separated list of host names, IPv4/IPv6
// addresses and CIDR networks. Anything else is rejected, never skipped.
func ParseAllowList(s string) (AllowList, error) {
	var out AllowList
	if s == "" {
		return out, nil
	}
	parts := strings.Split(s, ",")
	if len(parts) > MaxAllowEntries {
		return AllowList{}, fmt.Errorf("allow-list has %d entries; the limit is %d", len(parts), MaxAllowEntries)
	}
	for i, p := range parts {
		p = strings.TrimSpace(p)
		pfx, host, err := parseAllowEntry(p)
		if err != nil {
			// The entry itself is not echoed: it is unvalidated input.
			return AllowList{}, fmt.Errorf("allow-list entry %d: %w", i+1, err)
		}
		if host != "" {
			out.Hosts = append(out.Hosts, host)
		} else {
			out.Prefixes = append(out.Prefixes, pfx)
		}
	}
	return out, nil
}

func parseAllowEntry(p string) (netip.Prefix, string, error) {
	if p == "" {
		return netip.Prefix{}, "", errors.New("empty")
	}
	if strings.Contains(p, "/") {
		pfx, err := netip.ParsePrefix(p)
		if err != nil {
			return netip.Prefix{}, "", errors.New("not a valid network")
		}
		if pfx != pfx.Masked() {
			return netip.Prefix{}, "", errors.New("network has host bits set")
		}
		if err := checkAllowPrefix(pfx); err != nil {
			return netip.Prefix{}, "", err
		}
		return pfx, "", nil
	}
	if addr, err := netip.ParseAddr(p); err == nil {
		if addr.Zone() != "" {
			return netip.Prefix{}, "", errors.New("address has a zone")
		}
		pfx := netip.PrefixFrom(addr, addr.BitLen())
		if err := checkAllowPrefix(pfx); err != nil {
			return netip.Prefix{}, "", err
		}
		return pfx, "", nil
	}
	if !validHostname(p) {
		return netip.Prefix{}, "", errors.New("not a host name, address or network")
	}
	return netip.Prefix{}, strings.ToLower(p), nil
}

func checkAllowPrefix(pfx netip.Prefix) error {
	a := pfx.Addr()
	if a.Is4In6() {
		return errors.New("IPv4-mapped IPv6 address")
	}
	min := minAllowBitsV6
	if a.Is4() {
		min = minAllowBitsV4
	}
	if pfx.Bits() < min {
		return fmt.Errorf("network wider than /%d", min)
	}
	if a.IsUnspecified() || a.IsMulticast() {
		return errors.New("unspecified or multicast address")
	}
	// Prefixes that carry IPv4 inside IPv6 (NAT64, 6to4, Teredo) would
	// re-open the IPv4 internet through a translator.
	for _, t := range translationPrefixes {
		if t.Overlaps(pfx) {
			return errors.New("IPv4 translation prefix")
		}
	}
	if a.Is4() && a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return errors.New("broadcast address")
	}
	return nil
}

// validHostname accepts RFC 1123 host names: labels of letters, digits and
// hyphens. The last label must not be numeric, so nothing that looks like
// a malformed address passes as a name.
func validHostname(h string) bool {
	if h == "" || len(h) > maxHostnameBytes {
		return false
	}
	labels := strings.Split(h, ".")
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	last := labels[len(labels)-1]
	return strings.Trim(last, "0123456789") != ""
}

// Resolver turns a host name into addresses. *net.Resolver satisfies it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// GatewayHost extracts the host of the gateway URL as an allow-list entry,
// so an isolated device can still check in and be released.
func GatewayHost(gatewayURL string) (AllowList, error) {
	u, err := url.Parse(gatewayURL)
	if err != nil || u.Host == "" {
		return AllowList{}, errors.New("gateway URL has no usable host")
	}
	host := u.Hostname()
	if addr, err := netip.ParseAddr(host); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return AllowList{Prefixes: []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}}, nil
	}
	if !validHostname(host) {
		return AllowList{}, errors.New("gateway URL has no usable host")
	}
	return AllowList{Hosts: []string{strings.ToLower(host)}}, nil
}

// IsolationTargets are the networks an isolated device may still reach,
// fully resolved, de-duplicated and sorted.
type IsolationTargets struct {
	V4 []netip.Prefix
	V6 []netip.Prefix
}

// Count is the number of networks in both families.
func (t IsolationTargets) Count() int { return len(t.V4) + len(t.V6) }

// ResolveTargets resolves every host name in the lists and merges the
// result. A name that does not resolve is an error: isolating without it
// could cut a clinic off from a system it depends on.
func ResolveTargets(ctx context.Context, r Resolver, lists ...AllowList) (IsolationTargets, error) {
	seen := map[netip.Prefix]bool{}
	var all []netip.Prefix
	add := func(p netip.Prefix) {
		if !seen[p] {
			seen[p] = true
			all = append(all, p)
		}
	}
	for _, l := range lists {
		for _, p := range l.Prefixes {
			add(p)
		}
		for _, h := range l.Hosts {
			addrs, err := r.LookupNetIP(ctx, "ip", h)
			if err != nil || len(addrs) == 0 {
				return IsolationTargets{}, fmt.Errorf("could not resolve allow-list host %s", h)
			}
			for _, a := range addrs {
				a = a.Unmap().WithZone("")
				if a.IsUnspecified() || a.IsMulticast() {
					return IsolationTargets{}, fmt.Errorf("allow-list host %s resolves to an unusable address", h)
				}
				add(netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	if len(all) > MaxAllowAddresses {
		return IsolationTargets{}, fmt.Errorf("allow-list resolves to %d addresses; the limit is %d", len(all), MaxAllowAddresses)
	}
	sort.Slice(all, func(i, j int) bool {
		if c := all[i].Addr().Compare(all[j].Addr()); c != 0 {
			return c < 0
		}
		return all[i].Bits() < all[j].Bits()
	})
	var t IsolationTargets
	for i, p := range all {
		covered := false
		for j, q := range all {
			// Firewall sets reject overlapping entries; keep the widest.
			if i != j && q.Bits() < p.Bits() && q.Contains(p.Addr()) {
				covered = true
			}
		}
		if covered {
			continue
		}
		if p.Addr().Is4() {
			t.V4 = append(t.V4, p)
		} else {
			t.V6 = append(t.V6, p)
		}
	}
	return t, nil
}

// addrRange is an inclusive address range.
type addrRange struct{ from, to netip.Addr }

func (r addrRange) String() string {
	if r.from == r.to {
		return r.from.String()
	}
	return r.from.String() + "-" + r.to.String()
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << (7 - i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// complementRanges returns every address of one family that is NOT covered
// by keep, as inclusive ranges in ascending order. v6 selects the family;
// prefixes of the other family are ignored.
func complementRanges(keep []netip.Prefix, v6 bool) []addrRange {
	first, last := netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")
	if v6 {
		first, last = netip.MustParseAddr("::"), netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
	}
	var kept []addrRange
	for _, p := range keep {
		if p.Addr().Is6() == v6 {
			kept = append(kept, addrRange{p.Masked().Addr(), lastAddr(p.Masked())})
		}
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].from.Less(kept[j].from) })
	var out []addrRange
	next, done := first, false // next: lowest address not yet classified
	for _, k := range kept {
		if done {
			break
		}
		if next.Less(k.from) {
			out = append(out, addrRange{next, k.from.Prev()})
		}
		if !k.to.Less(next) {
			if k.to == last {
				done = true
			} else {
				next = k.to.Next()
			}
		}
	}
	if !done {
		out = append(out, addrRange{next, last})
	}
	return out
}

func joinRanges(rs []addrRange) string {
	s := make([]string, len(rs))
	for i, r := range rs {
		s[i] = r.String()
	}
	return strings.Join(s, ",")
}

func joinPrefixes(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		if p.IsSingleIP() {
			s[i] = p.Addr().String()
		} else {
			s[i] = p.String()
		}
	}
	return strings.Join(s, ", ")
}

var translationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2001::/32"),
}
