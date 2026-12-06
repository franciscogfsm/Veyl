package engine

import (
	"net/netip"
	"strings"
)

// ParseAllowlist accepts IPs and CIDR prefixes; invalid entries are skipped.
func ParseAllowlist(entries []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range entries {
		s = strings.TrimSpace(s)
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}
