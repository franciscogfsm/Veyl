package model

import (
	"net/netip"
	"strings"
)

// SourceKey is how Veyl identifies a client: the IPv4 address, or the /64 of an IPv6 address.
// A /64 is one subscriber, LAN or server, and every VPS gets one: an attacker can send each
// request from a new address inside it, so per-address state would never see a second request.
func SourceKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Is4() {
		return ip
	}
	if a = a.Unmap(); a.Is4() {
		return a.String()
	}
	return netip.PrefixFrom(a, 64).Masked().String()
}

// SourcePrefix parses a source, an address or an IPv6 /64 from SourceKey, as a prefix.
func SourcePrefix(src string) (netip.Prefix, bool) {
	if strings.Contains(src, "/") {
		p, err := netip.ParsePrefix(src)
		return p.Masked(), err == nil
	}
	a, err := netip.ParseAddr(src)
	if err != nil {
		return netip.Prefix{}, false
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), true
}
