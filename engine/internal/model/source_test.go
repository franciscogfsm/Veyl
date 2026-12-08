package model

import "testing"

func TestSourceKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":                  "203.0.113.9",
		"::ffff:203.0.113.9":           "203.0.113.9",
		"2a01:4f8:c17:9a3e:1:2:3:4":    "2a01:4f8:c17:9a3e::/64",
		"2a01:4f8:c17:9a3e:ffff::beef": "2a01:4f8:c17:9a3e::/64", // same /64, same client
		"2001:db8::1":                  "2001:db8::/64",
		"garbage":                      "garbage",
	} {
		if got := SourceKey(in); got != want {
			t.Errorf("SourceKey(%q) = %q, want %q", in, got, want)
		}
		if p, ok := SourcePrefix(SourceKey(in)); in != "garbage" && (!ok || !p.Contains(p.Addr())) {
			t.Errorf("SourcePrefix(%q) failed", SourceKey(in))
		}
	}
}
