package api

import (
	"context"
	"strings"
	"testing"
)

func TestRobotsContains(t *testing.T) {
	trap := "/internal-api-0123456789"
	for robots, want := range map[string]bool{
		"User-agent: *\nDisallow: /internal-api-0123456789\n":  true,
		"user-agent: *\n  DISALLOW:/internal-api-0123456789/ ": true,
		"# Disallow: /internal-api-0123456789\n":               false, // commented out
		"Allow: /internal-api-0123456789\n":                    false,
		"Disallow: /internal-api-99\n":                         false,
	} {
		if got := robotsContains(strings.NewReader(robots), trap); got != want {
			t.Errorf("%q = %v, want %v", robots, got, want)
		}
	}
}

func TestTrapCheckRefusesInternalTargets(t *testing.T) {
	for _, site := range []string{"127.0.0.1", "http://169.254.169.254", "localhost", "https://[::1]/", ""} {
		if _, err := robotsHasTrap(context.Background(), site, "/x"); err == nil {
			t.Errorf("%q was fetched; internal targets must be refused", site)
		}
	}
	if err := publicOnly("tcp", "10.0.0.5:443", nil); err == nil {
		t.Error("a private address passed the dial guard")
	}
	if err := publicOnly("tcp", "93.184.216.34:443", nil); err != nil {
		t.Error("a public address was refused")
	}
}
