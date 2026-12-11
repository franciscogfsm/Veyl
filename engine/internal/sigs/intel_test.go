package sigs

import (
	"strings"
	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

// Every rule in the pack proves itself: each hit fixture is detected by that rule, each miss is not.
func TestIntelPack(t *testing.T) {
	p, err := parseIntel(intelJSON)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range p.Rules {
		name := r.ID + " " + r.Title
		run := func(c intelCase) Hit {
			ua := c.UA
			if ua == "" {
				ua = chrome
			}
			return Match(sensor.Request{RawPath: c.Path, UserAgent: ua, Status: c.Status, Method: "GET"}, "")
		}
		for _, c := range r.Hit {
			if h := run(c); h.Name != name {
				t.Errorf("%s: %s (%d) gave %+v", r.ID, c.Path, c.Status, h)
			}
		}
		for _, c := range r.Miss {
			if h := run(c); h.Name == name {
				t.Errorf("%s: false positive on %s (%d)", r.ID, c.Path, c.Status)
			}
		}
	}
}

func TestIntelPackRejectsBadRules(t *testing.T) {
	for _, bad := range []string{
		`{"schema":2,"version":"x","rules":[]}`,
		`{"schema":1,"rules":[]}`,
		`{"schema":1,"version":"x","rules":[{"id":"a","title":"t","family":"cve_exploit","match":[["x"]],"refs":["r"],"hit":[{"path":"/x"}]}]}`,
		`{"schema":1,"version":"x","rules":[{"id":"a","title":"t","family":"nope","match":[["x"]],"refs":["r"],"hit":[{"path":"/x"}],"miss":[{"path":"/"}]}]}`,
		`{"schema":1,"version":"x","rules":[{"id":"a","title":"t","family":"cve_exploit","match":[[" "]],"refs":["r"],"hit":[{"path":"/x"}],"miss":[{"path":"/"}]}]}`,
		`{"schema":1,"version":"x","rules":[{"id":"a","title":"t","family":"cve_exploit","match":[["X"]],"refs":["r"],"hit":[{"path":"/x"}],"miss":[{"path":"/"}]}]}`,
	} {
		if _, err := parseIntel([]byte(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// The pack must not fire on ordinary Next.js traffic, served or not.
func TestIntelQuietOnNormalTraffic(t *testing.T) {
	for _, path := range []string{
		"/", "/blog/hello-world", "/_next/image?url=%2Fimg%2Fhero.webp&w=1920&q=75", "/_next/static/chunks/main.js",
		"/api/og?title=Hello%20world", "/search?q=asp.net%20tutorial", "/docs/iis~config", "/products/page.aspx.html",
	} {
		for _, st := range []int{200, 404} {
			if h := Match(sensor.Request{RawPath: path, UserAgent: chrome, Status: st, Method: "GET"}, ""); strings.HasPrefix(h.Name, "CVE-2026") || strings.HasPrefix(h.Name, "VEYL-") {
				t.Errorf("%s (%d): %+v", path, st, h)
			}
		}
	}
}
