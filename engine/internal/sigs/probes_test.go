package sigs

import (
	"strings"
	"testing"

	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

// probePath builds a synthetic request from a probe's substrings: query-looking parts become parameters.
func probePath(all []string) string {
	p := all[0]
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	for _, x := range all[1:] {
		switch {
		case strings.Contains(x, "=") && strings.Contains(p, "?"):
			p += "&" + x
		case strings.Contains(x, "="):
			p += "?" + x
		default:
			p += x
		}
	}
	return p
}

// Every CVE probe fires on a path the site did not serve, and never on one it served: a site that
// really runs the product is not flagged for its own routes.
func TestEveryCVEProbe(t *testing.T) {
	for _, c := range cveProbes {
		path := probePath(c.all)
		h := Match(sensor.Request{RawPath: path, UserAgent: chrome, Status: 404, Method: "GET"}, "")
		if Rank(h.Family) < Rank("cve_exploit") {
			t.Errorf("%s: %s gave %+v", c.name, path, h)
		}
		if h := Match(sensor.Request{RawPath: path, UserAgent: chrome, Status: 200, Method: "GET"}, ""); h.Name == c.name {
			t.Errorf("%s: flagged a served path %s", c.name, path)
		}
	}
}

func TestEnvFileSuffix(t *testing.T) {
	for _, p := range []string{"/prod.env", "/config/backend.env", "/app/.env"} {
		if h := Match(sensor.Request{RawPath: p, UserAgent: chrome, Status: 404, Method: "GET"}, ""); h.Family != "secrets" {
			t.Errorf("%s: %+v", p, h)
		}
	}
	for _, p := range []string{"/blog/dotenv-explained", "/env", "/environment", "/docs/envelope.html"} {
		if h := Match(sensor.Request{RawPath: p, UserAgent: chrome, Status: 404, Method: "GET"}, ""); h.Family == "secrets" {
			t.Errorf("benign %s: %+v", p, h)
		}
	}
	if h := Match(sensor.Request{RawPath: "/prod.env", UserAgent: chrome, Status: 200, Method: "GET"}, ""); h.Family == "secrets" && strings.HasPrefix(h.Name, "environment file") {
		t.Error("served path flagged")
	}
}

// Routes real Vercel apps have, at 404 (deleted pages, stale links), must stay generic.
func TestCVEProbesQuietOnAppRoutes(t *testing.T) {
	for _, p := range []string{
		"/api/query", "/api/v1/refresh", "/api/mcp/connect", "/batch/v1", "/run", "/login.php", "/api/files/x",
		"/api/v4/users", "/oauth/callback", "/video/intro", "/admin/settings", "/dashboard/prefs", "/api/2.0/status",
		"/upload", "/template/home", "/flash/sale", "/descriptor", "/wp-json", "/pages/about", "/rest/v1/items",
	} {
		if h := Match(sensor.Request{RawPath: p, UserAgent: chrome, Status: 404, Method: "GET"}, ""); h.Family == "cve_exploit" {
			t.Errorf("%s: %+v", p, h)
		}
	}
}
