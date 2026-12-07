package vercel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A project whose firewall was never configured answers 404; that is an empty config, not an error.
func TestGetConfigNeverConfigured(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":{"code":"not_found","message":"Seawall Config not found"}}`))
	}))
	defer srv.Close()
	c := New(srv.URL, srv.Client(), func(context.Context) (string, error) { return "t", nil }, "")
	cfg, err := c.GetConfig(context.Background(), "prj_x")
	if err != nil || cfg == nil || len(cfg.Rules) != 0 || cfg.FirewallEnabled {
		t.Fatalf("got %+v, %v; want an empty config", cfg, err)
	}
}

// Times exactly as the live events API returns them (verified 2026-12-07), plus the documented forms.
func TestParseTimeLiveFormat(t *testing.T) {
	for in, want := range map[string]string{
		"2026-12-07 02:27:59.144":  "2026-12-07T02:27:59.144Z",
		"2026-12-07 02:37:59":      "2026-12-07T02:37:59Z",
		"2026-12-07T02:27:59.144Z": "2026-12-07T02:27:59.144Z",
		"1796610479144":            "2026-12-07T02:27:59.144Z",
	} {
		got, ok := ParseTime(in)
		if !ok || got.Format(time.RFC3339Nano) != want {
			t.Errorf("ParseTime(%q) = %v %v, want %s", in, got, ok, want)
		}
	}
}
