package vercel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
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
