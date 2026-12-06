package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/crypto"
	"github.com/franciscogfsm/Veyl/engine/internal/engine"
	"github.com/franciscogfsm/Veyl/engine/internal/oauth"
	"github.com/franciscogfsm/Veyl/engine/internal/sim"
	"github.com/franciscogfsm/Veyl/engine/internal/store"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

var secret = []byte("test-secret-test-secret-test-secret")

func jwt(t *testing.T, alg, sub string, exp time.Time) string {
	h, _ := json.Marshal(map[string]string{"alg": alg, "typ": "JWT"})
	p, _ := json.Marshal(map[string]any{"sub": sub, "exp": exp.Unix(), "role": "authenticated"})
	enc := base64.RawURLEncoding.EncodeToString
	signed := enc(h) + "." + enc(p)
	m := hmac.New(sha256.New, secret)
	m.Write([]byte(signed))
	return signed + "." + enc(m.Sum(nil))
}

func setup(t *testing.T) (*httptest.Server, *sim.Server) {
	t.Helper()
	ps := sim.NewServer(sim.DefaultOptions(), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), 1)
	ps.AddProject("prj_a", "a.vercel.app", sim.Scenario(1, 1))
	vs := httptest.NewServer(ps)
	t.Cleanup(vs.Close)

	st := store.NewMemory()
	st.Users["user-a"] = []string{"tenant-a"}
	st.Users["user-b"] = []string{"tenant-b"}
	eng := engine.New(engine.DefaultOptions(), st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.Now = ps.Clock
	tok := func(context.Context) (string, error) { return "synthetic", nil }
	cl := vercel.New(vs.URL, vs.Client(), tok, "")
	eng.AddProject(store.Project{ID: "prj_a", TenantID: "tenant-a", ProviderProjectID: "prj_a", Plan: "pro"}, cl, cl)
	if _, err := eng.Mit.InstallSensors(context.Background(), "prj_a", "t", nil); err != nil {
		t.Fatal(err)
	}
	for m := 0; m < 90; m++ {
		ps.Step(m)
		_ = eng.PollOnce(context.Background(), "prj_a")
	}
	keys, _ := crypto.Parse("k1:" + crypto.NewKey())
	srv := &Server{Eng: eng, Store: st, Keys: keys, OAuth: oauth.NewFlow(oauth.App{}, oauth.App{}), JWT: &Verifier{HSSecret: secret},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), VercelAPI: vs.URL, VercelHTTP: vs.Client()}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	return hs, ps
}

func get(t *testing.T, base, path, tok string, hdr ...string) (int, string) {
	req, _ := http.NewRequest("GET", base+path, nil)
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if len(hdr) == 2 {
		req.Header.Set(hdr[0], hdr[1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestTenantIsolation(t *testing.T) {
	hs, _ := setup(t)
	a := jwt(t, "HS256", "user-a", time.Now().Add(time.Hour))
	b := jwt(t, "HS256", "user-b", time.Now().Add(time.Hour))

	if code, body := get(t, hs.URL, "/api/v1/incidents", a); code != 200 || !strings.Contains(body, "inc_") {
		t.Fatalf("owner should see incidents: %d %s", code, body[:min(200, len(body))])
	}
	if code, body := get(t, hs.URL, "/api/v1/incidents", b); code != 200 || strings.TrimSpace(body) != "[]" {
		t.Fatalf("other tenant saw incidents: %s", body)
	}
	if code, _ := get(t, hs.URL, "/api/v1/projects/prj_a/health", b); code != 404 {
		t.Fatalf("cross-tenant project must be 404, got %d", code)
	}
	if code, _ := get(t, hs.URL, "/api/v1/incidents", b, "X-Veyl-Tenant", "tenant-a"); code != 401 {
		t.Fatalf("tenant header spoofing must fail, got %d", code)
	}
}

func TestTokenValidation(t *testing.T) {
	hs, _ := setup(t)
	for name, tok := range map[string]string{
		"expired": jwt(t, "HS256", "user-a", time.Now().Add(-time.Minute)),
		"none":    strings.Replace(jwt(t, "HS256", "user-a", time.Now().Add(time.Hour)), "eyJhbGciOiJIUzI1NiIs", "eyJhbGciOiJub25lIiwi", 1),
		"garbage": "abc.def.ghi",
		"empty":   "",
		"nouser":  jwt(t, "HS256", "user-z", time.Now().Add(time.Hour)),
	} {
		if code, _ := get(t, hs.URL, "/api/v1/projects", tok); code != 401 {
			t.Errorf("%s token accepted (%d)", name, code)
		}
	}
}

func TestNoSecretsInResponses(t *testing.T) {
	hs, _ := setup(t)
	a := jwt(t, "HS256", "user-a", time.Now().Add(time.Hour))
	for _, p := range []string{"/api/v1/projects", "/api/v1/connections", "/api/v1/audit", "/api/v1/overview"} {
		_, body := get(t, hs.URL, p, a)
		if strings.Contains(body, "synthetic") || strings.Contains(strings.ToLower(body), "secret_sealed") {
			t.Fatalf("%s leaked credential material", p)
		}
	}
}
