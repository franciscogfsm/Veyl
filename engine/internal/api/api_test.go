package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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

type env struct {
	hs   *httptest.Server
	a, b string // session tokens for two tenants
	srv  *Server
}

func post(t *testing.T, base, path, tok string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest("POST", base+path, bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func signup(t *testing.T, base, email string) string {
	t.Helper()
	code, out := post(t, base, "/api/v1/auth/signup", "", map[string]string{"email": email, "password": "correct horse battery"})
	if code != 201 {
		t.Fatalf("signup %s: %d %v", email, code, out)
	}
	return out["token"].(string)
}

func setup(t *testing.T) env {
	t.Helper()
	ps := sim.NewServer(sim.DefaultOptions(), time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), 1)
	ps.AddProject("prj_a", "a.vercel.app", sim.Scenario(1, 1))
	vs := httptest.NewServer(ps)
	t.Cleanup(vs.Close)

	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "veyl.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	eng := engine.New(engine.DefaultOptions(), st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	eng.Now = ps.Clock
	keys, _ := crypto.Parse("k1:" + crypto.NewKey())
	srv := &Server{Eng: eng, Store: st, Keys: keys, OAuth: oauth.NewFlow(oauth.App{}, oauth.App{}), AllowSignup: true,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)), VercelAPI: vs.URL, VercelHTTP: vs.Client()}
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)

	e := env{hs: hs, srv: srv, a: signup(t, hs.URL, "a@example.com"), b: signup(t, hs.URL, "b@example.com")}
	_, me := get(t, hs.URL, "/api/v1/me", e.a)
	var who struct{ Tenant string }
	_ = json.Unmarshal([]byte(me), &who)
	tok := func(context.Context) (string, error) { return "synthetic", nil }
	cl := vercel.New(vs.URL, vs.Client(), tok, "")
	eng.AddProject(store.Project{ID: "prj_a", TenantID: who.Tenant, ProviderProjectID: "prj_a", Plan: "pro"}, cl, cl)
	if _, err := eng.Mit.InstallSensors(context.Background(), "prj_a", "t", nil); err != nil {
		t.Fatal(err)
	}
	for m := 0; m < 90; m++ {
		ps.Step(m)
		_ = eng.PollOnce(context.Background(), "prj_a")
	}
	return e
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
	e := setup(t)
	hs, a, b := e.hs, e.a, e.b

	if code, body := get(t, hs.URL, "/api/v1/incidents", a); code != 200 || !strings.Contains(body, "inc_") {
		t.Fatalf("owner should see incidents: %d %s", code, body[:min(200, len(body))])
	}
	if code, body := get(t, hs.URL, "/api/v1/incidents", b); code != 200 || strings.TrimSpace(body) != "[]" {
		t.Fatalf("other tenant saw incidents: %s", body)
	}
	if code, _ := get(t, hs.URL, "/api/v1/projects/prj_a/health", b); code != 404 {
		t.Fatalf("cross-tenant project must be 404, got %d", code)
	}
	_, me := get(t, hs.URL, "/api/v1/me", a)
	var who struct{ Tenant string }
	_ = json.Unmarshal([]byte(me), &who)
	if code, _ := get(t, hs.URL, "/api/v1/incidents", b, "X-Veyl-Tenant", who.Tenant); code != 401 {
		t.Fatalf("tenant header spoofing must fail, got %d", code)
	}
}

func TestAuthFlow(t *testing.T) {
	e := setup(t)
	hs := e.hs
	for name, tok := range map[string]string{
		"garbage": "abc.def.ghi",
		"empty":   "",
		"forged":  "vs_" + strings.Repeat("A", 43),
		"jwt":     "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.",
	} {
		if code, _ := get(t, hs.URL, "/api/v1/projects", tok); code != 401 {
			t.Errorf("%s token accepted (%d)", name, code)
		}
	}
	if code, _ := post(t, hs.URL, "/api/v1/auth/signup", "", map[string]string{"email": "a@example.com", "password": "another long password"}); code != 409 {
		t.Errorf("duplicate signup: %d", code)
	}
	if code, _ := post(t, hs.URL, "/api/v1/auth/signup", "", map[string]string{"email": "c@example.com", "password": "short"}); code != 400 {
		t.Errorf("weak password accepted: %d", code)
	}
	if code, _ := post(t, hs.URL, "/api/v1/auth/login", "", map[string]string{"email": "a@example.com", "password": "wrong password here"}); code != 401 {
		t.Errorf("wrong password: %d", code)
	}
	if code, _ := post(t, hs.URL, "/api/v1/auth/login", "", map[string]string{"email": "nobody@example.com", "password": "correct horse battery"}); code != 401 {
		t.Errorf("unknown user: %d", code)
	}
	code, out := post(t, hs.URL, "/api/v1/auth/login", "", map[string]string{"email": "A@Example.com", "password": "correct horse battery"})
	if code != 200 {
		t.Fatalf("login (case-insensitive email): %d %v", code, out)
	}
	tok := out["token"].(string)
	if code, _ := get(t, hs.URL, "/api/v1/projects", tok); code != 200 {
		t.Fatalf("fresh session rejected: %d", code)
	}
	if code, _ := post(t, hs.URL, "/api/v1/auth/logout", tok, nil); code != 204 {
		t.Fatalf("logout: %d", code)
	}
	if code, _ := get(t, hs.URL, "/api/v1/projects", tok); code != 401 {
		t.Fatal("session must be invalid after logout")
	}
	// Per-account lockout after repeated failures.
	locked := false
	for range 12 {
		if code, _ := post(t, hs.URL, "/api/v1/auth/login", "", map[string]string{"email": "b@example.com", "password": "guess guess guess"}); code == 429 {
			locked = true
			break
		}
	}
	if !locked {
		t.Fatal("brute force was not rate limited")
	}
	e.srv.AllowSignup = false
	if code, _ := post(t, hs.URL, "/api/v1/auth/signup", "", map[string]string{"email": "d@example.com", "password": "correct horse battery"}); code != 403 {
		t.Errorf("signup must be refusable: %d", code)
	}
}

func TestPasswordHash(t *testing.T) {
	h := hashPassword("correct horse battery")
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") || !checkPassword(h, "correct horse battery") || checkPassword(h, "Correct horse battery") {
		t.Fatalf("argon2id round trip failed: %s", h)
	}
	if checkPassword("$argon2id$v=19$m=999999999,t=1,p=1$AAAA$AAAA", "x") {
		t.Fatal("hostile parameters must be refused")
	}
}

func TestNoSecretsInResponses(t *testing.T) {
	e := setup(t)
	hs, a := e.hs, e.a
	for _, p := range []string{"/api/v1/projects", "/api/v1/connections", "/api/v1/audit", "/api/v1/overview"} {
		_, body := get(t, hs.URL, p, a)
		if strings.Contains(body, "synthetic") || strings.Contains(strings.ToLower(body), "secret_sealed") || strings.Contains(body, "argon2") || strings.Contains(body, "password") {
			t.Fatalf("%s leaked credential material", p)
		}
	}
}
