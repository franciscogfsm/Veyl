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
	"github.com/franciscogfsm/Veyl/engine/internal/detect"
	"github.com/franciscogfsm/Veyl/engine/internal/engine"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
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
	return send(t, "POST", base, path, tok, body)
}

func send(t *testing.T, method, base, path, tok string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	req, _ := http.NewRequest(method, base+path, bytes.NewReader(b))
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

// Owner setup: sign-up stays open only until the first account exists.
func TestFirstSignupOnly(t *testing.T) {
	st := store.NewMemory()
	srv := &Server{Eng: engine.New(engine.DefaultOptions(), st, slog.New(slog.NewTextHandler(io.Discard, nil))), Store: st, FirstSignup: true,
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	hs := httptest.NewServer(srv.Handler())
	defer hs.Close()
	if _, body := get(t, hs.URL, "/api/v1/auth/config", ""); !strings.Contains(body, `"setup":true`) || !strings.Contains(body, `"signup":true`) {
		t.Fatalf("fresh deployment must allow the owner to sign up: %s", body)
	}
	signup(t, hs.URL, "owner@example.com")
	if code, _ := post(t, hs.URL, "/api/v1/auth/signup", "", map[string]string{"email": "late@example.com", "password": "correct horse battery"}); code != 403 {
		t.Fatalf("second sign-up must be refused: %d", code)
	}
	if _, body := get(t, hs.URL, "/api/v1/auth/config", ""); !strings.Contains(body, `"setup":false`) || !strings.Contains(body, `"signup":false`) || !strings.Contains(body, `"oauth":{"read":false,"write":false}`) {
		t.Fatalf("config after owner sign-up: %s", body)
	}
}

// A plain token onboards with no team ID, and write access attaches to the existing project
// (no duplicate project, no OAuth app), after which sensors install.
func TestTokenOnboarding(t *testing.T) {
	e := setup(t)
	hs, a := e.hs, e.a
	code, conn := post(t, hs.URL, "/api/v1/connections/token", a, map[string]string{"token": "vercel-token-0123456789abcdef", "access": "read"})
	if code != 201 || conn["teamId"] != "team_sim" {
		t.Fatalf("token connect: %d %v", code, conn)
	}
	// setup already connected prj_a for this tenant: connecting it again refreshes that record, no duplicate.
	code, prj := post(t, hs.URL, "/api/v1/projects", a, map[string]string{"connectionId": conn["id"].(string), "providerProjectId": "prj_a", "name": "a"})
	if code != 200 || prj["id"] != "prj_a" || prj["read_connection_id"] != conn["id"] {
		t.Fatalf("reconnect project: %d %v", code, prj)
	}
	id := prj["id"].(string)
	if code, out := send(t, "PUT", hs.URL, "/api/v1/projects/"+id+"/write", e.b, map[string]string{"connectionId": conn["id"].(string)}); code != 404 {
		t.Fatalf("other tenant granted write: %d %v", code, out)
	}
	code, out := send(t, "PUT", hs.URL, "/api/v1/projects/"+id+"/write", a, map[string]string{"connectionId": conn["id"].(string)})
	if code != 200 || out["id"] != id || out["write_connection_id"] == conn["id"] {
		t.Fatalf("grant write: %d %v", code, out)
	}
	if code, out := post(t, hs.URL, "/api/v1/projects/"+id+"/sensors", a, map[string]bool{"confirm": true}); code != 200 {
		t.Fatalf("sensors after grant: %d %v", code, out)
	}
	if _, body := get(t, hs.URL, "/api/v1/projects", a); strings.Count(body, `"name":"a"`) != 1 { // setup also registers a fixture prj_a
		t.Fatalf("expected exactly one project record: %s", body)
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

func TestIncidentsSurviveRestart(t *testing.T) {
	e := setup(t)
	_, before := get(t, e.hs.URL, "/api/v1/incidents", e.a)
	var want []model.Incident
	_ = json.Unmarshal([]byte(before), &want)
	if len(want) == 0 {
		t.Fatal("setup produced no incidents")
	}
	e.srv.Eng.Detect = detect.New(detect.DefaultConfig()) // what a restart leaves: an empty detector, a full database
	_, after := get(t, e.hs.URL, "/api/v1/incidents", e.a)
	var got []model.Incident
	_ = json.Unmarshal([]byte(after), &got)
	if len(got) != len(want) {
		t.Fatalf("after restart: %d incidents, before %d", len(got), len(want))
	}
	if code, _ := get(t, e.hs.URL, "/api/v1/incidents/"+want[0].ID, e.a); code != 200 {
		t.Fatalf("stored incident detail: %d", code)
	}
	day := want[0].LastSeen.Add(24 * time.Hour).Format(time.RFC3339)
	if _, body := get(t, e.hs.URL, "/api/v1/incidents?from="+day, e.a); strings.TrimSpace(body) != "[]" {
		t.Fatalf("a later period must be empty: %s", body[:min(200, len(body))])
	}
	if code, _ := get(t, e.hs.URL, "/api/v1/incidents?from=yesterday", e.a); code != 400 {
		t.Fatalf("bad from must be 400, got %d", code)
	}
}
