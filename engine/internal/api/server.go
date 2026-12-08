// Package api is the engine's HTTP API for the dashboard. Every route is tenant-scoped
// on the server; the browser never receives provider credentials.
package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/ai"
	"github.com/franciscogfsm/Veyl/engine/internal/alert"
	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/crypto"
	"github.com/franciscogfsm/Veyl/engine/internal/delta"
	"github.com/franciscogfsm/Veyl/engine/internal/engine"
	"github.com/franciscogfsm/Veyl/engine/internal/mitigate"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/oauth"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/store"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

type Server struct {
	Eng         *engine.Engine
	Store       store.Store
	Keys        *crypto.Keyring
	OAuth       *oauth.Flow
	AdminToken  string // self-host: static bearer token mapped to AdminTenant
	AdminTenant string
	AppOrigin   string // dashboard origins, comma-separated; the first is the OAuth return target
	AllowSignup bool   // open email/password registration
	FirstSignup bool   // registration open only until the first account exists (owner setup)
	TrustProxy  bool   // behind Caddy: client IP from the proxy-appended X-Forwarded-For
	PublicURL   string // https://<api domain>; Log Drains deliver here. Empty: the request's host
	VercelAPI   string // override for sim mode
	VercelHTTP  *http.Client
	AI          *ai.Client      // OpenRouter; nil uses the public endpoint
	Alerts      *alert.Notifier // nil when no mail server is configured
	Log         *slog.Logger

	memMu    sync.Mutex
	memCache map[string]memEntry

	signupMu           sync.Mutex // serializes first-account sign-up
	authOnce           sync.Once
	ipLimit, userLimit *limiter
}

type memEntry struct {
	tenants []string
	at      time.Time
}

type principal struct {
	user   string
	tenant string
}

type ctxKey struct{}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Store.Ping(); err != nil {
			writeJSON(w, 503, map[string]string{"status": "database unavailable"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /oauth/vercel/callback", s.oauthCallback)
	mux.HandleFunc("GET /api/v1/auth/config", s.authConfig)
	mux.HandleFunc("POST /api/v1/auth/signup", s.signup)
	mux.HandleFunc("POST /api/v1/auth/login", s.login)
	mux.HandleFunc("POST "+engine.DrainPath+"{id}", s.drainIngest)

	auth := func(h func(http.ResponseWriter, *http.Request, principal)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			p, err := s.authenticate(r)
			if err != nil {
				writeErr(w, 401, "unauthorized")
				return
			}
			h(w, r, p)
		}
	}
	mux.HandleFunc("POST /api/v1/auth/logout", auth(s.logout))
	mux.HandleFunc("GET /api/v1/me", auth(s.me))
	mux.HandleFunc("GET /api/v1/overview", auth(s.overview))
	mux.HandleFunc("GET /api/v1/projects", auth(s.listProjects))
	mux.HandleFunc("POST /api/v1/projects", auth(s.createProject))
	mux.HandleFunc("DELETE /api/v1/projects/{id}", auth(s.deleteProject))
	mux.HandleFunc("GET /api/v1/projects/{id}/health", auth(s.health))
	mux.HandleFunc("PUT /api/v1/projects/{id}/mode", auth(s.setMode))
	mux.HandleFunc("POST /api/v1/projects/{id}/sensors", auth(s.installSensors))
	mux.HandleFunc("PUT /api/v1/projects/{id}/write", auth(s.grantWrite))
	mux.HandleFunc("GET /api/v1/projects/{id}/sensors/plan", auth(s.sensorPlan))
	mux.HandleFunc("POST /api/v1/projects/{id}/trap/check", auth(s.trapCheck))
	mux.HandleFunc("POST /api/v1/projects/{id}/drain", auth(s.enableDrain))
	mux.HandleFunc("DELETE /api/v1/projects/{id}/drain", auth(s.disableDrain))
	mux.HandleFunc("POST /api/v1/projects/{id}/drain/test", auth(s.testDrain))
	mux.HandleFunc("GET /api/v1/projects/{id}/traffic", auth(s.traffic))
	mux.HandleFunc("PUT /api/v1/projects/{id}/allowlist", auth(s.setAllowlist))
	mux.HandleFunc("POST /api/v1/projects/{id}/killswitch", auth(s.kill))
	mux.HandleFunc("DELETE /api/v1/projects/{id}/killswitch", auth(s.release))
	mux.HandleFunc("GET /api/v1/projects/{id}/guards", auth(s.guards))
	mux.HandleFunc("POST /api/v1/projects/{id}/guards", auth(s.promoteGuard))
	mux.HandleFunc("DELETE /api/v1/projects/{id}/guards/{family}", auth(s.demoteGuard))
	mux.HandleFunc("GET /api/v1/connections", auth(s.listConnections))
	mux.HandleFunc("POST /api/v1/connections/token", auth(s.tokenConnection))
	mux.HandleFunc("POST /api/v1/connections/oauth", auth(s.oauthStart))
	mux.HandleFunc("DELETE /api/v1/connections/{id}", auth(s.deleteConnection))
	mux.HandleFunc("GET /api/v1/connections/{id}/projects", auth(s.providerProjects))
	mux.HandleFunc("GET /api/v1/incidents", auth(s.listIncidents))
	mux.HandleFunc("GET /api/v1/incidents/{id}", auth(s.getIncident))
	mux.HandleFunc("POST /api/v1/incidents/{id}/label", auth(s.label))
	mux.HandleFunc("POST /api/v1/incidents/{id}/block", auth(s.blockIncident))
	mux.HandleFunc("DELETE /api/v1/incidents/{id}", auth(s.deleteIncident))
	mux.HandleFunc("POST /api/v1/incidents/{id}/explain", auth(s.explainIncident))
	mux.HandleFunc("GET /api/v1/ai", auth(s.aiSettings))
	mux.HandleFunc("PUT /api/v1/ai", auth(s.setAI))
	mux.HandleFunc("DELETE /api/v1/ai", auth(s.deleteAI))
	mux.HandleFunc("POST /api/v1/ai/ask", auth(s.askAI))
	mux.HandleFunc("GET /api/v1/alerts", auth(s.alertSettings))
	mux.HandleFunc("PUT /api/v1/alerts", auth(s.setAlerts))
	mux.HandleFunc("DELETE /api/v1/alerts", auth(s.deleteAlerts))
	mux.HandleFunc("POST /api/v1/alerts/test", auth(s.testAlert))
	mux.HandleFunc("GET /api/v1/delta", auth(s.delta))
	mux.HandleFunc("GET /api/v1/mitigations", auth(s.listMitigations))
	mux.HandleFunc("POST /api/v1/mitigations/{id}/{action}", auth(s.mitigationAction))
	mux.HandleFunc("GET /api/v1/audit", auth(s.audit))
	mux.HandleFunc("GET /api/v1/audit/verify", auth(s.auditVerify))
	mux.HandleFunc("GET /api/v1/live", auth(s.live))
	mux.HandleFunc("DELETE /api/v1/tenant", auth(s.eraseTenant))
	return s.middleware(mux)
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
		if o := r.Header.Get("Origin"); o != "" && slices.Contains(strings.Split(s.AppOrigin, ","), o) {
			h.Set("Access-Control-Allow-Origin", o)
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Veyl-Tenant")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
			h.Set("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(204)
			return
		}
		limit := int64(64 << 10)
		if strings.HasPrefix(r.URL.Path, engine.DrainPath) {
			limit = maxDrainBody
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) authenticate(r *http.Request) (principal, error) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok && r.URL.Path == "/api/v1/live" {
		tok = r.URL.Query().Get("access_token") // EventSource cannot set headers
	}
	if tok == "" {
		return principal{}, errors.New("no token")
	}
	if s.AdminToken != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(s.AdminToken)) == 1 {
		return principal{user: "admin", tenant: s.AdminTenant}, nil
	}
	if !strings.HasPrefix(tok, sessionPfx) || len(tok) > 100 {
		return principal{}, errors.New("unknown token")
	}
	user, err := s.Store.SessionUser(tokenHash(tok), time.Now())
	if err != nil {
		return principal{}, err
	}
	tenants, err := s.memberships(user)
	if err != nil || len(tenants) == 0 {
		return principal{}, errors.New("no tenant")
	}
	t := tenants[0]
	if want := r.Header.Get("X-Veyl-Tenant"); want != "" {
		if !slices.Contains(tenants, want) {
			return principal{}, errors.New("tenant not permitted")
		}
		t = want
	}
	return principal{user: user, tenant: t}, nil
}

func (s *Server) memberships(user string) ([]string, error) {
	s.memMu.Lock()
	if s.memCache == nil {
		s.memCache = map[string]memEntry{}
	}
	if e, ok := s.memCache[user]; ok && time.Since(e.at) < time.Minute {
		s.memMu.Unlock()
		return e.tenants, nil
	}
	s.memMu.Unlock()
	t, err := s.Store.Memberships(user)
	if err != nil {
		return nil, err
	}
	s.memMu.Lock()
	s.memCache[user] = memEntry{t, time.Now()}
	s.memMu.Unlock()
	return t, nil
}

// ---- helpers ----

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func decode(r *http.Request, v any) error {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errors.New("invalid JSON body")
	}
	return nil
}

func newID(prefix string) string {
	b := make([]byte, 10)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// project returns a tenant-owned project or writes 404. Cross-tenant IDs look absent.
func (s *Server) project(w http.ResponseWriter, r *http.Request, p principal) (store.Project, engine.Health, bool) {
	rec, h, ok := s.Eng.Project(r.PathValue("id"))
	if !ok || rec.TenantID != p.tenant {
		writeErr(w, 404, "project not found")
		return store.Project{}, engine.Health{}, false
	}
	return rec, h, true
}

func (s *Server) tenantProjects(p principal, filter string) []store.Project {
	var out []store.Project
	for _, rec := range s.Eng.Projects(p.tenant) {
		if filter == "" || rec.ID == filter {
			out = append(out, rec)
		}
	}
	return out
}

// incidents covers the last week (overview, delta, assistant); listIncidents takes any range.
func (s *Server) incidents(p principal, project string) []model.Incident {
	return s.incidentsIn(p, project, s.Eng.Now().Add(-7*24*time.Hour), time.Time{}, 2000)
}

// incidentsIn merges the detector's memory with the database, so a restart or an evicted
// source never hides history. Memory wins: it holds the live version.
func (s *Server) incidentsIn(p principal, project string, from, to time.Time, limit int) []model.Incident {
	now := s.Eng.Now()
	in := func(t time.Time) bool { return !t.Before(from) && (to.IsZero() || t.Before(to)) }
	var out []model.Incident
	seen := map[string]bool{}
	for _, rec := range s.tenantProjects(p, project) {
		for _, i := range s.Eng.Detect.Incidents(rec.ID) {
			seen[i.ID] = true
			if in(i.LastSeen) {
				out = append(out, i)
			}
		}
	}
	stored, err := s.Store.ListIncidents(p.tenant, project, from, to, limit) // tenant-scoped in SQL
	if err != nil {
		slog.Warn("list stored incidents", "err", err)
	}
	for _, i := range stored {
		if seen[i.ID] {
			continue
		}
		if i.Status == "open" && now.Sub(i.LastSeen) > 30*time.Minute { // was open when the engine stopped
			i.Status = "closed"
		}
		out = append(out, i)
	}
	slices.SortFunc(out, func(a, b model.Incident) int { return b.LastSeen.Compare(a.LastSeen) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// timeRange reads ?from= and ?to= (RFC 3339). A missing from is def before now; a missing to is open.
func timeRange(q url.Values, now time.Time, def time.Duration) (from, to time.Time, err error) {
	from = now.Add(-def)
	if v := q.Get("from"); v != "" {
		if from, err = time.Parse(time.RFC3339, v); err != nil {
			return from, to, errors.New("from must be an RFC 3339 time, like 2026-12-01T00:00:00Z")
		}
	}
	if v := q.Get("to"); v != "" {
		if to, err = time.Parse(time.RFC3339, v); err != nil {
			return from, to, errors.New("to must be an RFC 3339 time, like 2026-12-02T00:00:00Z")
		}
	}
	return from, to, nil
}

func (s *Server) auditLog(p principal, project, action string, d map[string]string) {
	_, _ = s.Eng.Audit.Append(p.tenant, project, p.user, action, d)
}

// ---- handlers ----

func (s *Server) me(w http.ResponseWriter, r *http.Request, p principal) {
	tenants := []string{p.tenant}
	if p.user != "admin" {
		tenants, _ = s.memberships(p.user)
	}
	writeJSON(w, 200, map[string]any{"user": p.user, "tenant": p.tenant, "tenants": tenants,
		"oauth": map[string]bool{"read": s.OAuth != nil && s.OAuth.Read.Configured(), "write": s.OAuth != nil && s.OAuth.Write.Configured()}})
}

type projectView struct {
	store.Project
	Health engine.Health `json:"health"`
}

func (s *Server) listProjects(w http.ResponseWriter, r *http.Request, p principal) {
	out := []projectView{}
	for _, rec := range s.tenantProjects(p, "") {
		_, h, _ := s.Eng.Project(rec.ID)
		out = append(out, projectView{rec, h})
	}
	writeJSON(w, 200, out)
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request, p principal) {
	pid := r.URL.Query().Get("project")
	incs := s.incidents(p, pid)
	rep := s.deltaFor(p, pid, incs)
	open, pending := 0, 0
	for _, i := range incs {
		if i.Status == "open" {
			open++
		}
	}
	for _, m := range s.Eng.Mit.List(p.tenant, pid) {
		if m.Status == model.MitProposed {
			pending++
		}
	}
	recent := incs
	if len(recent) > 8 {
		recent = recent[:8]
	}
	writeJSON(w, 200, map[string]any{"delta": rep, "openIncidents": open, "pendingApprovals": pending, "recent": recent, "projects": len(s.tenantProjects(p, ""))})
}

func (s *Server) deltaFor(p principal, pid string, incs []model.Incident) delta.Report {
	// Merge per-project stats so a tenant-wide view never double counts.
	merged := delta.Compute(incs, s.Eng.Detect.Stats(""))
	for _, rec := range s.tenantProjects(p, pid) {
		f := delta.Compute(nil, s.Eng.Detect.Stats(rec.ID)).Firewall
		merged.Firewall.SystemMitigated += f.SystemMitigated
		merged.Firewall.CustomerMitigated += f.CustomerMitigated
		merged.Firewall.VeylMitigated += f.VeylMitigated
		merged.Firewall.SensorObserved += f.SensorObserved
		merged.Firewall.MitigatedSources += f.MitigatedSources
		merged.Firewall.SensorSources += f.SensorSources
	}
	return merged
}

func (s *Server) delta(w http.ResponseWriter, r *http.Request, p principal) {
	pid := r.URL.Query().Get("project")
	writeJSON(w, 200, s.deltaFor(p, pid, s.incidents(p, pid)))
}

func (s *Server) health(w http.ResponseWriter, r *http.Request, p principal) {
	rec, h, ok := s.project(w, r, p)
	if !ok {
		return
	}
	pol, _ := s.Eng.Mit.Policy(rec.ID)
	writeJSON(w, 200, map[string]any{"project": rec, "health": h, "killed": pol.Killed, "mode": pol.Mode,
		"ttl": pol.TTL.String(), "maxPerHour": pol.MaxPerHour, "maxIPs": pol.MaxIPs})
}

func (s *Server) setMode(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	var body struct {
		Mode model.Mode `json:"mode"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !slices.Contains([]model.Mode{model.ModeShadow, model.ModeApproval, model.ModeEnforce}, body.Mode) {
		writeErr(w, 400, "mode must be shadow, approval or enforce")
		return
	}
	if err := s.Eng.Mit.SetMode(rec.ID, body.Mode, p.user); err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	s.Eng.UpdateRecord(rec.ID, func(x *store.Project) { x.Mode = body.Mode })
	writeJSON(w, 200, map[string]string{"mode": string(body.Mode)})
}

func (s *Server) sensorPlan(w http.ResponseWriter, r *http.Request, p principal) {
	rec, h, ok := s.project(w, r, p)
	if !ok {
		return
	}
	other := h.RulesUsed - len(h.SensorRules)
	if h.EnforceRule {
		other--
	}
	plan := sensor.Compile(h.RuleLimit, max(0, other), !sensor.EnforceViaIPBlocks(h.RuleLimit), nil)
	plan.AddTrap(rec.ID)
	type ruleView struct {
		Name     string   `json:"name"`
		Families []string `json:"families"`
		Rule     any      `json:"rule"`
	}
	var rules []ruleView
	for _, cr := range plan.Rules {
		rules = append(rules, ruleView{cr.Rule.Name, cr.Families, cr.Rule})
	}
	fams := []map[string]any{}
	for _, f := range sensor.Families {
		fams = append(fams, map[string]any{"id": f.ID, "title": f.Title, "description": f.Description, "experimental": f.Experimental, "weight": f.Weight})
	}
	writeJSON(w, 200, map[string]any{"project": rec.ID, "plan": plan, "rules": rules, "families": fams, "planAssumed": rec.Plan})
}

func (s *Server) installSensors(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	var body struct {
		Families []string `json:"families"`
		Confirm  bool     `json:"confirm"`
	}
	if err := decode(r, &body); err != nil || !body.Confirm {
		writeErr(w, 400, "installing sensor rules modifies your firewall configuration; send confirm: true")
		return
	}
	res, err := s.Eng.Mit.InstallSensors(r.Context(), rec.ID, p.user, body.Families)
	s.Eng.RefreshConfigSoon(rec.ID) // also after a partial install: show what is actually in the firewall
	if err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) setAllowlist(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	var body struct {
		Entries []string `json:"entries"`
	}
	if err := decode(r, &body); err != nil || len(body.Entries) > 1000 {
		writeErr(w, 400, "entries must be a list of IPs or CIDRs (max 1000)")
		return
	}
	for _, e := range body.Entries {
		if _, err := netip.ParsePrefix(e); err != nil {
			if _, err := netip.ParseAddr(e); err != nil {
				writeErr(w, 400, "invalid entry: "+truncate(e, 60))
				return
			}
		}
	}
	if err := s.Eng.Mit.SetAllowlist(r.Context(), rec.ID, engine.ParseAllowlist(body.Entries), p.user); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	s.Eng.UpdateRecord(rec.ID, func(x *store.Project) { x.Allowlist = body.Entries })
	writeJSON(w, 200, map[string]any{"entries": body.Entries})
}

func (s *Server) kill(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	if err := s.Eng.Mit.KillSwitch(r.Context(), rec.ID, p.user); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	s.Eng.UpdateRecord(rec.ID, func(x *store.Project) { x.Mode = model.ModeShadow })
	writeJSON(w, 200, map[string]any{"killed": true, "mode": "shadow"})
}

func (s *Server) release(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	if err := s.Eng.Mit.Release(rec.ID, p.user); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"killed": false, "mode": "shadow"})
}

func (s *Server) listIncidents(w http.ResponseWriter, r *http.Request, p principal) {
	q := r.URL.Query()
	from, to, err := timeRange(q, s.Eng.Now(), 30*24*time.Hour)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	limit := 5000
	if n, err := strconv.Atoi(q.Get("limit")); err == nil && n > 0 && n < limit {
		limit = n
	}
	out := []model.Incident{}
	for _, i := range s.incidentsIn(p, q.Get("project"), from, to, 20000) {
		if c := q.Get("confidence"); c != "" && string(i.Confidence) != c {
			continue
		}
		if d := q.Get("delta"); d != "" && string(i.Delta) != d {
			continue
		}
		if st := q.Get("status"); st != "" && i.Status != st {
			continue
		}
		if q.Get("shadow") == "1" && i.Shadow == nil {
			continue
		}
		i.Timeline = nil // list view stays small; detail returns the timeline
		out = append(out, i)
	}
	if len(out) > limit {
		out = out[:limit]
	}
	writeJSON(w, 200, out)
}

func (s *Server) findIncident(p principal, id string) (model.Incident, bool) {
	for _, rec := range s.tenantProjects(p, "") {
		for _, i := range s.Eng.Detect.Incidents(rec.ID) {
			if i.ID == id {
				return i, true
			}
		}
	}
	i, err := s.Store.GetIncident(p.tenant, id)
	return i, err == nil
}

func (s *Server) getIncident(w http.ResponseWriter, r *http.Request, p principal) {
	i, ok := s.findIncident(p, r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "incident not found")
		return
	}
	var mits []model.Mitigation
	for _, m := range s.mitigationsIn(p, i.ProjectID, i.FirstSeen.Add(-time.Hour), time.Time{}) {
		if m.IncidentID == i.ID || m.Source == i.Source {
			mits = append(mits, m)
		}
	}
	i.Outlook = s.Eng.Detect.Outlook(i.ProjectID, i.Source, i.ID)
	writeJSON(w, 200, map[string]any{"incident": i, "mitigations": mits})
}

func (s *Server) label(w http.ResponseWriter, r *http.Request, p principal) {
	i, ok := s.findIncident(p, r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "incident not found")
		return
	}
	var body struct {
		Label model.Label `json:"label"`
	}
	if err := decode(r, &body); err != nil || !slices.Contains([]model.Label{model.LabelMalicious, model.LabelLegitimate, model.LabelUncertain, model.LabelNone}, body.Label) {
		writeErr(w, 400, "label must be malicious, legitimate, uncertain or empty")
		return
	}
	updated, ok := s.Eng.Detect.Label(i.ProjectID, i.Source, body.Label, time.Now())
	if !ok || updated.ID != i.ID { // an earlier incident, no longer the live one in memory
		i.Label = body.Label
		updated = i
	}
	_ = s.Store.PutIncident(updated)
	s.auditLog(p, i.ProjectID, "incident.labelled", map[string]string{"incident": i.ID, "label": string(body.Label)})
	writeJSON(w, 200, updated)
}

// deleteIncident removes an incident (a test, say) and lifts any live block on its source.
func (s *Server) deleteIncident(w http.ResponseWriter, r *http.Request, p principal) {
	i, ok := s.findIncident(p, r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "incident not found")
		return
	}
	for _, m := range s.Eng.Mit.List(p.tenant, i.ProjectID) {
		if m.Source == i.Source && (m.Status == model.MitApplied || m.Status == model.MitApproved) {
			if err := s.Eng.Mit.Rollback(r.Context(), m.ID, p.user); err != nil {
				writeErr(w, statusFor(err), "could not unblock the source first: "+err.Error())
				return
			}
		}
	}
	s.Eng.Detect.Forget(i.ProjectID, i.Source, i.ID)
	if err := s.Store.DeleteIncident(p.tenant, i.ID); err != nil {
		writeErr(w, 500, "delete failed")
		return
	}
	s.auditLog(p, i.ProjectID, "incident.deleted", map[string]string{"incident": i.ID, "source": i.Source})
	writeJSON(w, 200, map[string]string{"deleted": i.ID})
}

// blockIncident denies the incident's source for one TTL, in any mode, on a person's say-so.
func (s *Server) blockIncident(w http.ResponseWriter, r *http.Request, p principal) {
	i, ok := s.findIncident(p, r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "incident not found")
		return
	}
	m, err := s.Eng.Mit.Block(r.Context(), i, p.user)
	switch {
	case m != nil && m.Status == model.MitSuppressed:
		writeErr(w, 409, m.Reason)
	case err != nil:
		writeErr(w, statusFor(err), err.Error())
	case m == nil:
		writeErr(w, 409, "this source is already blocked")
	default:
		writeJSON(w, 200, m)
	}
}

func (s *Server) listMitigations(w http.ResponseWriter, r *http.Request, p principal) {
	q := r.URL.Query()
	from, to, err := timeRange(q, s.Eng.Now(), 30*24*time.Hour)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, s.mitigationsIn(p, q.Get("project"), from, to))
}

// mitigationsIn lists blocks and proposals active at some point in [from, to): live ones from
// the manager, finished ones from the database.
func (s *Server) mitigationsIn(p principal, project string, from, to time.Time) []model.Mitigation {
	out := []model.Mitigation{}
	seen := map[string]bool{}
	for _, m := range s.Eng.Mit.List(p.tenant, project) {
		seen[m.ID] = true
		if !m.ExpiresAt.Before(from) && (to.IsZero() || m.CreatedAt.Before(to)) {
			out = append(out, m)
		}
	}
	stored, err := s.Store.MitigationHistory(p.tenant, project, from, to, 5000)
	if err != nil {
		slog.Warn("list stored mitigations", "err", err)
	}
	for _, m := range stored {
		if !seen[m.ID] {
			out = append(out, m)
		}
	}
	slices.SortFunc(out, func(a, b model.Mitigation) int { return b.CreatedAt.Compare(a.CreatedAt) })
	return out
}

func (s *Server) mitigationAction(w http.ResponseWriter, r *http.Request, p principal) {
	m, ok := s.Eng.Mit.Get(r.PathValue("id"))
	if !ok || m.TenantID != p.tenant {
		writeErr(w, 404, "mitigation not found")
		return
	}
	var err error
	switch r.PathValue("action") {
	case "approve":
		err = s.Eng.Mit.Approve(r.Context(), m.ID, p.user)
	case "reject":
		err = s.Eng.Mit.Reject(m.ID, p.user)
	case "rollback":
		err = s.Eng.Mit.Rollback(r.Context(), m.ID, p.user)
	default:
		writeErr(w, 404, "unknown action")
		return
	}
	if err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	m, _ = s.Eng.Mit.Get(m.ID)
	writeJSON(w, 200, m)
}

func (s *Server) audit(w http.ResponseWriter, r *http.Request, p principal) {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if n <= 0 || n > 1000 {
		n = 200
	}
	out := s.Eng.Audit.List(p.tenant, n)
	if out == nil {
		out = []audit.Entry{}
	}
	writeJSON(w, 200, out)
}

func (s *Server) auditVerify(w http.ResponseWriter, r *http.Request, p principal) {
	ok, at := audit.Verify(s.Eng.Audit.Tail())
	writeJSON(w, 200, map[string]any{"valid": ok, "brokenAtSeq": at,
		"scope": "in-memory chain tail (all tenants share one chain; only the verdict is returned)"})
}

func (s *Server) live(w http.ResponseWriter, r *http.Request, p principal) {
	fl, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Connection", "keep-alive")
	ch, cancel := s.Eng.Subscribe(p.tenant)
	defer cancel()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	fmt.Fprint(w, ": connected\n\n")
	for _, ev := range s.Eng.Backlog(p.tenant, s.Eng.Now().Add(-30*time.Minute)) { // a reload keeps the last half hour
		b, _ := json.Marshal(ev)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, b)
	}
	fl.Flush()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		case ev := <-ch:
			b, _ := json.Marshal(ev)
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, b)
			fl.Flush()
		}
	}
}

// ---- connections & onboarding ----

type connectionView struct {
	ID        string    `json:"id"`
	Access    string    `json:"access"`
	Method    string    `json:"method"`
	TeamID    string    `json:"teamId"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"createdAt"`
	Usable    bool      `json:"usable"` // decrypts with the current key (false after a key change)
}

func viewConn(c store.Connection) connectionView {
	return connectionView{ID: c.ID, Access: c.Access, Method: c.Method, TeamID: c.TeamID, Label: c.Label, CreatedAt: c.CreatedAt}
}

func (s *Server) listConnections(w http.ResponseWriter, r *http.Request, p principal) {
	cs, err := s.Store.ListConnections(p.tenant)
	if err != nil {
		writeErr(w, 500, "storage error")
		return
	}
	out := []connectionView{}
	for _, c := range cs {
		if c.Provider == aiProvider || c.Provider == alertProvider {
			continue
		}
		v := viewConn(c)
		_, err := s.Keys.Open(c.Sealed, c.ID)
		v.Usable = err == nil
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}

func (s *Server) client(c store.Connection) (*vercel.Client, error) {
	ts, err := s.OAuth.TokenSource(c, s.Keys, s.Store)
	if err != nil {
		return nil, err
	}
	return vercel.New(s.VercelAPI, s.VercelHTTP, ts, c.TeamID), nil
}

// tokenConnection is the documented fallback when OAuth is unavailable: a Vercel access
// token scoped to the team, validated before anything is stored.
func (s *Server) tokenConnection(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Token  string `json:"token"`
		TeamID string `json:"teamId"`
		Access string `json:"access"`
		Label  string `json:"label"`
	}
	if err := decode(r, &body); err != nil || len(body.Token) < 20 || len(body.Token) > 512 || (body.Access != "read" && body.Access != "write") {
		writeErr(w, 400, "token (20-512 chars) and access (read|write) are required")
		return
	}
	c := store.Connection{ID: newID("conn_"), TenantID: p.tenant, Provider: "vercel", Access: body.Access, Method: "token",
		TeamID: body.TeamID, Label: truncate(body.Label, 80), CreatedAt: time.Now().UTC()}
	sealed, err := oauth.Seal(s.Keys, c.ID, oauth.Secret{Token: body.Token})
	if err != nil {
		writeErr(w, 500, "encryption error")
		return
	}
	c.Sealed = sealed
	if c.TeamID == "" { // most tokens see exactly one team; ask only when there is a real choice
		cl, err := s.client(c)
		if err != nil {
			writeErr(w, 500, "credential error")
			return
		}
		teams, err := cl.ListTeams(r.Context())
		if err != nil {
			writeErr(w, 400, "token validation failed: "+safeErr(err))
			return
		}
		if len(teams) > 1 {
			writeJSON(w, 409, map[string]any{"error": "this token can access several teams; pick one", "teams": teams})
			return
		}
		if len(teams) == 1 {
			c.TeamID = teams[0].ID
		}
	}
	if _, err := s.listProviderProjects(r.Context(), c); err != nil {
		writeErr(w, 400, "token validation failed: "+safeErr(err))
		return
	}
	if err := s.Store.PutConnection(c); err != nil {
		writeErr(w, 500, "storage error")
		return
	}
	s.auditLog(p, "", "connection.created", map[string]string{"id": c.ID, "method": "token", "access": c.Access})
	writeJSON(w, 201, viewConn(c))
}

func (s *Server) oauthStart(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Access string `json:"access"`
	}
	if err := decode(r, &body); err != nil || (body.Access != "read" && body.Access != "write") {
		writeErr(w, 400, "access must be read or write")
		return
	}
	if s.OAuth == nil {
		writeErr(w, 501, "oauth not configured; use a scoped access token")
		return
	}
	u, err := s.OAuth.Start(p.tenant, p.user, body.Access)
	if err != nil {
		writeErr(w, 501, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"url": u})
}

func (s *Server) oauthCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	back := strings.Split(s.AppOrigin, ",")[0] + "/app/connect"
	if q.Get("error") != "" || s.OAuth == nil {
		http.Redirect(w, r, back+"?error=denied", http.StatusFound)
		return
	}
	tenant, access, sec, err := s.OAuth.Finish(r.Context(), q.Get("state"), q.Get("code"))
	if err != nil {
		s.Log.Warn("oauth callback", "err", safeErr(err))
		http.Redirect(w, r, back+"?error=exchange", http.StatusFound)
		return
	}
	c := store.Connection{ID: newID("conn_"), TenantID: tenant, Provider: "vercel", Access: access, Method: "oauth", CreatedAt: time.Now().UTC(), Label: "Sign in with Vercel"}
	if c.Sealed, err = oauth.Seal(s.Keys, c.ID, sec); err != nil || s.Store.PutConnection(c) != nil {
		http.Redirect(w, r, back+"?error=storage", http.StatusFound)
		return
	}
	_, _ = s.Eng.Audit.Append(tenant, "", "oauth", "connection.created", map[string]string{"id": c.ID, "method": "oauth", "access": access})
	http.Redirect(w, r, back+"?connection="+url.QueryEscape(c.ID), http.StatusFound)
}

func (s *Server) listProviderProjects(ctx context.Context, c store.Connection) ([]map[string]string, error) {
	cl, err := s.client(c)
	if err != nil {
		return nil, err
	}
	return cl.ListProjects(ctx)
}

func (s *Server) providerProjects(w http.ResponseWriter, r *http.Request, p principal) {
	c, err := s.vercelConn(p.tenant, r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "connection not found")
		return
	}
	list, err := s.listProviderProjects(r.Context(), c)
	if err != nil {
		writeErr(w, 502, "provider error: "+safeErr(err))
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) deleteConnection(w http.ResponseWriter, r *http.Request, p principal) {
	c, err := s.vercelConn(p.tenant, r.PathValue("id"))
	if err != nil {
		writeErr(w, 404, "connection not found")
		return
	}
	for _, rec := range s.tenantProjects(p, "") {
		if rec.ReadConnectionID == c.ID || rec.WriteConnectionID == c.ID {
			writeErr(w, 409, "disconnect projects using this connection first")
			return
		}
	}
	revoked := "not applicable (static token: revoke it in Vercel account settings)"
	if c.Method == "oauth" && s.OAuth != nil {
		if raw, err := s.Keys.Open(c.Sealed, c.ID); err == nil {
			var sec oauth.Secret
			_ = json.Unmarshal(raw, &sec)
			clear(raw)
			if err := s.OAuth.Revoke(r.Context(), c.Access, sec); err != nil {
				revoked = "failed: revoke manually in Vercel"
			} else {
				revoked = "revoked"
			}
		}
	}
	if err := s.Store.DeleteConnection(p.tenant, c.ID); err != nil {
		writeErr(w, 500, "storage error")
		return
	}
	s.auditLog(p, "", "connection.deleted", map[string]string{"id": c.ID, "revocation": revoked})
	writeJSON(w, 200, map[string]string{"deleted": c.ID, "revocation": revoked})
}

func (s *Server) createProject(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		ConnectionID      string `json:"connectionId"`
		WriteConnectionID string `json:"writeConnectionId"`
		ProviderProjectID string `json:"providerProjectId"`
		Name              string `json:"name"`
		Plan              string `json:"plan"`
	}
	if err := decode(r, &body); err != nil || body.ConnectionID == "" || body.ProviderProjectID == "" || len(body.ProviderProjectID) > 100 {
		writeErr(w, 400, "connectionId and providerProjectId are required")
		return
	}
	if _, ok := sensor.PlanLimits[body.Plan]; !ok {
		body.Plan = "pro"
	}
	rc, err := s.vercelConn(p.tenant, body.ConnectionID)
	if err != nil {
		writeErr(w, 404, "connection not found")
		return
	}
	read, err := s.client(rc)
	if err != nil {
		writeErr(w, 500, "credential error")
		return
	}
	if _, err := read.GetConfig(r.Context(), body.ProviderProjectID); err != nil {
		writeErr(w, 400, "cannot read firewall configuration: "+safeErr(err)+" (needs Firewall: Read Only)")
		return
	}
	var write *vercel.Client
	if body.WriteConnectionID != "" {
		wc, err := s.vercelConn(p.tenant, body.WriteConnectionID)
		if err != nil || wc.Access != "write" {
			writeErr(w, 400, "write connection not found or not write-scoped")
			return
		}
		if write, err = s.client(wc); err != nil {
			writeErr(w, 500, "credential error")
			return
		}
	}
	// Connecting a Vercel project this tenant already has refreshes its credentials instead of adding a
	// copy: settings and history stay, and it restarts in Shadow Mode until write access is granted again.
	for _, ex := range s.tenantProjects(p, "") {
		if ex.ProviderProjectID != body.ProviderProjectID {
			continue
		}
		ex.ReadConnectionID, ex.WriteConnectionID, ex.Plan, ex.Mode = rc.ID, body.WriteConnectionID, body.Plan, model.ModeShadow
		if body.Name != "" {
			ex.Name = truncate(body.Name, 80)
		}
		if err := s.Store.PutProject(ex); err != nil {
			writeErr(w, 500, "storage error")
			return
		}
		s.Eng.RemoveProject(ex.ID)
		s.Eng.AddProject(ex, read, write)
		s.auditLog(p, ex.ID, "project.reconnected", map[string]string{"provider_project": ex.ProviderProjectID, "write": fmt.Sprint(write != nil), "mode": "shadow"})
		writeJSON(w, 200, ex)
		return
	}
	rec := store.Project{ID: newID("prj_"), TenantID: p.tenant, ReadConnectionID: rc.ID, WriteConnectionID: body.WriteConnectionID,
		ProviderProjectID: body.ProviderProjectID, Name: truncate(body.Name, 80), Plan: body.Plan, Mode: model.ModeShadow, CreatedAt: time.Now().UTC()}
	if err := s.Store.PutProject(rec); err != nil {
		writeErr(w, 500, "storage error")
		return
	}
	s.Eng.AddProject(rec, read, write)
	s.auditLog(p, rec.ID, "project.connected", map[string]string{"provider_project": rec.ProviderProjectID, "write": fmt.Sprint(write != nil), "mode": "shadow"})
	writeJSON(w, 201, rec)
}

// grantWrite attaches write access to an existing project: a write-scoped connection, or the
// project's own token connection (a Vercel token already carries write; this is the explicit opt-in).
func (s *Server) grantWrite(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	var body struct {
		ConnectionID string `json:"connectionId"`
	}
	if err := decode(r, &body); err != nil || body.ConnectionID == "" {
		writeErr(w, 400, "connectionId is required")
		return
	}
	c, err := s.vercelConn(p.tenant, body.ConnectionID)
	if err != nil {
		writeErr(w, 404, "connection not found")
		return
	}
	if c.Access != "write" {
		if c.Method != "token" || c.ID != rec.ReadConnectionID {
			writeErr(w, 400, "connection is not write-scoped")
			return
		}
		raw, err := s.Keys.Open(c.Sealed, c.ID)
		if err != nil {
			writeErr(w, 500, "credential error")
			return
		}
		var sec oauth.Secret
		_ = json.Unmarshal(raw, &sec)
		c.ID, c.Access, c.Label, c.CreatedAt = newID("conn_"), "write", "Scoped token (sensors)", time.Now().UTC()
		if c.Sealed, err = oauth.Seal(s.Keys, c.ID, sec); err != nil || s.Store.PutConnection(c) != nil {
			writeErr(w, 500, "storage error")
			return
		}
		s.auditLog(p, "", "connection.created", map[string]string{"id": c.ID, "method": "token", "access": "write"})
	}
	cl, err := s.client(c)
	if err != nil {
		writeErr(w, 500, "credential error")
		return
	}
	if _, err := cl.GetConfig(r.Context(), rec.ProviderProjectID); err != nil {
		writeErr(w, 400, "cannot read this project with that connection: "+safeErr(err))
		return
	}
	rec, _ = s.Eng.SetWrite(rec.ID, c.ID, cl)
	s.auditLog(p, rec.ID, "project.write_granted", map[string]string{"connection": c.ID})
	writeJSON(w, 200, rec)
}

func (s *Server) deleteProject(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	// Another entry for the same Vercel project (a duplicate from before reconnects were merged) still
	// relies on those rules, so they stay until the last entry goes.
	shared := false
	for _, ex := range s.tenantProjects(p, "") {
		shared = shared || ex.ID != rec.ID && ex.ProviderProjectID == rec.ProviderProjectID
	}
	var removed []string
	drains := 0
	if r.URL.Query().Get("uninstall") == "true" && rec.WriteConnectionID != "" {
		var err error
		if cl := s.Eng.WriteClient(rec.ID); cl != nil {
			if drains, err = removeDrains(r.Context(), cl, rec.ID); err != nil {
				writeErr(w, 502, "could not remove the Veyl Log Drain: "+safeErr(err)+". Project kept connected.")
				return
			}
		}
		if !shared {
			if removed, err = s.Eng.Mit.Uninstall(r.Context(), rec.ID, p.user); err != nil {
				writeErr(w, 502, "could not remove Veyl rules: "+safeErr(err)+". Project kept connected.")
				return
			}
		}
	}
	s.Eng.RemoveProject(rec.ID)
	if err := s.Store.DeleteProject(p.tenant, rec.ID); err != nil {
		writeErr(w, 500, "storage error")
		return
	}
	s.auditLog(p, rec.ID, "project.disconnected", map[string]string{"removed_rules": strings.Join(removed, ",")})
	writeJSON(w, 200, map[string]any{"deleted": rec.ID, "removedRules": removed, "removedDrains": drains})
}

func (s *Server) eraseTenant(w http.ResponseWriter, r *http.Request, p principal) {
	if r.URL.Query().Get("confirm") != p.tenant {
		writeErr(w, 400, "pass ?confirm=<tenant id> to permanently erase all tenant data")
		return
	}
	for _, rec := range s.tenantProjects(p, "") {
		s.Eng.RemoveProject(rec.ID)
	}
	if err := s.Store.DeleteTenantData(p.tenant); err != nil {
		writeErr(w, 500, "storage error")
		return
	}
	aiMem.Purge(p.tenant)
	s.auditLog(p, "", "tenant.erased", nil)
	writeJSON(w, 200, map[string]string{"erased": p.tenant})
}

func statusFor(err error) int {
	switch {
	case errors.Is(err, mitigate.ErrNotFound):
		return 404
	case errors.Is(err, mitigate.ErrNoWrite):
		return 403
	case errors.Is(err, mitigate.ErrKilled), errors.Is(err, mitigate.ErrCapacity):
		return 409
	}
	return 502
}

// safeErr returns a short, credential-free description of a provider error.
func safeErr(err error) string {
	var ae *vercel.APIError
	if errors.As(err, &ae) {
		return fmt.Sprintf("Vercel API returned %d %s", ae.Status, ae.Code)
	}
	return truncate(strings.ReplaceAll(err.Error(), "Bearer", "[redacted]"), 120)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
