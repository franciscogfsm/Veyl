package api

import (
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/ai"
	mdl "github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/store"
)

// The tenant's OpenRouter key is a sealed connection with a fixed ID. Vercel handlers refuse it
// (vercelConn), so it can never be sent to Vercel as a token.
const aiProvider = "openrouter"

func aiConnID(tenant string) string { return "ai_" + tenant }

var (
	modelID = regexp.MustCompile(`^[a-z0-9._~-]+/[a-zA-Z0-9._:~-]+$`)
	// Only OpenRouter-format keys: a Vercel token pasted here by mistake must never be sent to OpenRouter.
	orKey = regexp.MustCompile(`^sk-or-[A-Za-z0-9_-]{16,250}$`)
)

type explanation struct {
	Text  string    `json:"text,omitempty"`
	Story *ai.Story `json:"story,omitempty"`
	Model string    `json:"model"`
	Usage ai.Usage  `json:"usage"`
	At    time.Time `json:"at"`
}

var (
	// explained caches one explanation per incident state, so reopening an incident costs nothing.
	explainedMu sync.Mutex
	explained   = map[string]explanation{}       // tenant|incident|confidence|score|signals|model
	aiLimit     = newLimiter(30, 15*time.Minute) // uncached explanations per tenant: caps spend on the user's key
)

func (s *Server) aiClient() *ai.Client {
	if s.AI != nil {
		return s.AI
	}
	return ai.New()
}

// vercelConn is GetConnection for the Vercel handlers: it hides the OpenRouter key and alert settings.
func (s *Server) vercelConn(tenant, id string) (store.Connection, error) {
	c, err := s.Store.GetConnection(tenant, id)
	if err == nil && (c.Provider == aiProvider || c.Provider == alertProvider) {
		return store.Connection{}, store.ErrNotFound
	}
	return c, err
}

func (s *Server) aiKey(tenant string) (key, model string, ok bool) {
	c, err := s.Store.GetConnection(tenant, aiConnID(tenant))
	if err != nil || c.Provider != aiProvider {
		return "", "", false
	}
	raw, err := s.Keys.Open(c.Sealed, c.ID)
	if err != nil {
		return "", "", false
	}
	return string(raw), c.Label, true
}

func (s *Server) aiSettings(w http.ResponseWriter, r *http.Request, p principal) {
	_, model, ok := s.aiKey(p.tenant)
	if !ok {
		model = ai.DefaultModel
	}
	writeJSON(w, 200, map[string]any{"configured": ok, "model": model, "defaultModel": ai.DefaultModel})
}

// setAI stores or updates the key and model. An empty key keeps the stored one (model change only).
func (s *Server) setAI(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Key   string `json:"key"`
		Model string `json:"model"`
	}
	if err := decode(r, &body); err != nil || (body.Model != "" && (len(body.Model) > 100 || !modelID.MatchString(body.Model))) {
		writeErr(w, 400, "use an OpenRouter model id like qwen/qwen3.8-flash")
		return
	}
	body.Key = strings.TrimSpace(body.Key)
	if body.Key != "" && !orKey.MatchString(body.Key) {
		writeErr(w, 400, "that is not an OpenRouter key: they start with sk-or-")
		return
	}
	if body.Key != "" && !aiLimit.allow(p.tenant, time.Now()) {
		writeErr(w, 429, "too many attempts; try again later")
		return
	}
	if body.Model == "" {
		body.Model = ai.DefaultModel
	}
	if body.Key == "" {
		old, _, ok := s.aiKey(p.tenant)
		if !ok {
			writeErr(w, 400, "paste an OpenRouter API key")
			return
		}
		body.Key = old
	} else if err := s.aiClient().Check(r.Context(), body.Key); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	c := store.Connection{ID: aiConnID(p.tenant), TenantID: p.tenant, Provider: aiProvider, Access: "read", Method: "token",
		Label: body.Model, CreatedAt: time.Now().UTC()} // Label holds the model id: it is not secret
	sealed, err := s.Keys.Seal([]byte(body.Key), c.ID)
	if err != nil {
		writeErr(w, 500, "encryption error")
		return
	}
	c.Sealed = sealed
	if err := s.Store.PutConnection(c); err != nil {
		writeErr(w, 500, "storage error")
		return
	}
	s.auditLog(p, "", "ai.configured", map[string]string{"model": body.Model})
	writeJSON(w, 200, map[string]any{"configured": true, "model": body.Model, "defaultModel": ai.DefaultModel})
}

func (s *Server) deleteAI(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.Store.DeleteConnection(p.tenant, aiConnID(p.tenant)); err != nil && err != store.ErrNotFound {
		writeErr(w, 500, "storage error")
		return
	}
	s.auditLog(p, "", "ai.removed", nil)
	writeJSON(w, 200, map[string]any{"configured": false, "model": ai.DefaultModel, "defaultModel": ai.DefaultModel})
}

func (s *Server) explainIncident(w http.ResponseWriter, r *http.Request, p principal) {
	inc, ok := s.findIncident(p, r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "incident not found")
		return
	}
	key, model, ok := s.aiKey(p.tenant)
	if !ok {
		writeErr(w, 409, "add an OpenRouter API key in Settings to use AI explanations")
		return
	}
	// Keyed on the verdict, not on lastSeen: an active incident is not re-explained on every request.
	ck := fmt.Sprintf("%s|%s|%s|%.0f|%d|%s", p.tenant, inc.ID, inc.Confidence, inc.Score, len(inc.Signals), model)
	explainedMu.Lock()
	e, hit := explained[ck]
	explainedMu.Unlock()
	if hit {
		writeJSON(w, 200, e)
		return
	}
	if !aiLimit.allow(p.tenant, time.Now()) {
		writeErr(w, 429, "too many explanations at once; try again in a minute")
		return
	}
	story, usage, err := s.aiClient().Explain(r.Context(), key, model, inc)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	e = explanation{Story: &story, Model: model, Usage: usage, At: time.Now().UTC()}
	explainedMu.Lock()
	if len(explained) > 5000 { // bounded: start over rather than grow
		clear(explained)
	}
	explained[ck] = e
	explainedMu.Unlock()
	writeJSON(w, 200, e)
}

func (s *Server) askAI(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Question string   `json:"question"`
		History  []ai.Msg `json:"history"`
		Project  string   `json:"project"`
	}
	if err := decode(r, &body); err != nil || strings.TrimSpace(body.Question) == "" || len(body.Question) > 500 {
		writeErr(w, 400, "ask a question (up to 500 characters)")
		return
	}
	key, model, ok := s.aiKey(p.tenant)
	if !ok {
		writeErr(w, 409, "add an OpenRouter API key in Settings to ask questions")
		return
	}
	if !aiLimit.allow(p.tenant, time.Now()) {
		writeErr(w, 429, "too many questions at once; try again in a minute")
		return
	}
	pending := 0
	for _, m := range s.Eng.Mit.List(p.tenant, body.Project) {
		if m.Status == mdl.MitProposed {
			pending++
		}
	}
	history := body.History[max(0, len(body.History)-4):] // a short memory keeps follow-ups cheap
	text, usage, err := s.aiClient().Ask(r.Context(), key, model, ai.Digest(s.incidents(p, body.Project), pending, s.Eng.Now()), history, body.Question)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, explanation{Text: text, Model: model, Usage: usage, At: time.Now().UTC()})
}
