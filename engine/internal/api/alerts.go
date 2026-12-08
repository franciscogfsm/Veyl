package api

import (
	"encoding/json"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/alert"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/store"
)

// Alert recipients are personal data: they are sealed like credentials, in a connection with a
// fixed ID that the Vercel handlers refuse (vercelConn) and the connection list hides.
const alertProvider = "email"

const maxRecipients = 5

var alertTestLimit = newLimiter(5, 15*time.Minute)

func alertConnID(tenant string) string { return "alert_" + tenant }

// AlertRecipients returns the tenant's alert addresses (none when alerts are off).
func (s *Server) AlertRecipients(tenant string) []string {
	c, err := s.Store.GetConnection(tenant, alertConnID(tenant))
	if err != nil || c.Provider != alertProvider {
		return nil
	}
	raw, err := s.Keys.Open(c.Sealed, c.ID)
	if err != nil {
		return nil
	}
	var to []string
	if json.Unmarshal(raw, &to) != nil {
		return nil
	}
	return to
}

func (s *Server) alertView(tenant string) map[string]any {
	to := s.AlertRecipients(tenant)
	if to == nil {
		to = []string{}
	}
	return map[string]any{"available": s.Alerts != nil, "emails": to, "maxPerHour": alert.MaxPerHour}
}

func (s *Server) alertSettings(w http.ResponseWriter, r *http.Request, p principal) {
	writeJSON(w, 200, s.alertView(p.tenant))
}

func (s *Server) setAlerts(w http.ResponseWriter, r *http.Request, p principal) {
	var body struct {
		Emails []string `json:"emails"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, "send {\"emails\": [...]}")
		return
	}
	var to []string
	seen := map[string]bool{}
	for _, e := range body.Emails {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		a, err := mail.ParseAddress(e)
		if err != nil || a.Name != "" || len(a.Address) > 254 || strings.ContainsAny(a.Address, "\r\n,<>") {
			writeErr(w, 400, e+" is not an email address")
			return
		}
		if k := strings.ToLower(a.Address); !seen[k] {
			seen[k] = true
			to = append(to, a.Address)
		}
	}
	if len(to) > maxRecipients {
		writeErr(w, 400, "at most 5 addresses")
		return
	}
	if len(to) == 0 {
		s.deleteAlerts(w, r, p)
		return
	}
	raw, _ := json.Marshal(to)
	c := store.Connection{ID: alertConnID(p.tenant), TenantID: p.tenant, Provider: alertProvider, Access: "read", Method: "token", CreatedAt: time.Now().UTC()}
	sealed, err := s.Keys.Seal(raw, c.ID)
	if err != nil {
		writeErr(w, 500, "encryption error")
		return
	}
	c.Sealed = sealed
	if err := s.Store.PutConnection(c); err != nil {
		writeErr(w, 500, "storage error")
		return
	}
	s.auditLog(p, "", "alerts.configured", map[string]string{"recipients": strconv.Itoa(len(to))})
	writeJSON(w, 200, s.alertView(p.tenant))
}

func (s *Server) deleteAlerts(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.Store.DeleteConnection(p.tenant, alertConnID(p.tenant)); err != nil && err != store.ErrNotFound {
		writeErr(w, 500, "storage error")
		return
	}
	s.auditLog(p, "", "alerts.removed", nil)
	writeJSON(w, 200, s.alertView(p.tenant))
}

// testAlert sends a sample alert, built like a real one, to the saved addresses.
func (s *Server) testAlert(w http.ResponseWriter, r *http.Request, p principal) {
	if s.Alerts == nil {
		writeErr(w, 409, "email is not set up on this server (VEYL_SMTP_HOST)")
		return
	}
	to := s.AlertRecipients(p.tenant)
	if len(to) == 0 {
		writeErr(w, 400, "save at least one address first")
		return
	}
	if !alertTestLimit.allow(p.tenant, time.Now()) {
		writeErr(w, 429, "too many test emails; try again in a few minutes")
		return
	}
	sample := model.Incident{Source: "203.0.113.7", ProjectID: "your-project", Summary: "Test alert: this is what Veyl sends when it catches an attacker. Nothing happened.",
		Origin: &model.Origin{ASN: 14061, Org: "DigitalOcean, LLC", Country: "US", Network: "datacenter"}}
	subject, text, body := s.Alerts.RenderOne(sample)
	if err := s.Alerts.Mail(to, "[Test] "+subject, text, body); err != nil {
		s.Log.Warn("test alert", "err", err)
		writeErr(w, 502, "the mail server refused: "+sanitizeErr(err))
		return
	}
	s.auditLog(p, "", "alerts.tested", nil)
	writeJSON(w, 200, map[string]any{"sent": len(to)})
}

// sanitizeErr keeps SMTP errors useful (auth failed, TLS) without echoing anything long.
func sanitizeErr(err error) string {
	m := strings.ReplaceAll(strings.ReplaceAll(err.Error(), "\r", " "), "\n", " ")
	if len(m) > 160 {
		m = m[:160] + "…"
	}
	return m
}
