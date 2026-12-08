// Package alert emails people when Veyl catches or blocks an attacker.
//
// Events are batched per tenant for a minute, so a swarm of 30 IPs is one email, not 30, and
// each tenant gets at most MaxPerHour emails; anything over waits for the next slot.
package alert

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"mime"
	"net"
	"net/smtp"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

const (
	MaxPerHour = 10
	maxPending = 200 // per tenant; older events beyond this are counted, not listed
	every      = time.Minute
)

// SMTP is the outgoing mail server. Works with any provider (Resend, Postmark, SES, Gmail...).
type SMTP struct {
	Host, User, Pass, From string
	Port                   int
}

// FromEnv reads VEYL_SMTP_HOST, VEYL_SMTP_PORT (587), VEYL_SMTP_USER, VEYL_SMTP_PASS and
// VEYL_ALERT_FROM (defaults to the user). ok is false when no host is set.
func FromEnv() (c SMTP, ok bool, err error) {
	c = SMTP{Host: os.Getenv("VEYL_SMTP_HOST"), User: os.Getenv("VEYL_SMTP_USER"), Pass: os.Getenv("VEYL_SMTP_PASS"), From: os.Getenv("VEYL_ALERT_FROM"), Port: 587}
	if c.Host == "" {
		return c, false, nil
	}
	if p := os.Getenv("VEYL_SMTP_PORT"); p != "" {
		if c.Port, err = strconv.Atoi(p); err != nil || c.Port <= 0 || c.Port > 65535 {
			return c, false, fmt.Errorf("VEYL_SMTP_PORT: %q is not a port", p)
		}
	}
	if c.From == "" {
		c.From = c.User
	}
	if !strings.Contains(c.From, "@") {
		return c, false, errors.New("VEYL_ALERT_FROM must be an email address (or set VEYL_SMTP_USER to one)")
	}
	return c, true, nil
}

// plainOK says which servers may skip TLS: only this machine. A variable so tests can say no.
var plainOK = func(host string) bool { return host == "localhost" || host == "127.0.0.1" || host == "::1" }

func clean(s string) string { return strings.NewReplacer("\r", "", "\n", "").Replace(s) }

// Send delivers one multipart (text + HTML) email. Port 465 uses implicit TLS; other ports
// upgrade with STARTTLS, which is required unless the server is on localhost.
func (c SMTP) Send(to []string, subject, text, htmlBody string) error {
	addr := net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	d := &net.Dialer{Timeout: 15 * time.Second}
	var conn net.Conn
	var err error
	if c.Port == 465 {
		conn, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: c.Host})
	} else {
		conn, err = d.Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	_ = conn.SetDeadline(time.Now().Add(45 * time.Second))
	cl, err := smtp.NewClient(conn, c.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer cl.Close()
	if c.Port != 465 {
		if ok, _ := cl.Extension("STARTTLS"); ok {
			if err := cl.StartTLS(&tls.Config{ServerName: c.Host}); err != nil {
				return err
			}
		} else if !plainOK(c.Host) {
			return errors.New("mail server does not offer STARTTLS; refusing to send credentials in clear text")
		}
	}
	if c.User != "" {
		if err := cl.Auth(smtp.PlainAuth("", c.User, c.Pass, c.Host)); err != nil {
			return err
		}
	}
	if err := cl.Mail(clean(c.From)); err != nil {
		return err
	}
	for _, r := range to {
		if err := cl.Rcpt(clean(r)); err != nil {
			return err
		}
	}
	w, err := cl.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(message(c.From, to, subject, text, htmlBody, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return cl.Quit()
}

func message(from string, to []string, subject, text, htmlBody string, now time.Time) []byte {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	boundary := "veyl-" + hex.EncodeToString(b)
	domain := "veyl.local"
	if i := strings.LastIndexByte(from, '@'); i >= 0 {
		domain = clean(from[i+1:])
	}
	var m strings.Builder
	m.WriteString("From: Veyl <" + clean(from) + ">\r\n")
	m.WriteString("To: " + clean(strings.Join(to, ", ")) + "\r\n")
	m.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", clean(subject)) + "\r\n")
	m.WriteString("Date: " + now.UTC().Format(time.RFC1123Z) + "\r\n")
	m.WriteString("Message-ID: <" + hex.EncodeToString(b) + "@" + domain + ">\r\n")
	m.WriteString("MIME-Version: 1.0\r\nContent-Type: multipart/alternative; boundary=\"" + boundary + "\"\r\n\r\n")
	for _, part := range [][2]string{{"text/plain", text}, {"text/html", htmlBody}} {
		m.WriteString("--" + boundary + "\r\nContent-Type: " + part[0] + "; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n")
		m.WriteString(strings.ReplaceAll(strings.ReplaceAll(part[1], "\r\n", "\n"), "\n", "\r\n") + "\r\n")
	}
	m.WriteString("--" + boundary + "--\r\n")
	return []byte(m.String())
}

// event is one row of an alert email.
type event struct {
	inc     model.Incident
	blocked *model.Mitigation
	at      time.Time
}

// Notifier batches events per tenant and mails them.
type Notifier struct {
	Mail        func(to []string, subject, text, html string) error
	Recipients  func(tenant string) []string
	ProjectName func(id string) string
	AppURL      string // dashboard base, e.g. https://veyl.example.com/app
	Log         *slog.Logger
	Now         func() time.Time

	mu      sync.Mutex
	pending map[string][]event // tenant -> events, oldest first
	dropped map[string]int
	sent    map[string][]time.Time
}

func New(mail func(to []string, subject, text, html string) error) *Notifier {
	return &Notifier{Mail: mail, Now: time.Now, Log: slog.Default(),
		pending: map[string][]event{}, dropped: map[string]int{}, sent: map[string][]time.Time{}}
}

// High queues an incident that just reached high confidence.
func (n *Notifier) High(inc model.Incident) { n.add(inc.TenantID, event{inc: inc, at: n.Now()}) }

// Blocked queues a block Veyl applied; inc is the incident it came from (may be zero).
func (n *Notifier) Blocked(m model.Mitigation, inc model.Incident) {
	if inc.Source == "" {
		inc = model.Incident{ID: m.IncidentID, TenantID: m.TenantID, ProjectID: m.ProjectID, Source: m.Source, Summary: m.Reason}
	}
	n.add(m.TenantID, event{inc: inc, blocked: &m, at: n.Now()})
}

func (n *Notifier) add(tenant string, ev event) {
	n.mu.Lock()
	defer n.mu.Unlock()
	q := n.pending[tenant]
	for i := range q { // one row per source and project: a block upgrades the "caught" row
		if q[i].inc.Source == ev.inc.Source && q[i].inc.ProjectID == ev.inc.ProjectID {
			if ev.blocked == nil {
				ev.blocked = q[i].blocked
			}
			if ev.inc.Summary == "" || len(ev.inc.Signals) == 0 && len(q[i].inc.Signals) > 0 {
				ev.inc = q[i].inc
			}
			q[i] = ev
			return
		}
	}
	if len(q) >= maxPending {
		q = q[1:]
		n.dropped[tenant]++
	}
	n.pending[tenant] = append(q, ev)
}

// Run flushes every minute until ctx ends.
func (n *Notifier) Run(ctx context.Context) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.Flush()
		}
	}
}

// Flush sends one email per tenant with pending events, within the hourly limit.
func (n *Notifier) Flush() {
	now := n.Now()
	type job struct {
		to      []string
		evs     []event
		dropped int
	}
	var jobs []job
	n.mu.Lock()
	for tenant, evs := range n.pending {
		recent := n.sent[tenant][:0]
		for _, t := range n.sent[tenant] {
			if now.Sub(t) < time.Hour {
				recent = append(recent, t)
			}
		}
		n.sent[tenant] = recent
		if len(recent) >= MaxPerHour {
			continue // keep queued for the next free slot
		}
		to := n.Recipients(tenant)
		if len(to) == 0 { // alerts off for this tenant: nothing to keep
			delete(n.pending, tenant)
			delete(n.dropped, tenant)
			continue
		}
		jobs = append(jobs, job{to, evs, n.dropped[tenant]})
		delete(n.pending, tenant)
		delete(n.dropped, tenant)
		n.sent[tenant] = append(recent, now)
	}
	n.mu.Unlock()

	for _, j := range jobs {
		subject, text, body := n.Render(j.evs, j.dropped)
		if err := n.Mail(j.to, subject, text, body); err != nil {
			n.Log.Warn("alert email", "err", err)
		}
	}
}

func (n *Notifier) project(id string) string {
	if n.ProjectName != nil {
		if s := n.ProjectName(id); s != "" {
			return s
		}
	}
	return id
}

var networkLabel = map[string]string{"datacenter": "datacenter / cloud server", "vpn": "VPN or proxy", "tor": "Tor exit node"}

// Where returns "DigitalOcean, LLC · US · datacenter / cloud server" style text, or "".
func Where(o *model.Origin) string {
	if o == nil {
		return ""
	}
	var parts []string
	for _, s := range []string{o.Org, o.Country, networkLabel[o.Network]} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, " · ")
}

// RenderOne renders a single caught incident, e.g. for a test email.
func (n *Notifier) RenderOne(inc model.Incident) (subject, text, body string) {
	return n.Render([]event{{inc: inc, at: n.Now()}}, 0)
}

// Render builds the subject, plain text and HTML for a batch. Every value is escaped: paths and
// summaries can contain attacker-chosen text.
func (n *Notifier) Render(evs []event, dropped int) (subject, text, body string) {
	sort.SliceStable(evs, func(i, j int) bool { return (evs[i].blocked != nil) && (evs[j].blocked == nil) })
	blocked := 0
	projects := map[string]bool{}
	for _, e := range evs {
		if e.blocked != nil {
			blocked++
		}
		projects[n.project(e.inc.ProjectID)] = true
	}
	where := ""
	if len(projects) == 1 {
		for p := range projects {
			where = " on " + p
		}
	}
	total := len(evs) + dropped
	switch {
	case total == 1 && blocked == 1:
		subject = fmt.Sprintf("Veyl blocked %s%s", evs[0].inc.Source, where)
	case total == 1:
		subject = fmt.Sprintf("Veyl caught an attacker%s: %s", where, evs[0].inc.Source)
	case blocked > 0:
		subject = fmt.Sprintf("Veyl caught %d attackers%s, blocked %d", total, where, blocked)
	default:
		subject = fmt.Sprintf("Veyl caught %d attackers%s", total, where)
	}

	var t, h strings.Builder
	esc := html.EscapeString
	h.WriteString(`<!doctype html><html><body style="margin:0;background:#0b1017;font-family:-apple-system,Segoe UI,Roboto,sans-serif;color:#e6f1f6">`)
	h.WriteString(`<div style="max-width:620px;margin:0 auto;padding:28px 20px">`)
	h.WriteString(`<div style="font-size:13px;letter-spacing:.08em;color:#6f7d8c;text-transform:uppercase">Veyl alert</div>`)
	h.WriteString(`<h1 style="font-size:22px;margin:6px 0 18px;font-weight:600">` + esc(subject) + `</h1>`)
	for _, e := range evs {
		i := e.inc
		status, color := "Caught · high confidence · not blocked", "#e39a78"
		if e.blocked != nil {
			status, color = "Blocked until "+e.blocked.ExpiresAt.UTC().Format("15:04 MST, 2 Jan"), "#6193aa"
		}
		link := ""
		if n.AppURL != "" && i.ID != "" {
			link = strings.TrimRight(n.AppURL, "/") + "/incidents/" + i.ID
		}
		origin := Where(i.Origin)

		fmt.Fprintf(&t, "%s  (%s)\n", i.Source, n.project(i.ProjectID))
		if origin != "" {
			fmt.Fprintf(&t, "  From: %s\n", origin)
		}
		fmt.Fprintf(&t, "  %s\n", status)
		if i.Summary != "" {
			fmt.Fprintf(&t, "  %s\n", i.Summary)
		}
		if link != "" {
			fmt.Fprintf(&t, "  %s\n", link)
		}
		t.WriteString("\n")

		h.WriteString(`<div style="border:1px solid #1f2a36;border-radius:12px;padding:14px 16px;margin-bottom:10px;background:#111821">`)
		h.WriteString(`<div style="font-family:ui-monospace,Menlo,monospace;font-size:15px;font-weight:600">` + esc(i.Source) + `</div>`)
		if origin != "" {
			h.WriteString(`<div style="font-size:13px;color:#9fb0bf;margin-top:2px">` + esc(origin) + `</div>`)
		}
		h.WriteString(`<div style="font-size:13px;margin-top:8px;color:` + color + `">` + esc(status) + ` · ` + esc(n.project(i.ProjectID)) + `</div>`)
		if i.Summary != "" {
			h.WriteString(`<div style="font-size:14px;margin-top:6px;line-height:1.45">` + esc(i.Summary) + `</div>`)
		}
		if link != "" {
			h.WriteString(`<a href="` + esc(link) + `" style="display:inline-block;margin-top:10px;font-size:13px;color:#c6e8f4">Open the evidence →</a>`)
		}
		h.WriteString(`</div>`)
	}
	if dropped > 0 {
		fmt.Fprintf(&t, "...and %d more in the dashboard.\n", dropped)
		h.WriteString(fmt.Sprintf(`<p style="font-size:13px;color:#9fb0bf">…and %d more in the dashboard.</p>`, dropped))
	}
	t.WriteString("You get this because alerts are on in Veyl Settings.\n")
	h.WriteString(`<p style="font-size:12px;color:#6f7d8c;margin-top:18px">You get this because alerts are on in Veyl Settings. At most ` + strconv.Itoa(MaxPerHour) + ` emails an hour; the rest are grouped.</p></div></body></html>`)
	return subject, t.String(), h.String()
}
