package api

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/engine"
	"github.com/franciscogfsm/Veyl/engine/internal/telemetry"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

const maxDrainBody = 2 << 20 // Vercel batches up to 1 MB

// drainSecret signs one project's drain. Derived from the master key, so nothing is stored.
func (s *Server) drainSecret(id string) string { return s.Keys.Derive("drain:" + id) }

// drainIngest receives a Vercel Log Drain delivery (public, authenticated by the signature).
func (s *Server) drainIngest(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeErr(w, 413, "payload too large")
		return
	}
	m := hmac.New(sha1.New, []byte(s.drainSecret(id)))
	m.Write(body)
	if !hmac.Equal([]byte(hex.EncodeToString(m.Sum(nil))), []byte(strings.ToLower(r.Header.Get("X-Vercel-Signature")))) {
		s.Log.Warn("drain delivery rejected: signature mismatch", "project", truncate(id, 40), "bytes", len(body))
		writeErr(w, 403, "invalid signature")
		return
	}
	logs, lines := telemetry.ParseDrain(body)
	if !s.Eng.IngestDrain(r.Context(), id, logs, lines, len(body)) {
		writeErr(w, 404, "unknown project")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) publicURL(r *http.Request) string {
	if s.PublicURL != "" {
		return strings.TrimRight(s.PublicURL, "/")
	}
	return "https://" + r.Host
}

func drainErr(err error) (int, string) {
	switch {
	case vercel.IsStatus(err, 402):
		return 402, "Log Drains need a Vercel Pro or Enterprise team."
	case vercel.IsStatus(err, 401), vercel.IsStatus(err, 403):
		return 403, "Your saved Vercel token can't manage drains. Reconnect with a token that has full access to this team."
	}
	return 502, safeErr(err)
}

func (s *Server) enableDrain(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	cl := s.Eng.WriteClient(rec.ID)
	if cl == nil {
		writeErr(w, 403, "Veyl needs write access to add the Log Drain. Install the sensors first; that grants it.")
		return
	}
	drains, err := cl.ListDrains(r.Context())
	if err != nil {
		code, msg := drainErr(err)
		writeErr(w, code, msg)
		return
	}
	d, found := engine.FindDrain(drains, rec.ID)
	if !found {
		endpoint := s.publicURL(r) + engine.DrainPath + rec.ID
		if d, err = cl.CreateDrain(r.Context(), "Veyl "+truncate(rec.Name, 40), rec.ProviderProjectID, endpoint, s.drainSecret(rec.ID)); err != nil {
			code, msg := drainErr(err)
			writeErr(w, code, msg)
			return
		}
		s.auditLog(p, rec.ID, "drain.created", map[string]string{"id": d.ID})
	}
	s.Eng.SetDrain(rec.ID, &d)
	writeJSON(w, 200, map[string]any{"drain": engine.DrainView(d, nil), "created": !found})
}

func (s *Server) disableDrain(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	cl := s.Eng.WriteClient(rec.ID)
	if cl == nil {
		writeErr(w, 403, "Veyl has no write access to this project. Remove the drain in Vercel: Team Settings, Drains.")
		return
	}
	n, err := removeDrains(r.Context(), cl, rec.ID)
	if err != nil {
		code, msg := drainErr(err)
		writeErr(w, code, msg)
		return
	}
	s.Eng.SetDrain(rec.ID, nil)
	s.auditLog(p, rec.ID, "drain.removed", nil)
	writeJSON(w, 200, map[string]int{"removed": n})
}

// removeDrains deletes every drain that delivers to project id.
func removeDrains(ctx context.Context, cl *vercel.Client, id string) (int, error) {
	drains, err := cl.ListDrains(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, d := range drains {
		if strings.HasSuffix(d.Delivery.Endpoint, engine.DrainPath+id) {
			if err := cl.DeleteDrain(ctx, d.ID); err != nil {
				return n, err
			}
			n++
		}
	}
	return n, nil
}

// testDrain has Vercel send a signed sample delivery now, so the dashboard can show it arrive.
func (s *Server) testDrain(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	cl := s.Eng.WriteClient(rec.ID)
	if cl == nil {
		writeErr(w, 403, "Veyl has no write access to this project.")
		return
	}
	delivered, status, err := cl.TestDrain(r.Context(), s.publicURL(r)+engine.DrainPath+rec.ID, s.drainSecret(rec.ID))
	if err != nil {
		code, msg := drainErr(err)
		writeErr(w, code, msg)
		return
	}
	if !delivered {
		writeErr(w, 502, fmt.Sprintf("Vercel could not deliver to Veyl (the engine answered %d). Check that the VM is running and reachable on port 443.", status))
		return
	}
	writeJSON(w, 200, map[string]bool{"delivered": true})
}

func (s *Server) traffic(w http.ResponseWriter, r *http.Request, p principal) {
	rec, _, ok := s.project(w, r, p)
	if !ok {
		return
	}
	q := r.URL.Query()
	if q.Get("from") == "" {
		writeJSON(w, 200, map[string]any{"minutes": s.Eng.Traffic(rec.ID), "step": 60})
		return
	}
	from, to, err := timeRange(q, s.Eng.Now(), time.Hour)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if to.IsZero() {
		to = s.Eng.Now()
	}
	step := trafficStep(to.Sub(from))
	mins, err := s.Eng.TrafficRange(rec.ID, from, to, step)
	if err != nil {
		writeErr(w, 500, "could not read traffic history")
		return
	}
	writeJSON(w, 200, map[string]any{"minutes": mins, "step": int(step.Seconds())})
}

// trafficStep keeps a chart near 360 points or fewer whatever the range.
func trafficStep(span time.Duration) time.Duration {
	for _, s := range []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 6 * time.Hour} {
		if span/s <= 360 {
			return s
		}
	}
	return 24 * time.Hour
}
