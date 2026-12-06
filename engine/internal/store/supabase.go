package store

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

// Supabase talks to PostgREST with the service role key. The key bypasses RLS, so this
// runs only inside the engine; every query below is explicitly tenant-filtered anyway.
type Supabase struct {
	URL  string // https://<ref>.supabase.co
	Key  string // service role key (server-side secret)
	HTTP *http.Client
}

func NewSupabase(u, key string) *Supabase {
	return &Supabase{URL: u, Key: key, HTTP: &http.Client{Timeout: 15 * time.Second}}
}

func (s *Supabase) req(method, table string, q url.Values, body any, out any, prefer string) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, s.URL+"/rest/v1/"+table+"?"+q.Encode(), r)
	if err != nil {
		return err
	}
	req.Header.Set("apikey", s.Key)
	req.Header.Set("Authorization", "Bearer "+s.Key)
	req.Header.Set("Content-Type", "application/json")
	if prefer != "" {
		req.Header.Set("Prefer", prefer)
	}
	resp, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode >= 300 {
		return fmt.Errorf("supabase %s %s: %d", method, table, resp.StatusCode) // body omitted: may echo data
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func eq(v string) string { return "eq." + v }

func (s *Supabase) upsert(table string, row any) error {
	return s.req(http.MethodPost, table, url.Values{}, row, nil, "resolution=merge-duplicates,return=minimal")
}

func (s *Supabase) PutConnection(c Connection) error { return s.upsert("connections", c) }

func (s *Supabase) GetConnection(tenant, id string) (Connection, error) {
	var out []Connection
	q := url.Values{"id": {eq(id)}}
	if tenant != "" {
		q.Set("tenant_id", eq(tenant))
	}
	if err := s.req(http.MethodGet, "connections", q, nil, &out, ""); err != nil {
		return Connection{}, err
	}
	if len(out) == 0 {
		return Connection{}, ErrNotFound
	}
	return out[0], nil
}

func (s *Supabase) ListConnections(tenant string) ([]Connection, error) {
	var out []Connection
	return out, s.req(http.MethodGet, "connections", url.Values{"tenant_id": {eq(tenant)}, "order": {"created_at.asc"}}, nil, &out, "")
}

func (s *Supabase) DeleteConnection(tenant, id string) error {
	return s.req(http.MethodDelete, "connections", url.Values{"id": {eq(id)}, "tenant_id": {eq(tenant)}}, nil, nil, "")
}

func (s *Supabase) PutProject(p Project) error {
	if p.Allowlist == nil {
		p.Allowlist = []string{} // column is NOT NULL
	}
	return s.upsert("projects", p)
}

func (s *Supabase) ListProjects(tenant string) ([]Project, error) {
	q := url.Values{"order": {"created_at.asc"}}
	if tenant != "" {
		q.Set("tenant_id", eq(tenant))
	}
	var out []Project
	return out, s.req(http.MethodGet, "projects", q, nil, &out, "")
}

func (s *Supabase) DeleteProject(tenant, id string) error {
	return s.req(http.MethodDelete, "projects", url.Values{"id": {eq(id)}, "tenant_id": {eq(tenant)}}, nil, nil, "")
}

func (s *Supabase) PutIncident(i model.Incident) error {
	return s.upsert("incidents", map[string]any{
		"id": i.ID, "tenant_id": i.TenantID, "project_id": i.ProjectID, "confidence": i.Confidence,
		"delta": i.Delta, "status": i.Status, "label": i.Label, "first_seen": i.FirstSeen, "last_seen": i.LastSeen, "doc": i,
	})
}

func (s *Supabase) PutMitigation(x model.Mitigation) error {
	return s.upsert("mitigations", map[string]any{
		"id": x.ID, "tenant_id": x.TenantID, "project_id": x.ProjectID, "status": x.Status, "expires_at": x.ExpiresAt, "doc": x,
	})
}

func (s *Supabase) ListMitigations() ([]model.Mitigation, error) {
	var rows []struct {
		Doc model.Mitigation `json:"doc"`
	}
	q := url.Values{"status": {"in.(proposed,approved,applied)"}, "select": {"doc"}}
	if err := s.req(http.MethodGet, "mitigations", q, nil, &rows, ""); err != nil {
		return nil, err
	}
	out := make([]model.Mitigation, len(rows))
	for i, r := range rows {
		out[i] = r.Doc
	}
	return out, nil
}

func (s *Supabase) PutAudit(e audit.Entry) error {
	return s.req(http.MethodPost, "audit_log", url.Values{}, map[string]any{
		"seq": e.Seq, "at": e.At, "tenant_id": e.TenantID, "project_id": nilIfEmpty(e.ProjectID), "actor": e.Actor,
		"action": e.Action, "detail": e.Detail, "prev_hash": e.Prev, "hash": e.Hash,
	}, nil, "return=minimal")
}

func (s *Supabase) Memberships(userID string) ([]string, error) {
	var rows []struct {
		TenantID string `json:"tenant_id"`
	}
	if err := s.req(http.MethodGet, "memberships", url.Values{"user_id": {eq(userID)}, "select": {"tenant_id"}}, nil, &rows, ""); err != nil {
		return nil, err
	}
	out := make([]string, len(rows))
	for i, r := range rows {
		out[i] = r.TenantID
	}
	return out, nil
}

// DeleteTenantData relies on ON DELETE CASCADE from tenants (see supabase/migrations).
func (s *Supabase) DeleteTenantData(tenant string) error {
	return s.req(http.MethodDelete, "tenants", url.Values{"id": {eq(tenant)}}, nil, nil, "")
}

// Retention calls the veyl_apply_retention SQL function (deletes and pseudonymizes).
func (s *Supabase) Retention() error {
	return s.req(http.MethodPost, "rpc/veyl_apply_retention", url.Values{}, map[string]any{}, nil, "")
}

func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}
