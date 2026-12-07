package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/telemetry"
)

func open(t *testing.T, path string) *SQLite {
	t.Helper()
	s, err := OpenSQLite(path)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSQLiteRoundTripAndIsolation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "veyl.db")
	s := open(t, path)
	now := time.Now().UTC().Truncate(time.Millisecond)

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(s.PutConnection(Connection{ID: "c1", TenantID: "tA", Provider: "vercel", Access: "read", Method: "token", Sealed: "sealed", CreatedAt: now}))
	must(s.PutProject(Project{ID: "p1", TenantID: "tA", ReadConnectionID: "c1", ProviderProjectID: "prj", Plan: "pro", Mode: model.ModeShadow, CreatedAt: now}))
	must(s.PutProject(Project{ID: "p2", TenantID: "tB", ReadConnectionID: "c9", ProviderProjectID: "prj2", Plan: "hobby", Mode: model.ModeShadow,
		Allowlist: []string{"198.51.100.0/24"}, CreatedAt: now.Add(time.Second)}))
	must(s.PutMitigation(model.Mitigation{ID: "m1", TenantID: "tA", ProjectID: "p1", Status: model.MitApplied, ExpiresAt: now.Add(time.Hour)}))
	for i := int64(1); i <= 3; i++ {
		must(s.PutAudit(audit.Entry{Seq: i, At: now, TenantID: "tA", Actor: "x", Action: "a", Hash: "h" + string(rune('0'+i))}))
	}
	for i := range 50 { // same incident updated repeatedly: batching keeps the newest
		must(s.PutIncident(model.Incident{ID: "i1", TenantID: "tA", ProjectID: "p1", Source: "192.0.2.7", Status: "open", LastSeen: now, Score: float64(i)}))
	}
	must(s.CreateUser(User{ID: "u1", Email: "a@example.com", PasswordHash: "x", CreatedAt: now}, "tA", "a@example.com"))
	if err := s.CreateUser(User{ID: "u2", Email: "a@example.com", PasswordHash: "y", CreatedAt: now}, "tZ", "dup"); !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate email: %v", err)
	}
	must(s.PutSession(Session{TokenHash: "th", UserID: "u1", CreatedAt: now, ExpiresAt: now.Add(time.Hour)}))
	must(s.Close())

	s = open(t, path) // everything survives a restart
	defer s.Close()
	if _, err := s.GetConnection("tB", "c1"); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant connection read must look absent")
	}
	if c, err := s.GetConnection("tA", "c1"); err != nil || c.Sealed != "sealed" || !c.CreatedAt.Equal(now) {
		t.Fatalf("connection: %+v %v", c, err)
	}
	if ps, _ := s.ListProjects("tA"); len(ps) != 1 || ps[0].ID != "p1" || ps[0].Allowlist == nil {
		t.Fatalf("tenant projects: %+v", ps)
	}
	if ps, _ := s.ListProjects(""); len(ps) != 2 || ps[1].Allowlist[0] != "198.51.100.0/24" {
		t.Fatalf("all projects: %+v", ps)
	}
	if ms, _ := s.ListMitigations(); len(ms) != 1 {
		t.Fatalf("mitigations: %+v", ms)
	}
	if seq, h, _ := s.LastAudit(); seq != 3 || h != "h3" {
		t.Fatalf("audit resume: %d %s", seq, h)
	}
	var raw []byte
	_ = s.r.QueryRow(`SELECT doc FROM incidents WHERE id = 'i1'`).Scan(&raw)
	doc := string(unpack(raw))
	if !strings.Contains(doc, `"score":49`) {
		t.Fatalf("newest incident version not persisted: %s", doc)
	}
	if uid, err := s.SessionUser("th", now); err != nil || uid != "u1" {
		t.Fatal("session lookup", err)
	}
	if _, err := s.SessionUser("th", now.Add(2*time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Fatal("expired session must not authenticate")
	}
	if ts, _ := s.Memberships("u1"); len(ts) != 1 || ts[0] != "tA" {
		t.Fatalf("memberships: %v", ts)
	}
	if _, err := s.w.Exec(`UPDATE audit_log SET actor = 'evil'`); err == nil {
		t.Fatal("audit_log must be append-only")
	}
	if _, err := s.r.Exec(`DELETE FROM sessions`); err == nil {
		t.Fatal("read pool must be query-only")
	}

	must(s.DeleteTenantData("tA"))
	if _, err := s.UserByEmail("a@example.com"); !errors.Is(err, ErrNotFound) {
		t.Fatal("erasure must remove the orphaned user")
	}
	if ps, _ := s.ListProjects(""); len(ps) != 1 || ps[0].TenantID != "tB" {
		t.Fatal("erasure must not touch other tenants")
	}
}

func TestSQLiteMaintainAndBackup(t *testing.T) {
	dir := t.TempDir()
	s := open(t, filepath.Join(dir, "veyl.db"))
	defer s.Close()
	now := time.Now().UTC()
	put := func(id, status string, age time.Duration) {
		_ = s.PutIncident(model.Incident{ID: id, TenantID: "t", ProjectID: "p", Source: "192.0.2.10", Status: status, LastSeen: now.Add(-age),
			Summary: "192.0.2.10 probed /.env; unrelated 192.0.2.100 stays"})
	}
	put("old", "closed", 366*24*time.Hour)
	put("week", "closed", 8*24*time.Hour)
	put("open", "open", 8*24*time.Hour)
	put("fresh", "closed", time.Hour)
	if err := s.Maintain(now); err != nil {
		t.Fatal(err)
	}
	docs := map[string]string{}
	rows, _ := s.r.Query(`SELECT id, doc FROM incidents`)
	for rows.Next() {
		var id string
		var d []byte
		_ = rows.Scan(&id, &d)
		docs[id] = string(unpack(d))
	}
	rows.Close()
	if _, ok := docs["old"]; ok {
		t.Fatal("1-year retention not applied")
	}
	if strings.Contains(docs["week"], "192.0.2.10 ") || strings.Contains(docs["week"], `"192.0.2.10"`) || !strings.Contains(docs["week"], "pseudo:") {
		t.Fatalf("closed week-old incident not pseudonymized: %s", docs["week"])
	}
	if !strings.Contains(docs["week"], "192.0.2.100") {
		t.Fatal("pseudonymization must not rewrite a different IP that shares a prefix")
	}
	if !strings.Contains(docs["open"], `"192.0.2.10"`) || !strings.Contains(docs["fresh"], `"192.0.2.10"`) {
		t.Fatal("open or recent incidents must keep their source")
	}
	if raw, _ := json.Marshal(model.Incident{ID: "legacy"}); len(raw) > 0 && raw[0] == 0 {
		t.Fatal("plain JSON must never look compressed")
	}

	// A row written before compression is still pseudonymized, then the row cap drops the oldest.
	s.flush()
	if _, err := s.w.Exec(`INSERT INTO incidents(id, tenant_id, project_id, status, last_seen, doc) VALUES ('legacy', 't', 'p', 'closed', ?, ?)`,
		ms(now.Add(-10*24*time.Hour)), `{"id":"legacy","source":"192.0.2.10","summary":"192.0.2.10 probed"}`); err != nil {
		t.Fatal(err)
	}
	if err := s.Maintain(now); err != nil {
		t.Fatal(err)
	}
	var raw []byte
	_ = s.r.QueryRow(`SELECT doc FROM incidents WHERE id = 'legacy'`).Scan(&raw)
	if d := string(unpack(raw)); strings.Contains(d, "192.0.2.10") || !strings.Contains(d, "pseudo:") {
		t.Fatalf("legacy row not pseudonymized: %s", d)
	}
	defer func(n int) { MaxIncidents = n }(MaxIncidents)
	MaxIncidents = 3
	if err := s.Maintain(now); err != nil {
		t.Fatal(err)
	}
	var left int
	if _ = s.r.QueryRow(`SELECT count(*) FROM incidents`).Scan(&left); left != 3 {
		t.Fatalf("row cap: %d incidents left, want 3", left)
	}
	_ = s.r.QueryRow(`SELECT count(*) FROM incidents WHERE id = 'legacy'`).Scan(&left)
	if left != 0 {
		t.Fatal("the row cap must remove the oldest incident first")
	}

	bdir := filepath.Join(dir, "backups")
	var last string
	for i := range 3 {
		p, err := s.Backup(bdir, 2, now.Add(time.Duration(i)*time.Second))
		if err != nil {
			t.Fatal(err)
		}
		last = p
	}
	files, _ := filepath.Glob(filepath.Join(bdir, "veyl-*.db"))
	if len(files) != 2 {
		t.Fatalf("keep=2, got %d backups", len(files))
	}
	b, err := sql.Open("sqlite", last)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	var n int
	if err := b.QueryRow(`SELECT COUNT(*) FROM incidents`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("backup content: %d %v", n, err)
	}
	if fi, _ := os.Stat(last); fi.Size() == 0 {
		t.Fatal("empty backup")
	}
}

func TestSQLiteHistory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "veyl.db")
	s := open(t, path)
	day := time.Date(2026, 3, 10, 0, 0, 0, 0, time.UTC)
	for i, id := range []string{"a", "b", "c"} { // one incident per day: Mar 10, 11, 12
		_ = s.PutIncident(model.Incident{ID: id, TenantID: "t", ProjectID: "p", Source: "192.0.2.1", Status: "closed", LastSeen: day.Add(time.Duration(i)*24*time.Hour + time.Hour)})
	}
	_ = s.PutIncident(model.Incident{ID: "other", TenantID: "t2", ProjectID: "p", LastSeen: day.Add(time.Hour)})
	_ = s.PutMitigation(model.Mitigation{ID: "m", TenantID: "t", ProjectID: "p", Status: model.MitExpired, CreatedAt: day, ExpiresAt: day.Add(24 * time.Hour)})
	mins := []telemetry.TrafficMinute{{Minute: day, Requests: 5, Visitors: 2}, {Minute: day.Add(time.Minute), Requests: 7, Blocked: 1, Visitors: 3}}
	if err := s.PutTraffic("t", "p", mins); err != nil {
		t.Fatal(err)
	}
	_ = s.PutTraffic("t", "p", []telemetry.TrafficMinute{{Minute: day, Requests: 1}}) // partial recount after a restart
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s = open(t, path) // history survives a restart
	defer s.Close()
	got, err := s.ListIncidents("t", "", day.Add(24*time.Hour), day.Add(48*time.Hour), 100)
	if err != nil || len(got) != 1 || got[0].ID != "b" {
		t.Fatalf("one day: %+v %v", got, err)
	}
	if got, _ := s.ListIncidents("t", "p", day, time.Time{}, 100); len(got) != 3 || got[0].ID != "c" {
		t.Fatalf("newest first, other tenant excluded: %+v", got)
	}
	if _, err := s.GetIncident("t2", "a"); !errors.Is(err, ErrNotFound) {
		t.Fatal("cross-tenant incident read must look absent")
	}
	if ms, _ := s.MitigationHistory("t", "p", day.Add(12*time.Hour), day.Add(13*time.Hour), 10); len(ms) != 1 {
		t.Fatalf("finished block must stay listed: %+v", ms)
	}
	tr, err := s.Traffic("p", day, day.Add(time.Hour), time.Hour)
	if err != nil || len(tr) != 1 || tr[0].Requests != 12 || tr[0].Blocked != 1 || tr[0].Visitors != 3 {
		t.Fatalf("hourly traffic: %+v %v", tr, err)
	}
	if err := s.DeleteTenantData("t"); err != nil {
		t.Fatal(err)
	}
	if tr, _ := s.Traffic("p", day, day.Add(time.Hour), time.Minute); len(tr) != 0 {
		t.Fatal("erasure must remove traffic")
	}
}

// A person's unblock is reloaded at startup for a day, so the engine keeps honouring it.
func TestUnblocksSurviveRestart(t *testing.T) {
	s, err := OpenSQLite(filepath.Join(t.TempDir(), "v.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	now := time.Now()
	_ = s.PutMitigation(model.Mitigation{ID: "recent", TenantID: "t", ProjectID: "p", Status: model.MitRolledBack, CreatedAt: now.Add(-2 * time.Hour), ExpiresAt: now.Add(-time.Hour)})
	_ = s.PutMitigation(model.Mitigation{ID: "old", TenantID: "t", ProjectID: "p", Status: model.MitRejected, CreatedAt: now.Add(-48 * time.Hour), ExpiresAt: now.Add(-47 * time.Hour)})
	ms, err := s.ListMitigations()
	if err != nil || len(ms) != 1 || ms[0].ID != "recent" {
		t.Fatalf("got %+v %v, want only the recent unblock", ms, err)
	}
}
