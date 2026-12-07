package store

import (
	"bytes"
	"compress/flate"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/telemetry"
	_ "modernc.org/sqlite" // pure Go: no CGO, runs in the distroless static image
)

//go:embed migrations/*.sql
var migrations embed.FS

// Retention policy, applied by Maintain.
const (
	IncidentRetention   = 365 * 24 * time.Hour // source IPs are scrambled after PseudonymizeAfter
	TrafficRetention    = 400 * 24 * time.Hour
	PseudonymizeAfter   = 7 * 24 * time.Hour
	MitigationRetention = 365 * 24 * time.Hour
	AuditRetention      = 365 * 24 * time.Hour
)

// MaxIncidents caps stored incidents whatever the traffic (a botnet opens one per IP): about
// 1.5 KB each compressed, so the table stays under roughly 300 MB. The oldest go first.
var MaxIncidents = 200_000

const (
	batchMax   = 512                    // rows per write transaction
	batchDelay = 100 * time.Millisecond // max time a write waits for company
	queueCap   = 4096                   // bounded: producers block (backpressure), never drop
)

// SQLite is the production store: one file, WAL mode, a single writer connection with
// batched transactions and a small read pool. Connection and project writes are
// synchronous; incident and audit writes are batched (high volume, poll path).
type SQLite struct {
	w, r *sql.DB
	path string

	stmts map[string]*sql.Stmt // prepared once; keyed by query name

	q      chan writeOp
	done   chan struct{}
	closed sync.Once
}

type writeOp struct {
	inc   *model.Incident
	aud   *audit.Entry
	flush chan struct{}
}

func dsn(path string, pragmas ...string) string {
	var b strings.Builder
	b.WriteString(path)
	b.WriteString("?_txlock=immediate") // writers take the lock up front: no upgrade deadlocks
	for _, p := range pragmas {
		b.WriteString("&_pragma=")
		b.WriteString(p)
	}
	return b.String()
}

// OpenSQLite opens (creating if needed) the database at path and applies migrations.
func OpenSQLite(path string) (*SQLite, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	common := []string{"busy_timeout(5000)", "foreign_keys(1)", "cache_size(-4000)", "temp_store(memory)"}
	w, err := sql.Open("sqlite", dsn(path, append([]string{"auto_vacuum(incremental)", "journal_mode(wal)", "synchronous(normal)",
		"journal_size_limit(67108864)"}, common...)...))
	if err != nil {
		return nil, err
	}
	w.SetMaxOpenConns(1)
	w.SetMaxIdleConns(1)
	w.SetConnMaxLifetime(0)
	if err := w.Ping(); err != nil {
		w.Close()
		return nil, fmt.Errorf("open %s: %w", path, err)
	}
	s := &SQLite{w: w, path: path, stmts: map[string]*sql.Stmt{}, q: make(chan writeOp, queueCap), done: make(chan struct{})}
	if err := s.migrate(); err != nil {
		w.Close()
		return nil, err
	}
	r, err := sql.Open("sqlite", dsn(path, append([]string{"query_only(1)"}, common...)...))
	if err != nil {
		w.Close()
		return nil, err
	}
	r.SetMaxOpenConns(4)
	r.SetMaxIdleConns(2)
	r.SetConnMaxIdleTime(5 * time.Minute)
	s.r = r
	if err := s.prepare(); err != nil {
		s.w.Close()
		s.r.Close()
		return nil, err
	}
	go s.writer()
	return s, nil
}

func (s *SQLite) migrate() error {
	if _, err := s.w.Exec(`CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)`); err != nil {
		return err
	}
	var cur int
	if err := s.w.QueryRow(`SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&cur); err != nil {
		return err
	}
	files, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(files)
	for _, f := range files {
		v, err := strconv.Atoi(strings.SplitN(filepath.Base(f), "_", 2)[0])
		if err != nil {
			return fmt.Errorf("migration %s: bad name", f)
		}
		if v <= cur {
			continue
		}
		body, _ := migrations.ReadFile(f)
		tx, err := s.w.Begin()
		if err != nil {
			return err
		}
		if _, err := tx.Exec(string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", f, err)
		}
		if _, err := tx.Exec(`INSERT INTO schema_migrations(version, applied_at) VALUES (?, ?)`, v, ms(time.Now())); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
		slog.Info("database migrated", "version", v)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	_, err = s.w.Exec(`INSERT INTO settings(key, value) VALUES ('pseudonym_key', ?) ON CONFLICT(key) DO NOTHING`, hex.EncodeToString(key))
	return err
}

var queries = map[string]struct {
	write bool
	sql   string
}{
	"putConn": {true, `INSERT INTO connections(id, tenant_id, provider, access, method, team_id, secret_sealed, label, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET tenant_id=excluded.tenant_id, provider=excluded.provider,
		access=excluded.access, method=excluded.method, team_id=excluded.team_id, secret_sealed=excluded.secret_sealed, label=excluded.label`},
	"putProject": {true, `INSERT INTO projects(id, tenant_id, read_connection_id, write_connection_id, provider_project_id, name, plan, mode,
		sensors_installed, allowlist, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(id) DO UPDATE SET
		read_connection_id=excluded.read_connection_id, write_connection_id=excluded.write_connection_id, name=excluded.name,
		plan=excluded.plan, mode=excluded.mode, sensors_installed=excluded.sensors_installed, allowlist=excluded.allowlist`},
	"putIncident": {true, `INSERT INTO incidents(id, tenant_id, project_id, status, last_seen, doc) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, last_seen=excluded.last_seen, doc=excluded.doc, pseudonymized=0`},
	"putMitigation": {true, `INSERT INTO mitigations(id, tenant_id, project_id, status, expires_at, doc) VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET status=excluded.status, expires_at=excluded.expires_at, doc=excluded.doc`},
	"putAudit": {true, `INSERT INTO audit_log(seq, at, tenant_id, project_id, actor, action, detail, prev_hash, hash)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(seq) DO NOTHING`},
	"putSession": {true, `INSERT INTO sessions(token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`},
	"delSession": {true, `DELETE FROM sessions WHERE token_hash = ?`},

	"getConn":     {false, `SELECT id, tenant_id, provider, access, method, team_id, secret_sealed, label, created_at FROM connections WHERE id = ?`},
	"listConns":   {false, `SELECT id, tenant_id, provider, access, method, team_id, secret_sealed, label, created_at FROM connections WHERE tenant_id = ? ORDER BY created_at`},
	"allProjects": {false, `SELECT id, tenant_id, read_connection_id, write_connection_id, provider_project_id, name, plan, mode, sensors_installed, allowlist, created_at FROM projects ORDER BY created_at`},
	"listProjects": {false, `SELECT id, tenant_id, read_connection_id, write_connection_id, provider_project_id, name, plan, mode, sensors_installed, allowlist, created_at
		FROM projects WHERE tenant_id = ? ORDER BY created_at`},
	// Plus a day of a person's unblocks and rejects, so the engine keeps honouring them after a restart.
	"liveMits":    {false, `SELECT doc FROM mitigations WHERE status IN ('proposed', 'approved', 'applied') OR (status IN ('rolled_back', 'rejected') AND expires_at > ?)`},
	"lastAudit":   {false, `SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`},
	"userByEmail": {false, `SELECT id, email, password_hash, created_at FROM users WHERE email = ?`},
	"sessionUser": {false, `SELECT user_id FROM sessions WHERE token_hash = ? AND expires_at > ?`},
	"memberships": {false, `SELECT tenant_id FROM memberships WHERE user_id = ? ORDER BY tenant_id`},
}

func (s *SQLite) prepare() error {
	for name, q := range queries {
		db := s.r
		if q.write {
			db = s.w
		}
		st, err := db.Prepare(q.sql)
		if err != nil {
			return fmt.Errorf("prepare %s: %w", name, err)
		}
		s.stmts[name] = st
	}
	return nil
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func fromMs(v int64) time.Time { return time.UnixMilli(v).UTC() }

// ---- batched writer ----

func (s *SQLite) writer() {
	defer close(s.done)
	for {
		op, ok := <-s.q
		if !ok {
			return
		}
		batch := []writeOp{op}
		timer := time.NewTimer(batchDelay)
	fill:
		for len(batch) < batchMax && op.flush == nil {
			select {
			case op, ok = <-s.q:
				if !ok {
					break fill
				}
				batch = append(batch, op)
			case <-timer.C:
				break fill
			}
		}
		timer.Stop()
		s.commit(batch)
		if !ok {
			return
		}
	}
}

func (s *SQLite) commit(batch []writeOp) {
	incs := map[string]*model.Incident{} // only the newest version of each incident is written
	var auds []*audit.Entry
	var flushes []chan struct{}
	for _, op := range batch {
		switch {
		case op.inc != nil:
			incs[op.inc.ID] = op.inc
		case op.aud != nil:
			auds = append(auds, op.aud)
		case op.flush != nil:
			flushes = append(flushes, op.flush)
		}
	}
	if len(incs)+len(auds) > 0 {
		var err error
		for attempt := range 3 { // transient errors (disk pressure, busy) get retried before reporting
			if err = s.writeBatch(incs, auds); err == nil {
				break
			}
			time.Sleep(time.Duration(attempt+1) * 200 * time.Millisecond)
		}
		if err != nil {
			slog.Error("database batch write failed", "incidents", len(incs), "audit", len(auds), "err", err)
		}
	}
	for _, f := range flushes {
		close(f)
	}
}

func (s *SQLite) writeBatch(incs map[string]*model.Incident, auds []*audit.Entry) error {
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	pi, pa := tx.Stmt(s.stmts["putIncident"]), tx.Stmt(s.stmts["putAudit"])
	for _, i := range incs {
		doc, err := json.Marshal(i)
		if err != nil {
			return err
		}
		if _, err := pi.Exec(i.ID, i.TenantID, i.ProjectID, i.Status, ms(i.LastSeen), pack(doc)); err != nil {
			return err
		}
	}
	for _, e := range auds {
		d, _ := json.Marshal(e.Detail)
		if _, err := pa.Exec(e.Seq, ms(e.At), e.TenantID, e.ProjectID, e.Actor, e.Action, d, e.Prev, e.Hash); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// flush waits until every write queued before it is committed.
func (s *SQLite) flush() {
	f := make(chan struct{})
	s.q <- writeOp{flush: f}
	<-f
}

// ---- Store ----

func (s *SQLite) PutConnection(c Connection) error {
	_, err := s.stmts["putConn"].Exec(c.ID, c.TenantID, c.Provider, c.Access, c.Method, c.TeamID, c.Sealed, c.Label, ms(c.CreatedAt))
	return err
}

func scanConn(sc interface{ Scan(...any) error }) (Connection, error) {
	var c Connection
	var at int64
	err := sc.Scan(&c.ID, &c.TenantID, &c.Provider, &c.Access, &c.Method, &c.TeamID, &c.Sealed, &c.Label, &at)
	c.CreatedAt = fromMs(at)
	return c, err
}

func (s *SQLite) GetConnection(tenant, id string) (Connection, error) {
	c, err := scanConn(s.stmts["getConn"].QueryRow(id))
	if errors.Is(err, sql.ErrNoRows) || (err == nil && tenant != "" && c.TenantID != tenant) {
		return Connection{}, ErrNotFound
	}
	return c, err
}

func (s *SQLite) ListConnections(tenant string) ([]Connection, error) {
	rows, err := s.stmts["listConns"].Query(tenant)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Connection
	for rows.Next() {
		c, err := scanConn(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *SQLite) DeleteConnection(tenant, id string) error {
	res, err := s.w.Exec(`DELETE FROM connections WHERE id = ? AND tenant_id = ?`, id, tenant)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLite) PutProject(p Project) error {
	if p.Allowlist == nil {
		p.Allowlist = []string{}
	}
	al, _ := json.Marshal(p.Allowlist)
	_, err := s.stmts["putProject"].Exec(p.ID, p.TenantID, p.ReadConnectionID, p.WriteConnectionID, p.ProviderProjectID, p.Name, p.Plan,
		string(p.Mode), p.SensorsInstalled, string(al), ms(p.CreatedAt))
	return err
}

func (s *SQLite) ListProjects(tenant string) ([]Project, error) {
	var rows *sql.Rows
	var err error
	if tenant == "" {
		rows, err = s.stmts["allProjects"].Query()
	} else {
		rows, err = s.stmts["listProjects"].Query(tenant)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Project
	for rows.Next() {
		var p Project
		var mode, al string
		var at int64
		if err := rows.Scan(&p.ID, &p.TenantID, &p.ReadConnectionID, &p.WriteConnectionID, &p.ProviderProjectID, &p.Name, &p.Plan,
			&mode, &p.SensorsInstalled, &al, &at); err != nil {
			return nil, err
		}
		p.Mode, p.CreatedAt = model.Mode(mode), fromMs(at)
		if err := json.Unmarshal([]byte(al), &p.Allowlist); err != nil {
			return nil, fmt.Errorf("project %s allowlist: %w", p.ID, err)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *SQLite) DeleteProject(tenant, id string) error {
	s.flush() // a queued incident write must not resurrect rows after the delete
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM projects WHERE id = ? AND tenant_id = ?`, id, tenant)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	for _, t := range []string{"incidents", "mitigations", "traffic"} {
		if _, err := tx.Exec(`DELETE FROM `+t+` WHERE project_id = ? AND tenant_id = ?`, id, tenant); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLite) PutIncident(i model.Incident) error {
	s.q <- writeOp{inc: &i}
	return nil
}

func (s *SQLite) PutAudit(e audit.Entry) error {
	s.q <- writeOp{aud: &e}
	return nil
}

// PutMitigation is synchronous: applied blocks must survive a crash so they can be reconciled.
func (s *SQLite) PutMitigation(x model.Mitigation) error {
	doc, err := json.Marshal(x)
	if err != nil {
		return err
	}
	_, err = s.stmts["putMitigation"].Exec(x.ID, x.TenantID, x.ProjectID, string(x.Status), ms(x.ExpiresAt), doc)
	return err
}

func (s *SQLite) ListMitigations() ([]model.Mitigation, error) {
	rows, err := s.stmts["liveMits"].Query(ms(time.Now().Add(-25 * time.Hour))) // expires_at is created + TTL (1h)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Mitigation
	for rows.Next() {
		var doc []byte
		var m model.Mitigation
		if err := rows.Scan(&doc); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(doc, &m); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLite) DeleteIncident(tenant, id string) error {
	s.flush() // a queued write must not bring it back
	_, err := s.w.Exec(`DELETE FROM incidents WHERE id = ? AND tenant_id = ?`, id, tenant)
	return err
}

// ListIncidents returns the tenant's stored incidents last seen in [from, to), newest first.
// project "" means every project; a zero to means now.
func (s *SQLite) ListIncidents(tenant, project string, from, to time.Time, limit int) ([]model.Incident, error) {
	s.flush() // include writes still waiting in the batch queue
	if to.IsZero() {
		to = time.Now()
	}
	rows, err := s.r.Query(`SELECT doc FROM incidents WHERE tenant_id = ? AND (? = '' OR project_id = ?) AND last_seen >= ? AND last_seen < ?
		ORDER BY last_seen DESC LIMIT ?`, tenant, project, project, ms(from), ms(to), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Incident
	for rows.Next() {
		var doc []byte
		if err := rows.Scan(&doc); err != nil {
			return nil, err
		}
		var i model.Incident
		if json.Unmarshal(unpack(doc), &i) == nil {
			out = append(out, i)
		}
	}
	return out, rows.Err()
}

// MitigationHistory returns the tenant's mitigations (any status) active at some point in
// [from, to), newest first.
func (s *SQLite) MitigationHistory(tenant, project string, from, to time.Time, limit int) ([]model.Mitigation, error) {
	rows, err := s.r.Query(`SELECT doc FROM mitigations WHERE tenant_id = ? AND (? = '' OR project_id = ?) AND expires_at >= ?`,
		tenant, project, project, ms(from))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Mitigation
	for rows.Next() {
		var doc []byte
		var m model.Mitigation
		if err := rows.Scan(&doc); err != nil {
			return nil, err
		}
		if json.Unmarshal(doc, &m) == nil && (to.IsZero() || m.CreatedAt.Before(to)) {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, rows.Err()
}

// GetIncident returns one stored incident.
func (s *SQLite) GetIncident(tenant, id string) (model.Incident, error) {
	s.flush()
	var doc []byte
	var i model.Incident
	err := s.r.QueryRow(`SELECT doc FROM incidents WHERE id = ? AND tenant_id = ?`, id, tenant).Scan(&doc)
	if errors.Is(err, sql.ErrNoRows) {
		return i, ErrNotFound
	}
	if err != nil {
		return i, err
	}
	return i, json.Unmarshal(unpack(doc), &i)
}

// PutTraffic saves per-minute counts. Re-saving a minute keeps the larger count, so a minute
// that was only partly counted again after a restart never shrinks.
func (s *SQLite) PutTraffic(tenant, project string, mins []telemetry.TrafficMinute) error {
	if len(mins) == 0 {
		return nil
	}
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, m := range mins {
		if _, err := tx.Exec(`INSERT INTO traffic(project_id, tenant_id, minute, requests, flagged, blocked, s4xx, s5xx, visitors)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(project_id, minute) DO UPDATE SET
			requests=max(requests, excluded.requests), flagged=max(flagged, excluded.flagged), blocked=max(blocked, excluded.blocked),
			s4xx=max(s4xx, excluded.s4xx), s5xx=max(s5xx, excluded.s5xx), visitors=max(visitors, excluded.visitors)`,
			project, tenant, ms(m.Minute), m.Requests, m.Flagged, m.Blocked, m.S4xx, m.S5xx, m.Visitors); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Traffic sums stored counts in [from, to) into buckets of step. Visitors is the busiest
// minute's count in each bucket (distinct IPs are not kept, so they cannot be summed).
func (s *SQLite) Traffic(project string, from, to time.Time, step time.Duration) ([]telemetry.TrafficMinute, error) {
	st := step.Milliseconds()
	if st <= 0 {
		st = time.Minute.Milliseconds()
	}
	rows, err := s.r.Query(`SELECT (minute / ?) * ?, sum(requests), sum(flagged), sum(blocked), sum(s4xx), sum(s5xx), max(visitors)
		FROM traffic WHERE project_id = ? AND minute >= ? AND minute < ? GROUP BY 1 ORDER BY 1`, st, st, project, ms(from), ms(to))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []telemetry.TrafficMinute{}
	for rows.Next() {
		var at int64
		var m telemetry.TrafficMinute
		if err := rows.Scan(&at, &m.Requests, &m.Flagged, &m.Blocked, &m.S4xx, &m.S5xx, &m.Visitors); err != nil {
			return nil, err
		}
		m.Minute = fromMs(at)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (s *SQLite) LastAudit() (int64, string, error) {
	var seq int64
	var h string
	err := s.stmts["lastAudit"].QueryRow().Scan(&seq, &h)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	return seq, h, err
}

func (s *SQLite) HasUsers() (bool, error) {
	var n int
	err := s.w.QueryRow(`SELECT EXISTS(SELECT 1 FROM users)`).Scan(&n)
	return n == 1, err
}

func (s *SQLite) CreateUser(u User, tenantID, tenantName string) error {
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT INTO users(id, email, password_hash, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(email) DO NOTHING`,
		u.ID, u.Email, u.PasswordHash, ms(u.CreatedAt))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrConflict
	}
	if _, err := tx.Exec(`INSERT INTO tenants(id, name, created_at) VALUES (?, ?, ?)`, tenantID, tenantName, ms(u.CreatedAt)); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO memberships(user_id, tenant_id, role) VALUES (?, ?, 'owner')`, u.ID, tenantID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLite) UserByEmail(email string) (User, error) {
	var u User
	var at int64
	err := s.stmts["userByEmail"].QueryRow(email).Scan(&u.ID, &u.Email, &u.PasswordHash, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	u.CreatedAt = fromMs(at)
	return u, err
}

func (s *SQLite) PutSession(x Session) error {
	_, err := s.stmts["putSession"].Exec(x.TokenHash, x.UserID, ms(x.CreatedAt), ms(x.ExpiresAt))
	return err
}

func (s *SQLite) SessionUser(h string, now time.Time) (string, error) {
	var uid string
	err := s.stmts["sessionUser"].QueryRow(h, ms(now)).Scan(&uid)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return uid, err
}

func (s *SQLite) DeleteSession(h string) error {
	_, err := s.stmts["delSession"].Exec(h)
	return err
}

func (s *SQLite) Memberships(userID string) ([]string, error) {
	rows, err := s.stmts["memberships"].Query(userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteTenantData erases everything the tenant owns, and user accounts left without a tenant.
func (s *SQLite) DeleteTenantData(tenant string) error {
	s.flush()
	tx, err := s.w.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range []string{"connections", "projects", "incidents", "mitigations", "traffic", "audit_log", "memberships"} {
		if _, err := tx.Exec(`DELETE FROM `+t+` WHERE tenant_id = ?`, tenant); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(`DELETE FROM tenants WHERE id = ?`, tenant); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM users WHERE id NOT IN (SELECT user_id FROM memberships)`); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLite) Ping() error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return s.r.PingContext(ctx)
}

// Close drains queued writes, then closes both pools.
func (s *SQLite) Close() error {
	s.closed.Do(func() {
		close(s.q)
		<-s.done
		_, _ = s.w.Exec(`PRAGMA optimize`)
		for _, st := range s.stmts {
			st.Close()
		}
		s.r.Close()
		s.w.Close()
	})
	return nil
}

// ---- maintenance ----

// Maintain applies retention, pseudonymizes old source IPs, trims the WAL and refreshes
// planner statistics. Safe to run while serving; call hourly.
func (s *SQLite) Maintain(now time.Time) error {
	s.flush()
	for _, q := range []struct {
		sql string
		arg int64
	}{
		{`DELETE FROM incidents WHERE last_seen < ?`, ms(now.Add(-IncidentRetention))},
		{`DELETE FROM mitigations WHERE status NOT IN ('proposed', 'approved', 'applied') AND expires_at < ?`, ms(now.Add(-MitigationRetention))},
		{`DELETE FROM audit_log WHERE at < ?`, ms(now.Add(-AuditRetention))},
		{`DELETE FROM sessions WHERE expires_at <= ?`, ms(now)},
		{`DELETE FROM traffic WHERE minute < ?`, ms(now.Add(-TrafficRetention))},
		{`DELETE FROM incidents WHERE last_seen <= (SELECT last_seen FROM incidents ORDER BY last_seen DESC LIMIT 1 OFFSET ?)`, int64(MaxIncidents)},
	} {
		if _, err := s.w.Exec(q.sql, q.arg); err != nil {
			return err
		}
	}
	if err := s.pseudonymize(now); err != nil {
		return err
	}
	for _, p := range []string{`PRAGMA incremental_vacuum`, `PRAGMA wal_checkpoint(TRUNCATE)`, `PRAGMA optimize`} {
		if _, err := s.w.Exec(p); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

// pseudonymize replaces the source IP in closed incidents older than PseudonymizeAfter
// with a keyed HMAC, everywhere it appears in the stored document (summaries, notes).
func (s *SQLite) pseudonymize(now time.Time) error {
	var keyHex string
	if err := s.w.QueryRow(`SELECT value FROM settings WHERE key = 'pseudonym_key'`).Scan(&keyHex); err != nil {
		return err
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return err
	}
	for {
		rows, err := s.w.Query(`SELECT id, doc FROM incidents WHERE pseudonymized = 0 AND status = 'closed' AND last_seen < ? LIMIT 200`,
			ms(now.Add(-PseudonymizeAfter)))
		if err != nil {
			return err
		}
		type row struct {
			id  string
			doc []byte
		}
		var batch []row
		for rows.Next() {
			var r row
			if err := rows.Scan(&r.id, &r.doc); err != nil {
				rows.Close()
				return err
			}
			batch = append(batch, r)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		tx, err := s.w.Begin()
		if err != nil {
			return err
		}
		for _, r := range batch {
			if _, err := tx.Exec(`UPDATE incidents SET doc = ?, pseudonymized = 1 WHERE id = ?`, pack([]byte(Pseudonymize(string(unpack(r.doc)), key))), r.id); err != nil {
				tx.Rollback()
				return err
			}
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
}

// Pseudonymize rewrites an incident document so its source IP becomes "pseudo:<hmac16>".
func Pseudonymize(doc string, key []byte) string {
	var head struct {
		Source string `json:"source"`
	}
	if json.Unmarshal([]byte(doc), &head) != nil || head.Source == "" || strings.HasPrefix(head.Source, "pseudo:") {
		return doc
	}
	m := hmac.New(sha256.New, key)
	m.Write([]byte(head.Source))
	pseudo := "pseudo:" + hex.EncodeToString(m.Sum(nil))[:16]
	// Boundaries stop 1.2.3.4 from matching inside 1.2.3.45.
	re := regexp.MustCompile(`(^|[^0-9A-Fa-f:.])` + regexp.QuoteMeta(head.Source) + `($|[^0-9A-Fa-f:.])`)
	return re.ReplaceAllString(doc, "${1}"+pseudo+"${2}")
}

// Incident documents are stored deflated behind a zero byte (JSON never starts with one);
// rows written before compression stay plain JSON and are read as they are.
func pack(doc []byte) []byte {
	var b bytes.Buffer
	b.WriteByte(0)
	w, _ := flate.NewWriter(&b, flate.BestSpeed)
	w.Write(doc)
	w.Close()
	return b.Bytes()
}

func unpack(doc []byte) []byte {
	if len(doc) == 0 || doc[0] != 0 {
		return doc
	}
	out, err := io.ReadAll(flate.NewReader(bytes.NewReader(doc[1:])))
	if err != nil {
		return nil
	}
	return out
}

// Backup writes a consistent snapshot (VACUUM INTO, safe under concurrent writes) to dir
// and keeps the newest keep snapshots. Returns the snapshot path.
func (s *SQLite) Backup(dir string, keep int, now time.Time) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	final := filepath.Join(dir, "veyl-"+now.UTC().Format("20060102T150405Z")+".db")
	tmp := final + ".partial"
	_ = os.Remove(tmp)
	if _, err := s.w.Exec(`VACUUM INTO ?`, tmp); err != nil { // read pool is query_only, which refuses VACUUM INTO
		_ = os.Remove(tmp)
		return "", fmt.Errorf("backup: %w", err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return "", err
	}
	old, _ := filepath.Glob(filepath.Join(dir, "veyl-*.db"))
	sort.Strings(old) // timestamped names sort chronologically
	for len(old) > keep && keep > 0 {
		_ = os.Remove(old[0])
		old = old[1:]
	}
	return final, nil
}
