// Package store persists Veyl state. Two implementations: SQLite (production, embedded)
// and Memory (simulator, tests). Callers depend only on the Store interface, so a
// PostgreSQL implementation can be added without touching the engine or API.
package store

import (
	"errors"
	"slices"
	"sort"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

var (
	ErrNotFound = errors.New("not found")
	ErrConflict = errors.New("already exists")
)

// User is a dashboard account. PasswordHash is an argon2id PHC string.
type User struct {
	ID           string
	Email        string
	PasswordHash string
	CreatedAt    time.Time
}

// Session is a sign-in. Only the SHA-256 of the bearer token is stored.
type Session struct {
	TokenHash string
	UserID    string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// Connection is an authorization to a provider account. Secret is sealed (AES-GCM).
type Connection struct {
	ID        string    `json:"id"`
	TenantID  string    `json:"tenant_id"`
	Provider  string    `json:"provider"` // vercel
	Access    string    `json:"access"`   // read | write
	Method    string    `json:"method"`   // oauth | token
	TeamID    string    `json:"team_id"`
	Sealed    string    `json:"secret_sealed"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
}

type Project struct {
	ID                string     `json:"id"`
	TenantID          string     `json:"tenant_id"`
	ReadConnectionID  string     `json:"read_connection_id"`
	WriteConnectionID string     `json:"write_connection_id"` // empty: read-only
	ProviderProjectID string     `json:"provider_project_id"`
	Name              string     `json:"name"`
	Plan              string     `json:"plan"`
	Mode              model.Mode `json:"mode"`
	SensorsInstalled  bool       `json:"sensors_installed"`
	Allowlist         []string   `json:"allowlist"`
	CreatedAt         time.Time  `json:"created_at"`
}

type Store interface {
	PutConnection(Connection) error
	GetConnection(tenant, id string) (Connection, error)
	ListConnections(tenant string) ([]Connection, error)
	DeleteConnection(tenant, id string) error

	PutProject(Project) error
	ListProjects(tenant string) ([]Project, error) // tenant "" = all (engine startup only)
	DeleteProject(tenant, id string) error

	PutIncident(model.Incident) error
	PutMitigation(model.Mitigation) error
	ListMitigations() ([]model.Mitigation, error)
	PutAudit(audit.Entry) error

	LastAudit() (seq int64, hash string, err error) // resume the hash chain after restart

	// CreateUser atomically creates the user, a personal tenant and an owner membership.
	CreateUser(u User, tenantID, tenantName string) error
	HasUsers() (bool, error)
	UserByEmail(email string) (User, error)
	PutSession(Session) error
	SessionUser(tokenHash string, now time.Time) (userID string, err error)
	DeleteSession(tokenHash string) error

	Memberships(userID string) ([]string, error)
	DeleteTenantData(tenant string) error
	Ping() error
	Close() error
}

type Memory struct {
	mu    sync.Mutex
	conns map[string]Connection
	projs map[string]Project
	incs  map[string]model.Incident
	mits  map[string]model.Mitigation
	aud   []audit.Entry
	users map[string]User     // email -> user
	sess  map[string]Session  // token hash -> session
	Users map[string][]string // userID -> tenants
}

func NewMemory() *Memory {
	return &Memory{conns: map[string]Connection{}, projs: map[string]Project{}, incs: map[string]model.Incident{},
		mits: map[string]model.Mitigation{}, users: map[string]User{}, sess: map[string]Session{}, Users: map[string][]string{}}
}

func (m *Memory) PutConnection(c Connection) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.conns[c.ID] = c
	return nil
}

func (m *Memory) GetConnection(tenant, id string) (Connection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.conns[id]
	if !ok || (tenant != "" && c.TenantID != tenant) {
		return Connection{}, ErrNotFound
	}
	return c, nil
}

func (m *Memory) ListConnections(tenant string) ([]Connection, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Connection
	for _, c := range m.conns {
		if c.TenantID == tenant {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) DeleteConnection(tenant, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.conns[id]; !ok || c.TenantID != tenant {
		return ErrNotFound
	}
	delete(m.conns, id)
	return nil
}

func (m *Memory) PutProject(p Project) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.projs[p.ID] = p
	return nil
}

func (m *Memory) ListProjects(tenant string) ([]Project, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Project
	for _, p := range m.projs {
		if tenant == "" || p.TenantID == tenant {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (m *Memory) DeleteProject(tenant, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p, ok := m.projs[id]; !ok || p.TenantID != tenant {
		return ErrNotFound
	}
	delete(m.projs, id)
	for k, v := range m.incs {
		if v.ProjectID == id {
			delete(m.incs, k)
		}
	}
	return nil
}

func (m *Memory) PutIncident(i model.Incident) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.incs[i.ID] = i
	return nil
}

func (m *Memory) PutMitigation(x model.Mitigation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.mits[x.ID] = x
	return nil
}

func (m *Memory) ListMitigations() ([]model.Mitigation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.Mitigation
	for _, x := range m.mits {
		out = append(out, x)
	}
	return out, nil
}

func (m *Memory) PutAudit(e audit.Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.aud = append(m.aud, e)
	return nil
}

func (m *Memory) LastAudit() (int64, string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.aud) == 0 {
		return 0, "", nil
	}
	e := m.aud[len(m.aud)-1]
	return e.Seq, e.Hash, nil
}

func (m *Memory) CreateUser(u User, tenantID, _ string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[u.Email]; ok {
		return ErrConflict
	}
	m.users[u.Email] = u
	m.Users[u.ID] = []string{tenantID}
	return nil
}

func (m *Memory) HasUsers() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.users) > 0, nil
}

func (m *Memory) UserByEmail(email string) (User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[email]
	if !ok {
		return User{}, ErrNotFound
	}
	return u, nil
}

func (m *Memory) PutSession(x Session) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sess[x.TokenHash] = x
	return nil
}

func (m *Memory) SessionUser(h string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	x, ok := m.sess[h]
	if !ok || !now.Before(x.ExpiresAt) {
		return "", ErrNotFound
	}
	return x.UserID, nil
}

func (m *Memory) DeleteSession(h string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.sess, h)
	return nil
}

func (m *Memory) Ping() error  { return nil }
func (m *Memory) Close() error { return nil }

func (m *Memory) Memberships(userID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Users[userID], nil
}

func (m *Memory) DeleteTenantData(tenant string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, v := range m.conns {
		if v.TenantID == tenant {
			delete(m.conns, k)
		}
	}
	for k, v := range m.projs {
		if v.TenantID == tenant {
			delete(m.projs, k)
		}
	}
	for k, v := range m.incs {
		if v.TenantID == tenant {
			delete(m.incs, k)
		}
	}
	for k, v := range m.mits {
		if v.TenantID == tenant {
			delete(m.mits, k)
		}
	}
	for id, ts := range m.Users {
		if ts = slices.DeleteFunc(ts, func(t string) bool { return t == tenant }); len(ts) == 0 {
			delete(m.Users, id)
			for e, u := range m.users {
				if u.ID == id {
					delete(m.users, e)
				}
			}
		} else {
			m.Users[id] = ts
		}
	}
	return nil
}
