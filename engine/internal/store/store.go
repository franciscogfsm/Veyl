// Package store persists Veyl state. Two implementations: Memory (self-host, dev, tests)
// and Supabase (PostgREST over HTTPS with the service role key, server-side only).
package store

import (
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

var ErrNotFound = errors.New("not found")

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

	Memberships(userID string) ([]string, error)
	DeleteTenantData(tenant string) error
}

type Memory struct {
	mu    sync.Mutex
	conns map[string]Connection
	projs map[string]Project
	incs  map[string]model.Incident
	mits  map[string]model.Mitigation
	aud   []audit.Entry
	Users map[string][]string // userID -> tenants (self-host: static)
}

func NewMemory() *Memory {
	return &Memory{conns: map[string]Connection{}, projs: map[string]Project{}, incs: map[string]model.Incident{},
		mits: map[string]model.Mitigation{}, Users: map[string][]string{}}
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
	return nil
}
