// Package audit is an append-only, hash-chained audit log. Each entry commits to the
// previous entry's hash, so deletion or modification is detectable with Verify.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"
	"time"
)

type Entry struct {
	Seq       int64             `json:"seq"`
	At        time.Time         `json:"at"`
	TenantID  string            `json:"tenantId"`
	ProjectID string            `json:"projectId,omitempty"`
	Actor     string            `json:"actor"` // user id, "system", or "engine"
	Action    string            `json:"action"`
	Detail    map[string]string `json:"detail,omitempty"` // never credentials
	Prev      string            `json:"prev"`
	Hash      string            `json:"hash"`
}

// Sink persists entries (the store). Errors are surfaced, never swallowed.
type Sink func(Entry) error

type Log struct {
	mu      sync.Mutex
	entries []Entry
	max     int
	last    string
	seq     int64
	sink    Sink
	Now     func() time.Time
}

func New(max int, sink Sink) *Log { return &Log{max: max, sink: sink, Now: time.Now} }

// Resume continues an existing chain (from the store) so sequence numbers and hashes
// stay contiguous across restarts. Call before the first Append.
func (l *Log) Resume(seq int64, lastHash string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq, l.last = seq, lastHash
}

func hashOf(e Entry) string {
	e.Hash = ""
	b, _ := json.Marshal(e)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func (l *Log) Append(tenant, project, actor, action string, detail map[string]string) (Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e := Entry{Seq: l.seq, At: l.Now().UTC(), TenantID: tenant, ProjectID: project, Actor: actor, Action: action, Detail: detail, Prev: l.last}
	e.Hash = hashOf(e)
	l.last = e.Hash
	l.entries = append(l.entries, e)
	if len(l.entries) > l.max { // in-memory tail only; the sink holds the full history
		l.entries = l.entries[len(l.entries)-l.max:]
	}
	if l.sink != nil {
		return e, l.sink(e)
	}
	return e, nil
}

// List returns entries for a tenant, newest first.
func (l *Log) List(tenant string, limit int) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []Entry
	for i := len(l.entries) - 1; i >= 0 && len(out) < limit; i-- {
		if l.entries[i].TenantID == tenant {
			out = append(out, l.entries[i])
		}
	}
	return out
}

// Verify checks the chain over a contiguous, oldest-first slice of entries.
func Verify(entries []Entry) (ok bool, brokenAt int64) {
	for i, e := range entries {
		if hashOf(e) != e.Hash {
			return false, e.Seq
		}
		if i > 0 && e.Prev != entries[i-1].Hash {
			return false, e.Seq
		}
	}
	return true, 0
}

// Tail returns the in-memory chain, oldest first, for verification.
func (l *Log) Tail() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]Entry(nil), l.entries...)
}
