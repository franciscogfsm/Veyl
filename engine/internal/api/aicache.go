package api

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	mdl "github.com/franciscogfsm/Veyl/engine/internal/model"
)

// aiCache stores AI answers so the user's key is only spent when the answer would change.
//   - Explanations are keyed on the verdict (confidence, which signals, which request kinds,
//     origin, recommendation), not on counts: an attacker that keeps going doesn't cost a new
//     explanation per request.
//   - Concurrent identical requests (two tabs, a double render) share one model call.
//   - Entries survive restarts (a JSON file next to the database) and the oldest are evicted first.
type aiCache struct {
	mu       sync.Mutex
	entries  map[string]explanation
	owner    map[string]string // key -> tenant, so erasing a tenant erases its answers
	inflight map[string]*aiCall
	stats    map[string]*AIStats // tenant -> usage
	dirty    bool
	max      int
}

type aiCall struct {
	done chan struct{}
	e    explanation
	err  error
}

// AIStats is what the cache saved a tenant, shown in Settings.
type AIStats struct {
	Calls     int     `json:"calls"`     // answers paid for
	Hits      int     `json:"hits"`      // answers served from the cache
	Spent     float64 `json:"spent"`     // USD reported by OpenRouter for paid calls
	Saved     float64 `json:"saved"`     // USD the cached answers cost when first made
	TokensOut int     `json:"tokensOut"` // tokens the cache avoided
}

func newAICache(max int) *aiCache {
	return &aiCache{entries: map[string]explanation{}, owner: map[string]string{}, inflight: map[string]*aiCall{}, stats: map[string]*AIStats{}, max: max}
}

var aiMem = newAICache(5000)

func (c *aiCache) stat(tenant string) *AIStats {
	s := c.stats[tenant]
	if s == nil {
		s = &AIStats{}
		c.stats[tenant] = s
	}
	return s
}

// Stats returns a copy of the tenant's counters.
func (c *aiCache) Stats(tenant string) AIStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return *c.stat(tenant)
}

// do returns the cached answer for key when it is younger than ttl (0: no expiry), otherwise
// runs fn once, even when several callers ask at the same time. fresh skips the cache lookup.
func (c *aiCache) do(tenant, key string, ttl time.Duration, fresh bool, now time.Time, fn func() (explanation, error)) (explanation, bool, error) {
	c.mu.Lock()
	if e, ok := c.entries[key]; ok && !fresh && (ttl == 0 || now.Sub(e.At) < ttl) {
		s := c.stat(tenant)
		s.Hits++
		s.Saved += e.Usage.Cost
		s.TokensOut += e.Usage.PromptTokens + e.Usage.CompletionTokens
		c.mu.Unlock()
		e.Cached = true
		return e, true, nil
	}
	if call, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		<-call.done
		e := call.e // a copy: other waiters read the shared result
		if call.err == nil {
			c.mu.Lock()
			s := c.stat(tenant)
			s.Hits++
			s.Saved += e.Usage.Cost
			s.TokensOut += e.Usage.PromptTokens + e.Usage.CompletionTokens
			c.mu.Unlock()
			e.Cached = true
		}
		return e, call.err == nil, call.err
	}
	call := &aiCall{done: make(chan struct{})}
	c.inflight[key] = call
	c.mu.Unlock()

	call.e, call.err = fn()

	c.mu.Lock()
	delete(c.inflight, key)
	if call.err == nil {
		c.entries[key] = call.e
		c.owner[key] = tenant
		c.dirty = true
		s := c.stat(tenant)
		s.Calls++
		s.Spent += call.e.Usage.Cost
		c.evict()
	}
	c.mu.Unlock()
	close(call.done)
	return call.e, false, call.err
}

// evict drops the oldest tenth once over max. Caller holds mu.
func (c *aiCache) evict() {
	if len(c.entries) <= c.max {
		return
	}
	type kv struct {
		k  string
		at time.Time
	}
	all := make([]kv, 0, len(c.entries))
	for k, e := range c.entries {
		all = append(all, kv{k, e.At})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })
	for _, x := range all[:len(all)-c.max*9/10] {
		delete(c.entries, x.k)
		delete(c.owner, x.k)
	}
}

// Purge forgets every answer and counter of a tenant.
func (c *aiCache) Purge(tenant string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, t := range c.owner {
		if t == tenant {
			delete(c.entries, k)
			delete(c.owner, k)
		}
	}
	delete(c.stats, tenant)
	c.dirty = true
}

type aiCacheFile struct {
	Entries map[string]explanation `json:"entries"`
	Owner   map[string]string      `json:"owner"`
	Stats   map[string]*AIStats    `json:"stats"`
}

// Save writes the cache atomically when it changed. Answers hold no IPs or keys.
func (c *aiCache) Save(path string) error {
	c.mu.Lock()
	if !c.dirty {
		c.mu.Unlock()
		return nil
	}
	b, err := json.Marshal(aiCacheFile{c.entries, c.owner, c.stats})
	c.dirty = false
	c.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Load restores a saved cache. A missing file is not an error.
func (c *aiCache) Load(path string) error {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	var f aiCacheFile
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, e := range f.Entries {
		if t, ok := f.Owner[k]; ok { // entries without an owner can't be erased with their tenant: drop them
			c.entries[k] = e
			c.owner[k] = t
		}
	}
	for t, s := range f.Stats {
		if s != nil {
			c.stats[t] = s
		}
	}
	c.evict()
	return nil
}

// SaveAICache / LoadAICache persist AI answers across restarts (called by main).
func (s *Server) SaveAICache(path string) error { return aiMem.Save(path) }
func (s *Server) LoadAICache(path string) error { return aiMem.Load(path) }

// verdictKey identifies what an explanation depends on. Counts and timestamps are left out on
// purpose: they change with every request while the story stays the same.
func verdictKey(tenant, model string, inc mdl.Incident) string {
	sig := make([]string, 0, len(inc.Signals))
	for _, x := range inc.Signals {
		sig = append(sig, x.ID)
	}
	sort.Strings(sig)
	fams := make([]string, 0, len(inc.Families))
	for f, n := range inc.Families {
		if n > 0 {
			fams = append(fams, f)
		}
	}
	sort.Strings(fams)
	origin := ""
	if o := inc.Origin; o != nil {
		origin = fmt.Sprintf("%d/%s/%s", o.ASN, o.Country, o.Network)
	}
	raw := strings.Join([]string{"explain", tenant, inc.ID, model, string(inc.Confidence), string(inc.Delta), fmt.Sprint(inc.Recommend), inc.Crawler,
		strings.Join(sig, ","), strings.Join(fams, ","), origin, string(inc.Label)}, "|")
	return hashKey(raw)
}

func hashKey(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:16])
}
