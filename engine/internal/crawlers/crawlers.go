// Package crawlers verifies search-engine and AI crawlers by IP, using the ranges each
// operator publishes. Provider telemetry carries no user agent, and user agents are
// spoofable anyway; published ranges are the verification method the operators
// themselves document. Verified crawlers are never recommended for mitigation and are
// excluded from guard rules, so SEO and AI visibility are never harmed by Veyl.
package crawlers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
)

// Operator is one published crawler range list.
type Operator struct {
	Name    string // shown in evidence, e.g. "Googlebot"
	Purpose string // search | ai_training | ai_search | ai_assistant | fetcher
	URL     string
	// Guard: exclude these ranges from native guard rules. User-triggered fetchers are
	// left out to keep guard rules small; they are still never recommended for mitigation.
	Guard bool
}

// Operators are the official, free range files. All share one JSON shape:
// {"prefixes":[{"ipv4Prefix":"..."},{"ipv6Prefix":"..."}]}.
var Operators = []Operator{
	{"Googlebot", "search", "https://developers.google.com/static/crawling/ipranges/common-crawlers.json", true},
	{"Google special crawlers", "search", "https://developers.google.com/static/crawling/ipranges/special-crawlers.json", true},
	{"Google user-triggered fetchers", "fetcher", "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers.json", false},
	{"Google user-triggered fetchers (Google)", "fetcher", "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json", false},
	{"Bingbot", "search", "https://www.bing.com/toolbox/bingbot.json", true},
	{"DuckDuckBot", "search", "https://duckduckgo.com/duckduckbot.json", true},
	{"Applebot", "search", "https://search.developer.apple.com/applebot.json", true},
	{"GPTBot", "ai_training", "https://openai.com/gptbot.json", true},
	{"OAI-SearchBot", "ai_search", "https://openai.com/searchbot.json", true},
	{"ChatGPT-User", "ai_assistant", "https://openai.com/chatgpt-user.json", true},
	{"PerplexityBot", "ai_search", "https://www.perplexity.ai/perplexitybot.json", true},
	{"Perplexity-User", "ai_assistant", "https://www.perplexity.ai/perplexity-user.json", true},
	{"CCBot", "ai_training", "https://index.commoncrawl.org/ccbot.json", true},
}

// Registry answers "is this IP a verified crawler?" in O(prefix lengths).
type Registry struct {
	mu      sync.RWMutex
	byOp    map[string][]netip.Prefix
	index   map[int]map[netip.Prefix]string // prefix length -> masked prefix -> operator
	lengths []int
	guard   map[string]bool
	Updated time.Time
}

func New() *Registry {
	return &Registry{byOp: map[string][]netip.Prefix{}, index: map[int]map[netip.Prefix]string{}, guard: map[string]bool{}}
}

// Static builds a registry from fixed ranges (tests, simulator). All operators guard.
func Static(ranges map[string][]string) *Registry {
	r := New()
	for op, list := range ranges {
		var ps []netip.Prefix
		for _, s := range list {
			if p, err := netip.ParsePrefix(s); err == nil {
				ps = append(ps, p.Masked())
			}
		}
		r.byOp[op], r.guard[op] = ps, true
	}
	r.rebuild()
	return r
}

func (r *Registry) rebuild() {
	r.index = map[int]map[netip.Prefix]string{}
	for op, ps := range r.byOp {
		for _, p := range ps {
			m := r.index[p.Bits()]
			if m == nil {
				m = map[netip.Prefix]string{}
				r.index[p.Bits()] = m
			}
			m[p] = op
		}
	}
	r.lengths = r.lengths[:0]
	for l := range r.index {
		r.lengths = append(r.lengths, l)
	}
	sort.Sort(sort.Reverse(sort.IntSlice(r.lengths))) // most specific first
}

// Match returns the operator whose published ranges contain ip.
func (r *Registry) Match(ip string) (string, bool) {
	if r == nil {
		return "", false
	}
	p, ok := model.SourcePrefix(ip) // an address or an IPv6 /64
	if !ok {
		return "", false
	}
	a := p.Addr()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, l := range r.lengths {
		if l > a.BitLen() {
			continue
		}
		p, err := a.Prefix(l)
		if err != nil {
			continue
		}
		if op, ok := r.index[l][p]; ok {
			return op, true
		}
	}
	return "", false
}

// GuardPrefixes returns the ranges to exclude from guard rules, sorted for stable output.
func (r *Registry) GuardPrefixes() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []string
	for op, ps := range r.byOp {
		if !r.guard[op] {
			continue
		}
		for _, p := range ps {
			out = append(out, p.String())
		}
	}
	sort.Strings(out)
	return out
}

// Len is the number of known prefixes.
func (r *Registry) Len() int {
	r.mu.RLock()
	defer r.mu.RUnlock()
	n := 0
	for _, ps := range r.byOp {
		n += len(ps)
	}
	return n
}

// Refresh downloads every operator list. An operator whose download fails keeps its
// previous ranges. Returns whether the guard-relevant set changed.
func (r *Registry) Refresh(ctx context.Context, hc *http.Client, ops []Operator) (changed bool, err error) {
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	before := fmt.Sprint(r.GuardPrefixes())
	var failed []string
	for _, op := range ops {
		ps, ferr := fetch(ctx, hc, op.URL)
		if ferr != nil || len(ps) == 0 {
			failed = append(failed, op.Name)
			continue
		}
		r.mu.Lock()
		r.byOp[op.Name], r.guard[op.Name] = ps, op.Guard
		r.mu.Unlock()
	}
	r.mu.Lock()
	r.rebuild()
	r.Updated = time.Now()
	r.mu.Unlock()
	if len(failed) > 0 {
		err = fmt.Errorf("crawler ranges unavailable for %v (previous ranges kept)", failed)
	}
	return fmt.Sprint(r.GuardPrefixes()) != before, err
}

func fetch(ctx context.Context, hc *http.Client, url string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Veyl-crawler-verification/1.0 (+https://github.com/franciscogfsm/Veyl)")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %d", url, resp.StatusCode)
	}
	return Parse(io.LimitReader(resp.Body, 4<<20))
}

// Parse reads the shared range-file format.
func Parse(rd io.Reader) ([]netip.Prefix, error) {
	var doc struct {
		Prefixes []struct {
			V4 string `json:"ipv4Prefix"`
			V6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.NewDecoder(rd).Decode(&doc); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, p := range doc.Prefixes {
		for _, s := range []string{p.V4, p.V6} {
			if s == "" {
				continue
			}
			if pf, err := netip.ParsePrefix(s); err == nil && pf.Bits() >= 8 { // refuse absurdly broad entries
				out = append(out, pf.Masked())
			}
		}
	}
	return out, nil
}
