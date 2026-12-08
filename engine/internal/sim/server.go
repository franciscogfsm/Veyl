package sim

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

// Options model provider behaviour that affects Veyl.
type Options struct {
	TelemetryDelay time.Duration // time before a request appears in the events API
	Bucket         time.Duration // provider aggregation window per (rule, ip, action)
	FailRate       float64       // probability of a 503 on any API call (outage testing)
	RateLimit      int           // API calls per minute per project; 0 = unlimited
	DDoSPerMinute  int           // requests/min from one source that triggers system mitigation
}

func DefaultOptions() Options {
	return Options{TelemetryDelay: 60 * time.Second, Bucket: 5 * time.Minute, DDoSPerMinute: 600}
}

type incr struct {
	t time.Time
	n int64
}

type row struct {
	ruleID, ruleName, action, actionType, ip, host string
	start, end                                     time.Time
	incs                                           []incr
}

type persistBlock struct {
	until        time.Time
	ruleID, name string
}

type Project struct {
	ID      string
	Host    string
	Actors  []Actor
	rules   []vercel.Rule
	rows    map[string]*row
	nextID  int
	persist map[string]persistBlock // native persistent actions: ip -> block
	ips     []vercel.IPRule         // project IP blocks (free, separate from custom rules)
	ipLimit int
	// Ground-truth accounting for benchmarks.
	Truth map[string]*Truth
}

// Truth accumulates what actually happened to each actor's requests.
type Truth struct {
	Actor              Actor
	FirstMalicious     time.Time
	Total, Allowed     int64
	DeniedBy           map[string]int64 // system | customer | veyl
	CollateralVeyl     int64            // Veyl-denied requests that were not probes (real pages, 404s, logins)
	FirstVeylDeny      time.Time
	AllowedAfterDecide int64 // filled in by the benchmark
}

type Server struct {
	mu       sync.Mutex
	Opt      Options
	Now      time.Time
	Projects map[string]*Project
	Calls    map[string]int // per endpoint
	minute   map[string]int // rate limit accounting: project -> calls this minute
	minuteAt time.Time
	rng      *rand.Rand
}

func NewServer(opt Options, start time.Time, seed uint64) *Server {
	return &Server{Opt: opt, Now: start, Projects: map[string]*Project{}, Calls: map[string]int{}, minute: map[string]int{},
		rng: rand.New(rand.NewPCG(seed, 7))}
}

// AddProject registers a project with the two customer rules most teams start with.
func (s *Server) AddProject(id, host string, actors []Actor) *Project {
	return s.AddProjectProfile(id, host, actors, Profile{ScannerRule: true, WPRule: true})
}

// AddProjectProfile registers a project whose customer rules follow the profile.
func (s *Server) AddProjectProfile(id, host string, actors []Actor, prof Profile) *Project {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := &Project{ID: id, Host: host, Actors: actors, rows: map[string]*row{}, Truth: map[string]*Truth{}, persist: map[string]persistBlock{}, ipLimit: 40}
	if prof.Plan == "hobby" {
		p.ipLimit = sensor.HobbyIPBlocks
	}
	if prof.ScannerRule {
		p.rules = append(p.rules, vercel.Rule{ID: "rule_cust_scanners", Name: "Block scanner user agents", Active: true, Action: vercel.RuleAction{Mitigate: &vercel.Mitigate{Action: "deny"}}})
	}
	if prof.WPRule {
		p.rules = append(p.rules, vercel.Rule{ID: "rule_cust_wp", Name: "Block WordPress probes", Active: true, Action: vercel.RuleAction{Mitigate: &vercel.Mitigate{Action: "deny"}}})
	}
	if prof.AIChallenge {
		p.rules = append(p.rules, vercel.Rule{ID: "rule_cust_ai", Name: "Challenge AI crawlers", Active: true, Action: vercel.RuleAction{Mitigate: &vercel.Mitigate{Action: "challenge"}}})
	}
	for _, a := range actors {
		p.Truth[a.IP] = &Truth{Actor: a, DeniedBy: map[string]int64{}}
	}
	s.Projects[id] = p
	return p
}

func (p *Project) rule(name string) *vercel.Rule {
	for i := range p.rules {
		if p.rules[i].Name == name && p.rules[i].Active {
			return &p.rules[i]
		}
	}
	return nil
}

// sensorFor finds the active sensor rule that would report a family (separate or merged).
func (p *Project) sensorFor(family string) *vercel.Rule {
	if r := p.rule(sensor.Prefix + family); r != nil {
		return r
	}
	if r := p.rule(sensor.Prefix + sensor.MiscFamily); r != nil && strings.Contains(r.Description, family) {
		return r
	}
	return nil
}

func (p *Project) veylBlocks(ip string) *vercel.Rule {
	r := p.rule(sensor.EnforceName)
	if r == nil {
		return nil
	}
	for _, g := range r.ConditionGroup {
		for _, c := range g.Conditions {
			switch v := c.Value.(type) {
			case []string:
				for _, x := range v {
					if ipIn(x, ip) {
						return r
					}
				}
			case []any:
				for _, x := range v {
					if s, _ := x.(string); ipIn(s, ip) {
						return r
					}
				}
			}
		}
	}
	return nil
}

// Step simulates one minute of traffic for every project, starting at s.Now.
func (s *Server) Step(minute int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.Projects {
		for _, a := range p.Actors {
			if minute < a.Start || minute >= a.End {
				continue
			}
			emits := a.Behave(minute, s.rng)
			total := 0
			for _, e := range emits {
				total += e.N
			}
			for _, e := range emits {
				if e.N <= 0 {
					continue
				}
				t := s.Now.Add(time.Duration(s.rng.IntN(60)) * time.Second)
				s.evaluate(p, a, e, total, t)
			}
		}
	}
	s.Now = s.Now.Add(time.Minute)
}

// evaluate models Vercel's evaluation order: Veyl IP rule / system DDoS / customer
// rules / log sensors (the most specific matched log rule is reported).
var probeFamily = map[string]bool{"admin_probe": true, "source_disclosure": true, "traversal_injection": true, "secrets": true, "framework_probe": true}

func (s *Server) evaluate(p *Project, a Actor, e Emit, perMinute int, t time.Time) {
	tr := p.Truth[a.IP]
	defer func(before int64) {
		if d := tr.DeniedBy["veyl"] - before; d > 0 && !probeFamily[e.Family] && !e.Tooling {
			tr.CollateralVeyl += d
		}
	}(tr.DeniedBy["veyl"])
	tr.Total += int64(e.N)
	if a.Malicious && tr.FirstMalicious.IsZero() {
		tr.FirstMalicious = t
	}
	n := int64(e.N)
	// Persistent actions run before the firewall rules and expire natively.
	if b, ok := p.persist[a.IP]; ok && t.Before(b.until) {
		s.record(p, b.ruleID, b.name, "deny", "customer-action", a.IP, t, n)
		tr.DeniedBy["veyl"] += n
		return
	}
	for _, b := range p.ips { // IP blocks run before custom rules
		if ipIn(b.IP, a.IP) && b.Action == "deny" {
			s.record(p, b.ID, "", "deny", "customer-action", a.IP, t, n)
			tr.DeniedBy["veyl"] += n
			if tr.FirstVeylDeny.IsZero() {
				tr.FirstVeylDeny = t
			}
			return
		}
	}
	if r := p.veylBlocks(a.IP); r != nil {
		s.record(p, r.ID, r.Name, "deny", "customer-action", a.IP, t, n)
		tr.DeniedBy["veyl"] += n
		if tr.FirstVeylDeny.IsZero() {
			tr.FirstVeylDeny = t
		}
		return
	}
	if perMinute >= s.Opt.DDoSPerMinute {
		s.record(p, "sys_dos_mitigation", "", "deny", "system-action", a.IP, t, n)
		tr.DeniedBy["system"] += n
		return
	}
	if e.Tooling {
		if r := p.rule("Block scanner user agents"); r != nil {
			s.record(p, r.ID, r.Name, "deny", "customer-action", a.IP, t, n)
			tr.DeniedBy["customer"] += n
			return
		}
	}
	if e.WP {
		if r := p.rule("Block WordPress probes"); r != nil {
			s.record(p, r.ID, r.Name, "deny", "customer-action", a.IP, t, n)
			tr.DeniedBy["customer"] += n
			return
		}
	}
	if e.AIBot {
		if r := p.rule("Challenge AI crawlers"); r != nil { // crawlers cannot solve challenges
			s.record(p, r.ID, r.Name, "challenge", "customer-action", a.IP, t, n)
			tr.DeniedBy["customer"] += n
			return
		}
	}
	if e.Family != "" {
		if g := p.rule(sensor.GuardPrefix + e.Family); g != nil && !excluded(g, a.IP) {
			s.record(p, g.ID, g.Name, "deny", "customer-action", a.IP, t, n)
			tr.DeniedBy["veyl"] += n
			if tr.FirstVeylDeny.IsZero() {
				tr.FirstVeylDeny = t
			}
			if d := g.Action.Mitigate.ActionDuration; d != nil {
				if dur, err := time.ParseDuration(strings.Replace(*d, "1d", "24h", 1)); err == nil {
					p.persist[a.IP] = persistBlock{t.Add(dur), g.ID, g.Name}
				}
			}
			return
		}
	}
	tr.Allowed += n
	fam := e.Family
	if fam == "" && e.Tooling {
		fam = "scanner_tooling"
	}
	if fam != "" {
		if r := p.sensorFor(fam); r != nil {
			s.record(p, r.ID, r.Name, "log", "customer-action", a.IP, t, n)
		} else if f, ok := sensor.Get(fam); ok && f.DrainOnly { // Veyl matches these itself on drain requests; no rule exists
			s.record(p, "drain_"+fam, sensor.Prefix+fam, "log", "customer-action", a.IP, t, n)
		}
	}
}

func (s *Server) record(p *Project, ruleID, ruleName, action, typ, ip string, t time.Time, n int64) {
	b := t.Truncate(s.Opt.Bucket)
	key := fmt.Sprintf("%s|%s|%s|%d", ruleID, ip, action, b.Unix())
	r := p.rows[key]
	if r == nil {
		r = &row{ruleID: ruleID, ruleName: ruleName, action: action, actionType: typ, ip: ip, host: p.Host, start: t, end: t}
		p.rows[key] = r
	}
	if t.Before(r.start) {
		r.start = t
	}
	if t.After(r.end) {
		r.end = t
	}
	r.incs = append(r.incs, incr{t, n})
}

// ---- HTTP: the documented endpoint shapes ----

func (s *Server) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	s.mu.Lock()
	ep := req.Method + " " + req.URL.Path
	s.Calls[ep]++
	pid := req.URL.Query().Get("projectId")
	if s.Opt.FailRate > 0 && s.rng.Float64() < s.Opt.FailRate {
		s.mu.Unlock()
		http.Error(w, `{"error":{"code":"internal","message":"simulated outage"}}`, http.StatusServiceUnavailable)
		return
	}
	if s.Opt.RateLimit > 0 {
		if m := s.Now.Truncate(time.Minute); !m.Equal(s.minuteAt) {
			s.minuteAt, s.minute = m, map[string]int{}
		}
		s.minute[pid]++
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(s.Opt.RateLimit))
		w.Header().Set("X-RateLimit-Remaining", strconv.Itoa(max(0, s.Opt.RateLimit-s.minute[pid])))
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(s.minuteAt.Add(time.Minute).Unix(), 10))
		if s.minute[pid] > s.Opt.RateLimit {
			s.mu.Unlock()
			w.Header().Set("Retry-After", "1")
			http.Error(w, `{"error":{"code":"rate_limited","message":"too many requests"}}`, http.StatusTooManyRequests)
			return
		}
	}
	defer s.mu.Unlock()
	if req.Header.Get("Authorization") == "" {
		http.Error(w, `{"error":{"code":"forbidden","message":"missing token"}}`, http.StatusForbidden)
		return
	}
	p := s.Projects[pid]
	switch {
	case req.URL.Path == "/v2/teams":
		writeJSON(w, map[string]any{"teams": []vercel.Team{{ID: "team_sim", Slug: "sim", Name: "Simulated team"}}})
	case req.URL.Path == "/v10/projects":
		var list []map[string]string
		for id, pr := range s.Projects {
			list = append(list, map[string]string{"id": id, "name": pr.Host})
		}
		sort.Slice(list, func(i, j int) bool { return list[i]["id"] < list[j]["id"] })
		writeJSON(w, map[string]any{"projects": list})
	case p == nil:
		http.Error(w, `{"error":{"code":"not_found","message":"project not found"}}`, http.StatusNotFound)
	case req.Method == http.MethodGet && req.URL.Path == "/v1/security/firewall/events":
		s.events(w, req, p)
	case req.Method == http.MethodGet && req.URL.Path == "/v1/security/firewall/config/active":
		writeJSON(w, vercel.Config{ID: "cfg_" + p.ID, FirewallEnabled: true, Rules: p.rules, IPs: append([]vercel.IPRule{}, p.ips...)})
	case req.Method == http.MethodPatch && req.URL.Path == "/v1/security/firewall/config":
		s.patch(w, req, p)
	default:
		http.Error(w, `{"error":{"code":"not_found","message":"unknown endpoint"}}`, http.StatusNotFound)
	}
}

func (s *Server) events(w http.ResponseWriter, req *http.Request, p *Project) {
	q := req.URL.Query()
	from, _ := strconv.ParseInt(q.Get("startTimestamp"), 10, 64)
	to, _ := strconv.ParseInt(q.Get("endTimestamp"), 10, 64)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	off, _ := strconv.Atoi(q.Get("cursor"))
	visible := s.Now.Add(-s.Opt.TelemetryDelay)
	var out []vercel.ActionRow
	for _, r := range p.rows {
		var count int64
		var last time.Time
		for _, in := range r.incs {
			if !in.t.After(visible) {
				count += in.n
				if in.t.After(last) {
					last = in.t
				}
			}
		}
		if count == 0 || r.start.UnixMilli() > to || last.UnixMilli() < from {
			continue
		}
		out = append(out, vercel.ActionRow{
			Action: r.action, ActionType: r.actionType, Count: vercel.FlexInt(count), Host: r.host, PublicIP: r.ip,
			RuleID: r.ruleID, RuleName: r.ruleName, StartTime: r.start.Format(time.RFC3339Nano), EndTime: last.Format(time.RFC3339Nano),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].StartTime != out[j].StartTime {
			return out[i].StartTime < out[j].StartTime
		}
		return out[i].RuleID+out[i].PublicIP < out[j].RuleID+out[j].PublicIP
	})
	if off > len(out) {
		off = len(out)
	}
	end := min(off+limit, len(out))
	page := map[string]any{"actions": out[off:end], "pagination": map[string]any{"hasMore": end < len(out), "next": nil}}
	if end < len(out) {
		page["pagination"] = map[string]any{"hasMore": true, "next": strconv.Itoa(end)}
	}
	writeJSON(w, page)
}

func (s *Server) patch(w http.ResponseWriter, req *http.Request, p *Project) {
	var op struct {
		Action string          `json:"action"`
		ID     *string         `json:"id"`
		Value  json.RawMessage `json:"value"`
	}
	if err := json.NewDecoder(req.Body).Decode(&op); err != nil {
		http.Error(w, `{"error":{"code":"bad_request","message":"invalid body"}}`, http.StatusBadRequest)
		return
	}
	switch op.Action {
	case "rules.insert", "rules.update":
		var r vercel.Rule
		if err := json.Unmarshal(op.Value, &r); err != nil || r.Name == "" || len(r.ConditionGroup) > 25 {
			http.Error(w, `{"error":{"code":"bad_request","message":"invalid rule"}}`, http.StatusBadRequest)
			return
		}
		if op.Action == "rules.insert" {
			p.nextID++
			r.ID = fmt.Sprintf("rule_%s_%d", p.ID, p.nextID)
			p.rules = append(p.rules, r)
		} else {
			for i := range p.rules {
				if op.ID != nil && p.rules[i].ID == *op.ID {
					r.ID = p.rules[i].ID
					p.rules[i] = r
				}
			}
		}
	case "ip.insert":
		var b vercel.IPRule
		if err := json.Unmarshal(op.Value, &b); err != nil || b.IP == "" || b.Hostname == "" || len(p.ips) >= p.ipLimit {
			http.Error(w, `{"error":{"code":"bad_request","message":"invalid ip block or limit reached"}}`, http.StatusBadRequest)
			return
		}
		p.nextID++
		b.ID = fmt.Sprintf("ip_%s_%d", p.ID, p.nextID)
		p.ips = append(p.ips, b)
	case "ip.remove":
		for i := range p.ips {
			if op.ID != nil && p.ips[i].ID == *op.ID {
				p.ips = append(p.ips[:i], p.ips[i+1:]...)
				break
			}
		}
	case "rules.remove":
		for i := range p.rules {
			if op.ID != nil && p.rules[i].ID == *op.ID {
				p.rules = append(p.rules[:i], p.rules[i+1:]...)
				break
			}
		}
	default:
		http.Error(w, `{"error":{"code":"bad_request","message":"unsupported action"}}`, http.StatusBadRequest)
		return
	}
	writeJSON(w, map[string]any{})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// ipIn: Vercel matches an address or a CIDR (Veyl blocks an IPv6 source as its /64).
func ipIn(entry, ip string) bool {
	if entry == ip {
		return true
	}
	p, err := netip.ParsePrefix(entry)
	a, err2 := netip.ParseAddr(ip)
	return err == nil && err2 == nil && p.Contains(a)
}

// excluded reports whether a rule's negated ip_address condition exempts ip.
func excluded(r *vercel.Rule, ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, g := range r.ConditionGroup {
		for _, c := range g.Conditions {
			if c.Type != "ip_address" || !c.Neg {
				continue
			}
			vals, _ := c.Value.([]any)
			for _, v := range vals {
				s, _ := v.(string)
				if pfx, err := netip.ParsePrefix(s); err == nil && pfx.Contains(addr) {
					return true
				}
				if s == ip {
					return true
				}
			}
		}
	}
	return false
}

// Advance moves the simulated clock without generating traffic (outage tests).
func (s *Server) Advance(d time.Duration) {
	s.mu.Lock()
	s.Now = s.Now.Add(d)
	s.mu.Unlock()
}

func (s *Server) Clock() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Now
}

// Rules returns a copy of a project's current rules.
func (s *Server) Rules(pid string) []vercel.Rule {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]vercel.Rule(nil), s.Projects[pid].rules...)
}
