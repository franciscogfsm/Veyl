// Package detect is Veyl's deterministic behavioural detection engine.
//
// Input: provider aggregates (source x policy x window x count). No request bodies,
// headers, cookies, or individual request sequences exist in the input, and the engine
// never pretends they do. Every signal states what was observed and what is uncertain.
package detect

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"math"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
)

type Config struct {
	Window          time.Duration // sliding evidence window per source
	IncidentGap     time.Duration // inactivity before an incident closes
	MaxSources      int           // per project; bounded memory
	MaxEvents       int           // per source
	CampaignMin     int           // other sources sharing a fingerprint
	CrossProjectMin int           // other projects probed by the same source
	IncidentScore   float64       // minimum score to open an incident
}

func DefaultConfig() Config {
	return Config{
		Window: 45 * time.Minute, IncidentGap: 30 * time.Minute, MaxSources: 50_000, MaxEvents: 256,
		CampaignMin: 3, CrossProjectMin: 2, IncidentScore: 15,
	}
}

type evt struct {
	start, end time.Time
	family     string
	kind       model.RuleKind
	outcome    model.Outcome
	count      int64
	rule       string
}

type sourceState struct {
	first, last time.Time
	events      []evt
	incident    *model.Incident
	past        []*model.Incident // earlier, closed incidents from this source, oldest first
	fp          string
	samples     []model.RequestSample
	loginFails  []time.Time     // refused POSTs to login endpoints, newest last (credential stuffing)
	prevHigh    *model.Incident // restored from a snapshot: only LastSeen, Score and Delta, never listed
	visited     time.Time       // last ordinary request seen after a probe (drain visit marker)
}

// loginPath: endpoints that take a password. Token refresh and session polling are left out:
// a broken client retries those in a loop without guessing anything.
var loginPath = regexp.MustCompile(`(^|/)(login|log-in|signin|sign-in|sign_in|sessions|authenticate|wp-login\.php|xmlrpc\.php)(/|\.|$)|/callback/credentials$`)

var calibration = regexp.MustCompile(`(?i)(non-?existent|does-?not-?exist|doesnt-?exist|should-?not-?exist|not-?a-?real-?(page|path))`)

func medianGap(ts []time.Time) time.Duration {
	if len(ts) < 2 {
		return 0
	}
	g := make([]time.Duration, len(ts)-1)
	for i := 1; i < len(ts); i++ {
		g[i-1] = ts[i].Sub(ts[i-1])
	}
	slices.Sort(g)
	return g[len(g)/2]
}

// cadenceCV is the coefficient of variation of the gaps between attempts: scripts keep a
// steady rhythm (low CV), people sharing one office IP fail at random moments (CV near 1).
func cadenceCV(ts []time.Time) float64 {
	if len(ts) < 3 {
		return 1
	}
	var sum, sq float64
	for i := 1; i < len(ts); i++ {
		g := ts[i].Sub(ts[i-1]).Seconds()
		sum += g
		sq += g * g
	}
	n := float64(len(ts) - 1)
	mean := sum / n
	if mean <= 0 {
		return 0
	}
	return math.Sqrt(math.Max(0, sq/n-mean*mean)) / mean
}

// Request samples per source (Log Drain only), for the incident's request list and replay. The
// first sampleHead are always kept, so the replay shows how an attack began. Sources without an
// incident keep only those; an incident's source keeps up to maxSamples (a rolling tail after the
// head), which bounds memory across 50,000 tracked sources.
const (
	sampleHead = 25
	maxSamples = 150
)

func addSample(s *sourceState, r model.RequestSample) {
	if n := len(s.samples); n > 0 { // the same request again (a scanner retrying): count it on the last row
		l := &s.samples[n-1]
		if l.Method == r.Method && l.Path == r.Path && l.Status == r.Status && l.Outcome == r.Outcome && l.Family == r.Family && l.Tool == r.Tool && l.Payload == r.Payload && l.Sig == r.Sig {
			l.Count += r.Count
			l.At = r.At
			return
		}
	}
	limit := sampleHead
	if s.incident != nil {
		limit = maxSamples
	}
	switch {
	case len(s.samples) < limit:
	case limit == sampleHead: // head full, no incident yet: later requests aren't needed
		return
	default: // drop the oldest tail row
		s.samples = slices.Delete(s.samples, sampleHead, sampleHead+1)
	}
	s.samples = append(s.samples, r)
}

type projectState struct {
	tenant     string
	sources    map[string]*sourceState
	fps        map[string]*fpGroup  // fingerprint -> sources last seen with it
	surge      map[string]time.Time // source -> first dense high-precision probe (swarm timing)
	surgeMin   map[int64]int        // unix minute -> surge entries starting in it (O(1) swarm counts)
	highs      map[string]bool      // candidates at high confidence (verified live at use)
	notFound   ewma                 // mean per-source 404 count, for relative volume
	coverage   model.Coverage
	allowlist  func(ip string) bool
	suppressed map[string]time.Time // source -> until (labelled legitimate)
	stats      ProjectStats
	fleet      map[string]map[string]fleetHit // client fingerprint (user agent, JA4) -> sources that sent it a precise probe
	inFleet    map[string]fleetInfo           // this poll: one-shot sources linked into a rotating fleet
}

type fleetHit struct {
	at   time.Time
	path string
}

type fleetInfo struct{ size, paths int }

// Rotation: an operator sending each request from a new proxy leaves one or two probes per
// address. fleetMin one-shot sources with one client fingerprint inside fleetWindow, asking for
// mostly different paths, are one fleet. (A viral link to /.env sends many people to one path.)
const (
	fleetMin    = 8
	fleetWindow = 15 * time.Minute
	fleetQuiet  = time.Minute
)

// linkable: the probe paths people share and click as a joke or a warning ("lol, site/.env").
// A one-shot on one of these looks exactly like a person following a link, so it never joins a
// fleet; sweeps that rotate proxies are recognised by everything else they ask for.
var linkable = map[string]bool{"/.env": true, "/.git/config": true, "/.git/HEAD": true, "/.git": true, "/.git/": true, "/wp-login.php": true, "/wp-admin": true, "/wp-admin/": true,
	"/phpmyadmin": true, "/phpmyadmin/": true, "/admin.php": true, "/backup.zip": true, "/.DS_Store": true, "/xmlrpc.php": true, "/config.php": true, "/.aws/credentials": true, "/id_rsa": true}

type fpGroup struct {
	fams []string
	srcs map[string]time.Time
}

func (p *projectState) setSurge(src string, t time.Time) {
	if old, ok := p.surge[src]; ok {
		p.dropSurgeMin(old)
	}
	p.surge[src] = t
	p.surgeMin[t.Unix()/60]++
}

func (p *projectState) dropSurgeMin(t time.Time) {
	k := t.Unix() / 60
	if p.surgeMin[k]--; p.surgeMin[k] <= 0 {
		delete(p.surgeMin, k)
	}
}

// surgeNear counts surge entries after since and within 10 minutes of at.
// shortcut: minute buckets, exact for minute-aligned windows (Vercel and the simulator); use a sorted index if sub-minute windows appear.
func (p *projectState) surgeNear(at, since time.Time) int {
	n, lo := 0, since.Unix()
	for k := at.Unix()/60 - 10; k <= at.Unix()/60+10; k++ {
		if k*60 > lo {
			n += p.surgeMin[k]
		}
	}
	return n
}

// prune drops correlation state older than the evidence window, once per poll.
func (p *projectState) prune(since, oldest time.Time) {
	for o, t := range p.surge {
		if t.Before(oldest) {
			delete(p.surge, o)
			p.dropSurgeMin(t)
		}
	}
	for fp, g := range p.fleet {
		for o, h := range g {
			if h.at.Before(since) {
				delete(g, o)
			}
		}
		if len(g) == 0 {
			delete(p.fleet, fp)
		}
	}
	for fp, g := range p.fps {
		for o, t := range g.srcs {
			if !t.After(since) {
				delete(g.srcs, o)
			}
		}
		if len(g.srcs) == 0 {
			delete(p.fps, fp)
		}
	}
}

// ProjectStats are cumulative provider outcomes, including activity that never became
// an incident because the native firewall already handled it.
type ProjectStats struct {
	Since             time.Time        `json:"since"`
	ByKind            map[string]int64 `json:"byKind"` // "<kind>:<outcome>" -> requests
	ProviderMitigated int              `json:"providerMitigatedSources"`
	SensorSources     int              `json:"sensorSources"`
	mitSrc, senSrc    map[string]bool
}

type ewma struct {
	v    float64
	init bool
}

func (e *ewma) add(x float64) {
	if !e.init {
		e.v, e.init = x, true
		return
	}
	e.v = 0.9*e.v + 0.1*x
}

type Engine struct {
	cfg      Config
	mu       sync.Mutex
	projects map[string]*projectState
	cross    map[string]map[string]time.Time // source -> project -> last sensor hit
	crossOld map[string]map[string]time.Time
	crawler  func(ip string) (string, bool)
	origin   func(ip string) *model.Origin
}

// SetOrigin installs the IP origin lookup (network, country, datacenter/VPN/Tor). Context only.
func (e *Engine) SetOrigin(f func(ip string) *model.Origin) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.origin = f
}

// SetCrawlers installs the verified-crawler lookup (published operator IP ranges).
func (e *Engine) SetCrawlers(f func(ip string) (string, bool)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.crawler = f
}

func New(cfg Config) *Engine {
	return &Engine{cfg: cfg, projects: map[string]*projectState{}, cross: map[string]map[string]time.Time{}, crossOld: map[string]map[string]time.Time{}}
}

func (e *Engine) project(tenant, id string) *projectState {
	p := e.projects[id]
	if p == nil {
		p = &projectState{tenant: tenant, sources: map[string]*sourceState{}, fps: map[string]*fpGroup{}, surge: map[string]time.Time{}, surgeMin: map[int64]int{}, highs: map[string]bool{}, suppressed: map[string]time.Time{}, fleet: map[string]map[string]fleetHit{},
			stats: ProjectStats{ByKind: map[string]int64{}, mitSrc: map[string]bool{}, senSrc: map[string]bool{}}}
		e.projects[id] = p
	}
	return p
}

// SetCoverage records what telemetry is available for a project.
func (e *Engine) SetCoverage(tenant, projectID string, c model.Coverage) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.project(tenant, projectID).coverage = c
}

// SetAllowlist installs a project allowlist predicate (authorized scanners, monitors).
func (e *Engine) SetAllowlist(tenant, projectID string, f func(ip string) bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.project(tenant, projectID).allowlist = f
}

// Process ingests observations for one project and returns snapshots of every incident
// that changed. now is the evaluation time (data time in replays and benchmarks).
func (e *Engine) Process(tenant, projectID string, obs []model.Observation, now time.Time) []model.Incident {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.project(tenant, projectID)
	touched := map[string]*sourceState{}
	for _, o := range obs {
		if o.Kind == model.KindVisit { // not evidence: only tells a person browsing from a one-shot proxy
			if s := p.sources[o.Source]; s != nil && o.End.After(s.visited) {
				s.visited = o.End
				if s.incident != nil && hasSignal(s.incident.Signals, "rotation") {
					touched[o.Source] = s
				}
			}
			continue
		}
		e.count(p, o)
		s := p.sources[o.Source]
		if s == nil {
			if len(p.sources) >= e.cfg.MaxSources {
				e.evict(p, now)
			}
			s = &sourceState{first: o.Start}
			p.sources[o.Source] = s
		}
		if o.End.After(s.last) {
			s.last = o.End
		}
		if o.Start.Before(s.first) {
			s.first = o.Start
		}
		s.events = append(s.events, evt{o.Start, o.End, o.Family, o.Kind, o.Outcome, o.Count, o.RuleName})
		if len(s.events) > e.cfg.MaxEvents {
			s.events = s.events[len(s.events)-e.cfg.MaxEvents:]
		}
		if o.Kind == model.KindSensor && !nonContent[o.Family] { // 404s from shared NATs are not reconnaissance
			e.markCross(o.Source, projectID, o.End)
		}
		touched[o.Source] = s
		if probeKind(o.Kind) && o.UserAgent != "" && o.Path != "" && fleetFamily(o.Family) {
			fp := o.UserAgent + "|" + o.JA4
			g := p.fleet[fp]
			if g == nil {
				g = map[string]fleetHit{}
				p.fleet[fp] = g
			}
			g[o.Source] = fleetHit{o.End, o.Path}
		}
		if o.Method == "POST" && (o.Status == 401 || o.Status == 403) && loginPath.MatchString(strings.ToLower(o.Path)) {
			for range min(o.Count, 50) {
				s.loginFails = append(s.loginFails, o.End)
			}
			if len(s.loginFails) > 300 {
				s.loginFails = s.loginFails[len(s.loginFails)-300:]
			}
		}
		if o.Path != "" {
			addSample(s, model.RequestSample{At: o.End, Method: o.Method, Path: o.Path, Status: o.Status, Bytes: o.Bytes,
				UserAgent: o.UserAgent, JA4: o.JA4, Family: o.Family, Tool: o.Tool, Payload: o.Payload, Sig: o.Sig, Outcome: o.Outcome, Count: o.Count})
		}
		if s.incident != nil {
			appendTimeline(s.incident, model.TimelineEntry{
				Kind: model.TLAggregated, At: o.End, Start: ptr(o.Start), End: ptr(o.End), Family: o.Family,
				Outcome: o.Outcome, RuleKind: o.Kind, Count: o.Count, Note: aggNote(o),
			})
		}
	}
	// Update the project 404 baseline from sources active this round.
	for _, s := range touched {
		if c := familyCounts(s.events, now.Add(-e.cfg.Window))["not_found"]; c > 0 {
			p.notFound.add(float64(c))
		}
	}
	p.prune(now.Add(-e.cfg.Window), now.Add(-2*e.cfg.Window))
	// Members that came before the fleet was recognisable are evaluated again, once.
	p.inFleet = map[string]fleetInfo{}
	for fp := range p.fleet {
		members, paths := e.fleetMembers(p, fp, now)
		for _, m := range members {
			p.inFleet[m] = fleetInfo{len(members), paths}
			if s := p.sources[m]; touched[m] == nil && (s.incident == nil || !hasSignal(s.incident.Signals, "rotation")) {
				touched[m] = s
			}
		}
	}
	// Sorted, so correlation between sources in the same poll is reproducible.
	srcs := make([]string, 0, len(touched))
	for src := range touched {
		srcs = append(srcs, src)
	}
	sort.Strings(srcs)
	var changed []model.Incident
	for _, src := range srcs {
		if s := touched[src]; s.incident != nil && len(s.samples) > 0 {
			s.incident.Requests = append([]model.RequestSample(nil), s.samples...)
		}
		if inc := e.evaluate(projectID, p, src, touched[src], now); inc != nil {
			if len(inc.Requests) == 0 && len(touched[src].samples) > 0 {
				inc.Requests = append([]model.RequestSample(nil), touched[src].samples...)
			}
			changed = append(changed, clone(inc))
			if isHigh(inc) {
				p.highs[src] = true
			}
		}
	}
	// Close incidents that went quiet; refresh the high-confidence candidates.
	clear(p.highs)
	for src, s := range p.sources {
		if s.incident != nil && s.incident.Status == "open" && now.Sub(s.last) > e.cfg.IncidentGap {
			s.incident.Status = "closed"
			changed = append(changed, clone(s.incident))
		}
		if s.incident != nil && isHigh(s.incident) {
			p.highs[src] = true
		}
	}
	sort.Slice(changed, func(i, j int) bool { return changed[i].ID < changed[j].ID })
	return changed
}

func (e *Engine) count(p *projectState, o model.Observation) {
	st := &p.stats
	if st.Since.IsZero() || o.Start.Before(st.Since) {
		st.Since = o.Start
	}
	st.ByKind[string(o.Kind)+":"+string(o.Outcome)] += o.Count
	if len(st.mitSrc) < 100_000 && (o.Kind == model.KindSystem || o.Kind == model.KindCustomer) && o.Outcome.Mitigating() {
		st.mitSrc[o.Source] = true
	}
	if len(st.senSrc) < 100_000 && o.Kind == model.KindSensor {
		st.senSrc[o.Source] = true
	}
	st.ProviderMitigated, st.SensorSources = len(st.mitSrc), len(st.senSrc)
}

// Stats returns cumulative provider outcome counts for a project.
func (e *Engine) Stats(projectID string) ProjectStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.projects[projectID]
	if p == nil {
		return ProjectStats{ByKind: map[string]int64{}}
	}
	c := p.stats
	c.ByKind = map[string]int64{}
	for k, v := range p.stats.ByKind {
		c.ByKind[k] = v
	}
	return c
}

func (e *Engine) markCross(src, project string, at time.Time) {
	m := e.cross[src]
	if m == nil {
		if len(e.cross) >= 200_000 { // bounded: rotate generations
			e.crossOld, e.cross = e.cross, map[string]map[string]time.Time{}
		}
		m = map[string]time.Time{}
		e.cross[src] = m
	}
	m[project] = at
}

func (e *Engine) otherProjects(src, project string, since time.Time) int {
	seen := map[string]bool{}
	for _, gen := range []map[string]map[string]time.Time{e.cross, e.crossOld} {
		for p, t := range gen[src] {
			if p != project && t.After(since) {
				seen[p] = true
			}
		}
	}
	return len(seen)
}

func (e *Engine) evict(p *projectState, now time.Time) {
	// Drop the oldest ~10% of sources without an open incident.
	type kv struct {
		k string
		t time.Time
	}
	var c []kv
	for k, s := range p.sources {
		if s.incident == nil || s.incident.Status != "open" {
			c = append(c, kv{k, s.last})
		}
	}
	sort.Slice(c, func(i, j int) bool { return c[i].t.Before(c[j].t) })
	n := len(p.sources)/10 + 1
	for i := 0; i < n && i < len(c); i++ {
		delete(p.sources, c[i].k)
	}
}

// familyCounts is what a source tried, whoever stopped it: a /.env the guard denied is still
// intent. Only drain-matched requests carry a family on a firewall-acted observation; whether
// anything got through is the delta's question, answered from sensor-kind evidence alone.
func familyCounts(ev []evt, since time.Time) map[string]int64 {
	m := map[string]int64{}
	for _, x := range ev {
		if x.family != "" && x.kind != model.KindUnknown && x.end.After(since) {
			m[x.family] += x.count
		}
	}
	return m
}

// probeFamilies excludes volume/tooling families, which have their own signals.
var nonContent = map[string]bool{"not_found": true, "auth_failure": true, "scanner_tooling": true}

func (e *Engine) evaluate(projectID string, p *projectState, src string, s *sourceState, now time.Time) *model.Incident {
	since := now.Add(-e.cfg.Window)
	fam := familyCounts(s.events, since)
	var sigs []model.Signal

	// --- content: what was probed ---
	var probe []string
	for f := range fam {
		if !nonContent[f] && f != sensor.TrapFamily {
			probe = append(probe, f)
		}
	}
	sort.Strings(probe)
	if c := fam[sensor.TrapFamily]; c > 0 {
		sigs = append(sigs, model.Signal{
			ID: "trap", Class: "behaviour", Weight: 45,
			Observed:    fmt.Sprintf("%d requests for this project's decoy path, which exists only as a Disallow line in robots.txt.", c),
			Why:         "Nothing links to the decoy and honest crawlers obey Disallow. Reading robots.txt for paths to try is reconnaissance, typical of scanners and AI agents.",
			Uncertainty: "A curious person reading robots.txt, or a crawler that ignores it, can follow it too. Alone it stays at medium; with any other probe it is high.",
		})
	}
	var promHits, promMax, lookHits int64
	promRepeated := 0
	for _, f := range probe {
		def, ok := sensor.Get(f)
		// A merged rule (small plans) holds only high-precision families; weigh it like the least of them.
		w, title, precise := 16.0, "merged high-precision families", true
		if ok {
			w, title, precise = def.Weight, def.Title, def.Promotable
		}
		switch {
		case fam[f] < 2:
			w *= 0.6
		case precise: // repeated requests for secrets, backups or traversal payloads
			w *= math.Min(2.5, 1+math.Log2(float64(fam[f]))/4)
		}
		if precise {
			if isLookalike(f) {
				lookHits += fam[f]
			}
			promHits += fam[f]
			promMax = max(promMax, fam[f])
			if fam[f] >= 2 {
				promRepeated++
			}
		}
		observed := fmt.Sprintf("%d requests matched the %q sensor (%s).", fam[f], f, title)
		if names := sigNames(s.samples, f, 3); names != "" {
			observed = fmt.Sprintf("%d requests matched %s: %s.", fam[f], title, names)
		}
		sigs = append(sigs, model.Signal{
			ID: "family:" + f, Class: "content", Weight: w,
			Observed:    observed,
			Why:         "These paths have no legitimate use on a typical Vercel deployment; clients that request them are usually looking for exposed files or software.",
			Uncertainty: "A single match can be a misconfigured client or a link checker. Weighted lower below 2 hits.",
		})
	}
	// Generic families (admin panels, API specs, payload-looking searches) are each normal for some
	// people; several of them from one IP is an office or carrier NAT, not breadth. They count once.
	nPrecise, nGeneric := 0, 0
	for _, f := range probe {
		if isGeneric(f) {
			nGeneric = 1
		} else {
			nPrecise++
		}
	}
	if n := nPrecise + nGeneric; n >= 2 {
		sigs = append(sigs, model.Signal{
			ID: "breadth", Class: "breadth", Weight: math.Min(36, 12*float64(n-1)),
			Observed:    fmt.Sprintf("Probed %d unrelated families within %s: %s.", n, e.cfg.Window, strings.Join(probe, ", ")),
			Why:         "Humans, search crawlers and AI assistants rarely touch several unrelated probe families. Systematic breadth is characteristic of automated reconnaissance.",
			Uncertainty: "Customer-authorized scanners behave identically. Add them to the allowlist.",
		})
	}

	// A source whose precise hits are all search-term lookalikes needs 10+ (far past what a reader produces),
	// and not buried under 3x as many ordinary misses (an office NAT full of developers).
	// Without a 404 sensor (3-rule plans) burial can't be seen, so ask for 15.
	lookMin := int64(10)
	if !slices.Contains(p.coverage.Families, "not_found") {
		lookMin = 15
	}
	loneLookalike := promHits > 0 && lookHits == promHits && (promHits < lookMin || 3*lookHits < fam["not_found"])

	// Dense: at least one precise probe per 4 minutes. A crawler following spam links makes a few
	// such requests spread over its whole crawl; tooling makes them in bursts.
	dense := promHits > 0 && float64(promHits)*4 >= preciseSpan(s.events, since).Minutes()
	if !loneLookalike && (promRepeated >= 2 && promHits >= 5 && (dense || promHits >= 8) || promMax >= 10 || fam["secrets"] >= 3 || // secret-file paths are the most precise family
		fam["cve_exploit"]+fam["webshell"]+fam["oob_callback"]+fam["attack_marker"] >= 3) { // so are known exploits and attack-tool markers
		sigs = append(sigs, model.Signal{
			ID: "repetition", Class: "behaviour", Weight: math.Min(30, 10+float64(promHits)/2),
			Observed:    fmt.Sprintf("%d requests for secret, backup or traversal paths; %d of those families were requested repeatedly.", promHits, promRepeated),
			Why:         "Legitimate clients, crawlers included, reach such paths at most once by following a bad link. Repeated, varied requests are deliberate.",
			Uncertainty: "A misconfigured client retrying one bad URL can repeat a single path.",
		})
	}
	// Payloads must outnumber ordinary misses: a person exploring mistypes URLs; tooling testing
	// endpoints it already found rarely does.
	if fam["exploit_payload"] >= 3 && fam["auth_failure"] >= 2 && fam["not_found"] <= fam["exploit_payload"] {
		sigs = append(sigs, model.Signal{
			ID: "auth_bypass", Class: "behaviour", Weight: 10 + 2*math.Min(7, float64(fam["exploit_payload"])),
			Observed:    fmt.Sprintf("%d requests carried exploit payloads or unsigned tokens, and %d were refused with 401/403.", fam["exploit_payload"], fam["auth_failure"]),
			Why:         "Payloads that keep provoking authorization failures are attempts to bypass access control: forged tokens, object-ID guessing, injection into login.",
			Uncertainty: "A developer testing their own API can produce both. Allowlist them.",
		})
	}
	// 3+ refusals a minute: a NAT accumulates 15 over the window at its background rate; ID walking bursts.
	if fam["recon_artifacts"] >= 1 && fam["auth_failure"] >= 15 && fam["not_found"] >= 10 && familyRate(s.events, since, "auth_failure") >= 3 {
		sigs = append(sigs, model.Signal{
			ID: "api_enumeration", Class: "behaviour", Weight: math.Min(25, 12+float64(fam["auth_failure"]+fam["not_found"])/10),
			Observed:    fmt.Sprintf("Fetched the API description (%d spec, introspection or source-map requests), then %d refused and %d missing objects.", fam["recon_artifacts"], fam["auth_failure"], fam["not_found"]),
			Why:         "Reading the API map and then walking object IDs that are refused or absent is enumeration. A broken integration fails the same call; it does not read the spec and spread across IDs.",
			Uncertainty: "A developer exploring the API with an expired token can look similar. Allowlist them.",
		})
	}
	var fails []time.Time
	for _, t := range s.loginFails {
		if t.After(since) {
			fails = append(fails, t)
		}
	}
	// 40+ refused logins at a steady machine rhythm, under 20 s apart. A client stuck on a changed
	// password retries on a timer too, but every 30 s or more. Medium at most on its own (two
	// classes): visible for review, never blocked automatically.
	// A fast spray (ARTEX sprays about one login a second) is clear after 20: nobody mistypes that fast.
	if cv, gap := cadenceCV(fails), medianGap(fails); len(fails) >= 40 && cv < 0.6 && gap <= 20*time.Second || len(fails) >= 20 && gap <= 2*time.Second {
		sigs = append(sigs, model.Signal{
			ID: "credential_stuffing", Class: "behaviour", Weight: 30,
			Observed:    fmt.Sprintf("%d refused login attempts in %s at a steady rhythm (gap variation %.2f).", len(fails), e.cfg.Window, cv),
			Why:         "Password guessing and credential stuffing scripts submit logins at a regular pace. People who mistype fail a few times, at irregular moments.",
			Uncertainty: "A shared IP with many users failing at once, or a misconfigured client retrying a login, can look similar. Never blocked on this alone.",
		})
		// 20+ refusals under 2 s apart is a script trying passwords: no person types that fast, and a
		// client stuck on an old password retries every 30 s or more. This one alone reaches high.
		if gap := medianGap(fails); len(fails) >= 20 && gap <= 2*time.Second {
			sigs = append(sigs, model.Signal{
				ID: "password_spray", Class: "behaviour", Weight: 20,
				Observed:    fmt.Sprintf("%d refused logins a median %s apart.", len(fails), gap.Round(100*time.Millisecond)),
				Why:         "Nobody mistypes a password every second or two, twenty times over. This is a script working through a password list.",
				Uncertainty: "A broken client retrying a login with no backoff looks the same. Allowlist it, and fix its retry loop.",
			})
		}
	}
	if fam["auth_failure"] >= 100 && fam["admin_probe"] >= 3 {
		sigs = append(sigs, model.Signal{
			ID: "credential_attack", Class: "behaviour", Weight: 30,
			Observed:    fmt.Sprintf("%d authorization failures together with %d admin or login probes.", fam["auth_failure"], fam["admin_probe"]),
			Why:         "Hundreds of failed authorizations aimed at admin surfaces indicate password guessing rather than an expired integration token.",
			Uncertainty: "A broken admin integration can fail repeatedly. Allowlist it if so.",
		})
	}

	// --- volume ---
	if c := fam["not_found"]; c > 0 {
		thr := math.Max(25, 5*p.notFound.v)
		if float64(c) >= thr {
			sigs = append(sigs, model.Signal{
				ID: "enumeration", Class: "volume", Weight: 6 + math.Min(14, float64(c)/10),
				Observed:    fmt.Sprintf("%d responses were 404 (project baseline ≈ %.1f per active source).", c, p.notFound.v),
				Why:         "Many misses from one source indicate path enumeration rather than navigation.",
				Uncertainty: "Experimental: relies on response_code sensor conditions. Broken links or a stale sitemap also produce 404 bursts.",
			})
		}
	}
	if c := fam["auth_failure"]; c >= 10 {
		sigs = append(sigs, model.Signal{
			ID: "auth_failures", Class: "volume", Weight: 8 + math.Min(12, float64(c)/5),
			Observed:    fmt.Sprintf("%d responses were 401/403.", c),
			Why:         "Repeated authorization failures indicate credential or access-control probing.",
			Uncertainty: "Experimental: relies on response_code sensor conditions. Expired sessions and misconfigured integrations also fail authorization.",
		})
	}
	if n := fam["scanner_tooling"]; n > 0 {
		w := 5.0
		if n >= 10 { // a tool that names itself and keeps going is running a scan; nobody fakes an attack tool's name to get blocked
			w += math.Min(10, float64(n)/2)
		}
		sigs = append(sigs, model.Signal{
			ID: "tooling", Class: "tooling", Weight: w,
			Observed:    fmt.Sprintf("%d requests carried an offensive-scanner user agent.", n),
			Why:         "Self-identified scanning tools.",
			Uncertainty: "User agents are trivially spoofed, and autonomous agents rarely announce themselves. If you run scheduled scans of your own site, allowlist the scanner.",
		})
	}

	// --- behaviour: interaction with the provider firewall ---
	mitAt, mitRule, mitCount := firstProviderMitigation(s.events, since)
	if !mitAt.IsZero() {
		var allowedAfter int64
		newFams := map[string]bool{}
		before := map[string]bool{}
		for _, x := range s.events {
			if x.kind != model.KindSensor || !x.end.After(since) {
				continue
			}
			if x.start.After(mitAt) { // strictly after the mitigation window ended
				allowedAfter += x.count
				newFams[x.family] = true
			} else {
				before[x.family] = true
			}
		}
		if allowedAfter > 0 {
			sigs = append(sigs, model.Signal{
				ID: "persistence", Class: "behaviour", Weight: 15,
				Observed:    fmt.Sprintf("Vercel mitigated %d requests (%s) by %s, yet %d sensor-matched requests from this source were allowed afterwards.", mitCount, ruleLabel(mitRule), mitAt.Format(time.RFC3339), allowedAfter),
				Why:         "The existing rule matched a subset of the activity. The source continued on paths that rule does not cover.",
				Uncertainty: "Ordering is inferred from aggregate window boundaries, not individual request timestamps.",
			})
		}
		var adapted []string
		for f := range newFams {
			if !before[f] && !nonContent[f] {
				adapted = append(adapted, f)
			}
		}
		sort.Strings(adapted)
		if len(adapted) > 0 && len(before) > 0 {
			sigs = append(sigs, model.Signal{
				ID: "adaptation", Class: "behaviour", Weight: 15,
				Observed:    fmt.Sprintf("After being mitigated, the source moved to %d new probe families: %s.", len(adapted), strings.Join(adapted, ", ")),
				Why:         "Changing strategy in response to a block is characteristic of adaptive, goal-directed tooling, including autonomous agents, rather than fixed-list scanners.",
				Uncertainty: "Consistent with an adaptive agent but does not identify any specific tool. Inferred from window ordering.",
			})
		}
	}
	if windows, span := activitySpan(s.events, since); windows >= 3 && span >= 10*time.Minute && nPrecise > 0 {
		sigs = append(sigs, model.Signal{
			ID: "sustained", Class: "behaviour", Weight: math.Min(15, 3+float64(windows)), // returning window after window is deliberate
			Observed:    fmt.Sprintf("Probing continued across %d aggregate windows over %s.", windows, span.Round(time.Minute)),
			Why:         "Sustained, repeated probing indicates a persistent campaign rather than a one-off request.",
			Uncertainty: "Weak on its own. A crawler revisiting a stale link also returns, but rarely to several probe paths.",
		})
	}

	// Machine pace: tooling fires request after request at a steady rhythm; a person's page views
	// arrive as bursts (document, chunks, fonts) separated by reading pauses, a gap variation near or above 1.
	if nPrecise > 0 && !loneLookalike {
		var ts []time.Time
		for _, r := range s.samples {
			if r.At.After(since) {
				ts = append(ts, r.At)
			}
		}
		if cv, gap := cadenceCV(ts), medianGap(ts); len(ts) >= 20 && cv < 0.6 && gap <= 10*time.Second {
			sigs = append(sigs, model.Signal{
				ID: "machine_pace", Class: "behaviour", Weight: 12,
				Observed:    fmt.Sprintf("%d requests at a steady rhythm, %s apart (gap variation %.2f), alongside the probes.", len(ts), gap.Round(100*time.Millisecond), cv),
				Why:         "Browsers load a page as a burst of files, then wait while the person reads. A script or agent walking a list keeps an even pace.",
				Uncertainty: "A crawler also keeps an even pace; crawl-pattern caps still apply. Never decisive on its own.",
			})
		}
	}
	// Calibration: before a wordlist, scanners and agents request a path that cannot exist to learn
	// how the site answers misses. Only literal "does not exist" words count: nobody types them.
	for _, r := range s.samples {
		if r.Status == 404 && r.At.After(since) && calibration.MatchString(r.Path) {
			sigs = append(sigs, model.Signal{
				ID: "calibration", Class: "behaviour", Weight: 10,
				Observed:    fmt.Sprintf("Requested %s, a path built to not exist.", r.Path),
				Why:         "Tools probe a deliberately missing path first to calibrate what a miss looks like (wildcard detection) before brute-forcing.",
				Uncertainty: "A developer testing their own 404 page can do this once. Weak on its own.",
			})
			break
		}
	}

	// --- correlation ---
	// Swarm timing: sub-agents on separate proxies each take one vulnerability class, so their
	// family sets don't overlap. New sources starting dense high-precision probing together do.
	swarm := 0
	var mine time.Time // this source's surge start; zero when the swarm check does not apply
	if first, _ := preciseSpanFrom(s.events, since); dense && promHits >= 3 && !loneLookalike {
		if _, verified := e.verified(src); !verified {
			if t, ok := p.surge[src]; !ok || t.Before(since) {
				p.setSurge(src, first)
			}
			mine = p.surge[src]
			swarm = p.surgeNear(mine, since) - boolInt(mine.Unix()/60*60 > since.Unix()) // minus itself
		}
	}
	// A merged family or a single family is too coarse to fingerprint on its own; it counts once
	// the source itself has made 5+ high-precision requests (small plans see only 2-3 families).
	others, fingerprinted := 0, false
	// Generic families alone (admin, specs, payload-looking searches) never link sources: offices share them.
	if named := len(probe) - boolInt(fam[sensor.MiscFamily] > 0); nPrecise > 0 && (named >= 2 || promHits >= 5) {
		fingerprinted = true
		fp := strings.Join(probe, ",")
		if s.fp != fp {
			if old := p.fps[s.fp]; old != nil {
				if delete(old.srcs, src); len(old.srcs) == 0 {
					delete(p.fps, s.fp)
				}
			}
			s.fp = fp
		}
		g := p.fps[fp]
		if g == nil {
			g = &fpGroup{fams: slices.Clone(probe), srcs: map[string]time.Time{}}
			p.fps[fp] = g
		}
		g.srcs[src] = now
		// campaign members each hit a random subset of the operator's families; prune left only in-window entries
		for _, og := range p.fps {
			if similarFamilies(probe, og.fams) {
				others += len(og.srcs)
			}
		}
		others-- // itself
		if others >= e.cfg.CampaignMin {
			sigs = append(sigs, model.Signal{
				ID: "campaign", Class: "correlation", Weight: math.Min(24, 12+2*math.Log2(float64(others)/float64(e.cfg.CampaignMin))), // grows with the botnet
				Observed:    fmt.Sprintf("%d other sources probed a matching family set (%s) in the same window.", others, fp),
				Why:         "Distributed tooling rotates source IPs to evade per-IP limits. Overlapping behaviour across sources links them.",
				Uncertainty: "Popular scanners produce similar fingerprints without coordination.",
			})
		}
	}
	if others < e.cfg.CampaignMin && swarm >= 2 {
		sigs = append(sigs, model.Signal{
			ID: "swarm", Class: "correlation", Weight: math.Min(20, 10+2*float64(swarm-2)),
			Observed:    fmt.Sprintf("%d other new sources began dense secret, backup, traversal or payload probing within 10 minutes of this one.", swarm),
			Why:         "Agent swarms give each sub-agent its own proxy and vulnerability class. Their paths differ; their timing does not.",
			Uncertainty: "Unrelated scanners can start at the same time by chance, more often on a popular site.",
		})
	}
	if f, ok := p.inFleet[src]; ok {
		sigs = append(sigs, model.Signal{
			ID: "rotation", Class: "correlation", Weight: 24,
			Observed:    fmt.Sprintf("%d sources with this exact user agent and TLS fingerprint each made only 1-3 requests, all probes, for %d different paths within %s.", f.size, f.paths, fleetWindow),
			Why:         "Rotating proxies give every request a new address so no IP ever looks busy. One client spreading different probes over many one-shot addresses is one operator.",
			Uncertainty: "Popular browsers share a fingerprint; the different paths and the absence of any ordinary request are what link these. Kept at medium: the addresses rarely return, and the guards stop the probes themselves.",
		})
	}
	// linked: how far past the linking threshold the campaign or swarm evidence is (negative = not linked)
	// Without a 404 sensor a spam-following crawler can't be told apart by its misses: ask for more.
	minLinked := int64(5)
	if !slices.Contains(p.coverage.Families, "not_found") {
		minLinked = 7
	}
	// Linked tooling bursts (1+ precise probe per 2 minutes); a crawler meeting spam links is spread thinner.
	burst := float64(promHits)*2 >= preciseSpan(s.events, since).Minutes()
	if linked := max(others-e.cfg.CampaignMin, swarm-2); linked >= 0 && promHits >= minLinked && burst && !loneLookalike {
		sigs = append(sigs, model.Signal{
			ID: "coordinated", Class: "behaviour", Weight: math.Min(24, 16+2*float64(linked)),
			Observed:    fmt.Sprintf("This source made %d secret, backup, traversal or payload requests while other linked sources did the same.", promHits),
			Why:         "Crawlers that follow a bad link make one or two such requests. Several sources each repeating them in the same window are one operator rotating IPs.",
			Uncertainty: "Shared egress (corporate NAT, a VPN exit) can place unrelated clients behind similar behaviour.",
		})
	}
	// Rotating proxies keep each IP to a few requests. On plans with a 404 sensor, a small source
	// with dense precise probes, no ordinary misses, linked to sources already proven high, is part
	// of that operation. Crawlers following spam links always leave 404s behind.
	if promHits >= 2 && dense && !loneLookalike && fam["not_found"] == 0 && slices.Contains(p.coverage.Families, "not_found") {
		// Only sources already at high can make this one an accomplice: check those, not every peer.
		high := 0
		for o := range p.highs {
			os := p.sources[o]
			if o == src || os == nil || os.incident == nil || !isHigh(os.incident) {
				continue
			}
			t, inSurge := p.surge[o]
			g := p.fps[os.fp]
			if !mine.IsZero() && inSurge && t.After(since) && t.Sub(mine).Abs() <= 10*time.Minute ||
				fingerprinted && g != nil && !g.srcs[o].IsZero() && similarFamilies(probe, g.fams) {
				if high++; high >= 10 {
					break
				}
			}
		}
		if high >= 2 {
			n := fmt.Sprint(high)
			if high >= 10 {
				n += "+" // counting stopped
			}
			sigs = append(sigs, model.Signal{
				ID: "accomplice", Class: "behaviour", Weight: 20,
				Observed:    fmt.Sprintf("Linked to %s sources already at high confidence; this source made %d precise probes and no ordinary 404s.", n, promHits),
				Why:         "Operators rotate proxies to keep every IP small. A source that only probes, in step with proven attackers, is one of their exits.",
				Uncertainty: "A legitimate client behind the same egress could be swept in. Allowlist it if so.",
			})
		}
	}
	if n := e.otherProjects(src, projectID, now.Add(-24*time.Hour)); n >= e.cfg.CrossProjectMin {
		sigs = append(sigs, model.Signal{
			ID: "cross_project", Class: "correlation", Weight: 10,
			Observed:    fmt.Sprintf("This source triggered sensors on %d other Veyl-protected projects in the last 24h.", n),
			Why:         "Reconnaissance across unrelated sites indicates opportunistic or automated targeting.",
			Uncertainty: "Only a count is shared across tenants; no other tenant data is exposed. Shared egress IPs can inflate it.",
		})
	}

	// A source already judged high here that comes back probing is the same attacker on a second visit.
	if prev := lastHigh(s); prev != nil && s.last.Sub(prev.LastSeen) <= ReturnMemory && (nPrecise > 0 || fam[sensor.TrapFamily] > 0) {
		sigs = append(sigs, model.Signal{
			ID: "returning", Class: "history", Weight: 25,
			Observed:    fmt.Sprintf("This source reached high confidence here %s earlier (score %.0f) and is probing again.", s.last.Sub(prev.LastSeen).Round(time.Minute), prev.Score),
			Why:         "The earlier visit already carried independent evidence of an attack. Coming back to probe again continues it.",
			Uncertainty: "A shared IP (office, mobile carrier) can carry a different person on the second visit.",
		})
	}
	score, conf := scoreOf(sigs)
	// A few search-term lookalikes and ordinary 404s, nothing else: a busy office NAT where someone
	// searched "<script> tag" and twenty people mistyped URLs. Stays low, out of the Incidents list.
	if loneLookalike && len(probe) == 1 && conf.Rank() > model.ConfLow.Rank() && !hasAny(sigs, "trap", "auth_bypass") {
		conf = model.ConfLow
	}
	// Crawl pattern: crawlers and link checkers reach probe-looking URLs by following stale
	// or spam links. Behavioural evidence (reacting to blocks, password guessing) overrides.
	// Payloads refused again and again override it from 5 payloads; 3-4 is a developer testing too.
	// So does a scanner that names itself 10+ times: crawlers following links don't call themselves WPScan.
	if conf.Rank() > model.ConfMedium.Rank() && len(probe) > 0 && fam["scanner_tooling"] < 10 && !hasAny(sigs, "adaptation", "persistence", "credential_attack", "accomplice", "api_enumeration", "trap", "returning") &&
		!(hasSignal(sigs, "auth_bypass") && fam["exploit_payload"] >= 5) {
		var hits, top int64
		for _, f := range probe {
			hits += fam[f]
			top = max(top, fam[f])
		}
		// A handful of probes, or a few more spread thinly over the window (spam links span families by chance).
		// Without a 404 sensor (3-rule plans) a crawler's surrounding misses are invisible, so thin
		// probing needs more requests before it can reach high.
		floor, thin := int64(4), int64(6)
		if !slices.Contains(p.coverage.Families, "not_found") {
			floor, thin = 6, 10
		}
		// Ten-plus sources bursting the same precise families is a botnet sharing a path list, however few probes
		// each sends. Its members are mostly probes; a crawler that met the same spam links is mostly misses.
		massCampaign := others >= 10 && burst && 2*hits >= fam["not_found"]
		// A single precise probe has no rate, so it never lifts thin probing out of the cap.
		sparse := !massCampaign && (hits <= floor || hits <= thin && (!burst || promHits < 2) || !hasSignal(sigs, "repetition") && hits <= int64(len(probe))+1 && top < 3)
		incidental := hits*10 < hits+fam["not_found"] && promHits < 10 // probes under 10% of a 404-heavy source's misses
		// Payload-looking searches are the only precise evidence: 3-4 is a developer or a security team, not yet an attack.
		fewLookalikes := loneLookalike && fam["exploit_payload"] < 5
		if sparse || incidental || fewLookalikes {
			conf = model.ConfMedium
			sigs = append(sigs, model.Signal{
				ID: "crawl_pattern", Class: "context", Weight: 0,
				Observed:    fmt.Sprintf("%d probe-like requests (at most %d per family) among %d misses.", hits, top, hits+fam["not_found"]),
				Why:         "Crawlers and link checkers reach probe-looking URLs by following stale or spam links: few, unrepeated, or buried among ordinary 404s. Confidence is capped at medium.",
				Uncertainty: "A careful attacker making only a handful of requests looks the same; it stays visible for review.",
			})
		}
	}
	if s.incident == nil && score < e.cfg.IncidentScore {
		return nil
	}
	inc := s.incident
	if inc == nil || inc.Status == "closed" {
		var cutoff, first time.Time // a reopened incident only carries evidence after the old one closed
		if inc != nil {
			cutoff = inc.LastSeen
		}
		for _, x := range s.events {
			if x.end.After(cutoff) && (first.IsZero() || x.start.Before(first)) {
				first = x.start
			}
		}
		inc = &model.Incident{
			ID: incidentID(projectID, src, first), TenantID: p.tenant, ProjectID: projectID, Source: src,
			FirstSeen: first, Status: "open", Confidence: model.ConfNone,
		}
		// Seed the timeline with evidence that arrived before the incident opened.
		for _, x := range s.events {
			if !x.end.After(cutoff) {
				continue
			}
			appendTimeline(inc, model.TimelineEntry{Kind: model.TLAggregated, At: x.end, Start: ptr(x.start), End: ptr(x.end),
				Family: x.family, Outcome: x.outcome, RuleKind: x.kind, Count: x.count,
				Note: aggNote(model.Observation{Family: x.family, Outcome: x.outcome, Kind: x.kind, Count: x.count, RuleName: x.rule})})
		}
		if s.incident != nil { // keep the closed one: a source that returns gets a second incident, not a replaced one
			s.past = append(s.past, s.incident)
			if len(s.past) > maxPast {
				s.past = s.past[1:]
			}
		}
		s.incident = inc
	}
	prevConf := inc.Confidence
	inc.LastSeen, inc.Score, inc.Signals = s.last, score, sigs
	inc.Families, inc.Outcomes = fam, outcomes(s.events)
	inc.Delta = deltaOf(s.events)
	inc.Coverage = p.coverage
	inc.Uncertainty = uncertainty(fam, p.coverage)
	if hasSignal(sigs, "campaign") {
		inc.CampaignID = "cmp_" + short(projectID+"|"+s.fp)
	} else if hasSignal(sigs, "rotation") && len(s.samples) > 0 {
		inc.CampaignID = "cmp_" + short(projectID+"|rot|"+s.samples[len(s.samples)-1].UserAgent+"|"+s.samples[len(s.samples)-1].JA4)
	}
	allow := p.allowlist != nil && p.allowlist(src)
	_, suppressed := p.suppressed[src]
	inc.Confidence = conf
	if e.crawler != nil {
		inc.Crawler, _ = e.crawler(src)
	}
	if e.origin != nil {
		inc.Origin = e.origin(src)
	}
	if inc.Crawler != "" {
		// Verified by IP, not by user agent. Crawlers follow links, including spam backlinks to
		// probe-looking paths; blocking them costs search and AI visibility for no security gain.
		if conf.Rank() > model.ConfLow.Rank() {
			inc.Confidence = model.ConfLow
		}
		inc.Signals = append(inc.Signals, model.Signal{
			ID: "verified_crawler", Class: "context", Weight: 0,
			Observed:    fmt.Sprintf("Source IP is inside %s's published crawler ranges.", inc.Crawler),
			Why:         "Verified crawlers request whatever is linked, including spam backlinks to probe-looking paths. Confidence is capped at low and mitigation is never recommended.",
			Uncertainty: "Ranges are fetched from the operator's official list. Activity is still recorded for review.",
		})
		inc.Recommend = false
		inc.RecommendWhy = "Verified crawler (" + inc.Crawler + "). Veyl never blocks verified search or AI crawlers."
	} else if allow || suppressed || inc.Label == model.LabelLegitimate {
		inc.Recommend = false
		inc.RecommendWhy = "Source is allowlisted or was labelled legitimate. No mitigation recommended."
	} else {
		inc.Recommend, inc.RecommendWhy = recommend(conf, inc.Delta)
		if !inc.Recommend && conf == model.ConfHigh && inc.Delta == model.DeltaMitigatedByProvider && hasSignal(sigs, "returning") && lastHigh(s).Delta != model.DeltaMitigatedByProvider {
			inc.Recommend, inc.RecommendWhy = true, "Returning attacker. Vercel stopped this visit, but part of the last one got through, so a block on the source still adds protection."
		}
	}
	if inc.Confidence != prevConf {
		appendTimeline(inc, model.TimelineEntry{Kind: model.TLScore, At: s.last, Score: score,
			Note: fmt.Sprintf("Confidence %s → %s (score %.0f)", orNone(prevConf), inc.Confidence, score)})
	}
	for _, sg := range sigs {
		if (sg.ID == "adaptation" || sg.ID == "persistence") && !timelineHas(inc, sg.ID) {
			appendTimeline(inc, model.TimelineEntry{Kind: model.TLInferred, At: s.last, Note: sg.ID + ": " + sg.Observed})
		}
	}
	if inc.Recommend && inc.Shadow == nil {
		inc.Shadow = &model.ShadowDecision{
			DecidedAt: s.last, Action: "deny", Scope: "single source IP, this project only", TTL: "1h",
			Reason: inc.RecommendWhy, Additional: inc.Delta != model.DeltaMitigatedByProvider,
		}
		appendTimeline(inc, model.TimelineEntry{Kind: model.TLShadow, At: s.last,
			Note: "Shadow Mode: Veyl would deny this source for 1h. Nothing was enforced."})
	}
	if inc.Shadow != nil {
		var after int64
		for _, x := range s.events {
			if x.kind == model.KindSensor && x.start.After(inc.Shadow.DecidedAt) {
				after += x.count
			}
		}
		inc.Shadow.AllowedAfter = after
	}
	inc.Summary = summary(inc, probe)
	inc.Actor = nil
	if inc.Confidence.Rank() >= model.ConfMedium.Rank() {
		inc.Actor = attribute(s.samples, fam, sigs, e.crawler != nil && inc.Crawler == "")
	}
	return inc
}

// sigNames lists up to n distinct signature names seen for family, e.g. the CVEs a source tried.
func sigNames(rs []model.RequestSample, family string, n int) string {
	var out []string
	for _, r := range rs {
		if r.Family == family && r.Sig != "" && !slices.Contains(out, r.Sig) {
			if out = append(out, r.Sig); len(out) == n {
				break
			}
		}
	}
	return strings.Join(out, "; ")
}

func timelineHas(inc *model.Incident, id string) bool {
	for _, t := range inc.Timeline {
		if t.Kind == model.TLInferred && strings.HasPrefix(t.Note, id+":") {
			return true
		}
	}
	return false
}

func firstProviderMitigation(ev []evt, since time.Time) (time.Time, string, int64) {
	var at time.Time
	var rule string
	var n int64
	for _, x := range ev {
		if (x.kind == model.KindSystem || x.kind == model.KindCustomer) && x.outcome.Mitigating() && x.end.After(since) {
			n += x.count
			if at.IsZero() || x.end.Before(at) {
				at, rule = x.end, x.rule
			}
		}
	}
	return at, rule, n
}

// activitySpan counts distinct provider aggregation windows (not poll deltas) that
// contain probe-family hits; 404s and 401s alone are not sustained probing.
func activitySpan(ev []evt, since time.Time) (int, time.Duration) {
	var first, last time.Time
	windows := map[time.Time]bool{}
	for _, x := range ev {
		if x.kind != model.KindSensor || nonContent[x.family] || !x.end.After(since) {
			continue
		}
		windows[x.start] = true
		if first.IsZero() || x.start.Before(first) {
			first = x.start
		}
		if x.end.After(last) {
			last = x.end
		}
	}
	return len(windows), last.Sub(first)
}

// scoreOf caps the score and requires independent evidence for high confidence.
// ReturnMemory is how long an earlier high-confidence incident lifts a returning source.
const ReturnMemory = 24 * time.Hour

// lastHigh is the most recent closed high-confidence incident from this source, if any.
func lastHigh(s *sourceState) *model.Incident {
	if s.incident != nil && s.incident.Status == "closed" && isHigh(s.incident) {
		return s.incident
	}
	for i := len(s.past) - 1; i >= 0; i-- {
		if isHigh(s.past[i]) {
			return s.past[i]
		}
	}
	return s.prevHigh
}

func isHigh(i *model.Incident) bool { return i.Confidence == model.ConfHigh && i.Crawler == "" }

// familyRate is a family's requests per minute between its first and last window.
func familyRate(ev []evt, since time.Time, family string) float64 {
	var first, last time.Time
	var n int64
	for _, x := range ev {
		if x.kind != model.KindSensor || x.family != family || !x.end.After(since) {
			continue
		}
		n += x.count
		if first.IsZero() || x.start.Before(first) {
			first = x.start
		}
		if x.end.After(last) {
			last = x.end
		}
	}
	return float64(n) / math.Max(1, last.Sub(first).Minutes())
}

// isGeneric: families some ordinary users produce (not precise, or a search-term lookalike). The merged rule is precise.
// fleetFamily: precise families a one-shot visitor never reaches by mistype or search.
func fleetFamily(f string) bool { d, ok := sensor.Get(f); return ok && d.Promotable && !d.Lookalike }

// fleetMembers returns the one-shot, probe-only sources sharing fingerprint fp in the last
// fleetWindow, and how many different paths they asked for, when they make a fleet.
func (e *Engine) fleetMembers(p *projectState, fp string, now time.Time) ([]string, int) {
	since, evidence, quiet := now.Add(-fleetWindow), now.Add(-e.cfg.Window), now.Add(-fleetQuiet)
	byPath := map[string][]string{}
	for src, h := range p.fleet[fp] {
		s := p.sources[src]
		// A member stayed silent a minute after its probe: a person who followed a link loads the page.
		if h.at.Before(since) || h.at.After(quiet) || linkable[h.path] || s == nil || !probeOnly(s, evidence) || p.allowlist != nil && p.allowlist(src) {
			continue
		}
		if _, ok := e.verified(src); ok {
			continue
		}
		byPath[h.path] = append(byPath[h.path], src)
	}
	// A sweep sends each path once. A path two of them asked for is a link people followed (a viral
	// joke about /.env), even while a fleet with the same browser fingerprint is active: left out.
	var out []string
	paths := map[string]bool{}
	for path, srcs := range byPath {
		if len(srcs) == 1 {
			out = append(out, srcs...)
			paths[path] = true
		}
	}
	if len(out) < fleetMin || 4*len(paths) < 3*fleetMin || 2*len(paths) < len(out) {
		return nil, 0
	}
	sort.Strings(out)
	return out, len(paths)
}

// probeKind: a probe that got through, or one a Veyl guard denied (still the same probe).
func probeKind(k model.RuleKind) bool { return k == model.KindSensor || k == model.KindVeyl }

// probeOnly: at most 3 requests in the window, every one a precise probe (no page, no ordinary 404).
func probeOnly(s *sourceState, since time.Time) bool {
	if s.visited.After(since) {
		return false
	}
	n := int64(0)
	for _, x := range s.events {
		if !x.end.After(since) {
			continue
		}
		if n += x.count; n > 3 || !probeKind(x.kind) || !fleetFamily(x.family) {
			return false
		}
	}
	return n > 0
}

func isGeneric(f string) bool {
	d, ok := sensor.Get(f)
	return ok && (!d.Promotable || d.Lookalike)
}

func isLookalike(f string) bool { d, ok := sensor.Get(f); return ok && d.Lookalike }

// preciseSpan is the time between the first and last high-precision probe in the window.
func preciseSpan(ev []evt, since time.Time) time.Duration {
	first, last := preciseSpanFrom(ev, since)
	return last.Sub(first)
}

func (e *Engine) verified(ip string) (string, bool) {
	if e.crawler == nil {
		return "", false
	}
	return e.crawler(ip)
}

func preciseSpanFrom(ev []evt, since time.Time) (first, last time.Time) {
	for _, x := range ev {
		if x.kind != model.KindSensor || !x.end.After(since) {
			continue
		}
		if f, ok := sensor.Get(x.family); !(ok && f.Promotable || x.family == sensor.MiscFamily) {
			continue
		}
		if first.IsZero() || x.start.Before(first) {
			first = x.start
		}
		if x.end.After(last) {
			last = x.end
		}
	}
	return first, last
}

// similarFamilies: probe-family sets that share at least two families (all, for a single-family
// source) and at least half their union. One shared generic family (admin) does not link sources.
func similarFamilies(a, b []string) bool {
	inter := 0
	for _, x := range a {
		if slices.Contains(b, x) {
			inter++
		}
	}
	return inter >= min(2, len(a), len(b)) && inter > 0 && 2*inter >= len(a)+len(b)-inter
}

func scoreOf(sigs []model.Signal) (float64, model.Confidence) {
	total := 0.0
	classes := map[string]bool{}
	for _, s := range sigs {
		total += s.Weight
		classes[s.Class] = true
	}
	total = math.Min(100, total)
	strong := classes["content"] || classes["behaviour"]
	switch {
	case total >= 60 && len(classes) >= 3 && strong:
		return total, model.ConfHigh
	case total >= 60 && classes["content"] && hasAny(sigs, "repetition", "auth_bypass", "trap"): // repeated precise probing, payloads refused again and again, or probing after taking the bait
		return total, model.ConfHigh
	case total >= 60 && hasSignal(sigs, "returning"): // a recent high-confidence attacker back for more
		return total, model.ConfHigh
	case total >= 60 && hasSignal(sigs, "password_spray"): // logins refused faster than anyone can type
		return total, model.ConfHigh
	case total >= 35 && hasSignal(sigs, "trap"):
		return total, model.ConfMedium
	// Exploit signatures nobody hits by accident (two hits or more reach 30): shown for review,
	// never blocked on this path.
	case total >= 30 && hasAny(sigs, "family:cve_exploit", "family:webshell", "family:oob_callback", "family:attack_marker"):
		return total, model.ConfMedium
	case total >= 35 && len(classes) >= 2:
		return total, model.ConfMedium
	// A self-named attack tool that kept going (10+ requests) and probed something: shown for review
	// even when the site answered 200 throughout (WPScan on a WordPress site).
	case total >= 25 && classes["content"] && signalWeight(sigs, "tooling") >= 10:
		return total, model.ConfMedium
	case total >= 15:
		return total, model.ConfLow
	}
	return total, model.ConfNone
}

func recommend(c model.Confidence, d model.DeltaClass) (bool, string) {
	switch {
	case c != model.ConfHigh:
		return false, "Confidence below high. Veyl only recommends mitigation with multiple independent high-weight signals."
	case d == model.DeltaMitigatedByProvider:
		return false, "Vercel is already mitigating all observed activity from this source. A Veyl rule would be redundant."
	case d == model.DeltaVeylEnforced:
		return false, "A Veyl mitigation is already active for this source."
	}
	return true, "High confidence from independent evidence, and the source's activity was at least partly allowed by the existing firewall."
}

func outcomes(ev []evt) map[model.Outcome]int64 {
	m := map[model.Outcome]int64{}
	for _, x := range ev {
		m[x.outcome] += x.count
	}
	return m
}

// deltaOf classifies incremental value from observed provider outcomes only.
// A deny at T does not imply later requests were blocked; only observations count.
func deltaOf(ev []evt) model.DeltaClass {
	var attributed int64
	var mitAt, veylAt time.Time
	first := func(t *time.Time, at time.Time) {
		if t.IsZero() || at.Before(*t) {
			*t = at
		}
	}
	for _, x := range ev {
		if x.outcome.Mitigating() {
			switch x.kind {
			case model.KindVeyl:
				first(&veylAt, x.end)
			case model.KindSystem, model.KindCustomer:
				first(&mitAt, x.end)
			}
		}
		if x.kind != model.KindUnknown {
			attributed += x.count
		}
	}
	var allowed, allowedAfter, allowedAfterVeyl int64
	for _, x := range ev {
		if x.outcome.Mitigating() || x.kind == model.KindUnknown {
			continue
		}
		allowed += x.count
		if !mitAt.IsZero() && x.start.After(mitAt) {
			allowedAfter += x.count
		}
		if !veylAt.IsZero() && x.start.After(veylAt) {
			allowedAfterVeyl += x.count
		}
	}
	// A guard denies single requests (/.env), not the source: Veyl mitigates the source only
	// once nothing of it gets past afterwards, as with an IP block.
	if !veylAt.IsZero() && allowedAfterVeyl == 0 {
		return model.DeltaVeylEnforced
	}
	if attributed == 0 {
		return model.DeltaUnattributed
	}
	switch {
	case mitAt.IsZero() && allowed > 0:
		return model.DeltaAdditional
	case !mitAt.IsZero() && allowedAfter > 0:
		return model.DeltaPartial
	case !mitAt.IsZero():
		return model.DeltaMitigatedByProvider
	}
	return model.DeltaUnattributed
}

func uncertainty(fam map[string]int64, cov model.Coverage) []string {
	u := []string{
		"Source is identified by IP address only. NAT, corporate proxies and VPN egress can merge unrelated clients.",
		"Provider telemetry is aggregated per policy window. Request order inside a window is unknown.",
		"Only requests that matched a sensor or an existing rule are visible. Activity outside those slices is not observed.",
	}
	if !cov.SensorsInstalled {
		u = append(u, "Sensor rules are not installed. Detection relies on existing rules and system events only.")
	}
	for f := range fam {
		if d, ok := sensor.Get(f); ok && d.Experimental {
			u = append(u, "Includes experimental sensor families whose condition semantics are validated against the API schema only.")
			break
		}
	}
	return u
}

func summary(inc *model.Incident, probe []string) string {
	var b strings.Builder
	switch {
	case len(probe) > 0:
		fmt.Fprintf(&b, "Probed %d famil%s (%s)", len(probe), plural(len(probe), "y", "ies"), strings.Join(probe, ", "))
	case len(inc.Signals) > 0:
		b.WriteString(strings.TrimSuffix(inc.Signals[0].Observed, "."))
	default:
		b.WriteString("Suspicious activity")
	}
	var mit, allowed int64
	for o, n := range inc.Outcomes {
		if o.Mitigating() {
			mit += n
		} else {
			allowed += n
		}
	}
	switch inc.Delta {
	case model.DeltaMitigatedByProvider:
		fmt.Fprintf(&b, ". Vercel already mitigated it (%d requests).", mit)
	case model.DeltaPartial:
		fmt.Fprintf(&b, ". Vercel mitigated %d requests, yet activity continued: %d matched requests were allowed in total.", mit, allowed)
	case model.DeltaAdditional:
		fmt.Fprintf(&b, ". The existing firewall allowed all %d matched requests.", allowed)
	case model.DeltaVeylEnforced:
		b.WriteString(". A Veyl rule is mitigating it.")
	default:
		b.WriteString(". Attribution unavailable.")
	}
	return b.String()
}

func aggNote(o model.Observation) string {
	who := map[model.RuleKind]string{model.KindSystem: "Vercel system rule", model.KindCustomer: "your rule", model.KindSensor: "Veyl sensor", model.KindVeyl: "Veyl rule", model.KindUnknown: "unattributed rule"}[o.Kind]
	if o.RuleName != "" && o.Kind == model.KindCustomer {
		who += " " + o.RuleName
	}
	return fmt.Sprintf("%d requests %s by %s", o.Count, o.Outcome, who)
}

func ruleLabel(r string) string {
	if r == "" {
		return "a Vercel system rule"
	}
	return "rule " + r
}

func hasAny(s []model.Signal, ids ...string) bool {
	for _, id := range ids {
		if hasSignal(s, id) {
			return true
		}
	}
	return false
}

func hasSignal(s []model.Signal, id string) bool {
	for _, x := range s {
		if x.ID == id {
			return true
		}
	}
	return false
}

func signalWeight(s []model.Signal, id string) float64 {
	for _, x := range s {
		if x.ID == id {
			return x.Weight
		}
	}
	return 0
}

func appendTimeline(inc *model.Incident, t model.TimelineEntry) {
	// One provider window = one entry: later polls extend its end and count.
	if t.Kind == model.TLAggregated && t.Start != nil {
		for i := len(inc.Timeline) - 1; i >= 0 && i >= len(inc.Timeline)-48; i-- {
			x := &inc.Timeline[i]
			if x.Kind == model.TLAggregated && x.Start != nil && x.Start.Equal(*t.Start) && x.Family == t.Family && x.Outcome == t.Outcome && x.RuleKind == t.RuleKind {
				x.Count += t.Count
				if t.End.After(*x.End) {
					x.End = t.End // At stays: it records when Veyl first learned of this window
				}
				x.Note = fmt.Sprintf("%d requests %s", x.Count, strings.SplitN(x.Note, " ", 3)[2])
				return
			}
		}
	}
	inc.Timeline = append(inc.Timeline, t)
	if len(inc.Timeline) > 500 {
		inc.Timeline = inc.Timeline[len(inc.Timeline)-500:]
	}
}

// AddTimeline lets other modules (mitigation) append confirmed events.
func (e *Engine) AddTimeline(projectID, src string, t model.TimelineEntry) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if p := e.projects[projectID]; p != nil {
		if s := p.sources[src]; s != nil && s.incident != nil {
			appendTimeline(s.incident, t)
		}
	}
}

// Label records human feedback. "legitimate" suppresses recommendations for 30 days.
func (e *Engine) Label(projectID, src string, l model.Label, now time.Time) (model.Incident, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.projects[projectID]
	if p == nil || p.sources[src] == nil || p.sources[src].incident == nil {
		return model.Incident{}, false
	}
	inc := p.sources[src].incident
	inc.Label = l
	if l == model.LabelLegitimate {
		p.suppressed[src] = now.Add(30 * 24 * time.Hour)
		inc.Recommend = false
		inc.RecommendWhy = "Labelled legitimate by a reviewer."
	} else {
		delete(p.suppressed, src)
	}
	return clone(inc), true
}

// Forget drops one incident. When it is the source's live incident, everything the engine
// learned about that source goes too, so the same evidence does not rebuild it on the next batch.
func (e *Engine) Forget(projectID, src, id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	p := e.projects[projectID]
	if p == nil || p.sources[src] == nil {
		return
	}
	s := p.sources[src]
	if s.incident != nil && s.incident.ID == id {
		delete(p.sources, src)
		return
	}
	s.past = slices.DeleteFunc(s.past, func(i *model.Incident) bool { return i.ID == id })
}

// Incidents returns snapshots of all incidents for a project (open and closed in memory).
func (e *Engine) Incidents(projectID string) []model.Incident {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []model.Incident
	if p := e.projects[projectID]; p != nil {
		for _, s := range p.sources {
			for _, i := range s.past {
				out = append(out, clone(i))
			}
			if s.incident != nil {
				out = append(out, clone(s.incident))
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// Sources returns tracked source count for memory benchmarks.
func (e *Engine) Sources() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, p := range e.projects {
		n += len(p.sources)
	}
	return n
}

func clone(i *model.Incident) model.Incident {
	c := *i
	c.Signals = append([]model.Signal(nil), i.Signals...)
	c.Timeline = append([]model.TimelineEntry(nil), i.Timeline...)
	c.Uncertainty = append([]string(nil), i.Uncertainty...)
	c.Requests = append([]model.RequestSample(nil), i.Requests...)
	c.Families = map[string]int64{}
	for k, v := range i.Families {
		c.Families[k] = v
	}
	c.Outcomes = map[model.Outcome]int64{}
	for k, v := range i.Outcomes {
		c.Outcomes[k] = v
	}
	if i.Shadow != nil {
		s := *i.Shadow
		c.Shadow = &s
	}
	return c
}

// maxPast bounds the closed incidents kept per source in memory; all of them stay in the store.
const maxPast = 10

func incidentID(project, src string, first time.Time) string {
	return "inc_" + short(fmt.Sprintf("%s|%s|%d", project, src, first.Unix()))
}

func short(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:6])
}

func ptr(t time.Time) *time.Time { return &t }

func orNone(c model.Confidence) string {
	if c == "" {
		return "none"
	}
	return string(c)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
