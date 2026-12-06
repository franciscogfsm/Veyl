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
	fp          string
}

type projectState struct {
	tenant     string
	sources    map[string]*sourceState
	fps        map[string]map[string]time.Time // fingerprint -> source -> last seen
	notFound   ewma                            // mean per-source 404 count, for relative volume
	coverage   model.Coverage
	allowlist  func(ip string) bool
	suppressed map[string]time.Time // source -> until (labelled legitimate)
	stats      ProjectStats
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
}

func New(cfg Config) *Engine {
	return &Engine{cfg: cfg, projects: map[string]*projectState{}, cross: map[string]map[string]time.Time{}, crossOld: map[string]map[string]time.Time{}}
}

func (e *Engine) project(tenant, id string) *projectState {
	p := e.projects[id]
	if p == nil {
		p = &projectState{tenant: tenant, sources: map[string]*sourceState{}, fps: map[string]map[string]time.Time{}, suppressed: map[string]time.Time{},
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
	var changed []model.Incident
	for src, s := range touched {
		if inc := e.evaluate(projectID, p, src, s, now); inc != nil {
			changed = append(changed, clone(inc))
		}
	}
	// Close incidents that went quiet.
	for _, s := range p.sources {
		if s.incident != nil && s.incident.Status == "open" && now.Sub(s.last) > e.cfg.IncidentGap {
			s.incident.Status = "closed"
			changed = append(changed, clone(s.incident))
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

func familyCounts(ev []evt, since time.Time) map[string]int64 {
	m := map[string]int64{}
	for _, x := range ev {
		if x.kind == model.KindSensor && x.end.After(since) {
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
		if !nonContent[f] {
			probe = append(probe, f)
		}
	}
	sort.Strings(probe)
	for _, f := range probe {
		def, ok := sensor.Get(f)
		w, title := 10.0, "merged sensor families"
		if ok {
			w, title = def.Weight, def.Title
		}
		if fam[f] < 2 {
			w *= 0.6
		}
		sigs = append(sigs, model.Signal{
			ID: "family:" + f, Class: "content", Weight: w,
			Observed:    fmt.Sprintf("%d requests matched the %q sensor (%s).", fam[f], f, title),
			Why:         "These paths have no legitimate use on a typical Vercel deployment; clients that request them are usually looking for exposed files or software.",
			Uncertainty: "A single match can be a misconfigured client or a link checker. Weighted lower below 2 hits.",
		})
	}
	if n := len(probe); n >= 2 {
		sigs = append(sigs, model.Signal{
			ID: "breadth", Class: "breadth", Weight: math.Min(36, 12*float64(n-1)),
			Observed:    fmt.Sprintf("Probed %d unrelated families within %s: %s.", n, e.cfg.Window, strings.Join(probe, ", ")),
			Why:         "Humans, search crawlers and AI assistants rarely touch several unrelated probe families. Systematic breadth is characteristic of automated reconnaissance.",
			Uncertainty: "Customer-authorized scanners behave identically. Add them to the allowlist.",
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
	if fam["scanner_tooling"] > 0 {
		sigs = append(sigs, model.Signal{
			ID: "tooling", Class: "tooling", Weight: 5,
			Observed:    fmt.Sprintf("%d requests carried an offensive-scanner user agent.", fam["scanner_tooling"]),
			Why:         "Self-identified scanning tools.",
			Uncertainty: "User agents are trivially spoofed; autonomous agents rarely announce themselves. Weak signal by design.",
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
	if windows, span := activitySpan(s.events, since); windows >= 3 && span >= 10*time.Minute && len(probe) > 0 {
		sigs = append(sigs, model.Signal{
			ID: "sustained", Class: "behaviour", Weight: 6,
			Observed:    fmt.Sprintf("Probing continued across %d aggregate windows over %s.", windows, span.Round(time.Minute)),
			Why:         "Sustained, repeated probing indicates a persistent campaign rather than a one-off request.",
			Uncertainty: "Weak on its own.",
		})
	}

	// --- correlation ---
	if len(probe) >= 2 {
		fp := strings.Join(probe, ",")
		if s.fp != fp {
			if old := p.fps[s.fp]; old != nil {
				delete(old, src)
			}
			s.fp = fp
		}
		m := p.fps[fp]
		if m == nil {
			m = map[string]time.Time{}
			p.fps[fp] = m
		}
		m[src] = now
		others := 0
		for o, t := range m {
			if o != src && t.After(since) {
				others++
			}
		}
		if others >= e.cfg.CampaignMin {
			sigs = append(sigs, model.Signal{
				ID: "campaign", Class: "correlation", Weight: 12,
				Observed:    fmt.Sprintf("%d other sources probed the identical family set (%s) in the same window.", others, fp),
				Why:         "Distributed tooling rotates source IPs to evade per-IP limits. Identical behaviour across sources links them.",
				Uncertainty: "Popular scanners produce similar fingerprints without coordination.",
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

	score, conf := scoreOf(sigs)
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
	}
	allow := p.allowlist != nil && p.allowlist(src)
	_, suppressed := p.suppressed[src]
	inc.Confidence = conf
	if allow || suppressed || inc.Label == model.LabelLegitimate {
		inc.Recommend = false
		inc.RecommendWhy = "Source is allowlisted or was labelled legitimate. No mitigation recommended."
	} else {
		inc.Recommend, inc.RecommendWhy = recommend(conf, inc.Delta)
	}
	if conf != prevConf {
		appendTimeline(inc, model.TimelineEntry{Kind: model.TLScore, At: s.last, Score: score,
			Note: fmt.Sprintf("Confidence %s → %s (score %.0f)", orNone(prevConf), conf, score)})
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
	return inc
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

// activitySpan counts distinct provider aggregation windows (not poll deltas).
func activitySpan(ev []evt, since time.Time) (int, time.Duration) {
	var first, last time.Time
	windows := map[time.Time]bool{}
	for _, x := range ev {
		if x.kind != model.KindSensor || !x.end.After(since) {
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
	case total >= 35 && len(classes) >= 2:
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
	var veyl, attributed int64
	var mitAt time.Time
	for _, x := range ev {
		if x.kind == model.KindVeyl && x.outcome.Mitigating() {
			veyl += x.count
		}
		if (x.kind == model.KindSystem || x.kind == model.KindCustomer) && x.outcome.Mitigating() {
			if mitAt.IsZero() || x.end.Before(mitAt) {
				mitAt = x.end
			}
		}
		if x.kind != model.KindUnknown {
			attributed += x.count
		}
	}
	if veyl > 0 {
		return model.DeltaVeylEnforced
	}
	if attributed == 0 {
		return model.DeltaUnattributed
	}
	var allowed, allowedAfter int64
	for _, x := range ev {
		if x.outcome.Mitigating() || x.kind == model.KindUnknown {
			continue
		}
		allowed += x.count
		if !mitAt.IsZero() && x.start.After(mitAt) {
			allowedAfter += x.count
		}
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

func hasSignal(s []model.Signal, id string) bool {
	for _, x := range s {
		if x.ID == id {
			return true
		}
	}
	return false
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

// Incidents returns snapshots of all incidents for a project (open and closed in memory).
func (e *Engine) Incidents(projectID string) []model.Incident {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []model.Incident
	if p := e.projects[projectID]; p != nil {
		for _, s := range p.sources {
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
