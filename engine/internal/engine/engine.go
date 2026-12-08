// Package engine wires providers, detection, mitigation, storage and scheduling.
package engine

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/crawlers"
	"github.com/franciscogfsm/Veyl/engine/internal/detect"
	"github.com/franciscogfsm/Veyl/engine/internal/ipinfo"
	"github.com/franciscogfsm/Veyl/engine/internal/mitigate"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/store"
	"github.com/franciscogfsm/Veyl/engine/internal/telemetry"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

type Options struct {
	Workers       int
	QueueSize     int
	MinInterval   time.Duration
	BaseInterval  time.Duration
	MaxInterval   time.Duration
	Overlap       time.Duration // re-read window to catch growing aggregates
	FirstLookback time.Duration // initial history on connect; never more
	MaxPages      int
	ConfigEvery   time.Duration
}

func DefaultOptions() Options {
	return Options{Workers: 16, QueueSize: 4096, MinInterval: 30 * time.Second, BaseInterval: 60 * time.Second,
		MaxInterval: 5 * time.Minute, Overlap: 10 * time.Minute, FirstLookback: 30 * time.Minute, MaxPages: 5, ConfigEvery: 10 * time.Minute}
}

// Health is shown on the Integration Health screen.
type Health struct {
	LastPoll          time.Time     `json:"lastPoll"`
	LastSuccess       time.Time     `json:"lastSuccess"`
	LastError         string        `json:"lastError,omitempty"`
	ConsecutiveErrors int           `json:"consecutiveErrors"`
	Interval          time.Duration `json:"intervalNs"`
	RowsLastPoll      int           `json:"rowsLastPoll"`
	Truncated         bool          `json:"truncated"`
	NewestData        time.Time     `json:"newestData"` // newest window end observed
	FreshnessLag      time.Duration `json:"freshnessLagNs"`
	RulesUsed         int           `json:"rulesUsed"`
	RuleLimit         int           `json:"ruleLimit"`
	SensorRules       []string      `json:"sensorRules"`
	EnforceRule       bool          `json:"enforceRule"`
	FirewallEnabled   bool          `json:"firewallEnabled"`
	CanWrite          bool          `json:"canWrite"`
	API               vercel.Stats  `json:"api"`
	MissingPermission string        `json:"missingPermission,omitempty"`
	Drain             *DrainHealth  `json:"drain,omitempty"`
}

// DrainPath + project ID is where a project's Vercel Log Drain delivers.
const DrainPath = "/api/v1/drains/vercel/"

// DrainHealth describes the Vercel Log Drain that streams a project's request logs to Veyl.
type DrainHealth struct {
	ID           string    `json:"id"`
	Status       string    `json:"status"`          // enabled | disabled | errored (Vercel)
	State        string    `json:"state,omitempty"` // healthy | failing | unknown (last 24h, Vercel)
	Reason       string    `json:"reason,omitempty"`
	Delivered24h int64     `json:"delivered24h"`
	Failed24h    int64     `json:"failed24h"`
	LastDelivery time.Time `json:"lastDelivery"`
	Requests     int64     `json:"requests"` // firewall-tagged requests received since the engine started
	Lines        int64     `json:"lines"`    // all log lines received since the engine started
	Bytes        int64     `json:"bytes"`    // payload bytes received since Since: what Vercel bills drains by
	Since        time.Time `json:"since"`
}

// On reports whether the drain is the project's telemetry source (events polling is skipped).
func (d *DrainHealth) On() bool { return d != nil && d.Status == "enabled" }

// DrainView converts a Vercel drain, keeping counters Veyl tracks itself from prev.
func DrainView(d vercel.Drain, prev *DrainHealth) *DrainHealth {
	v := &DrainHealth{ID: d.ID, Status: d.Status, Reason: d.DisabledReason}
	if d.DeliveryStats != nil {
		v.State, v.Delivered24h, v.Failed24h = d.DeliveryStats.State, d.DeliveryStats.Delivered, d.DeliveryStats.Failed
	}
	if prev != nil {
		v.LastDelivery, v.Requests, v.Lines, v.Bytes, v.Since = prev.LastDelivery, prev.Requests, prev.Lines, prev.Bytes, prev.Since
	}
	return v
}

// FindDrain returns the drain delivering to project id, if any.
func FindDrain(drains []vercel.Drain, id string) (vercel.Drain, bool) {
	for _, d := range drains {
		if strings.HasSuffix(d.Delivery.Endpoint, DrainPath+id) {
			return d, true
		}
	}
	return vercel.Drain{}, false
}

type runtime struct {
	mu       sync.Mutex // guards everything below except inflight
	rec      store.Project
	read     *vercel.Client
	write    *vercel.Client
	norm     *telemetry.Normalizer
	traffic  telemetry.Traffic // every request, per minute, from the Log Drain
	idx      telemetry.RuleIndex
	cfgAt    time.Time
	lastPoll time.Time
	next     time.Time
	inflight atomic.Bool
	health   Health
}

// LiveEvent is pushed to dashboard subscribers (Server-Sent Events).
type LiveEvent struct {
	Type      string             `json:"type"` // observation | incident
	ProjectID string             `json:"projectId"`
	Obs       *model.Observation `json:"obs,omitempty"`
	Incident  *model.Incident    `json:"incident,omitempty"`
}

type Engine struct {
	Opt    Options
	Detect *detect.Engine
	Mit    *mitigate.Manager
	Audit  *audit.Log
	Store  store.Store
	// Crawlers verifies search and AI crawlers by published IP ranges. Replaceable (tests, sim).
	Crawlers *crawlers.Registry
	// IPInfo says which network, country and kind (datacenter, VPN, Tor) a source comes from.
	IPInfo *ipinfo.DB
	// OnHigh is called once when an incident first reaches high confidence (verified crawlers never do).
	OnHigh func(model.Incident)
	Log    *slog.Logger
	Now    func() time.Time

	mu    sync.RWMutex
	proj  map[string]*runtime
	subMu sync.Mutex
	subs  map[chan LiveEvent]string // chan -> tenant
	// recent observations per tenant, replayed to a dashboard when it connects
	recent map[string][]LiveEvent
}

func New(opt Options, st store.Store, lg *slog.Logger) *Engine {
	a := audit.New(10_000, st.PutAudit)
	e := &Engine{Opt: opt, Detect: detect.New(detect.DefaultConfig()), Audit: a, Store: st, Log: lg, Now: time.Now,
		proj: map[string]*runtime{}, subs: map[chan LiveEvent]string{}}
	a.Now = func() time.Time { return e.Now() }
	e.Crawlers = crawlers.New()
	match := func(ip string) (string, bool) { return e.Crawlers.Match(ip) }
	e.Detect.SetCrawlers(match)
	e.IPInfo = ipinfo.New()
	e.Detect.SetOrigin(e.IPInfo.Lookup)
	e.Mit = mitigate.New(a)
	e.Mit.Now = func() time.Time { return e.Now() }
	e.Mit.IsCrawler = match
	e.Mit.CrawlerRanges = func() []string { return e.Crawlers.GuardPrefixes() }
	e.Mit.OnChange = func(m model.Mitigation) {
		if err := st.PutMitigation(m); err != nil {
			lg.Error("persist mitigation", "err", err)
		}
	}
	e.Mit.OnApplied = func(m model.Mitigation) {
		e.Detect.AddTimeline(m.ProjectID, m.Source, model.TimelineEntry{Kind: model.TLEnforced, At: *m.AppliedAt,
			Note: "Veyl deny rule applied for this source until " + m.ExpiresAt.UTC().Format(time.RFC3339) + " (" + m.Actor + ")"})
	}
	return e
}

// clientAdapter lets mitigate use a vercel.Client as its Firewall.
type clientAdapter struct{ c *vercel.Client }

func (a clientAdapter) GetConfig(ctx context.Context, pid string) (*vercel.Config, error) {
	return a.c.GetConfig(ctx, pid)
}
func (a clientAdapter) Patch(ctx context.Context, pid string, op vercel.PatchOp) error {
	return a.c.Patch(ctx, pid, op)
}

// AddProject starts monitoring. write may be nil (read-only, the default).
func (e *Engine) AddProject(rec store.Project, read, write *vercel.Client) {
	if rec.Mode == "" {
		rec.Mode = model.ModeShadow
	}
	pol := mitigate.DefaultPolicy()
	pol.Mode = rec.Mode
	if l, ok := sensor.PlanLimits[rec.Plan]; ok {
		pol.RuleLimit = l
	}
	pol.Allowlist = ParseAllowlist(rec.Allowlist)
	var fw mitigate.Firewall
	if write != nil {
		fw = clientAdapter{write}
	}
	e.Mit.Register(rec.ID, rec.TenantID, rec.ProviderProjectID, fw, write != nil, pol)
	e.Detect.SetAllowlist(rec.TenantID, rec.ID, func(ip string) bool { return e.Mit.Allowed(rec.ID, ip) })
	e.mu.Lock()
	e.proj[rec.ID] = &runtime{rec: rec, read: read, write: write, norm: telemetry.NewNormalizer(100_000), next: e.Now(),
		health: Health{RuleLimit: pol.RuleLimit, CanWrite: write != nil, Interval: e.Opt.BaseInterval}}
	e.mu.Unlock()
}

// RefreshCrawlers downloads the published crawler ranges and, when they changed,
// rewrites guard exclusions on every project with write access.
func (e *Engine) RefreshCrawlers(ctx context.Context, hc *http.Client) error {
	changed, err := e.Crawlers.Refresh(ctx, hc, crawlers.Operators)
	if changed {
		e.mu.RLock()
		var ids []string
		for id, r := range e.proj {
			if r.write != nil {
				ids = append(ids, id)
			}
		}
		e.mu.RUnlock()
		for _, id := range ids {
			if rerr := e.Mit.ResyncGuards(ctx, id); rerr != nil {
				e.Log.Warn("guard crawler exclusions", "project", id, "err", rerr)
			}
		}
	}
	return err
}

// RefreshConfigSoon makes the next poll re-read the firewall configuration, after Veyl changed it.
func (e *Engine) RefreshConfigSoon(id string) {
	e.mu.RLock()
	r := e.proj[id]
	e.mu.RUnlock()
	if r != nil {
		r.mu.Lock()
		r.cfgAt = time.Time{}
		r.next = e.Now()
		r.mu.Unlock()
	}
}

func (e *Engine) RemoveProject(id string) {
	e.mu.Lock()
	delete(e.proj, id)
	e.mu.Unlock()
	e.Mit.Unregister(id)
}

func (e *Engine) Project(id string) (store.Project, Health, bool) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	r := e.proj[id]
	if r == nil {
		return store.Project{}, Health{}, false
	}
	r.mu.Lock()
	h, rec := r.health, r.rec
	if h.Drain != nil {
		d := *h.Drain
		h.Drain = &d
	}
	r.mu.Unlock()
	h.API = r.read.Stats()
	if p, ok := e.Mit.Policy(id); ok {
		rec.Mode = p.Mode
	}
	return rec, h, true
}

func (e *Engine) Projects(tenant string) []store.Project {
	e.mu.RLock()
	defer e.mu.RUnlock()
	var out []store.Project
	for _, r := range e.proj {
		r.mu.Lock()
		rec := r.rec
		r.mu.Unlock()
		if rec.TenantID == tenant {
			if p, ok := e.Mit.Policy(rec.ID); ok {
				rec.Mode = p.Mode
			}
			out = append(out, rec)
		}
	}
	return out
}

// ReadClient returns the read-scoped client.
func (e *Engine) ReadClient(id string) *vercel.Client {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if r := e.proj[id]; r != nil {
		return r.read
	}
	return nil
}

// WriteClient returns the write-scoped client (nil when read-only).
func (e *Engine) WriteClient(id string) *vercel.Client {
	e.mu.RLock()
	defer e.mu.RUnlock()
	if r := e.proj[id]; r != nil {
		return r.write
	}
	return nil
}

// SetWrite attaches a write-scoped client to a running project.
func (e *Engine) SetWrite(id, connID string, write *vercel.Client) (store.Project, bool) {
	e.mu.Lock()
	r := e.proj[id]
	if r == nil {
		e.mu.Unlock()
		return store.Project{}, false
	}
	r.write = write
	r.mu.Lock()
	r.rec.WriteConnectionID, r.health.CanWrite = connID, true
	rec := r.rec
	r.mu.Unlock()
	e.mu.Unlock()
	e.Mit.SetFirewall(id, clientAdapter{write})
	if err := e.Store.PutProject(rec); err != nil {
		e.Log.Error("persist project", "err", err)
	}
	return rec, true
}

func (e *Engine) UpdateRecord(id string, f func(*store.Project)) (store.Project, bool) {
	e.mu.Lock()
	r := e.proj[id]
	if r == nil {
		e.mu.Unlock()
		return store.Project{}, false
	}
	r.mu.Lock()
	f(&r.rec)
	rec := r.rec
	r.mu.Unlock()
	e.mu.Unlock()
	if err := e.Store.PutProject(rec); err != nil {
		e.Log.Error("persist project", "err", err)
	}
	return rec, true
}

// PollOnce performs one incremental telemetry cycle for a project.
func (e *Engine) PollOnce(ctx context.Context, id string) error {
	e.mu.RLock()
	r := e.proj[id]
	e.mu.RUnlock()
	if r == nil {
		return nil
	}
	now := e.Now()
	r.mu.Lock()
	r.health.LastPoll = now
	needCfg := r.idx == nil || now.Sub(r.cfgAt) >= e.Opt.ConfigEvery
	since := now.Add(-e.Opt.FirstLookback)
	if !r.lastPoll.IsZero() {
		since = telemetry.Watermark(r.lastPoll, e.Opt.Overlap)
	}
	rec := r.rec
	r.mu.Unlock()
	if needCfg {
		if err := e.refreshConfig(ctx, r); err != nil {
			return e.fail(r, err)
		}
	}
	r.mu.Lock()
	idx, drainOn := r.idx, r.health.Drain.On()
	r.mu.Unlock()
	if drainOn { // the drain delivers every firewall-tagged request; polling as well would count them twice
		r.mu.Lock()
		defer r.mu.Unlock()
		r.lastPoll = now
		r.health.LastSuccess, r.health.LastError, r.health.ConsecutiveErrors = now, "", 0
		r.health.RowsLastPoll, r.health.Truncated, r.health.Interval = 0, false, e.Opt.MaxInterval
		r.next = now.Add(e.Opt.MaxInterval)
		return nil
	}
	rows, truncated, err := r.read.ListEvents(ctx, rec.ProviderProjectID, since, now, e.Opt.MaxPages)
	if err != nil {
		return e.fail(r, err)
	}
	obs := r.norm.Normalize(rec.ID, rows, idx)
	changed := e.process(ctx, r, rec, obs, now)
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastPoll = now
	r.health.LastSuccess, r.health.LastError, r.health.ConsecutiveErrors = now, "", 0
	r.health.RowsLastPoll, r.health.Truncated = len(rows), truncated
	// Adaptive polling: faster while sensors fire, slower when quiet, never below Min.
	sensorHits := 0
	for _, o := range obs {
		if o.Kind == model.KindSensor {
			sensorHits++
		}
	}
	iv := r.health.Interval
	switch {
	case truncated || len(changed) > 0 || sensorHits > 0:
		iv = max(e.Opt.MinInterval, iv/2)
	case len(obs) == 0:
		iv = min(e.Opt.MaxInterval, iv*3/2)
	}
	r.health.Interval = iv
	r.next = now.Add(iv)
	if limited, reset := r.read.RateLimited(now); limited && reset.After(r.next) {
		r.next = reset
	}
	return nil
}

// process runs observations through detection and mitigation and publishes them live.
func (e *Engine) process(ctx context.Context, r *runtime, rec store.Project, obs []model.Observation, now time.Time) []model.Incident {
	changed := e.Detect.Process(rec.TenantID, rec.ID, obs, now)
	for i := range obs {
		if obs[i].Kind != model.KindVisit { // a marker for detection, not activity to show
			e.publish(rec.TenantID, LiveEvent{Type: "observation", ProjectID: rec.ID, Obs: &obs[i]})
		}
	}
	for i := range changed {
		inc := changed[i]
		if e.OnHigh != nil && inc.Confidence == model.ConfHigh && inc.Crawler == "" {
			// Compare with the stored copy, so a restart never re-announces an incident.
			if prev, err := e.Store.GetIncident(inc.TenantID, inc.ID); err != nil || prev.Confidence != model.ConfHigh {
				e.OnHigh(inc)
			}
		}
		if err := e.Store.PutIncident(inc); err != nil {
			e.Log.Error("persist incident", "err", err)
		}
		e.publish(rec.TenantID, LiveEvent{Type: "incident", ProjectID: rec.ID, Incident: &inc})
		if _, err := e.Mit.Consider(ctx, inc); err != nil {
			e.Log.Warn("mitigation", "project", rec.ID, "err", err)
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, o := range obs {
		if o.End.After(r.health.NewestData) {
			r.health.NewestData = o.End
		}
	}
	if !r.health.NewestData.IsZero() {
		r.health.FreshnessLag = now.Sub(r.health.NewestData)
	}
	return changed
}

// IngestDrain processes one Log Drain delivery for project id; false when the project is unknown.
func (e *Engine) IngestDrain(ctx context.Context, id string, logs []telemetry.DrainLog, lines, bytes int) bool {
	e.mu.RLock()
	r := e.proj[id]
	e.mu.RUnlock()
	if r == nil {
		return false
	}
	now := e.Now()
	r.mu.Lock()
	rec, idx := r.rec, r.idx
	r.mu.Unlock()
	obs := r.norm.Drain(rec.ID, rec.ProviderProjectID, sensor.TrapPath(rec.ID), logs, idx, &r.traffic)
	e.process(ctx, r, rec, obs, now)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.health.Drain == nil { // delivering before the next config refresh has seen it
		r.health.Drain = &DrainHealth{Status: "enabled"}
	}
	r.health.Drain.LastDelivery = now
	r.health.Drain.Lines += int64(lines)
	if r.health.Drain.Since.IsZero() {
		r.health.Drain.Since = now
	}
	r.health.Drain.Bytes += int64(bytes)
	for _, o := range obs {
		if o.Kind != model.KindVisit { // markers, not tagged requests
			r.health.Drain.Requests += o.Count
		}
	}
	return true
}

// Traffic returns the project's per-minute request counts for the last hour (Log Drain only).
func (e *Engine) Traffic(id string) []telemetry.TrafficMinute {
	e.mu.RLock()
	r := e.proj[id]
	e.mu.RUnlock()
	if r == nil {
		return []telemetry.TrafficMinute{}
	}
	return r.traffic.Minutes(e.Now().Add(-time.Hour))
}

// SaveTraffic writes the recent per-minute counts of project id ("" = all) to the store, so
// traffic history survives restarts. Re-saving is harmless: stored minutes only grow.
func (e *Engine) SaveTraffic(id string) {
	e.mu.RLock()
	var rs []*runtime
	for k, r := range e.proj {
		if id == "" || k == id {
			rs = append(rs, r)
		}
	}
	e.mu.RUnlock()
	since := e.Now().Add(-10 * time.Minute) // late drain deliveries can still land in recent minutes
	for _, r := range rs {
		r.mu.Lock()
		rec := r.rec
		r.mu.Unlock()
		if err := e.Store.PutTraffic(rec.TenantID, rec.ID, r.traffic.Minutes(since)); err != nil {
			e.Log.Warn("save traffic", "project", rec.ID, "err", err)
		}
	}
}

// TrafficRange returns stored counts for project id in [from, to), summed per step.
func (e *Engine) TrafficRange(id string, from, to time.Time, step time.Duration) ([]telemetry.TrafficMinute, error) {
	e.SaveTraffic(id) // include the minutes still only in memory
	return e.Store.Traffic(id, from, to, step)
}

// SetDrain records a drain Veyl just created (d) or removed (nil).
func (e *Engine) SetDrain(id string, d *vercel.Drain) {
	e.mu.RLock()
	r := e.proj[id]
	e.mu.RUnlock()
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if d == nil {
		r.health.Drain = nil
		return
	}
	r.health.Drain = DrainView(*d, r.health.Drain)
}

func (e *Engine) refreshConfig(ctx context.Context, r *runtime) error {
	r.mu.Lock()
	pid, tenant, id := r.rec.ProviderProjectID, r.rec.TenantID, r.rec.ID
	r.mu.Unlock()
	cfg, err := r.read.GetConfig(ctx, pid)
	if err != nil {
		return err
	}
	drains, derr := r.read.ListDrains(ctx) // a token without drain access keeps the last known state
	r.mu.Lock()
	defer r.mu.Unlock()
	if derr == nil {
		if d, ok := FindDrain(drains, id); ok {
			r.health.Drain = DrainView(d, r.health.Drain)
		} else {
			r.health.Drain = nil
		}
	}
	r.cfgAt = e.Now()
	r.health.MissingPermission = ""
	r.idx = telemetry.IndexConfig(cfg)
	var sensors []string
	r.health.EnforceRule = false
	for _, rule := range cfg.Rules {
		if f, ok := sensor.FamilyFromRuleName(rule.Name); ok && rule.Active {
			sensors = append(sensors, f)
		}
		if rule.Name == sensor.EnforceName {
			r.health.EnforceRule = true
		}
	}
	r.health.SensorRules, r.health.RulesUsed, r.health.FirewallEnabled = sensors, len(cfg.Rules), cfg.FirewallEnabled
	cov := model.Coverage{SensorsInstalled: len(sensors) > 0, Families: sensors}
	if len(sensors) > 0 { // 404 and 401/403 have no rule (Vercel refuses response_code); Veyl matches them on drain requests
		for _, f := range sensor.Families {
			if f.DrainOnly {
				cov.Families = append(cov.Families[:len(cov.Families):len(cov.Families)], f.ID) // never write into health.SensorRules
			}
		}
	}
	if len(sensors) == 0 {
		cov.Missing = []string{"path-level probe families (install sensor rules)"}
		cov.Note = "Read-only mode: only existing rules and Vercel system events are visible."
	} else {
		have := map[string]bool{}
		for _, f := range sensors {
			have[f] = true
		}
		for _, f := range sensor.Families {
			if !have[f.ID] && !have[sensor.MiscFamily] {
				cov.Missing = append(cov.Missing, f.ID)
			}
		}
		cov.Note = "Sensor rules are log-only and never change how requests are handled."
	}
	e.Detect.SetCoverage(tenant, id, cov)
	r.rec.SensorsInstalled = len(sensors) > 0
	return nil
}

func (e *Engine) fail(r *runtime, err error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.health.ConsecutiveErrors++
	r.health.LastError = sanitize(err.Error())
	if vercel.IsStatus(err, 401) || vercel.IsStatus(err, 403) {
		r.health.MissingPermission = "Firewall: Read Only"
	}
	back := e.Opt.BaseInterval * time.Duration(1<<min(r.health.ConsecutiveErrors, 5))
	r.next = e.Now().Add(min(back, 30*time.Minute))
	return err
}

func sanitize(s string) string {
	if i := strings.Index(strings.ToLower(s), "bearer"); i >= 0 {
		return s[:i] + "[redacted]"
	}
	return s
}

// Run schedules due projects on a bounded worker pool until ctx is cancelled.
func (e *Engine) Run(ctx context.Context) {
	jobs := make(chan string, e.Opt.QueueSize)
	var wg sync.WaitGroup
	for i := 0; i < e.Opt.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range jobs {
				e.mu.RLock()
				r := e.proj[id]
				e.mu.RUnlock()
				if r == nil {
					continue
				}
				pctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				if err := e.PollOnce(pctx, id); err != nil {
					e.Log.Warn("poll failed", "project", id, "err", sanitize(err.Error()))
				}
				cancel()
				r.inflight.Store(false)
			}
		}()
	}
	tick := time.NewTicker(time.Second)
	reconcile := time.NewTicker(time.Minute)
	defer tick.Stop()
	defer reconcile.Stop()
	for {
		select {
		case <-ctx.Done():
			close(jobs)
			wg.Wait()
			e.SaveTraffic("")
			return
		case <-reconcile.C:
			e.SaveTraffic("")
			go func() {
				for _, err := range e.Mit.Reconcile(ctx) {
					e.Log.Warn("reconcile", "err", err)
				}
			}()
		case <-tick.C:
			now := e.Now()
			e.mu.RLock()
			for id, r := range e.proj {
				r.mu.Lock()
				due := !now.Before(r.next)
				r.mu.Unlock()
				if !due || !r.inflight.CompareAndSwap(false, true) {
					continue
				}
				select {
				case jobs <- id:
				default: // backpressure: queue full, retry next tick
					r.inflight.Store(false)
				}
			}
			e.mu.RUnlock()
		}
	}
}

// Subscribe returns a live event channel for a tenant. Slow consumers drop events.
func (e *Engine) Subscribe(tenant string) (chan LiveEvent, func()) {
	ch := make(chan LiveEvent, 256)
	e.subMu.Lock()
	e.subs[ch] = tenant
	e.subMu.Unlock()
	return ch, func() {
		e.subMu.Lock()
		delete(e.subs, ch)
		e.subMu.Unlock()
	}
}

const backlogMax = 500

// Backlog returns the tenant's most recent observations that ended after since, oldest first.
func (e *Engine) Backlog(tenant string, since time.Time) []LiveEvent {
	e.subMu.Lock()
	defer e.subMu.Unlock()
	var out []LiveEvent
	for _, ev := range e.recent[tenant] {
		if ev.Obs.End.After(since) {
			out = append(out, ev)
		}
	}
	return out
}

func (e *Engine) publish(tenant string, ev LiveEvent) {
	e.subMu.Lock()
	defer e.subMu.Unlock()
	if ev.Obs != nil {
		if e.recent == nil {
			e.recent = map[string][]LiveEvent{}
		}
		r := append(e.recent[tenant], ev)
		if len(r) > backlogMax {
			r = append(r[:0:0], r[len(r)-backlogMax:]...)
		}
		e.recent[tenant] = r
	}
	for ch, t := range e.subs {
		if t == tenant {
			select {
			case ch <- ev:
			default:
			}
		}
	}
}
