// Package mitigate turns approved detections into native Vercel firewall policy.
//
// Safety properties (each covered by tests):
//   - Shadow is the default mode and never calls a write endpoint.
//   - Only rules named "veyl:*" are ever created, changed or removed.
//   - All IP mitigations compile into ONE rule ("veyl:enforce"), never one rule per IP.
//     On 3-rule plans they use project IP blocks (notes "veyl:enforce") so rules stay sensors.
//   - Only single public IPs are blocked; ranges, private and reserved addresses are refused.
//   - A per-project circuit breaker caps new mitigations per hour.
//   - Every mitigation has an expiry; Reconcile removes expired IPs.
//   - The kill switch disables the Veyl rule in one call and drops the project to Shadow.
package mitigate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

type Firewall interface {
	GetConfig(ctx context.Context, providerProjectID string) (*vercel.Config, error)
	Patch(ctx context.Context, providerProjectID string, op vercel.PatchOp) error
}

type Policy struct {
	Mode       model.Mode
	TTL        time.Duration
	MaxIPs     int // capacity of the single enforcement rule (hard max 25*75)
	MaxPerHour int // circuit breaker
	RuleLimit  int // plan custom-rule limit
	IPBlocks   int // >0: enforce through project IP blocks (this many entries) instead of a rule
	Allowlist  []netip.Prefix
	Killed     bool
}

func DefaultPolicy() Policy {
	return Policy{Mode: model.ModeShadow, TTL: time.Hour, MaxIPs: 500, MaxPerHour: 20, RuleLimit: 40}
}

type project struct {
	tenant, providerID string
	fw                 Firewall
	canWrite           bool
	policy             Policy
	recent             []time.Time // applied timestamps, for the breaker
	syncedKey          string      // desired state last confirmed at the provider
	syncedAt           time.Time
}

// DriftCheckEvery bounds how often an unchanged desired state is re-verified remotely.
const DriftCheckEvery = 10 * time.Minute

// PersonOverride is how long a person's unblock or reject keeps the engine from re-blocking that source.
const PersonOverride = 24 * time.Hour

type Manager struct {
	mu        sync.Mutex
	projects  map[string]*project
	mits      map[string]*model.Mitigation
	audit     *audit.Log
	OnChange  func(model.Mitigation)
	OnApplied func(model.Mitigation)
	Now       func() time.Time
	// Verified crawlers: never mitigated, and excluded from guard rules.
	IsCrawler     func(ip string) (string, bool)
	CrawlerRanges func() []string
}

func New(a *audit.Log) *Manager {
	return &Manager{projects: map[string]*project{}, mits: map[string]*model.Mitigation{}, audit: a, Now: time.Now}
}

var (
	ErrNoWrite   = errors.New("write access not authorized for this project")
	ErrCapacity  = errors.New("no custom rule capacity available")
	ErrNotFound  = errors.New("not found")
	ErrKilled    = errors.New("kill switch engaged")
	ErrBadSource = errors.New("source is not a single public IP")
)

func (m *Manager) Register(projectID, tenant, providerID string, fw Firewall, canWrite bool, pol Policy) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if pol.MaxIPs <= 0 || pol.MaxIPs > 25*75 {
		pol.MaxIPs = 25 * 75
	}
	if pol.IPBlocks == 0 && sensor.EnforceViaIPBlocks(pol.RuleLimit) {
		pol.IPBlocks = sensor.HobbyIPBlocks
	}
	if pol.IPBlocks > 0 {
		pol.MaxIPs = min(pol.MaxIPs, pol.IPBlocks)
	}
	m.projects[projectID] = &project{tenant: tenant, providerID: providerID, fw: fw, canWrite: canWrite, policy: pol}
}

// SetFirewall grants write access to a registered project, keeping its policy and state.
func (m *Manager) SetFirewall(projectID string, fw Firewall) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if p := m.projects[projectID]; p != nil {
		p.fw, p.canWrite = fw, fw != nil
	}
}

func (m *Manager) Policy(projectID string) (Policy, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.projects[projectID]
	if p == nil {
		return Policy{}, false
	}
	return p.policy, true
}

// SetMode changes the protection mode. Leaving Shadow requires write authorization.
func (m *Manager) SetMode(projectID string, mode model.Mode, actor string) error {
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	if mode != model.ModeShadow && !p.canWrite {
		m.mu.Unlock()
		return ErrNoWrite
	}
	if mode != model.ModeShadow && p.policy.Killed {
		m.mu.Unlock()
		return ErrKilled
	}
	old := p.policy.Mode
	p.policy.Mode = mode
	tenant := p.tenant
	m.mu.Unlock()
	m.log(tenant, projectID, actor, "mode.changed", map[string]string{"from": string(old), "to": string(mode)})
	return nil
}

func (m *Manager) SetAllowlist(ctx context.Context, projectID string, prefixes []netip.Prefix, actor string) error {
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	p.policy.Allowlist = prefixes
	tenant := p.tenant
	m.mu.Unlock()
	var s []string
	for _, x := range prefixes {
		s = append(s, x.String())
	}
	m.log(tenant, projectID, actor, "allowlist.updated", map[string]string{"entries": strings.Join(s, ",")})
	return m.resyncGuardAllowlist(ctx, projectID, actor)
}

// Allowed reports whether ip is allowlisted for the project.
func (m *Manager) Allowed(projectID, ip string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.projects[projectID]
	return p != nil && m.allowedLocked(p, ip)
}

func validSource(ip string) error {
	p, ok := model.SourcePrefix(ip) // an address or an IPv6 /64, never a wider range
	a := p.Addr()
	if !ok || p.Bits() != a.BitLen() && !(a.Is6() && p.Bits() == 64) || !a.IsValid() || a.IsPrivate() || a.IsLoopback() || a.IsUnspecified() || a.IsMulticast() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() {
		return ErrBadSource
	}
	return nil
}

// Consider reacts to an incident update. Shadow mode only records nothing here: the
// hypothetical decision already lives on the incident. Approval proposes; Enforce applies.
func (m *Manager) Consider(ctx context.Context, inc model.Incident) (*model.Mitigation, error) {
	m.mu.Lock()
	p := m.projects[inc.ProjectID]
	if p == nil || !inc.Recommend || inc.Confidence != model.ConfHigh || p.policy.Mode == model.ModeShadow || p.policy.Killed {
		m.mu.Unlock()
		return nil, nil
	}
	return m.propose(ctx, p, inc, "engine", inc.RecommendWhy, p.policy.Mode == model.ModeEnforce)
}

// Block is a person's explicit call on one incident: any mode, any confidence. It still goes
// through the allowlist, crawler, capacity and rate guards, and expires after the policy TTL.
func (m *Manager) Block(ctx context.Context, inc model.Incident, actor string) (*model.Mitigation, error) {
	m.mu.Lock()
	p := m.projects[inc.ProjectID]
	switch {
	case p == nil:
		m.mu.Unlock()
		return nil, ErrNotFound
	case !p.canWrite:
		m.mu.Unlock()
		return nil, ErrNoWrite
	case p.policy.Killed:
		m.mu.Unlock()
		return nil, ErrKilled
	}
	return m.propose(ctx, p, inc, actor, "Blocked by hand from the incident by "+actor+".", true)
}

// propose records one mitigation for the incident's source and applies it when apply is set.
// Called with m.mu held; it unlocks.
func (m *Manager) propose(ctx context.Context, p *project, inc model.Incident, actor, reason string, apply bool) (*model.Mitigation, error) {
	for _, x := range m.mits { // idempotent: one live mitigation per source per project
		if x.ProjectID == inc.ProjectID && x.Source == inc.Source &&
			(x.Status == model.MitProposed || x.Status == model.MitApproved || x.Status == model.MitApplied) {
			id, pending := x.ID, x.Status == model.MitProposed
			m.mu.Unlock()
			if pending && actor != "engine" { // a person blocking what is waiting for approval approves it
				mit, _ := m.Get(id)
				return &mit, m.Approve(ctx, id, actor)
			}
			return nil, nil
		}
	}
	now := m.Now()
	if actor == "engine" { // a person's unblock or reject stands: the engine does not re-block that source for a day
		for _, x := range m.mits {
			if x.ProjectID == inc.ProjectID && x.Source == inc.Source && now.Sub(x.CreatedAt) < PersonOverride &&
				(x.Status == model.MitRolledBack || x.Status == model.MitRejected) {
				m.mu.Unlock()
				return nil, nil
			}
		}
	}
	mit := &model.Mitigation{
		ID: "mit_" + randID(), TenantID: inc.TenantID, ProjectID: inc.ProjectID, IncidentID: inc.ID, Source: inc.Source,
		Action: "deny", Mechanism: "ip_list_rule", Status: model.MitProposed, Reason: reason,
		CreatedAt: now, ExpiresAt: now.Add(p.policy.TTL), Actor: actor,
	}
	if err := validSource(inc.Source); err != nil {
		mit.Status, mit.Reason = model.MitSuppressed, "Refused: "+err.Error()
	} else if m.allowedLocked(p, inc.Source) {
		mit.Status, mit.Reason = model.MitSuppressed, "Refused: source is allowlisted"
	} else if name, ok := m.crawler(inc.Source); ok {
		mit.Status, mit.Reason = model.MitSuppressed, "Refused: verified crawler ("+name+")"
	}
	m.mits[mit.ID] = mit
	m.mu.Unlock()
	m.changed(*mit)
	m.log(mit.TenantID, mit.ProjectID, actor, "mitigation."+string(mit.Status), map[string]string{"id": mit.ID, "incident": inc.ID, "reason": mit.Reason})
	if mit.Status == model.MitSuppressed && actor != "engine" {
		return mit, errors.New(mit.Reason)
	}
	if mit.Status == model.MitProposed && apply {
		by := actor
		if actor == "engine" {
			by = "engine:auto"
		}
		return mit, m.Approve(ctx, mit.ID, by)
	}
	return mit, nil
}

// allowedLocked: a /64 source is allowed when any allowlisted address falls inside it.
func (m *Manager) allowedLocked(p *project, ip string) bool {
	src, ok := model.SourcePrefix(ip)
	if !ok {
		return false
	}
	for _, pr := range p.policy.Allowlist {
		if pr.Overlaps(src) {
			return true
		}
	}
	return false
}

// Approve applies a proposed mitigation through the provider, subject to guards.
func (m *Manager) Approve(ctx context.Context, id, actor string) error {
	m.mu.Lock()
	mit := m.mits[id]
	if mit == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	p := m.projects[mit.ProjectID]
	switch {
	case mit.Status != model.MitProposed:
		m.mu.Unlock()
		return fmt.Errorf("mitigation is %s, not proposed", mit.Status)
	case !p.canWrite:
		m.mu.Unlock()
		return ErrNoWrite
	case p.policy.Killed:
		m.mu.Unlock()
		return ErrKilled
	}
	now := m.Now()
	var recent []time.Time
	for _, t := range p.recent {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	p.recent = recent
	if len(recent) >= p.policy.MaxPerHour {
		mit.Status, mit.Reason = model.MitSuppressed, fmt.Sprintf("Circuit breaker: %d mitigations in the last hour (limit %d). Review required.", len(recent), p.policy.MaxPerHour)
		snap := *mit
		m.mu.Unlock()
		m.changed(snap)
		m.log(snap.TenantID, snap.ProjectID, actor, "mitigation.circuit_breaker", map[string]string{"id": id})
		return errors.New(snap.Reason)
	}
	if m.activeCountLocked(mit.ProjectID) >= p.policy.MaxIPs {
		m.mu.Unlock()
		return ErrCapacity
	}
	mit.Status, mit.Actor = model.MitApproved, actor
	m.mu.Unlock()

	if err := m.Sync(ctx, mit.ProjectID); err != nil {
		m.mu.Lock()
		mit.Status, mit.Reason = model.MitProposed, "Apply failed, still proposed: "+err.Error()
		snap := *mit
		m.mu.Unlock()
		m.changed(snap)
		m.log(snap.TenantID, snap.ProjectID, actor, "mitigation.apply_failed", map[string]string{"id": id, "error": err.Error()})
		return err
	}
	m.mu.Lock()
	t := m.Now()
	mit.Status, mit.AppliedAt = model.MitApplied, &t
	p.recent = append(p.recent, t)
	snap := *mit
	m.mu.Unlock()
	m.changed(snap)
	m.log(snap.TenantID, snap.ProjectID, actor, "mitigation.applied", map[string]string{"id": id, "source": snap.Source, "expires": snap.ExpiresAt.Format(time.RFC3339)})
	if m.OnApplied != nil {
		m.OnApplied(snap)
	}
	return nil
}

func (m *Manager) Reject(id, actor string) error {
	return m.transition(id, actor, model.MitRejected, false, "mitigation.rejected")
}

// Rollback removes an applied mitigation from the provider immediately.
func (m *Manager) Rollback(ctx context.Context, id, actor string) error {
	if err := m.transition(id, actor, model.MitRolledBack, true, "mitigation.rolled_back"); err != nil {
		return err
	}
	m.mu.Lock()
	pid := m.mits[id].ProjectID
	m.mu.Unlock()
	return m.Sync(ctx, pid)
}

func (m *Manager) transition(id, actor string, to model.MitigationStatus, needApplied bool, action string) error {
	m.mu.Lock()
	mit := m.mits[id]
	if mit == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	if needApplied && mit.Status != model.MitApplied && mit.Status != model.MitApproved {
		m.mu.Unlock()
		return fmt.Errorf("mitigation is %s", mit.Status)
	}
	if !needApplied && mit.Status != model.MitProposed {
		m.mu.Unlock()
		return fmt.Errorf("mitigation is %s", mit.Status)
	}
	mit.Status, mit.Actor = to, actor
	snap := *mit
	m.mu.Unlock()
	m.changed(snap)
	m.log(snap.TenantID, snap.ProjectID, actor, action, map[string]string{"id": id})
	return nil
}

// Reconcile expires mitigations and re-syncs every write-enabled project.
func (m *Manager) Reconcile(ctx context.Context) []error {
	now := m.Now()
	m.mu.Lock()
	var expired []model.Mitigation
	for _, x := range m.mits {
		if (x.Status == model.MitApplied || x.Status == model.MitApproved) && now.After(x.ExpiresAt) {
			x.Status = model.MitExpired
			expired = append(expired, *x)
		}
	}
	var ids []string
	for id, p := range m.projects {
		if p.canWrite {
			ids = append(ids, id)
		}
	}
	m.mu.Unlock()
	for _, x := range expired {
		m.changed(x)
		m.log(x.TenantID, x.ProjectID, "engine", "mitigation.expired", map[string]string{"id": x.ID})
	}
	var errs []error
	for _, id := range ids {
		if err := m.Sync(ctx, id); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", id, err))
		}
	}
	return errs
}

// KillSwitch disables Veyl enforcement for a project in a single provider call.
func (m *Manager) KillSwitch(ctx context.Context, projectID, actor string) error {
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	p.policy.Killed, p.policy.Mode = true, model.ModeShadow
	tenant := p.tenant
	m.mu.Unlock()
	m.log(tenant, projectID, actor, "killswitch.engaged", nil)
	if !p.canWrite {
		return nil
	}
	gerr := m.disableGuards(ctx, projectID, actor)
	if err := m.Sync(ctx, projectID); err != nil {
		return err
	}
	return gerr
}

func (m *Manager) Release(projectID, actor string) error {
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	p.policy.Killed = false
	tenant := p.tenant
	m.mu.Unlock()
	m.log(tenant, projectID, actor, "killswitch.released", map[string]string{"mode": "shadow"})
	return nil
}

func (m *Manager) activeCountLocked(projectID string) int {
	n := 0
	for _, x := range m.mits {
		if x.ProjectID == projectID && (x.Status == model.MitApplied || x.Status == model.MitApproved) {
			n++
		}
	}
	return n
}

// Sync makes the provider's veyl:enforce rule match the desired state. Idempotent.
func (m *Manager) Sync(ctx context.Context, projectID string) error {
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	if !p.canWrite {
		m.mu.Unlock()
		return nil
	}
	var ips []string
	now := m.Now()
	for _, x := range m.mits {
		if x.ProjectID == projectID && (x.Status == model.MitApplied || x.Status == model.MitApproved) && now.Before(x.ExpiresAt) {
			ips = append(ips, x.Source)
		}
	}
	killed, limit, fw, pid, tenant, blocks := p.policy.Killed, p.policy.RuleLimit, p.fw, p.providerID, p.tenant, p.policy.IPBlocks
	sort.Strings(ips)
	key := fmt.Sprint(killed, ips)
	if key == p.syncedKey && now.Sub(p.syncedAt) < DriftCheckEvery {
		m.mu.Unlock()
		return nil // unchanged and recently verified: no API call
	}
	m.mu.Unlock()
	sync := m.syncRemote
	if blocks > 0 {
		limit, sync = blocks, m.syncIPBlocks
	}
	if err := sync(ctx, fw, pid, tenant, projectID, ips, killed, limit, now); err != nil {
		return err
	}
	m.mu.Lock()
	p.syncedKey, p.syncedAt = key, now
	m.mu.Unlock()
	return nil
}

func (m *Manager) syncRemote(ctx context.Context, fw Firewall, pid, tenant, projectID string, ips []string, killed bool, limit int, now time.Time) error {
	cfg, err := fw.GetConfig(ctx, pid)
	if err != nil {
		return err
	}
	var cur *vercel.Rule
	for i := range cfg.Rules {
		if cfg.Rules[i].Name == sensor.EnforceName {
			cur = &cfg.Rules[i]
		}
	}
	if len(ips) == 0 {
		if cur == nil {
			return nil
		}
		m.log(tenant, projectID, "engine", "rule.removed", map[string]string{"rule": sensor.EnforceName})
		return fw.Patch(ctx, pid, vercel.PatchOp{Action: "rules.remove", ID: cur.ID, Value: nil})
	}
	want := CompileEnforce(ips, !killed, now)
	if cur != nil && sameRule(*cur, want) {
		return nil
	}
	if cur == nil {
		if len(cfg.Rules) >= limit {
			return ErrCapacity
		}
		m.log(tenant, projectID, "engine", "rule.inserted", map[string]string{"rule": sensor.EnforceName, "ips": fmt.Sprint(len(ips))})
		return fw.Patch(ctx, pid, vercel.PatchOp{Action: "rules.insert", ID: nil, Value: want})
	}
	m.log(tenant, projectID, "engine", "rule.updated", map[string]string{"rule": sensor.EnforceName, "ips": fmt.Sprint(len(ips)), "active": fmt.Sprint(!killed)})
	return fw.Patch(ctx, pid, vercel.PatchOp{Action: "rules.update", ID: cur.ID, Value: want})
}

// syncIPBlocks mirrors the desired IPs as project IP blocks (all domains). IP blocks cannot be
// disabled, so the kill switch removes Veyl's entries; customer entries are never touched.
func (m *Manager) syncIPBlocks(ctx context.Context, fw Firewall, pid, tenant, projectID string, ips []string, killed bool, limit int, now time.Time) error {
	cfg, err := fw.GetConfig(ctx, pid)
	if err != nil {
		return err
	}
	if killed {
		ips = nil
	}
	want := map[string]bool{}
	for _, ip := range ips {
		want[ip] = true
	}
	used := 0
	for _, b := range cfg.IPs {
		ip := strings.TrimSuffix(strings.TrimSuffix(b.IP, "/32"), "/128")
		switch {
		case !sensor.IsVeylIPBlock(b):
			used++
		case want[ip]:
			delete(want, ip)
			used++
		default:
			if err := fw.Patch(ctx, pid, vercel.PatchOp{Action: "ip.remove", ID: b.ID, Value: nil}); err != nil {
				return err
			}
			m.log(tenant, projectID, "engine", "ip_block.removed", map[string]string{"ip": ip})
		}
	}
	for _, ip := range ips { // sorted by the caller: deterministic when capacity runs out
		if !want[ip] {
			continue
		}
		if used >= limit {
			return ErrCapacity
		}
		v := vercel.IPRule{Hostname: "*", IP: ip, Action: "deny", Notes: sensor.EnforceName + " temporary, added " + now.UTC().Format(time.RFC3339)}
		if err := fw.Patch(ctx, pid, vercel.PatchOp{Action: "ip.insert", ID: nil, Value: v}); err != nil {
			return err
		}
		used++
		m.log(tenant, projectID, "engine", "ip_block.inserted", map[string]string{"ip": ip})
	}
	return nil
}

// CompileEnforce packs up to 25x75 IPs into one deny rule (OR of ip_address "is any of" groups).
func CompileEnforce(ips []string, active bool, now time.Time) vercel.Rule {
	var groups []vercel.ConditionGroup
	for i := 0; i < len(ips) && len(groups) < 25; i += 75 {
		j := min(i+75, len(ips))
		groups = append(groups, vercel.ConditionGroup{Conditions: []vercel.Condition{{Type: "ip_address", Op: "inc", Value: append([]string(nil), ips[i:j]...)}}})
	}
	return vercel.Rule{
		Name:           sensor.EnforceName,
		Description:    fmt.Sprintf("Managed by Veyl. %d sources, temporary. Last sync %s. Disable this rule to stop all Veyl blocking.", len(ips), now.UTC().Format(time.RFC3339)),
		Active:         active,
		ConditionGroup: groups,
		Action:         vercel.RuleAction{Mitigate: &vercel.Mitigate{Action: "deny"}},
	}
}

// sameRule compares what matters for enforcement; the description timestamp is ignored.
func sameRule(a, b vercel.Rule) bool {
	norm := func(r vercel.Rule) []string {
		var out []string
		for _, g := range r.ConditionGroup {
			for _, c := range g.Conditions {
				switch v := c.Value.(type) {
				case []string:
					out = append(out, v...)
				case []any:
					for _, x := range v {
						out = append(out, fmt.Sprint(x))
					}
				default:
					out = append(out, fmt.Sprint(v))
				}
			}
		}
		sort.Strings(out)
		return out
	}
	act := func(r vercel.Rule) string {
		if r.Action.Mitigate == nil {
			return ""
		}
		return r.Action.Mitigate.Action
	}
	return a.Active == b.Active && act(a) == act(b) && reflect.DeepEqual(norm(a), norm(b))
}

func (m *Manager) List(tenant, projectID string) []model.Mitigation {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []model.Mitigation
	for _, x := range m.mits {
		if x.TenantID == tenant && (projectID == "" || x.ProjectID == projectID) {
			out = append(out, *x)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out
}

func (m *Manager) Get(id string) (model.Mitigation, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	x := m.mits[id]
	if x == nil {
		return model.Mitigation{}, false
	}
	return *x, true
}

// Restore loads persisted mitigations at startup.
func (m *Manager) Restore(ms []model.Mitigation) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range ms {
		x := ms[i]
		m.mits[x.ID] = &x
	}
}

func (m *Manager) changed(x model.Mitigation) {
	if m.OnChange != nil {
		m.OnChange(x)
	}
}

func (m *Manager) log(tenant, project, actor, action string, d map[string]string) {
	if m.audit != nil {
		_, _ = m.audit.Append(tenant, project, actor, action, d)
	}
}

func randID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
