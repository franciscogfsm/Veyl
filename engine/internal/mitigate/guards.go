package mitigate

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

// PromoteGuard turns a promotable sensor family into a native guard rule. It always
// requires an explicit human action (never automatic) and write authorization.
func (m *Manager) PromoteGuard(ctx context.Context, projectID, family, duration, actor string) (vercel.Rule, error) {
	f, ok := sensor.Get(family)
	if !ok || !f.Promotable || f.DrainOnly {
		return vercel.Rule{}, fmt.Errorf("family %q cannot be promoted to a guard", family)
	}
	if !slices.Contains(sensor.GuardDurations, duration) {
		return vercel.Rule{}, fmt.Errorf("duration must be one of %v", sensor.GuardDurations)
	}
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil {
		m.mu.Unlock()
		return vercel.Rule{}, ErrNotFound
	}
	if !p.canWrite {
		m.mu.Unlock()
		return vercel.Rule{}, ErrNoWrite
	}
	if p.policy.Killed {
		m.mu.Unlock()
		return vercel.Rule{}, ErrKilled
	}
	fw, pid, tenant, limit, allow := p.fw, p.providerID, p.tenant, p.policy.RuleLimit, m.guardExclude(p, duration)
	m.mu.Unlock()
	cfg, err := fw.GetConfig(ctx, pid)
	if err != nil {
		return vercel.Rule{}, err
	}
	want := sensor.GuardRule(f, duration, true, allow)
	for _, r := range cfg.Rules {
		if r.Name == want.Name {
			if err := fw.Patch(ctx, pid, vercel.PatchOp{Action: "rules.update", ID: r.ID, Value: want}); err != nil {
				return vercel.Rule{}, err
			}
			m.log(tenant, projectID, actor, "guard.updated", map[string]string{"family": family, "duration": duration})
			return want, nil
		}
	}
	if len(cfg.Rules) >= limit {
		return vercel.Rule{}, ErrCapacity
	}
	if err := fw.Patch(ctx, pid, vercel.PatchOp{Action: "rules.insert", ID: nil, Value: want}); err != nil {
		return vercel.Rule{}, err
	}
	m.log(tenant, projectID, actor, "guard.promoted", map[string]string{"family": family, "duration": duration})
	return want, nil
}

// DemoteGuard removes a guard rule; the family's log-only sensor keeps observing.
func (m *Manager) DemoteGuard(ctx context.Context, projectID, family, actor string) error {
	return m.forRules(ctx, projectID, actor, "guard.demoted", func(r vercel.Rule) *vercel.PatchOp {
		if r.Name != sensor.GuardPrefix+family {
			return nil
		}
		return &vercel.PatchOp{Action: "rules.remove", ID: r.ID, Value: nil}
	})
}

func (m *Manager) disableGuards(ctx context.Context, projectID, actor string) error {
	return m.forRules(ctx, projectID, actor, "guard.disabled", func(r vercel.Rule) *vercel.PatchOp {
		if !strings.HasPrefix(r.Name, sensor.GuardPrefix) || !r.Active {
			return nil
		}
		r.Active = false
		return &vercel.PatchOp{Action: "rules.update", ID: r.ID, Value: r}
	})
}

func (m *Manager) forRules(ctx context.Context, projectID, actor, action string, op func(vercel.Rule) *vercel.PatchOp) error {
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil {
		m.mu.Unlock()
		return ErrNotFound
	}
	if !p.canWrite {
		m.mu.Unlock()
		return ErrNoWrite
	}
	fw, pid, tenant := p.fw, p.providerID, p.tenant
	m.mu.Unlock()
	cfg, err := fw.GetConfig(ctx, pid)
	if err != nil {
		return err
	}
	for _, r := range cfg.Rules {
		if o := op(r); o != nil {
			if err := fw.Patch(ctx, pid, *o); err != nil {
				return err
			}
			m.log(tenant, projectID, actor, action, map[string]string{"rule": r.Name})
		}
	}
	return nil
}

// resyncGuardAllowlist rewrites every guard so it excludes the current allowlist.
func (m *Manager) resyncGuardAllowlist(ctx context.Context, projectID, actor string) error {
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil || !p.canWrite {
		m.mu.Unlock()
		return nil
	}
	reqOnly, persistent := m.guardExclude(p, sensor.GuardRequestOnly), m.guardExclude(p, "1h")
	m.mu.Unlock()
	return m.forRules(ctx, projectID, actor, "guard.allowlist_synced", func(r vercel.Rule) *vercel.PatchOp {
		fam, ok := strings.CutPrefix(r.Name, sensor.GuardPrefix)
		f, known := sensor.Get(fam)
		if !ok || !known || r.Action.Mitigate == nil {
			return nil
		}
		allow := reqOnly
		if guardDuration(r) != sensor.GuardRequestOnly {
			allow = persistent
		}
		want := sensor.GuardRule(f, guardDuration(r), r.Active, allow)
		return &vercel.PatchOp{Action: "rules.update", ID: r.ID, Value: want}
	})
}

func guardDuration(r vercel.Rule) string {
	if d := r.Action.Mitigate.ActionDuration; d != nil {
		return *d
	}
	return sensor.GuardRequestOnly
}

// ResyncGuards rewrites guard exclusions (after the verified-crawler ranges change).
func (m *Manager) ResyncGuards(ctx context.Context, projectID string) error {
	return m.resyncGuardAllowlist(ctx, projectID, "engine")
}

// guardExclude is the project allowlist, plus verified crawler ranges for persistent guards. Caller holds m.mu.
func (m *Manager) guardExclude(p *project, duration string) []string {
	out := prefixStrings(p.policy.Allowlist)
	// A request-only guard denies that one request and never bans the source, so a crawler on a probe
	// path only loses a 404 it had no use for. Copying ~3,000 crawler ranges into every condition group
	// also overflows Vercel's 400 KB firewall config limit, so only persistent guards carry them.
	if duration != sensor.GuardRequestOnly && m.CrawlerRanges != nil {
		out = append(out, m.CrawlerRanges()...)
	}
	return out
}

func (m *Manager) crawler(ip string) (string, bool) {
	if m.IsCrawler == nil {
		return "", false
	}
	return m.IsCrawler(ip)
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		if p.IsSingleIP() {
			out = append(out, p.Addr().String())
		} else {
			out = append(out, p.String())
		}
	}
	return out
}

// Guards lists guard families and their persistent-action duration from a config.
func Guards(cfg *vercel.Config) map[string]string {
	out := map[string]string{}
	for _, r := range cfg.Rules {
		f, ok := strings.CutPrefix(r.Name, sensor.GuardPrefix)
		if !ok || r.Action.Mitigate == nil {
			continue
		}
		out[f] = guardDuration(r)
		if !r.Active {
			out[f] += " (disabled)"
		}
	}
	return out
}
