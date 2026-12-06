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
	if !ok || !f.Promotable {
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
	fw, pid, tenant, limit, allow := p.fw, p.providerID, p.tenant, p.policy.RuleLimit, prefixStrings(p.policy.Allowlist)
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
	allow := prefixStrings(p.policy.Allowlist)
	m.mu.Unlock()
	return m.forRules(ctx, projectID, actor, "guard.allowlist_synced", func(r vercel.Rule) *vercel.PatchOp {
		fam, ok := strings.CutPrefix(r.Name, sensor.GuardPrefix)
		f, known := sensor.Get(fam)
		if !ok || !known || r.Action.Mitigate == nil || r.Action.Mitigate.ActionDuration == nil {
			return nil
		}
		want := sensor.GuardRule(f, *r.Action.Mitigate.ActionDuration, r.Active, allow)
		return &vercel.PatchOp{Action: "rules.update", ID: r.ID, Value: want}
	})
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
		if !ok || r.Action.Mitigate == nil || r.Action.Mitigate.ActionDuration == nil {
			continue
		}
		out[f] = *r.Action.Mitigate.ActionDuration
		if !r.Active {
			out[f] += " (disabled)"
		}
	}
	return out
}
