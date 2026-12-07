package mitigate

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

// SensorResult reports what InstallSensors changed. Customer rules are never touched.
type SensorResult struct {
	Plan     sensor.Plan `json:"plan"`
	Inserted []string    `json:"inserted"`
	Updated  []string    `json:"updated"`
	Removed  []string    `json:"removed"`
	Skipped  []string    `json:"skipped,omitempty"` // refused by Vercel: plan-gated (402) or rejected (400)
}

// InstallSensors reconciles veyl:sensor:* log rules with the capacity-aware plan.
func (m *Manager) InstallSensors(ctx context.Context, projectID, actor string, families []string) (SensorResult, error) {
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil {
		m.mu.Unlock()
		return SensorResult{}, ErrNotFound
	}
	if !p.canWrite {
		m.mu.Unlock()
		return SensorResult{}, ErrNoWrite
	}
	fw, pid, tenant, limit, reserve := p.fw, p.providerID, p.tenant, p.policy.RuleLimit, p.policy.IPBlocks == 0
	m.mu.Unlock()

	cfg, err := fw.GetConfig(ctx, pid)
	if err != nil {
		return SensorResult{}, err
	}
	existing := map[string]vercel.Rule{}
	other := 0
	for _, r := range cfg.Rules {
		if strings.HasPrefix(r.Name, sensor.Prefix) {
			existing[r.Name] = r
		} else if r.Name != sensor.EnforceName {
			other++
		}
	}
	plan := sensor.Compile(limit, other, reserve, families)
	plan.AddTrap(projectID)
	res := SensorResult{Plan: plan}
	want := map[string]bool{}
	for _, cr := range plan.Rules {
		want[cr.Rule.Name] = true
		op := vercel.PatchOp{Action: "rules.insert", ID: nil, Value: cr.Rule}
		cur, exists := existing[cr.Rule.Name]
		if exists {
			if sameRule(cur, cr.Rule) {
				continue
			}
			op = vercel.PatchOp{Action: "rules.update", ID: cur.ID, Value: cr.Rule}
		}
		if err := fw.Patch(ctx, pid, op); err != nil {
			// Some condition types are reserved for paid tiers (402); one rejected rule (400) must not cost the others.
			if vercel.IsStatus(err, 402) || vercel.IsStatus(err, 400) {
				res.Skipped = append(res.Skipped, cr.Rule.Name)
				continue
			}
			return res, fmt.Errorf("%s: %w", cr.Rule.Name, err)
		}
		if exists {
			res.Updated = append(res.Updated, cr.Rule.Name)
		} else {
			res.Inserted = append(res.Inserted, cr.Rule.Name)
		}
	}
	if len(res.Skipped) > 0 {
		res.Plan.Warnings = append(res.Plan.Warnings, "refused by Vercel (plan or rule format): "+strings.Join(res.Skipped, ", "))
		if len(res.Inserted)+len(res.Updated) == 0 && len(existing) == 0 {
			return res, errors.New("Vercel refused every sensor rule; Veyl keeps running on firewall events only")
		}
	}
	for name, r := range existing {
		if !want[name] {
			if err := fw.Patch(ctx, pid, vercel.PatchOp{Action: "rules.remove", ID: r.ID, Value: nil}); err != nil {
				return res, err
			}
			res.Removed = append(res.Removed, name)
		}
	}
	m.log(tenant, projectID, actor, "sensors.reconciled", map[string]string{
		"inserted": strings.Join(res.Inserted, ","), "updated": strings.Join(res.Updated, ","), "removed": strings.Join(res.Removed, ","),
		"warnings": strings.Join(plan.Warnings, "; "),
	})
	return res, nil
}

// Uninstall removes every Veyl-owned rule (sensors and enforcement). Used on disconnect.
func (m *Manager) Uninstall(ctx context.Context, projectID, actor string) ([]string, error) {
	m.mu.Lock()
	p := m.projects[projectID]
	if p == nil {
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	if !p.canWrite {
		m.mu.Unlock()
		return nil, ErrNoWrite
	}
	fw, pid, tenant := p.fw, p.providerID, p.tenant
	m.mu.Unlock()
	cfg, err := fw.GetConfig(ctx, pid)
	if err != nil {
		return nil, err
	}
	var removed []string
	for _, r := range cfg.Rules {
		if sensor.IsVeylRule(r.Name) {
			if err := fw.Patch(ctx, pid, vercel.PatchOp{Action: "rules.remove", ID: r.ID, Value: nil}); err != nil {
				return removed, err
			}
			removed = append(removed, r.Name)
		}
	}
	for _, b := range cfg.IPs {
		if sensor.IsVeylIPBlock(b) {
			if err := fw.Patch(ctx, pid, vercel.PatchOp{Action: "ip.remove", ID: b.ID, Value: nil}); err != nil {
				return removed, err
			}
			removed = append(removed, "ip:"+b.IP)
		}
	}
	m.log(tenant, projectID, actor, "veyl.uninstalled", map[string]string{"removed": strings.Join(removed, ",")})
	return removed, nil
}

// Unregister forgets a project (after disconnect).
func (m *Manager) Unregister(projectID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.projects, projectID)
	for id, x := range m.mits {
		if x.ProjectID == projectID {
			delete(m.mits, id)
		}
	}
}
