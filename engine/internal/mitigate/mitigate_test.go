package mitigate

import (
	"context"
	"fmt"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/audit"
	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

type fakeFW struct {
	cfg     vercel.Config
	patches []vercel.PatchOp
	next    int
	fail    bool
	refuse  func(vercel.Rule) bool // plan-gated rules: answer 402 like Vercel
}

func (f *fakeFW) GetConfig(context.Context, string) (*vercel.Config, error) {
	c := f.cfg
	c.Rules = append([]vercel.Rule(nil), f.cfg.Rules...)
	c.IPs = append([]vercel.IPRule(nil), f.cfg.IPs...)
	return &c, nil
}

func (f *fakeFW) Patch(_ context.Context, _ string, op vercel.PatchOp) error {
	if f.fail {
		return &vercel.APIError{Status: 503}
	}
	f.patches = append(f.patches, op)
	switch op.Action {
	case "rules.insert":
		r := op.Value.(vercel.Rule)
		if f.refuse != nil && f.refuse(r) {
			return &vercel.APIError{Status: 402, Code: "payment_required"}
		}
		f.next++
		r.ID = "veyl_" + string(rune('a'+f.next))
		f.cfg.Rules = append(f.cfg.Rules, r)
	case "rules.update":
		for i := range f.cfg.Rules {
			if f.cfg.Rules[i].ID == op.ID {
				r := op.Value.(vercel.Rule)
				r.ID = f.cfg.Rules[i].ID
				f.cfg.Rules[i] = r
			}
		}
	case "ip.insert":
		b := op.Value.(vercel.IPRule)
		f.next++
		b.ID = fmt.Sprintf("ip_%d", f.next)
		f.cfg.IPs = append(f.cfg.IPs, b)
	case "ip.remove":
		for i := range f.cfg.IPs {
			if f.cfg.IPs[i].ID == op.ID {
				f.cfg.IPs = append(f.cfg.IPs[:i], f.cfg.IPs[i+1:]...)
				break
			}
		}
	case "rules.remove":
		for i := range f.cfg.Rules {
			if f.cfg.Rules[i].ID == op.ID {
				f.cfg.Rules = append(f.cfg.Rules[:i], f.cfg.Rules[i+1:]...)
				break
			}
		}
	}
	return nil
}

var customer = vercel.Rule{ID: "cust_1", Name: "Block bad bots", Active: true, Action: vercel.RuleAction{Mitigate: &vercel.Mitigate{Action: "deny"}}}

func setup(t *testing.T, mode model.Mode, write bool) (*Manager, *fakeFW, *time.Time) {
	t.Helper()
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	fw := &fakeFW{cfg: vercel.Config{Rules: []vercel.Rule{customer}}}
	m := New(audit.New(1000, nil))
	m.Now = func() time.Time { return now }
	pol := DefaultPolicy()
	pol.Allowlist = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	m.Register("p1", "t1", "prj_1", fw, write, pol)
	if mode != model.ModeShadow {
		if err := m.SetMode("p1", mode, "test"); err != nil {
			t.Fatal(err)
		}
	}
	return m, fw, &now
}

func inc(src string) model.Incident {
	return model.Incident{ID: "inc_" + src, TenantID: "t1", ProjectID: "p1", Source: src, Confidence: model.ConfHigh, Recommend: true}
}

func TestShadowNeverWrites(t *testing.T) {
	m, fw, _ := setup(t, model.ModeShadow, true)
	for _, ip := range []string{"203.0.113.5", "203.0.113.6"} {
		if mit, _ := m.Consider(context.Background(), inc(ip)); mit != nil {
			t.Fatalf("shadow created a mitigation")
		}
	}
	m.Reconcile(context.Background())
	if len(fw.patches) != 0 {
		t.Fatalf("shadow mode wrote to the firewall: %v", fw.patches)
	}
}

func TestReadOnlyCannotLeaveShadow(t *testing.T) {
	m, _, _ := setup(t, model.ModeShadow, false)
	if err := m.SetMode("p1", model.ModeEnforce, "x"); err != ErrNoWrite {
		t.Fatalf("want ErrNoWrite, got %v", err)
	}
}

func TestEnforceCompilesOneRuleAndPreservesCustomerRules(t *testing.T) {
	m, fw, _ := setup(t, model.ModeEnforce, true)
	for _, ip := range []string{"203.0.113.5", "203.0.113.6", "2001:db8::1"} {
		if _, err := m.Consider(context.Background(), inc(ip)); err != nil {
			t.Fatal(err)
		}
	}
	veyl := 0
	for _, r := range fw.cfg.Rules {
		if r.Name == "veyl:enforce" {
			veyl++
			if !r.Active || r.Action.Mitigate.Action != "deny" {
				t.Fatalf("bad enforce rule %+v", r)
			}
		}
	}
	if veyl != 1 || len(fw.cfg.Rules) != 2 || fw.cfg.Rules[0].ID != "cust_1" || fw.cfg.Rules[0].Name != "Block bad bots" {
		t.Fatalf("expected customer rule untouched + one veyl rule, got %+v", fw.cfg.Rules)
	}
	for _, p := range fw.patches {
		if p.ID == "cust_1" {
			t.Fatal("patched a customer rule")
		}
	}
	// 2001:db8::/32 is documentation space but not private: accepted. Idempotent re-sync:
	n := len(fw.patches)
	_ = m.Sync(context.Background(), "p1")
	if len(fw.patches) != n {
		t.Fatal("sync was not idempotent")
	}
}

func TestGuardsRefuseAllowlistedAndPrivate(t *testing.T) {
	m, fw, _ := setup(t, model.ModeEnforce, true)
	for _, ip := range []string{"198.51.100.9", "10.0.0.1", "127.0.0.1", "not-an-ip", "203.0.113.0/24"} {
		mit, _ := m.Consider(context.Background(), inc(ip))
		if mit == nil || mit.Status != model.MitSuppressed {
			t.Fatalf("%s: expected suppressed, got %+v", ip, mit)
		}
	}
	if len(fw.patches) != 0 {
		t.Fatal("guarded sources reached the firewall")
	}
}

// An IPv6 source is its /64 (model.SourceKey). It can be blocked as a /64, never wider, and an
// allowlisted address inside it protects the whole prefix.
func TestIPv6PrefixSources(t *testing.T) {
	for src, ok := range map[string]bool{"2a01:4f8:c17:9a3e::/64": true, "2a01:4f8:c17::/48": false, "2001:db8::/32": false, "fe80::/64": false, "203.0.113.0/24": false} {
		if got := validSource(src) == nil; got != ok {
			t.Errorf("validSource(%s) = %v, want %v", src, got, ok)
		}
	}
	m, _, _ := setup(t, model.ModeEnforce, true)
	m.projects["p1"].policy.Allowlist = append(m.projects["p1"].policy.Allowlist, netip.MustParsePrefix("2a01:4f8:c17:9a3e::5/128"))
	if !m.Allowed("p1", "2a01:4f8:c17:9a3e::/64") || m.Allowed("p1", "2a01:4f8:c17:9a3f::/64") {
		t.Error("an allowlisted address must protect its /64, and only that one")
	}
}

func TestCircuitBreaker(t *testing.T) {
	m, _, _ := setup(t, model.ModeEnforce, true)
	m.projects["p1"].policy.MaxPerHour = 3
	applied := 0
	for i := 0; i < 6; i++ {
		ip := netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)}).String()
		mit, _ := m.Consider(context.Background(), inc(ip))
		if got, _ := m.Get(mit.ID); got.Status == model.MitApplied {
			applied++
		}
	}
	if applied != 3 {
		t.Fatalf("breaker allowed %d, want 3", applied)
	}
}

func TestApprovalExpiryRollbackKill(t *testing.T) {
	ctx := context.Background()
	m, fw, now := setup(t, model.ModeApproval, true)
	mit, _ := m.Consider(ctx, inc("203.0.113.7"))
	if mit.Status != model.MitProposed || len(fw.patches) != 0 {
		t.Fatal("approval mode must only propose")
	}
	if err := m.Approve(ctx, mit.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.Get(mit.ID); got.Status != model.MitApplied {
		t.Fatalf("not applied: %s", got.Status)
	}
	// Kill switch: rule stays but is disabled in one call; mode drops to shadow.
	if err := m.KillSwitch(ctx, "p1", "alice"); err != nil {
		t.Fatal(err)
	}
	for _, r := range fw.cfg.Rules {
		if r.Name == "veyl:enforce" && r.Active {
			t.Fatal("kill switch left the rule active")
		}
	}
	if p, _ := m.Policy("p1"); p.Mode != model.ModeShadow {
		t.Fatal("kill switch must drop to shadow")
	}
	// Expiry removes the rule entirely.
	*now = now.Add(2 * time.Hour)
	m.Reconcile(ctx)
	for _, r := range fw.cfg.Rules {
		if strings.HasPrefix(r.Name, "veyl:") {
			t.Fatal("expired mitigation still present")
		}
	}
	if len(fw.cfg.Rules) != 1 {
		t.Fatal("customer rule lost")
	}
}

func TestApplyFailureKeepsProposal(t *testing.T) {
	ctx := context.Background()
	m, fw, _ := setup(t, model.ModeApproval, true)
	mit, _ := m.Consider(ctx, inc("203.0.113.8"))
	fw.fail = true
	if err := m.Approve(ctx, mit.ID, "alice"); err == nil {
		t.Fatal("expected failure")
	}
	if got, _ := m.Get(mit.ID); got.Status != model.MitProposed {
		t.Fatalf("failed apply must stay proposed, got %s", got.Status)
	}
}

func TestSensorsCapacityAndUninstall(t *testing.T) {
	ctx := context.Background()
	m, fw, _ := setup(t, model.ModeShadow, true)
	m.projects["p1"].policy.RuleLimit = 4 // 1 customer + 1 reserved => 2 sensor slots
	res, err := m.InstallSensors(ctx, "p1", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Inserted) != 2 || len(res.Plan.Merged) == 0 {
		t.Fatalf("expected 2 rules incl. a merged one, got %+v", res)
	}
	for _, r := range fw.cfg.Rules {
		if strings.HasPrefix(r.Name, "veyl:sensor:") && r.Action.Mitigate.Action != "log" {
			t.Fatal("sensor rule must be log-only")
		}
		if len(r.ConditionGroup) > 25 {
			t.Fatal("rule exceeds 25 condition groups")
		}
	}
	again, _ := m.InstallSensors(ctx, "p1", "test", nil)
	if len(again.Inserted)+len(again.Updated)+len(again.Removed) != 0 {
		t.Fatal("sensor install not idempotent")
	}
	removed, _ := m.Uninstall(ctx, "p1", "test")
	if len(removed) != 2 || len(fw.cfg.Rules) != 1 || fw.cfg.Rules[0].ID != "cust_1" {
		t.Fatalf("uninstall must remove only veyl rules: %v %+v", removed, fw.cfg.Rules)
	}
}

func TestCompileEnforcePacksIPs(t *testing.T) {
	var ips []string
	for i := 0; i < 200; i++ {
		ips = append(ips, netip.AddrFrom4([4]byte{203, 0, byte(i / 250), byte(i % 250)}).String())
	}
	r := CompileEnforce(ips, true, time.Now())
	if len(r.ConditionGroup) != 3 {
		t.Fatalf("200 IPs should pack into 3 groups of <=75, got %d", len(r.ConditionGroup))
	}
}

func TestGuardPromoteKillDemote(t *testing.T) {
	ctx := context.Background()
	m, fw, _ := setup(t, model.ModeShadow, true)
	if _, err := m.PromoteGuard(ctx, "p1", "admin_probe", "1h", "alice"); err == nil {
		t.Fatal("non-promotable family accepted")
	}
	if _, err := m.PromoteGuard(ctx, "p1", "secrets", "3y", "alice"); err == nil {
		t.Fatal("unsupported duration accepted")
	}
	r, err := m.PromoteGuard(ctx, "p1", "secrets", "1h", "alice")
	if err != nil || r.Action.Mitigate.ActionDuration == nil || *r.Action.Mitigate.ActionDuration != "1h" {
		t.Fatalf("promote failed: %v", err)
	}
	if err := m.KillSwitch(ctx, "p1", "alice"); err != nil {
		t.Fatal(err)
	}
	for _, x := range fw.cfg.Rules {
		if x.Name == "veyl:guard:secrets" && x.Active {
			t.Fatal("kill switch must disable guards")
		}
	}
	if err := m.DemoteGuard(ctx, "p1", "secrets", "alice"); err != nil || len(fw.cfg.Rules) != 1 {
		t.Fatalf("demote failed: %v %+v", err, fw.cfg.Rules)
	}
}

func TestGuardExcludesAllowlist(t *testing.T) {
	m, _, _ := setup(t, model.ModeShadow, true)
	r, err := m.PromoteGuard(context.Background(), "p1", "secrets", "1h", "alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range r.ConditionGroup {
		last := g.Conditions[len(g.Conditions)-1]
		if last.Type != "ip_address" || !last.Neg || last.Op != "inc" {
			t.Fatalf("guard group lacks allowlist exclusion: %+v", g)
		}
	}
}

func TestGuardsSpareVerifiedCrawlers(t *testing.T) {
	m, _, _ := setup(t, model.ModeShadow, true)
	var many []string // more than one condition's worth of ranges (75 values per condition)
	for i := range 200 {
		many = append(many, fmt.Sprintf("2001:db8:%x::/48", i))
	}
	m.CrawlerRanges = func() []string { return many }
	m.IsCrawler = func(ip string) (string, bool) { return "Googlebot", ip == "203.0.113.5" }

	r, err := m.PromoteGuard(context.Background(), "p1", "secrets", sensor.GuardRequestOnly, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if r.Action.Mitigate.ActionDuration != nil {
		t.Fatal("request-only guard must not set a persistent action")
	}
	for _, g := range r.ConditionGroup {
		excluded := 0
		for _, c := range g.Conditions {
			if c.Type == "ip_address" && c.Neg {
				vals := c.Value.([]string)
				if len(vals) > 75 {
					t.Fatalf("condition exceeds 75 values: %d", len(vals))
				}
				excluded += len(vals)
			}
		}
		if excluded != 1 { // request-only: the allowlist entry only, no crawler ranges (config size)
			t.Fatalf("request-only guard excludes %d ranges, want 1", excluded)
		}
	}
	persistent, err := m.PromoteGuard(context.Background(), "p1", "source_disclosure", "1h", "alice")
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range persistent.ConditionGroup {
		excluded := 0
		for _, c := range g.Conditions {
			if c.Type == "ip_address" && c.Neg {
				excluded += len(c.Value.([]string))
			}
		}
		if excluded != 201 { // a source-blocking guard must spare every verified crawler range
			t.Fatalf("persistent guard excludes %d ranges, want 201", excluded)
		}
	}
	if Guards(&vercel.Config{Rules: []vercel.Rule{r}})["secrets"] != sensor.GuardRequestOnly {
		t.Fatal("request-only guard not recognised on read-back")
	}
	m.SetMode("p1", model.ModeEnforce, "alice")
	mit, _ := m.Consider(context.Background(), model.Incident{ID: "i", TenantID: "t1", ProjectID: "p1", Source: "203.0.113.5", Recommend: true, Confidence: model.ConfHigh})
	if mit == nil || mit.Status != model.MitSuppressed {
		t.Fatalf("verified crawler must never be mitigated: %+v", mit)
	}
}

// On a 3-rule plan every rule slot goes to sensors and enforcement uses project IP blocks.
func TestHobbyEnforcesWithIPBlocks(t *testing.T) {
	ctx := context.Background()
	custIP := vercel.IPRule{ID: "cust_ip", Hostname: "*", IP: "203.0.113.9", Notes: "customer block", Action: "deny"}
	fw := &fakeFW{cfg: vercel.Config{Rules: []vercel.Rule{customer}, IPs: []vercel.IPRule{custIP}}}
	m := New(audit.New(1000, nil))
	pol := DefaultPolicy()
	pol.RuleLimit, pol.Mode = 3, model.ModeEnforce
	m.Register("p1", "t1", "prj_1", fw, true, pol)
	if got, _ := m.Policy("p1"); got.IPBlocks != sensor.HobbyIPBlocks || got.MaxIPs != sensor.HobbyIPBlocks {
		t.Fatalf("policy %+v: want IP-block enforcement with 10 entries", got)
	}
	res, err := m.InstallSensors(ctx, "p1", "test", nil)
	if err != nil || len(res.Plan.Rules) != 2 || res.Plan.Reserved != 0 {
		t.Fatalf("want 2 sensor rules and no reserved slot next to 1 customer rule, got %+v (%v)", res.Plan, err)
	}
	for i := range 11 { // capacity: 10 IP blocks, one held by the customer
		if _, err := m.Consider(ctx, inc(fmt.Sprintf("8.8.4.%d", i+1))); err != nil && i < 9 {
			t.Fatalf("mitigation %d: %v", i, err)
		}
	}
	veyl := 0
	for _, b := range fw.cfg.IPs {
		if sensor.IsVeylIPBlock(b) {
			veyl++
			if b.Hostname != "*" || b.Action != "deny" {
				t.Fatalf("bad IP block %+v", b)
			}
		}
	}
	if veyl != 9 || len(fw.cfg.IPs) != 10 {
		t.Fatalf("want 9 Veyl blocks + 1 customer block, got %d of %d", veyl, len(fw.cfg.IPs))
	}
	for _, r := range fw.cfg.Rules {
		if r.Name == sensor.EnforceName {
			t.Fatal("veyl:enforce rule created on a 3-rule plan")
		}
	}
	if err := m.KillSwitch(ctx, "p1", "test"); err != nil {
		t.Fatal(err)
	}
	if len(fw.cfg.IPs) != 1 || fw.cfg.IPs[0].ID != "cust_ip" {
		t.Fatalf("kill switch must remove only Veyl's blocks, left %+v", fw.cfg.IPs)
	}
}

// A plan that refuses some condition types (402) still gets every sensor it allows.
func TestSensorsSkipPlanGatedRules(t *testing.T) {
	ctx := context.Background()
	m, fw, _ := setup(t, model.ModeShadow, true)
	fw.refuse = func(r vercel.Rule) bool {
		for _, g := range r.ConditionGroup {
			for _, c := range g.Conditions {
				if c.Type == "header" {
					return true
				}
			}
		}
		return false
	}
	res, err := m.InstallSensors(ctx, "p1", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Skipped) == 0 || len(res.Inserted) == 0 {
		t.Fatalf("want some skipped and the rest installed, got %+v", res)
	}
	for _, r := range fw.cfg.Rules {
		if fw.refuse(r) {
			t.Fatalf("refused rule %s was stored", r.Name)
		}
	}
	fw.refuse = func(vercel.Rule) bool { return true }
	fresh, fw2, _ := setup(t, model.ModeShadow, true)
	fw2.refuse = fw.refuse
	if _, err := fresh.InstallSensors(ctx, "p1", "test", nil); err == nil {
		t.Fatal("a plan that refuses every sensor must report it")
	}
}

// Unblocking an automatic block sticks: the engine does not re-block the same source on the next cycle.
func TestUnblockSticks(t *testing.T) {
	ctx := context.Background()
	m, _, now := setup(t, model.ModeEnforce, true)
	mit, _ := m.Consider(ctx, inc("203.0.113.9"))
	if got, _ := m.Get(mit.ID); got.Status != model.MitApplied {
		t.Fatalf("enforce must apply, got %s", got.Status)
	}
	if err := m.Rollback(ctx, mit.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	if again, _ := m.Consider(ctx, inc("203.0.113.9")); again != nil {
		t.Fatal("engine re-blocked a source a person unblocked")
	}
	if man, err := m.Block(ctx, inc("203.0.113.9"), "alice"); err != nil || man == nil {
		t.Fatalf("a person can still block it again: %v", err)
	}
	*now = now.Add(25 * time.Hour)
	m.Reconcile(ctx)
	if again, _ := m.Consider(ctx, inc("203.0.113.10")); again == nil {
		t.Fatal("other sources still blocked automatically")
	}
}
