// Package telemetry turns raw provider rows into deduplicated, incremental observations.
package telemetry

import (
	"strings"
	"sync"
	"time"

	"github.com/franciscogfsm/Veyl/engine/internal/model"
	"github.com/franciscogfsm/Veyl/engine/internal/sensor"
	"github.com/franciscogfsm/Veyl/engine/internal/vercel"
)

// RuleIndex maps provider rule IDs to ownership, built from the active firewall config.
type RuleIndex map[string]string // ruleId -> rule name

func IndexConfig(cfg *vercel.Config) RuleIndex {
	idx := RuleIndex{}
	if cfg == nil {
		return idx
	}
	for _, r := range cfg.Rules {
		idx[r.ID] = r.Name
	}
	for _, b := range cfg.IPs { // Hobby enforcement: Veyl's project IP blocks count as Veyl actions
		if sensor.IsVeylIPBlock(b) {
			idx[b.ID] = sensor.EnforceName
		}
	}
	return idx
}

func outcome(action string) model.Outcome {
	switch strings.ToLower(action) {
	case "deny":
		return model.OutcomeDenied
	case "challenge":
		return model.OutcomeChallenged
	case "log":
		return model.OutcomeLogged
	case "rate_limit":
		return model.OutcomeRateLimited
	case "bypass":
		return model.OutcomeBypassed
	case "allow":
		return model.OutcomeAllowed
	}
	return model.OutcomeUnknown
}

// Normalizer deduplicates rows that the provider returns again on later polls with a
// growing count. Memory is bounded by two generations of keys (2 x MaxKeys).
type Normalizer struct {
	MaxKeys int
	mu      sync.Mutex
	cur     map[string]int64
	prev    map[string]int64
	Dropped int64 // rows rejected as malformed
}

func NewNormalizer(maxKeys int) *Normalizer {
	return &Normalizer{MaxKeys: maxKeys, cur: map[string]int64{}, prev: map[string]int64{}}
}

func (n *Normalizer) seen(key string) int64 {
	if v, ok := n.cur[key]; ok {
		return v
	}
	if v, ok := n.prev[key]; ok {
		return v
	}
	return 0
}

func (n *Normalizer) store(key string, v int64) {
	if len(n.cur) >= n.MaxKeys {
		n.prev, n.cur = n.cur, make(map[string]int64, n.MaxKeys/2)
	}
	n.cur[key] = v
}

// Normalize returns only NEW request counts since the last time each row was seen.
func (n *Normalizer) Normalize(projectID string, rows []vercel.ActionRow, idx RuleIndex) []model.Observation {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]model.Observation, 0, len(rows))
	for _, r := range rows {
		start, ok1 := vercel.ParseTime(r.StartTime)
		end, ok2 := vercel.ParseTime(r.EndTime)
		if !ok1 || r.PublicIP == "" || r.Count < 0 {
			n.Dropped++
			continue
		}
		if !ok2 || end.Before(start) {
			end = start
		}
		key := r.RuleID + "|" + r.PublicIP + "|" + r.Host + "|" + r.Action + "|" + r.StartTime
		total := int64(r.Count)
		last := n.seen(key)
		delta := total - last
		if delta < 0 { // provider window reset
			delta = total
		}
		n.store(key, total)
		if delta == 0 {
			continue
		}
		name := r.RuleName
		if name == "" {
			name = idx[r.RuleID]
		}
		o := model.Observation{
			ProjectID: projectID, Source: model.SourceKey(r.PublicIP), Host: r.Host, RuleID: r.RuleID, RuleName: name,
			Outcome: outcome(r.Action), Count: delta, Start: start, End: end, Active: r.IsActive,
		}
		classify(&o, r.ActionType)
		out = append(out, o)
	}
	return out
}

func classify(o *model.Observation, actionType string) {
	name := o.RuleName
	switch {
	case actionType == "system-action":
		o.Kind = model.KindSystem
	case name == sensor.EnforceName || strings.HasPrefix(name, sensor.GuardPrefix):
		o.Kind = model.KindVeyl
	case strings.HasPrefix(name, sensor.Prefix):
		o.Kind = model.KindSensor
		o.Family, _ = sensor.FamilyFromRuleName(name)
	case actionType == "customer-action" || name != "":
		o.Kind = model.KindCustomer
	default:
		o.Kind = model.KindUnknown
	}
}

// Watermark returns the poll start to use next: re-read a short overlap so long-running
// policies whose counts keep growing are picked up, deduplicated by the normalizer.
func Watermark(lastPoll time.Time, overlap time.Duration) time.Time {
	return lastPoll.Add(-overlap)
}
