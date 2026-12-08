// Package model holds the normalized types shared by every Veyl module.
package model

import "time"

// Outcome is the normalized result the provider firewall applied to matched traffic.
type Outcome string

const (
	OutcomeAllowed     Outcome = "allowed"
	OutcomeDenied      Outcome = "denied"
	OutcomeChallenged  Outcome = "challenged"
	OutcomeLogged      Outcome = "logged" // matched a log rule; traffic was NOT stopped
	OutcomeRateLimited Outcome = "rate_limited"
	OutcomeBypassed    Outcome = "bypassed"
	OutcomeUnknown     Outcome = "unknown"
)

// Mitigating reports whether the outcome stopped (or gated) the request at the edge.
func (o Outcome) Mitigating() bool {
	return o == OutcomeDenied || o == OutcomeChallenged || o == OutcomeRateLimited
}

// RuleKind attributes an observation to whoever owns the rule that produced it.
type RuleKind string

const (
	KindSystem   RuleKind = "system"   // Vercel-managed (DDoS, ip_blocking, managed rulesets)
	KindCustomer RuleKind = "customer" // customer-authored custom rule
	KindSensor   RuleKind = "sensor"   // Veyl log-only telemetry rule
	KindVeyl     RuleKind = "veyl"     // Veyl enforcement rule
	KindUnknown  RuleKind = "unknown"
	KindVisit    RuleKind = "visit" // drain only: an ordinary request from a source that probed recently; marks a person browsing, never evidence
)

// Observation is one normalized provider firewall aggregate: N requests from one
// source matched one policy on one host between Start and End.
// It is NOT an individual request; Vercel's events API does not expose those.
type Observation struct {
	ProjectID string    `json:"projectId"`
	Source    string    `json:"source"` // client public IP as reported by the provider
	Host      string    `json:"host"`
	RuleID    string    `json:"ruleId,omitempty"`
	RuleName  string    `json:"ruleName,omitempty"`
	Kind      RuleKind  `json:"kind"`
	Family    string    `json:"family,omitempty"` // sensor family when Kind == sensor
	Outcome   Outcome   `json:"outcome"`
	Count     int64     `json:"count"` // incremental count since last poll (deduplicated)
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	Active    bool      `json:"active"`
	// Request detail, only from a Log Drain and only for firewall-tagged requests (the latest
	// request of the group). Path never includes the query string.
	Method    string `json:"method,omitempty"`
	Path      string `json:"path,omitempty"`
	Status    int    `json:"status,omitempty"`
	Bytes     int64  `json:"bytes,omitempty"` // response size; equal sizes on different paths mean one fallback page
	UserAgent string `json:"userAgent,omitempty"`
	JA4       string `json:"ja4,omitempty"`
	Tool      string `json:"tool,omitempty"`    // client software named by its agent or payload grammar (sensor.Tool)
	Payload   string `json:"payload,omitempty"` // attack class of a payload in the path or query (sensor.Payload)
	Sig       string `json:"sig,omitempty"`     // signature that matched, e.g. "CVE-2021-3129 Laravel Ignition RCE" (package sigs)
}

// RequestSample is a firewall-tagged request seen through a Log Drain.
type RequestSample struct {
	At        time.Time `json:"at"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Status    int       `json:"status,omitempty"`
	Bytes     int64     `json:"bytes,omitempty"`
	UserAgent string    `json:"userAgent,omitempty"`
	JA4       string    `json:"ja4,omitempty"`
	Family    string    `json:"family,omitempty"`
	Tool      string    `json:"tool,omitempty"`
	Payload   string    `json:"payload,omitempty"`
	Sig       string    `json:"sig,omitempty"`
	Outcome   Outcome   `json:"outcome"`
	Count     int64     `json:"count"`
}

// Attribution is the known attacker profile an incident's requests resemble. A label for the
// analyst: it never changes confidence or a mitigation.
type Attribution struct {
	Class     string   `json:"class"`               // ai_agent, template_scanner, dir_bruteforce, ...
	Name      string   `json:"name"`                // e.g. "AI pentest agent"
	Resembles string   `json:"resembles,omitempty"` // closest known tool or playbook
	Match     int      `json:"match"`               // % of the profile's weighted traits observed
	Traits    []string `json:"traits"`              // the traits that matched
	RunnerUp  string   `json:"runnerUp,omitempty"`  // next profile and its match, when close
}

// Confidence is a coarse, conservative classification of a detection.
type Confidence string

const (
	ConfNone   Confidence = "none"
	ConfLow    Confidence = "low"
	ConfMedium Confidence = "medium"
	ConfHigh   Confidence = "high"
)

func (c Confidence) Rank() int {
	switch c {
	case ConfLow:
		return 1
	case ConfMedium:
		return 2
	case ConfHigh:
		return 3
	}
	return 0
}

// Signal is one independent, explainable piece of evidence.
type Signal struct {
	ID          string  `json:"id"`
	Class       string  `json:"class"` // independence class: two signals of one class count once for confidence
	Weight      float64 `json:"weight"`
	Observed    string  `json:"observed"`
	Why         string  `json:"why"`
	Uncertainty string  `json:"uncertainty"`
}

// Coverage records what telemetry the detection could and could not see.
type Coverage struct {
	SensorsInstalled bool     `json:"sensorsInstalled"`
	Families         []string `json:"families"`
	Missing          []string `json:"missing"`
	Note             string   `json:"note"`
}

// DeltaClass answers "did Veyl add anything beyond the native firewall?" for one incident.
type DeltaClass string

const (
	DeltaMitigatedByProvider DeltaClass = "mitigated_by_provider" // Vercel already stopped all observed activity
	DeltaPartial             DeltaClass = "partially_mitigated"   // Vercel stopped some, allowed some
	DeltaAdditional          DeltaClass = "additional"            // Vercel allowed it; Veyl flagged it
	DeltaVeylEnforced        DeltaClass = "veyl_enforced"         // a Veyl-owned rule produced mitigations
	DeltaUnattributed        DeltaClass = "unattributed"          // not enough attribution to say
)

// TimelineKind distinguishes how much we actually know about a timeline entry.
type TimelineKind string

const (
	TLAggregated TimelineKind = "aggregated" // provider aggregate over [Start, End]; no per-request timing
	TLInferred   TimelineKind = "inferred"   // relationship derived by Veyl (e.g. adaptation after block)
	TLShadow     TimelineKind = "shadow"     // hypothetical decision; nothing was enforced
	TLEnforced   TimelineKind = "enforced"   // a confirmed change applied to the provider firewall
	TLScore      TimelineKind = "score"      // risk score changed
)

type TimelineEntry struct {
	Kind     TimelineKind `json:"kind"`
	At       time.Time    `json:"at"`              // when Veyl learned it (or window end for aggregates)
	Start    *time.Time   `json:"start,omitempty"` // aggregate window start, if any
	End      *time.Time   `json:"end,omitempty"`
	Family   string       `json:"family,omitempty"`
	Outcome  Outcome      `json:"outcome,omitempty"`
	RuleKind RuleKind     `json:"ruleKind,omitempty"`
	Count    int64        `json:"count,omitempty"`
	Score    float64      `json:"score,omitempty"`
	Note     string       `json:"note"`
}

type Label string

const (
	LabelNone       Label = ""
	LabelMalicious  Label = "malicious"
	LabelLegitimate Label = "legitimate"
	LabelUncertain  Label = "uncertain"
)

// Origin is where a source IP comes from, from public routing data. Context for the analyst:
// it never changes confidence or a mitigation.
type Origin struct {
	ASN     uint32 `json:"asn,omitempty"`
	Org     string `json:"org,omitempty"`     // network operator, e.g. "DigitalOcean, LLC"
	Country string `json:"country,omitempty"` // ISO code of the country the network is registered in
	Network string `json:"network,omitempty"` // datacenter | vpn | tor; empty when not known to be either
}

// Incident is a correlated, deduplicated detection for one source on one project.
type Incident struct {
	ID           string            `json:"id"`
	TenantID     string            `json:"tenantId"`
	ProjectID    string            `json:"projectId"`
	Source       string            `json:"source"`
	Crawler      string            `json:"crawler,omitempty"` // verified crawler operator (published IP ranges)
	Origin       *Origin           `json:"origin,omitempty"`  // network the source IP belongs to; context only
	CampaignID   string            `json:"campaignId,omitempty"`
	FirstSeen    time.Time         `json:"firstSeen"`
	LastSeen     time.Time         `json:"lastSeen"`
	Score        float64           `json:"score"`
	Confidence   Confidence        `json:"confidence"`
	Signals      []Signal          `json:"signals"`
	Families     map[string]int64  `json:"families"`
	Outcomes     map[Outcome]int64 `json:"outcomes"`
	Delta        DeltaClass        `json:"delta"`
	Summary      string            `json:"summary"`
	Recommend    bool              `json:"recommendMitigation"`
	RecommendWhy string            `json:"recommendWhy"`
	Uncertainty  []string          `json:"uncertainty"`
	Coverage     Coverage          `json:"coverage"`
	Timeline     []TimelineEntry   `json:"timeline"`
	Requests     []RequestSample   `json:"requests,omitempty"` // newest last; Log Drain only
	Actor        *Attribution      `json:"actor,omitempty"`    // medium+ only
	Label        Label             `json:"label,omitempty"`
	Outlook      *Outlook          `json:"outlook,omitempty"` // below high only, computed when the incident is opened
	Shadow       *ShadowDecision   `json:"shadow,omitempty"`
	Status       string            `json:"status"` // open | closed
}

// ShadowDecision is what Veyl would have done. Nothing in it was enforced.
type ShadowDecision struct {
	DecidedAt time.Time `json:"decidedAt"`
	Action    string    `json:"action"` // deny | challenge | none
	Scope     string    `json:"scope"`  // e.g. "single IP, project-scoped"
	TTL       string    `json:"ttl"`
	Reason    string    `json:"reason"`
	// Sensor-matched requests the provider allowed AFTER DecidedAt. A lower bound on
	// what a block would have stopped: unmatched requests are invisible to Veyl.
	AllowedAfter int64 `json:"allowedAfter"`
	Additional   bool  `json:"additional"` // false when the provider was already mitigating
}

type Mode string

const (
	ModeShadow   Mode = "shadow"
	ModeApproval Mode = "approval"
	ModeEnforce  Mode = "enforce"
)

type MitigationStatus string

const (
	MitProposed   MitigationStatus = "proposed"
	MitApproved   MitigationStatus = "approved"
	MitApplied    MitigationStatus = "applied"
	MitExpired    MitigationStatus = "expired"
	MitRolledBack MitigationStatus = "rolled_back"
	MitRejected   MitigationStatus = "rejected"
	MitSuppressed MitigationStatus = "suppressed" // blocked by a safety guard
)

type Mitigation struct {
	ID         string           `json:"id"`
	TenantID   string           `json:"tenantId"`
	ProjectID  string           `json:"projectId"`
	IncidentID string           `json:"incidentId"`
	Source     string           `json:"source"`
	Action     string           `json:"action"`    // deny | challenge
	Mechanism  string           `json:"mechanism"` // ip_list_rule | persistent_action
	Status     MitigationStatus `json:"status"`
	Reason     string           `json:"reason"`
	CreatedAt  time.Time        `json:"createdAt"`
	AppliedAt  *time.Time       `json:"appliedAt,omitempty"`
	ExpiresAt  time.Time        `json:"expiresAt"`
	Actor      string           `json:"actor"`
}

// Outlook says why an incident is not high and what, exactly, would make it high. Each step is
// a replay of the detector with one hypothetical request added, not an estimate.
type Outlook struct {
	Score    float64  `json:"score"`
	Needed   float64  `json:"needed"`
	Blockers []string `json:"blockers"` // why it is not high now
	Next     []string `json:"next"`     // the smallest additions that would make it high and blocked
}
