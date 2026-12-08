// Mirrors the engine's JSON (engine/internal/model). Keep in sync with Go structs.

export type Outcome = "allowed" | "denied" | "challenged" | "logged" | "rate_limited" | "bypassed" | "unknown";
export type RuleKind = "system" | "customer" | "sensor" | "veyl" | "unknown";
export type Confidence = "none" | "low" | "medium" | "high";
export type DeltaClass = "mitigated_by_provider" | "partially_mitigated" | "additional" | "veyl_enforced" | "unattributed";
export type Mode = "shadow" | "approval" | "enforce";
export type Label = "" | "malicious" | "legitimate" | "uncertain";

export interface Observation {
  projectId: string;
  source: string;
  host: string;
  ruleId?: string;
  ruleName?: string;
  kind: RuleKind;
  family?: string;
  outcome: Outcome;
  count: number;
  start: string;
  end: string;
  // Log Drain only, firewall-tagged requests only. Path never includes the query string.
  method?: string;
  path?: string;
  status?: number;
  userAgent?: string;
  ja4?: string;
}

/** Every request one project served in one minute, counted from the Log Drain. */
export interface TrafficMinute {
  minute: string;
  requests: number;
  flagged: number;
  blocked: number;
  s4xx: number;
  s5xx: number;
  visitors: number;
}

/** A firewall-tagged request seen through the Log Drain. */
export interface RequestSample {
  at: string;
  method: string;
  path: string;
  status?: number;
  bytes?: number; // response size, when the drain reports it
  userAgent?: string;
  ja4?: string;
  family?: string;
  tool?: string; // client software named by its user agent or payload grammar
  payload?: string; // attack class of a payload in the query (the payload itself is never stored)
  sig?: string; // the signature that matched, e.g. "CVE-2021-3129 Laravel Ignition RCE"
  outcome: Outcome;
  count: number;
}

/** The known attacker profile an incident's requests resemble. A label only: it never affects blocking. */
export interface Attribution {
  class: string;
  name: string;
  resembles?: string;
  match: number; // % of the profile's weighted traits observed
  traits: string[];
  runnerUp?: string;
}

export interface Signal {
  id: string;
  class: string;
  weight: number;
  observed: string;
  why: string;
  uncertainty: string;
}

export interface TimelineEntry {
  kind: "aggregated" | "inferred" | "shadow" | "enforced" | "score";
  at: string;
  start?: string;
  end?: string;
  family?: string;
  outcome?: Outcome;
  ruleKind?: RuleKind;
  count?: number;
  score?: number;
  note: string;
}

export interface ShadowDecision {
  decidedAt: string;
  action: string;
  scope: string;
  ttl: string;
  reason: string;
  allowedAfter: number;
  additional: boolean;
}

/** Where a source IP comes from, from public routing data. Context only: never affects blocking. */
export interface Origin {
  asn?: number;
  org?: string; // network operator
  country?: string; // ISO code of the country the network is registered in
  network?: "datacenter" | "vpn" | "tor";
}

export interface Incident {
  id: string;
  tenantId: string;
  projectId: string;
  source: string;
  crawler?: string; // verified crawler operator (published IP ranges); never mitigated
  origin?: Origin;
  campaignId?: string;
  firstSeen: string;
  lastSeen: string;
  score: number;
  confidence: Confidence;
  signals: Signal[];
  families: Record<string, number>;
  outcomes: Partial<Record<Outcome, number>>;
  delta: DeltaClass;
  summary: string;
  recommendMitigation: boolean;
  recommendWhy: string;
  /** Below high only: why, and the smallest next requests that would make it high (replayed, not estimated). */
  outlook?: { score: number; needed: number; blockers: string[]; next: string[] | null };
  uncertainty: string[];
  coverage: { sensorsInstalled: boolean; families: string[] | null; missing: string[] | null; note: string };
  timeline?: TimelineEntry[];
  requests?: RequestSample[];
  actor?: Attribution; // medium confidence and above
  label?: Label;
  shadow?: ShadowDecision;
  status: "open" | "closed";
}

export interface DeltaReport {
  incidents: number;
  byClass: Partial<Record<DeltaClass, number>>;
  byConfidence: Partial<Record<Confidence, number>>;
  providerMitigatedRequests: number;
  allowedMatchedRequests: number;
  veylMitigatedRequests: number;
  additionalIncidents: number;
  shadowWouldMitigate: number;
  shadowAllowedAfter: number;
  shadowRedundant: number;
  firewall: {
    systemMitigated: number;
    customerMitigated: number;
    veylMitigated: number;
    sensorObserved: number;
    mitigatedSources: number;
    sensorSources: number;
  };
  labels: Record<string, number>;
  precision: number | null;
  precisionSample: number;
  notes: string[];
}

export interface Mitigation {
  id: string;
  tenantId: string;
  projectId: string;
  incidentId: string;
  source: string;
  action: string;
  mechanism: string;
  status: "proposed" | "approved" | "applied" | "expired" | "rolled_back" | "rejected" | "suppressed";
  reason: string;
  createdAt: string;
  appliedAt?: string;
  expiresAt: string;
  actor: string;
}

export interface AuditEntry {
  seq: number;
  at: string;
  tenantId: string;
  projectId?: string;
  actor: string;
  action: string;
  detail?: Record<string, string>;
  prev: string;
  hash: string;
}

export interface Health {
  lastPoll: string;
  lastSuccess: string;
  lastError?: string;
  consecutiveErrors: number;
  intervalNs: number;
  rowsLastPoll: number;
  truncated: boolean;
  newestData: string;
  freshnessLagNs: number;
  rulesUsed: number;
  ruleLimit: number;
  sensorRules: string[] | null;
  enforceRule: boolean;
  firewallEnabled: boolean;
  canWrite: boolean;
  api: { calls: number; throttled: number; remaining: number; resetUnix: number };
  missingPermission?: string;
  drain?: DrainHealth;
}

/** The Vercel Log Drain that streams a project's request logs to Veyl. */
export interface DrainHealth {
  id: string;
  status: "enabled" | "disabled" | "errored";
  state?: "healthy" | "failing" | "unknown";
  reason?: string;
  delivered24h: number;
  failed24h: number;
  lastDelivery: string;
  requests: number;
  lines: number;
  bytes: number;
  since: string;
}

export interface Project {
  id: string;
  name: string;
  plan: string;
  mode: Mode;
  provider_project_id?: string;
  sensors_installed?: boolean;
  allowlist?: string[] | null;
  write_connection_id?: string;
  health?: Health;
}

export interface SensorFamily {
  id: string;
  title: string;
  description: string;
  weight: number;
  experimental: boolean;
  promotable?: boolean;
}

export interface SensorRuleView {
  name: string;
  families: string[];
  conditionGroups?: number;
  rule: unknown;
}

export interface GuardEvidence {
  family: string;
  title: string;
  description?: string;
  sources: number;
  corroborated: number;
  legitimate: number;
  escaped: number;
  active: string;
  recommend: boolean;
  reason: string;
}

export interface Snapshot {
  minute: number;
  at: string;
  outcomes: Record<string, number>;
  openIncidents: number;
  high: number;
}

export interface DemoActor {
  ip: string;
  kind: string;
  shouldMitigate: boolean;
  authorized: boolean;
  vercelFull: boolean;
  confidence: string;
  delta: string;
  recommended: boolean;
}

export interface DemoDataset {
  meta: { synthetic: true; generatedAt: string; seed: number; minutes: number; start: string; notice: string; provider: { telemetryDelaySec: number; bucketMin: number } };
  project: { id: string; name: string; host: string; plan: string; mode: Mode };
  health: Health;
  sensors: { rules: SensorRuleView[]; families: SensorFamily[]; plan: { limit: number; usedByOther: number; warnings: string[] | null } };
  incidents: Incident[];
  delta: DeltaReport;
  snapshots: Snapshot[];
  feed: Observation[];
  audit: AuditEntry[];
  actors: DemoActor[];
  enforce: { delta: DeltaReport; mitigations: Mitigation[]; incidents: Incident[]; audit: AuditEntry[] };
  score: Record<"shadow" | "enforce", { TP: number; FP: number; FN: number; Precision: number; Recall: number; VercelAloneFull: number; VercelPlusVeyl: number; Positives: number; MissedKinds: string[] | null }>;
}
