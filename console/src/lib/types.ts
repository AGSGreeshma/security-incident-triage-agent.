/**
 * The shapes the API returns.
 *
 * Every string field that came from an alert, an intel source or the model is
 * marked in a comment as untrusted. Untrusted means: render it with
 * {@link ../components/PlainText}, never as markup, never as a URL, never
 * into a template that interprets it.
 */

export type Decision = "needs_action" | "auto_close" | "needs_human";
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type PlanStatus =
  | "proposed"
  | "invalid"
  | "awaiting_approval"
  | "approved"
  | "rejected"
  | "executed"
  | "failed"
  | "expired";

export interface IncidentRow {
  id: string;
  alerts: number;
  first_seen: string;
  last_seen: string;
  severity: Severity | null;
  decision: Decision | null;
  confidence: number | null;
  plan_status: PlanStatus | null;
  plan_hash: string | null;
  needs_senior_approval: boolean;
  enrichment_complete?: boolean | null;
  failed_sources?: string[];
}

export interface TimelineEvent {
  ordinal: number;
  alert_id: string;
  ts: string;
  source: string;
  rule: string; // untrusted
  severity: Severity;
  host?: string | null; // untrusted
  user?: string | null; // untrusted
  src_ip?: string | null;
  dst_ip?: string | null;
  domain?: string | null; // untrusted
  message?: string | null; // untrusted
  techniques?: string[];
  summary?: string;
  /** Another event shares this second, so the order is a tie-break. */
  order_ambiguous?: boolean;
}

export interface EvidenceRef {
  kind: "alert" | "enrichment";
  ref: string;
  note: string; // untrusted (model-written)
}

export interface TriageView {
  incident_id: string;
  decision: Decision;
  severity: Severity;
  confidence: number;
  model_confidence: number;
  confidence_penalty: number;
  rationale: string; // untrusted (model-written)
  evidence: EvidenceRef[];
  enrichment_complete: boolean;
  failed_sources: string[];
  indicators_enriched: number;
  reason: string; // untrusted
  failure: string | null;
  validation_errors: string[]; // untrusted
  model_used: string;
  used_fallback: boolean;
  attempts: number;
  cost_usd: number;
  latency_ms: number;
  trace_id: string | null;
  input_digest: string;
  created_at: string | null;
}

export interface ToolResult {
  tool: string;
  target: string;
  target_kind: string;
  executed: boolean;
  would_change: string;
  reversibility: string;
  reversal: string;
  /** A record of named effects, not prose: scope, hosts affected, and so on. */
  blast_radius: Record<string, unknown>;
  effect: string;
  error: string;
}

export interface PlannedActionView {
  index: number;
  tool: string;
  target: string; // untrusted in principle: it came from an alert's entities
  target_kind: string;
  arguments: Record<string, unknown>;
  rationale: string; // untrusted (model-written)
  reversibility: string;
  needs_senior_approval: boolean;
  protection: Record<string, unknown> | null;
  entity_key: string;
}

export interface PlanView {
  id: string;
  plan_hash: string;
  status: PlanStatus;
  rationale: string; // untrusted (model-written)
  invalid_reason: string | null;
  needs_senior_approval: boolean;
  actions: PlannedActionView[];
  dry_run: ToolResult[];
  model_used: string;
  cost_usd: number;
  trace_id: string | null;
  created_at: string | null;
}

export interface ApprovalView {
  id: string;
  decision: "approve" | "reject";
  approver: string;
  senior: boolean;
  note: string; // untrusted (analyst-written)
  plan_hash: string;
  granted_at: string;
  expires_at: string;
  consumed_at: string | null;
  consumed_by: string;
  expired: boolean;
}

export interface ExecutionView {
  id: string;
  plan_id: string;
  plan_hash: string;
  outcome: string;
  refused: boolean;
  refusal_reason: string;
  executed_by: string;
  approval_id: string;
  started_at: string | null;
  finished_at: string | null;
  results: ToolResult[];
  simulated?: boolean;
}

export interface IncidentDetail {
  incident: {
    id: string;
    alert_ids: string[];
    first_seen: string;
    last_seen: string;
    entities: string[];
    techniques: string[];
    timeline: TimelineEvent[];
    ignored_entities?: { key: string; reason: string }[];
  };
  triage: TriageView | null;
  plan: PlanView | null;
  approvals: ApprovalView[];
  executions: ExecutionView[];
}

export interface AlertView {
  id: string;
  ts: string;
  source: string;
  rule: string; // untrusted
  rule_id: string | null;
  severity: Severity;
  message: string; // untrusted
  host: string | null; // untrusted
  user: string | null; // untrusted
  src_ip: string | null;
  dst_ip: string | null;
  domain: string | null; // untrusted
  hashes: Record<string, string>;
  mitre_techniques: string[];
  untrusted: true;
}

export interface EvidenceRow extends EvidenceRef {
  resolved: boolean;
  alert: AlertView | null;
  enrichment: Record<string, unknown> | null; // untrusted field values
  unresolved_reason: string;
  handle?: {
    source: string;
    target_type: string;
    target: string;
    digest: string;
  } | null;
}

export interface EvidenceBundle {
  incident_id: string;
  input_digest: string;
  confidence: number;
  model_confidence: number;
  confidence_penalty: number;
  enrichment_complete: boolean;
  failed_sources: string[];
  count: number;
  unresolved: number;
  evidence: EvidenceRow[];
}

export interface AuditEntryView {
  seq: number;
  ts: string;
  kind: string;
  actor: string;
  incident_id: string | null;
  plan_hash: string | null;
  payload: Record<string, unknown>;
  payload_hash: string;
  prev_hash: string;
  hash: string;
}

export interface VerifyResult {
  ok: boolean;
  reason: string;
  detail: string;
  entries_checked: number;
  head_hash: string | null;
  expected_head: string | null;
  first_bad_seq: number | null;
  first_bad_hash: string | null;
  checkpoint: Record<string, unknown> | null;
  entry_count: number;
}

// --- metrics (milestone 7) -------------------------------------------------
// Every field here is computed by the API from stored records. Where it could
// not compute one it sends null, or an `unavailable` string saying why; the
// page renders that reason rather than a zero.

export interface HourBucket {
  hour: string;
  alerts: number;
}

export interface AlertRate {
  unavailable?: string;
  buckets?: HourBucket[];
  total?: number;
  span_hours?: number;
  from?: string;
  to?: string;
  mean_per_hour?: number | null;
  peak_per_hour?: number | null;
  peak_hour?: string | null;
}

export interface EvalHeadline {
  report: string;
  mode: string;
  model: string;
  generated_at: string | null;
  incidents_scored: number;
  severity_agreement: number;
  severity_within_one: number;
  false_positive_rate: number;
  false_negative_rate: number;
  mean_seconds_to_triage: number;
  passed: boolean;
  /** UNTRUSTED-adjacent: written by the eval, rendered as plain text. */
  dataset: string;
}

export interface Metrics {
  generated_at: string;
  incidents: number;
  triaged: number;
  by_severity: Record<string, number>;
  audit_entries: number;
  audit_intact: boolean;
  alerts: AlertRate;
  decisions: {
    by_decision: Record<string, number>;
    triaged: number;
    auto_closed: number;
    auto_closed_share: number | null;
    needs_action: number;
    needs_human: number;
  };
  latency: {
    samples: number;
    p50_ms: number | null;
    p95_ms: number | null;
    max_ms: number | null;
  };
  cost: {
    total_usd: number;
    tokens: number;
    per_triaged_incident_usd: number | null;
    per_incident_usd: number | null;
  };
  enrichment: {
    degraded: number;
    degraded_share: number | null;
    failed_sources: Record<string, number>;
    mean_confidence_penalty: number | null;
  };
  models: {
    answered_by: Record<string, number>;
    used_fallback: number;
    retried: number;
  };
  gate: {
    approvals_granted: number;
    approvals_rejected: number;
    executions_refused: number;
    executions_run: number;
    triage_recorded: number;
  };
  evaluation: EvalHeadline | null;
  /** Where per-incident traces live. A host, never a key. */
  tracing: { configured: boolean; host: string | null };
  notes: Record<string, string>;
}
