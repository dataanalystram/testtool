import { createContext, useContext } from "react";
import type { ApiClient } from "./client";

/**
 * REAL — M4 intelligence (crates/api/src/intelligence.rs), M5 agents (crates/api/src/agents.rs) and M6
 * outcomes + Home feed (crates/api/src/outcomes.rs) on main, relative to the API base (/api/v1).
 * Every response is computed per caller from what that caller may see; hidden == missing (404). The UI
 * renders what it receives and derives nothing hidden. Shapes mirror the serde output of the crates;
 * fields the UI does not use are typed loosely on purpose (`unknown`).
 */
export const LIVE_PATHS = {
  formulas: "/intelligence/formulas",
  questions: "/intelligence/questions",
  analysis: "/intelligence/analysis",
  insights: "/intelligence/insights",
  customer: (id: string) => `/intelligence/customers/${encodeURIComponent(id)}`,
  metrics: "/intelligence/metrics",
  metric: (name: string) => `/intelligence/metrics/${encodeURIComponent(name)}`,
  agents: "/agents",
  agent: (id: string) => `/agents/${encodeURIComponent(id)}`,
  agentKill: (id: string) => `/agents/${encodeURIComponent(id)}/kill-switch`,
  tenantKill: "/agents/kill-switch",
  run: (id: string) => `/agents/runs/${encodeURIComponent(id)}`,
  drafts: "/agents/drafts",
  draft: (id: string) => `/agents/drafts/${encodeURIComponent(id)}`,
  decision: (id: string) => `/agents/drafts/${encodeURIComponent(id)}/decision`,
  cancel: (id: string) => `/agents/drafts/${encodeURIComponent(id)}/cancel`,
  outcomes: "/outcomes",
  outcome: (name: string) => `/outcomes/${encodeURIComponent(name)}`,
  contracts: "/outcomes/contracts",
  approveContract: (name: string, v: number) => `/outcomes/contracts/${encodeURIComponent(name)}/versions/${v}/approve`,
  ledger: "/outcomes/ledger",
  totals: "/outcomes/ledger/totals",
  feed: "/feed",
} as const;

// ------------------------------------------------------------------ intelligence (M4)

/** FACT (source value) · DERIVED (deterministic formula over facts) · INFERRED (rule with a judgement premise) · PREDICTED (model). */
export type Label = "FACT" | "DERIVED" | "INFERRED" | "PREDICTED";
export type MoneyByCurrency = Record<string, number>;

export interface InputRef {
  object_id: string;
  object_type: string;
  property?: string;
  value?: unknown;
  label: Label;
}
export interface EvidenceRef {
  evidence_id: string;
  object_id: string;
  object_type: string;
}
export interface Explanation {
  formula_id: string;
  formula_version: number;
  label: Label;
  statement: string;
  inputs: InputRef[];
  parameters?: Record<string, unknown>;
  link_ids?: string[];
  evidence: EvidenceRef[];
}
export interface Measured<T> {
  value: T;
  label: Label;
  markings: string[];
  explanation: Explanation;
}
/** An inferred / predicted structural link that was seen and NOT counted in any total. */
export interface LinkAnnotation {
  link_id: string;
  link_type: string;
  label: Label;
  source_id: string;
  target_id: string;
  statement: string;
  confidence?: number;
}
export interface Finding {
  rule: string;
  label: Label;
  statement: string;
  object_ids: string[];
  confidence?: number;
}
export interface ContractRisk {
  contract_id: string;
  contract: string;
  customer_id: string;
  currency?: string;
  contract_value_minor?: number | null;
  end_date?: string;
  reasons: Finding[];
  label: Label;
}
export interface CustomerExposure {
  customer_id: string;
  customer: string;
  overdue: Measured<MoneyByCurrency>;
  contract_value_at_risk: Measured<MoneyByCurrency>;
  overdue_invoices: Array<{ invoice_id: string; invoice: string; amount_minor: number; currency: string; days_overdue: number; label: Label }>;
  affected_contracts: ContractRisk[];
  contributing_projects: Array<{ project_id: string; project: string; status: string; label: Label }>;
  evidence: EvidenceRef[];
  markings: string[];
  incomplete_inputs: string[];
  non_fact_links: LinkAnnotation[];
}
export interface ConcentrationByCurrency {
  currency: string;
  customers: number;
  total_arr_minor: number;
  top_customer_id: string;
  top_customer: string;
  top_share_bp: number;
  hhi_bp: number;
  label: Label;
  markings: string[];
  explanation: Explanation;
}
export interface RenewalRisk {
  customer_id: string;
  customer: string;
  score: number;
  band: string;
  label: Label;
  signals: Array<{ id: string; points: number; label: Label; statement: string }>;
  predictions: Array<{ source: string; label: Label; statement: string; confidence?: number }>;
  markings: string[];
  non_fact_links: LinkAnnotation[];
  explanation: Explanation;
}
export interface MarginRisk {
  contract_id: string;
  contract: string;
  customer_id: string;
  customer: string;
  currency: string;
  contract_value_minor: number;
  overrun_pct: number;
  margin_at_risk_minor: number;
  label: Label;
  drivers: Finding[];
  markings: string[];
  non_fact_links: LinkAnnotation[];
  explanation: Explanation;
}
export interface ExpansionSignal {
  customer_id: string;
  customer: string;
  utilisation_bp: number;
  health_score: number;
  label: Label;
  markings: string[];
  non_fact_links: LinkAnnotation[];
  explanation: Explanation;
}
export interface Analysis {
  as_of: string;
  synthetic_data: boolean;
  objects_considered: number;
  exposure: CustomerExposure[];
  concentration: { by_currency: ConcentrationByCurrency[]; incomplete_inputs: number; note: string };
  renewal: RenewalRisk[];
  margin: MarginRisk[];
  expansion: ExpansionSignal[];
}
export interface AnalysisResponse {
  ontology_version: number | null;
  analysis: Analysis;
}
export interface Formula {
  id: string;
  version: number;
  label: Label;
  title: string;
  definition: string;
}
export interface Answers {
  as_of: string;
  synthetic_data: boolean;
  q1_customers_with_financial_exposure: Array<{
    customer_id: string;
    customer: string;
    overdue_minor: MoneyByCurrency;
    overdue_label: Label;
    contract_value_at_risk_minor: MoneyByCurrency;
    contract_value_at_risk_label: Label;
    markings: string[];
  }>;
  q5_visibility: {
    not_visible_types: string[];
    redacted_properties: Record<string, string[]>;
    caller_markings: string[];
    caller_clearance: string;
    objects_considered: number;
    statement: string;
  };
  markings: string[];
}
export interface Insight {
  schema: string;
  id: string;
  kind: "risk" | "opportunity";
  category: string;
  severity: "low" | "medium" | "high";
  label: Label;
  title: string;
  summary: string;
  subject: { object_id: string; object_type: string; name: string };
  amounts: MoneyByCurrency;
  score?: number;
  evidence: EvidenceRef[];
  related_objects: string[];
  formula_id: string;
  formula_version: number;
  markings: string[];
  as_of: string;
  suggested_action?: string;
  synthetic: boolean;
}
export interface CustomerIntel {
  customer_id: string;
  customer: string;
  as_of: string;
  exposure: CustomerExposure | null;
  renewal: RenewalRisk | null;
  margin: MarginRisk[];
  expansion: ExpansionSignal | null;
  insights: Insight[];
}
export interface MetricSummary {
  name: string;
  display_name: string;
  latest_version: number;
  latest_certified_version: number | null;
  source: string;
}

// ------------------------------------------------------------------ agents (M5)

export type DraftStatus = "pending_approval" | "changes_requested" | "approved" | "rejected" | "cancelled" | "executed" | "failed" | "compensated";

export interface AgentDefinition {
  agent_id: string;
  display_name: string;
  description?: string;
  objective: string;
  purpose: string;
  allowed_tools: string[];
  allowed_actions: string[];
  markings_ceiling: string[];
  max_classification: string;
  model_preference: string[];
  mode: string;
}
export interface AgentItem {
  definition: AgentDefinition;
  version: number;
  catalog_asset_id: string | null;
  kill_switch_engaged: boolean;
}
export interface DraftDiffEdit {
  [k: string]: unknown;
}
export interface Draft {
  id: string;
  run_id: string;
  agent_id: string;
  requested_by: string;
  proposal_index: number;
  action_type: string;
  parameters: Record<string, unknown>;
  rationale: string;
  diff: unknown;
  touched: Record<string, number>;
  classification: string;
  markings: string[];
  risk_class: "low" | "medium" | "high" | string;
  status: DraftStatus;
  version: number;
  approved_version: number | null;
  decided_by: string | null;
  decided_at: string | null;
  decision_comment: string | null;
  execution: unknown;
  compensation: unknown;
  error: string | null;
  created_at: string;
  updated_at: string;
  /** Set by the API from the caller's relation to the draft. */
  viewer_role: "requester" | "reviewer";
  draft: { agent: string; proposed_action: string; rationale: string; policy_result: string; risk_class: string };
  history?: Array<Record<string, unknown>>;
}
export interface RunView {
  run: { id: string; agent_id: string; agent_version: number; requested_by: string; task: string; status: string; outcome: string | null; summary: string | null; tokens: number; created_at: string; finished_at: string | null };
  steps: Array<{ idx: number; kind: string; name: string; outcome: string; injection_flags: string[]; tokens: number }>;
  drafts: Draft[];
}
export type Decision = "approve" | "reject" | "request_changes";

// ------------------------------------------------------------------ outcomes (M6)

export interface OutcomeSpec {
  name: string;
  title: string;
  objective?: string;
  category?: string;
  kpi: { metric: string; metric_version: number; measure: string; dimensions?: Record<string, unknown> };
  direction: "increase" | "decrease" | "maintain";
  unit: string;
  baseline: { value: string; as_of?: string };
  target: { value: string; by: string };
  owner?: string;
  risk_class?: string;
  markings?: string[];
  [k: string]: unknown;
}
export interface OutcomeVersion {
  id: string;
  name: string;
  version: number;
  spec: OutcomeSpec;
  created_by: string;
  created_at: string;
}
export interface Point {
  observation_id: string;
  value: string;
  label: Label;
  complete: boolean;
  observed_at: string;
}
export interface Progress {
  rules: string;
  status: "verified" | "target_met_unverified" | "breached" | "at_risk" | "in_progress" | "not_measured" | string;
  baseline: { value: string; label: Label };
  target: string;
  target_by: string;
  latest: Point | null;
  first_observed?: Point | null;
  improvement: string | null;
  improvement_label: Label | null;
  improvement_from?: string | null;
  progress_bp: number | null;
  observations_in_window: number;
  actions_completed: number;
  actions_failed: number;
  reasons: string[];
  markings: string[];
}
export interface Attribution {
  method: string;
  method_version: string;
  window_days: number;
  intervention_at: string | null;
  measured_change: string | null;
  measured_improvement: string | null;
  measured_label: Label | null;
  attributed_improvement: string | null;
  attributed_label: Label | null;
  confidence: string;
  shares: Array<{ action_id: string; action_type: string; occurred_at: string; share: string; label: Label; insight_id: string | null }>;
  assumptions: string[];
  caveats: string[];
  markings: string[];
}
export interface OutcomeReport {
  outcome: OutcomeVersion;
  progress: Progress;
  attribution: Attribution;
  observations: unknown[];
  actions: unknown[];
  recommendations: unknown[];
}
export interface ContractVersion {
  id: string;
  name: string;
  version: number;
  spec: { title?: string; outcome: string; outcome_version: number; currency: string; cap?: string; basis?: string; billing_period?: { start: string; end: string }; [k: string]: unknown };
  created_by: string;
  created_at: string;
  approved: boolean;
  approved_by: string | null;
  approved_at: string | null;
  markings: string[];
}
/** Per currency; decimal strings. Estimates are never added to a fact-based bucket. */
export interface CurrencyTotals {
  fact_certified: string;
  fact_uncertified: string;
  estimated: string;
  entries: number;
}
export interface LedgerEntry {
  id: string;
  kind: string;
  outcome: string;
  currency: string;
  amount: string;
  label: Label;
  certified: boolean;
  created_at: string;
  markings: string[];
}

// ------------------------------------------------------------------ client

export interface LiveApi {
  formulas(signal?: AbortSignal): Promise<{ formulas: Formula[] }>;
  questions(signal?: AbortSignal): Promise<Answers>;
  analysis(signal?: AbortSignal): Promise<AnalysisResponse>;
  insights(signal?: AbortSignal): Promise<{ schema: string; items: Insight[] }>;
  customer(id: string, signal?: AbortSignal): Promise<CustomerIntel>;
  metrics(signal?: AbortSignal): Promise<{ metrics: MetricSummary[] }>;
  agents(signal?: AbortSignal): Promise<{ items: AgentItem[] }>;
  setKill(agentId: string | null, engaged: boolean, reason: string): Promise<{ scope: string; engaged: boolean }>;
  run(id: string, signal?: AbortSignal): Promise<RunView>;
  drafts(status?: DraftStatus, signal?: AbortSignal): Promise<{ items: Draft[] }>;
  draft(id: string, signal?: AbortSignal): Promise<Draft>;
  editDraft(id: string, version: number, parameters: Record<string, unknown>, rationale?: string): Promise<Draft>;
  decide(id: string, decision: Decision, version: number, comment?: string): Promise<Draft>;
  cancelDraft(id: string): Promise<Draft>;
  outcomes(signal?: AbortSignal): Promise<{ outcomes: OutcomeVersion[] }>;
  outcome(name: string, signal?: AbortSignal): Promise<OutcomeReport>;
  contracts(signal?: AbortSignal): Promise<{ contracts: ContractVersion[] }>;
  approveContract(name: string, version: number): Promise<{ contract: ContractVersion }>;
  ledger(outcome?: string, signal?: AbortSignal): Promise<{ entries: LedgerEntry[] }>;
  totals(outcome?: string, signal?: AbortSignal): Promise<{ totals: Record<string, CurrencyTotals> }>;
}

const q = (o?: string) => (o ? `?outcome=${encodeURIComponent(o)}` : "");

export function liveApi(c: ApiClient): LiveApi {
  return {
    formulas: (signal) => c.get(LIVE_PATHS.formulas, { signal }),
    questions: (signal) => c.get(LIVE_PATHS.questions, { signal }),
    analysis: (signal) => c.get(LIVE_PATHS.analysis, { signal }),
    insights: (signal) => c.get(LIVE_PATHS.insights, { signal }),
    customer: (id, signal) => c.get(LIVE_PATHS.customer(id), { signal }),
    metrics: (signal) => c.get(LIVE_PATHS.metrics, { signal }),
    agents: (signal) => c.get(LIVE_PATHS.agents, { signal }),
    setKill: (agentId, engaged, reason) => c.put(agentId ? LIVE_PATHS.agentKill(agentId) : LIVE_PATHS.tenantKill, { engaged, reason }),
    run: (id, signal) => c.get(LIVE_PATHS.run(id), { signal }),
    drafts: (status, signal) => c.get(`${LIVE_PATHS.drafts}${status ? `?status=${status}` : ""}`, { signal }),
    draft: (id, signal) => c.get(LIVE_PATHS.draft(id), { signal }),
    editDraft: (id, version, parameters, rationale) => c.put(LIVE_PATHS.draft(id), rationale ? { version, parameters, rationale } : { version, parameters }),
    decide: (id, decision, version, comment) => c.post(LIVE_PATHS.decision(id), comment ? { decision, version, comment } : { decision, version }),
    cancelDraft: (id) => c.post(LIVE_PATHS.cancel(id), {}),
    outcomes: (signal) => c.get(LIVE_PATHS.outcomes, { signal }),
    outcome: (name, signal) => c.get(LIVE_PATHS.outcome(name), { signal }),
    contracts: (signal) => c.get(LIVE_PATHS.contracts, { signal }),
    approveContract: (name, v) => c.post(LIVE_PATHS.approveContract(name, v), {}),
    ledger: (o, signal) => c.get(`${LIVE_PATHS.ledger}${q(o)}`, { signal }),
    totals: (o, signal) => c.get(`${LIVE_PATHS.totals}${q(o)}`, { signal }),
  };
}

export const LiveApiContext = createContext<LiveApi | null>(null);

export function useLiveApi(): LiveApi {
  const v = useContext(LiveApiContext);
  if (!v) throw new Error("useLiveApi must be used inside ApiProvider");
  return v;
}
