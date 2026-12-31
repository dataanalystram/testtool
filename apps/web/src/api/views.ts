/**
 * UI-local view models that are NOT in contracts v0.1.0. Each is either:
 *  - REAL: mirrors a route that exists on main (crates/api), cited below; or
 *  - PLANNED: a shape for a route no backend serves yet, used ONLY by the dev-only MSW mock server and
 *    requested from INT / the owning workstream in the PR report. Never presented as implemented.
 */

/**
 * REAL — `GET /v1/me` in crates/api/src/lib.rs (`async fn me`): the authenticated principal as the API
 * validated it from the bearer token. The browser never sends a tenant; `tenant_id` comes from the token.
 */
export interface ApiMeView {
  subject: string;
  tenant_id: string;
  kind: string;
  roles: string[];
  mfa: boolean;
  /** Markings the API computed from the validated token (OD-10: groups `/axiom-markings/<m>`). */
  markings?: string[];
}

/** PLANNED — unified triage feed (risks, approvals, tasks, agent drafts). Owners: F (risks), G/I (approvals, drafts), I (tasks). */
export type FeedKind = "risk" | "approval" | "task" | "agent_draft";
export type LinkKind = "entity" | "document" | "evidence" | "outcome";

export interface LinkRef {
  kind: LinkKind;
  id: string;
  label: string;
  /** One-line preview shown on hover/focus of an @-link. */
  preview: string;
}

export interface AgentDraft {
  agent: string;
  proposed_action: string;
  rationale: string;
  policy_result: "requires_approval" | "allowed" | "denied";
  risk_class: "low" | "medium" | "high";
}

export interface FeedItem {
  id: string;
  kind: FeedKind;
  title: string;
  summary: string;
  /** Signal = needs a human; Noise = low-priority / informational (Signal vs Noise tabs). */
  signal: boolean;
  tags: string[];
  source: string;
  created_at: string;
  status: "open" | "done" | "reminded";
  links: LinkRef[];
  draft?: AgentDraft;
}
