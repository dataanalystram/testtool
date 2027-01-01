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

/**
 * REAL — `GET /api/v1/feed` (crates/api/src/outcomes.rs, crates/outcomes/src/feed.rs `FeedItem`): M4 insights and M6
 * outcome breaches classified Signal / Noise by the server rule `axiom.feed_rules/v1`, per caller (hidden == missing).
 * The dev-only mock feed uses the same shape without `rule` / `label` / `markings`.
 */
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
  /** The server rule that decided `signal` (e.g. `risk_high`, `outcome_breached`, `opportunity`). */
  rule?: string;
  rules_version?: string;
  /** M4 label of the underlying result: FACT / DERIVED / INFERRED / PREDICTED. */
  label?: string;
  /** Markings of everything the item was computed from (the caller holds all of them). */
  markings?: string[];
  remind_at?: string;
}

export interface FeedPage {
  items: FeedItem[];
  rules_version?: string;
  next_cursor?: string | null;
}

/**
 * REAL — Home feed tags and notes (M14A, crates/api/src/feed_annotations.rs, migration 20270116000001):
 * `GET /feed/annotations`, `PUT|DELETE /feed/{id}/tags/{tag}`, `POST /feed/{id}/notes`.
 * `FeedItemRef` / `FeedTag` / `FeedNote` / `NoteVisibility` mirror contracts 0.3.0 `feed.rs` (PR #29, not merged
 * yet; the API keeps the same mirror in its `contract_shim`). Swap to the generated contract types when it merges.
 */
export interface FeedItemRef {
  kind: string;
  id: string;
}

/** `private`: only the author. `tenant`: everyone in the tenant who can see the item. */
export type NoteVisibility = "private" | "tenant";

export interface FeedTag {
  tenant_id: string;
  item: FeedItemRef;
  /** `^[a-z0-9][a-z0-9_-]{0,63}$` */
  tag: string;
  tagged_by: string;
  tagged_at: string;
}

export interface FeedNote {
  id: string;
  tenant_id: string;
  item: FeedItemRef;
  body: string;
  visibility: NoteVisibility;
  author: string;
  created_at: string;
  updated_at?: string | null;
}

/** A mention as the reader receives it: the link, or only the fact that one was withheld from them. */
export type NoteMention = { kind: string; id: string; label: string } | { restricted: true };

export interface FeedTagView {
  tag: FeedTag;
  /** Only the tagger may remove a tag (the API refuses anyone else with 404). */
  by_me: boolean;
}

export interface FeedNoteView {
  note: FeedNote;
  by_me: boolean;
  mentions: NoteMention[];
}

export interface FeedAnnotations {
  tags: FeedTagView[];
  notes: FeedNoteView[];
}

export interface NewFeedNote {
  body: string;
  visibility: NoteVisibility;
  mentions: FeedItemRef[];
}
