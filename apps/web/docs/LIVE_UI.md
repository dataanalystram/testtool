# Live workspace UI (frontend/live-v1)

Home feed, Agents / Approvals, Financial / Risk Intelligence and Outcomes on the REAL `/api/v1` routes
(crates/api/src/{outcomes,agents,intelligence}.rs). The dev-only MSW mocks remain only behind
`VITE_AXIOM_MOCKS=1` (production builds refuse them). Design language follows the Macro-inspired brief
(keyboard-first triage, list + reading pane splits, agent panel beside content); no Macro code is used.

| Screen | Routes | Notes |
|---|---|---|
| Home (`/`) | `GET /feed`, `POST /feed/{id}/done`, `POST /feed/{id}/remind {remind_at}` | Signal / Noise and `rule` come from the server (`axiom.feed_rules/v1`); done / remind are optimistic and rolled back on any error, the server's problem is shown. Remind = tomorrow 09:00 local. Tags and notes have no API: kept in the browser session and labelled as such. @-link targets are the links on visible feed items. |
| Agent panel (Home, `A`) | `GET /agents/drafts` + draft review | Open drafts for the caller, reviewable in place. |
| Approvals (`/automation/approvals`) | `GET /agents/drafts?status=`, `GET/PUT /agents/drafts/{id}`, `POST .../decision {decision, version, comment}`, `POST .../cancel` | Dry-run diff table; requester edits with the draft `version`; reviewer decisions. "Approval needs a second human with MFA" is stated, and every refusal is rendered from problem+json (status, code, correlation id). |
| Agents (`/agents`) | `GET /agents`, `PUT /agents/{id}/kill-switch`, `PUT /agents/kill-switch`, `GET /agents/runs/{id}` | Kill switch state per agent; engage / release (MFA admin only, server decides). Runs: no list route exists, so runs are those reachable through visible drafts. |
| Financial Intelligence | `GET /intelligence/analysis`, `/questions`, `/formulas`, `/metrics` | Exposure (F-EXP-OVERDUE DERIVED, F-EXP-CVAR INFERRED), concentration, margin; each with its explanation (statement, parameters, typed inputs). Inferred / predicted links listed apart, "not counted in any total". Metric list with certified badge. The M1 exposure use case stays below. |
| Risk Intelligence | `GET /intelligence/insights`, `/analysis`, `/customers/{id}` | Risks and opportunities, renewal risk with signals, predictions shown separately (none deployed), expansion. |
| Outcomes | `GET /outcomes`, `/outcomes/{name}`, `/outcomes/contracts`, `/outcomes/ledger`, `/outcomes/ledger/totals`, `POST /outcomes/contracts/{name}/versions/{v}/approve` | Progress (status, baseline, target, latest, progress bp), attribution (labels, caveats, assumptions), ledger totals per currency in fact-certified / fact-uncertified / estimated buckets (never summed across), contracts read with an honest "needs an MFA finance approver" state. |

## CI seed (apps/web/e2e/api-host/src/agents_seed.rs)
Public store / runtime APIs only, before the API starts: the synthetic dataset (`usecase::seed`), the tenant
policy (`default_policy` + `agent_grants`: ontology admins use agents; analysts read agents and their own
drafts; reviewers / agent admins are MFA `axiom_admin`), the agent profile (`Enforcer::bootstrap_policy`), a
synthetic agent (`registry::register`), one run for the e2e admin and ONE draft produced exactly as the worker
does after a model turn (`exec::dry_run` under the agent session, `store::insert_draft` bound to the agent).
The proposal is scripted (no model call). The e2e outcome, metric and contract are created over HTTP by the
admin in `e2e/workspace.spec.ts`.

## Missing APIs (requested)
- G: `GET /agents/runs` (list runs visible to the caller); a reason code in decision refusals the caller may
  learn (e.g. `mfa_required`, `self_approval`) instead of the generic `forbidden`.
- H: per-item feed state for tags/notes (or a shared tags/notes API with INT); feed item links to the
  insight's subject objects.
- INT/F: a links / @-mention search API across entities, documents, evidence and outcomes (`/links` is planned).
