/**
 * SYNTHETIC triage feed for dev-only mock mode (VITE_AXIOM_MOCKS=1). Invented names only; shaped around
 * the §18 acceptance scenario. Never shown without the MOCK DATA banner; never in production builds.
 */
import type { Paged } from "@/api/contracts";
import type { FeedItem, LinkRef } from "@/api/views";

const L = {
  custA: { kind: "entity", id: "customer-1", label: "Customer A (synthetic)", preview: "Customer · 2 active contracts · ARR band B · owner: account team (mock)" },
  contract: { kind: "entity", id: "contract-7", label: "Contract C-7 (synthetic)", preview: "Contract · renews in 41 days · auto-renew off" },
  ageing: { kind: "evidence", id: "ev-ageing-1", label: "Invoice ageing report", preview: "Evidence · 3 invoices 30+ days overdue, from ERP fixture sync" },
  usage: { kind: "evidence", id: "ev-usage-1", label: "Usage drop analysis", preview: "Evidence · weekly active users −38% over 6 weeks (fixture)" },
  dso: { kind: "outcome", id: "out-dso", label: "Reduce DSO by 5 days", preview: "Outcome · baseline 52 days · target 47 days" },
  playbook: { kind: "document", id: "doc-collections", label: "Collections playbook", preview: "Document · approved reminder templates v2 (synthetic)" },
  custB: { kind: "entity", id: "customer-2", label: "Customer B (synthetic)", preview: "Customer · renewal discount 15% · 1 open support escalation" },
  crm: { kind: "document", id: "asset-crm-accounts", label: "crm.accounts", preview: "Catalog asset · table · certified · CRM fixture" },
} satisfies Record<string, LinkRef>;

const D = (day: string, time: string) => `${day} ${time}`;

export function seedFeed(): FeedItem[] {
  return [
    { id: "f-1", kind: "risk", signal: true, status: "open", title: "Collection risk: Customer A has 3 overdue invoices while usage fell 38%", summary: "Three invoices are more than 30 days overdue and weekly active usage dropped for six weeks running. The contract renews in 41 days with auto-renew off. Explained through the customer → contract → invoices → usage relationships.", source: "Risk Intelligence (mock)", created_at: D("Today", "09:12"), tags: ["finance", "renewal"], links: [L.custA, L.contract, L.ageing, L.usage, L.dso] },
    { id: "f-2", kind: "agent_draft", signal: true, status: "open", title: "Collections agent drafted a payment reminder for Customer A", summary: "The agent drafted a friendly reminder using the approved template and attached the ageing report. It needs your review before anything is sent.", source: "collections-agent v0 (mock)", created_at: D("Today", "09:20"), tags: ["finance", "agent"], links: [L.custA, L.ageing, L.playbook], draft: { agent: "collections-agent v0 (mock)", proposed_action: "Send payment reminder (template R2) to the billing contact of Customer A for invoices INV-1043, INV-1051 and INV-1058; propose a 14-day payment plan.", rationale: "3 invoices are 30+ days overdue; the playbook allows a reminder plus plan at this stage; no open dispute is recorded.", policy_result: "requires_approval", risk_class: "low" } },
    { id: "f-3", kind: "approval", signal: true, status: "open", title: "Approve: pause renewal discount for Customer B", summary: "Revenue agent proposes pausing the 15% renewal discount while a support escalation is open. High-risk class: needs a second approver after you.", source: "Approvals (mock)", created_at: D("Today", "08:47"), tags: ["renewal", "pricing"], links: [L.custB], draft: { agent: "revenue-agent v0 (mock)", proposed_action: "Pause the 15% renewal discount on Customer B's renewal quote until escalation ESC-88 is resolved.", rationale: "Policy RV-3 suspends discretionary discounts during open P1 escalations.", policy_result: "requires_approval", risk_class: "high" } },
    { id: "f-4", kind: "task", signal: true, status: "open", title: "Verify the renewal date on Contract C-7 against the signed PDF", summary: "The CRM and ERP disagree on the renewal date by 30 days. Confirm which source is right before the risk score is trusted.", source: "Data Quality (mock)", created_at: D("Yesterday", "17:05"), tags: ["data-quality", "renewal"], links: [L.contract, L.crm] },
    { id: "f-5", kind: "risk", signal: true, status: "open", title: "Margin risk: implementation hours 22% over plan on Project P-3", summary: "Logged hours exceed the fixed-fee plan; forecast margin drops below the 30% floor if the trend holds for two more weeks.", source: "Financial Intelligence (mock)", created_at: D("Yesterday", "11:30"), tags: ["finance", "delivery"], links: [L.dso] },
    { id: "f-6", kind: "task", signal: false, status: "open", title: "ERP connector recovered after an automatic retry", summary: "The ERP fixture sync failed once at 02:10 and succeeded on retry. No data gap detected.", source: "Connectors (mock)", created_at: D("Today", "02:14"), tags: ["connectors"], links: [] },
    { id: "f-7", kind: "task", signal: false, status: "open", title: "2 catalog assets have no owner", summary: "erp.invoices and usage.daily_active have no assigned owner. Low priority; assign when convenient.", source: "Data Catalog (mock)", created_at: D("Yesterday", "08:00"), tags: ["data-quality"], links: [L.crm] },
    { id: "f-8", kind: "agent_draft", signal: false, status: "open", title: "Glossary agent suggests a definition for “Active customer”", summary: "Suggested from usage of the term across 4 assets. Informational until a data steward reviews it.", source: "glossary-agent v0 (mock)", created_at: D("Mon", "15:40"), tags: ["glossary", "agent"], links: [L.crm], draft: { agent: "glossary-agent v0 (mock)", proposed_action: "Define “Active customer” as an account with ≥1 weekly active user in the last 28 days.", rationale: "Matches 3 of 4 existing asset descriptions.", policy_result: "allowed", risk_class: "low" } },
  ];
}

export const linkables: Paged<LinkRef> = { items: Object.values(L), next_cursor: null };
