# UX patterns from vendor videos

Reviewed 2026-12-30. Method: browser frame captures (paused, controls hidden, described in notes — no image files kept) plus transcripts where available. YouTube downloads were bot-blocked, so `tools/video-understanding/vu.py` never completed a run; timestamps below are the **captured** times, which sometimes differ from the requested seek because of ads or speaker shots. Transcripts for IF0ZHmscRXM, bPGnvfyMuxE, vlPATxGllFg and _b2qsKz_Ifk were fetched in run 1 but are **no longer on disk** (sandbox reset); only the AIUC/Intercom transcript (XwN5JcxzsE0) remains. Walkthroughs below therefore rest on frame notes, run-1 findings and that one transcript. Everything is paraphrased; nothing from the videos is committed.

## 1. Per-video walkthroughs

### 1.1 Palantir Developers — "Developer Deskside: map-based workflows with Workshop" (https://www.youtube.com/watch?v=bPGnvfyMuxE)
| Time | What is on screen (paraphrased) | Pattern |
|---|---|---|
| 20:47 | Ontology Manager "Create a new object type" modal: left stepper **Datasource → Metadata → Properties**; step 2 "choose primary key and title"; note that all datasource columns map to properties by default; list of 7 columns with a "map all columns" toggle; Skip/Back/Create. Behind it the object-type page tabs Overview / Properties / Security / Datasets / Capabilities | Wizard from data source to typed entity; defaults do the work, user picks PK + title |
| 27:42 | Link/property configuration side panel: **Cardinality One/Many**, **Foreign key** picker with searchable property list showing type and status per candidate (warning icons); second panel for target object type, primary key, API name (inline invalid state), visibility, type classes. Header shows "5 edits", Discard, Save, status Experimental, RID "set on save" | Pending-edit counter + explicit save; inline validation; status badge on every resource |
| 32:36 | Workshop app "Subway Station Issues Manager": filter panel with histograms (LINE values with counts, STATUS Open 1,928), map widget, right-hand widget config (applies to object type, histogram sort, values shown, allow users to add filters, output variable, Scenarios section); version v0.1.0, Save and publish | Object-set → filter → map/table; configuration panel bound to object types; app versioning |

### 1.2 Palantir DevCon 5 — "Deep Dive: Advanced Ontology" (https://www.youtube.com/watch?v=_b2qsKz_Ifk)
| Time | On screen | Pattern |
|---|---|---|
| 5:06 | Talk deck aside on general software design (DRY, open/closed, PECS) | Ontology design treated as software design |
| 10:26 | "Interfaces" slide: DDD abstraction, DRY, open/closed via marketplace-installable interfaces; composition via multi-inheritance (a sports arena *is a* building *and* schedulable) | Interfaces for reusable, closed-for-modification packages |
| 18:10 | "Derived Properties": side-panel tabs General / Source / Display / Interaction / Dependents; source type Datasource / User edits / **Linked objects (read-only)**; aggregation Collect list / Count, limit 10; card diagram of a lead and their reports with derived counts | Derived values visibly marked read-only; dependents tab for impact |
| 21:46 | "Levels of Security — Level 4: Entity Resolution": patient table with near-duplicate records (Diana/Diane Mercer) and notes cells shaded green/yellow/red to show cell-level visibility | Entity resolution and cell-level security shown together |

### 1.3 Palantir — Ontology Overview (YDAxITCNcko) and DevCon 5 Ontology Foundations (dz20P3j3GMc)
Run-1 notes only: 2 and 3 frames respectively; Foundations showed a scenarios/approvals app and governance of a voice agent. No detail retained — **re-capture before relying on it**.

### 1.4 Databricks — "UC Governance, Enterprise Context, and Ontology" (https://www.youtube.com/watch?v=HaxA4_SenZA)
Stage interview, **no product UI at any captured time** (4:04, 4:25, 5:01, 8:12, 11:40). Chapter chips seen: "Unstructured Knowledge: Connecting Slack, Confluence, SharePoint" (8:12) and **"Onto-Rank: Certification and Trust Signals"** (11:40). The Onto-Rank chapter title matches the documented authority ranking (certification, popularity, author) in Unity Ontology docs.

### 1.5 Databricks — governing AI agents (IF0ZHmscRXM), lineage (RpJR8CiqtqQ), metrics (KSBfboTy0jI)
Run-1 notes: Catalog Explorer and a governed-context notebook (2 frames); two lineage slides; one metrics frame from a third-party re-upload (low trust). Detail not retained.

### 1.6 Celonis — "Process Intelligence Graph: AI-Powered Process Digital Twins" (https://www.youtube.com/watch?v=vlPATxGllFg)
| Time | On screen | Pattern |
|---|---|---|
| 1:00 | **Data Modeling Assistant**: conversation list on the left; AI recommendations (suggested business objects such as Company, Product, Order, Cost center; tip to upload a process diagram); prompt "give me a data model for quality management"; right panel empty state "start building types from AI", note that by default all tables in the data pool inform the result; Cancel/Save; gated to teams that accepted AI terms | AI drafts types from the whole data pool; human saves; explicit AI-terms gate |
| 2:10 | Architecture graphic: stacked layers **Business Context** over **Process Data** under a process globe | Context layer over event data |
| 3:00 | Studio > Data for an OrderManagement space: tabs Data (36), Event Logs (4), Metrics (12), Augmented Attributes (2), Filters, Triggers; event-log table (name, ID, **lead object**, included events, output, source) with "n events · 2 entities" chips; Create Event Log / Create Knowledge / Create version / **Deploy**; side card of AI-recommended KPIs | Counts on tabs; explicit versions and deploy; AI-suggested KPIs as cards, not auto-applied |

### 1.7 van der Aalst Celonis intro (w1M-kHVpvBU) and Atlan search & discovery (ip5owgfZLlU)
Run-1: 3 frames each; not retained in detail. Two Atlan-hosted demo MP4s (glossary, lineage) were found with transcripts but **not processed**. RGO0fVfsxJU was blocked.

### 1.8 AIUC × Intercom — AIUC-1 certification interview (XwN5JcxzsE0, transcript on disk)
| Time | Point (paraphrased) | Implication |
|---|---|---|
| 0:32–1:30 | Intercom already held SOC 2 and ISO 42001; the CISO says SOC 2 is broad data-handling, ISO 42001 is AI-management, neither tests the specific agent product | Axiom's compliance portal should map controls to the agent product itself (directive §8) |
| 2:17–3:50 | AIUC-1 testing differs: recurring third-party red-teaming of the agent, retested quickly, linked to real incidents and new research | Budget recurring adversarial evals, not one-off pen tests |
| 3:52–4:39 | Certification shortened sales cycles by cutting security due diligence; team more confident in controls for hallucination and prompt injection | Evidence export for buyers is a sales feature |
| 6:13 | A prospect (SentinelOne) asked about AIUC-1 during due diligence | Enterprise buyers already ask for agent-specific assurance |

## 2. Implications for Axiom screens (assumptions)

### Ontology Studio
- Wizard: **Source → Keys & title → Properties → Review** (Palantir 20:47), defaulting to mapping every discovered field and letting the user exclude.
- Global **pending-changes counter + Review/Save** with errors vs warnings (Palantir 27:42; docs P15) → saves create a `change_proposal`, not a direct write.
- Status badge on every type (experimental/active/promoted/deprecated).
- AI assistant panel that drafts entity types and mappings from the connected sources (Celonis 1:00) — output lands as **inferred** drafts with evidence, never published directly (contrast: Databricks Genie Code edits apply without confirmation).
- "Dependents" tab on each property/type for impact analysis (Palantir 18:10).
- Health panel: questions needing the ontology, retrieved vs cited, review queue (Databricks Ontology Manager docs).

### Knowledge Graph
- Start from an object set with histogram filters, then expand neighbours one level at a time (Palantir 32:36; Databricks lineage graph opens one level by default).
- Derived and inferred edges drawn differently (dashed) and labelled read-only; masked nodes for entities the viewer cannot see.
- Table alternative for every graph view (directive §23 accessibility).

### Catalog
- Tabs with counts (Celonis 3:00: Data, Event Logs, Metrics, …) per source/domain.
- Certification badge and "trust" ordering visible in search (Databricks Onto-Rank chapter; certification docs).
- Domain map as the landing view (Databricks Ontology Manager).

### Action Approvals
- Show the action's preconditions as a checklist with the failing condition's message (Palantir submission criteria).
- Every agent-proposed action shows: proposer (agent + version), data used, policy result, risk class, dry-run diff; buttons Approve / Edit / Reject with required reason (Mother doc: "do nothing" always an option).
- Scenario/sandbox mode for trying actions before committing (Palantir Workshop Scenarios, execution context).

### Evidence
- Per fact: source system, record id, captured time, value, disagreeing sources side by side (Mother doc's brief format).
- Exportable evidence pack per action/outcome for buyers and auditors (AIUC × Intercom).
- Cell-level redaction applied to evidence views as well (Palantir 21:46).

## 3. Gaps
- Re-run `vu.py` on vendor-hosted MP4s (Atlan glossary/lineage demos) when a non-shared machine is available.
- Re-capture the Palantir Foundations and Databricks agent-governance videos; current notes are too thin.
