# GDPR, EU AI Act and EU Data Act — Axiom Analysis

> **Status: READINESS WORKING DRAFT — reviewed 2026-12-30. Not legal advice.** Every control referenced is **Not tested**. Each conclusion marked **[lawyer]** must be confirmed in writing by qualified EU counsel before it is relied on externally. Nothing here states that the provider or Axiom complies with any law.

Internal source analysed: `specs/MOTHER_E2E_ARCHITECTURE_PDF.md` (owner, 28 Dec 2026 — "Security, in plain words", "Personal data", "Bring your own", "What must be true before real data goes in", "The 2027 rules"). External sources and review dates: `docs/research/COMPLIANCE_SOURCES.md`. Control IDs refer to `compliance/control_matrix.csv`.

---

## 1. GDPR roles

| Processing | The provider's role | Customer role | Notes | Controls |
|---|---|---|---|---|
| Customer data pulled from customer tools (CRM, CS, support, billing) into the customer's own Axiom data plane | **Processor** (Art.28) | Controller | Processing only on documented instructions in the DPA; the provider must not use it for its own purposes (product analytics, cross-customer model training) or it becomes a controller for that purpose | AX-PRIV-001, AX-PRIV-008 |
| Training/fine-tuning on one customer's data "when they ask" (MOTHER_E2E §Training) | Processor, only if done solely for that customer on its written instruction and the result is not reused | Controller | Needs an explicit DPA instruction, a DPIA update and separation of resulting weights per tenant | AX-AIG-012, AX-PRIV-005 |
| The provider's own staff, prospects, customer admin users' account data, billing, support tickets to the provider, website | **Controller** | — | Own RoPA entries, privacy notice, lawful bases | AX-PRIV-002, AX-PRIV-003, AX-PRIV-009 |
| Audit logs of customer users' actions in Axiom | Processor (customer's instruction), with a narrow controller purpose for the provider's own security monitoring | Controller | State the security-monitoring purpose in the DPA and privacy notice | AX-LOG-001, AX-LOG-006 |
| Sub-processing | Google Cloud EMEA Limited (hosting, Secret Manager, Cloud SQL, Vertex AI), model providers reached through Vertex AI, any managed identity host | — | Subprocessor list + advance notice of changes with objection right | AX-SUP-007, AX-PRIV-008 |

**Lead supervisory authority:** the Data Protection Commission (Ireland), on the assumption that the provider's main establishment is in Ireland **[lawyer — confirm establishment]**.

### Data minimisation already in the design (strong point — keep it)

The April-2027 design (MOTHER_E2E §Personal data) asks each tool only for fields on a written list (notes, messages and ticket text excluded), does not load customer contact people, never shows the account owner's name to the AI (code fills a placeholder) and refuses files with extra columns. This is data protection by design (Art.25) and should be enforced as code: a per-connector field allowlist checked in CI and at ingest (AX-PRIV-004, AX-PRIV-011, AX-DATA-005).

## 2. DPIA

- **The provider as processor** must help each controller with its DPIA (Art.28(3)(f)). Deliverable: a *DPIA support pack* per release — data inventory by field, flows, locations (europe-west1), subprocessors, retention, security measures, AI use and its limits, residual risks.
- **Is a DPIA required?** Likely yes for many customers: new technology (generative AI) applied to business-relationship data at scale. The DPC publishes a list of processing types requiring a DPIA; customers must apply it. The provider should also run its **own DPIA** on the reference deployment so the pack is not theoretical **[lawyer]**.
- **DPIA outline (to store as a versioned record linked to `risk_register`):** purpose and necessity; field-level data inventory; data subjects (customer staff named as account owners, end-customer contacts only if a connector later loads them); AI processing (prompt contents, model, location, retention: exact prompts/answers 90 days, text sent to AI not kept by default); risks (cross-tenant leakage, prompt-injection exfiltration, inaccurate AI statements about a company that reflect on a named person, excessive retention, third-country access); measures (separate data plane per customer, RLS, field allowlist, placeholders, label + mark, human sampling weekly); residual risk; DPO opinion; sign-off.
- Trigger re-assessment when Axiom starts reading free text (emails, tickets) — MOTHER_E2E lists PII scanning and a hostile-text filter only "when the product starts reading free text" (AX-RISK-004, AX-PRIV-005).

## 3. Retention and erasure (proposed, not approved)

Internal proposal (AX-DATA-007): connector keys until disconnect; original records 13 months (longer only while a kept fact relies on them); facts/history/decisions for contract term + ≥ 30 days to collect; exact AI questions/answers 90 days, never in general logs; text sent to the AI not kept by default; backups deleted 30 days after server deletion; an individual erasure request overrides history retention.

Gaps: needs DPO/legal approval; bitemporal history must support true erasure (not only a superseding row) for personal data; backups and Google's internal deletion tail (up to ~180 days per internal doc) must be disclosed in the DPA; reconcile with the Data Act retrieval period (Section 6).

## 4. Breach notification — the provider's 24-hour promise vs the legal 72 hours

| Obligation | Who | Deadline | Clock starts |
|---|---|---|---|
| GDPR Art.33(1) notify the DPC | Controller (customer, or the provider for its own data) | Without undue delay and where feasible within **72 hours** | Controller becomes **aware** of the breach |
| GDPR Art.33(2) notify the controller | Processor (the provider) | **Without undue delay** (no fixed hours in law) | Processor becomes aware |
| GDPR Art.34 inform data subjects | Controller | Without undue delay when high risk to individuals | — |
| **The provider's contract (internal decision)** | The provider → customers | **24 hours** | The provider **confirms** the breach |
| DORA initial notification (only for financial-entity customers) | The financial entity → its authority | ≤ 4 h after classifying as major, and ≤ 24 h after awareness (Del. Reg. 2025/301 Art.5) | FE awareness |

Analysis:
- The 24h promise is stricter than the law's processor duty and leaves the controller ≥ 48h inside its own 72h window — good for customers and a strong sales point (AX-INC-007).
- **Gap 1 — "confirmed" vs "aware".** GDPR clocks run from awareness, not confirmation. A long investigation before "confirmation" could make the provider late under "without undue delay" even while meeting its own 24h. Define in the DPA: *initial notice within 24h of the provider becoming aware of a likely personal-data breach affecting the customer, updates as facts are confirmed* **[lawyer]**.
- **Gap 2 — no 24×7 monitoring.** MOTHER_E2E says the provider will not promise round-the-clock watching. That is honest, but detection latency then sits outside the 24h. State detection hours in the DPA and security description; automate high-severity alerts (every read of a connector secret raises an alert) to reduce latency.
- **Gap 3 — DORA customers.** A financial entity may need information within hours for its own 4h/24h reporting. Offer an FE addendum with a faster initial-information commitment (Section 8 of `DORA_APPLICABILITY.md`).
- The proposed GDPR "digital omnibus" change (96h, high-risk breaches only) is **still a proposal as of 2026-12-30**; the 72h rule applies (AX-INC-003).

## 5. EU AI Act classification

Legal basis: Regulation (EU) 2024/1689 as amended by **Regulation (EU) 2026/1744 (Digital Omnibus on AI)** of 8 July 2026, OJ L 24.7.2026, in force 27 July 2026.

### 5.1 Key application dates (verified 2026-12-30)

| Date | What applies | Relevance to Axiom |
|---|---|---|
| 2025-02-02 | Chapters I–II: definitions, AI literacy (Art.4, wording amended by 2026/1744), prohibited practices (Art.5) | Staff AI literacy (AX-HR-003); prohibited-practice screening (AX-AIG-007) |
| 2025-08-02 | GPAI model obligations (Chapter V), governance, penalties | Obligations sit with model providers; the provider is a downstream integrator (AX-AIG-009) |
| 2026-08-02 | General date of application incl. **Art.50 transparency** | Marking of AI-generated summaries (AX-AIG-013) |
| 2026-12-02 | New Art.5 prohibitions added by 2026/1744 (non-consensual intimate content, CSAM) | Out of Axiom's purpose; covered by AUP + intake screening |
| **2027-12-02** | High-risk obligations for **Annex III** systems (Art.6(2)), e.g. employment (point 4), creditworthiness of natural persons (point 5(b)) | Axiom must stay outside — AX-AIG-014 |
| 2028-08-02 | High-risk obligations for Annex I product-safety systems (Art.6(1)) | Not relevant |

### 5.2 Roles

- **Provider** of the Axiom AI system(s) placed on the EU market under the provider's name (explanation writer, discovery, agents). Customers are **deployers**.
- **Downstream provider** integrating third-party GPAI models (Claude Sonnet/Haiku via Google Cloud). The provider does not become a GPAI *model* provider by prompting or retrieval. Fine-tuning a GPAI model for a customer could make the provider a provider of a *modified* model if the modification is substantial; the Commission's GPAI guidelines (July 2025) use a compute-share indicator — assess before offering fine-tuning **[lawyer]**.

### 5.3 Classification (draft)

| Use case | Draft class | Reasoning | Control |
|---|---|---|---|
| Account explanation writer (assesses customer *companies*, writes one explanation from a prepared brief) | **Not high-risk; limited-risk transparency duties** | Not listed in Annex III; assesses organisations, not natural persons; no employment use | AX-AIG-008, AX-AIG-013 |
| Schema/ontology discovery and small classifiers | Minimal risk | Internal analytical processing of metadata | AX-AIG-008 |
| Agents (post-launch, read-only tools first) | Depends on customer configuration | A customer could repurpose an agent to rank employees (Annex III(4)) or assess sole traders' creditworthiness (Annex III(5)(b)) — blocked by intake, templates and AUP | AX-AIG-007, AX-AIG-014 |
| Any employee scoring/monitoring | **Prohibited by the provider's policy** (would be high-risk from 2027-12-02) | MOTHER_E2E: "never scores employees"; listed under "Not at all" | AX-AIG-014 |

Written classification by counsel is an open action (internal doc says "a lawyer should confirm the classification in writing").

### 5.4 Article 50 marking and disclosure

- **Art.50(2):** providers of AI systems generating synthetic text must mark outputs in a machine-readable, detectable format. The Commission's Art.50 guidelines (OJ C/2026/6005, 12.11.2026) treat AI-generated **summaries** of text as semantic changes that require marking, while internal analytical processes that only extract/structure data without summarising fall outside. Axiom explanations are summaries → marking likely applies **[lawyer]**.
- **Implementation (AX-AIG-013):** visible "Written by AI" label in UI; `ai_generated=true` + provenance (model, prompt version, source record IDs) in API responses; embedded machine-readable mark in exports (metadata / content-credential style manifest), following the Code of Practice on transparency of AI-generated content (assessed adequate by the Commission 2026-07-08).
- **Art.50(1):** if an agent converses with people (chat), users must be told they are interacting with AI unless obvious.
- **Art.50(4)** (text published to inform the public) does not fit internal B2B explanations.

## 6. EU Data Act — cloud switching and exit (Chapter VI)

Regulation (EU) 2023/2854 applies since **2025-09-12**, including to existing contracts. As a provider of a data processing service (SaaS on cloud infrastructure), the provider must offer switching. Applicability to Axiom **[lawyer]** (internal doc already flags this).

| Data Act requirement (paraphrased, Art.25 and related) | the owner's plan (MOTHER_E2E) | Gap |
|---|---|---|
| Customer gives notice; notice period **max 2 months** | Not addressed | Add notice clause |
| **Transitional period max 30 calendar days** after notice period, during which the service continues and the provider assists switching (extendable to max 7 months if technically unfeasible, with justification within 14 working days) | "Access to its tools is cut the same day" | Cutting connector access on day 1 is fine only if the customer chooses it; the service and switching assistance must remain available through the transitional period |
| **Data retrieval period ≥ 30 calendar days** after the transitional period | "Data stays available to collect for at least 30 days" | Matches — but this is the *last* phase, not the whole sequence |
| Export of all exportable data and digital assets in a structured, commonly used, machine-readable format, incl. metadata | Not specified | Tenant export API covering records, facts/history, decisions, ontology/mappings, audit (AX-CLD-011, AX-DORA-007) |
| Full erasure after the retrieval period | "Delete the server, backups 30 days later; Google up to ~180 days" | Erasure must start only after retrieval ends; disclose backup and provider deletion tail; issue a deletion certificate |
| Switching/data-egress charges: reduced, cost-based only until **2027-01-12**, **abolished from 2027-01-12** | Not addressed | Price list must show no switching charges from 2027-01-12 |
| Pre-contract information on procedures, formats, known restrictions; register of data structures | Not addressed | Publish an exit/switching information page in the trust portal |

**The gap in the owner's plan:** the "30 days then delete" design covers only the retrieval period. The legal sequence is *notice (≤2 months) → transitional period (≤30 days, service continues, switching assistance) → retrieval period (≥30 days) → erasure*. A customer leaving could otherwise lose service and assistance up to three months early. Fix in the MSA/DPA and in the offboarding workflow (`offboarding_records` for customers, deletion starts only after `retrieval_ends_at`).

## 7. Data residency — Belgium (Google Cloud europe-west1)

- Internal decision: customer secrets, original records, facts/history and exact AI prompts/answers are stored in **europe-west1 (St. Ghislain, Belgium)**; AI text is processed in the EU with models that do not keep prompts by default; Claude Opus 5.6 is avoided for customer text because of up-to-30-day default prompt retention (internal claim, **not independently verified**) (AX-CLD-010).
- Enforce as code: OpenTofu pins the region; Organisation Policy resource-location constraint limited to approved EU locations; CI test that every resource (Cloud SQL, backups, GCS, Secret Manager, Cloud Run, **Cloud Logging buckets**, Artifact Registry) reports an approved location. Log buckets and some managed services default to global/multi-region unless configured — test, do not assume.
- **Residency ≠ sovereignty.** Google Cloud EMEA Limited is an Irish entity with a US parent; remote support access and third-country government access requests remain risks for the transfer assessment and the Data Act's safeguards against unlawful third-country access to non-personal data (Art.32). Record in the TIA and subprocessor register (AX-PRIV-007).
- Open: second backup/DR region not chosen (must also be EU); confirm the Vertex AI endpoint region actually used for each model.

## 8. Actions before real customer data (combined with MOTHER_E2E gate)

1. Signed MSA + DPA with Art.28(3) terms, 24h breach notice wording fixed (Section 4), subprocessor list, Data Act switching clauses (Section 6).
2. DPIA support pack v1 and the provider's own DPIA.
3. RoPA (controller and processor records).
4. Counsel's written AI Act classification and Art.50 marking opinion.
5. Retention schedule approved by DPO.
6. Region enforcement test and TIA.
7. Exit drill: notice → transitional → retrieval → erasure, timed and evidenced.
