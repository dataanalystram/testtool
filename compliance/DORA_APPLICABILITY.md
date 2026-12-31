# DORA Applicability — Axiom

> **Status: READINESS WORKING DRAFT — reviewed 2026-12-30. Not legal advice.** All controls **Not tested**. The provider does not claim DORA compliance; DORA obligations fall on financial entities, and the provider supports them contractually.

Regulation (EU) 2022/2554 (Digital Operational Resilience Act) applies since **2025-01-17**. Sources: `docs/research/COMPLIANCE_SOURCES.md`. Controls: AX-DORA-001..007 plus mapped controls in `control_matrix.csv` (88 DORA references).

## 1. Is the provider in scope?

| Question | Answer | Consequence |
|---|---|---|
| Is the provider a financial entity (Art.2(1))? | No (software company) | DORA does not apply to the provider directly |
| Is the provider an ICT third-party service provider to financial entities? | **Yes, whenever an EU bank, insurer, investment firm, payment/e-money institution, CASP etc. uses Axiom** | The FE must apply DORA's ICT third-party risk rules (Art.28–30) to the provider; the provider must accept specific contract terms and support the FE's register, incident reporting, testing and exit |
| Could the provider be designated a critical ICT third-party provider (CTPP, Art.31)? | Not realistically at current scale | Designation follows the ESAs' criticality assessment of systemic importance; the 2026 list (published 16 Dec 2026) names 19 large providers |
| Is the provider's own infrastructure provider a CTPP? | **Yes — Google Cloud EMEA Limited is on the ESAs' 2025 and 2026 CTPP lists** (EBA Lead Overseer for 2027) | The provider can point FE customers to Google's DORA materials and oversight status; it does not remove the provider's own obligations to the FE |
| Does Axiom support a *critical or important function* of the FE? | The FE decides. Customer-success/revenue intelligence is usually **not** a critical or important function, but the FE may classify it otherwise | If yes, the stricter Art.30(3) terms and subcontracting rules (Del. Reg. 2025/532) apply |

## 2. What the provider must be ready to provide

| DORA source | What the FE needs from the provider (paraphrased) | Axiom control | Evidence |
|---|---|---|---|
| Art.28(1)–(2) ICT third-party risk strategy | Due-diligence answers, security documentation, certifications/reports (none yet — say so) | AX-DORA-001, AX-SUP-002 | Trust portal pack |
| Art.28(3) register of information (ITS 2024/2956) | Legal entity identifier, service description, data locations, subcontractors in the ICT supply chain, contract dates | AX-DORA-004, AX-SUP-001 | Register export from `subprocessors` |
| Art.28(8) exit strategies | Documented exit plan, data export, transition support | AX-DORA-007, AX-CLD-011 | Exit drill evidence (aligns with Data Act sequence) |
| Art.30(2) contract terms for all ICT services | Clear service description; data processing and storage locations; availability, integrity, confidentiality provisions; access/recovery/return of data on insolvency or termination; service levels; assistance in ICT incidents at pre-agreed cost; cooperation with authorities; termination rights; participation in FE security awareness and training | AX-DORA-002 | DORA addendum template |
| Art.30(3) extra terms where a critical or important function is supported | Full SLAs with precise performance targets; notice periods and reporting of developments; business-contingency plans and testing; participation in the FE's TLPT; unrestricted access, inspection and audit rights; exit strategies with a mandatory transition period | AX-DORA-002, AX-DORA-006 | Addendum + BC/DR test reports |
| Art.29 / Del. Reg. 2025/532 subcontracting | Transparency of the subcontractor chain (Google Cloud, model providers), notice of material changes, FE objection right | AX-DORA-003, AX-SUP-007 | Subprocessor change notices |
| Art.19 + Del. Reg. 2025/301 incident reporting by FE | Initial info fast enough for the FE's **initial notification ≤ 4h after classification as major and ≤ 24h after awareness**; intermediate report ≤ 72h after initial; final ≤ 1 month after intermediate | AX-DORA-005, AX-INC-007 | Incident records with `customer_notified_at` |
| Art.24–27 resilience testing / TLPT (Del. Reg. 2025/1190) | Participate in FE testing (pooled testing possible) | AX-DORA-006 | Test participation records |

## 3. Gaps

1. **Incident timing.** The provider's contractual 24h-from-confirmation customer notice (AX-INC-007) may be too slow for an FE that must notify within 4h of classifying a major incident. Offer an FE addendum: initial information within a short fixed window (e.g., 4 business hours) of the provider becoming aware of an incident affecting that FE's service, with honest disclosure that the provider does not run 24×7 monitoring **[decision for the provider + counsel]**.
2. **Audit and access rights** (Art.30(3)) conflict with a small team's capacity — offer pooled audits and the (future) SOC 2/ISO reports as primary assurance.
3. **Exit** must cover a transition period that suits the FE; align with the Data Act sequence (`GDPR_AND_AI_ACT.md` §6).
4. **Register of information data** (LEI, service type codes) not yet prepared.
5. **BC/DR evidence** (restore drills, RTO/RPO) not yet produced (AX-BCDR-001..004).
6. DORA-related mappings are design-only; none tested.

## 4. Decision tree for sales/legal intake (AX-DORA-001)

1. Is the customer an EU financial entity under DORA Art.2(1)? → No: standard terms. Yes: continue.
2. Attach DORA Art.30(2) addendum; collect register-of-information fields.
3. Does the customer classify Axiom as supporting a critical or important function? → Yes: Art.30(3) addendum, subcontracting disclosures, BC test participation, enhanced exit plan.
4. Record in `regulatory register` (AX-GOV-010) and tag the tenant `dora_fe=true` so incident workflow uses the FE notification path.
