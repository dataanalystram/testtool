# Compliance Sources Register — Wigmore Axiom

Reviewed 2026-12-30. This register lists the sources behind `compliance/`. Standards are cited by clause or criterion ID only. ISO and AICPA texts are paid or licensed: nothing from them is reproduced, and all requirement wording in this repository is paraphrased. "Verified" means the source was opened during the compliance research runs on 2026-12-30. "Internal" means a Wigmore document.

## 1. Law and regulation (EU)

| Source | Use in this repo | URL | Status |
|---|---|---|---|
| Regulation (EU) 2016/679 (GDPR) | Roles, Art.28 processor terms, Art.33/34 breach timelines, Art.35 DPIA, transfers | https://eur-lex.europa.eu/eli/reg/2016/679/oj | Verified (official text) |
| Regulation (EU) 2024/1689 (AI Act), consolidated 27.07.2026 | Art.4, 5, 6, 26, 50, 113, Annex III | https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27/eng | Verified |
| **Regulation (EU) 2026/1744 (Digital Omnibus on AI)**, 8 July 2026, OJ L 24.7.2026, in force 27.07.2026 | Annex III high-risk from **2027-12-02**; Annex I from **2028-08-02**; new Art.5 prohibitions from **2026-12-02**; Art.4 amended | https://eur-lex.europa.eu/eli/reg/2026/1744/oj/eng | Verified 2026-12-30 |
| Commission news "AI Omnibus enters into force" (27.07.2026) | Date confirmation | https://digital-strategy.ec.europa.eu/en/news/ai-omnibus-enters-force | Verified |
| AI Act Service Desk, Art.113 (amended) | Application dates | https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-113 | Verified |
| Commission Guidelines on Art.50 AI Act, OJ C/2026/6005 (12.11.2026) | AI-generated summaries need machine-readable marking; extraction-only analytics fall outside | https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=OJ:C_202606005 | Verified in matrix research (b3245ee); the URL follows EUR-Lex's C-series pattern and should be re-opened before external citation |
| Code of Practice on transparency of AI-generated content (assessed adequate by the Commission 2026-07-08) | Marking technique reference | https://digital-strategy.ec.europa.eu/ (search "Code of Practice transparency AI-generated content") | Date verified in matrix research; exact page URL not recorded |
| Regulation (EU) 2023/2854 (Data Act), applies since 2025-09-12 | Chapter VI switching: notice ≤ 2 months, transitional ≤ 30 days (≤ 7 months if unfeasible), retrieval ≥ 30 days, switching charges abolished from 2027-01-12; Art.32 third-country access | https://eur-lex.europa.eu/eli/reg/2023/2854/oj | Verified in matrix research |
| Regulation (EU) 2022/2554 (DORA), applies since 2025-01-17 | Art.2, 19, 26, 28–31 | https://eur-lex.europa.eu/eli/reg/2022/2554/oj | Verified |
| Commission Delegated Regulation (EU) 2025/301 | DORA incident report time limits: initial ≤ 4h after classification and ≤ 24h after awareness; intermediate ≤ 72h; final ≤ 1 month | https://eur-lex.europa.eu/eli/reg_del/2025/301/oj/eng | Verified 2026-12-30 |
| Commission Implementing Regulation (EU) 2024/2956 (register of information ITS) | Register fields | https://eur-lex.europa.eu/eli/reg_impl/2024/2956/oj | Cited from knowledge; re-check before external use |
| Delegated Regulations (EU) 2025/532 (subcontracting) and 2025/1190 (TLPT) | DORA subcontracting and testing | https://eur-lex.europa.eu/ | Dates corroborated by secondary source (resiplan.eu); official text not opened |
| ESAs press release, 16 Dec 2026: 19 CTPPs designated (incl. Google Cloud EMEA Limited; EBA Lead Overseer) | DORA_APPLICABILITY §1 | https://www.eba.europa.eu/publications-and-media/press-releases/eba-eiopa-and-esma-designate-19-ict-third-party-providers-critical-based-their-2026-dora-designation | Verified 2026-12-30 |
| ESAs first CTPP list, 18 Nov 2025 | History | https://www.esma.europa.eu/press-news/esma-news/european-supervisory-authorities-designate-critical-ict-third-party-providers | Verified |
| GDPR "digital omnibus" amendment (96h breach notification, high-risk breaches only) | Noted as a **proposal**, not law, as of 2026-12-30 | (Commission proposal, Nov 2025) | Status checked in matrix research; re-check before relying on it |
| Data Protection Commission (Ireland) | Lead authority; breach notification and DPIA guidance | https://www.dataprotection.ie/ | Official site |

## 2. Standards and frameworks

| Source | Version used | URL | Notes |
|---|---|---|---|
| AICPA Trust Services Criteria | 2017 TSC with revised points of focus (2022) | https://www.aicpa-cima.com/ | Criterion IDs only; topics paraphrased |
| ISO/IEC 27001 | 2022 + Amd 1:2024 | https://www.iso.org/standard/27001 | Paid; Annex A IDs only |
| ISO/IEC 42001 | 2023 | https://www.iso.org/standard/42001 | Paid; Annex A IDs only; ISO/IEC 42006 for certification bodies |
| ISO/IEC 27701 | 2025 edition exists; clause numbers not verified (paywalled) | https://www.iso.org/standard/27701 | Cited by topic |
| ISO 9001 | 2015; 2026 revision noted in matrix (new certifications only to 2026 edition after 2028-03-31) | https://www.iso.org/standard/62085.html | From matrix research |
| AIUC-1 | Q4-2026 release; 50 active requirements; retired C011, C012, D002, E007, E014 | https://www.aiuc-1.com/ ; https://standard.aiuc-1.com/ | Requirement list captured in `work/compliance-gen/aiuc1.json` (not committed) |
| Fin (Intercom), "Why Fin chose to recertify with AIUC-1", 8 Dec 2026 | Recertification by Schellman with no findings; quarterly evaluations of 1,000+ adversarial scenarios; report in trust centre | https://fin.ai/blog/why-fin-chose-to-recertify-with-aiuc-1 | Verified 2026-12-30 |
| OWASP Top 10 for LLM Applications | 2025 (a 2026 edition exists; see matrix note) | https://genai.owasp.org/llm-top-10/ | |
| OWASP Top 10 for Agentic Applications | 2026 (ASI01–ASI10) | https://genai.owasp.org/top-10-for-agentic-applications-2026/ | Confirmed in enterprise research run |
| OWASP ASVS | 5.0.0 | https://owasp.org/www-project-application-security-verification-standard/ | |
| NIST AI RMF | 1.0 | https://www.nist.gov/itl/ai-risk-management-framework | |
| Model Context Protocol specification | 2026-07-28 (OAuth 2.1, RFC 9728, RFC 8707, PKCE) | https://modelcontextprotocol.io/ | From enterprise research run |

## 3. Cloud and tooling

| Source | Use | URL / location |
|---|---|---|
| Floci evaluation (branch `research/floci`, commit 7ba3e64) | Emulator auth/IAM not enforced by default; versions floci 2.7.0, floci-gcp 0.16.0, floci-az 0.20.0, Azurite 3.38.0 | `docs/research/FLOCI_EVALUATION.md` on that branch; upstream https://github.com/floci-io/floci |
| Google Cloud locations (europe-west1 = St. Ghislain, Belgium) | Residency | https://cloud.google.com/about/locations |
| Google Cloud DORA page | CTPP status, register-of-information customer guide | https://cloud.google.com/security/compliance/dora |

## 4. Internal sources

| Document | Sections used |
|---|---|
| `specs/AXIOM + ROSETTA — MASTER ENGINEERING AND PRODUCT DIRECTIVE (2)` | §6 (Phase 0 security), §7 (frameworks, evidence), §8 (AIUC-1, agent security), §24 (trust portal), §27 (testing), §28 (review/release) |
| `specs/USER_MULTICLOUD_SPEC.md` (Ram, 30 Dec 2026) | Profiles, test suites, evidence fields, emulator vs real |
| `specs/MOTHER_E2E_ARCHITECTURE_PDF.md` (Ram, 28 Dec 2026) | Security in plain words; Personal data; Bring your own; pre-real-data gate; 2027 rules; retention table; 24h breach promise; Belgium residency; Data Act exit plan |

## 5. Known limitations

- The compliance research notes file (`work/compliance-gen/FINDINGS_RUN1.md`) was not in the workspace during this run, probably lost in a sandbox reset. Facts were taken from the control matrix committed at b3245ee. The omnibus dates, Fin's approach and the DORA CTPP list were re-verified on 2026-12-30.
- Paid standards were not read in full. Mappings rely on public clause and control identifiers and should be checked against purchased copies by the implementer and the auditor.
- Nothing here is legal advice. Items marked **[lawyer]** in `GDPR_AND_AI_ACT.md` need written counsel confirmation.
