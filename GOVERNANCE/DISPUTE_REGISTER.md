# Dispute Register (`GOVERNANCE/DISPUTE_REGISTER.md`)

> **Constitutional Rule**: Every disagreement between the Main Research Team (`01`, `02`, `04`) and the Independent Red Team (`05A`, `05B`)—regarding legal scope, missing jurisdictions, statutory interpretation, formal constraint encoding, search-space completeness, or validity of a candidate anomaly—**MUST** be logged here.
>
> **No main-team Agent may unilaterally close or delete a dispute.** Closing a dispute requires documented evidence and sign-off by both sides or an explicit ruling by the Principal Investigator (PI).

---

## Dispute Status Lifecycle
- `OPEN` — Newly raised; awaiting primary-source or executable evidence.
- `UNDER_INVESTIGATION` — Actively being tested by legal audit (`01`/`02`) or Z3/Python counter-experiment (`04`/`05B`).
- `RESOLVED_BY_EVIDENCE` — Closed with explicit statutory/executable proof acknowledged by Red Team.
- `RESOLVED_BY_BRANCHING` — Genuine unsettled legal dispute; explicitly modeled as an `INTERPRETIVE_DISPUTE_BRANCH` in both directions.
- `ESCALATED_TO_PI` — Persistent disagreement requiring Principal Investigator ruling.

---

## Active Disputes Table

| Dispute ID | Date Opened | Raised By | Against Agent / Artifact | Category | Summary of Disagreement | Required Evidence / Verification | Status | Resolution / PI Ruling |
|---|---|---|---|---|---|---|---|---|
| `DSP-001` | `2026-12-02` | `05A` (Blind) | `00` / `RESEARCH_QUESTIONS.md` (RQ0, RQ3) | Scope / Actor Omission | Private carriers (Dir 2001/51/EC, API 2004/82/EC, PNR 2016/681, *Touring Tours* C-412/17) and sponsors/employers are omitted despite causing *de facto* pre-border entry refusals without EES record or Charter Art. 47 redress. | Agent `01` to audit Dir 2001/51/EC, API/PNR, *Touring Tours*; Agent `00` to evaluate expanding actor/action model with pre-boarding gate. | `OPEN` | — |
| `DSP-002` | `2026-12-02` | `05A` (Blind) | `00` / `RESEARCH_QUESTIONS.md` (RQ1) | Normative Hierarchy | Stated hierarchy (`EU primary > EU regulation > national law`) omits EU Directives (direct effect), Treaty Protocols 19/21/22, EU international agreements (EU–Turkey Art. 41(1) *Soysal*, EU–CH AFMP, EU–UK WA), Charter/ECHR floors, and CISA Art. 20(2) bilaterals. | Update `RESEARCH_QUESTIONS.md` and Rule IR `precedence_tier` schema after `01` verification. | `OPEN` | — |
| `DSP-003` | `2026-12-02` | `05A` (Blind) | `00` / `RESEARCH_QUESTIONS.md` (RQ2) & `state_variable_design.md` | Temporal Semantics | 6-timestamp model misses 3 decisive legal timestamps: `t_application` (age-out/asylum cutoffs), `t_pre_boarding_check` (carrier check), and `t_cutover` (EES progressive rollout overlap). | Agent `04` & `01` to verify whether all 3 should become first-class fields in the 9-timestamp `EventTimestamps` structure. | `OPEN` | — |
| `DSP-004` | `2026-12-02` | `05A` (Blind) | `00` / `RESEARCH_QUESTIONS.md` (RQ4) | Internal Contradiction / IT Scope | `Eurodac` (Reg 2024/1358) appears in `PROJECT_CHARTER.md` and `RQ0` but was silently dropped from `RQ4`, alongside `ECRIS-TCN` (Reg 2019/816), API, PNR, and substantive GDPR/LED/Charter Arts. 7 & 8 unlawfulness (*Ligue des droits humains* C-817/19). | Re-integrate Eurodac, ECRIS-TCN, GDPR/LED/Charter constraints into `RQ4` & `LEGAL/EU/` audit. | `OPEN` | — |
| `DSP-005` | `2026-12-02` | `05A` (Blind) | `00` / `JURISDICTION_REGISTER.csv` | Missing Jurisdictions & Split Territories | Missing `UK` (Withdrawal Agreement Art. 10/13–18 + juxtaposed controls + IE–NI CTA), `UK-GI` (Gibraltar), Dutch Caribbean (`BES` vs `AW/CW/SX`), Mount Athos (`GR`), exclaves (`Büsingen`, `Campione`, `Llívia`), and conflation of EU Outermost Regions vs non-EU OCTs in `FR-OM` and GL vs FO in `DK-GLFO`. | Verify each jurisdiction/territory with `01`/`02` and expand `JURISDICTION_REGISTER.csv` (expansions permitted autonomously under Charter §5). | `OPEN` | — |
| `DSP-006` | `2026-12-02` | `05A` (Blind) | `00` / `JURISDICTION_REGISTER.csv` (Rows `CY`, `ES-CM`, `AD/SM/VA`, `THIRD-BILAT`) | Jurisdictional Misclassification | `CY` misses Decision 565/2014 single-entry Schengen visa exhaustion trap; `ES-CM` obscures LBT Reg 1931/2006 non-Schengen containment; `AD/SM/VA` misses unrecorded EES exit overstay trap; `THIRD-BILAT` omits EU–Turkey standstill (*Soysal*) & LBT bilaterals. | Agent `01`/`02` to verify exact legal mechanics and refine `JURISDICTION_REGISTER.csv`. | `OPEN` | — |
| `DSP-007` | `2026-12-02` | `05A` (Blind) | `00` / `RESEARCH_QUESTIONS.md` (RQ5, RQ6) | Rights Catalog & Loophole Framing | `RQ5` omits Temporary Protection (Dir 2001/55), UK WA residents, LBT (Reg 1931/2006), Blue Card/ICT, and *Soysal* rights; `RQ6` risks misclassifying treaty-guaranteed dual EU/TCN rights as "circumvention loopholes". | Refine `RQ5` & `RQ6` wording and Engine F `LAWFUL_INTENDED_EXCEPTION` classifier. | `OPEN` | — |
| `DSP-008` | `2026-12-02` | `05A` (Blind) | `00` / `RESEARCH_QUESTIONS.md` (RQ7, RQ8) & `JURISDICTION_REGISTER.csv` | Formal / Schema Gaps | `RQ7` ignores concurrent consultations (CISA Art. 25, Visa Code Art. 22) & tacit decisions; `RQ8` omits border-modality clustering; `JURISDICTION_REGISTER.csv` uses codes `A`–`P` without an inline legend in `GOVERNANCE/`. | Add module legend cross-reference to `JURISDICTION_REGISTER` docs; incorporate concurrency/modality checks in `04`. | `OPEN` | — |
