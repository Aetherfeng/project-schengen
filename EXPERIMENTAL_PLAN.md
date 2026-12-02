# Project SCHENGEN: The Great Legal State-Space Exploration (Stage 4–10 Master Experimental Plan)

> **Status**: Stage 4 Phase 1 — Research Scope Audit, Legal Universe Mapping & Architecture Specification  
> **Workspace Audit Note**: As of initialization (`2026-12-02`), `/home/coder/workspace/shengen` is a clean directory and does **not** yet contain the frozen Stage 1–3.2.1 repository (legacy source code, 17 rules, 54 synthetic cases, SHA-256 manifests). Legacy audit hooks are defined below and marked `PENDING_LEGACY_REPO_IMPORT`; **no legacy rules or checksums have been fabricated**.

---

## 0. Paradigm Shift & Core Scientific Thesis

### From Case Verification to Computational Legal Question Generation
Project SCHENGEN transitions from a narrow EES / 90-in-180 calculator prototype into a formal computational legal-research infrastructure.

**Core Scientific Hypothesis**:
> Anomalous legal outcomes in a transnational legal order do not necessarily stem from a single defectively drafted statute. They can emerge as **systemic interaction effects** when multiple independently valid EU regulations, Member State domestic statutes, administrative acts, and interoperable IT databases interact across time, jurisdictions, and competent authorities.

### Mandatory Epistemic Evaluation Gate (Applied to Every Stage)
Every stage from Stage 4 through Stage 10 is evaluated by one primary question:
> **"Without this experiment, what would we fail to understand about the legal system?"**

- **Engineering progress**: Computing a known statutory formula or reproducing a known CJEU outcome more accurately.
- **Scientific progress**: Discovering previously uncharacterized rule interactions, proving general structural properties (or counterexamples) of the legal transition system, and validating candidate anomalies through independent legal review and blinded evaluation.
- **Null-result validity**: Zero newly confirmed substantive legal bugs under broad coverage and rigorous blind testing is an informative, publishable **negative result**, never a failure.

---

## 1. Scientific Scoreboard & Governance Baseline

### 1.1 Baseline Scoreboard (Initialized at Stage 4 Start)

| Metric | Baseline Value | Governance Rule |
|---|---:|---|
| Confirmed new substantive legal conflicts | **0** | Requires passing all 5 Confirmation Gates |
| Confirmed new legal circumvention / exploit paths | **0** | Must distinguish lawful planning & legislative intent from true exploits |
| Prior independent blind-holdout reproduction score | **0 / 2** | Historical baseline preserved without revisionism |
| Legacy synthetic regression suite | **54** | Strictly reclassified as `Regression Cases` (never counted as discoveries) |
| Legacy rules audited from frozen repo | **0 / 17** | `PENDING_LEGACY_REPO_IMPORT` (Stage 1–3.2.1 not yet mounted in workspace) |
| EU legal modules mapped (A–P) | **16 / 16** | Mapped in [`LEGAL/EU/legal_universe_inventory.csv`](LEGAL/EU/legal_universe_inventory.csv) |
| Initial jurisdictions registered (open-ended) | **40** | Registered in [`GOVERNANCE/JURISDICTION_REGISTER.csv`](GOVERNANCE/JURISDICTION_REGISTER.csv) (29 full Schengen seed + CY/IE + 4 microstates + 4 special territories + bilateral Art. 20(2) interface) |
| Executable formal state transitions implemented | **0 / 18** | Specified in [`MODEL/state_machine/state_variable_design.md`](MODEL/state_machine/state_variable_design.md); dual-track (`EXPLORATORY_MODEL` vs `APPROVED_MODEL`) |
| General Lean 4 properties proved (P1–P8) | **0 / 8** | Proof targets formally scoped for Stage 8 |

### 1.2 Prohibited Metrics & Anti-Inflation Rules
- **Prohibited as headline scientific contributions**: Total generated case count, lines of code, SMT solver call volume, unit-test pass rate.
- **Prohibited conflations**:
  1. Reproducing a known CJEU/national judgment MUST NOT be reported as an automated discovery.
  2. Unlawful administrative acts, clerical data-entry errors, or unsettled doctrinal disputes MUST be tagged separately and MUST NOT be reported as *intra-system lawful-actor conflicts*.
  3. Passing individual test vectors in Lean MUST NOT be claimed as a proof of a general legal property.
  4. Lean proofs validate properties of our **encoded formal semantics**, never the authoritative correctness of legal interpretation (which requires primary legal sources and expert review).

---

## 2. Frozen Legacy Protection Protocol (Stage 1–3.2.1)

When the existing Stage 1–3.2.1 repository is imported into this workspace, it MUST be mounted read-only under:
```text
/home/coder/workspace/shengen/legacy_frozen/
```
Protected artifacts (never edited, overwritten, or deleted):
- Complete Stage 1–3.2.1 source code (Python/Z3/Lean)
- Original regulatory text snapshots & legal provenance logs
- Original Z3 search artifacts
- 54 synthetic cases (re-indexed strictly as `datasets/regression_cases/`)
- Legacy known-case reproductions (`datasets/known_cases/`)
- Historical audit reports and SHA-256 verification manifests

All Stage 4–10 development proceeds strictly inside isolated directories (`stage4/`, `core/`, `schengen_model/`, `engines/`, `lean/`, `datasets/`).

---

## 3. Three-Ring Research Boundary

### Ring 1 — Core EU Schengen & Interoperability Acquis (Modules A–I)
Border management (`Reg 2016/399` + `2024/1717`), Visa List (`Reg 2018/1806`), Visa Code (`Reg 810/2009` + `2019/1155` + `2023/2667`), CISA Arts. 20–21 (`42000A0922(02)`), EES (`Reg 2017/2226` + `2025/1534`), VIS (`Reg 767/2008` + `2021/1134`), SIS Borders/Return/Police (`Reg 2018/1861`, `2018/1860`, `2018/1862`), ETIAS (`Reg 2018/1240`), Interoperability (`Reg 2019/817`, `2019/818`).

### Ring 2 — Domestic Law of All 29 Full Schengen Participating States (Module P)
Full coverage matrix across all **29 full Schengen states** (25 EU Member States including Bulgaria and Romania following full land-border integration on `2025-01-01`, plus 4 Schengen Associated States: Iceland, Liechtenstein, Norway, Switzerland), with boundary status documented for Cyprus and Ireland. Tracks 8 domestic divergence axes without requiring full statutory text encoding upfront.

### Ring 3 — Cross-Regime Interfaces (Modules J–O)
EU Free Movement (`Dir 2004/38/EC`), Long-Term Residents (`Dir 2003/109/EC`), Family Reunification (`Dir 2003/86/EC`), International Protection & 2024 Pact (`Reg 2024/1347`, `2024/1348`, `2024/1351`, `2024/1356`, `Dir 2024/1346`), Return Procedures (`Dir 2008/115/EC`), Legal Migration & Residence Directives (`Dir 2024/1233`, `2021/1883`, `2016/801`, `2014/66`, `2014/36`, `Reg 1030/2002`), bilateral visa-waiver agreements (Art. 20(2) CISA), administrative appeal suspensive effects, and travel-document replacement continuity.

---

## 4. Technical Pillar Summary

| Pillar | Design Summary | Primary Specification |
|---|---|---|
| **Unified Legal State Machine** | Rich multi-dimensional state `Person × Document × Country × Time × System` with 6 distinct timestamps (`t_legal_effect`, `t_decision`, `t_service`, `t_db_entry`, `t_db_visible`, `t_execution`) and 18 authority-backed transition actions | [`MODEL/state_machine/state_variable_design.md`](MODEL/state_machine/state_variable_design.md) |
| **Six Anomaly Search Engines (A–F)** | Independent SMT/BMC queries for (A) Legal State Conflict, (B) Temporal Paradox, (C) Cross-Border Administrative Conflict, (D) Database Inconsistency, (E) Unexpected Rights Loss, (F) Circumvention/Exploit — emitting unified `UnexpectedLegalState` records | [`docs/stage4_architecture.md`](docs/stage4_architecture.md) |
| **Stratified Exploration (L1–L6)** | L1 (2-rule) → L2 (3–5 rules) → L3 (2-state ops) → L4 (3+ states) → L5 (multi-DB sync) → L6 (full lifecycle), depth `k = 2 → 10 → 20+`, using Incremental SMT, BMC, POR, Symmetry Breaking, MUS Minimization, PBT, Differential Testing | [`docs/stage4_architecture.md`](docs/stage4_architecture.md) |
| **Lean 4 Formal Verification (P1–P8)** | Executable transition semantics `State_{t+1} = Transition(State_t, Action_t)` proving general invariants: preconditions (P1), legal-basis rights conservation (P2), historical fact immutability under DB correction (P3), sync non-creation of entitlement (P4), commutativity under independence (P5), statutory time bounds (P6), exception scoping (P7), patch non-regression (P8) | [`docs/stage4_architecture.md`](docs/stage4_architecture.md) |
| **Two-Stage Red Team & Blind Evaluation** | `05A` Blind Legal Scope Review (frozen via SHA-256) → `05B` Adversarial Model/Code Review; strict separation of `Known`, `Regression`, `Discovery`, and custodian-held `Blind Holdout` datasets; 5 mandatory confirmation gates | [`GOVERNANCE/AGENT_ASSIGNMENTS.md`](GOVERNANCE/AGENT_ASSIGNMENTS.md) & [`docs/stage4_architecture.md`](docs/stage4_architecture.md) |

---

## 5. Stage 4–10 Execution Roadmap & Exit Gates

### Stage 4 — Legal Universe Expansion & Architecture (CURRENT — Phase 1 Complete Pending Legacy Import)
- **Phase 1 (This Milestone)**:
  - Audit workspace & establish legacy freeze protocol
  - Build authoritative EU + national legal universe inventory (`legal_universe_inventory.csv`)
  - Build 29-state Schengen national law coverage matrix (`legal_coverage_matrix.csv`)
  - Construct typed legal dependency graph (`legal_dependency_graph.json`, `legal_dependency_graph.mmd`)
  - Document missing rules & legacy audit status (`missing_rules_report.md`)
  - Design Unified Person Legal State & 18-operation schema (`state_variable_design.md`)
  - Deliver Stage 4–10 system & experimental architecture (`stage4_architecture.md`)
- **Phase 2 (Upon PI Approval & Legacy Repo Mount)**:
  - Complete line-by-line audit of the legacy 17 rules & SHA-256 verification against `legacy_frozen/`
  - Populate primary national statutory citations for Tier-1 priority divergence axes across all 29 Schengen states
  - Formalize article-level rule cards with explicit `AUTHORITATIVE` / `CANDIDATE` / `DISPUTED` tags
- **Stage 4 Exit Gate**: Complete audited rule dependency graph + PI sign-off on state schema and research scope (no silent scope narrowing).

### Stage 5 — Unified Legal State Machine
- **Objectives**: Implement domain-agnostic `LegalStateSpaceCore` + Schengen plugin (`Person × Document × Country × Time × System`), 6-timestamp event ledger, all 18 authority-tagged operations, and migrate legacy 54 cases into the isolated `Regression Cases` harness.
- **Deliverables**: Executable Python/Z3 reference state machine, declarative rule catalog, differential test oracle, regression verification report.
- **Stage 5 Epistemic Gate**: Does the state machine faithfully express multi-jurisdiction, multi-database, multi-timestamp transitions that were structurally unrepresentable in Stage 1–3.2.1?

### Stage 6 — Massive Rule Interaction Search (Core Scientific Discovery Stage)
- **Objectives**: Run Engines A–F across strata L1–L6 (sequence depth `k = 2 → 10 → 20+`) with Incremental SMT, BMC, POR, symmetry breaking, MUS counterexample minimization, and structural clustering to deduplicate anomalies.
- **Deliverables**: Deduplicated `Candidate Unexpected Legal State` database, minimized shortest legal action traces, primary legal basis extraction packets, automated separation of *Lawful-Actor Systemic Conflicts* vs *Unlawful/Error/Disputed* traces.
- **Stage 6 Epistemic Gate**: Did systematic exploration surface concrete, minimal, multi-rule interaction scenarios that human analysts had not pre-encoded?

### Stage 7 — Independent Blind Discovery Challenge
- **Objectives**: Freeze model rules prior to opening `Blind Holdout` (maintained by an independent custodian); run discovery pipeline without tuning to holdout; submit top deduplicated `Discovery` candidates and holdout outputs to independent legal reviewers through all 5 Confirmation Gates (including adversarial alternative-interpretation testing).
- **Deliverables**: Independent Blind Experiment Report detailing recall/precision on holdout, false-positive taxonomy, missed-case root-cause analysis, and confirmed new legal issues (even if count = 0).
- **Stage 7 Epistemic Gate**: What is our empirically measured, uninflated discovery capability vs. false-positive rate on genuinely unseen legal scenarios?

### Stage 8 — Lean 4 Formal Verification
- **Objectives**: Encode the unified transition system `Transition : State → Action → Option State` in Lean 4; prove general theorems P1–P8; investigate every failure of P5 (non-commutativity `T_A(T_B(S)) ≠ T_B(T_A(S))`) as a structured legal research lead; verify proposed statutory/procedural patches satisfy P8 (non-regression of existing invariants).
- **Deliverables**: Machine-checked Lean 4 proof library (`lean/Schengen/`), explicit assumption ledger documenting the boundary between mathematical proof and legal interpretation.
- **Stage 8 Epistemic Gate**: Which structural legal properties hold universally across all reachable states, which fail under specific cross-rule interactions (especially P5 commutativity), and do candidate legal reforms preserve all invariants?

### Stage 9–10 — Cross-Country Generalization & Transferable Framework
- **Objectives**: Deepen national-law parameterization across all 29 Schengen states; evaluate whether anomalies discovered in one pair/triad of states generalize across domestic administrative models (suspensive vs. non-suspensive appeal, tacit vs. explicit renewal, constitutive vs. declaratory service); document and package the reusable multi-level legal verification kernel (`LegalStateSpaceCore`) for future transfer (US Immigration, International Trade, International Environmental Law) without diluting Schengen validation.
- **Deliverables**: Cross-country comparative generalization study, reproducible artifact bundle, publication-ready technical & legal-research report.
- **Stage 9–10 Epistemic Gate**: Which interaction pathologies are local national-implementation artifacts versus structural properties of multi-level legal orders?

---

## 6. Deliverables Index (Governance & Stage 4 Baseline)

| Deliverable | Path | Verification / Completeness Note |
|---|---|---|
| Research Charter & Governance Suite | [`GOVERNANCE/PROJECT_CHARTER.md`](GOVERNANCE/PROJECT_CHARTER.md) | Complete 9-file governance pack (`RESEARCH_QUESTIONS`, `SCOPE_REGISTER`, `JURISDICTION_REGISTER`, `DECISION_LOG`, `CLAIM_LEDGER`, `AGENT_ASSIGNMENTS`, `DISPUTE_REGISTER`, `SCOPE_CHANGE_REQUEST_TEMPLATE`) |
| Master Experimental Plan | [`EXPERIMENTAL_PLAN.md`](EXPERIMENTAL_PLAN.md) | Complete Stage 4–10 roadmap & governance |
| Legal Universe Inventory | [`LEGAL/EU/legal_universe_inventory.csv`](LEGAL/EU/legal_universe_inventory.csv) | 16 modules (A–P), 30 EU + national instruments; CELEX & dates verified against EUR-Lex |
| Open Jurisdiction Register | [`GOVERNANCE/JURISDICTION_REGISTER.csv`](GOVERNANCE/JURISDICTION_REGISTER.csv) | 40 initial entries (29 full Schengen seed + CY/IE + 4 microstates + 4 special territories + Art. 20(2) bilateral interface) |
| National Law Coverage Matrix | [`LEGAL/NATIONAL/legal_coverage_matrix.csv`](LEGAL/NATIONAL/legal_coverage_matrix.csv) | 29 full Schengen seed + CY/IE; 8 domestic axes; unverified national statutes explicitly marked `PENDING` |
| Legal Dependency Graph (JSON) | [`LEGAL/LEGAL_DEPENDENCIES/legal_dependency_graph.json`](LEGAL/LEGAL_DEPENDENCIES/legal_dependency_graph.json) | Machine-readable typed graph across all 16 modules & 35 cross-instrument dependencies |
| Legal Dependency Graph (Mermaid) | [`LEGAL/LEGAL_DEPENDENCIES/legal_dependency_graph.mmd`](LEGAL/LEGAL_DEPENDENCIES/legal_dependency_graph.mmd) | Visual architecture diagram of EU acquis, IT databases, cross-regime law, and national law |
| Missing Rules & Audit Report | [`docs/missing_rules_report.md`](docs/missing_rules_report.md) | Clean-Room v2 detachment notice + systematic gap analysis across Modules A–P |
| State Variable & Action Design | [`MODEL/state_machine/state_variable_design.md`](MODEL/state_machine/state_variable_design.md) | Unified `PersonLegalState`, 6 timestamps, 18 operations, Z3 & Lean 4 type mapping |
| Stage 4–10 System Architecture | [`docs/stage4_architecture.md`](docs/stage4_architecture.md) | 6 engines, L1–L6 search, Lean P1–P8, 4-dataset blinding, 5-gate pipeline, transferable core |
