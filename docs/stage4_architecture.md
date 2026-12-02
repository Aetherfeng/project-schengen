# Project SCHENGEN — Stage 4–10 System & Experimental Architecture

> **Architecture Role**: Blueprint for upgrading Schengen-Lean from a narrow prototype into a multi-level computational legal state-space exploration & formal verification platform (`Stage 4 → Stage 10`).  
> **Scope Protection**: No Stage 1–3.2.1 files may be edited or deleted; all new code resides in isolated directories. Large-scale Z3 exploration is **not** launched during Stage 4 Phase 1.

---

## 1. Layered System Architecture & Repository Layout

```mermaid
flowchart TB
    subgraph L0["Layer 0: Frozen Legacy Preservation (Read-Only)"]
        FROZEN["legacy_frozen/ (Stage 1-3.2.1 code, 17 rules, 54 cases, SHA-256)"]
    end

    subgraph L1["Layer 1: Authoritative Legal Corpus & National Matrix"]
        CORPUS["EU Acquis (Modules A-O) + 29-State National Law Matrix (Module P)"]
        PROV["Provenance Tags: AUTHORITATIVE | CANDIDATE | DISPUTED"]
    end

    subgraph L2["Layer 2: Domain-Agnostic Kernel (LegalStateSpaceCore)"]
        RULE_IR["Structured Rule IR (Conditions, Exceptions, Precedence, Competence, 6 Timestamps)"]
        FSM["Unified Transition System: State_{t+1} = Transition(State_t, Action_t)"]
    end

    subgraph L3["Layer 3: Schengen Domain Plugin"]
        SCH_STATE["Person x Document x Country x Time x System (6 Planes, 18 Actions)"]
        SCH_DEP["Typed Legal Dependency Graph (35 Cross-Module Edges)"]
    end

    subgraph L4["Layer 4: Six Anomaly Search Engines + Stratified Exploration"]
        ENG["Engines A-F (Conflict, Temporal, Cross-Border, DB, Rights Loss, Circumvention)"]
        OPT["L1-L6 Stratification + Incremental SMT + BMC + POR + Symmetry Breaking"]
        TEST["Property-Based Testing + Differential Testing (Z3 vs Python Oracle)"]
    end

    subgraph L5["Layer 5: Minimization, Clustering & 5-Gate Confirmation"]
        MIN["Counterexample Trace Minimization + Statutory Basis Extractor + Clustering"]
        BLIND["4-Dataset Governance: Known | Regression (54) | Discovery | Blind Holdout"]
        REVIEW["Independent Legal Review & Alternative-Interpretation Stress Test"]
    end

    subgraph L6["Layer 6: Lean 4 Formal Verification"]
        LEAN["Executable Semantics + General Theorems P1-P8 + Patch Non-Regression"]
    end

    FROZEN -.->|Regression Harness Only| BLIND
    CORPUS --> PROV --> RULE_IR
    RULE_IR --> FSM --> SCH_STATE
    SCH_DEP --> ENG
    SCH_STATE --> ENG --> OPT --> MIN
    SCH_STATE --> TEST --> MIN
    MIN --> BLIND --> REVIEW
    FSM --> LEAN
    REVIEW -.->|Confirmed Patch| LEAN
```

### Target Isolated Directory Layout
```text
/home/coder/workspace/shengen/
├── EXPERIMENTAL_PLAN.md                 # Stage 4-10 Master Experimental Plan
├── legacy_frozen/                       # READ-ONLY mount for Stage 1-3.2.1 (never modified)
├── stage4/                              # Stage 4 Phase 1-2 audit, inventories, design specs
│   ├── legal_universe_inventory.csv
│   ├── legal_coverage_matrix.csv
│   ├── legal_dependency_graph.json
│   ├── legal_dependency_graph.mmd
│   ├── missing_rules_report.md
│   ├── state_variable_design.md
│   └── stage4_architecture.md
├── core/                                # Stage 5: Domain-agnostic LegalStateSpaceCore (transferable)
│   ├── rule_ir.py                       # Declarative rule schema, precedence, provenance ledger
│   ├── transition_kernel.py             # Generic multi-timestamp state machine & POR hooks
│   ├── smt_driver.py                    # Incremental SMT, BMC, symmetry breaking, trace minimizer
│   └── cluster_and_report.py            # Structural anomaly deduplication & basis extraction
├── schengen_model/                      # Stage 5: Schengen plugin (Modules A-P, 18 actions)
│   ├── state_schema.py
│   ├── national_profiles/               # Parameterized profiles for all 29 Schengen states
│   ├── rules/                           # Article-tagged rule modules (A through P)
│   └── actions.py                       # 18 statutory transition operators
├── engines/                             # Stage 6: Independent anomaly search engines A-F
│   ├── engine_a_conflict.py
│   ├── engine_b_temporal.py
│   ├── engine_c_cross_border.py
│   ├── engine_d_db_consistency.py
│   ├── engine_e_rights_loss.py
│   └── engine_f_circumvention.py
├── datasets/                            # Stage 5-7: Strictly partitioned evaluation datasets
│   ├── known_cases/                     # Known CJEU / national judgments (dev allowed)
│   ├── regression_cases/                # Frozen 54 legacy synthetic cases (regression only)
│   ├── discovery_cases/                 # Unlabeled automated exploration outputs
│   └── blind_holdout_protocol.md        # Custodian-held holdout (NEVER stored in dev workspace!)
└── lean/                                # Stage 8: Lean 4 formal semantics & P1-P8 proof suite
    ├── LegalStateSpaceCore/
    └── Schengen/
```

---

## 2. Declarative Rule Representation & Legal Provenance Ledger

Every formalized rule card in Stage 5 MUST adhere to a strict schema preventing silent fabrication or conflation of authoritative law with exploratory hypotheses:

```json
{
  "rule_id": "SBC-6-5-a",
  "module": "A",
  "instrument_celex": "32016R0399",
  "article_pinpoint": "Article 6(5)(a)",
  "provenance": "AUTHORITATIVE_EURLEX_VERIFIED | CANDIDATE_HYPOTHESIS | INTERPRETIVE_DISPUTE",
  "precedence_tier": "EU_PRIMARY | EU_REGULATION | EU_DIRECTIVE | NATIONAL_STATUTE | ADMIN_PRACTICE",
  "lex_specialis_overrides": ["SBC-6-1-d"],
  "competent_jurisdiction": "TRANSIT_MS_EXTERNAL_BORDER",
  "temporal_anchor": "t_execution",
  "conditions": ["holds_valid_permit_or_D_visa(MS_A)", "not_on_national_alert_list(MS_transit)"],
  "exceptions": ["national_alert_list_hit(MS_transit)"],
  "effect": "entry_right(MS_transit) := PERMITTED_TRANSIT_ONLY_ART6_5A",
  "alternative_interpretations": []
}
```

**Mandatory Precedence & Scope Resolution**: Before Engine A flags a conflict between Rule $R_1$ and Rule $R_2$, the rule engine MUST check:
1. Same person, same legal question, same jurisdiction, same evaluation instant $t$;
2. Neither rule has higher normative hierarchy (`EU_PRIMARY > EU_REGULATION > NATIONAL_STATUTE`);
3. Neither rule is an explicit `lex_specialis` exception overriding the other (e.g., `Dir 2004/38` overriding `SBC Art. 6`, or `SBC Art. 6(5)(a)` overriding `SBC Art. 6(1)(d)`).

This eliminates trivial "false conflicts" caused by ignoring statutory exceptions or jurisdictional boundaries.

---

## 3. Six Independent Anomaly Search Engines (Engines A–F)

All six engines operate on the unified `PersonLegalState` transition system and emit a single canonical record type: **`UnexpectedLegalState`**.

### Unified Output Schema (`UnexpectedLegalState`)
```text
UnexpectedLegalState {
  anomaly_id              : UUID
  engine_source           : Enum { A_CONFLICT, B_TEMPORAL, C_CROSS_BORDER,
                                   D_DB_INCONSISTENCY, E_RIGHTS_LOSS, F_CIRCUMVENTION }
  classification_track    : Enum { TRACK1_LAWFUL_SYSTEMIC_ANOMALY,   -- ALL actors strictly lawful!
                                   TRACK2_UNLAWFUL_ADMIN_ACT,        -- Requires unlawful act
                                   TRACK3_DATA_ERROR_OR_OMISSION,    -- Requires clerical/sync fault
                                   TRACK4_INTERPRETIVE_DISPUTE }     -- Requires contested reading
  stratum                 : Enum { L1, L2, L3, L4, L5, L6 }
  minimal_action_trace    : List<TransitionStep>                     -- Minimized shortest sequence
  participating_states    : Set<CountryCode>
  invoked_rules           : List<RuleCitation>                       -- Exact CELEX + article pinpoints
  violated_property       : String                                   -- Formal SMT predicate witnessed
  cluster_signature       : Hash                                     -- Deduplicates isomorphic traces
  confirmation_gate_stage : Enum { GATE1_RAW_SMT, GATE2_MINIMIZED, GATE3_BASIS_EXTRACTED,
                                   GATE4_EXPERT_REVIEWED, GATE5_CONFIRMED_FINDING, REJECTED_FP }
}
```

### Engine Specifications

| Engine | Target Phenomenon | Core Formal SMT Query (Track 1: All Steps Lawful) | False-Positive Guardrail |
|---|---|---|---|
| **Engine A** — Legal State Conflict | Same person, same legal question, same instant $t$, incompatible legal outcomes from valid applicable rules | $\exists \tau, t, c: \text{AllLawful}(\tau) \land \text{Applicable}(R_1, s_t, c) \land \text{Applicable}(R_2, s_t, c) \land \neg\text{Overrides}(R_1, R_2) \land \text{Incompatible}(\text{Eff}(R_1), \text{Eff}(R_2))$ | Enforces hierarchy, territorial competence, and statutory exception precedence before reporting |
| **Engine B** — Temporal Paradox | Divergence across the 6 timestamps (`t_legal_effect`, `t_decision`, `t_service`, `t_db_entry`, `t_db_visible`, `t_execution`) or combined lawful deadline calculations | $\exists \tau, t_1 \le t_2: \text{AllLawful}(\tau) \land \big(\text{EnforcedBeforeLegalEffect}(s_{t_1}) \lor \text{RetroactiveInvalidationOfCompletedLawfulAct}(\tau) \lor \text{CombinedDeadlineInversion}(\tau)\big)$ | Explicitly models national statutory service/suspension rules rather than assuming zero-latency global clocks |
| **Engine C** — Cross-Border Administrative Conflict | $\ge 2$ Schengen states lawfully executing independent national/EU acts resulting in system-wide deadlock or contradictory status | $\exists \tau, c_1 \neq c_2: \text{AllLawful}(\tau) \land \text{ValidEntitlement}(s_k, c_1) \land \text{AdverseEnforcement}(s_k, c_2) \land \neg\text{ResolvedByConsultation}(s_k)$ | Distinguishes lawful territorial partitioning (e.g., national LTV visa valid in $c_1$ only) from genuine cross-border legal contradiction |
| **Engine D** — Database Inconsistency | Divergence across `EES`, `VIS`, `SIS` (Borders/Return/Police), `ETIAS`, `CIR/MID`, and substantive legal ground truth | $\exists \tau, t: \text{AllLawful}(\tau) \land \text{DBDivergence}(s_t) \land \text{TriggersConcreteLegalConsequence}(s_t)$ | **Mandatory filter**: DB desync alone is NOT flagged; must trigger a concrete legal obligation breach (e.g., Art. 35(6) erasure duty, Art. 14 SIS deletion duty) or adverse border/rights consequence |
| **Engine E** — Unexpected Rights Loss | Traveler lawfully acquires a substantive entitlement $E$, then loses $E$ via an unrelated lawful procedure/transition without an explicit statutory termination ground | $\exists \tau, i < j: \text{AllLawful}(\tau) \land \text{Holds}(s_i, E) \land \neg\text{Holds}(s_j, E) \land \neg\exists a \in \tau[i..j]: \text{AuthorizedToExtinguish}(a, E)$ | Explicitly catalogs all statutory extinguishment triggers (e.g., LTR 12-month absence, sponsor revocation under Dir 2003/86 Art. 16) to isolate *unintended* rights loss |
| **Engine F** — Legal Circumvention & Exploit Search | Repeatable lawful action cycle achieving a status/stay duration contradicting an explicit statutory cap or restriction | $\exists \tau_{\text{cycle}}: \text{AllLawful}(\tau_{\text{cycle}}) \land \text{Repeatable}(\tau_{\text{cycle}}) \land \text{EvadesStatutoryCap}(\tau_{\text{cycle}})$ | Tags intentional legislative carve-outs (e.g., CISA Art. 20(2) bilateral agreements, Dir 2016/801 >90-day mobility) as `LAWFUL_INTENDED_EXCEPTION`, not exploits |

---

## 4. Stratified Large-Scale Exploration Strategy (L1–L6)

Rather than brute-force enumeration of arbitrary demographics/dates, exploration scales hierarchically:

| Stratum | Scope | Bound Depth $k$ | Active Solver Techniques |
|---|---|---:|---|
| **L1** | Pairwise rule interactions (2 rules, 1 state, 1 DB) | $k = 2..4$ | Incremental SMT (`push`/`pop`), direct satisfiability |
| **L2** | Multi-rule cluster interactions (3–5 rules across Modules A–O) | $k = 3..6$ | Incremental SMT, unsatisfiable-core pruning |
| **L3** | Bilateral state-machine traces (2 Schengen states with distinct national profiles) | $k = 4..10$ | Bounded Model Checking (BMC), Symmetry Breaking over interchangeable states |
| **L4** | Multilateral administrative interactions ($\ge 3$ Schengen states: e.g., Permit MS-A, Border MS-B, Alert MS-C) | $k = 6..14$ | BMC + Partial-Order Reduction (POR) over independent commuting actions |
| **L5** | Multi-database async sync & interoperability (`EES` + `VIS` + `SIS` + `ETIAS` + `CIR/MID`) | $k = 6..16$ | Explicit `sync_queue` interleaving + POR + difference-logic timing bounds |
| **L6** | Full migration lifecycle (`Visa → Enter → Apply → Permit → Revoke/ChangePassport → Appeal/Suspend → Re-enter`) | $k = 10..20+$ | Adaptive deepening BMC + Property-Based Testing (Hypothesis) + Differential Testing |

### Core Scaling & Quality Techniques
1. **Incremental SMT**: Reuse learned conflict clauses across deepening bounds $k$ and across parameterized national profiles via Z3 `push()`/`pop()` and assumption literals.
2. **Partial-Order Reduction (POR)**: When two actions belong to independent commutativity classes (validated against Lean P5!), explore only one canonical linearization unless explicitly running a P5 non-commutativity probe.
3. **Symmetry Breaking**: Canonicalize state indices (`MS_1 < MS_2 < MS_3` ordered by first-appearance role) and document IDs so structurally identical 29-state permutations collapse to a single equivalence class.
4. **Counterexample Minimization**: For every SAT trace of length $k$, run binary-search shortening + Z3 `Optimize` (minimizing trace length, number of active states, number of invoked rules, and timestamp span) to produce the **shortest human-readable legal trace** (Gate 2).
5. **Differential Testing & Property-Based Testing**: Run an independent executable Python state-machine oracle against the Z3 transition relation on randomized action traces (Hypothesis) to catch modeling bugs *before* treating SMT outputs as legal discoveries.
6. **Structural Clustering**: Hash each minimized counterexample by `(engine, sorted_invoked_rules, action_skeleton, violated_property)` so 10,000 parameter variations of the same interaction count as **1** candidate anomaly, never inflated into thousands of "cases".

---

## 5. Lean 4 Formal Verification Layer (Stage 8)

Lean 4 formalizes the **general transition semantics** (`State_{t+1} = Transition(State_t, Action_t)`) rather than verifying individual test cases.

### Eight Mandatory General Proof Obligations (P1–P8)

| ID | Informal Legal Property | Formal Lean 4 Theorem Signature (Over `LegalTransitionSystem`) |
|---|---|---|
| **P1** | **Precondition Soundness**: Every executed state transition satisfies its statutory preconditions | `∀ s a s', step s a = some s' → precondition s a` |
| **P2** | **Rights Conservation (No Basis, No Creation/Extinguishment)**: Actions without statutory authority over entitlement $e$ cannot create or destroy $e$ | `∀ s a s' e, step s a = some s' → ¬authorizedToModify a e → (entitlements s' e ↔ entitlements s e)` |
| **P3** | **Historical Fact Immutability**: Database correction/deletion (`Correct`, `Delete`) never alters immutable physical border-crossing history | `∀ s a s' f, step s a = some s' → isDbCorrection a → (historicalFact s' f ↔ historicalFact s f)` |
| **P4** | **Sync Non-Creation of Entitlements**: Interoperability/database synchronization (`Synchronize`) never creates new substantive legal entitlements (Reg 2019/817 Art. 1(2)) | `∀ s a s' e, step s a = some s' → isSyncAction a → entitlements s' e → entitlements s e` |
| **P5** | **Commutativity Under Legal Independence**: Legally independent actions commute; any failure exposes hidden statutory priority, dependency, or modeling gap | `∀ s a b, independent a b s → (step s a >>= flip step b) = (step s b >>= flip step a)` |
| **P6** | **Statutory Time-Bound Exactness**: Rolling 90/180 calculation, retention clocks, SIRENE deadlines, and *Ouhrami* entry-ban start dates obey exact statutory definitions & boundary inequalities | `∀ h t, rollingStay90_180 h t = exactStatutoryCount h (t - 179) t ∧ boundaryInvariants h t` |
| **P7** | **Exception Scoping**: An exception rule $R_{\text{exc}}$ overrides general rule $R_{\text{gen}}$ *only* when all exception applicability conditions hold | `∀ s c, applies R_exc s c → exceptionConditions R_exc s c ∧ ¬exceptionConditions R_exc s c → evaluatesGeneral R_gen s c` |
| **P8** | **Patch Non-Regression**: Any verified statutory/procedural repair `step_patched` resolving a confirmed anomaly preserves all previously proved invariants P1–P7 | `∀ s a s', step_patched s a = some s' → InvariantP1_to_P7 s → InvariantP1_to_P7 s'` |

### Explicit Epistemic Boundary of Lean Proofs
> **Mandatory Disclaimer**: Lean 4 verifies **mathematical properties of our encoded formal semantics**. A QED in Lean proves internal logical consistency under the encoded axioms; it does **not** by itself certify that an encoded legal interpretation matches authoritative EU/national jurisprudence. Legal validity always rests on primary statutory text and independent human legal review.

---

## 6. Four-Dataset Blind Evaluation & 5-Gate Confirmation Pipeline

### 6.1 Strict Four-Dataset Partitioning

| Dataset | Purpose | Rule-Dev Access | Custodian / Isolation | Reporting Rule |
|---|---|---|---|---|
| **1. Known Cases** | Reproduce established CJEU & national judgments (e.g., *Commission v Spain* C-503/03, *Ouhrami* C-225/16, *Landeshauptmann von Wien* C-432/20) | Allowed | Research team (`datasets/known_cases/`) | Reported strictly as *calibration / validation*, NEVER as automated discovery |
| **2. Regression Cases** | Ensure zero behavioral regression on legacy 54 synthetic cases | Allowed | Frozen from Stage 1–3.2.1 (`datasets/regression_cases/`) | Reported strictly as *engineering regression checks* |
| **3. Discovery Cases** | Unsupervised exploration of unknown multi-rule / multi-state / multi-DB combinations | Unlabeled (no target answer encoded) | Generated by Engines A–F (`datasets/discovery_cases/`) | Candidates must pass all 5 Confirmation Gates |
| **4. Blind Holdout** | Unbiased measurement of true recall, precision, and false-positive rate on unseen legal conflict scenarios | **STRICTLY PROHIBITED** during rule development | External / independent researcher custodian (stored outside dev repo until Stage 7 freeze SHA-256 lock) | Evaluated ONCE per frozen release hash; report both hits AND misses |

### 6.2 Five Mandatory Confirmation Gates (For Every New Discovery Claim)
1. **Gate 1 — Automated SMT Discovery**: One of Engines A–F finds a satisfiable `UnexpectedLegalState` witness under `TRACK1_LAWFUL_SYSTEMIC_ANOMALY` (and passes differential check against Python oracle).
2. **Gate 2 — Counterexample Minimization**: Trace is reduced to the shortest legal action sequence and deduplicated via structural clustering.
3. **Gate 3 — Statutory Basis Extraction**: System emits complete primary legal citations (CELEX, article/paragraph, national statute pinpoint, applicable scope, exceptions, hierarchy).
4. **Gate 4 — Independent Legal Expert Review**: Independent legal reviewer (blinded to solver internals) evaluates whether the scenario represents a genuine unintended legal anomaly vs. modeling artifact or intended legislative policy.
5. **Gate 5 — Adversarial Counter-Interpretation & Patch Verification**: Candidate survives alternative-interpretation stress testing (could reasonable statutory construction dissolve the anomaly?) and a proposed rule/procedural patch is tested in Z3 + Lean (P8) without breaking existing invariants.

**Only findings passing Gate 5 increment the "Confirmed New Legal Problems" counter on the Scientific Scoreboard.**

---

## 7. Transferable Multi-Level Legal Kernel (`LegalStateSpaceCore`)

To ensure Project SCHENGEN builds reusable scientific infrastructure without diluting Stage 4–10 focus:
- **Generic Kernel (`core/` & `lean/LegalStateSpaceCore/`)**: Contains zero Schengen-specific constants. Provides multi-jurisdiction state planes, 6-timestamp event ledgers, `ActProvenance` separation, declarative precedence-aware Rule IR, Engines A–F generic query templates, POR/symmetry-breaking/minimization drivers, and abstract Lean `LegalTransitionSystem` theorems P1–P5/P7–P8.
- **Domain Plugins (Future — Post-Stage 10 Only)**:
  - *Schengen Plugin* (Stage 4–10 active focus): EU Acquis + 29 Schengen States + EES/VIS/SIS/ETIAS/CIR.
  - *Future Transfer Targets (deferred until Schengen validation completes)*: US Immigration (Federal/State + visa/status/relief), International Trade (WTO/tariffs/rules of origin/sanctions), International Environmental Law (MEAs/NDCs/reporting/compliance).
