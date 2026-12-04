# Project SCHENGEN — Research Charter (`GOVERNANCE/PROJECT_CHARTER.md`)

> **Charter Version**: `2.1.0-clean-room`  
> **Effective Date**: `2026-12-04` (amended under `DEC-028` by PI directive)  
> **Principal Investigator (Final Authority)**: Human Research Lead (USER)  
> **Governance Custodian**: Agent `00` (Research Director — Main Session)

---

## 1. Core Research Mission
Project SCHENGEN investigates how **multiple independently valid legal instruments**—EU regulations, EU directives, Member State domestic statutes, bilateral agreements, administrative acts, judicial remedies, and interoperable EU IT systems (`EES`, `VIS`, `SIS`, `ETIAS`, `CIR/MID`, `Eurodac`)—interact across time, jurisdictions, and competent authorities to produce **unexpected legal outcomes**.

**Core Hypothesis**:
> Systemic legal anomalies in a multi-level transnational legal order do not require any single statute to be defectively drafted; they can emerge from the lawful interaction of valid rules across distinct jurisdictions, temporal anchors, administrative bodies, and database layers.

---

## 2. Constitutional Separation of Powers (Multi-Agent Governance)

> **Foundational Principle**: No single Agent has the authority to unilaterally define research scope, interpret law, freeze formal models, declare a legal discovery, or declare the project complete.

1. **Legal researchers (`01`, `02`)** do NOT decide how rules are encoded into Z3 or Lean.
2. **Formal-methods engineers (`04`)** do NOT unilaterally determine authoritative legal meaning.
3. **Discoverers (`04`)** do NOT judge whether their own witness is a genuine legal finding.
4. **Research Director (`00`)** does NOT convert unverified subagent reports into established facts by summarizing them.
5. **Independent Red Team (`05A` / `05B`)** is structurally separated into a frozen **Stage 1 Blind Legal Scope Review** followed by a **Stage 2 Adversarial Model & Code Review**, and its objections cannot be unilaterally dismissed by the main team.
6. **Human Principal Investigator (PI)** retains exclusive final approval over scope reductions, resolution of persistent disputes, and official release of confirmed findings.

---

## 3. Non-Negotiable Epistemic Prohibitions

Every Agent operating on this repository is bound by the following hard prohibitions:

| Prohibited Equivocation | Enforced Standard |
|---|---|
| Source inventory ≠ Legal audit completed | Listing CELEX numbers or statutes is `INVENTORY_ONLY`; an audit requires article-level conditions, exceptions, cross-references, and primary text verification in `CLAIM_LEDGER.csv`. |
| Z3 `SAT` ≠ Legal vulnerability | A Z3 `SAT` witness is at most `GATE1_RAW_SMT` (or `EXPLORATORY_HYPOTHESIS` in `MODEL/exploratory/`). Confirming a legal issue requires passing all 5 Confirmation Gates. |
| Python replay ≠ Independent reproduction | Replaying the same encoded transition logic checks implementation consistency only; independent reproduction requires independent legal review and blinded evaluation. |
| Lean proof of model ≠ Proof of real-world law | Lean 4 proves mathematical properties of the encoded transition semantics (`P1–P8`), never authoritative legal interpretation. |
| Finite candidate domain ≠ Exhaustive Schengen search | Every experiment MUST disclose exact variable domains, pruning/blocking clauses, `SAT`/`UNSAT`/`UNKNOWN` counts, timeouts, and unexplored space via `search_manifest.json`. |
| Static pairwise / single-shot matching ≠ Dynamic multi-step trajectory search | Static cross-jurisdiction tables (e.g., `50×50` pairwise or single-trip snapshots) are first-pass screening tools ONLY; they MUST NEVER substitute for stateful temporal trajectory search (`S_0 → E_1 → S_1 → … → S_k`), nor may completion of a static scan be declared completion of dynamic search. |
| Scripted probes / bounded-depth `UNSAT` ≠ Global completeness | Hand-crafted probes MUST NEVER be presented as unbiased free search, and `UNSAT` at bounded depth `k` proves absence of counterexamples ONLY within depth `k` and the encoded state space—never across deeper chains (`k+1…`) or unmodeled European law. |
| Synthetic / legacy cases ≠ New discoveries | Historical synthetic cases (`LEGACY_FROZEN/regression_54/`) and known CJEU judgments (`LEGAL/CASE_LAW/`) are NEVER counted as automated discoveries. |

---

## 4. Single Source of Truth (Git-as-Memory)
- The Git repository at `/home/coder/workspace/shengen` is the **sole authoritative research record**.
- Subagents do not rely on shared conversational memory. All inter-agent handoffs, evidence claims, disputes, and scope decisions must be persisted in versioned repository files.
- **No concurrent writes to core governance files**: Only Agent `00` writes to `GOVERNANCE/`. Each specialist Agent writes exclusively within its assigned directory boundary (see [`AGENT_ASSIGNMENTS.md`](AGENT_ASSIGNMENTS.md)).

---

## 5. Mandatory Scope-Change Governance
- **Allowed autonomously**: Adding a newly discovered relevant statute, jurisdiction, special territorial regime, legal question, or state variable.
- **Strictly prohibited without PI-approved `SCOPE_CHANGE_REQUEST.md`**: Narrowing research scope, removing any jurisdiction or legal module, collapsing a systemic question into a single article, or declaring any research phase complete.

---

## 6. Primary Scientific Evaluation Criterion
Every Stage (Stage 4 through Stage 10) is judged by:
> **"Without this experiment, what would we fail to understand about the legal system?"**

A rigorously audited **zero-discovery negative result** under broad legal coverage and clean blind evaluation is scientifically valid and preferred over inflated or weakly corroborated claims.


---

## 7. Anti-Silent-Simplification & Dynamic Multi-Step State-Space Search Mandate (`DEC-028`)

> **Hard Anti-Goal-Drift Rule**: Agents MUST NEVER silently simplify a complex dynamic legal research problem into an easier static or scripted subproblem in order to produce fast `SAT`/`UNSAT` metrics or clean test runs. Whenever computational bounds, abstractions, or depth caps are applied, they MUST be disclosed upfront before reporting results.

Every dynamic multi-step formal search engine in Project SCHENGEN MUST satisfy all **five mandatory technical standards**:

1. **True Forward State Inheritance (`S_0 → E_1 → S_1 → … → E_k → S_k`)**: Every step `t` MUST inherit and deterministically update the complete prior state `S_{t-1}` (held documents, validity/expiry windows, remaining visa entries, rolling 90/180 day counts, physical location, administrative decisions, judicial suspensions, and all EU IT database states). The solver MUST NOT synthesize an end state `S_k` and retroactively assume earlier steps were lawful.
2. **Genuine Free Action Selection**: At every step `t`, the solver MUST freely choose from the available legal actions, jurisdictions (`0..49`), and inter-event time deltas rather than executing a hard-coded human scenario script.
3. **Step-by-Step Jurisdictional Legality**: Every transition `E_t` MUST satisfy the active statutory preconditions of its target jurisdiction given `S_{t-1}`; unlawful jumps or impossible transitions are strictly excluded from lawful-actor searches.
4. **Separated Multi-Timeline Modeling**: Legal effective time, application time (`t_application`), decision adoption time (`t_decision`), service/notification time (`t_service`), issuance time (`t_issue`), database synchronization visibility (`t_sync_visible`), pre-boarding check (`t_pre_boarding_check`), cutover (`t_cutover`), and physical execution (`t_execution`) MUST remain distinct modeled anchors.
5. **Full Search Disclosure & Four-Way Outcome Classification**:
   - Every run MUST emit a machine-readable manifest disclosing exact variable domains, state-vector width, action alphabet, pruning/blocking clauses, per-depth `SAT`/`UNSAT`/`UNKNOWN` counts, wall-clock runtimes, and exact termination conditions.
   - Discovered trajectories MUST be explicitly separated into four distinct categories—NEVER lumped together as generic "vulnerabilities":
     1. `LAWFUL_NORMAL_TRAJECTORY` (expected lawful baseline);
     2. `ADMIN_FRICTION_TRAJECTORY` (lawful administrative delay, verification hold, or procedural burden);
     3. `SYSTEM_DATA_ERROR_TRAJECTORY` (automated database flag or cross-system state contradicting substantive legal status);
     4. `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` (direct cross-regime statutory collision, destruction of higher-precedence substantive right, or unlawful blocking despite lawful compliance).
6. **Incremental Depth Discipline (Open-Ended Upper Bound)**: Dynamic search MUST progress incrementally (`k = 1 → 2 → 3 → 4 → 5 → 6`, preserving per-depth search records and verifying genuine minimal-depth emergence so deeper traces are not padded shallow traces), and the engine architecture MUST remain extensible to arbitrary depth `k > 6`. Shallow-depth `UNSAT` is NEVER a completeness proof for deeper horizons.
