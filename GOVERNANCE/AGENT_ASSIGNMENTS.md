# Agent Assignments & Hard Permission Matrix (`GOVERNANCE/AGENT_ASSIGNMENTS.md`)

> **Governance Principle**: Each Agent operates in an isolated context with explicit tool permissions and disjoint directory write ownership. No Agent may silently expand its authority or edit another Agent's domain.

---

## 1. Role & Permission Matrix

| Agent ID | Subagent Type Name | Role | Tool Access | Exclusive Write Directories | Read / Blinding Constraints | Current Activation State |
|---|---|---|---|---|---|---|
| **`00`** | *(Main Conversation)* | **Research Director / Governance** | Full (Orchestration + Governance) | `GOVERNANCE/`, `RELEASES/`, `EXPERIMENTAL_PLAN.md` | Reads all finalized handoffs; **never** invents legal rulings or suppresses Red Team disputes | **ACTIVE** |
| **`01`** | `eu-acquis-auditor` | **EU Acquis Research** | Read + Web Search + Write (scoped) | `LEGAL/EU/`, `LEGAL/CASE_LAW/`, `LEGAL/LEGAL_DEPENDENCIES/` | Forbidden from editing `MODEL/`, `GOVERNANCE/`, or `INDEPENDENT_REVIEW/`; does NOT write Z3 constraints or declare legal bugs | **READY** |
| **`02`** | `national-law-auditor` | **National Law Research (Sharded Batches)** | Read + Web Search + Write (scoped) | `LEGAL/NATIONAL/<ISO_CODE>/` | Invoked in parallel batches (5–6 jurisdictions/batch) using uniform evidence template; never substitutes MS-A law for MS-B law; forbidden from editing `MODEL/` | **READY** |
| **`03`** | `legacy-forensics` | **Legacy Forensics** | **READ-ONLY** (`EnableWriteTools=false`) | None (delivers signed forensic report to `00`) | Audits `LEGACY_FROZEN/` directly without trusting legacy prose reports; **DORMANT** in Clean-Room v2 mode until legacy repo is mounted | **DORMANT (Clean-Room v2)** |
| **`04`** | `formal-methods` | **Formal Methods (Dual-Track)** | Read + Write + Z3/Python Execution | `MODEL/exploratory/`, `MODEL/approved/`, `MODEL/state_machine/`, `MODEL/z3/`, `EXPERIMENTS/` | **Dual-Track Rule**: May start `MODEL/exploratory/` immediately (`HYPOTHETICAL_PENDING_REVIEW`); may ONLY write to `MODEL/approved/` using `CLAIM_LEDGER.csv` entries with `approval_status = APPROVED_AUTHORITATIVE`. Must emit `search_manifest.json` + independent Python oracle | **READY (Exploratory Track)** |
| **`05A`** | `red-team-blind` | **Independent Red Team — Stage 1 Blind Legal Scope Review** | **READ-ONLY** + Web Search (`EnableWriteTools=false`) | None (`00` freezes output verbatim to `INDEPENDENT_REVIEW/stage1_blind/` + SHA-256) | **HARD BLINDING**: Allowed to read ONLY `GOVERNANCE/PROJECT_CHARTER.md`, `RESEARCH_QUESTIONS.md`, `JURISDICTION_REGISTER.csv`, and primary external law. **STRICTLY FORBIDDEN** from reading `LEGAL/EU/`, `LEGAL/NATIONAL/`, `MODEL/`, `EXPERIMENTS/`, or `docs/` | **READY (Stage 1 First)** |
| **`05B`** | `red-team-adversarial` | **Independent Red Team — Stage 2 Adversarial Model Review** | Read + Execution + Write (scoped) | `INDEPENDENT_REVIEW/stage2_adversarial/` | **LOCKED UNTIL `05A` STAGE 1 REPORT IS FROZEN & COMMITTED.** Once unlocked, inspects AND executes `MODEL/`, `EXPERIMENTS/`, Z3 scripts, `search_manifest.json`, and Python oracles to find bugs, `UNKNOWN` gaps, circular validation, and counter-interpretations | **READY — 05A freeze verified; awaiting independent execution dispatch** |
| **`06`** | `lean4-verifier` *(Deferred)* | **Lean 4 Proof Engineering** | Read + Lean 4 Execution + Write (scoped) | `MODEL/lean/` | Defined and invoked ONLY after `MODEL/approved/` formal transition semantics freeze | **DEFERRED** |

---

## 2. Operational Sequencing Protocol

1. **Step 1 (NOW)**: `00` initializes Git repository, freezes `GOVERNANCE/` v2.0 charter, registers `01`, `02`, `03`, `04`, `05A`, `05B`.
2. **Step 2 (Wave 1 Parallel — Unanchored)**:
   - Launch **`05A` (`red-team-blind`)** FIRST/IN PARALLEL while strictly isolated from `LEGAL/EU/`, `LEGAL/NATIONAL/`, `MODEL/`, and `docs/`.
   - Launch **`01` (`eu-acquis-auditor`)** on Priority EU Modules (e.g., Ring 1 Core + Cross-Regime interfaces) to build primary-source article rule cards.
   - Launch **`02` (`national-law-auditor`)** Sharded Batch 1 (e.g., 5–6 diverse jurisdictions across different legal families, NOT just IT/FR).
   - Launch **`04` (`formal-methods` — `EXPLORATORY_MODEL` track ONLY)** to build the domain-agnostic `LegalStateSpaceCore` prototype + exploratory Z3 probes returning legal questions to `01`/`02`.
3. **Step 3 (Freeze & Cross-Compare)**:
   - `00` freezes `05A` blind report in `INDEPENDENT_REVIEW/stage1_blind/` with SHA-256 lock.
   - `00` cross-compares `05A` blind scope findings vs `01`/`02` outputs; every discrepancy enters `GOVERNANCE/DISPUTE_REGISTER.md`.
   - `00` updates `GOVERNANCE/CLAIM_LEDGER.csv` and `JURISDICTION_REGISTER.csv`.
4. **Step 4 (Unlock Approved Model & `05B` Adversarial Review)**:
   - Approved claims unlock `04` to populate `MODEL/approved/`.
   - Frozen `05A` report unlocks **`05B` (`red-team-adversarial`)** to execute and attack `MODEL/` and `EXPERIMENTS/`.
5. **Step 5 (Post-Freeze)**:
   - Activate `06` (`lean4-verifier`) to prove general theorems `P1–P8` over frozen approved semantics.
