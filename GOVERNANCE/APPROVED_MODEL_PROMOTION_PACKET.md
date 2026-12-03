# Approved Model Promotion Packet (`GOVERNANCE/APPROVED_MODEL_PROMOTION_PACKET.md`)

> **Governance Gate:** `MODEL/approved/` remains **STRICTLY EMPTY (`.gitkeep` only)** until the human Principal Investigator (PI) explicitly signs off on specific rules and probes below.  
> **Prepared By:** Agent `00` (Chief Architect / Governance Orchestrator) — `2026-12-03`  
> **Supporting Evidence:**
> - `LEGAL/EU/` (`wave1` + `wave2` + `wave3a` + `wave3b` = **52 structured EU rule cards** across **18 / 18 modules `A`–`R`**)
> - `LEGAL/EU/official_sources/` (**4,406 deduplicated CELLAR NIMs**, **292 DG HOME SBC Art. 39 OJ notifications** dated `01/09/2026`, **30-state DG HOME Annex 22** verbatim extract dated `11/08/2026`)
> - `LEGAL/NATIONAL/` (**50 / 50 jurisdictions × 8 axes** first-pass evidence cards + `COVERAGE_50x8_SUMMARY.md`)
> - `INDEPENDENT_REVIEW/stage2_adversarial/round4_reverification/ROUND4_REPORT.md` (SHA-256 verified)

---

## 1. Executive Readiness Summary

| Layer / Track | Current Verified State | Ready for `MODEL/approved/` Promotion? | Blocking Items (if any) |
|---|---|---|---|
| **EU Core Acquis (`A`–`R`, 18/18 Modules)** | 52 JSON rule cards (`CLM-0001`..`0027`, `CLM-0075`..`0089`) | **YES — Batch 1 Candidate** (for `[L1]` verbatim-verified provisions) | Sub-clauses explicitly tagged `PENDING_VERBATIM_EXTRACTION` remain excluded until extracted |
| **Official EU Databases (`CELLAR` + `DG HOME`)** | 4,406 exact NIMs + 292 SBC Art. 39 notices + 30-state Annex 22 (`CLM-0090`) | **YES — Ground-Truth Reference Layer** | None (SHA-256 locked, authoritative EU sources) |
| **Formal Probes 1–4 (`MODEL/exploratory/`)** | **10/10 Wave-1 defects CLOSED (`DSP-009`..`018`)**; Probes 1, 2, 3, 4 = `SURVIVES_AS_EXPLORATORY_QUESTION` (`05B` Round-4) | **YES — Candidate for Track-2 Approved Core Kernel + Probes 1–4** | Requires human PI sign-off + final decision on `DSP-001`..`DSP-008` blind-review closure |
| **Formal Probes 5–6 (`MODEL/exploratory/`)** | `DSP-020`, `DSP-021`, `DSP-022` CLOSED; 3 surgical Round-4 findings open (`DSP-023`–`025`) | **HOLD (Needs 1 quick Wave-4 patch + `05B` Round-5)** | `DSP-019`/`023` (`ATK-15`), `DSP-024` (`ATK-16`), `DSP-025` (`ATK-17`) |
| **National Law Layer (50 × 8)** | 50/50 first-pass complete (`[L1]=190`, `[L2]=460`, `[L3]=191`, `[L4]=52`, `[L5]=375`) | **SELECTIVE ONLY** (promote only `[L1]` Annex 22 + verbatim-verified statutory rules; keep `[L5]` out of `MODEL/approved/`) | Remaining `[L5]` gaps must never enter `MODEL/approved/` |

---

## 2. Candidate Promotion Batch 1 — Core Kernel & Probes 1–4 (All `05B` Round-4 `SURVIVES_AS_EXPLORATORY_QUESTION`)

All **10 / 10** Wave-1 adversarial defects (`DSP-009`..`DSP-018`) plus **3 / 4** Wave-2 defects (`DSP-020`, `DSP-021`, `DSP-022`) have been formally verified fixed (`VERIFIED_FIXED_CLOSE`) by independent Red Team `05B` (`ROUND4_REPORT.md`). The following 4 formally audited mechanisms are ready for PI approval to seed `MODEL/approved/`:

1. **Core Kernel & 9-Timestamp Transition Semantics (`core_kernel.py` + `schengen_oracle.py`)**:
   - Monotonic & causal timestamp invariants (`DSP-009`, `DSP-021` CLOSED), document validity windows (`DSP-010` CLOSED), rolling 90/180 calculator (`DSP-011` CLOSED), clean residence-status downgrade (`DSP-012` CLOSED), Reg 2018/1861 Art. 28 SIRENE auto-consultation & in-place resolution (`DSP-015`, `DSP-022` CLOSED), and Reg (EU) 2025/1534 `t_cutover` EES progressive-start switch (`DSP-021` CLOSED).
2. **`PROBE_1_EES_ART35_6_DAY91_OVERSTAY`** (`CLM-0005`, `EU-EES-02`, `EU-EES-03`):
   - Verbatim **EES Reg (EU) 2017/2226 Art. 35(6)** (*"without delay, and in any event not later than five working days"*) lawfully permits a Day-91 automated overstay flag (`Art. 12(3)`) while a timely domestic permit update is still within its 5-working-day statutory window (`DSP-013` CLOSED; `05B` verdict: `SURVIVES_AS_EXPLORATORY_QUESTION`).
3. **`PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL`** (`CLM-0006`, `EU-SIS-01`, `EU-SIS-02`, `EU-SBC-02`):
   - **SIS Reg (EU) 2018/1861 Art. 40(1)(a)** vs **Art. 40(2)** & **Reg 2018/1860 Art. 14(1)** textual omission of interim judicial suspension + cross-border synchronization lag causing refusal at `MS_C` (when not covered by `SBC Art. 6(5)(a)` direct-transit override) (`DSP-014`, `DSP-015`, `DSP-022` CLOSED; `05B` verdict: `SURVIVES_AS_EXPLORATORY_QUESTION`).
4. **`PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT`** (`CLM-0007`, `EU-IO-01`, `EU-ETIAS-02`):
   - **Interoperability Reg (EU) 2019/817 Arts. 28–33**: passport renewal / transliteration drift triggers a `MID` `YELLOW` link causing administrative verification hold despite derived substantive right, resolved via `WHITE` link (`Art. 33`) (`DSP-016` CLOSED; `05B` verdict: `SURVIVES_AS_EXPLORATORY_QUESTION`).
5. **`PROBE_4_LEAN_P5_NON_COMMUTATIVITY`** (`CLM-0005`..`0007`):
   - Reachable-state action-order non-commutativity across `(Revoke, ChangeResidenceStatus)`, `(Revoke, Synchronize)`, and `(ChangeResidenceStatus, Synchronize)`, 1-to-1 verified against exhaustive 12-ordered-pair Python Oracle scan (`DSP-017` CLOSED; `05B` verdict: `SURVIVES_AS_EXPLORATORY_QUESTION`).

---

## 3. Held Back Pending 1 Targeted Wave-4 Fix (Probes 5 & 6)

Do **NOT** promote Probes 5 or 6 into `MODEL/approved/` until Agent `04` fixes and Agent `05B` closes the 3 surgical Round-4 findings:
- **`DSP-019` / `DSP-023` (`ATK-15`, HIGH — Probe 5)**: Remove residual `or has_eu_family_card` fallback in `_step_enter`, `_step_pre_board_check`, and Probe 5 Z3 so static EU sponsors (*McCarthy* `C-434/09`) and unaccompanied holders cannot bypass visa/ETIAS or SIS Art. 24 alerts.
- **`DSP-024` (`ATK-16`, MEDIUM — Probe 6)**: Align `ETIAS_AUTH`-only short-stay re-entry under `pending_renewal_only` between Probe 6 Z3 and `SchengenOracle._step_enter`.
- **`DSP-025` (`ATK-17`, LOW/MEDIUM — Probe 6)**: Split `PL_STEMPEL` (*Ustawa o cudzoziemcach* Art. 108) from `HU_ITJI` (*Btátv. 20. § (5)* border surrender), make `exit_extinguishes_return_right` causally active in Z3, and tighten `ES` (90-day cap under `RD 1155/2024 Art. 5`), `IT` (`Nota 400/C/2006` same-BCP rule), and `DE § 81(3)` initial-application parameters.

---

## 4. PI Sign-Off Checklist (Requires Explicit Human Decision)

- [ ] **Option A (Approve Batch 1 Now):** Authorize Agent `04` to extract the verified Core Kernel + Probes 1–4 + `[L1]` EU Acquis rules (`CLM-0001`..`0027`, `CLM-0075`..`0090` excluding `PENDING_VERBATIM_EXTRACTION` clauses) into `MODEL/approved/` as `APPROVED_MODEL v1.0`, while keeping Probes 5–6 in `MODEL/exploratory/`.
- [ ] **Option B (Close `DSP-023`–`025` First, Then Promote All 6/6 Probes Together):** Run one fast Wave-4 remediation (`04`) + Round-5 verification (`05B`) to close `ATK-15`..`ATK-17`, then promote Core Kernel + ALL 6/6 Probes into `MODEL/approved/` in one clean sweep.
- [ ] **Option C (Hold `MODEL/approved/` Closed Until Stage-1 Blind Review `DSP-001`..`DSP-008` Receives Formal `05A`/`05B` Sign-Off):** Keep `MODEL/approved/` locked until `DSP-001`..`DSP-008` (`UNDER_INVESTIGATION`) are also formally audited and closed.
