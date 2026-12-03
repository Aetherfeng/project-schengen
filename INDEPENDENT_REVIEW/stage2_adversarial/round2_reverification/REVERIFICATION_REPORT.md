# Stage 2 Round 2 Independent Adversarial Re-Verification Report (Agent 05B)

- **Reviewer**: Agent 05B (Independent Red Team — Stage 2, Round 2 Re-Verification)
- **Target Remediation**: Commit `e14b7a8` (`fix(04-exploratory): remediate ATK-01..ATK-10`), checked at `HEAD = b281b4a`
- **Epistemic / Write-Boundary Isolation**:
  - Zero files modified in `MODEL/`, `EXPERIMENTS/`, `LEGAL/`, `GOVERNANCE/`, or Round-1 files directly under `INDEPENDENT_REVIEW/stage2_adversarial/`.
  - `MODEL/approved/` remains empty (`.gitkeep` only), and `grep -rn "HYPOTHETICAL_PENDING_REVIEW\|HYP_"` across `MODEL/approved/`, `LEGAL/`, and `GOVERNANCE/CLAIM_LEDGER.csv` returns `NO_LEAKAGE`.
  - Round-1 `INDEPENDENT_REVIEW/stage2_adversarial/SHA256SUMS.txt` verified `OK` on all 8 original deliverables.
- **Primary Executable Reproduction Commands**:
  ```bash
  python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round2_reverification/reverify_harness.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/verify_atk_remediation.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/run_exploratory.py \
    --manifest-path /home/coder/.gemini/antigravity-cli/brain/a7765cdb-2b4c-43e4-91e1-cc29502c4357/scratch/repro_manifest.json \
    --questions-path /home/coder/.gemini/antigravity-cli/brain/a7765cdb-2b4c-43e4-91e1-cc29502c4357/scratch/repro_questions.md
  ```
  *(Executed from external `cwd=/home/coder/workspace`; `repro_questions.md` diffed byte-for-byte identical (`questions_diff=0`) against `EXPERIMENTS/counterexamples/exploratory_wave1_questions_for_legal_team.md`, and `repro_manifest.json` differed only in `created_at_utc` and `solver_runtime_ms`/`runtime_ms`.)*

---

## 1. Per-Dispute Closure Verdicts (`DSP-009`..`DSP-018`)

**Summary**: **7 / 10 `VERIFIED_FIXED_CLOSE`**, **3 / 10 `PARTIAL_REMAINS_OPEN`**, **0 `NEW_REGRESSION_FOUND`** (with 2 additional non-blocking edge-case observations documented in §2).

| Dispute ID | Attack ID | Severity | Round 2 Verdict | Executive Basis |
|---|---|---|---|---|
| `DSP-009` | `ATK-01` | HIGH | **`PARTIAL_REMAINS_OPEN`** | Original backward-clock `Exit` (`100 -> 10`), negative `t_service`, and `t_db_entry < t_decision` are now rejected. **However**, `EventTimestamps.validate_lawful_timestamps()` (`core_kernel.py:109-125`) omits `t_execution >= t_decision`, allowing `Apply` at `t_execution=10, t_decision=100` (`filed_at=100`) to be granted by `Issue` at `clock=50` with `replay_ok=True`. |
| `DSP-010` | `ATK-02` | HIGH | **`VERIFIED_FIXED_CLOSE`** | Expired passports/permits (`clock=500 > valid_until=5/10`), future-dated passports (`clock=50 < valid_from=100`), and pre-visibility ETIAS (`clock=150 < visible_at=200`) are all rejected/refused; `clock=200 == visible_at` admits cleanly. |
| `DSP-011` | `ATK-03` | MEDIUM | **`VERIFIED_FIXED_CLOSE`** | `compute_rolling_180_days` (`schengen_oracle.py:581-608`) detects multi-entry 96-day overstay (`[0..59] + [65..100]`), merges same-day exit+re-entry (`[0..59] + [59..89] = 90` days -> non-overstay, Day 90 = `91` days -> overstay), and handles 180-day slide-off (`40` days). |
| `DSP-012` | `ATK-04` | MEDIUM | **`VERIFIED_FIXED_CLOSE`** | Downgrading `TCN_RESIDENT -> TCN_SHORT_STAY` without a residence permit cleanly removes `StayBasis.NATIONAL_RESIDENCE`, sets `ees_exempt=False`, `etias_exempt=False`, `intra_schengen_move=False`, and eliminates the spurious `ees=True, actual=False` discrepancy. *(See §2 `OBS-01` for an edge bug when `eu_citizen=True` or `has_permit=True`.)* |
| `DSP-013` | `ATK-05` | HIGH | **`VERIFIED_FIXED_CLOSE`** | Probe 1 Z3 enforces `(t_erase_db_visible - t_permit_decision) <= 7` (`z3_exploratory_probes.py:227`), Control Query 3 confirms `> 7` is `UNSAT`, Control Query 4 confirms `actual_overstay == True` is `SAT`, and `SchengenOracle.precondition` (`schengen_oracle.py:737-747`) rejects `lag=8` and `lag=149` while accepting `lag=7`. *(Caveat: `<= 7` calendar days assumes no public holidays; `Optimize` selects retroactive `t_permit_effect=1 < t_permit_decision=90`, though non-retroactive Day-89 -> Day-91 is also `SAT`.)* |
| `DSP-014` | `ATK-06` | CRITICAL | **`VERIFIED_FIXED_CLOSE`** | `judicial_suspension_active(state)` (`schengen_oracle.py:531-543`) and `run_exploratory.py:86` check `state.clock >= d.suspended_at` (`t_service`). A 5-point differential sweep across `t_approach in {5, 9, 10, 11, 12}` (`t_service=10, t_withdraw_visible=12`) yields 100% Z3-vs-Oracle agreement (`False` at `t=5,9`, `True` at `t=10,11,12`). |
| `DSP-015` | `ATK-07` | HIGH | **`PARTIAL_REMAINS_OPEN`** | `non_refoulement_shield`, `eu_citizen`, `national_alert_countries`, `RENEWAL_RECEIPT` (`sbc_art39_notified=False`), and `transit_to_issuing_ms=True` (when `MS_C` entitlement is pre-seeded) work. **However**: (1) `_step_enter` (`schengen_oracle.py:881-888, 912-931`) **refuses** an SBC Art. 6(5)(a) transit traveler (`REFUSED_BORDER_CHECK`) if `CountryEntitlement(MS_C)` is not pre-populated in `init_state`; (2) Reg 2018/1861 Art. 28 prior SIRENE consultation (`schengen_oracle.py:1185-1230`) remains a passive `PENDING` record that never blocks alert activation or resolves. |
| `DSP-016` | `ATK-08` | HIGH | **`VERIFIED_FIXED_CLOSE`** | Probe 3 derives `substantive_entitlement` from passport/stay-basis/SIS-alert (`z3_exploratory_probes.py:877-881`), `_step_correct("MID")` resolves to `MIDLinkColor.WHITE` (Reg 2019/817 Art. 33, `schengen_oracle.py:1301-1306`), and valid `ETIAS_2` + unverified `YELLOW` MID produces `HELD_PENDING_MID_VERIFICATION` (`legal_fiction_non_entry=True`, `0` formal `REFUSAL` decisions), followed by `ADMITTED` after `CORRECT("MID")`. |
| `DSP-017` | `ATK-09` | CRITICAL | **`PARTIAL_REMAINS_OPEN`** | Control Query 1 is accurately relabeled, `Delete("EES")` precondition and FIFO `Synchronize` match Oracle, and `(Revoke, ChangeResidenceStatus)` is discovered and verified. **However**: (1) Z3 `encode_p5` (`z3_exploratory_probes.py:1300-1408, 1436-1461`) claims `(Synchronize, Delete)` is `UNSAT`, yet `SchengenOracle` exhibits reachable non-commutativity on `(Synchronize, Delete)` at `clock=10` (`ees_file.calc_days = 11` vs `1`) because `encode_p5` omits `ees_calc_days`; (2) Z3 `minimized_witness` (`init_ees_present=False, init_q_ees_erase=False`) does not match Oracle's `_build_reachable_probe4_state` (`ees_file.present=True, sync_queue=[EES_ERASE]`). |
| `DSP-018` | `ATK-10` | MEDIUM | **`VERIFIED_FIXED_CLOSE`** | `run_exploratory.py:44-53` resolves paths via `Path(__file__).resolve().parents[2]`, `_safe_optimize_model` (`z3_exploratory_probes.py:137-150`) guards `opt.model()` on `opt_check == z3.sat`, external-cwd execution succeeds cleanly, and manifest counts reconcile (`primary_sat=4, control_sat=1, pair_sat=2 -> total_sat=7; total_unsat=17; total_unknown=0; total_distinct_queries=24; optimize_passes=4; total_solver_calls=28`). *(See §2 `OBS-02` on `_tally_counts` when `opt_res == "UNKNOWN"`.)* |

---

## 2. Detailed Evidence for Remaining Open Disputes & New Edge Cases

### A. `DSP-009` (`PARTIAL_REMAINS_OPEN`): `t_execution < t_decision` Causal Inversion (`core_kernel.py:96-125`)
- **Code Location**: `MODEL/exploratory/core_kernel.py:96-125` (`EventTimestamps.validate_causal_ordering`, `validate_lawful_timestamps`).
- **Mechanism**: `validate_causal_ordering()` enforces `t_db_visible >= t_db_entry`, `t_service >= t_decision`, and `t_db_entry >= t_decision`, while `validate_lawful_timestamps()` adds `t_execution >= current_clock` and non-negativity. Neither enforces `t_execution >= t_decision`.
- **Live Witness (`reverify_harness.py::verify_dsp_009_atk_01`)**:
  - Step 0 (`Apply` for `RESIDENCE_PERMIT_1030`, `t_decision=100, t_execution=10`) -> `ok=True`, creates `ApplicationRecord(filed_at=100)`, sets `clock=10`.
  - Step 1 (`Issue` at `t_decision=50, t_execution=50`) -> `ok=True`, grants the application at `clock=50` — **50 days before `filed_at=100`**, with `p1_precondition_soundness=True`.
- **Required Fix to Close**: Enforce `t_execution >= t_decision` in `EventTimestamps.validate_causal_ordering()` (or `validate_lawful_timestamps()`) under `LAWFUL_STATUTORY_ACT`.

### B. `DSP-015` (`PARTIAL_REMAINS_OPEN`): SBC Art. 6(5)(a) Transit Without Pre-Seeded `MS_C` Entitlement & Passive Art. 28 SIRENE (`schengen_oracle.py:881-931, 1185-1230`)
- **Code Locations**:
  - `MODEL/exploratory/schengen_oracle.py:881-888, 912-931` (`_step_enter`)
  - `MODEL/exploratory/schengen_oracle.py:1185-1230` (`_step_alert`)
- **Observed Failures (`reverify_harness.py::verify_dsp_015_atk_07`)**:
  1. When a traveler holds a valid `PP_1` and Art. 39-notified `RES_A` (`MS_A`), and `entitlements` contains only `CountryEntitlement(MS_A, ...)` (omitting `MS_C`), calling `Enter(MS_C, transit_to_issuing_ms=True)` during an `MS_B` SIS alert yields `transit_override=True` at line 875, **but** `etias_ok=False` and `substantive_ok=False` at lines 881–888, falling through to `REFUSED_BORDER_CHECK` (`AdminDecision(decision_kind="REFUSAL")`) at lines 912–931! In Probe 2 and `verify_atk_remediation.py`, this was masked because `CountryEntitlement(MS_C, entry_right=PERMITTED, etias_exempt=True)` was manually pre-populated in `init_state`.
  2. `_step_alert` (`schengen_oracle.py:1185-1230`) still activates `SISAlert24(..., active=True)` immediately on a valid permit holder while appending `SireneConsultation(..., status="PENDING")` that is never consulted or transitioned anywhere in the state machine.
- **Required Fix to Close**: In `_step_enter`, let `transit_override=True` (valid Art. 39 permit + physical possession + not on `national_alert_countries`) satisfy SBC Art. 6(5)(a) transit entry + ETIAS exemption (Reg 2018/1240 Art. 2(2)(b)) without requiring a pre-seeded `CountryEntitlement(MS_C)`, and either model or explicitly scope-exclude Reg 2018/1861 Art. 28 prior consultation resolution with a tracked dispute branch.

### C. `DSP-017` (`PARTIAL_REMAINS_OPEN`): Probe 4 Misses Reachable `(Synchronize, Delete)` Non-Commutativity & Witness/Oracle Init Mismatch (`z3_exploratory_probes.py:1300-1461, 1531-1536`)
- **Code Locations**:
  - `MODEL/exploratory/z3_exploratory_probes.py:1300-1417, 1436-1461, 1643-1647` (`encode_p5`, `pair_matrix_scan`)
  - `MODEL/exploratory/schengen_oracle.py:1312-1319, 1367-1370` (`_step_delete`, `_step_synchronize`)
  - `MODEL/exploratory/z3_exploratory_probes.py:1146-1243, 1526-1539` (`_build_reachable_probe4_state` vs `witness`)
- **Observed Failures (`reverify_harness.py::verify_dsp_017_atk_09`)**:
  1. **Missed 3rd Non-Commuting Pair `(Synchronize, Delete)`**: Starting from a clean empty state, `Enter(t=0) -> ChangeResidenceStatus(TCN_RESIDENT, t=5)` reaches a valid state (`ees_file.present=True, ees_file.erased=False, ees_file.calc_days=1, ees_exempt=True, sync_queue=()`). At `clock=10`:
     - `Synchronize -> Delete("EES")`: `ok=True`, `Synchronize` updates `ees_file.calc_days = 11` before `Delete` sets `erased=True` -> final `calc_days = 11`.
     - `Delete("EES") -> Synchronize`: `ok=True`, `Delete` sets `erased=True` (`calc_days` remains `1`), and `Synchronize` skips the `calc_days` update because `ees.erased == True` -> final `calc_days = 1`.
     - Thus `both_ok=True` and `state_AB != state_BA`, **contradicting** Probe 4's `pair_matrix_scan` result `{"pair": "(Synchronize, Delete)", "result": "UNSAT"}` and `unexplored_space_disclosure` claiming all 6 pairs were exhaustively checked and only 2 fail commutativity!
  2. **Z3 Witness vs. Oracle `init_state` Mismatch**: Z3's `minimized_witness` reports `init_ees_present=False, init_q_ees_erase=False` (`exploratory_wave1_manifest.json:637, 641`), whereas `_build_reachable_probe4_state` supplies Oracle with `ees_file.present=True` and `sync_queue=[SYNC_EES_ERASE_RES_1]` (`init_q_ees_erase=True`).
- **Required Fix to Close**: Either add `ees_calc_days` (and `last_updated`) to `encode_p5` so Z3 discovers `(Synchronize, Delete)` (or clarify whether `ees_file.calc_days` after `erased=True` should be cleared/ignored in `SchengenOracle._step_delete`), and synchronize Z3's witness initial state with `_build_reachable_probe4_state`.

### D. Additional Non-Blocking Edge-Case Observations (Logged for Wave-2 Hardening)
1. **`OBS-01` (`schengen_oracle.py:1475-1498`, `ChangeResidenceStatus`)**: When `has_permit=True` or `eu_citizen=True`, calling `ChangeResidenceStatus(ASYLUM_APPLICANT)` preserves `NATIONAL_RESIDENCE` and `etias_exempt=True`, yet line 1496 unconditionally overwrites `ees_exempt=False` (`new_edge_observation_eu_or_permit_ees_exempt: False`).
2. **`OBS-02` (`z3_exploratory_probes.py:173-183`, `_tally_counts`)**: Line 180 adds `opt_unk` into `unknown_count` while `distinct_queries` excludes `optimize_passes`. Under `timeout`/`UNKNOWN` on `Optimize`, `sat_count + unsat_count + unknown_count` would exceed `distinct_queries` by `1` (benign currently since `total_unknown == 0`).
3. **`OBS-03` (`schengen_oracle.py:1304`, `_step_correct("MID")`)**: Converts *all* entries in `mid_links` to `WHITE`, so any co-existing `GREEN` (different persons, Art. 31) link would also be overwritten to `WHITE` unless filtered by `link_id` or `YELLOW`.

---

## 3. Updated Per-Probe Dispositions (Probes 1–4)

| Probe ID | Round 1 Disposition | Round 2 Disposition | Rationale |
|---|---|---|---|
| `PROBE_1_EES_ART35_6_DAY91_OVERSTAY` | `INCONCLUSIVE` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | Bounded `<= 7`-day Art. 35(6) ceiling enforced in both Z3 and Oracle; `actual_overstay` is `SAT`; rolling 90/180 works in Oracle; non-retroactive Day-89 -> Day-91 witness also holds; SBC Art. 12(2)/Art. 35(5) rebuttal properly framed as an open question for Agents 01 & 02. |
| `PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL` | `FAILS` | **`CONDITIONALLY_SURVIVES`** *(pending `DSP-015`)* | Critical `ATK-06` (`judicial_suspension_active` pre-service timing) is fully fixed and verified across 5-point sweep; Probe 2 cleanly isolates non-transit entry. Remains conditional on `DSP-015` (SBC Art. 6(5)(a) transit without pre-seeded `MS_C` entitlement + Art. 28 prior consultation). |
| `PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT` | `FAILS` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `substantive_entitlement` is derived, `MIDLinkColor.WHITE` (Art. 33) replaces `GREEN`, and unverified `YELLOW` MID alone yields `HELD_PENDING_MID_VERIFICATION` (`0` formal refusals) cleanly separated from ETIAS lockout (`LOCKED_ETIAS_AND_MID_YELLOW`). |
| `PROBE_4_LEAN_P5_NON_COMMUTATIVITY` | `FAILS` | **`FAILS_EXHAUSTIVENESS_CLAIM`** *(pending `DSP-017`)* | Control Query 1, FIFO queue, `Delete(EES)` precondition, and `(Revoke, ChangeResidenceStatus)` are fixed, **but** Z3 misses reachable `(Synchronize, Delete)` non-commutativity (`calc_days`: `11` vs `1`) and Z3's witness initial state diverges from Oracle's `_build_reachable_probe4_state`. |
