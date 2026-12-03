# 02 — Code and State-Machine Attack Report (Work Package 05B-2)

Every defect below was independently executed via `INDEPENDENT_REVIEW/stage2_adversarial/attack_harness.py` against the isolated `ffc964b` checkout.

Reproduction command for all code/state-machine attacks:
```bash
python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/attack_harness.py \
  --model-dir /tmp/schengen_05b_ffc964b/MODEL/exploratory
```

---

## Summary of Executable Code & Semantic-Mismatch Defects

### 1. `ATK-01` (HIGH — Code Defect): Non-Monotone / Time-Travel Timestamps Accepted as `LAWFUL_STATUTORY_ACT`
- **Source**: `MODEL/exploratory/core_kernel.py:81-83`; `MODEL/exploratory/schengen_oracle.py:559-564, 676, 782-810`.
- **Mechanism**: `SchengenOracle.precondition()` enforces only `ts.t_db_visible >= ts.t_db_entry` (`validate_monotone_db_pipeline`). It never checks `ts.t_execution >= state.clock`, `ts.t_service >= ts.t_decision`, `ts.t_db_entry >= ts.t_decision`, or non-negativity. `_step_exit` computes `days = ts.t_execution - ees.entry_day + 1`, while `step()` silently clamps `new_clock = max(state.clock, ts.t_execution)`.
- **Observed Attack Output**: `Enter` at `t_execution=100` followed by `Exit` at `t_execution=10` (with `t_service=-5, t_decision=50, t_db_entry=1, t_db_visible=2`) yields:
  - `replay_ok = true`, `p1_precondition_soundness = true`, `p3_history_immutability = true`, `p4_sync_non_creation = true`
  - `entry_day = 100`, `exit_day = 10`, `calc_days = -89`, `final_clock = 100`.
- **Impact**: `SchengenOracle` classifies physically impossible backward-time traces as `LAWFUL_STATUTORY_ACT` with passing P1/P3/P4 invariants.

### 2. `ATK-02` (HIGH — Code Defect): Document Expiry (`valid_from` / `valid_until`) and `ETIASRecord.visible_at` Completely Ignored
- **Source**: `MODEL/exploratory/schengen_oracle.py:462-474, 495-526, 569-574`.
- **Mechanism**: `_active_valid_passport()`, `_has_valid_residence_permit()`, and `_etias_valid_for_active_passport()` check `legal_status == DocLegalStatus.VALID` without ever checking `d.valid_from <= state.clock <= d.valid_until` or `etias.visible_at <= state.clock`.
- **Observed Attack Output**: At `clock=500`, with passport `valid_until=5`, residence permit `valid_until=10`, and `ETIASRecord(..., visible_at=999)`:
  - `replay_ok = true`, `last_border_outcome = "ADMITTED"`, `has_valid_res_permit_helper = true`, `actual_overstayer_at_t500 = false`.
- **Impact**: Expired travel documents/permits remain permanently valid in `SchengenOracle`, and un-synchronized ETIAS authorizations (`visible_at > clock`) take immediate effect.

### 3. `ATK-03` (MEDIUM — Code Defect): Single-Stay `actual_overstayer` & `EESFile` Miss Rolling 90/180 Overstays
- **Source**: `MODEL/exploratory/schengen_oracle.py:507-526, 768-778`; `MODEL/exploratory/z3_exploratory_probes.py:177-182`.
- **Mechanism**: `actual_overstayer()` inspects only `enters[-1].day_tick`, and `_step_enter()` overwrites `EESFile` with `calc_days=1` on every entry.
- **Observed Attack Output**: Entry day 0 -> Exit day 59 (60 days) -> Re-entry day 65 -> Evaluated day 100 (36 days on second stay, **96 cumulative days in a 101-day window**):
  - `cumulative_days_in_180_window = 96`, `ees_calc_days = 36`, `ees_reports_overstayer = false`, `actual_overstayer = false`.
- **Impact**: `SchengenOracle` fails to model SBC Art. 6(1) / EES Art. 11 rolling 90/180 calculation and cannot detect multi-entry overstays or multi-entry Probe 1 interactions.

### 4. `ATK-04` (MEDIUM — Code Defect): `CHANGE_RESIDENCE_STATUS` Fails to Clear `NATIONAL_RESIDENCE` / `etias_exempt` on Downgrade
- **Source**: `MODEL/exploratory/schengen_oracle.py:1222-1244, 513-517`.
- **Mechanism**: When `act.new_category` is not `TCN_RESIDENT` or `EU_LTR`, line 1237 executes `replace(cur_ent, ees_exempt=False)`, leaving `StayBasis.NATIONAL_RESIDENCE` and `etias_exempt=True` intact.
- **Observed Attack Output**: Transitioning `TCN_RESIDENT -> TCN_SHORT_STAY`, entering at day 3, and syncing at day 120 yields `ees_exempt = false`, `etias_exempt = true`, `stay_basis_after_downgrade = ["NATIONAL_RESIDENCE", "SHORT_STAY_90_180"]`, `ees_reports_overstayer = true`, `actual_overstayer = false`.
- **Impact**: Creates a spurious Probe-1-like discrepancy (`ees=True, actual=False`) through a state-transition bug rather than Art. 35(6) lag.

### 5. `ATK-06` (CRITICAL — Z3-vs-Oracle Semantic Mismatch): Probe 2 `judicial_suspension_active` Pre-Service Divergence
- **Source**: `MODEL/exploratory/z3_exploratory_probes.py:463`; `MODEL/exploratory/schengen_oracle.py:1055-1070`; `MODEL/exploratory/run_exploratory.py:76`.
- **Mechanism**:
  - Z3 Probe 2 defines `judicial_suspension_active == (t_approach_ms_c >= t_suspend_service)` (`z3_exploratory_probes.py:463`), and Control Query 2 asserts `t_approach_ms_c < t_suspend_service AND judicial_suspension_active == True` is `UNSAT`.
  - In `SchengenOracle._step_suspend()` (`schengen_oracle.py:1060`), `d.suspended = True` is set immediately when `SUSPEND` executes (at `t_decision=3`), regardless of `ts.t_service=10 > clock`, and `run_exploratory.py:76` checks `any(d.suspended for d in final_a.admin_proc.active_decisions)` without comparing `clock >= d.suspended_at`.
- **Observed Attack Output**: With `t_suspend_decision=3`, `t_suspend_service=10`, `t_approach_ms_c=5`:
  - `clock_at_approach = 5`, `decision_suspended_at_t_service = 10`
  - `oracle_run_exploratory_susp_active = true` vs `z3_probe2_susp_active_satisfiable = "UNSAT"` (`semantic_mismatch_confirmed = true`).
- **Impact**: On any trace where `t_approach_ms_c` falls between `t_suspend_decision` and `t_suspend_service`, Z3 and the Python differential verifier disagree. Differential agreement in `exploratory_wave1_manifest.json` held only because Probe 2's minimized witness set `t_suspend_decision == t_suspend_service == 3`.

### 6. `ATK-07` (HIGH — Dead/Decorative State Fields & Unconditional Refusal in `_step_enter`)
- **Source**: `MODEL/exploratory/schengen_oracle.py:256-279, 306, 709-752, 850`.
- **Mechanism**: `DocumentRecord.territorial_scope`, `DocumentRecord.sbc_art39_notified`, `DocumentRecord.physical_possession`, `CountryEntitlement.non_refoulement_shield`, `CountryEntitlement.intra_schengen_move`, `IdentityState.eu_citizen`, and `SpatialState.legal_fiction_non_entry` are never read anywhere in `schengen_oracle.py`. Furthermore, `_step_issue()` hardcodes `sbc_art39_notified=True` for *all* issued documents including `RENEWAL_RECEIPT` (`line 850`).
- **Observed Attack Output**: Even with `eu_citizen=True`, `non_refoulement_shield=True`, and valid `RES_A`, `_step_enter` at `MS_C` outputs `"REFUSED_SIS_ART24"`, and issuing `RENEWAL_RECEIPT` sets `renewal_receipt_sbc_art39_notified = true`.

### 7. `ATK-08` (HIGH — Code & Legal-Mapping Defects in Probe 3: `MIDLinkColor.GREEN` vs `WHITE`, Hardcoded Refusal)
- **Source**: `MODEL/exploratory/schengen_oracle.py:737-751, 1076-1080`; `MODEL/exploratory/z3_exploratory_probes.py:740-745`.
- **Mechanism**:
  1. `_step_correct("MID")` (`line 1078`) sets every resolved MID link to `MIDLinkColor.GREEN` (Reg 2019/817 Art. 31: *different individuals*) instead of `MIDLinkColor.WHITE` (Art. 33: *same person* after lawful transliteration change).
  2. Even when the traveler obtains a brand-new valid `ETIAS_2` bound to `PP_NEW`, `_step_enter` (`lines 737-745`) still produces `last_border_outcome = "REFUSED_BORDER_CHECK"` and emits a formal `AdminDecision(decision_kind="REFUSAL")` solely due to the unverified `YELLOW` MID link.
- **Observed Attack Output**: `new_etias_valid_for_pp_new = true`, `border_outcome_with_valid_new_etias = "REFUSED_BORDER_CHECK"`, `emitted_formal_refusal_decisions = ["REFUSAL"]`, `mid_link_color_after_correct = ["GREEN"]`.

### 8. `ATK-09` (CRITICAL — Probe 4 Mislabeled Control Query, 2 Z3-vs-Oracle Mismatches, & Missing Non-Commuting Pair)
- **Source**: `MODEL/exploratory/z3_exploratory_probes.py:976-1122`; `MODEL/exploratory/schengen_oracle.py:640-649, 1105-1139`.
- **Defects Proven**:
  1. **Mislabeled Control Query 1 (`line 1094`)**: Named `"revoke_vs_sync_with_empty_queue_and_vis_already_valid_still_diverges_on_pending_queue"`, yet its Z3 constraints (`lines 1097-1102`) actually encode `op_a == 2 (ChangeResidenceStatus)` and `op_b == 3 (Delete(EES))`.
  2. **Z3-vs-Oracle Mismatch on `Delete(EES)` Precondition**: Z3 `encode_p5` (`line 1009`) requires `ees_ex == True`, whereas `SchengenOracle.precondition` (`line 643`) accepts `_has_valid_residence_permit(state)` even when `ees_exempt == False`. On `(Delete, ChangeResidenceStatus)` with `init_res_valid=True, init_ees_present=True, init_ees_exempt=False`, Z3 returns `UNSAT` for `both_ok`, whereas `SchengenOracle` returns `ok=True` (`oracle_delete_before_change_res_status_when_res_valid_ok = true`).
  3. **Z3-vs-Oracle Mismatch on `Synchronize` Queue Precedence**: Z3 `encode_p5` (`lines 1017-1021`) hardcodes `q_rev` overriding `q_valid` whenever both are pending. `SchengenOracle._step_synchronize` (`lines 1105-1119`) processes `sync_queue` in FIFO order: `[M_REV, M_VAL]` yields `VALID`, whereas Z3 yields `REVOKED_EX_NUNC (1)`.
  4. **Missed Non-Commuting Pair & Unreachable Initial State**: Exhaustive enumeration of all 192 reduced `(op_a < op_b)` states in `encode_p5` yields **32 SAT non-commuting instances**: 16 for `(Revoke, Synchronize)` (including when `sync_queue` is initially empty!) and 16 for `(Revoke, ChangeResidenceStatus)` (omitted by Probe 4). Moreover, Probe 4's witness starts from an unverified-reachable, internally contradictory initial state (`RES_1=VALID`, `VIS=REVOKED_EX_NUNC`, `sync_queue=[VIS->VALID]`).

### 9. `ATK-10` (MEDIUM — Reporting & Robustness Defects: Hardcoded Runner Paths, Double-Counted `Optimize`, Unsafe `opt.model()`)
- **Source**: `MODEL/exploratory/run_exploratory.py:42-43`; `MODEL/exploratory/z3_exploratory_probes.py:202, 234-237, 487, 517-520, 770, 806-809, 1075, 1124-1127`.
- **Details**:
  - `run_exploratory.py:42-43` hardcodes `/home/coder/workspace/shengen/EXPERIMENTS/...`.
  - Every probe counts `[primary_res, opt_res, c1_res, c2_res]`, double-counting the same primary query (`Solver` + `Optimize`) as `sat_count=2` (`total_sat=8` for 4 distinct primary queries).
  - Lines 202, 487, 770, and 1075 call `opt.model()` unconditionally without checking `opt_res == "SAT"`, risking a `Z3Exception` crash on timeout (`UNKNOWN`).
