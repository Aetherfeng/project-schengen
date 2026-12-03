# 04 — Search-Space and Manifest Audit (Work Package 05B-4)

- **Audited Artifacts**: `MODEL/exploratory/z3_exploratory_probes.py`, `MODEL/exploratory/core_kernel.py`, `MODEL/exploratory/run_exploratory.py`, `EXPERIMENTS/discovery/exploratory_wave1_manifest.json`.
- **Verification Method**: Source-line reconstruction + independent Python enumeration + execution via `attack_harness.py` (`ATK-05`, `ATK-09`, `ATK-10`).

---

## 1. Solver Call Accounting vs. Manifest Labels

The manifest (`exploratory_wave1_manifest.json:20-27`) reports:
- `probe_count`: `4`
- `total_searched_queries`: `16`
- `total_sat`: `8`
- `total_unsat`: `8`
- `total_unknown`: `0`

**Exact Code Trace** (`z3_exploratory_probes.py:234-237, 517-520, 806-809, 1124-1127`):
Each of the 4 probes runs:
1. `solver.check()` on the primary target query -> `SAT` (1 SAT)
2. `opt.check()` (`z3.Optimize`) on the **exact same primary assertions** with minimization objectives -> `SAT` (1 **redundant** SAT!)
3. Control query `c1` (`_run_control_query`) -> `UNSAT` (1 UNSAT)
4. Control query `c2` (`_run_control_query`) -> `UNSAT` (1 UNSAT)

**Audit Findings**:
1. **Double-Counting of Primary SAT Queries**: `sat_count = 2` per probe (`total_sat = 8`) counts both `solver.check()` and `opt.check()` on the same constraint set. There are only **4 distinct SAT primary queries**, not 8.
2. **Field-Name Conflation (`searched_combinations` vs `total_searched_queries`)**: `ProbeManifestEntry.searched_combinations` (`core_kernel.py:329`) is set to `4` in every probe—counting **Z3 solver calls**, not concrete domain combinations. `SearchManifestBuilder.build()` (`core_kernel.py:427`) sums `searched_combinations` into `total_searched_queries = 16`.
3. **No Timeout / `UNKNOWN` Guard on `Optimize`**: All 16 calls finished well under `timeout_cap_ms = 5000` (max observed `596.022 ms` in checked-in manifest; `582.093 ms` in reproduction), with `0` `UNKNOWN` or `TIMEOUT` results. However, `z3_exploratory_probes.py:202, 487, 770, 1075` invoke `opt.model()` unconditionally without checking `opt_res == "SAT"`, which will raise `z3.Z3Exception` if `Optimize` ever times out (`UNKNOWN`).
4. **Mislabeled Control Query in Probe 4 (`z3_exploratory_probes.py:1094`)**: Control query `c1` is named `"revoke_vs_sync_with_empty_queue_and_vis_already_valid_still_diverges_on_pending_queue"`, but lines 1097–1102 actually assert `op_a == 2 (ChangeResidenceStatus)` and `op_b == 3 (Delete)` with `init_ees_exempt == False`.

---

## 2. Variable Domains, Full Cartesian Size, Pruning, and Unexplored Space

| Probe | Declared Variables & Domains | Exact Concrete Domain Size | Blocking / Pruning Clauses | What Was Actually Checked vs. Unexplored |
|---|---|---|---|---|
| **Probe 1** | 8 bounded ints: `t_enter` `[0,30]`, `t_apply` `[1,89]`, `t_permit_effect` `[1,89]`, `t_permit_decision` `[1,89]`, `t_permit_service` `[1,89]`, `t_erase_db_entry` `[1,150]`, `t_erase_db_visible` `[1,150]`, `t_eval` `[1,120]` | $31 \times 89^4 \times 150^2 \times 120 \approx \mathbf{5.25 \times 10^{15}}$ | Fixed to `MS_A`, `LAWFUL_STATUTORY_ACT`, `t_permit_effect <= t_enter + 89`, `t_eval >= t_permit_service`; `Optimize` minimizes `(t_eval - t_enter)`, `(t_erase_db_visible - t_permit_effect)`, `t_enter` | 1 minimized witness + 2 UNSAT controls. **Unexplored**: `t_permit_effect > t_enter + 89` (national pending-stay extensions), rolling 90/180 multi-entry (`ATK-03`), `RENEWAL_RECEIPT`, and the statutory 5-working-day bound on `t_erase_db_visible - t_permit_decision` (`ATK-05`). |
| **Probe 2** | 8 bounded ints: `t_alert_effect` `[1,20]`, `t_alert_visible` `[1,20]`, `t_appeal` `[2,30]`, `t_suspend_decision` `[3,40]`, `t_suspend_service` `[3,40]`, `t_withdraw_db_entry` `[3,60]`, `t_withdraw_db_visible` `[3,60]`, `t_approach_ms_c` `[1,50]` | $20^2 \times 29 \times 38^2 \times 58^2 \times 50 \approx \mathbf{2.82 \times 10^{12}}$ | 3-MS symmetry reduction (`MS_A`, `MS_B`, `MS_C`), `t_approach_ms_c >= t_withdraw_db_entry`, `Optimize` minimizes `t_approach_ms_c` and `t_withdraw_db_visible - t_suspend_service` | 1 minimized witness + 2 UNSAT controls. **Unexplored**: `t_approach_ms_c < t_withdraw_db_entry` (before N.SIS even writes withdrawal), SBC Art. 6(5)(a) transit override, SIRENE Art. 27–30 resolution, and `t_approach_ms_c` between `t_suspend_decision` and `t_suspend_service` (where Z3 and Oracle diverge, `ATK-06`). |
| **Probe 3** | 3 ints (`t_change_pp` `[1,20]`, `t_sync` `[2,30]`, `t_border` `[3,40]`) + 4 Bools (`bio_changed`, `new_etias_issued`, `mid_verified`, `substantive_entitlement`) | $20 \times 29 \times 38 \times 2^4 = \mathbf{352{,}640}$ | `substantive_entitlement == True` hardcoded; 2 bio profiles (`BIO_V1`, `BIO_V2`); `Optimize` minimizes `t_border`, `t_change_pp` | 1 minimized witness + 2 UNSAT controls. **Unexplored**: `etias_exempt == True` (residence permit / D-visa holders still blocked by `YELLOW` MID in Oracle), `new_etias_issued == True` with `bio_changed == True` (`ATK-08`), and C-visa-in-old-passport. |
| **Probe 4** | `op_a, op_b` in `{0..3}`, 4 Bools (`init_res_valid`, `init_ees_present`, `init_ees_exempt`, `init_sync_vis_valid_pending`), `init_vis_status` in `{0,1}` | $4^2 \times 2^4 \times 2 = \mathbf{512}$ ($\mathbf{192}$ after `op_a < op_b`) | `op_a < op_b` symmetry break; restricted to 4 of 14 actions at fixed `clock = 10`; `Optimize` minimizes `(op_a, op_b)` | Exhaustive Python enumeration (`ATK-09`) of all 192 reduced configs finds **32 SAT non-commuting configs**: **16** for `(Revoke, Synchronize)` and **16** for `(Revoke, ChangeResidenceStatus)`. Probe 4 extracted only **1** witness (`op_a=0, op_b=1`) and missed `(Revoke, ChangeResidenceStatus)`, the remaining 10 of 14 actions ($14 \times 13 / 2 = 91$ pairs), and reachability checks on `init_state`. |
