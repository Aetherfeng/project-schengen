# Stage 2 Round-7 Adversarial Red-Team Re-Verification Report (`PROBE_7`..`PROBE_10`)

- **Reviewer:** Agent `05B` (Independent Red Team — Stage 2, Round-7 Re-Verification)
- **Target Commit:** `0a4c7a8` (`feat(04-wave6): fix DSP-026..029 (ATK-18..21) across PROBE_7..10 (478 queries, 440/440 matrix cells)`)
- **Audited Artifacts:**
  - [`MODEL/exploratory/wave2_edge_probes.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py)
  - [`MODEL/exploratory/run_wave2_exploratory.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/run_wave2_exploratory.py)
  - [`EXPERIMENTS/discovery/exploratory_wave2_manifest.json`](file:///home/coder/workspace/shengen/EXPERIMENTS/discovery/exploratory_wave2_manifest.json)
- **Write-Boundary Compliance:** All Round-7 deliverables reside exclusively in `INDEPENDENT_REVIEW/stage2_adversarial/round7_wave2_reverification/`. Zero files were modified in `round1`–`round6`, `MODEL/`, `GOVERNANCE/`, or `LEGAL/`.
- **Executable Reproduction Commands:**
  ```bash
  python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round7_wave2_reverification/round7_harness.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/run_wave2_exploratory.py \
    --manifest-path /home/coder/.gemini/antigravity-cli/brain/44d1e7a3-ef87-4f2e-953a-ab02c2fa64ac/scratch/wave2_manifest.json \
    --questions-path /home/coder/.gemini/antigravity-cli/brain/44d1e7a3-ef87-4f2e-953a-ab02c2fa64ac/scratch/wave2_questions.md
  ```

---

## 1. Dispute Closure & Probe Verdicts (`DSP-026`..`DSP-029` / `PROBE_7`..`PROBE_10`)

| Dispute ID | Attack Ref | Probe ID | Round-7 Verdict | Dispute Disposition | Verification Summary |
|---|---|---|---|---|---|
| `DSP-026` | `ATK-18` | `PROBE_7_CYPRUS_DEC565_VISA_EXHAUSTION` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | **`CLOSED / FIXED`** | All **96/96** matrix cells match across Z3, `Wave2EdgeOracle`, and independent `ref_probe7` on `cy_admitted`, `entries_used_final`, `schengen_reentry_allowed`, `refused_visa_entries_exhausted`, and `last_outcome` (`0` mismatches). `ATK-18` cell `(1, 2, CY, sep_cy=True)` now agrees (`cy_admitted=True`); Query 7A primary witness proves `cy_admitted=True` & `refused_visa_entries_exhausted=True` purely under Decision 565/2014/EU (`visa_entries_allowed=2`, `has_separate_cy_visa=False`), while `MS_A -> GR -> MS_A` succeeds at `UK_TR -> MS_B`. |
| `DSP-027` | `ATK-19` | `PROBE_8_MICROSTATE_AND_FAROE_MISSING_EES_EXIT_OVERSTAY` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | **`CLOSED / FIXED`** | `Wave2EdgeOracle.precondition` rejects `days_in_schengen <= 0` (`0, -1, -5`) and `days_in_local_territory < 0` (`-1`). Sammarinese nationals (`regime=1, is_microstate_national=True, lawful_local_permit=False`) with `days_in_schengen <= 90` (`1, 15, 90`) no longer trigger `actual_schengen_overstay=True` (`91` does). `MANUAL_EES_EXIT_FORM` updates `last_outcome` cleanly (`MANUAL_EES_EXIT_RECORDED` vs `MANUAL_EES_EXIT_UNAVAILABLE`). Full **256/256** Z3-vs-Oracle-vs-ref sweep passes with `0` mismatches. |
| `DSP-028` | `ATK-20` | `PROBE_9_SCREENING_NON_ENTRY_FICTION_EURODAC_EES_SPLIT` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | **`CLOSED / FIXED`** | `physically_present_eu` is derived as `Not(actual_departure_from_eu)` in Z3 (`L1964`) and flips to `False` alongside `removal_barred_gnandi=False` and `ouhrami_entry_ban_clock_started=True` upon `ACTUAL_EU_DEPARTURE(departed=True)` (`L734-761`). `fulfills_sbc_art6=True` (`sdays=0`) and `t < t_pact_application` (`sdays=0`) succeed under `LAWFUL_STATUTORY_ACT` while positive `sdays` on exempt/pre-Pact/over-cap encounters are rejected (`P1=True`). All **48/48** matrix cells execute Steps 0–3 end-to-end (`len(states)==5`) with `0` mismatches across all 9 output fields. |
| `DSP-029` | `ATK-21` | `PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | **`CLOSED / FIXED`** | `10A`, `10B`, and `10C` use cleanly separated non-multiplexed initial states (`subprobe_traces`, `L3052-3059`), and `Wave2EdgeOracle.precondition` (`L364-368`) rejects multiplexed `(a_is_annex_ii or c_is_annex_ii) and b_is_turkish_national`. `a_stay_days` matches identically (`10`) between Z3 and Oracle in the 10A matrix; Oracle enforces `1 <= stay_days <= 180` for `10A` and `10C` (`0, -5, 181, 365` rejected). Full **40/40** matrix sweep passes with `0` mismatches. *(Note: Z3 `build_base()` still solves Primary Query 10 over disjoint `a_*`/`b_*`/`c_*` variable namespaces in one composite SAT call, while the 40-cell matrix and all Oracle traces evaluate `10A`/`10B`/`10C` independently.)* |

---

## 2. Detailed Re-Verification Evidence

### 2.1 `DSP-026` (`ATK-18`, Probe 7 Cyprus Decision 565/2014/EU)
- **Fixes Verified in [`MODEL/exploratory/wave2_edge_probes.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py):**
  - `cy_admitted` in Z3 (`L1038`) is now `cy_admit_t1` (previously `cy_admit_t2`), aligning with `Wave2EdgeOracle.step` (`L488-561`) when Trip 1 enters `CY` on a separate national CY visa (`entries=1, sep_cy=True`) and `REENTER_SCHENGEN` is subsequently refused (`REFUSED_VISA_ENTRIES_EXHAUSTED`).
  - Query 7A (`L1086-1099`) enforces `visa_entries_allowed == 2`, `planned_schengen_entries == 2`, `dest_is_cy == True`, `has_separate_cy_visa == False`, `cy_admitted == True`, `refused_visa_entries_exhausted == True`, `schengen_reentry_allowed == False`.
  - Matrix (`L1329-1405`) expanded from 24 to **96** cells and asserts all 5 output fields (`cy_admitted`, `entries_used_final`, `schengen_reentry_allowed`, `refused_visa_entries_exhausted`, `last_outcome`).
- **Independent Harness Output (`round7_harness.py`):**
  - `matrix_cells=96, mismatches=0`, `atk18_regression_cell_aligned=True`, `query_7a_pure_dec565_witness=True`, `gr_comparison_reentry_allowed=True`, `controls_passed="6/6"`, `p1_timestamp_inversion_rejected=True`.

### 2.2 `DSP-027` (`ATK-19`, Probe 8 San Marino / Faroes)
- **Fixes Verified in [`MODEL/exploratory/wave2_edge_probes.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py):**
  - `Wave2EdgeOracle.precondition` (`L329-335`) enforces `days_in_schengen >= 1` and `days_in_local_territory >= 0`.
  - Both Z3 (`L1530-1537`) and Oracle (`L576-580`) guard the non-permit local-territory overstay clause with `Not(ees_exempt_person)`, so Sammarinese nationals (`regime=1, is_microstate_national=True, lawful_local_permit=False`) are not misclassified as `actual_schengen_overstay=True` when `days_in_schengen <= 90` (verified at `1, 15, 90`, while `91` triggers `actual_schengen_overstay=True`; control `query_8b_sammarinese_national_without_foreign_permit_not_overstayer` returns `UNSAT`).
  - `MANUAL_EES_EXIT_FORM` (`L625-629`) sets `last_outcome` to `"MANUAL_EES_EXIT_RECORDED"` when `has_manual_ees_exit_workflow and processed`, else `"MANUAL_EES_EXIT_UNAVAILABLE"`.
- **Independent Harness Output (`round7_harness.py`):**
  - `matrix_cells=256, mismatches=0`, invalid day bounds `(0, 100), (-1, 100), (-5, 0), (15, -1)` rejected with `P1=True`, `sm_national_no_permit_le90_exempt=True`, `manual_ees_exit_form_outcome_verified=True`, `controls_passed="8/8"`.

### 2.3 `DSP-028` (`ATK-20`, Probe 9 2024 Border Pact Screening / Eurodac / *Gnandi* / *Ouhrami*)
- **Fixes Verified in [`MODEL/exploratory/wave2_edge_probes.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py):**
  - Z3 derives `physically_present_eu = z3.Not(v["actual_departure_from_eu"])` (`L1964`) and `removal_barred_gnandi = z3.And(v["asylum_claim_lodged"], v["asylum_appeal_pending"], z3.Not(v["actual_departure_from_eu"]))` (`L1972-1976`).
  - Oracle `ACTUAL_EU_DEPARTURE` (`L734-761`) sets `physically_present_eu = not dep`, `removal_barred_gnandi = False if dep else ...`, and `ouhrami_entry_ban_clock_started = state.sis_art24_entry_ban_present and dep`.
  - `Wave2EdgeOracle.precondition` (`L338-361`) aligns with Z3: allows `sdays == 0` when `fulfills_sbc_art6=True`, `dir_2004_38_beneficiary=True`, or `t < t_pact_application`, while rejecting positive `sdays` on exempt/pre-Pact/over-cap cases under `LAWFUL_STATUTORY_ACT`. Over-cap/exempt cells in the 48-cell matrix (`L2178-2186`) are explicitly tagged `ActProvenance.UNLAWFUL_ADMIN_ACT`, allowing all **48/48** traces to execute Steps 0–3 (`len(states)==5`) end-to-end and verify all 9 output fields.
- **Independent Harness Output (`round7_harness.py`):**
  - `matrix_cells=48, mismatches=0`, `all_48_cells_executed_steps_0_to_3=True`, `departure_clears_presence_and_gnandi_starts_ouhrami=True`, `art6_and_pre_pact_preconditions_aligned=True`, `controls_passed="12/12"`.

### 2.4 `DSP-029` (`ATK-21`, Probe 10 Art. 6(3) / *Soysal* / CISA Art. 20(2c))
- **Fixes Verified in [`MODEL/exploratory/wave2_edge_probes.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py):**
  - `_make_probe10a_trace`, `_make_probe10b_trace`, `_make_probe10c_trace` (`L2692-2807`) construct strictly non-multiplexed initial states (`PROBE_10A`, `PROBE_10B`, `PROBE_10C`), and `Wave2EdgeOracle.precondition` (`L364-376`) rejects Annex II + Turkish Annex I multiplexing as well as `a_stay_days` / `c_stay_days` outside `[1, 180]`.
  - `10A` matrix (`L2814-2859`) passes `a_stay_days=10` identically to both Z3 and Oracle.
- **Independent Harness Output (`round7_harness.py`):**
  - `matrix_cells=40, mismatches=0`, `non_multiplexed_subprobes_verified=True`, `stay_days_bounds_1_180_enforced=True`, `a_stay_days_aligned_between_z3_and_oracle=True`, `controls_passed="8/8"`.

---

## 3. Integrity & Non-Regression Verification

- **`run_wave2_exploratory.py` (executed to scratch):** `rc=0`; `probe_count=4`, `total_distinct_queries=478`, `total_solver_calls=482`, `primary_sat=4`, `control_sat=12`, `optimize_passes=4`, `total_sat=456`, `total_unsat=22`, `total_unknown=0`, `all_differential_oracle_checks_passed=True`.
  - `PROBE_7`: `Z3=SAT, controls=6/6, matrix=96/96, oracle_agreed=True, unknown=0`
  - `PROBE_8`: `Z3=SAT, controls=8/8, matrix=256/256, oracle_agreed=True, unknown=0`
  - `PROBE_9`: `Z3=SAT, controls=12/12, matrix=48/48, oracle_agreed=True, unknown=0`
  - `PROBE_10`: `Z3=SAT, controls=8/8, matrix=40/40, oracle_agreed=True, unknown=0`
- **Approved Model Checksums:**
  - `MODEL/approved/v1.0/SHA256SUMS.txt`: `7/7 OK`
  - `MODEL/approved/v1.1/SHA256SUMS.txt`: `7/7 OK`
- **Exploratory Leakage Check:** `rg -n "HYPOTHETICAL_PENDING_REVIEW|HYP_" MODEL/approved/ LEGAL/ GOVERNANCE/CLAIM_LEDGER.csv` returned **0 hits** (`rc=1`).

---

## 4. Recommendation to Agent 00
Close `DSP-026`, `DSP-027`, `DSP-028`, and `DSP-029` in `GOVERNANCE/DISPUTE_REGISTER.md` as verified fixed on commit `0a4c7a8`. All four Wave-2 exploratory edge probes (`PROBE_7`..`PROBE_10`) retain status `SURVIVES_AS_EXPLORATORY_QUESTION` (`HYPOTHETICAL_PENDING_REVIEW`) pending Legal Team (`01`/`02`) review of the generated research questions.
