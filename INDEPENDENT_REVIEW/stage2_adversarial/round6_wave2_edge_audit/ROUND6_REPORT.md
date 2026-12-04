# Stage 2 Round-6 Adversarial Red-Team Audit Report (Wave-2 Edge Probes `PROBE_7`..`PROBE_10`)

- **Reviewer:** Agent `05B` (Independent Red Team — Stage 2, Round-6 Adversarial Audit)
- **Target Commit:** `3a2a593` (`feat(04-wave5): add Wave-2 exploratory edge probes PROBE_7..PROBE_10 (4/4 SAT, 177 queries, 144/144 matrix)`)
- **Audited Artifacts:**
  - [`MODEL/exploratory/wave2_edge_probes.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py)
  - [`MODEL/exploratory/run_wave2_exploratory.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/run_wave2_exploratory.py)
  - Cross-checked against [`LEGAL/NATIONAL/CY/evidence_card.md`](file:///home/coder/workspace/shengen/LEGAL/NATIONAL/CY/evidence_card.md), [`LEGAL/NATIONAL/SM/evidence_card.md`](file:///home/coder/workspace/shengen/LEGAL/NATIONAL/SM/evidence_card.md), [`LEGAL/NATIONAL/DK-FO/evidence_card.md`](file:///home/coder/workspace/shengen/LEGAL/NATIONAL/DK-FO/evidence_card.md), [`LEGAL/NATIONAL/THIRD-BILAT/evidence_card.md`](file:///home/coder/workspace/shengen/LEGAL/NATIONAL/THIRD-BILAT/evidence_card.md), [`LEGAL/EU/wave1_core_rule_cards.json`](file:///home/coder/workspace/shengen/LEGAL/EU/wave1_core_rule_cards.json), [`LEGAL/EU/wave2_expanded_rule_cards.json`](file:///home/coder/workspace/shengen/LEGAL/EU/wave2_expanded_rule_cards.json), and [`LEGAL/EU/wave3a_visa_it_rule_cards.json`](file:///home/coder/workspace/shengen/LEGAL/EU/wave3a_visa_it_rule_cards.json).
- **Write-Boundary Compliance:** All Round-6 deliverables reside exclusively in `INDEPENDENT_REVIEW/stage2_adversarial/round6_wave2_edge_audit/`. Zero files were modified in `round1`–`round5`, `MODEL/`, `GOVERNANCE/`, or `LEGAL/`.
- **Executable Reproduction Commands:**
  ```bash
  python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round6_wave2_edge_audit/round6_harness.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/run_wave2_exploratory.py \
    --manifest-path /home/coder/.gemini/antigravity-cli/brain/30be67c0-74ec-47da-a809-17109aedd34e/scratch/wave2_manifest.json \
    --questions-path /home/coder/.gemini/antigravity-cli/brain/30be67c0-74ec-47da-a809-17109aedd34e/scratch/wave2_questions.md
  ```

---

## 1. Integrity & Non-Regression Verification

- **`run_wave2_exploratory.py` (executed to scratch):** `rc=0`; `probe_count=4`, `total_distinct_queries=177`, `total_solver_calls=181`, `primary_sat=4`, `control_sat=9`, `optimize_passes=4`, `total_sat=157`, `total_unsat=20`, `total_unknown=0`, `all_differential_oracle_checks_passed=True`.
  - `PROBE_7`: `Z3=SAT, controls=5/5, matrix=24/24, oracle_agreed=True, unknown=0`
  - `PROBE_8`: `Z3=SAT, controls=7/7, matrix=32/32, oracle_agreed=True, unknown=0`
  - `PROBE_9`: `Z3=SAT, controls=9/9, matrix=48/48, oracle_agreed=True, unknown=0`
  - `PROBE_10`: `Z3=SAT, controls=8/8, matrix=40/40, oracle_agreed=True, unknown=0`
- **Approved Model Checksums:**
  - `MODEL/approved/v1.0/SHA256SUMS.txt`: all 7 files `OK`.
  - `MODEL/approved/v1.1/SHA256SUMS.txt`: all 7 files `OK`.
- **Leakage Check:** `rg -n "HYPOTHETICAL_PENDING_REVIEW|HYP_" MODEL/approved/ LEGAL/ GOVERNANCE/CLAIM_LEDGER.csv` returned **zero hits** (`rc=1`).

---

## 2. Wave-2 Exploratory Probe Verdicts (`PROBE_7`..`PROBE_10`)

| Probe ID | Round-6 Red-Team Verdict | New Defects | Summary of Adversarial Findings |
|---|---|---|---|
| `PROBE_7_CYPRUS_DEC565_VISA_EXHAUSTION` | **`FRAGILE_NEEDS_REVISION`** | `ATK-18` *(MEDIUM-HIGH)* | **(1)** Z3-vs-Oracle state divergence on `(1, 2, CY, sep_cy_visa=True)`: Z3 reports `cy_admitted=False` while Oracle ends with `cy_admitted=True` (omitted by the 24-cell matrix). **(2)** Primary Query 7A (`entries=2, trips=2`) is **UNSAT** under Decision 565/2014/EU alone (`has_separate_cy_visa=False`), forcing Z3 to satisfy `cy_admitted=True` via `has_separate_cy_visa=True` — contradicting `research_questions_for_legal_team[1]`. |
| `PROBE_8_MICROSTATE_AND_FAROE_MISSING_EES_EXIT_OVERSTAY` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `ATK-19` *(MEDIUM, edge flaw)* | Core `SM`/`DK-FO` vs `DK-GL`/`Standard` mechanism survives `256/256` Z3-vs-Oracle checks (`0` mismatches), `Art. 2(3)(g)` is strictly scoped to `SM`, and `manual_exit_form_processed` / `sbc_art12_rebuttal_proof` are causally active. However, `ATK-19` exposes that a Sammarinese citizen (`is_microstate_national=True, regime=1`) with `lawful_local_permit=False` is misclassified as `actual_schengen_overstay=True`, and Oracle lacks `days >= 1` bounds. |
| `PROBE_9_SCREENING_NON_ENTRY_FICTION_EURODAC_EES_SPLIT` | **`FRAGILE_NEEDS_REVISION`** | `ATK-20` *(MEDIUM-HIGH)* | **(1)** Z3 encodes `physically_present_eu = z3.BoolVal(True)` (tautologically dead even when `actual_departure_from_eu=True`), and Oracle `ACTUAL_EU_DEPARTURE(departed=True)` leaves `physically_present_eu=True` alongside `removal_barred_gnandi=True`. **(2)** Oracle precondition rejects `fulfills_sbc_art6=True, sdays=0` and `t < 10` that Z3 marks `SAT`, and `24/48` matrix cells abort at Step 0 without checking Steps 1–3. |
| `PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `ATK-21` *(LOW-MEDIUM, hygiene)* | All 3 sub-probes (`10A` Art. 6(3), `10B` *Soysal*/*Demirkan*, `10C` CISA Art. 20(2c) + EES Art. 60(2)) pass all adversarial attacks (`0` logic contradictions; all statutory flags causally active). Minor structural hygiene defect `ATK-21`: single-state multiplexing of Annex II + Turkish Annex I profiles and hardcoded `a_stay_days=w_a_days` in `_make_probe10_trace`. |

---

## 3. Detailed Adversarial Defects (`ATK-18`..`ATK-21`)

### `ATK-18` (`MEDIUM-HIGH`) — Probe 7 Z3-vs-Oracle `cy_admitted` Divergence & Decision 565/2014/EU Trip-2 Witness Contradiction
- **Probe:** `PROBE_7_CYPRUS_DEC565_VISA_EXHAUSTION`
- **Locations:**
  - [`MODEL/exploratory/wave2_edge_probes.py:921-962`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L921-L962), [`L988-L997`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L988-L997), [`L1010-L1025`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L1010-L1025), [`L1209-L1224`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L1209-L1224), [`L1287`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L1287)
  - [`MODEL/exploratory/wave2_edge_probes.py:445-518`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L445-L518) (`Wave2EdgeOracle.step`)
  - [`EXPERIMENTS/discovery/exploratory_wave2_manifest.json:139-151`](file:///home/coder/workspace/shengen/EXPERIMENTS/discovery/exploratory_wave2_manifest.json#L139-L151)
- **Observed Defect Details:**
  1. **Z3-vs-Oracle Divergence (`1/96` full domain points):** On `(visa_entries_allowed=1, side_trip_count=2, dest_is_cy=True, has_separate_cy_visa=True, has_valid_passport=True, within_90_180_budget=True)`, the traveler is admitted to `CY` on Trip 1 and refused Schengen re-entry (`REFUSED_VISA_ENTRIES_EXHAUSTED`). In `Wave2EdgeOracle`, subsequent steps short-circuit on `last_outcome.startswith("REFUSED")`, preserving `fin.cy_admitted == True`. In Z3 (`line 962`), `cy_admitted` checks `cy_admit_t2` (which requires `reenter_t1`), yielding `cy_admitted == False`. The 24-cell matrix (`lines 1209-1224`) only checked `schengen_reentry_allowed` and `refused_visa_entries_exhausted`, hiding this discrepancy.
  2. **Primary Witness vs. Research Question Contradiction:** Primary Query 7A (`lines 988-997`) enforces `visa_entries_allowed == 2, side_trip_count == 2, dest_is_cy == True, cy_admitted == True`. Because `dec565_t2` (`line 936`) requires `used_1 < visa_entries_allowed` (`2 < 2` is `False`), setting `has_separate_cy_visa == False` makes Trip 2 `UNSAT` (`trip2_double_without_separate_cy_visa_z3 = "UNSAT"`). Thus Z3 silently satisfied Query 7A using `has_separate_cy_visa = True` (`primary_witness_has_separate_cy_visa = true`), whereas `research_questions_for_legal_team[1]` (`line 1287`) claims the witness demonstrates CY admitting a **double-entry Schengen visa without EES/VIS knowledge of prior exhaustion**. In fact, both Z3 and Oracle model CY as having perfect knowledge of `entries_used`.
  3. **Confirmed Non-Broken Controls:** `entries_used` starting at `1` of `2` without separate CY visa yields `REFUSED_AT_CY_VISA_EXHAUSTED`; `trips_to_dest=0` yields `ADMITTED_SCHENGEN`; `within_90_180_budget=False` / `has_valid_passport=False` refuse entry; backward timestamps (`t_execution=5 < clock=10`) and inverted `t_execution < t_decision` are rejected (`P1=True`).
- **Required Remediation:** Either model CY's EES/VIS blindness explicitly in `dec565` (with a separate flag) or align Query 7A / Research Question `[1]` to distinguish `(single + separate CY visa)` vs `(double + separate CY visa)` from `(double + Decision 565)`, fix Z3 `cy_admitted` to reflect Trip-1 admission (`Or(cy_admit_t1, cy_admit_t2)` or disallow Trip 2 after refusal), and assert `cy_admitted` in the matrix.

### `ATK-19` (`MEDIUM`) — Probe 8 Misclassification of `is_microstate_national=True` Without Foreign Residence Permit + Unconstrained Oracle Day Bounds
- **Probe:** `PROBE_8_MICROSTATE_AND_FAROE_MISSING_EES_EXIT_OVERSTAY`
- **Locations:**
  - [`MODEL/exploratory/wave2_edge_probes.py:1353-1356`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L1353-L1356) (Z3 `actual_over`)
  - [`MODEL/exploratory/wave2_edge_probes.py:317-335`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L317-L335), [`L533-L535`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L533-L535), [`L556-L582`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L556-L582) (`Wave2EdgeOracle`)
- **Observed Defect Details:**
  1. **Microstate National `actual_schengen_overstay` Bug:** When `regime=1` (`SAN_MARINO_ENCLAVE`), `is_microstate_national=True`, `lawful_local_permit=False`, `days_in_schengen=15`, `days_in_local_territory=100`, both Z3 and `Wave2EdgeOracle` set `ees_registered=False`, `ees_calculated_days=0`, and `pre_rebuttal_ees_automated_flag=False` (correctly applying EES Art. 2(3)(g)), **yet simultaneously set `actual_schengen_overstay=True` and `substantive_overstay_after_rebuttal=True`** because `actual_over` lacks `And(Not(ees_exempt_person), ...)` — treating a Sammarinese citizen residing in San Marino without a foreigner permit as a Schengen overstayer.
  2. **Missing Oracle Day Bounds & Stale `last_outcome`:** `Wave2EdgeOracle.precondition` accepts `days_in_schengen=0` and `days_in_schengen=-5` (`oracle_accepts_negative_days_in_schengen=true`), unlike Z3 (`[1, 120]`). Also `MANUAL_EES_EXIT_FORM(processed=True)` in Greenland clears `pre_rebuttal_ees_automated_flag=False` and `substantive_overstay_after_rebuttal=False` while leaving `last_outcome == "EES_FLAG_TRIGGERED"`.
  3. **Confirmed Survival Checks:** `days_in_schengen=90, local=0 -> (False, False)`; `90, 1 -> (True, False)`; `91, 0 -> (True, True)`; `lawful_local_permit=False` (for TCN `15, 100`) -> `(True, True)`; toggling `is_microstate_national=True` on Faroe (`regime=2`) and Greenland (`regime=3`) does **not** trigger Art. 2(3)(g) exemption; `256/256` Z3-vs-Oracle sweep has `0` mismatches.
- **Required Remediation:** Exclude `ees_exempt_person` from counting `days_in_local_territory` toward `actual_schengen_overstay`, enforce `days_in_schengen >= 1` and `days_in_local_territory >= 0` in `Wave2EdgeOracle.precondition`, and update `last_outcome` in `MANUAL_EES_EXIT_FORM`.

### `ATK-20` (`MEDIUM-HIGH`) — Probe 9 Tautological `physically_present_eu`, Post-Departure State Contradiction, and Precondition Divergence Aborting 24/48 Matrix Cells
- **Probe:** `PROBE_9_SCREENING_NON_ENTRY_FICTION_EURODAC_EES_SPLIT`
- **Locations:**
  - [`MODEL/exploratory/wave2_edge_probes.py:1746`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L1746) (`physically_present_eu = z3.BoolVal(True)`), [`L627`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L627), [`L673-L690`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L673-L690) (`ACTUAL_EU_DEPARTURE`)
  - [`MODEL/exploratory/wave2_edge_probes.py:327-335`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L327-L335) (`Wave2EdgeOracle.precondition`), [`L1994-L2045`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L1994-L2045) (48-cell matrix)
- **Observed Defect Details:**
  1. **Tautological Z3 Flag & Post-Departure Contradiction:** In Z3 (`line 1746`), `physically_present_eu` is hardcoded to `z3.BoolVal(True)` (causally dead, even when `actual_departure_from_eu == True`). In `Wave2EdgeOracle` (`lines 673-690`), executing `ACTUAL_EU_DEPARTURE(departed=True)` sets `actual_departure_from_eu=True` and `ouhrami_entry_ban_clock_started=True`, while leaving **`physically_present_eu=True` and `removal_barred_gnandi=True`** — an internally contradictory post-departure state.
  2. **Z3-vs-Oracle Precondition Divergence & `24/48` Aborted Matrix Cells:** `Wave2EdgeOracle.precondition` (`lines 327-335`) rejects `SCREENING_ENCOUNTER` whenever `t_execution < t_pact_application` or `screening_days < 1`, even when `fulfills_sbc_art6=True` or `dir_2004_38_beneficiary=True` (which Z3 evaluates as `SAT` with `lawful_screening_held=False`). Moreover, in `24/48` matrix cells (`zone=0, sdays=8` and `zone=1, sdays in {5, 8}`), `Wave2EdgeOracle` aborts at Step 0, so Steps 1–3 (`EURODAC_CIR_INDEX`, `INTERNAL_BORDER_ART23A_CHECK`, `ACTUAL_EU_DEPARTURE`) were never verified against Z3 in half of Probe 9's matrix.
  3. **Confirmed Statutory Checks:** Screening caps (`7d` external, `3d` inland), `t_pact_application=10` boundary, Eurodac age `5` (`False`) vs `6` (`True`), and an independent `32/32` `SBC Art. 23a` matrix across `(zone, coop, fulfills, asylum, dir_2004_38)` had `0` mismatches.
- **Required Remediation:** Derive `physically_present_eu == Not(actual_departure_from_eu)` in both Z3 and `Wave2EdgeOracle` (and resolve `removal_barred_gnandi` upon departure); gate `Wave2EdgeOracle.precondition` screening caps/Pact date on unexempt non-Art.-6 encounters (or separate regular entry action); and verify Steps 1–3 independently of over-cap screening abort.

### `ATK-21` (`LOW-MEDIUM`) — Probe 10 Single-State Multiplexing of Incompatible Traveler Profiles & Hardcoded `a_stay_days` in `_make_probe10_trace`
- **Probe:** `PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2`
- **Locations:**
  - [`MODEL/exploratory/wave2_edge_probes.py:2248-2267`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L2248-L2267), [`L2412-L2445`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L2412-L2445), [`L2507`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L2507), [`L2520`](file:///home/coder/workspace/shengen/MODEL/exploratory/wave2_edge_probes.py#L2520)
- **Observed Defect Details:**
  1. `_make_probe10_trace` (`line 2431`) hardcodes `a_stay_days=w_a_days` (`1`) instead of accepting an `a_stay_days` parameter, so the 10A matrix (`lines 2507, 2520`) evaluates Z3 at `a_stay_days=10` while replaying Oracle at `a_stay_days=1`.
  2. Probe 10 combines three legally disjoint traveler archetypes (`10A` Annex II ETIAS traveler, `10B` Turkish Annex I national, `10C` Annex II Day-105 bilateral extender) into one `Wave2OracleState` and one 4-step trace, and Oracle omits `[1, 180]` domain bounds for `a_stay_days` and `c_stay_days`.
  3. **Confirmed Legal & Causal Checks:** Every attack vector across `10A` (`nat_visa`, `gainful=False`, `art6_3=False`, day `90` vs `91`), `10B` (`gate=False`, `visa_c=True`, causal activity of `b_is_turkish_national`, `b_ms_standstill_bound`, `b_active_service_provision`), and `10C` (`logged=False` exiting `MS_A` at Day `105` -> `exit_lawful=True, ees_flag=True`; Day `90` -> `(True, False)`; Day `180` -> `(True, True, False)`; Day `181` in Oracle -> `(False, False, True)`) behaves faithfully.
- **Required Remediation:** Parameterize `a_stay_days` in `_make_probe10_trace`, consider splitting `10A`/`10B`/`10C` traces cleanly per subject profile, and enforce `[1, 180]` bounds in `Wave2EdgeOracle.precondition`.

---

## 4. Recommended Mandatory Action for Agent 00
Register `ATK-18`..`ATK-21` in `GOVERNANCE/DISPUTE_REGISTER.md` (with `PROBE_7` and `PROBE_9` held at `FRAGILE_NEEDS_REVISION`, and `PROBE_8` and `PROBE_10` surviving as exploratory questions with `ATK-19` / `ATK-21` remediation items logged prior to any future `approved/` promotion).
