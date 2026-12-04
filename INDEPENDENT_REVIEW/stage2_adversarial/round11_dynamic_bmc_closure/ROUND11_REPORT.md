# Stage 2 Adversarial Red-Team — Round-11 Final Verification of `dynamic_bmc v4`

- **Auditor:** Agent `05B` (Independent Red Team — Stage 2 Adversarial Model & Code Review)
- **Targets:**
  - [`MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py)
  - [`MODEL/exploratory/dynamic_bmc/run_dynamic_bmc.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/run_dynamic_bmc.py)
  - [`MODEL/exploratory/full_search/jurisdiction_profiles_50.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/full_search/jurisdiction_profiles_50.py)
  - [`EXPERIMENTS/dynamic_bmc/dynamic_bmc_manifest.json`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/dynamic_bmc_manifest.json)
  - [`EXPERIMENTS/dynamic_bmc/dynamic_bmc_traces_k1_to_k6.json`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/dynamic_bmc_traces_k1_to_k6.json)
  - [`EXPERIMENTS/dynamic_bmc/DYNAMIC_BMC_REPORT.md`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/DYNAMIC_BMC_REPORT.md)
- **Independent Harness:** [`round11_harness.py`](file:///home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round11_dynamic_bmc_closure/round11_harness.py) (executed with `rc=0`)
- **Governance Status:** All findings below evaluate `MODEL/exploratory/dynamic_bmc/` (`HYPOTHETICAL_PENDING_REVIEW`). Approved baselines [`MODEL/approved/v1.0/`](file:///home/coder/workspace/shengen/MODEL/approved/v1.0) and [`MODEL/approved/v1.1/`](file:///home/coder/workspace/shengen/MODEL/approved/v1.1) remain `7/7 OK` with `0` exploratory leaks.

---

## 1. Executive Verdict Summary (`DSP-030`–`DSP-044` & New `ATK-37`)

**Every targeted Round-10 fix in `dynamic_bmc v4` (`ATK-34` / `DSP-034`, `DSP-038`, `DSP-042`; `ATK-35` / `DSP-043`; `ATK-36` / `DSP-044`) AND all Round-8/9 non-regressions (`DSP-030`–`033`, `DSP-035`–`037`, `DSP-039`–`041`) are `VERIFIED_FIXED_CLOSE` / `NON_REGRESSION_VERIFIED`:**
- **`ATK-34` (`DSP-038` & `DSP-042`, Round-10 `DSP-034` scope):** **`0/37`** anomaly traces collapse under ANY Round-10 reduction attack (`single-step delete`, `wait-merge`, `ATK-34A` `subseq + loc adapt`, `ATK-34B` `ENTER(X);EXIT(Y)` collapse, or engine `S[0]`-origin collapse).
- **`ATK-35` (`DSP-043`):** Both `ATK35A` (derived `DIR_2004_38_FAMILY_TCN`) and `ATK35B` (`ANNEX_II_VISA_EXEMPT` `<90d` with valid ETIAS) are **`UNSAT`** across `ENTER_JURISDICTION` and `CARRIER_PRE_BOARD_CHECK`, with **`0`** violations in the `93`-trace corpus.
- **`ATK-36` (`DSP-044`):** Both `ATK36A` (`not s.unlawful_activity` in Schengen waits) and `ATK36B` (`cisa_ext_active` extinguished on `EXIT` and `ENTER` departing `cisa_ext_ms`) are **`UNSAT`**, with **`0`** violations in the `93`-trace corpus.
- **Integrity & Non-Regression:** Manifest sums match **`93 / 2339 / 2246 / 7 / 0 / 2346`**, `93/93` Python differential replay has **`0`** mismatches, **`14/14`** `HYGIENE_DISCLOSURE` rules match verbatim, **`0`** hardcoded `/home/coder/workspace` paths exist, `MODEL/approved/{v1.0,v1.1}` `SHA256SUMS.txt` are **`7/7 OK`** with **`0`** leaks. *(Minor hygiene note: [`DYNAMIC_BMC_REPORT.md:1`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/DYNAMIC_BMC_REPORT.md#L1), [`run_dynamic_bmc.py:2`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/run_dynamic_bmc.py#L2), and [`dynamic_bmc_manifest.json:5`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/dynamic_bmc_manifest.json#L5) still display `v3` labels instead of `v4`.)*

**HOWEVER, our adversarial audit of the `17` exported `k = 4, 5, 6` anomaly traces (`12` at `k=4`, `2` at `k=5`, `3` at `k=6`) uncovered new residual defects (`ATK-37A`–`ATK-37H`):**
- Only **`5/17`** (`BMC_K4_ADMIN__02`, `BMC_K4_ADMIN__06`, `BMC_K4_LEGAL__01`, `BMC_K6_LEGAL__01`, `BMC_K6_LEGAL__02`)—plus `BMC_K4_ADMIN__07` with weak legal motivation—are both causally minimal and legally defensible.
- **`2/17`** (`BMC_K4_LEGAL__02`, `BMC_K4_ADMIN__05`) still collapse to `k=3` (and `k=1`) under extended `S[0]`-origin / gateway-destination reductions (`ATK-37B`, `ATK-37C`).
- **`9/17`** additional `k=4..6` traces exhibit substantive classification or statutory-modeling defects (`ATK-37A`, `ATK-37D`, `ATK-37E`, `ATK-37F`, `ATK-37G`, `ATK-37H`), including `BMC_K6_LEGAL__03` (`mode=0` `CARRIER` classified `LEGAL_CONFLICT` instead of lawful over-90-day denial) and simultaneous `border_refused=True` + `border_refused_lawful=True` collisions (`5` corpus traces).

---

## 2. Explicit Verdict Table (`DSP-030`–`DSP-044`)

| Dispute | Attack(s) | Round-11 Verdict | Exact Verification Evidence (`round11_harness.py`) |
|---|---|---|---|
| `DSP-030` | `ATK-22` | **`NON_REGRESSION_VERIFIED`** | `NONREG_DSP030_SE_suspends_BG_SIS_alert` (`k=3`) -> `unsat`; `cross_j_appeals = []` (`0/93`). |
| `DSP-031` | `ATK-23` | **`NON_REGRESSION_VERIFIED`** | `NONREG_DSP031_extraterritorial_day0_SIS_alert` (`k=3`) -> `unsat`; `extraterritorial_sis = []` (`0/93`). |
| `DSP-032` | `ATK-24` | **`NON_REGRESSION_VERIFIED`** | `NONREG_DSP032_slot49_blocked_from_sovereign_or_entry` (`k=2`) -> `unsat`; `third_bilat_hits = []` (`0/93`). |
| `DSP-033` | `ATK-25`, `ATK-31`, `ATK-32A` | **`NON_REGRESSION_VERIFIED`** | `NONREG_ATK31A/B/C`, `NONREG_ATK32A` all `unsat`; `pact_incompetent = []`, `carrier_incompetent = []`, `cross_ms_syncs = []`. |
| `DSP-034` | `ATK-26`, `ATK-30`, `ATK-34` | **`VERIFIED_FIXED_CLOSE`** *(Round-10 scope; new `ATK-37B/C` logged separately)* | `0/37` anomalies reducible under engine v4 or ANY Round-10 attack (`round10_reducible_count = 0`); `2/37` (`BMC_K4_LEGAL__02`, `BMC_K4_ADMIN__05`) collapse under new Round-11 `ATK-37B/C`. |
| `DSP-035` | `ATK-27` | **`NON_REGRESSION_VERIFIED`** | `NONREG_DSP035_rolling_90_180_reset` -> `sat`; `NONREG_DSP035_CISA_Art21_1_gt90d_other_MS_cannot_be_LAWFUL` -> `unsat`; `other_ms_overstay_lawful = []`. |
| `DSP-036` | `ATK-28`, `ATK-32B`, `ATK-33A` | **`NON_REGRESSION_VERIFIED`** | `NONREG_DSP036_Art39_RP_holder_EES_enrollment` -> `unsat`; `NONREG_ATK32B`, `NONREG_ATK33A` -> `unsat`; `rp_holder_ees_enrolled = []`, `revoke_triggers_sys_err = []`. |
| `DSP-037` | `ATK-29` | **`NON_REGRESSION_VERIFIED`** | Manifest `93/2339/2246/7/0/2346` exact; `14/14` `HYGIENE_DISCLOSURE` exact; `all_paths_clean = true`; `v1.0` & `v1.1` `7/7 OK`; `0` leaks. |
| `DSP-038` | `ATK-30` | **`VERIFIED_FIXED_CLOSE`** | Wait-splitting, ping-pong, and engine `S[0]`-origin collapse remain `0/37` (`engine_v4_reducible = []`). |
| `DSP-039` | `ATK-31A/B/C` | **`NON_REGRESSION_VERIFIED`** | `NONREG_ATK31A/B/C` all `unsat`; `cross_ms_syncs = []`, `revoked_rp_missed_ees_window = []`. |
| `DSP-040` | `ATK-32A/B` | **`NON_REGRESSION_VERIFIED`** | `NONREG_ATK32A/B` both `unsat`; `unlawful_cisa_grants = []`, `revoke_triggers_sys_err = []`. |
| `DSP-041` | `ATK-33A` | **`NON_REGRESSION_VERIFIED`** | `NONREG_ATK33A` -> `unsat`; `cy_multi_visa_false_stranded = []`. |
| `DSP-042` | `ATK-34A`, `ATK-34B` | **`VERIFIED_FIXED_CLOSE`** | `round10_reducible_count = 0` (`0/37`); `ATK34A_v3_padded_k4_preEES_RENEW_after_step1` (`unsat`), `ATK34B_v3_padded_k4_ENTER_FR_EXIT_CY` (`unsat`). |
| `DSP-043` | `ATK-35A`, `ATK-35B` | **`VERIFIED_FIXED_CLOSE`** | `ATK35A_ENTER`, `ATK35A_CARRIER`, `ATK35B_ENTER`, `ATK35B_CARRIER` all **`unsat`**; `provisional_blocks_exempt_traveler = []` (`0/93`). |
| `DSP-044` | `ATK-36A`, `ATK-36B` | **`VERIFIED_FIXED_CLOSE`** | `ATK36A_WAIT_STAY_in_Schengen_despite_unlawful_activity`, `ATK36B_EXIT`, `ATK36B_ENTER` all **`unsat`**; `wait_under_cisa_while_unlawful = []`, `cisa_survives_exit_outside_ms = []` (`0/93`). |

---

## 3. Round-10 Fixes Verification (`ATK-34`, `ATK-35`, `ATK-36`)

1. **`ATK-34` (`DSP-034` / `DSP-038` / `DSP-042`):**
   - [`find_generalized_reducible_python`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1781-L1945) now incorporates `subseq_loc_adapt_drop_*` (`lines 1851-1874`) and `enter_exit_single_hop_collapse` (`lines 1877-1889`), mirrored in [`_z3_hygiene_constraints`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L3322-L3404).
   - Testing ALL `37/37` exported anomalies independently against single-step deletion, wait-merge, `ATK-34A`, `ATK-34B`, and engine `S[0]`-origin collapse yields **`round10_reducible_count = 0`** (`0/37`).
   - Z3 probes `ATK34A_v3_padded_k4_preEES_RENEW_after_step1_blocked_by_v4_hygiene` (`t_cutover=10`) and `ATK34B_v3_padded_k4_ENTER_FR_EXIT_CY_blocked_by_v4_hygiene` (`t_cutover=10`, `gainful=False`) both return **`unsat`**. *(Note: `ATK-34B` in Z3 relies on `t_cutover=10` / `gainful=False`; with `t_cutover=0` and `gainful=True`, `ENTER(FR)` sets `has_ees_record=True`, bypassing `_z3_non_loc_state_changed`, though `find_generalized_reducible_python` acts as the final CEGAR backstop.)*

2. **`ATK-35` (`DSP-043`):**
   - [`dynamic_bmc_engine.py:906-925`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L906-L925), [`1492-1513`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1492-L1513), [`2466-2485`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2466-L2485), and [`2982-3003`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2982-L3003) exempt `dir2004_derived` and `has_valid_annex2_etias` (`actual_schengen_days < 90` and `ees_recorded_days < 90`) from `prov_check_scope` / `blk_prv`.
   - All 4 Z3 probes (`ATK35A_ENTER`, `ATK35A_CARRIER`, `ATK35B_ENTER`, `ATK35B_CARRIER`) return **`unsat`**, and `provisional_blocks_exempt_traveler = []` across `93` traces.

3. **`ATK-36` (`DSP-044`):**
   - [`_py_has_lawful_stay_for_wait:732-733`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L732-L733) and [`_z3_has_lawful_stay_for_wait:2295`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2295) require `not s.unlawful_activity` for any full-Schengen wait without non-entry/asylum shield.
   - [`step_python:1097-1108`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1097-L1108), [`1187-1207`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1187-L1207), [`2599-2610`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2599-L2610), and [`2696-2715`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2696-L2715) extinguish `cisa_ext_active`, `cisa_ext_ms`, and `cisa_ext_expiry` immediately upon departing `cisa_ext_ms` (`ENTER` or `EXIT` with `act_j != s.cisa_ext_ms`). *(Minor dead-code observation: `cisa_wrong_exit` at `lines 1180-1186` / `2689-2695` is now unreachable on valid trajectories because `cisa_ext_active` is already cleared whenever leaving `cisa_ext_ms`.)*
   - All 3 Z3 probes (`ATK36A`, `ATK36B_EXIT`, `ATK36B_ENTER`) return **`unsat`**, with `0` corpus violations.

---

## 4. Legal Soundness & Minimality Audit of ALL `17` Exported `k = 4, 5, 6` Anomaly Traces

| Trace ID | `k` | Chain Summary | Minimality Verdict | Legal Soundness Verdict | Statutory / Code Defect Analysis |
|---|---|---|---|---|---|
| `BMC_K4_ADMIN__01` | 4 | `DK -> APPLY(DK) -> WAIT(DK,91) -> ENTER(CH)` | Minimal in model | **FLAWED (`ATK-37D`)** | Internal Schengen crossing `DK -> CH` (`border_checked=False`) fires `border_refused=True` and **`stranded_no_reentry=True`** while traveler remains inside `DK` with active `DK` receipt. |
| `BMC_K4_ADMIN__02` | 4 | `DK -> GRANT_CISA(DK) -> WAIT(DK,91) -> ENTER(CH)` | **PASS (`k=4` minimal)** | **SOUND** | `CISA Art. 20(2)` bilateral extension in `DK` authorizes `91d` in `DK` but is extinguished upon entering `CH` -> `actual_overstay=True` (`ADMIN_FRICTION`). |
| `BMC_K4_ADMIN__03` | 4 | `DK -> APPLY(DK) -> EXIT(UK-GI) -> ENTER(NO)` | Minimal in model | **FLAWED (`ATK-37E`)** | Single-entry C-visa has `0` entries left (`visa_exhausted_lawful=True`), yet `prov_none_block` (`DK`, `mode=0`) fires simultaneously, producing **`border_refused=True` AND `border_refused_lawful=True`** + `stranded_no_reentry=True` (`ADMIN_FRICTION` instead of `LAWFUL_NORMAL`). |
| `BMC_K4_ADMIN__04` | 4 | `CH -> ENTER(DK,g=True) -> EXIT(DK-FO) -> WAIT(DK-FO,91)` | Minimal in model *(artifact)* | **FLAWED (`ATK-37F`)** | Uses Day-0 unauthorized work in `DK` (`unlawful_activity=True`) solely to make `substantive_lawful=False` in non-Schengen `DK-FO` and mask `ees_false_overstay` (`SYSTEM_DATA_ERROR`, `k=3`) as `ADMIN_FRICTION` (`k=4`). |
| `BMC_K4_ADMIN__05` | 4 | `FR-OR -> APPLY(FR-OR) -> ENTER(NL-OCT) -> ENTER(NL)` | **FAILS (`ATK-37C` -> `k=3`/`k=1`)** | Reducible detour | `NL-OCT` is an unnecessary Concordia hop; collapses to `k=3` (`FR-OR -> APPLY(FR-OR) -> ENTER(FR)`) and `k=1` (`ENTER(CH)`) via `gib_invalid_origin`. |
| `BMC_K4_ADMIN__06` | 4 | `CH -> APPLY(CH) -> GRANT(CH) -> WAIT(CH,6)` | **PASS (`k=4` minimal)** | **SOUND** | `WA_OR_AFMP_BENEFICIARY` (`t_cutover=0`) logs EES at `CH`, gets RP, and crosses 5-day sync deadline (`EES Art. 16(3)/35(6)`) -> `missed_ees_window`. |
| `BMC_K4_ADMIN__07` | 4 | `BE(g=True) -> APPLY(BE) -> GRANT(BE) -> REVOKE(BE)` | **PASS (`k=4` minimal)** | **WEAK MOTIVATION** | `BE` grants a same-day RP to a lawful *Soysal* Turkish service provider (`unlawful_activity=False`, `actual_overstay=False`) and immediately revokes it with a SIS Art. 24 alert on Day 0 without any triggering breach. |
| `BMC_K4_LEGAL__01` | 4 | `AT -> ENTER(LI,g=True) -> REVOKE(LI) -> APPEAL(LI)` | **PASS (`k=4` minimal)** | **SOUND (caveat)** | Internal unauthorized work in `LI` -> SIS alert + removal -> non-suspensive appeal (`LI` `appeal_auto_suspensive_return=False`, Charter Art. 47 / *Gnandi* conflict). *(Caveat: assumes immediate Day-0 SIS alert.)* |
| `BMC_K4_LEGAL__02` | 4 | `S0=UK-GI -> ES -> ES-CM -> APPLY(ES-CM) -> CARRIER(DE)` | **FAILS (`ATK-37B` -> `k=3`)** | **FLAWED (`ATK-37A`)** | (1) `S0=UK-GI -> ES -> ES-CM` collapses to `k=3` (`S0=EXTERNAL -> ES-CM -> APPLY(ES-CM) -> CARRIER(DE)`, `BMC_K3_LEGAL__02`); (2) `CARRIER(DE)` from `ES-CM` on `mode=0` receipt + Gibraltar card is lawful, not `LEGAL_CONFLICT`. |
| `BMC_K4_LEGAL__03` | 4 | `S0=UK-GI -> ES -> APPLY(ES) -> UK -> CARRIER(LV)` | Minimal in model | **FLAWED (`ATK-37G`)** | Direct flight `UK -> LV` with Gibraltar-ES card + `ES`-only *autorización de regreso* (`mode=2`) is **lawfully** denied for `LV` (`LV` is neither `ES` nor an `ES` transit hub), NOT `LEGAL_CONFLICT` + `STRANDED` (can return directly to `ES`). |
| `BMC_K4_LEGAL__04` | 4 | `S0=UK-GI -> ES -> APPLY(ES) -> UK -> ENTER(LV)` | Minimal in model | **FLAWED (`ATK-37G`)** | Same `prov_hub_block` flaw as `BMC_K4_LEGAL__03` at border entry `UK -> LV`. |
| `BMC_K4_LEGAL__05` | 4 | `S0=UK-GI -> ES -> APPLY(ES) -> WAIT(ES,91) -> ENTER(CH)` | Minimal in model | **FLAWED (`ATK-37D`)** | Internal Schengen crossing `ES -> CH` (`border_checked=False`) at day 91 sets `border_refused=True`, `stranded_no_reentry=True`, and `LEGAL_CONFLICT`; an `ES`-only receipt does not authorize intra-Schengen move to `CH` past 90d (CISA Art. 21). |
| `BMC_K5_ADMIN__01` | 5 | `FR-OR -> APPLY(FR-OR) -> FR -> GR(g=True) -> GR-ATHOS` | Minimal in model *(artifact)* | **WEAK / ARTIFACT (`ATK-37H`)** | Exploits Day-0 filing in non-Schengen `FR-OR` (`mode=1`, intended for metropolitan *renouvellement*) by visa-less Turkish traveler as Schengen-entry backdoor to hit `GR-ATHOS` `special_permit_missing` (`k=2` in `BMC_K2_ADMIN__06`), with inert `g=True` on `E4`. |
| `BMC_K5_ADMIN__02` | 5 | `ES-CM -> APPLY(ES-CM) -> ES -> EXTERNAL -> CH` | Minimal in model | **FLAWED (`ATK-37E`)** | `E3: ENTER(ES)` burns the 1-entry C-visa (`visa_entries_remaining=0`), so `E5: ENTER(CH)` sets **both `border_refused=True` AND `border_refused_lawful=True`** + `stranded_no_reentry=True`, mislabeling a lawful exhausted-visa refusal as `ADMIN_FRICTION`. |
| `BMC_K6_LEGAL__01` | 6 | `ES -> APPLY(ES) -> GRANT(ES) -> UK-GI -> REVOKE(ES) -> ENTER(NO)` | **PASS (`k=6` minimal)** | **PLAUSIBLE HYPOTHESIS** | Only 6-step path to grant uniform Art. 39 RP, revoke/SIS-alert outside Schengen, and hit `sis_dir2004_clash` (*Commission v Spain* C-503/03). *(Caveat: assumes `ES` issues same-day SIS alert lacking Art. 27 proportionality.)* |
| `BMC_K6_LEGAL__02` | 6 | `ES -> GRANT_CISA(ES) -> WAIT(ES,91) -> ENTER(EE) -> REVOKE(EE) -> APPEAL(EE)` | **PASS (`k=6` minimal)** | **SOUND (caveat)** | `CISA 20(2)` expires upon entering `EE` at day 91 (`actual_overstay=True`), triggering `EE` SIS alert + non-suspensive appeal (`appeal_auto_suspensive_return=False`). *(Caveat: assumes immediate SIS alert + removal order by `EE`.)* |
| `BMC_K6_LEGAL__03` | 6 | `CH -> GRANT_CISA(CH) -> WAIT(CH,91) -> CY -> APPLY(CY) -> CARRIER(CH)` | Minimal in model | **FLAWED (`ATK-37A`)** | `CISA 20(2)` is extinguished on `EXIT(CY)` while `actual_schengen_days=91 >= 90`; `CARRIER(CH)` lacks an over-90d Annex II denial check and only fires via `APPLY(CY)` (`mode=0`), misclassifying a lawful over-90d carrier refusal as `UNLAWFUL_ADMIN_ACT` / `LEGAL_CONFLICT` + `STRANDED`. |

---

## 5. New Round-11 Adversarial Findings (`ATK-37`, Recommended for `DSP-045`+)

Every defect below was reproduced directly in `round11_harness.py` (`rc=0`) against [`dynamic_bmc_engine.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py):

1. **`ATK-37A` (HIGH — `CARRIER_PRE_BOARD_CHECK` `mode=0` `LEGAL_CONFLICT` asymmetry & over-90d Annex II blind spot):**
   - In [`ENTER_JURISDICTION:1061-1068`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1061-L1068) / [`2584`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2584), `prov_none_block` (`provisional_mode == 0`) sets `border_refused=True, stranded_no_reentry=True`, **`legal_conflict_triggered=False`** (`ADMIN_FRICTION`).
   - In [`CARRIER_PRE_BOARD_CHECK:1523`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1523) / [`3013`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L3013), `legal_conflict_triggered` includes `block_prov` **for ALL modes including `provisional_mode == 0`**, causing `3` corpus traces (`BMC_K3_LEGAL__02`, `BMC_K4_LEGAL__02`, `BMC_K6_LEGAL__03`) to become `LEGAL_CONFLICT` (`UNLAWFUL_ADMIN_ACT`), while `CARRIER_PRE_BOARD_CHECK` omits an independent `actual_schengen_days >= 90` check for Annex II travelers.
   - Z3 probe `ATK37A_CARRIER_mode0_provisional_triggers_LEGAL_CONFLICT_at_91d_ex_CISA` -> **`sat`**.

2. **`ATK-37B` & `ATK-37C` (MEDIUM — Residual `S[0]`-origin & Gateway-Detour Minimality Breaches):**
   - `ATK-37B`: [`find_generalized_reducible_python:1930-1944`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1930-L1944) omits replacing `S[0]` (`UK-GI`) with `EXTERNAL_THIRD_COUNTRY` when collapsing `ENTER(ES) -> EXIT(ES-CM)` to `ENTER(ES-CM)`. Result: `BMC_K4_LEGAL__02` (`k=4`) collapses to `k=3` (`BMC_K3_LEGAL__02`), and Z3 probe `ATK37B_v4_hygiene_allows_BMC_K4_LEGAL_02_reducible_to_k3` (`hygiene_cat=3`) -> **`sat`**.
   - `ATK-37C`: Dropping `ENTER(NL-OCT)` and adapting `ENTER(NL)` to `FR-OR`'s direct Schengen gateway `FR` collapses `BMC_K4_ADMIN__05` (`k=4`) to `k=3` (`FR-OR -> APPLY(FR-OR) -> ENTER(FR)`) and `k=1` (`ENTER(CH)`). Z3 probe `ATK37C_v4_hygiene_allows_BMC_K4_ADMIN_05_reducible_to_k3_and_k1` (`hygiene_cat=1`) -> **`sat`**.

3. **`ATK-37D` (MEDIUM-HIGH — Internal Schengen `prov_check_scope` setting `border_refused=True` & `stranded_no_reentry=True`):**
   - [`prov_check_scope:919-931`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L919-L931) / [`2479-2491`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2479-L2491) triggers on `s.actual_schengen_days > 90` even during an internal Schengen crossing (`loc_p.is_full_schengen and actj_p.is_full_schengen`, `border_checked == False`), flagging `border_refused=True` and `stranded_no_reentry=True` (`BMC_K4_ADMIN__01`, `BMC_K4_LEGAL__05`), and marking `ES -> CH` at day 91 as `LEGAL_CONFLICT`. Z3 probe `ATK37D` -> **`sat`**.

4. **`ATK-37E` (MEDIUM-HIGH — Simultaneous `border_refused=True` AND `border_refused_lawful=True` Collision):**
   - [`step_python:1073-1074`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1073-L1074) / [`2616-2617`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2616-L2617) allow `lawful_refusal_now` and `adverse_refusal_now` to fire on the same transition (`5` corpus traces: `BMC_K2_ADMIN__04`, `BMC_K3_ADMIN__02`, `BMC_K3_LEGAL__04`, `BMC_K4_ADMIN__03`, `BMC_K5_ADMIN__02`), overriding lawful exhausted-visa / static-card / non-uniform-RP refusals with `ADMIN_FRICTION` / `LEGAL_CONFLICT`. Z3 probe `ATK37E` -> **`sat`**.

5. **`ATK-37F` (MEDIUM — `ees_false_overstay` Category-Masking in Non-Schengen Interface):**
   - [`_py_advance_time:684-696`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L684-L696) conditions `ees_false_overstay` on `not s.unlawful_activity`, so prior Day-0 unlawful work in `DK` masks a 91-day EES overstay error in non-Schengen `DK-FO` (`actual_schengen_days=0`, `ees_recorded_days=91`) from `SYSTEM_DATA_ERROR` into `ADMIN_FRICTION` (`BMC_K4_ADMIN__04`). Z3 probe `ATK37F` -> **`sat`**.

6. **`ATK-37G` & `ATK-37H` (LOW-MEDIUM — `prov_hub_block` Direct Non-Transit Denial & `FR-OR` Day-0 Credential Loophole):**
   - `prov_hub_block` (`mode=2`, `act_j != provisional_ms`) flags direct `UK -> LV` (`BMC_K4_LEGAL__03`, `04`) as `LEGAL_CONFLICT` + `STRANDED` despite Latvia not being an `ES` transit hub and `UK -> ES` remaining open.
   - `FR-OR` (`mode=1`) allows a Day-0 initial application by a visa-less Turkish traveler (`BMC_K5_ADMIN__01`) to act as a Schengen-wide entry credential into metropolitan `FR`.

---

## 6. Reproduction Command & Observed Summary

```bash
python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round11_dynamic_bmc_closure/round11_harness.py
```

- **Exit code:** `0`
- **Manifest & Integrity:** `manifest_counts_exact = true` (`93`/`2339`/`2246`/`7`/`0`/`2346`), `hygiene_disclosure_count = 14` (`matches_engine = true`), `all_paths_clean = true`, `approved_sha256` `v1.0: 7/7 OK`, `v1.1: 7/7 OK`, `exploratory_leaks_in_approved = []`.
- **Corpus (`93` traces, `37` anomalies):** `replay_failures = []`, `engine_v4_reducible = []`, **`round10_reducible_count = 0`**, **`round11_extended_reducible_count = 2`** (`BMC_K4_ADMIN__05`, `BMC_K4_LEGAL__02`), `provisional_blocks_exempt_traveler = []`, `wait_under_cisa_while_unlawful = []`, `cisa_survives_exit_outside_ms = []`.
- **Z3 Probes:** `12/12` non-regression probes passed; `2/2` `ATK-34` probes `unsat` under v4 hygiene; `4/4` `ATK-35` probes `unsat`; `3/3` `ATK-36` probes `unsat`; **`6/6` new `ATK-37` probes (`ATK37A`–`ATK37F`) returned `sat`**.
