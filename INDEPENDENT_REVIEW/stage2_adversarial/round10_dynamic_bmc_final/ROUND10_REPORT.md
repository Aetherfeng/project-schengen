# Stage 2 Adversarial Red-Team — Round-10 Independent Verification of `dynamic_bmc v3`

- **Auditor:** Agent `05B` (Independent Red Team — Stage 2 Adversarial Model & Code Review)
- **Targets:**
  - [`MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py)
  - [`MODEL/exploratory/dynamic_bmc/run_dynamic_bmc.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/run_dynamic_bmc.py)
  - [`MODEL/exploratory/full_search/jurisdiction_profiles_50.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/full_search/jurisdiction_profiles_50.py)
  - [`EXPERIMENTS/dynamic_bmc/dynamic_bmc_manifest.json`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/dynamic_bmc_manifest.json)
  - [`EXPERIMENTS/dynamic_bmc/dynamic_bmc_traces_k1_to_k6.json`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/dynamic_bmc_traces_k1_to_k6.json)
  - [`EXPERIMENTS/dynamic_bmc/DYNAMIC_BMC_REPORT.md`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/DYNAMIC_BMC_REPORT.md)
- **Independent Harness:** [`round10_harness.py`](file:///home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round10_dynamic_bmc_final/round10_harness.py) (executed with `rc=0`)
- **Governance Status:** All findings below evaluate `MODEL/exploratory/dynamic_bmc/` (`HYPOTHETICAL_PENDING_REVIEW`). Approved baselines [`MODEL/approved/v1.0/`](file:///home/coder/workspace/shengen/MODEL/approved/v1.0) and [`MODEL/approved/v1.1/`](file:///home/coder/workspace/shengen/MODEL/approved/v1.1) remain `7/7 OK` with `0` exploratory leaks.

---

## 1. Executive Verdict Summary (`DSP-030`–`DSP-041` & New `ATK-34`–`ATK-36`)

`dynamic_bmc v3` cleanly fixed **all Round-9 competence, classification, and path-hygiene bugs (`DSP-033` / `DSP-039`, `DSP-036` / `DSP-040`, `DSP-041`, and `jurisdiction_profiles_50.py` path hygiene)**, eliminated `100%` of Round-9's `20/45` wait-splitting/`S[0]`-origin cheats, and kept all Round-8 closures intact (`NON_REGRESSION_VERIFIED`).

**However, `dynamic_bmc v3` does NOT achieve clean full-closure across all `k=4, 5, 6` traces:**
1. **`DSP-034` / `DSP-038` (`PARTIAL_REMAINS_OPEN`):** Although `27/27` accepted anomaly traces pass v3's `is_causally_irreducible`, **`4/27` (`14.8%`)**—specifically **`3/4` (`75%`) at `k=4`** (`BMC_K4_ADMIN__01`, `BMC_K4_ADMIN__02`, `BMC_K4_ADMIN__03`) and **`1/3` (`33.3%`) at `k=5`** (`BMC_K5_ADMIN__02`)—**still collapse to `k=2` or `k=3`** via two causal-minimality gaps (`ATK-34A` & `ATK-34B`).
2. **New Legal/Semantic Defects in `k=4, 5, 6` Traces (`ATK-35` & `ATK-36`):**
   - **`ATK-35` (HIGH):** `prov_check_scope` / `blk_prv` only exempts `has_valid_c_visa` (`visa_type in (1,2,3)`), omitting **`DIR_2004_38_FAMILY_TCN`** (`ATK35A`, breaking `BMC_K4_ADMIN__03`) and **`ANNEX_II_VISA_EXEMPT`** with `0` Schengen days (`ATK35B`, breaking `BMC_K5_LEGAL__01`).
   - **`ATK-36` (MEDIUM-HIGH):** `_py_has_lawful_stay_for_wait` / `_z3_has_lawful_stay_for_wait` allow 180-day `WAIT_STAY` under `CISA_EXT` **despite `unlawful_activity == True`** (`ATK36A`, breaking `BMC_K5_ADMIN__01`), and `cisa_ext_active` **survives exiting the Schengen Area to `CY`** (`ATK36B`, breaking `BMC_K6_SYSTEM_01`).

### Explicit Per-Dispute Verdict Table (`DSP-030`–`DSP-041`)

| Dispute | Attack(s) | Round-10 Verdict | Concise Verification Evidence |
|---|---|---|---|
| `DSP-030` | `ATK-22` | **`NON_REGRESSION_VERIFIED`** | `NONREG_DSP030_SE_suspends_BG_SIS_alert` (`k=3`) -> `unsat`; `cross_j_appeals = []` across `83` traces. |
| `DSP-031` | `ATK-23` | **`NON_REGRESSION_VERIFIED`** | `NONREG_DSP031_extraterritorial_day0_SIS_alert` (`k=3`) -> `unsat`; `extraterritorial_sis = []` across `83` traces. |
| `DSP-032` | `ATK-24` | **`NON_REGRESSION_VERIFIED`** | `NONREG_DSP032_slot49_cannot_execute_sovereign_or_entry` (`k=2`) -> `unsat`; `0` `THIRD-BILAT` hits in manifest & traces. |
| `DSP-033` | `ATK-25`, `ATK-31`, `ATK-32A` | **`VERIFIED_FIXED_CLOSE`** *(Round-9 scope)* | `ATK31A`, `ATK31B`, `ATK31C`, `ATK32A` all `unsat`; `0` corpus leaks. *(New `ATK-36` CISA-exit/unlawful-wait logged separately.)* |
| `DSP-034` | `ATK-26`, `ATK-30`, **`ATK-34`** | **`PARTIAL_REMAINS_OPEN`** | `27/27` pass engine v3's `is_causally_irreducible`, **but `4/27` (`BMC_K4_ADMIN__01..03`, `BMC_K5_ADMIN__02`) still collapse to `k=2`/`k=3`** (`ATK-34A`/`ATK-34B`). |
| `DSP-035` | `ATK-27` | **`NON_REGRESSION_VERIFIED`** | Rolling 90/180 reset -> `sat`; CISA Art. 21(1) `>90d` other-MS lawful -> `unsat`; `other_ms_overstay_lawful = []`; all 9 timestamps active. |
| `DSP-036` | `ATK-28`, `ATK-32B`, `ATK-33A` | **`VERIFIED_FIXED_CLOSE`** *(Round-9 scope)* | EES Art. 2(3)(a), `ATK32B`, `ATK33A` all `unsat`; `0` corpus hits. *(New `ATK-35` provisional-vs-Dir2004/38 & Annex II logged separately.)* |
| `DSP-037` | `ATK-29` | **`NON_REGRESSION_VERIFIED`** | Zero `/home/coder/workspace` paths in `dynamic_bmc/` AND `jurisdiction_profiles_50.py`; exact manifest counts (`83`/`2337`/`2254`/`7`/`0`/`2344`); `13/13` hygiene disclosure match; `v1.0` & `v1.1` SHA-256 `7/7 OK`; `0` leaks. |
| `DSP-038` | `ATK-30`, **`ATK-34`** | **`PARTIAL_REMAINS_OPEN`** | Merged with `DSP-034`: engine v3 eliminated wait-splitting & `S[0]`-origin cheats (`27/27` pass v3), **but misses `subseq + act_j` adaptation (`ATK-34A`) & `ENTER(A)->EXIT(B)` collapse (`ATK-34B`)** (`4` traces reducible). |
| `DSP-039` | `ATK-31A/B/C` | **`VERIFIED_FIXED_CLOSE`** | `ATK31A` (`unsat`), `ATK31B` (`unsat`), `ATK31C` (`unsat`); `cross_ms_syncs = []`, `revoked_rp_missed_ees_window = []`. |
| `DSP-040` | `ATK-32A/B` | **`VERIFIED_FIXED_CLOSE`** | `ATK32A` (`unsat`), `ATK32B` (`unsat`); `unlawful_cisa_grants = []`, `revoke_triggers_sys_err = []`. |
| `DSP-041` | `ATK-33A` | **`VERIFIED_FIXED_CLOSE`** | `ATK33A` (`CY` provisional blocking `UNIFORM_C_MULTI_ENTRY`) -> `unsat`; `cy_multi_visa_false_stranded = []`. |

---

## 2. Verification of Round-9 Fixes (`ATK-31`–`ATK-33`) & Hygiene/Non-Regression

### A. `ATK-31` (`DSP-033` / `DSP-039` — `SYNC_EU_DATABASES` & Revoked RP): `VERIFIED_FIXED_CLOSE`
- **Code check:** [`dynamic_bmc_engine.py:1348-1385`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1348-L1385) and [`lines 2748-2783`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2748-L2783) enforce `e.act_j == s.rp_ms` for EES exemption sync (`ees_sync_ready`) and `e.act_j == s.sis_alert_ms` for Art. 28 SIS deletion (`cons_ready`), clearing `sis_suspended_not_deleted`, `judicial_suspension_served`, `appeal_pending`, `appeal_suspensive`, `appeal_ms`, `entry_ban_active`, and `removal_exposed` cleanly. `missed_ees_window` ([`lines 700-708`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L700-L708), [`2148-2156`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2148-L2156)) checks `s.rp_active and rp_still_active`, and `REVOKE_PERMIT_AND_SIS_ALERT` clears `ees_pending_sync_deadline = -1` on revocation (`line 1283`).
- **Z3 & Corpus Results:**
  - `ATK31A_SE_unilaterally_deletes_BG_SIS_alert` (`k=8`): **`unsat`**.
  - `ATK31B_BE_syncs_CH_RP_EES_exemption` (`k=4`): **`unsat`**.
  - `ATK31C_revoked_RP_triggers_missed_ees_window` (`k=5`): **`unsat`**.
  - Corpus (`83` traces): `cross_ms_syncs = []`, `revoked_rp_missed_ees_window = []`.

### B. `ATK-32` (`DSP-033`/`036` / `DSP-040` — `CISA 20(2)` & Revocation Step): `VERIFIED_FIXED_CLOSE`
- **Code check:** `GRANT_CISA20_2_BILATERAL_EXT` ([`lines 1484`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1484), [`2869`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2869)) enforces `not s.unlawful_activity`. `REVOKE_PERMIT_AND_SIS_ALERT` ([`lines 1290-1291`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1290-L1291), [`2690-2691`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2690-L2691)) preserves `s.admin_friction_triggered` and `s.system_data_error_triggered` directly instead of inheriting `ees_false_overstay` from `_advance_time(s, 0)` prior to revocation.
- **Z3 & Corpus Results:**
  - `ATK32A_GRANT_CISA20_2_under_unlawful_activity` (`k=3`): **`unsat`**.
  - `ATK32B_REVOKE_triggers_ees_false_overstay` (`k=5`): **`unsat`**.
  - Corpus (`83` traces): `unlawful_cisa_grants = []`, `revoke_triggers_sys_err = []`.

### C. `ATK-33` (`DSP-036` / `DSP-041` — Valid Multi-Entry C-Visa vs Non-Schengen Receipt): `VERIFIED_FIXED_CLOSE`
- **Code check:** `has_valid_c_visa` ([`lines 906-910`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L906-L910), [`1452-1456`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1452-L1456), [`2403-2407`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2403-L2407), [`2831-2839`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2831-L2839)) exempts `(visa_type in (1, 2, 3)) and (visa_entries_remaining > 0) and (actual_schengen_days < 90)` from `prov_check_scope` / `blk_prv`.
- **Z3 & Corpus Results:**
  - `ATK33A_CY_provisional_blocks_valid_UNIFORM_C_MULTI_ENTRY` (`k=3`): **`unsat`**.
  - Corpus (`83` traces): `cy_multi_visa_false_stranded = []`.

### D. Non-Regression & Hygiene (`DSP-030`, `031`, `032`, `035`, `037`)
- **All 6 non-regression Z3 probes passed expectation:** `NONREG_DSP030` (`unsat`), `NONREG_DSP031` (`unsat`), `NONREG_DSP032` (`unsat`), `NONREG_DSP035_rolling_90_180_reset` (`sat`), `NONREG_DSP035_CISA_Art21_1_gt90d_other_MS_cannot_be_LAWFUL` (`unsat`), `NONREG_DSP036_Art39_RP_holder_EES_enrollment` (`unsat`).
- **Path hygiene:** `0` `/home/coder/workspace` literals across `__init__.py`, `dynamic_bmc_engine.py`, `run_dynamic_bmc.py`, AND `full_search/jurisdiction_profiles_50.py` (`all_paths_clean = true`).
- **Manifest & Replay:** Exact manifest sums (`sat=83`, `raw=2337`, `rejected=2254`, `unsat=7`, `unknown=0`, `total_checks=2344`); `replay_failures = []` (`83/83` traces, exact 78-field match); `13/13` `HYGIENE_DISCLOSURE` match; `MODEL/approved/v1.0` & `v1.1` `SHA256SUMS.txt` `7/7 OK`, `0` exploratory leaks.
- **Minor CEGAR observation:** `4` equivalence groups (`[BG, RO]`, `[HR, EE]`, `[CZ, FI, LV, LT, PL, PT, SK, SI]`, `[SM, VA]`) share `equiv_class_id` ([`dynamic_bmc_engine.py:269-310`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L269-L310)). Because CEGAR blocks `equiv_exprs[t] == equiv_class_id` ([`line 3512`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L3512)), rejecting a reducible same-MS sequence could over-block a distinct-MS transition within the same equivalence class (e.g., `PT -> SK` blocked after rejecting `PT -> PT`).

---

## 3. Generalized Causal Minimality (`ATK-30` & New `ATK-34`) — `27/27` Anomaly Audit

- Engine v3's `is_causally_irreducible` passes `27/27` (`100%`) against single-step deletion, wait-merging, raw proper-subsequence deletion, contiguous 2/3-step detour collapse, and `S[0]`-origin collapse (`engine_v3_reducible_anomalies = []`).
- **Adversarial Extension Breach (`4/27` reducible, `ATK-34`):** When `round10_harness.py` tests two additional causal-minimality reductions omitted by [`find_generalized_reducible_python`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1702-L1834), **`4/27` (`14.8%`)** collapse to strictly shorter traces (independently verified `SAT` in Z3):
  1. **`ATK-34A` (`adversarial_ext1_subseq_with_loc_adapt`) — `3` traces collapse to `k=2`:**
     - `BMC_K4_ADMIN__01` (`k=4`: `ENTER(ES) -> RENEW_PASSPORT(ES) -> EXIT(EXTERNAL) -> ENTER(NO, g=True)`) -> drops steps `{1, 3}`, adapts `RENEW_PASSPORT` to `EXTERNAL_THIRD_COUNTRY` -> **`k=2`**: `RENEW_PASSPORT(EXTERNAL) -> ENTER(NO, g=True)` (Z3 **`SAT`**!).
     - `BMC_K4_ADMIN__02` (`k=4`: `ENTER(ES) -> RENEW_PASSPORT(ES) -> EXIT(ES-CM) -> CARRIER(NO)`) -> drops steps `{1, 3}` -> **`k=2`**: `RENEW_PASSPORT(EXTERNAL) -> CARRIER(NO)` (identical to `BMC_K2_ADMIN__01`).
     - `BMC_K5_ADMIN__02` (`k=5`: `ENTER(FR) -> RENEW_PASSPORT(FR) -> EXIT(FR-OR) -> EXIT(NL-OCT) -> ENTER(NL)`) -> drops steps `{1, 3, 4}` -> **`k=2`**: `RENEW_PASSPORT(EXTERNAL) -> ENTER(NL)` (identical to `BMC_K2_ADMIN__02`).
     - *Root cause:* `find_generalized_reducible_python:1771-1778` checks `drop_cnt >= 2` subsequences without adapting location-locked `act_j`, and `_z3_hygiene_constraints:3213` permits pre-EES `RENEW_PASSPORT` at `t < k` followed by `EXIT`.
  2. **`ATK-34B` (`adversarial_ext2_enter_exit_to_enter`) — `1` trace collapses to `k=3`:**
     - `BMC_K4_ADMIN__03` (`k=4`: `ENTER(FR) -> EXIT(CY) -> APPLY(CY) -> ENTER(NO)`) -> collapses `{1, 2}` into `ENTER(CY)` -> **`k=3`**: `ENTER(CY) -> APPLY(CY) -> ENTER(NO)` (Z3 **`SAT`**!).
     - *Root cause:* `ENTER(FR)` sets `entered_schengen_ms = FR` (satisfying `_z3_non_loc_state_changed`), and `EXIT(CY)` immediately resets `entered_schengen_ms = -1`, making `ENTER(FR) -> EXIT(CY)` state-equivalent to `ENTER(CY)`.

---

## 4. Exact Per-Trace Legal & Semantic Soundness Audit of ALL `k = 4, 5, 6` Traces

There are **`10` anomaly traces** (and `30` `LAWFUL_NORMAL` control traces) across `k = 4, 5, 6`. Below is the trace-by-trace verdict on all `10` anomalies:

| Trace ID | `k` | Chain Summary | Minimality Verdict | Legal Soundness Verdict | Exact Defect / Statutory Analysis |
|---|---|---|---|---|---|
| `BMC_K4_ADMIN__01` | 4 | `ES -> RENEW(ES) -> EXTERNAL -> ENTER(NO, g=True)` | **FAILS (`ATK-34A` -> `k=2`)** | Sound *at `k=2`* | Padded `k=4` ETIAS mismatch + Art. 6(3) gainful refusal; collapses to `RENEW(EXTERNAL) -> ENTER(NO, g=True)`. |
| `BMC_K4_ADMIN__02` | 4 | `ES -> RENEW(ES) -> ES-CM -> CARRIER(NO)` | **FAILS (`ATK-34A` -> `k=2`)** | Sound *at `k=2`* | Padded `k=4` ETIAS mismatch carrier block; collapses to `RENEW(EXTERNAL) -> CARRIER(NO)` (`BMC_K2_ADMIN__01`). |
| `BMC_K4_ADMIN__03` | 4 | `FR -> CY -> APPLY(CY) -> ENTER(NO)` | **FAILS (`ATK-34B` -> `k=3`)** | **FLAWED (`ATK-35A`)** | (1) `ENTER(FR)->EXIT(CY)` collapses to `ENTER(CY)`; (2) `CY` provisional receipt unlawfully blocks & strands a derived `DIR_2004_38_FAMILY_TCN` with valid `DIR2004_38_RESIDENCE_CARD` entering EEA state `NO` contrary to **Dir 2004/38 Art. 5(2)** (`ATK35A` Z3 `SAT`). |
| `BMC_K4_LEGAL__01` | 4 | `NL-OCT -> APPLY(NL-OCT) -> GRANT(NL-OCT) -> EXIT(FR-OR)` | **PASS (`k=4` minimal)** | **SOUND** | Consistent with [`NL-OCT/evidence_card.md`](file:///home/coder/workspace/shengen/LEGAL/NATIONAL/NL-OCT/evidence_card.md#L21): Sint Maarten temp permit lapses on departure (`Art. 12(b)` LTU) across the open `NL-SX/FR-MF` Concordia land border (`mode=3`). *(Minor nuance: `UNIFORM_C_MULTI_ENTRY` holder is only stranded from `NL-OCT`, not Schengen.)* |
| `BMC_K5_ADMIN__01` | 5 | `CH -> CISA(CH) -> DE-BUSINGEN(g=True) -> CH -> WAIT(CH,180)` | Minimal in model *(artifact)* | **FLAWED (`ATK-36A`)** | Exploits [`_py_has_lawful_stay_for_wait:738`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L738) omitting `not s.unlawful_activity` and lets `CISA_EXT(CH)` survive leaving `CH` for unauthorized work in `DE-BUSINGEN` (violating **CISA Art. 20(2c)**) solely to flip `BMC_K3_SYSTEM_02` from `SYSTEM_DATA_ERROR` to `ADMIN_FRICTION` (`ATK36A` Z3 `SAT`). |
| `BMC_K5_ADMIN__02` | 5 | `FR -> RENEW(FR) -> FR-OR -> NL-OCT -> ENTER(NL)` | **FAILS (`ATK-34A` -> `k=2`)** | Sound *at `k=2`* | Padded `k=5` ETIAS mismatch; collapses to `RENEW(EXTERNAL) -> ENTER(NL)` (`BMC_K2_ADMIN__02`). |
| `BMC_K5_LEGAL__01` | 5 | `IT -> APPLY(IT) -> CH -> DE-BUSINGEN(g=True) -> CH` | Minimal in model *(artifact)* | **FLAWED (`ATK-35B`)** | `ANNEX_II_VISA_EXEMPT` traveler with **`0` Schengen days spent** (`etias_valid=True`) is blocked/stranded at the internal Schengen `DE-BUSINGEN -> CH` interface solely by `IT` `ricevuta` (`mode=2`) + exclave flag (`prov_check_scope` ignores visa-exempt SBC Art. 6(1) entitlement; `ATK35B` Z3 `SAT`). |
| `BMC_K6_SYSTEM_01` | 6 | `ES -> CISA(ES) -> CY -> WAIT(CY,10) -> ES -> WAIT(ES,91)` | Minimal only via `t_cutover=10` | **FLAWED (`ATK-36B`)** | Grants CISA Art. 20(2) on Day 0 (`0` days spent, pre-cutover), exits Schengen to `CY` for 10 days, re-enters `ES` post-cutover (`clock=10`), and retains the pre-exit Day-0 `CISA_EXT(ES)` across a new EES entry—contrary to **CISA Art. 20(2a)-(2c)** & **EES Art. 60(2)/19** (`ATK36B` Z3 `SAT`). *(Same `CISA_EXT` exit persistence also appears in `BMC_K6_LAWFUL_04` and `BMC_K6_LAWFUL_05`.)* |
| `BMC_K6_SYSTEM_02` | 6 | `ES -> APPLY(ES) -> UK-GI -> WAIT(UK-GI,10) -> ES -> WAIT(ES,91)` | Minimal via `t_cutover=10` | **SOUND (minor caveat)** | Gibraltar Annex 22 cardholder enters `ES` pre-cutover, gets `ES` *autorización de regreso* (`mode=2`), exits to `UK-GI` across `t_cutover=10`, re-enters `ES` (logging EES), and stays `91d` (`ees_false_overstay`). *(Minor caveat: `RD 1155/2024 Art. 5` governs renewals/granted TIEs rather than Day-0 initial filing.)* |
| `BMC_K6_LEGAL__01` | 6 | `NO -> APPLY(NO) -> GRANT(NO) -> EXT -> REVOKE(NO) -> ENTER(NO)` | **PASS (`k=6` minimal)** | **PLAUSIBLE HYPOTHESIS** | Only 6-step way in model to issue Art. 39 RP + revoke/SIS alert on `DIR_2004_38_FAMILY_TCN` and test `sis_dir2004_clash` on re-entry (*Commission v Spain* C-503/03 / Dir 2004/38 Art. 27). *(Caveat: assumes `NO`'s same-day SIS alert lacks Art. 27 proportionality.)* |

**Summary for `k=4, 5, 6`:** Out of `10` exported `k=4..6` anomaly traces, **`4` fail causal minimality (`ATK-34`), `4` fail legal soundness (`ATK-35` / `ATK-36`, overlapping on `BMC_K4_ADMIN__03`), and only `3` (`BMC_K4_LEGAL__01`, `BMC_K6_SYSTEM_02`, `BMC_K6_LEGAL__01`) are both minimal and legally defensible.**

---

## 5. Reproduction Command & Observed Results

```bash
python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round10_dynamic_bmc_final/round10_harness.py
```

- **Exit code:** `0`
- **Manifest & Integrity:** `manifest_counts_exact = true` (`83`/`2337`/`2254`/`7`/`0`/`2344`); `all_paths_clean = true`; `approved_sha256` `v1.0: 7/7 OK`, `v1.1: 7/7 OK`; `exploratory_leaks_in_approved = []`.
- **Corpus (`83` traces, `27` anomalies):** `replay_failures = []`; `engine_v3_reducible_anomalies = []`; **`adversarial_reducible_count = 4`** (`BMC_K4_ADMIN__01`, `BMC_K4_ADMIN__02`, `BMC_K4_ADMIN__03`, `BMC_K5_ADMIN__02`); `provisional_blocks_exempt_traveler = 2` (`BMC_K4_ADMIN__03`, `BMC_K5_LEGAL__01`); `wait_under_cisa_while_unlawful = 1` (`BMC_K5_ADMIN__01`); `cisa_survives_exit_outside_ms = 5` events across `BMC_K5_ADMIN__01`, `BMC_K6_LAWFUL_04`, `BMC_K6_LAWFUL_05`, `BMC_K6_SYSTEM_01`.
- **Z3 Probes:** `12/12` non-regression + Round-9 fix probes (`DSP-030`..`032`, `035`, `036`, `ATK-31A/B/C`, `ATK-32A/B`, `ATK-33A`) matched expected `unsat`/`sat`; **`6/6` new Round-10 breach probes (`ATK34A`, `ATK34B`, `ATK35A`, `ATK35B`, `ATK36A`, `ATK36B`) returned `sat`**.
