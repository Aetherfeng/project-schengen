# Stage 2 Adversarial Red-Team — Round-9 Independent Re-Verification of `dynamic_bmc v2` (`commit b3a35df`)

- **Auditor:** Agent `05B` (Independent Red Team — Stage 2 Adversarial Model & Code Review)
- **Target:** [`MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py), [`MODEL/exploratory/dynamic_bmc/run_dynamic_bmc.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/run_dynamic_bmc.py), [`EXPERIMENTS/dynamic_bmc/dynamic_bmc_manifest.json`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/dynamic_bmc_manifest.json), [`EXPERIMENTS/dynamic_bmc/dynamic_bmc_traces_k1_to_k6.json`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/dynamic_bmc_traces_k1_to_k6.json), [`EXPERIMENTS/dynamic_bmc/DYNAMIC_BMC_REPORT.md`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/DYNAMIC_BMC_REPORT.md)
- **Independent Harness:** [`round9_harness.py`](file:///home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round9_dynamic_bmc_reverification/round9_harness.py) (executed via `python3 .../round9_harness.py`, `rc=0`)
- **Governance Status:** All findings below evaluate `MODEL/exploratory/dynamic_bmc/` (`HYPOTHETICAL_PENDING_REVIEW`). Approved baselines [`MODEL/approved/v1.0/`](file:///home/coder/workspace/shengen/MODEL/approved/v1.0) and [`MODEL/approved/v1.1/`](file:///home/coder/workspace/shengen/MODEL/approved/v1.1) remain `7/7 OK` with zero exploratory leakage.

---

## 1. Executive Verdict Summary (`DSP-030`–`DSP-037` + New `ATK-30`–`ATK-33`)

`dynamic_bmc v2` (`commit b3a35df`) cleanly fixed **5 of 8** Round-8 disputes (`DSP-030`, `DSP-031`, `DSP-032`, `DSP-035`, `DSP-037`), **but 3 Round-8 disputes remain `PARTIAL_REMAINS_OPEN`** (`DSP-033`, `DSP-034`, `DSP-036`) due to **4 newly discovered Z3-verified / trace-verified defect families (`ATK-30`–`ATK-33`)**:

| Dispute | Attack(s) | Round-9 Verdict | Concise Finding |
|---|---|---|---|
| `DSP-030` | `ATK-22` | **`VERIFIED_FIXED_CLOSE`** | Judicial competence strictly locked to `sis_alert_ms` / `rp_ms` / `last_adverse_ms`; `SE`, `DK-FO`, `NL-BQ`, `GR-ATHOS` all `UNSAT`. |
| `DSP-031` | `ATK-23` | **`VERIFIED_FIXED_CLOSE`** | Extraterritorial Day-0 SIS alerts (`0` days in `act_j`, no RP in `act_j`, `location != act_j`) and non-sovereign alerts all `UNSAT`. |
| `DSP-032` | `ATK-24` | **`VERIFIED_FIXED_CLOSE`** | `THIRD-BILAT` eliminated (`0` hits in 102 traces & manifest); slot `49 == EXTERNAL_THIRD_COUNTRY` cannot execute sovereign/entry acts (`UNSAT`). |
| `DSP-033` | `ATK-25`, **`ATK-31`**, **`ATK-32A`** | **`PARTIAL_REMAINS_OPEN`** | Original `ATK-25` checks pass (`UNSAT`), **but** `SYNC_EU_DATABASES` has zero competence nexus (`BE` syncs `CH` EES exemption; `SE` unilaterally deletes `BG`'s SIS alert + entry ban leaving stale judicial-suspension flags), revoked RPs still trigger `missed_ees_window`, and `GRANT_CISA20_2_BILATERAL_EXT` ignores `unlawful_activity`. |
| `DSP-034` | `ATK-26`, **`ATK-30`** | **`PARTIAL_REMAINS_OPEN`** | `45/45` pass v2's frozen-parameter single-step deletion, **but `20/45` (`44.4%`)**—including **`5/5` (`100%`) at `k=6`** and **`4/5` (`80%`) at `k=5`**—collapse to `< k` steps via wait-splitting, location-detour/ping-pong, and `S[0]`-origin detours (`ATK-30`). |
| `DSP-035` | `ATK-27` | **`VERIFIED_FIXED_CLOSE`** | All 9 Charter §7 timestamps are wired and active; `t_issue` preserved on renewal; `t_service >= t_decision`; 90/180 rolling reset (`SAT`) & CISA Art. 21(1) `>90d` cap (`UNSAT` for lawful) verified. |
| `DSP-036` | `ATK-28`, **`ATK-32B`**, **`ATK-33A`** | **`PARTIAL_REMAINS_OPEN`** | Lawful refusals, non-tautological Dir 2004/38 & *Soysal*, and EES Art. 2(3)(a) exemptions pass (`UNSAT`), **but** `REVOKE` simultaneously triggers `ees_false_overstay` (`SYS_DATA_ERR`), and `CY` provisional receipt blocks a valid multi-entry Schengen visa as `STRANDED` + `LEGAL_CONFLICT`. |
| `DSP-037` | `ATK-29` | **`VERIFIED_FIXED_CLOSE`** | Paths in `dynamic_bmc/` are repo-relative; manifest counts (`102`/`2023`/`1921`/`6`/`0`/`2029`) and 9 hygiene rules match code; `v1.0` & `v1.1` SHA-256 `7/7 OK`. *(Minor: imported `full_search/jurisdiction_profiles_50.py:27` still hardcodes `/home/coder/workspace/shengen`.)* |

---

## 2. Re-Verification of Round-8 Disputes (`ATK-22`–`ATK-29`)

### `ATK-22` (`DSP-030`) — Judicial Competence: `VERIFIED_FIXED_CLOSE`
- **Code check:** [`dynamic_bmc_engine.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1302-L1315) and [`_z3_step_constraints`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2497-L2514) enforce `e.act_j == s.sis_alert_ms` whenever `s.sis_alert_active` is True, `e.act_j == s.rp_ms` when `s.rp_revoked` is True, and `e.act_j == s.last_adverse_ms` otherwise, while excluding `EXTERNAL_THIRD_COUNTRY`, `GR-ATHOS` (`special_entry_permit_derogation`), and surrounded exclaves.
- **Trace & Z3 verification:**
  - Corpus audit (`102` traces): `cross_j_appeals = []` (`0`).
  - `ATK22_SE_suspends_BG_SIS_alert` (`k=3`): observed `unsat`.
  - `ATK22_DK_FO_or_NL_BQ_or_GR_ATHOS_suspends_any_SIS_alert` (`k=3`): observed `unsat`.
  - `ATK22_any_actj_ne_sis_alert_ms_appeals_active_SIS` (`k=4`): observed `unsat`.

### `ATK-23` (`DSP-031`) — Extraterritorial Day-0 SIS Alerts: `VERIFIED_FIXED_CLOSE`
- **Code check:** [`dynamic_bmc_engine.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1250-L1258) and [`_z3_step_constraints`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2449-L2459) require `actj_p.is_sis_sovereign_state` AND `has_nexus` (`(rp_active and rp_is_uniform_art39 and rp_ms == act_j)` OR `(location == act_j and (actual_overstay or unlawful_activity))`).
- **Trace & Z3 verification:**
  - Corpus audit (`102` traces): `extraterritorial_sis = []` (`0`).
  - `ATK23_extraterritorial_day0_SIS_alert_no_permit_0days` (`k=3`): observed `unsat`.
  - `ATK23_extraterritorial_SIS_even_after_entry_to_other_MS` (`k=3`): observed `unsat`.

### `ATK-24` (`DSP-032`) — Elimination of `THIRD-BILAT`: `VERIFIED_FIXED_CLOSE`
- **Code & Corpus check:** [`EXTERNAL_THIRD_COUNTRY_IDX = 49`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L106) and [`build_bmc_jurisdiction_profiles`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L184-L220) replace `THIRD-BILAT` with the `EXTERNAL_THIRD_COUNTRY` sentinel (`0` sovereign/EU/Schengen flags). `third_bilat_hits = []` across all 102 traces and `third_bilat_in_manifest = false`.
- **Z3 verification:** `ATK24_slot49_cannot_be_target_of_non_EXIT_sovereign_or_entry_acts` (`k=2`): observed `unsat`.

### `ATK-25` (`DSP-033`) — Competence & Topology: `PARTIAL_REMAINS_OPEN`
- **Passed Round-8 checks (all `0` in 102 traces, all `unsat` in Z3):**
  - `ATK25_Pact_in_MC_or_exclaves_or_GR_ATHOS` (`k=2`): `unsat`.
  - `ATK25_exclave_teleport_bypassing_CH_or_FR` (`k=2`): `unsat`.
  - `ATK25_GRANT_RP_remote_or_while_SIS_active` (`k=3`): `unsat`.
  - `ATK25_SYNC_in_NO_SJ_or_IE_or_leaves_stale_SIS_flags` (`k=4`): `unsat`.
  - `ATK25_CISA20_2_AnnexI_or_active_SIS_or_over180d` (`k=3`): `unsat`.
  - `ATK25_CARRIER_to_LI_MC_ATHOS_or_exclaves` (`k=1`): `unsat`.
- **Remaining/New Competence Leaks (`ATK-31`, `ATK-32A`):** See Section 3 below.

### `ATK-26` (`DSP-034`) — Causal Irreducibility & Differential Replay: `PARTIAL_REMAINS_OPEN`
- **v2 single-step check:** Independently confirmed `v2_reducible_anomalies = []` (`45/45` pass `is_causally_irreducible`) and `replay_failures = []` (`102/102` pass `replay_trace_python`).
- **Why `DSP-034` remains open (`ATK-30`):**
  1. `step_python` (`lines 750-1522`) still mirrors `_z3_step_constraints` (`lines 1997-2725`) 1-to-1 in the same module, so all newly discovered transition bugs (`ATK-31`–`ATK-33`) pass differential replay without objection.
  2. `find_redundant_step_python` (`lines 1637-1662`) tests only **frozen-parameter single-step deletion** (holding `S[0]`, all remaining `act_j`, and all `dt` values fixed). As detailed in **`ATK-30`** below, **`20/45` (`44.4%`)** of v2's accepted anomaly traces—including **100% of `k=6` traces (`5/5`)**—are causally reducible to `< k` steps.
  3. **Audit of `BMC_K5_SYSTEM_01` (`CH` `88d` / `91d` without EES sync):** In `BMC_K5_SYSTEM_01`, `GRANT_RESIDENCE_PERMIT(CH, dt=0)` sets `ees_pending_sync_deadline = 5` (`t_issue = 0`), leaving `ees_clock_running = True` until `SYNC_EU_DATABASES` executes. Thus `WAIT_STAY(CH, dt=88)` intentionally models an un-synced Art. 39 RP crossing the 5-day EES Art. 35(6)/16(3) sync window (`missed_ees_window -> ADMIN_FRICTION`), and `REVOKE_PERMIT_AND_SIS_ALERT(CH, dt=3)` pushes `ees_recorded_days` from `88` to `91` (`>90`). **Two defects invalidate this chain:** (i) under `ATK-30`, `REVOKE(CH, dt=3)` is pure `dt`-splitting padding (`WAIT_STAY(CH, dt=91)` produces the identical `ees_false_overstay` at `k=4`, matching `BMC_K4_SYSTEM_03`); and (ii) under `ATK-32B`, `REVOKE` triggers `ees_false_overstay` (`substantive_lawful = True`) at the exact transition where `CH` revokes the RP and issues a SIS alert + entry ban!

### `ATK-27` (`DSP-035`) — 9 Timestamps, Rolling 90/180 Reset, & CISA Art. 21(1): `VERIFIED_FIXED_CLOSE`
- **All 9 Charter §7 timestamps active in both Z3 & Python guards:**
  - `clock` (Z3 reads `71`, writes `1`), `t_application` (`8`, `2`), `t_decision` (`4`, `4`), `t_service` (`5`, `4`), `t_issue` (`8`, `2`), `t_sync_visible` (`5`, `1`), `t_pre_board_check` (`4`, `1`), `t_cutover` (`4`, `0` immutable), `t_execution` (`12`, `3` Z3 / `4` Py).
  - `APPLY_RENEWAL_OR_PERMIT` (`lines 2370-2400`) no longer writes `t_issue` (`apply_renewal_writes_t_issue = false`).
  - `ATK27_APPLY_RENEWAL_mutates_t_issue_or_t_service_lt_t_decision` (`k=4`): `unsat`.
  - `ATK27_rolling_90_180_reset_after_90d_outside_Schengen` (`k=5`): `sat` (`FR(80d) -> EXTERNAL(90d) -> FR` resets `actual_schengen_days=0, ees_recorded_days=0`, `LAWFUL_NORMAL_TRAJECTORY`).
  - `ATK27_CISA_Art21_1_gt90d_in_other_Schengen_MS_cannot_be_LAWFUL` (`k=5`): `unsat` (`other_ms_overstay_lawful = []` across all 102 traces).
  - *Note:* `ATK33B` confirmed `t_sync_visible == t_issue` cannot mask `missed_ees_window` silently without prior `RENEW_PASSPORT` friction (`unsat`).

### `ATK-28` (`DSP-036`) — 4-Way Classifications, Dir 2004/38, *Soysal*, & `EES Art. 2(3)(a)`: `PARTIAL_REMAINS_OPEN`
- **Fixed checks:**
  - `rp_holder_ees_enrolled = []` (`0` violations across 102 traces); `ATK28_Art39_RP_holder_enrolled_in_EES_on_Schengen_entry` (`k=5`): `unsat`.
  - Lawful Art. 6(3), static Dir 2004/38, and non-Schengen local RP refusals map to `border_refused_lawful` / `carrier_blocked_lawful` (`LAWFUL_NORMAL`); Dir 2004/38 requires `mobile_eu_sponsor and accompanying_eu_sponsor` and *Soysal* requires `soysal_standstill_bound and providing_cross_border_service`.
- **Remaining/New Classification Defects (`ATK-32B`, `ATK-33A`):** See Section 3 below.

### `ATK-29` (`DSP-037`) — Manifest Hygiene, Paths, Counts, & Approved Integrity: `VERIFIED_FIXED_CLOSE`
- `hardcoded_abs_path_in_dynamic_bmc_engine = false`, `hardcoded_abs_path_in_run_dynamic_bmc = false` *(note: imported [`jurisdiction_profiles_50.py:27`](file:///home/coder/workspace/shengen/MODEL/exploratory/full_search/jurisdiction_profiles_50.py#L27) outside `dynamic_bmc/` still has `/home/coder/workspace/shengen`)*.
- Manifest sums verified exact: `sat=102`, `raw=2023`, `rejected=1921`, `unsat=6`, `unknown=0`, `total_checks=2029` (`2023 - 1921 = 102`).
- `hygiene_disclosure_matches_engine = true` (`9/9` rules match [`HYGIENE_DISCLOSURE`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2892-L2902)).
- Termination reasons `["BUDGET_CAP_REACHED", "CEGAR_ATTEMPT_CAP_REACHED", "EXHAUSTED_UNSAT"]` disclosed in manifest & report.
- `MODEL/approved/v1.0/SHA256SUMS.txt`: `7/7 OK`; `MODEL/approved/v1.1/SHA256SUMS.txt`: `7/7 OK`; `exploratory_leaks_in_approved = []`.

---

## 3. Newly Discovered Adversarial Defects (`ATK-30`–`ATK-33`)

### `ATK-30` (HIGH — `DSP-034`): `20/45` (`44.4%`) Anomaly Traces Collapse Under Generalized Causal Minimality
- **Location:** [`find_redundant_step_python`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1637-L1662) and [`_z3_hygiene_constraints`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2804-L2875).
- **Defect:** Because `find_redundant_step_python` keeps `S[0]`, all remaining `act_j`, and all `dt` fixed, Z3 systematically defeats single-step deletion via 3 padding mechanisms:
  1. **Wait-splitting** (e.g., splitting a 91-day wait across `88d + 3d`, `81d + 89d`, `78d + 12d`, `88d + 90d`): **`9` traces** (`BMC_K4_SYSTEM_02`, `BMC_K4_SYSTEM_03`, `BMC_K4_SYSTEM_04`, `BMC_K5_SYSTEM_01`, `BMC_K6_SYSTEM_01`, `BMC_K6_SYSTEM_02`, `BMC_K6_SYSTEM_03`, `BMC_K6_SYSTEM_04`, `BMC_K6_SYSTEM_05`).
  2. **Location-detour / ping-pong hops** (exempted via restricted-neighbor exception or `ENTER->EXIT` detours): **`7` traces** (`BMC_K3_ADMIN__02`, `BMC_K3_ADMIN__04`, `BMC_K3_LEGAL__02` [`ENTER(BG)->EXIT(CY)->CARRIER(IS)` collapses to **`k=1`** `CARRIER(IS)`!], `BMC_K4_SYSTEM_05` [`FR->MC`], `BMC_K5_ADMIN__01` [`CH->IT-CAMPIONE`], `BMC_K5_ADMIN__02` [`APPLY+GRANT(NL-OCT)`], `BMC_K5_SYSTEM_02` [`CH->LI`]), plus `FR->MC->FR` in `BMC_K6_SYSTEM_05` and `FR->ES-LLIVIA->FR` in `BMC_K6_SYSTEM_04` (both collapse to `k=3` `ENTER(FR)->EXIT(AD)->WAIT(AD,91)`).
  3. **`S[0]`-origin detour** (starting at `UK-GI` then immediately executing `EXIT(EXTERNAL_THIRD_COUNTRY)`): **`4` traces** (`BMC_K2_ADMIN__07` -> `k=1`; `BMC_K4_LEGAL__04`, `BMC_K4_LEGAL__05`, `BMC_K4_LEGAL__06` -> `k=3`).
- **Exact Breakdown:** `k=2`: `1/10`; `k=3`: `3/12`; `k=4`: `7/11` (`63.6%`); `k=5`: `4/5` (`80.0%`); `k=6`: **`5/5` (`100.0%`)** — **total `20/45` (`44.4%`)**.
- **Reproduction:** `python3 INDEPENDENT_REVIEW/stage2_adversarial/round9_dynamic_bmc_reverification/round9_harness.py` (`generalized_reducible_count: 20`).

### `ATK-31` (CRITICAL — `DSP-033`): `SYNC_EU_DATABASES` Cross-MS Competence Leak & Stale Flags
- **Location:** [`dynamic_bmc_engine.py:1345-1375`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1345-L1375), [`2544-2575`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2544-L2575), and [`703-709`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L703-L709).
- **Defects & Z3/Trace Evidence:**
  - **`ATK31A` (CRITICAL, Z3 `k=8 -> SAT`):** `SYNC_EU_DATABASES` checks only `actj_p.is_sis_sovereign_state` with no nexus to `sis_alert_ms` or `rp_ms`. Unrelated **`SE`** resolves `BG`'s prior consultation against `PT`'s RP, **unilaterally deleting `BG`'s active SIS alert and entry ban**, while leaving stale `judicial_suspension_served=True` and `appeal_pending=True`.
  - **`ATK31B` (HIGH, Z3 `k=4 -> SAT` + 3 exported traces `BMC_K5_LAWFUL_01..03`):** **`BE`** syncs **`CH`**'s Art. 39 residence permit into EES (`ees_exempt_in_db=True`) with `act_j != rp_ms`.
  - **`ATK31C` (MEDIUM, Z3 `k=5 -> SAT` + `BMC_K6_SYSTEM_01`):** When `REVOKE_PERMIT_AND_SIS_ALERT` revokes a permit within 5 days (`rp_active=False`), `missed_ees_window` (`lines 703-709`) never checks `s.rp_active`, so `WAIT_STAY` past `t_issue + 5` still triggers `ADMIN_FRICTION` for failing to sync a *revoked* permit.

### `ATK-32` (HIGH — `DSP-033`, `DSP-036`): Unlawful-Activity CISA 20(2) Grant & Simultaneous Revocation/`ees_false_overstay`
- **Location:** [`dynamic_bmc_engine.py:1460-1477`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1460-L1477) (`GRANT_CISA20_2_BILATERAL_EXT`) and [`lines 688-699`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L688-L699) (`_py_advance_time` / `_z3_advance_time`).
- **Defects & Z3/Trace Evidence:**
  - **`ATK32A` (Z3 `k=3 -> SAT` + `BMC_K5_SYSTEM_03`):** `GRANT_CISA20_2_BILATERAL_EXT` omits `not s.unlawful_activity`, granting a CISA Art. 20(2) stay extension in `SI` to an Annex II traveler who already triggered `unlawful_activity=True`.
  - **`ATK32B` (Z3 `k=5 -> SAT` + `BMC_K5_SYSTEM_01`, `BMC_K5_SYSTEM_03`):** `_advance_time` evaluates `substantive_lawful` *before* `REVOKE_PERMIT_AND_SIS_ALERT` revokes the RP and ignores `unlawful_activity`, classifying the revocation + SIS alert + entry ban step as `ees_false_overstay` (`SYSTEM_DATA_ERROR_TRAJECTORY`).

### `ATK-33A` (MEDIUM — `DSP-036`): `CY` Provisional Receipt Blocks Valid Multi-Entry Schengen Visa as `STRANDED` + `LEGAL_CONFLICT`
- **Location:** [`dynamic_bmc_engine.py:1442-1457`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1442-L1457) (`blk_prv`).
- **Defect & Z3/Trace Evidence:** `ATK33A` (`k=3 -> SAT`, matching exported trace **`BMC_K3_LEGAL__01`**): `blk_prv` blocks a traveler sitting in non-Schengen `CY` holding a **valid `UNIFORM_C_MULTI_ENTRY` visa (`99` entries)** simply because `provisional_active=True` (`mode=0` for `CY`), marking them `stranded_no_reentry=True` and `legal_conflict_triggered=True` (`UNLAWFUL_ADMIN_ACT`).

---

## 4. Exact Reproduction Command & Observed Probe Results

```bash
python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round9_dynamic_bmc_reverification/round9_harness.py
```

- Exit code: `0`
- Corpus audit (`102` traces, `45` anomalies): `replay_failures=0`, `v2_reducible_anomalies=0`, **`generalized_reducible_count=20` (`20/45 = 44.4%`)**, `cross_ms_syncs=3` (`BMC_K5_LAWFUL_01..03`), `unlawful_cisa_grants=1` (`BMC_K5_SYSTEM_03`), `revoked_rp_missed_ees_window=1` (`BMC_K6_SYSTEM_01`), `cy_multi_visa_false_stranded=1` (`BMC_K3_LEGAL__01`).
- Z3 probes: `17/17` Round-8 re-verification probes (`ATK-22`–`ATK-28`, `ATK-33B`) matched expectation; **`6/6` new breach probes (`ATK31A`, `ATK31B`, `ATK31C`, `ATK32A`, `ATK32B`, `ATK33A`) returned `SAT`**.
