# Stage 2 Adversarial Red-Team Round-8 Audit Report: Dynamic Multi-Step 50-Jurisdiction Z3 BMC Engine

- **Audit Target**: `MODEL/exploratory/dynamic_bmc/` (`dynamic_bmc_engine.py`, `run_dynamic_bmc.py`), `EXPERIMENTS/dynamic_bmc/` (`DYNAMIC_BMC_REPORT.md`, `dynamic_bmc_manifest.json`, `dynamic_bmc_traces_k1_to_k6.json`), and `MODEL/exploratory/full_search/jurisdiction_profiles_50.py`
- **Auditing Agent**: `05B` (Independent Red Team — Stage 2 Adversarial Model & Code Review)
- **Charter Standard**: `GOVERNANCE/PROJECT_CHARTER.md` v2.1.0 §7 (`DEC-028`)
- **Harness**: [`round8_harness.py`](file:///home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round8_dynamic_bmc_audit/round8_harness.py) (`rc=0`, 14 direct Z3 probes + full 192-trace programmatic audit)
- **Overall Verdict**: **REJECT / MAJOR REWORK REQUIRED** — While the forward-inheritance Z3 architecture (`64` fields, `k=1..6`, honest `EXHAUSTED_UNSAT` vs `BUDGET_CAP_REACHED` disclosure, and clean `S[0]`) is structurally sound as an exploratory prototype, **8 severe defects (`ATK-22`–`ATK-29`)** invalidate the majority of exported multi-step discoveries: **only `0/30` (`k=6`), `0/30` (`k=5`), and `1/30` (`k=4`)** non-lawful traces represent non-padded, jurisdictionally coherent mechanisms, and **all 18 highlighted `k=4..6` traces** in `DYNAMIC_BMC_REPORT.md` suffer from padded filler steps, competence leaks, geographic teleports, or outcome misclassifications (with only `BMC_K4_SYSTEM_02` semi-authentic).

---

## 1. Executive Summary & Quantitative Scorecard

| Attack Surface (Charter v2.1.0 §7) | Result | Key Quantitative Evidence from `round8_harness.py` |
|---|---|---|
| 1. Cross-Jurisdiction Competence & Preconditions | **FAIL (CRITICAL)** | `13` uncompetent appeals (`DK-FO`/`GR-ATHOS`/`SE` on `ES-LLIVIA`/`IT-CAMPIONE`); `20` extraterritorial SIS alerts; `25` day-0 ungrounded SIS alerts; `35` `THIRD-BILAT` post-init abuses; `10` exclave Pact teleports; `6` remote RP grants; `3` non-competent DB syncs (`NO-SJ`/`ES-LLIVIA`/`IE`). |
| 2. State Inheritance & Padded-Depth Integrity | **FAIL (HIGH)** | `S[0]` is clean, **but `109/135` (`80.7%`)** non-lawful traces at `k>=2` are strictly reducible by dropping filler steps: **`7/15` (`k=2`), `17/26` (`k=3`), `25/30` (`k=4`), `30/30` (`100%` at `k=5`), `30/30` (`100%` at `k=6`)**. `replay_trace_python` duplicates `_z3_step_constraints` 1-to-1 (circular validation). |
| 3. Multi-Timeline & 90/180 Clock Soundness | **FAIL (HIGH)** | **6 of 8 timestamps** (`t_application`, `t_decision`, `t_service`, `t_sync_visible`, `t_pre_board_check`, `t_execution`) have **0 reads** in rules; `t_cutover` (Charter §7(4)) is **omitted**; `APPLY_RENEWAL` overwrites `t_issue`; `actual_schengen_days` never rolls off after 100d outside Schengen; uniform Art. 39 RPs allow 103–110d stays in *other* Schengen states (violating CISA Art. 21). |
| 4. 4-Way Outcome Classification Accuracy | **FAIL (HIGH)** | `12` lawful Reg 2018/1806 Art. 6(3) refusals & `3` lawful non-Schengen RP refusals (`NL-OCT`/`IE`) misclassified as `LEGAL_CONFLICT`; `3` tautological Dir 2004/38 carrier blocks without Art. 3(1)/Art. 27; `5` non-Schengen RP revocations labeled `LAWFUL_NORMAL`; `2` Art. 39 RP holders falsely enrolled in EES. |
| 5. Search Disclosure (`dynamic_bmc_manifest.json`) | **PARTIAL PASS (MEDIUM)** | `192 SAT + 7 UNSAT + 0 UNKNOWN = 199` exact; `EXHAUSTED_UNSAT` (`k=1` `SYSTEM` verified even without hygiene) vs `BUDGET_CAP_REACHED` honestly stated; **but** trailing `CARRIER_PRE_BOARD_CHECK` hygiene rule is undisclosed, 3-hop Schengen hygiene prose contradicts code, and `k=4..6` traces are mislabeled as "Genuine Multi-Step Emergent Chains". |
| 6. Approved Model Integrity (`v1.0` & `v1.1`) | **PASS** | `MODEL/approved/v1.0/SHA256SUMS.txt` **`7/7 OK`**; `MODEL/approved/v1.1/SHA256SUMS.txt` **`7/7 OK`**; **`0` leaks** of `HYPOTHETICAL_PENDING_REVIEW` or `dynamic_bmc` in `MODEL/approved/`. |

**Reproduction Command:**
```bash
python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round8_dynamic_bmc_audit/round8_harness.py
```

---

## 2. Numbered Defects (`ATK-22` – `ATK-29`)

### `ATK-22` [CRITICAL] — Cross-Jurisdiction Judicial Competence Leak in `APPEAL_AND_JUDICIAL_SUSPENSION`
- **Locations**: [`dynamic_bmc_engine.py#L853-L884`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L853-L884) (`step_python`), [`dynamic_bmc_engine.py#L1699-L1726`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1699-L1726) (`_z3_step_constraints`).
- **Defect**: `pre6` requires only `e.act_j != THIRD_BILAT_IDX` and `appealable6`. It enforces **zero jurisdictional nexus** to `s.sis_alert_ms`, `s.rp_ms`, `s.location`, or the refusing state, and flips `sis_suspended_not_deleted` using `actj_p.appeal_auto_suspensive_return` of the arbitrary target `e.act_j`. Consequently, an unrelated Member State (`SE`), a non-EU OCT (`DK-FO`, `NL-BQ`), or Mount Athos (`GR-ATHOS`) can judicially suspend another Member State's SIS Art. 24 alert (`ES-LLIVIA`, `IT-CAMPIONE`, `MC`), violating Charter Art. 47, Return Directive 2008/115/EC Art. 13, and SIS Reg (EU) 2018/1861 Art. 54.
- **Exported Trace Evidence (`13/192` traces)**:
  - `BMC_K6_LEGAL__01`: `SIS(ES-LLIVIA)` issued while traveler is in `IE`, then `APPEAL_AND_JUDICIAL_SUSPENSION(SE)` suspends Spain's SIS alert (`sis_suspended_not_deleted=True`).
  - `BMC_K3_LEGAL__01`, `02`: `ENTER(GR-ATHOS)` refusal appealed in **Faroe Islands (`DK-FO`)**.
  - `BMC_K5_LEGAL__05..08`: `SIS(IT-CAMPIONE)` / `SIS(MC)` appealed in **Mount Athos (`GR-ATHOS`)**.
  - `BMC_K5_LEGAL__09`: `SIS(IT-CAMPIONE)` appealed in **Caribbean Netherlands (`NL-BQ`)**.
  - `BMC_K6_SYSTEM_06..10`: `SE` suspends `ES`, `DE-BUSINGEN`, `IT-CAMPIONE`, `ES-LLIVIA` SIS alerts.
- **Z3 Probe Output (`ATK22_cross_jurisdiction_judicial_suspension_DK_FO_on_ES_LLIVIA`)**:
  `SAT` (`k=3`: `ENTER(ES) -> REVOKE_PERMIT_AND_SIS_ALERT(ES-LLIVIA) -> APPEAL_AND_JUDICIAL_SUSPENSION(DK-FO)`, `sis_alert_ms="ES-LLIVIA"`, `appeal_ms="DK-FO"`, `admin_friction=True`).

---

### `ATK-23` [CRITICAL] — Extraterritorial Unilateral SIS Art. 24 Alert & Entry Ban Leak in `REVOKE_PERMIT_AND_SIS_ALERT`
- **Locations**: [`dynamic_bmc_engine.py#L817-L851`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L817-L851) (`has_nexus5` at `L818`), [`dynamic_bmc_engine.py#L1661-L1697`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1661-L1697) (`L1662`).
- **Defect**: `has_nexus5 = (s.rp_active and s.rp_ms == e.act_j) or (actj_p.is_full_schengen and s.has_ees_record)` allows **any** of the 34 `is_full_schengen` jurisdictions (including municipal exclaves `ES-LLIVIA`, `DE-BUSINGEN`, `IT-CAMPIONE`, and `GR-ATHOS`) to issue a SIS Art. 24 alert (`sis_alert_active=True`) and EU-wide entry ban (`entry_ban_active=True`) solely because `s.has_ees_record == True`—even when:
  1. the traveler has **never visited** `act_j` (`20/192` traces);
  2. the traveler has `actual_schengen_days == 0`, holds no permit, and committed no overstay or refusal (`25/192` day-0 ungrounded alerts); and
  3. the traveler is physically **outside Schengen** (e.g., in `IE`).
- **Exported Trace Evidence**:
  - `BMC_K6_LEGAL__01`: Traveler visits `ES`, exits to `IE` (`actual_schengen_days=0`), and `ES-LLIVIA` issues `SIS(ES-LLIVIA)`.
  - `BMC_K4_SYSTEM_01`: Traveler is lawfully in `DK` (`actual_schengen_days=87`, `PROVISIONAL(DK)`), and `NL` (never visited) issues `SIS(NL)`.
  - `BMC_K6_SYSTEM_01`, `02`: `MC` traveler receives extraterritorial `SIS(BG)`.
  - `BMC_K2_ADMIN__01`: Lawful `UNIFORM_C_DOUBLE_ENTRY` entrant into `BG` receives day-0 SIS alert + entry ban on `dt=0`.
- **Z3 Probe Output (`ATK23_extraterritorial_SIS_by_ES_LLIVIA_while_traveler_in_IE`)**:
  `SAT` (`k=3`: `ENTER(ES) -> EXIT(IE) -> REVOKE_PERMIT_AND_SIS_ALERT(ES-LLIVIA)`, `location=IE`, `actual_schengen_days=0`, `sis_alert_active=True`, `entry_ban_active=True`).

---

### `ATK-24` [CRITICAL] — `THIRD-BILAT` Abstract Interface Row Reified as a Physical Territory
- **Locations**: [`dynamic_bmc_engine.py#L98`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L98), [`L341`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L341), [`L471-L485`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L471-L485), [`L700`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L700), [`L920-L926`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L920-L926) (Z3: [`L1225`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1225), [`L1547`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1547), [`L1763-L1769`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1763-L1769)); cf. [`GOVERNANCE/JURISDICTION_REGISTER.csv#L51`](file:///home/coder/workspace/shengen/GOVERNANCE/JURISDICTION_REGISTER.csv#L51).
- **Defect**: `THIRD-BILAT` (`idx=49`) is an abstract cross-cutting registry row for bilateral/treaty interfaces (CISA Art. 20(2), EU–Turkey Art. 41(1), LBT, VFA)—NOT a sovereign physical state. Yet `dynamic_bmc_engine.py`:
  1. initializes `164/192` traces at `S[0].location = THIRD-BILAT`;
  2. permits `EXIT_JURISDICTION` into `THIRD-BILAT` (`L700`/`L1547`);
  3. permits `WAIT_STAY` at `THIRD-BILAT` whenever any timer is active (`BMC_K6_ADMIN__01`: `WAIT_STAY('THIRD-BILAT', dt=59)`, `BMC_K6_LAWFUL_10`); and
  4. omits `e.act_j != THIRD_BILAT_IDX` from `RENEW_PASSPORT_TRANSLIT_DRIFT` (`L920-L926`/`L1763-L1769`), allowing travelers to renew passports inside `THIRD-BILAT` (`BMC_K1_LAWFUL_07`, `BMC_K2_ADMIN__05/06`, `BMC_K2_LEGAL__02`, `BMC_K3_LEGAL__05`, `BMC_K5_LEGAL__10`).
- **Quantitative Impact**: `35/192` traces execute `EXIT_JURISDICTION`, `WAIT_STAY`, or `RENEW_PASSPORT_TRANSLIT_DRIFT` at `THIRD-BILAT`.

---

### `ATK-25` [HIGH] — Competence, Sovereignty, and Physical Teleportation Leaks Across 6 Actions
- **Locations**:
  - `SCREENING_OR_ASYLUM_2024_PACT` (`act == 11`): [`L998-L1020`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L998-L1020) / [`L1829-L1852`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1829-L1852).
  - `GRANT_RESIDENCE_PERMIT` (`act == 4`): [`L785-L815`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L785-L815) / [`L1627-L1659`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1627-L1659).
  - `SYNC_EU_DATABASES` (`act == 7`): [`L886-L917`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L886-L917) / [`L1728-L1760`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1728-L1760).
  - `GRANT_CISA20_2_BILATERAL_EXT` (`act == 10`): [`L978-L996`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L978-L996) / [`L1808-L1827`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1808-L1827).
  - `APPLY_RENEWAL_OR_PERMIT` (`act == 3`): [`L763-L774`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L763-L774) / [`L1604-L1615`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1604-L1615).
  - `ENTER_JURISDICTION` (`act == 1`), `EXIT_JURISDICTION` (`act == 2`), `CARRIER_PRE_BOARD_CHECK` (`act == 9`).
- **Specific Violations**:
  1. **2024 EU Pact in Non-EU Monaco & Exclave Teleportation**: `pre11` checks only `actj_p.is_full_schengen` and omits exclave transit and location guards. Thus non-EU Monaco (`MC`) runs EU Screening Reg 2024/1356 + Eurodac (`BMC_K2_ADMIN__08`, Z3 `SAT`), and applicants teleport from `THIRD-BILAT`/`NL-OCT`/`FR-OCT`/`ES-CM` directly into landlocked `DE-BUSINGEN`, `IT-CAMPIONE`, and `ES-LLIVIA` in `dt=0` bypassing `CH`/`FR` (`10` exclave teleport traces, e.g., `BMC_K2_SYSTEM_01`, `BMC_K3_SYSTEM_04`, `BMC_K3_LAWFUL_09/10`, `BMC_K5_LAWFUL_01/02`; Z3 `SAT`). Meanwhile `APPLY_RENEWAL_OR_PERMIT` fires *inside* 7-day non-entry border fiction (`6` traces).
  2. **Remote & SIS-Conflicted Residence Permit Grants**: `pre4` allows `e.act_j == s.provisional_ms` (`6` remote RP grants, e.g., `FI` granting while traveler is in `SM` or `IS` in `BMC_K5_ADMIN__01/03`), omits `not s.sis_alert_active` (`BMC_K5_LEGAL__01/02` grant RP in `MC` immediately after `MC` issues a SIS alert), allows `GR-ATHOS` to grant uniform Art. 39 permits, and grants permits at `dt=0` with no prior application.
  3. **Non-Competent `SYNC_EU_DATABASES` & Dangling SIS State**: `pre7` has zero competence check—non-Schengen/non-EES Svalbard (`NO-SJ`, `BMC_K5_LAWFUL_06`), `IE` (`BMC_K6_LEGAL__03`), and `ES-LLIVIA` (`BMC_K5_LAWFUL_09`) execute EU DB syncs. Worse, `SYNC_EU_DATABASES` automatically sets `sis_alert_active=False` on consultation resolution while leaving `sis_suspended_not_deleted=True` and `entry_ban_active=True` dangling forever (Z3 `ATK25_SYNC_by_NO_SJ_deletes_SIS_leaving_dangling_suspended_and_entry_ban -> SAT`).
  4. **CISA Art. 20(2) Extension Verification**: `pre10` properly rejects `ANNEX_I_VISA_REQ` (`ATK25_CISA20_2_rejected_for_ANNEX_I_control -> UNSAT`), **but** omits `not s.sis_alert_active` (`BMC_K4_SYSTEM_07` & Z3 `ATK25_CISA20_2_granted_despite_active_SIS_alert_and_entry_ban -> SAT`), omits bilateral-treaty nationality scoping (`THIRD-BILAT`), and grants flat `+180d` on top of `90d` (`270d` total).
  5. **Impossible Airport/Border Teleports**: `4` direct external entries to landlocked `LI` (`BMC_K2_LEGAL__04`), `38` direct entries to `GR-ATHOS` from outside `GR`, `15` carrier pre-boarding checks to no-airport exclaves/Mount Athos (`DE-BUSINGEN`, `ES-LLIVIA`, `GR-ATHOS`), and `dt=0` teleports (`FI -> SM`, `NL-OCT -> VA`, `MC -> DK-FO`).

---

### `ATK-26` [HIGH] — Padded-Depth Artifacts & Circular Differential Replay (`k=2..6`)
- **Locations**: [`dynamic_bmc_engine.py#L456-L1087`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L456-L1087), [`L1904-L1964`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1904-L1964), [`L2031-L2038`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2031-L2038), [`L2104-L2106`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L2104-L2106); [`DYNAMIC_BMC_REPORT.md#L47-L236`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/DYNAMIC_BMC_REPORT.md#L47-L236).
- **Defect**:
  1. **Illusory `emerges_strictly_at_step_k`**: Minimal-depth emergence checks only that the category bit was `False` at `0..k-1` and `True` at `k`, NOT that steps `1..k-1` are causally necessary. Combined with blocking only `(e[1].act, ..., e[k].act)`, Z3 fills `max_per_bucket=10` at `k=4, 5, 6` by inserting inert filler actions (`RENEW_PASSPORT`, `SYNC_EU_DATABASES`, `ENTER(GR-ATHOS)`, `REVOKE(DE-BUSINGEN)`, `EXIT(NL-OCT)`).
  2. **Quantitative Reducibility Proof**: Replaying every non-lawful trace in `round8_harness.py` with single-step deletions reveals:
     - `k=2`: **`7 / 15` (`46.7%`)** reducible
     - `k=3`: **`17 / 26` (`65.4%`)** reducible
     - `k=4`: **`25 / 30` (`83.3%`)** reducible
     - `k=5`: **`30 / 30` (`100.0%`)** reducible
     - `k=6`: **`30 / 30` (`100.0%`)** reducible
     - **Total (`k=2..6`)**: **`109 / 135` (`80.7%`)** non-lawful traces are strictly reducible!
  3. **Concrete Highlighted Padding (`DYNAMIC_BMC_REPORT.md`)**:
     - `BMC_K4_LEGAL__02` (`ENTER(LT)->APPLY_RENEWAL(LT)->RENEW_PASSPORT(LT)->ENTER(EE, gainful=True)`): Steps 2–3 do not affect step 4; `LEGAL_CONFLICT` is triggered solely by `gainful=True` (`art6_3_clash`), which already occurs at `k=1` (`BMC_K1_LEGAL__01`).
     - `BMC_K5_SYSTEM_02`: `E[1] ENTER(GR-ATHOS)` (refused, stays at `THIRD-BILAT`) and `E[3] RENEW_PASSPORT(FI)` are pure padding around `BMC_K3_SYSTEM_01`.
     - `BMC_K6_LEGAL__01`: `E[6] CARRIER_PRE_BOARD_CHECK(ES)` fails solely due to `E[4] APPLY_RENEWAL(IE)` (`provisional_mode=0`), completely independent of `E[3] SIS(ES-LLIVIA)` and `E[5] APPEAL(SE)`.
     - `BMC_K6_ADMIN__01`: `MC -> FR-OR -> NL-OCT -> THIRD-BILAT -> WAIT(59d) -> REVOKE(MC)` pads `BMC_K2_ADMIN__10` with 4 tourism hops.
  4. **Circular Replay**: `step_python` (`L456-1028`) is a 1-to-1 duplicate of `_z3_step_constraints` (`L1337-1881`) in the same module, so `100.0%` (`961/961`) agreement proves only translation consistency while faithfully reproducing every legal bug above.

---

### `ATK-27` [HIGH] — Dead Multi-Timelines, Missing `t_cutover`, `t_issue` Overwrite, and Non-Rolling 90/180 + CISA Art. 21 Clocks
- **Locations**: [`dynamic_bmc_engine.py#L105-L112`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L105-L112), [`L371-L453`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L371-L453), [`L778`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L778), [`L834-L835`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L834-L835), [`L1264-L1334`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1264-L1334); [`GOVERNANCE/PROJECT_CHARTER.md#L79`](file:///home/coder/workspace/shengen/GOVERNANCE/PROJECT_CHARTER.md#L79).
- **Defects**:
  1. **6 of 8 Timestamps Are Dead Write-Only Fields**: Static scan (`L371-1904`) confirms `0` rule reads for `t_application` (4 writes), `t_decision` (8 writes), `t_service` (4 writes), `t_sync_visible` (2 writes), `t_pre_board_check` (2 writes), and `t_execution` (7 writes). Z3 freely produces non-monotonic inversions (`ATK27_non_monotonic_timestamps_... -> SAT`: `t_service=0 < t_decision=5`, `t_execution=5 < t_issue=10`).
  2. **`t_cutover` Omitted**: Charter v2.1.0 §7(4) explicitly mandates `t_cutover` (Reg (EU) 2025/1534 progressive EES cutover), which is completely absent from `StateSnapshot` and `dynamic_bmc_manifest.json`.
  3. **`t_issue` Overwrite Bug**: `APPLY_RENEWAL_OR_PERMIT` (`L778`/`L1618`) overwrites `t_issue = s.clock`, resetting the 90-day `single_permit_2024_1233_unemployment_clash` clock at `clock=310` (`ATK27_APPLY_RENEWAL_overwrites_t_issue_... -> SAT`).
  4. **Non-Rolling 90/180 Clock**: `actual_schengen_days` and `ees_recorded_days` are strictly cumulative lifetime counters that never age out over a 180-day window (`ATK27_actual_schengen_days_never_rolls_off_... -> SAT`: `clock=180`, 100d outside Schengen, `actual_schengen_days=80` unchanged). Worse, short-stay travelers who exit Schengen to `THIRD-BILAT` are blocked from `WAIT_STAY` outside Schengen altogether (`ATK27_short_stay_traveler_cannot_WAIT_STAY_outside_Schengen_... -> UNSAT`).
  5. **CISA Art. 21(1) Unlimited-Stay Bug for Foreign Uniform RPs**: `_has_lawful_stay_for_wait_python` (`L443`) and `_z3_has_lawful_stay_for_wait` (`L1329`) grant unlimited stay in *all* Schengen states whenever `rp_is_uniform_art39 == True`, allowing an `MC` RP holder to stay `103d` in `DK` (`BMC_K4_LAWFUL_05`) and `110d` in `CH` (`BMC_K6_LAWFUL_04`; Z3 `ATK27_MC_RP_holder_stays_110d_in_CH_violating_CISA_Art21_90d_limit -> SAT`) instead of enforcing the 90/180 cap outside `rp_ms`. (Note: `WAIT_STAY` at Day 90->94 during `APPLY_RENEWAL` *does* distinguish domestic pending stay from EES overstay, e.g. `BMC_K4_SYSTEM_02`, though `APPLY_RENEWAL` improperly grants unlimited provisional stay without prior RP.)

---

### `ATK-28` [HIGH] — 4-Way Outcome Misclassifications, Tautological Carrier/Dir 2004/38 Rules, and EES Art. 2(3)(a) Error
- **Locations**: [`dynamic_bmc_engine.py#L551-L557`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L551-L557), [`L654-L682`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L654-L682), [`L946-L957`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L946-L957), [`L1030-L1046`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1030-L1046).
- **Specific Misclassifications**:
  1. **Lawful Statutory Refusals Labeled `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`**:
     - `art6_3_clash` (`L659`): Refusing visa-free entry to an `ANNEX_II_VISA_EXEMPT` national intending gainful employment in an MS exercising Reg (EU) 2018/1806 Art. 6(3) (`12` traces incl. `BMC_K1_LEGAL__01`, `BMC_K4_LEGAL__01..04`) is **lawful statutory enforcement**, NOT an `UNLAWFUL_ADMIN_ACT`.
     - `local_rp_exclave_block` (`L662`): Refusing entry into `LI` or `MC` to holders of non-Schengen domestic RPs (`NL-OCT` in `BMC_K4_LEGAL__07`, `IE` in `BMC_K6_LEGAL__02/10`) is **lawful SBC Art. 6(1)(b) enforcement**, NOT a `LEGAL_CONFLICT`. (`visa_exhausted` at `L661` is similarly misclassified.)
  2. **Tautological Dir 2004/38 & Carrier Rules**: `CARRIER_PRE_BOARD_CHECK` (`L946-L957`) unconditionally blocks 100% of `DIR_2004_38_FAMILY_TCN` (`blk_dir2004`, `3` traces incl. `BMC_K1_LEGAL__02`) and `TURKISH_SERVICE_PROVIDER` (`blk_soy`), while omitting Dir 2004/38 Art. 3(1) mobile-EU-citizen/accompanying preconditions (*McCarthy* C-434/09) and Art. 27 proportionality (*Commission v Spain* C-503/03) already established in `MODEL/approved/v1.0` (`DSP-019`, `DSP-023`).
  3. **Non-Schengen Permit Revocation Labeled `LAWFUL_NORMAL_TRAJECTORY`**: Revoking a residence permit in `NL-OCT`, `FR-OR`, or `ES-CM` sets zero friction/conflict flags (`5` traces: `BMC_K3_LAWFUL_02`, `06`, `BMC_K5_LAWFUL_01..03`).
  4. **EES Art. 2(3)(a) Enrollment Bug**: `logs_ees` (`L677-L682`/`L1519-L1524`) omits `not s.rp_is_uniform_art39`, falsely enrolling uniform Art. 39 RP holders into EES on Schengen re-entry (`BMC_K4_SYSTEM_05`, `BMC_K6_LAWFUL_05`; Z3 `ATK28_Art39_RP_holder_falsely_enrolled_in_EES_on_Schengen_entry -> SAT`).

---

### `ATK-29` [MEDIUM] — Manifest Hygiene Disclosure Gaps & Hardcoded Repo Path
- **Locations**: [`dynamic_bmc_manifest.json#L150-L163`](file:///home/coder/workspace/shengen/EXPERIMENTS/dynamic_bmc/dynamic_bmc_manifest.json#L150-L163), [`dynamic_bmc_engine.py#L1909-L1964`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/dynamic_bmc_engine.py#L1909-L1964), [`run_dynamic_bmc.py#L24`](file:///home/coder/workspace/shengen/MODEL/exploratory/dynamic_bmc/run_dynamic_bmc.py#L24).
- **Defects**:
  1. `anti_padding_hygiene` in `dynamic_bmc_manifest.json` omits the active constraint `Implies(events[-1].act == 9, states[-1].carrier_blocked)` (`L1938-L1943`), and its `"No 3 consecutive internal-Schengen ENTER_JURISDICTION hops"` conflicts with docstring `"No two consecutive..."` (`L1914`) and actual implementation (`s[t-2]` in Schengen + 3 `ENTER` hops, `L1944-L1963`).
  2. `run_dynamic_bmc.py:24` hardcodes `REPO_ROOT = Path("/home/coder/workspace/shengen")`.
  3. **Positive Verification**: Manifest counts (`192 SAT + 7 UNSAT + 0 UNKNOWN = 199`) match per-depth tables exactly; `EXHAUSTED_UNSAT` at `k=1` `SYSTEM_DATA_ERROR` holds even with hygiene disabled (`ATK29_k1_SYSTEM_DATA_ERROR_without_hygiene_check -> UNSAT`); and `MODEL/approved/v1.0` & `v1.1` remain `7/7 OK` with zero exploratory leakage.

---

## 3. Authenticity Audit of Exported Traces (`k = 1..6`, 192 Traces)

### 3.1 Summary by Depth & Category

| Depth `k` | `LAWFUL_NORMAL` (Auth / Art) | `ADMIN_FRICTION` (Auth / Art) | `SYSTEM_DATA_ERROR` (Auth / Art) | `LEGAL_CONFLICT` (Auth / Art) | Total Non-Lawful Authentic |
|---|---:|---:|---:|---:|---:|
| `k=1` | 5 / 2 | 1* / 1 | 0 / 0 (`UNSAT`) | 0 / 2 | **1\* / 3** |
| `k=2` | 8 / 2 | 2* / 8 | 0 / 1 | 0 / 4 | **2\* / 13** |
| `k=3` | 6 / 4 | 0 / 10 | 4* / 2 | 1* / 9 | **5\* / 21** |
| `k=4` | 6 / 4 | 0 / 10 | 1* / 9 | 0 / 10 | **1\* / 29** |
| `k=5` | 3 / 7 | 0 / 10 | 0 / 10 | 0 / 10 | **0 / 30** |
| `k=6` | 2 / 8 | 0 / 10 | 0 / 10 | 0 / 10 | **0 / 30** |
| **Total** | **30 / 27** | **3\* / 49** | **5\* / 32** | **1\* / 45** | **9\* / 126** |

*\*Note: Even the 9 surviving non-lawful traces carry minor abstraction caveats (e.g., `S[0]=THIRD-BILAT`, direct `MC->DK-GL` exit, or `APPLY_RENEWAL` without prior RP), as detailed below.*

### 3.2 Complete Verdict on Highlighted `k=4, 5, 6` Traces (`DYNAMIC_BMC_REPORT.md`) and Surviving Authentic Traces

1. **Legally Authentic `LAWFUL_NORMAL_TRAJECTORY` Traces (30/57)**:
   - `k=1`: `BMC_K1_LAWFUL_01`, `02`, `03`, `04`, `06` (`05`, `07` abuse `THIRD-BILAT`).
   - `k=2`: `BMC_K2_LAWFUL_01`, `04`, `05`, `06`, `07`, `08`, `09`, `10` (`02`, `03` teleport Pact to `DE-BUSINGEN`).
   - `k=3`: `BMC_K3_LAWFUL_01`, `03`, `04`, `05`, `07`, `08` (`02`, `06` non-Schengen RP revoke as lawful; `09`, `10` Pact teleport).
   - `k=4`: `BMC_K4_LAWFUL_02`, `03`, `06`, `07`, `08`, `09` (`01` `THIRD-BILAT`; `04` remote RP; `05` 103d in `DK` violates CISA Art. 21; `10` `THIRD-BILAT`). *(Note: `02`, `03`, `06`–`09` also rely on `rp_is_uniform_art39` or `APPLY_RENEWAL(MC)` in `DK`, with `06`–`09` staying `<=59d` in `DK` within 90d.)*
   - `k=5`: `BMC_K5_LAWFUL_04`, `05`, `07` (`01`–`03` Pact teleport + non-Schengen revoke; `06`, `09` non-competent sync; `08`, `10` `THIRD-BILAT`).
   - `k=6`: `BMC_K6_LAWFUL_04` (caveat: 110d in `CH` violates CISA Art. 21 (`ATK-27`)), `06` (`CH -> SM -> NO-SJ -> MC` skip via `SM`). All remaining 8 (`01`–`03`, `05`, `07`–`10`) are artifacts (`THIRD-BILAT` / false EES on `MC` RP).

2. **Legally Authentic / Semi-Authentic Non-Lawful Mechanisms (9/135, ALL at `k=1..4`)**:
   - `BMC_K1_ADMIN__01` (`MC -> EXIT(DK-GL)`): Manual EES exit friction at Greenland (caveat: direct `MC->DK-GL`).
   - `BMC_K2_ADMIN__04` (`ENTER(CH) -> RENEW_PASSPORT(CH)`): **Cleanest authentic friction trace** — CIR/MID yellow-link on transliteration drift after EES enrollment.
   - `BMC_K2_ADMIN__07` (`ENTER(MC) -> EXIT(DK-GL)`): Same Greenland manual EES exit friction.
   - `BMC_K3_SYSTEM_01` (`ENTER(AT) -> GRANT_CISA20_2(AT) -> WAIT(AT, 91d)`): Genuine CISA Art. 20(2) vs EES Art. 60(2) false overstay mechanism (caveat: lacks bilateral nationality filter & uses +180d cap).
   - `BMC_K3_SYSTEM_02` (`ENTER(AT) -> APPLY_RENEWAL(AT) -> WAIT(AT, 97d)`): Genuine pending-application vs EES >90d tension (caveat: `DIR_2004_38_FAMILY_TCN` cardholders are EES-exempt under Art. 2(3) and `APPLY_RENEWAL` shouldn't extend initial entry indefinitely).
   - `BMC_K3_SYSTEM_05` (`UK-GI -> ENTER(ES) -> GRANT_RP(ES, 5d) -> WAIT(ES, 86d)`): **Authentic EES Art. 35(6) missed-sync -> day 91 false overstay mechanism** (caveat: UK-GI card post-Brexit EES scope).
   - `BMC_K3_SYSTEM_06` (`UK-GI -> ENTER(ES) -> EXIT(DK-GL) -> WAIT(DK-GL, 91d)`): Authentic unrecorded EES exit to Greenland -> false EES overstay at day 91.
   - `BMC_K3_LEGAL__09` (`MC -> ENTER(HU) -> APPLY_RENEWAL(HU) -> EXIT(FR-OR)`): Models real HU ITJI (*Btátv. 20. § (5)*) exit-surrender trap (caveat: initial day-0 application in HU + direct `HU->FR-OR`).
   - `BMC_K4_SYSTEM_02` (`ENTER(DK) -> WAIT(DK, 90d) -> APPLY_RENEWAL(DK) -> GRANT_RP(DK, 4d)`): **Sole surviving `k=4` trace** — day 90->94 EES overstay flag while `APPLY_RENEWAL` pending before RP grant (caveat: `APPLY_RENEWAL` on initial short-stay C visa).

3. **Status of ALL 18 Highlighted `k=4, 5, 6` Traces in `DYNAMIC_BMC_REPORT.md` (`0/18` Cleanly Authentic; `1/18` Semi-Authentic)**:
   - `BMC_K4_LEGAL__01`: **ARTIFACT** — Extraterritorial/ungrounded day-0 SIS alert (`LT`) + padded reducible `art6_3_clash` (`ATK-23`, `ATK-26`, `ATK-28`).
   - `BMC_K4_LEGAL__02`: **ARTIFACT** — Purely padded `k=1` Reg 2018/1806 Art. 6(3) lawful refusal misclassified as `LEGAL_CONFLICT` (`ATK-26`, `ATK-28`).
   - `BMC_K4_SYSTEM_01`: **ARTIFACT** — Extraterritorial `NL` SIS alert while traveler is lawfully in `DK` (`ATK-23`).
   - `BMC_K4_SYSTEM_02`: **SEMI-AUTHENTIC** — Valid mechanism (`ATK-27` caveat on initial C-visa `APPLY_RENEWAL`).
   - `BMC_K4_ADMIN__01`: **ARTIFACT** — Reducible 2-step padding (`EXIT(NL-OCT)` filler) around `BMC_K2_ADMIN__10` (`ATK-26`).
   - `BMC_K4_ADMIN__02`: **ARTIFACT** — Reducible padding + `THIRD-BILAT` exit + direct `GR-ATHOS` entry (`ATK-24`, `ATK-25`, `ATK-26`).
   - `BMC_K5_LEGAL__01`, `02`: **ARTIFACTS** — 100% reducible (`k=3` `sis_dir2004`) + grants RP in `MC` while `SIS(MC)` is active + direct external entry to `GR-ATHOS` + tautological Dir 2004/38 (`ATK-25`, `ATK-26`, `ATK-28`).
   - `BMC_K5_SYSTEM_01`: **ARTIFACT** — Reducible (`E[1] CARRIER` & `E[3] RENEW_PASSPORT` inert fillers around `BMC_K3_SYSTEM_01`, `ATK-26`).
   - `BMC_K5_SYSTEM_02`: **ARTIFACT** — Reducible (`E[1] ENTER(GR-ATHOS)` refused + `E[3] RENEW_PASSPORT` inert fillers, `ATK-26`).
   - `BMC_K5_ADMIN__01`: **ARTIFACT** — Reducible + remote `FI` RP grant while traveler is in `SM` + `FI->SM` teleport (`ATK-25`, `ATK-26`).
   - `BMC_K5_ADMIN__02`: **ARTIFACT** — Reducible (`APPLY_RENEWAL` + `WAIT(31d)` inert before `BMC_K2_ADMIN__10`, `ATK-26`).
   - `BMC_K6_LEGAL__01`: **ARTIFACT** — Triple chimera: extraterritorial `SIS(ES-LLIVIA)` (`ATK-23`), uncompetent `APPEAL(SE)` (`ATK-22`), and `E[6]` fails solely on `E[4] APPLY_RENEWAL(IE)` (`ATK-26`).
   - `BMC_K6_LEGAL__02`: **ARTIFACT** — Reducible + misclassified lawful refusal (`IE` domestic RP cannot enter `MC`, `ATK-26`, `ATK-28`).
   - `BMC_K6_SYSTEM_01`, `02`: **ARTIFACTS** — Reducible + extraterritorial `SIS(BG)` + `THIRD-BILAT` exit + direct `GR-ATHOS` entry (`ATK-23`, `ATK-24`, `ATK-25`, `ATK-26`).
   - `BMC_K6_ADMIN__01`, `02`: **ARTIFACTS** — Reducible 4-step filler tourism (`MC->FR-OR->NL-OCT->THIRD-BILAT->WAIT`) around `BMC_K2_ADMIN__10` (`ATK-24`, `ATK-26`).
