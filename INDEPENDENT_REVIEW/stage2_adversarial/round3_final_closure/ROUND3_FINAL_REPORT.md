# Stage 2 Round 3 Final Closure & Probe 5 Adversarial Report (Agent 05B)

- **Reviewer**: Agent 05B (Independent Red Team — Stage 2, Round 3 Final Closure & Wave-2 Probe 5 Attack)
- **Target Remediation**: Commit `131305e` (`feat(04-exploratory): fix DSP-009/015/017 residuals, upgrade 9 timestamps & add Probe 5 Carrier Liability (14/14 pass)`), verified at `HEAD = b7a8258`
- **Epistemic & Write-Boundary Isolation**:
  - Zero files modified in `MODEL/`, `EXPERIMENTS/`, `LEGAL/`, `GOVERNANCE/`, or Round-1/Round-2 files under `INDEPENDENT_REVIEW/stage2_adversarial/`.
  - `MODEL/approved/` remains empty (`.gitkeep` only); `rg -n "HYPOTHETICAL_PENDING_REVIEW|HYP_"` across `MODEL/approved/`, `LEGAL/`, and `GOVERNANCE/CLAIM_LEDGER.csv` returns zero hits (`leakage_hits: []`).
  - Round-1 (`INDEPENDENT_REVIEW/stage2_adversarial/SHA256SUMS.txt`) and Round-2 (`round2_reverification/SHA256SUMS.txt`) checksums all verify `OK`.
- **Primary Executable Reproduction Commands**:
  ```bash
  python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round3_final_closure/round3_harness.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/verify_atk_remediation.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/run_exploratory.py \
    --manifest-path /home/coder/.gemini/antigravity-cli/brain/9777ba88-f050-42be-9dd4-a1f1e782bf8d/scratch/repro_manifest.json \
    --questions-path /home/coder/.gemini/antigravity-cli/brain/9777ba88-f050-42be-9dd4-a1f1e782bf8d/scratch/repro_questions.md
  ```
  *(Executed from external `cwd=/home/coder/workspace`; `repro_questions.md` diffs `0` lines against `EXPERIMENTS/counterexamples/exploratory_wave1_questions_for_legal_team.md`, and `repro_manifest.json` reproduces identical `aggregate_counts`.)*

---

## 1. Residual Dispute Closure Verdicts (`DSP-009`, `DSP-015`, `DSP-017`)

**Summary**: **2 / 3 `VERIFIED_FIXED_CLOSE`** (`DSP-009`, `DSP-017`), **1 / 3 `PARTIAL_REMAINS_OPEN`** (`DSP-015`). Four new Wave-2 adversarial findings (`ATK-11`..`ATK-14`) are logged in §3 for mandatory `DISPUTE_REGISTER.md` tracking.

| Dispute ID | Attack ID | Severity | Round 3 Verdict | Executive Basis |
|---|---|---|---|---|
| `DSP-009` | `ATK-01` | HIGH | **`VERIFIED_FIXED_CLOSE`** | `EventTimestamps.validate_causal_ordering()` (`MODEL/exploratory/core_kernel.py:107-128`) and `validate_lawful_timestamps()` (`core_kernel.py:130-154`) now enforce `t_execution >= t_decision` (`lines 121, 136`), rejecting the Round-2 `Apply(t_decision=100, t_execution=10)` witness with `ok=False, p1_precondition_soundness=True` (`"Causal timestamp inversion: t_execution (10) < t_decision (100)"`). Negative optional timestamps (`t_application`, `t_pre_boarding_check`, `t_cutover`), `t_application > t_decision`, and `t_pre_boarding_check > t_execution` are also rejected (`lines 102-105, 124-127`). *(New Wave-2 optional-timestamp split-clock and dead-field defects are filed separately as `ATK-13`.)* |
| `DSP-015` | `ATK-07` | HIGH | **`PARTIAL_REMAINS_OPEN`** | **Fixed**: `_has_sbc_art6_5a_transit_permit` + `_step_enter` (`MODEL/exploratory/schengen_oracle.py:533-551, 946-968, 1024-1033, 1051`) now admit an SBC Art. 6(5)(a) transit traveler (`ADMITTED_TRANSIT_SBC_ART6_5_A`, EES-exempt) **without** pre-seeding `CountryEntitlement(MS_C)`, while still blocking when `MS_C` is in `national_alert_countries` (`REFUSED_BORDER_CHECK`), and Probe 2 maintains 100% Z3-Oracle agreement across the 5-point `t in {5, 9, 10, 11, 12}` sweep. **Remains Open (`ATK-14`)**: Reg 2018/1861 Art. 28 prior SIRENE blocking (`schengen_oracle.py:240, 1288-1363`) is gated behind an opt-in default `art28_prior_consultation_required: bool = False`, so default `ALERT` calls against a valid `RES_A` holder **still unilaterally activate** `SISAlert24(active=True)` with `SireneConsultation(status="PENDING")`; furthermore, resolving a blocked alert using the same `target_id` appends duplicate `SISAlert24`/`AdminDecision` entries and breaks `APPEAL`/`WITHDRAW_ALERT` (`lines 823, 834`). |
| `DSP-017` | `ATK-09` | CRITICAL | **`VERIFIED_FIXED_CLOSE`** | Probe 4 `encode_p5` (`MODEL/exploratory/z3_exploratory_probes.py:1350-1538`) now models `init_ees_open` and `init_ees_calc_days`, discovering **all 3** non-commuting pairs: `(Revoke, Synchronize)`, `(Revoke, ChangeResidenceStatus)`, and `(Synchronize, Delete)` (`pair_matrix_scan`: 3 `SAT`, 3 `UNSAT`, 0 `UNKNOWN`). `_pin_to_oracle_init` (`lines 1545-1562`) enforces 1-to-1 initial-state alignment between `minimized_witness` and `_build_reachable_probe4_state` (`lines 1155-1252`), and `additional_pair_verifications` (`lines 1661-1679`) confirms all 3 pairs in `SchengenOracle` (including `calc_days: 11` vs `1` on `(Synchronize, Delete)`). An exhaustive 12-ordered-pair Oracle scan across 4 reachable initial states confirms **zero missed 4th non-commuting pairs** in the 4-action subset. |

---

## 2. Non-Regression Spot Check on the 7 Already-Closed Disputes

All 7 previously closed disputes pass live execution in `round3_harness.py::non_regression_7_closed()` with zero regressions:

| Dispute ID | Attack ID | Round 3 Status | Verified Check Summary |
|---|---|---|---|
| `DSP-010` | `ATK-02` | `NON_REGRESSION_VERIFIED` | Future passport (`clock=50 < valid_from=100`) rejected; pre-visibility ETIAS (`clock=120 < visible_at=130`) refused (`REFUSED_BORDER_CHECK`); `clock=130 == visible_at` admits (`ADMITTED`). |
| `DSP-011` | `ATK-03` | `NON_REGRESSION_VERIFIED` | `compute_rolling_180_days` returns `96` on `[0..59] + [65..100]` at `100`, `90` on same-day merge `[0..59] + [59..89]` at `89`, and `40` on slide-off `[0..59] + [200..235]` at `235`. |
| `DSP-012` | `ATK-04` | `NON_REGRESSION_VERIFIED` | `TCN_RESIDENT -> TCN_SHORT_STAY` without residence permit removes `StayBasis.NATIONAL_RESIDENCE` and clears `ees_exempt=False`, `etias_exempt=False`, `intra_schengen_move=False`. *(Round-2 `OBS-01` edge case for `eu_citizen=True`/`has_permit=True` remains non-blocking at `schengen_oracle.py:1629`.)* |
| `DSP-013` | `ATK-05` | `NON_REGRESSION_VERIFIED` | Probe 1 `primary=SAT`, `art35_6_erasure_lag_days <= 7`, and `SchengenOracle` rejects `lag=8` (`t_db_visible=9, t_decision=1`) under `LAWFUL_STATUTORY_ACT`. |
| `DSP-014` | `ATK-06` | `NON_REGRESSION_VERIFIED` | Probe 2 `primary=SAT`, all 3 controls pass, and 5-point `t_approach` sweep agrees 100% with `t_service=10` suspension boundary. |
| `DSP-016` | `ATK-08` | `NON_REGRESSION_VERIFIED` | Probe 3 `primary=SAT` and `CORRECT("MID")` resolves `YELLOW -> WHITE` (Reg 2019/817 Art. 33). *(Round-2 `OBS-03` global `MID` rewrite remains non-blocking at `schengen_oracle.py:1436-1438`.)* |
| `DSP-018` | `ATK-10` | `NON_REGRESSION_VERIFIED` | `EXPERIMENTS/discovery/exploratory_wave1_manifest.json` reconciles exactly: `probe_count=5`, `total_distinct_queries=28`, `total_solver_calls=33`, `primary_sat=5`, `control_sat=1`, `optimize_passes=5`, `total_sat=9`, `total_unsat=19`, `total_unknown=0`, `all_differential_oracle_checks_passed=True`. |

---

## 3. New Wave-2 Adversarial Attacks (`ATK-11`..`ATK-14`) on Action #19 `PRE_BOARD_CHECK`, Probe 5, 9 Timestamps & Art. 28

### `ATK-11` (HIGH — Legal-Assumption & Circularity Defect): Probe 5 Hardcodes Dir 2004/38 Entitlement & Omits Art. 3(1) / Art. 27 Conditions
- **Locations**:
  - `MODEL/exploratory/z3_exploratory_probes.py:1878, 2034-2045` (`run_probe_5`)
  - `MODEL/exploratory/run_exploratory.py:174-184` (`_verify_probe_against_oracle`)
  - `MODEL/exploratory/schengen_oracle.py:951-968, 975-991, 1640-1700` (`_step_enter`, `_step_pre_board_check`)
- **Mechanism**:
  1. Z3 Probe 5 defines `substantive_eu_right = z3.And(v["has_valid_passport"], v["has_eu_family_card"])` (`line 1878`) without modeling an EU citizen sponsor, free-movement exercise (`mobile` EU citizen vs static citizen, *McCarthy* C-434/09), or the **accompanying-or-joining** condition of **Dir 2004/38 Art. 3(1)** (underlying *Ryanair* C-754/18).
  2. Oracle Probe 5 manually hardcodes `CountryEntitlement(MS_A, EntryRight.OVERRIDDEN_EU_FREE_MOVEMENT, (StayBasis.EU_FREE_MOVEMENT_DERIVED,))` in `init_state` (`lines 2034-2045`), `_step_pre_board_check` never derives or checks `entitlements`, and `run_exploratory.py:178-184` reads back that untouched initial value as `substantive_entry_right`.
  3. Furthermore, `_step_enter:975` unconditionally refuses an Art. 10/20 cardholder (`REFUSED_SIS_ART24`) whenever an SIS Art. 24 alert is active, omitting Dir 2004/38 Art. 27 personal-conduct / public-security proportionality (*Commission v Spain* C-503/03).
- **Observed Witnesses (`round3_harness.py`)**:
  - Removing pre-seeded `CountryEntitlement(MS_A)` causes Oracle to report `entitlements.get(MS_A) == None` (`substantive_entry_right = "NONE"`), breaking Z3 agreement (`without_preseeded_entitlement_oracle_reports_NONE: true`).
  - Keeping `init_state.entitlements` while replacing `EFC_IE_1` with an **expired** card (`valid_until=0`, `EXPIRED`) still reports `OVERRIDDEN_EU_FREE_MOVEMENT` (`expired_card_still_reports_OVERRIDDEN_EU_FREE_MOVEMENT: true`).
  - Triggering `ALERT(MS_B, "SIS_EFC")` then `ENTER(MS_A)` with valid `EFC_IE_1` yields `REFUSED_SIS_ART24` without Art. 27 assessment (`sis_alert_refuses_art10_cardholder_without_art27_check: true`).

### `ATK-12` (MEDIUM — Z3-vs-Oracle Semantic Mismatches & Tautological *Touring Tours* Control in Probe 5)
- **Locations**:
  - `MODEL/exploratory/z3_exploratory_probes.py:1839, 1863-1893, 1962-1968`
  - `MODEL/exploratory/schengen_oracle.py:878-888, 1649-1677`
- **Mechanism & Observed Witnesses**:
  1. **Passport-link, bio-profile, and LTV territorial-scope blind spot (`schengen_oracle.py:1649-1669`)**: Unlike `_etias_valid_for_active_passport` (`lines 610-635`), `_step_pre_board_check` never verifies `linked_passport_id`, `bio_profile`, or `territorial_scope` on `EU_FAMILY_CARD_10_20`, `RESIDENCE_PERMIT_1030`, or `VISA_C_UNIFORM`. An `EU_FAMILY_CARD_10_20` linked to a `SUPERSEDED` passport (`PP_OLD`, `BIO_V1`) while the traveler holds `PP_NEW` (`BIO_V2`) still yields `CLEARED_BOARDING` (`mismatched_passport_bio_scope_card_clears_boarding: true`). *(Note: card expiry itself IS properly checked via `_is_doc_currently_valid` at `lines 1651, 1665`, yielding `DENIED_BOARDING_CARRIER_LIABILITY`, whereas Z3 globally excludes expired cards in `build_base` at `lines 1863-1864`.)*
  2. **Over-constrained Z3 Art. 39 mapping (`z3_exploratory_probes.py:1869-1872`)**: Z3 enforces `sbc_art39_notified == (card_issuing_ms == 2)`, ignoring un-notified `MS_A` documents and `eu_citizen` status.
  3. **Tautological *Touring Tours* C-412/17 Z3 control & narrow string match (`z3_exploratory_probes.py:1875-1893, 1962-1968`; `schengen_oracle.py:879-883`)**: In Z3 `build_base`, `Not(is_internal_schengen_coach)` is baked directly into `denied_boarding_carrier_liability` (`line 1890`) in addition to the `enforce_touring_tours` assertion (`line 1876`), making Control Query 2 tautologically `UNSAT` even without `enforce_touring_tours`. In Oracle `precondition`, only the exact string `"INTERNAL_SCHENGEN_COACH"` is rejected; `"INTERNAL_SCHENGEN_AIR"` passes `precondition` (`internal_schengen_air_accepted_by_precondition: true`).

### `ATK-13` (HIGH — Wave-2 Optional-Timestamp Split-Clock & Dead-Field Defects)
- **Locations**:
  - `MODEL/exploratory/core_kernel.py:107-154`
  - `MODEL/exploratory/schengen_oracle.py:886, 1120, 1643-1646, 1682`
- **Mechanism & Observed Witnesses**:
  1. **Precondition vs Step Clock Split**: `precondition` checks `_active_valid_passport(state, at_clock=ts.t_execution)` (`schengen_oracle.py:886`), whereas `_step_pre_board_check` checks `_active_valid_passport(tmp_state, at_clock=check_clock)` (`t_pre_boarding_check`, `lines 1643-1645`).
     - A passport valid at boarding (`t_pre_boarding_check=4`, `valid_until=5`) that expires before `t_execution=6` is **falsely rejected** by `precondition` (`split_clock_valid_at_tpbc_rejected_at_texec: true`).
     - Conversely, a passport not yet valid at `t_pre_boarding_check=2` (`valid_from=5`) but valid at `t_execution=6` **passes `precondition`** and then triggers `DENIED_BOARDING_CARRIER_LIABILITY` (`split_clock_valid_at_texec_denied_at_tpbc: true`).
  2. **Retroactive `t_pre_boarding_check < current_clock`**: `validate_lawful_timestamps(current_clock=50)` accepts `t_pre_boarding_check=1, t_execution=50`, recording `CarrierDataRecord(checked_at=1)` in the past (`retroactive_tpbc_lt_clock_accepted: true`, `retroactive_checked_at_recorded: 1`).
  3. **Unused `t_application` / `t_cutover`**: `_step_apply` (`schengen_oracle.py:1120`) writes `filed_at=ts.t_decision` ignoring `ts.t_application=2` (`apply_ignores_t_application_filed_at: 10`), and `t_cutover` has zero ordering constraints beyond `>= 0` and zero transition semantics anywhere in `MODEL/exploratory/`.

### `ATK-14` (MEDIUM — Reg 2018/1861 Art. 28 Default-False Opt-In & Same-ID Resolution Lockout; Blocks `DSP-015` Closure)
- **Locations**: `MODEL/exploratory/schengen_oracle.py:240, 823, 834, 1288-1363`
- **Mechanism & Observed Witnesses**:
  1. `SchengenAction.art28_prior_consultation_required` defaults to `False` (`line 240`). Calling `ALERT(MS_B, target_id="SIS_DEF")` with default flags on a valid `RES_A` holder sets `blocked_by_art28 = False`, activating `SISAlert24(active=True, pending_art28_consultation=False)` while appending `SireneConsultation(status="PENDING")` (`default_alert_unilaterally_active: true`, `default_alert_sirene_status: "PENDING"`, `default_alert_visible_active: true`).
  2. Resolving a blocked alert `SIS_PRE` with the same `target_id="SIS_PRE"` (`consultation_resolved=True`) appends a second `SISAlert24` and `AdminDecision("DEC_SIS_PRE")` (`same_id_resolution_duplicate_count: 2`, `same_id_resolution_actives: [false, true]`), causing `APPEAL("DEC_SIS_PRE")` and `WITHDRAW_ALERT("SIS_PRE")` to fail (`appeal_on_same_id_resolved_alert_ok: false`, `"Decision DEC_SIS_PRE not active for appeal"`).

---

## 4. Updated Per-Probe Dispositions (Probes 1–5)

| Probe ID | Round 2 Disposition | Round 3 Disposition | Rationale |
|---|---|---|---|
| `PROBE_1_EES_ART35_6_DAY91_OVERSTAY` | `SURVIVES_AS_EXPLORATORY_QUESTION` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | No regressions; `<= 7d` Art. 35(6) ceiling, `actual_overstay` control, and rolling 90/180 remain intact. |
| `PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL` | `CONDITIONALLY_SURVIVES` | **`CONDITIONALLY_SURVIVES`** *(pending `DSP-015` / `ATK-14`)* | Un-seeded `MS_C` Art. 6(5)(a) transit and 5-point `t_service` sweep now pass 100%, but Art. 28 SIRENE blocking remains opt-in (`art28_prior_consultation_required=False` default) and breaks same-ID `APPEAL`/`WITHDRAW_ALERT` (`ATK-14`). |
| `PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT` | `SURVIVES_AS_EXPLORATORY_QUESTION` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | No regressions; `WHITE` MID (Art. 33) and `HELD_PENDING_MID_VERIFICATION` vs `LOCKED_ETIAS_AND_MID_YELLOW` separation intact. |
| `PROBE_4_LEAN_P5_NON_COMMUTATIVITY` | `FAILS_EXHAUSTIVENESS_CLAIM` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** *(`DSP-017` CLOSED)* | `encode_p5` now models `ees_calc_days`, discovers all 3 non-commuting pairs (`(Revoke, Synchronize)`, `(Revoke, ChangeResidenceStatus)`, `(Synchronize, Delete)`), aligns 1-to-1 with `_build_reachable_probe4_state`, and matches an exhaustive 12-ordered-pair Oracle scan. |
| `PROBE_5_CARRIER_PREBOARD_RYANAIR_DENIAL` | *(New in Wave 2)* | **`CONDITIONALLY_SURVIVES_WITH_MODELING_CAVEATS`** *(`ATK-11`, `ATK-12`, `ATK-13`)* | Core legal phenomenon (carrier strict Art. 39 gate denying IE/CY Art. 10/20 cardholder boarding without SBC Art. 14 written refusal or EES refusal record) reproduces cleanly, **but** Dir 2004/38 entitlement is hardcoded rather than derived from Art. 3(1) mobile-EU-citizen / accompanying-or-joining facts (`ATK-11`), Z3-vs-Oracle semantics diverge on passport/card binding and tautological *Touring Tours* control (`ATK-12`), and `PRE_BOARD_CHECK` splits `t_execution` vs `t_pre_boarding_check` clocks (`ATK-13`). |
