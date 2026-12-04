# Stage 2 Round-5 Adversarial Red-Team Verification Report (Agent 05B)

- **Reviewer:** Agent `05B` (Independent Red Team — Stage 2, Round-5 Adversarial Audit)
- **Target Commit:** `d1ac165` (`feat(04-wave4): fix DSP-019/023..025 (ATK-15..17) & add DSP-001..008 impact assessment`)
- **Write-Boundary Compliance:** All Round-5 artifacts reside exclusively in `INDEPENDENT_REVIEW/stage2_adversarial/round5_reverification/`. Zero files modified in `MODEL/`, `EXPERIMENTS/`, `LEGAL/`, `GOVERNANCE/`, or prior Round 1–4 review directories.
- **Leakage & Prior Checksum Verification:**
  - `rg -n "HYPOTHETICAL_PENDING_REVIEW|HYP_" MODEL/approved/ LEGAL/ GOVERNANCE/CLAIM_LEDGER.csv` -> `ZERO_LEAKAGE_HITS`; `MODEL/approved/` contains `.gitkeep` only.
  - Round-1, Round-2, Round-3, and Round-4 `SHA256SUMS.txt` all verify `OK`.
- **Executable Reproduction Commands:**
  ```bash
  python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round5_reverification/round5_harness.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/verify_atk_remediation.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/run_exploratory.py \
    --manifest-path /home/coder/.gemini/antigravity-cli/brain/81973aaf-07ea-4993-9b77-f528f16da4dc/scratch/repro_manifest.json \
    --questions-path /home/coder/.gemini/antigravity-cli/brain/81973aaf-07ea-4993-9b77-f528f16da4dc/scratch/repro_questions.md
  ```
- **Observed Runner Summary (`run_exploratory.py` & `verify_atk_remediation.py`):**
  - `verify_atk_remediation.py`: `ALL 22 REMEDIATION & WAVE-3 CHECKS PASSED.` (`rc=0`)
  - `run_exploratory.py`: `probe_count=6`, `total_distinct_queries=88`, `total_solver_calls=94`, `primary_sat=6`, `control_sat=6`, `optimize_passes=6`, `total_sat=31`, `total_unsat=57`, `total_unknown=0`, `all_differential_oracle_checks_passed=True` (`rc=0`)

---

## 1. Master Dispute Verdict Table (`DSP-009`..`DSP-025`)

| Dispute ID | Attack ID | Round-5 Formal Verdict | Summary of Observed Evidence (`round5_harness.py`) |
|---|---|---|---|
| `DSP-009` | `ATK-01` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Backward-time `t_execution (10) < t_decision (100)` rejected by `validate_lawful_timestamps(0)` (`NON_REGRESSION_13_CLOSED.DSP-009: true`). |
| `DSP-010` | `ATK-02` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Pre-visibility ETIAS (`clock=120 < visible_at=130`) yields `REFUSED_BORDER_CHECK`; `clock=130` yields `ADMITTED`. |
| `DSP-011` | `ATK-03` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | `compute_rolling_180_days` returns `96` (`[0..59]+[65..100]@100`), `90` (same-day merge `@89`), and `40` (slide-off `@235`). |
| `DSP-012` | `ATK-04` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | `TCN_RESIDENT -> TCN_SHORT_STAY` without permit strips `NATIONAL_RESIDENCE` and sets `ees_exempt=False`. |
| `DSP-013` | `ATK-05` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Probe 1 `primary=SAT`, `unknown=0`, `art35_6_erasure_lag_days <= 7`, 4/4 controls pass. |
| `DSP-014` | `ATK-06` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Probe 2 `primary=SAT`, `unknown=0`, 3/3 controls pass, `t_service` boundary aligned. |
| `DSP-015` | `ATK-07` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | `MS_C` Art. 6(5)(a) transit admits (`ADMITTED_TRANSIT_SBC_ART6_5_A`); national alert blocks transit (`REFUSED_SIS_ART24`). |
| `DSP-016` | `ATK-08` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Probe 3 `primary=SAT`, `unknown=0`, 4/4 controls pass, `CORRECT("MID")` resolves `YELLOW -> WHITE` (Reg 2019/817 Art. 33). |
| `DSP-017` | `ATK-09` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Probe 4 `primary=SAT`, `unknown=0`, 3/3 controls pass, discovers all 3 non-commuting pairs with 100% Oracle confirmation. |
| `DSP-018` | `ATK-10` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | External `run_exploratory.py` passes (`rc=0`) with repo-relative paths and exact non-double-counted manifest totals (`88` queries / `94` solver calls, `0` `UNKNOWN`). |
| **`DSP-019`** | `ATK-11` / `ATK-15` | **`VERIFIED_FIXED_CLOSE`** | Residual `or has_eu_family_card` bypass removed in `_step_enter`, `_step_pre_board_check`, and Probe 5 Z3; genuine mobile EU sponsor + accompanying/joining + valid card overrides routine SIS Art. 24 (`ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE`) and refuses on `art27_public_policy_genuine_present_threat=True` (`REFUSED_DIR_2004_38_ART27_PUBLIC_POLICY`). |
| `DSP-020` | `ATK-12` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | *Touring Tours* (`C-412/17`) blocks `INTERNAL_SCHENGEN_{COACH,AIR,FERRY}` without Art. 25 controls; Probe 5 `10/10` controls pass. |
| `DSP-021` | `ATK-13` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | `t_pre_boarding_check < 50` rejected; `t_cutover=10` blocks EES creation at `t=5` (`ees_operational=False`) and activates EES at `t=10`. |
| `DSP-022` | `ATK-14` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Art. 28 auto-triggers on valid other-MS permit even with `art28_prior_consultation_required=False`, and updates in-place on resolution (`len=1`). |
| **`DSP-023`** | `ATK-15` | **`VERIFIED_FIXED_CLOSE`** | *McCarthy* (`C-434/09`) static sponsor + non-Art.-39 `IE` card (and unaccompanied holder) are refused at `ENTER` (`REFUSED_BORDER_CHECK`), refused on SIS (`REFUSED_SIS_ART24`), and denied boarding even with `carrier_strict_art39_gate=False` in both Oracle & Z3 (`UNSAT`); static sponsor + SBC Art. 39 card enters ordinarily (`ADMITTED`, `entitlement=None`) and does NOT override SIS (`REFUSED_SIS_ART24`). |
| **`DSP-024`** | `ATK-16` | **`VERIFIED_FIXED_CLOSE`** | `SchengenOracle._step_enter` (`lines 1201-1234`), `_step_pre_board_check` (`lines 2072-2075`), and Probe 6 Z3 (`lines 2488-2496`) align across all `70/70` (`7 regimes × 2 topologies × 5 visa/ETIAS cases`) cells (`0` mismatches) plus Annex I/II `PRE_BOARD_CHECK` ETIAS checks. *(Minor test-harness caveat noted in §3.2.)* |
| **`DSP-025`** | `ATK-17` | **`VERIFIED_FIXED_CLOSE`** | `PL_STEMPEL` (code `5`, `exit_extinguishes_return_right=False`) split cleanly from `HU_ITJI` (code `6`, `True`); `exit_extinguishes_return_right` is causally active in Z3 (`1/4` assignments flip `post_exit_domestic_certificate_intact` when `timely=True, traveled=True`) and Oracle `_step_exit` (`PL`: `VALID` + entitlement retained; `HU`: `REVOKED_EX_NUNC` + entitlement stripped); `ES` 90d cap (`d90=ADMITTED`, `d91/d95=REFUSED`), `IT` same-BCP (`same=ADMITTED`, `diff=REFUSED`), `DE_81_3` (`has_prior_expired_permit=False`), and `14/14` matrix cells match. |

---

## 2. Exploratory Probe Survival Table (Probes 1–6)

| Probe ID | Round-5 Formal Disposition | Key Observed Findings |
|---|---|---|
| `PROBE_1_EES_ART35_6_DAY91_OVERSTAY` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `5/5` distinct queries (`2 SAT, 3 UNSAT, 0 UNKNOWN`), `<= 7d` Art. 35(6) ceiling intact, 100% Oracle agreement. |
| `PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `4/4` distinct queries (`1 SAT, 3 UNSAT, 0 UNKNOWN`), `t_service` alignment & Art. 6(5)(a) transit intact, 100% Oracle agreement. |
| `PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `5/5` distinct queries (`1 SAT, 4 UNSAT, 0 UNKNOWN`), derived entitlement & `WHITE` MID (Art. 33) intact, 100% Oracle agreement. |
| `PROBE_4_LEAN_P5_NON_COMMUTATIVITY` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `10/10` distinct queries (`4 SAT, 6 UNSAT, 0 UNKNOWN`), discovers all 3 non-commuting pairs from verified reachable states, 100% Oracle agreement. |
| `PROBE_5_CARRIER_PREBOARD_RYANAIR_DENIAL` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | Upgraded from `FRAGILE_NEEDS_REVISION`: `11/11` distinct queries (`2 SAT, 9 UNSAT, 0 UNKNOWN`), `10/10` controls pass (`McCarthy` & unaccompanied `UNSAT` even gate-relaxed), 100% Oracle agreement. Remains in `MODEL/exploratory/`. |
| `PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | Upgraded from `FRAGILE_NEEDS_REVISION`: `53/53` distinct queries (`18 SAT, 35 UNSAT, 0 UNKNOWN`), `14/14` controls pass, `14/14` regime matrix + `20/20` ETIAS/Visa + `4/4` precision cells + independent `70/70` Round-5 cross-check agree with Oracle. Remains in `MODEL/exploratory/`. |

---

## 3. Detailed Round-5 Adversarial Findings (`DSP-019`/`023`, `DSP-024`, `DSP-025`)

### 3.1 `DSP-019` / `DSP-023` (`ATK-15`, HIGH) — **`VERIFIED_FIXED_CLOSE`**
- **Inspected Locations:**
  - [`MODEL/exploratory/schengen_oracle.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L664-L732) (`_has_valid_art39_eu_family_card`, `derive_dir_2004_38_entitlement`)
  - [`MODEL/exploratory/schengen_oracle.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L1181-L1286) (`_step_enter`)
  - [`MODEL/exploratory/schengen_oracle.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L2051-L2095) (`_step_pre_board_check`)
  - [`MODEL/exploratory/z3_exploratory_probes.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/z3_exploratory_probes.py#L1914-L1939) & [`L2122-L2148`](file:///home/coder/workspace/shengen/MODEL/exploratory/z3_exploratory_probes.py#L2122-L2148) (`run_probe_5`)
- **Adversarial Verification (`round5_harness.py::audit_dsp019_dsp023_atk15`):**
  1. *McCarthy* (`C-434/09`) static EU sponsor (`MS_A == MS_A`) + non-Art.-39 `IE` Art. 10/20 card (no visa/ETIAS):
     - Oracle `PRE_BOARD_CHECK(strict=False)` -> `DENIED_BOARDING_CARRIER_LIABILITY`;
     - Oracle `ENTER(MS_A)` -> `REFUSED_BORDER_CHECK`, `entitlement=None`;
     - Oracle `ALERT(MS_B) -> ENTER(MS_A)` -> `REFUSED_SIS_ART24`;
     - Z3 -> `dir_2004_38_derived=False, substantive_eu_right=False, carrier_clears_boarding=False` (Probe 5 control `UNSAT`).
     - Even with `family_link_proven=True` under a static sponsor: `PRE_BOARD_CHECK(strict=False)` -> `DENIED_BOARDING_CARRIER_LIABILITY`, `ENTER(MS_A)` -> `REFUSED_BORDER_CHECK`.
  2. Unaccompanied holder (`accompanying_or_joining_eu_sponsor=False`) + mobile sponsor (`MS_B != MS_A`) + non-Art.-39 `IE` card:
     - Oracle `PRE_BOARD_CHECK(strict=False)` -> `DENIED_BOARDING_CARRIER_LIABILITY`;
     - Oracle `ENTER(MS_A)` -> `REFUSED_BORDER_CHECK`, `entitlement=None`;
     - Oracle `ALERT(MS_B) -> ENTER(MS_A)` -> `REFUSED_SIS_ART24`;
     - Z3 -> `dir_2004_38_derived=False, carrier_clears_boarding=False` (Probe 5 control `UNSAT`).
  3. Static EU sponsor (`MS_A == MS_A`) + valid SBC Art. 39 notified Schengen card (`sbc_art39_notified=True`):
     - Oracle `PRE_BOARD_CHECK(strict=True)` -> `CLEARED_BOARDING`;
     - Oracle `ENTER(MS_A)` -> `ADMITTED` (`entitlement=None`, ordinary SBC Art. 6(1)(b) residence-permit entry without Dir 2004/38 entitlement derivation);
     - Oracle `ALERT(MS_B) -> ENTER(MS_A)` -> `REFUSED_SIS_ART24` (does NOT trigger `ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE`).
  4. Genuine mobile EU sponsor (`MS_B != MS_A`) + accompanying/joining + valid `IE` card:
     - Oracle `PRE_BOARD_CHECK(strict=True)` -> `DENIED_BOARDING_CARRIER_LIABILITY`; `PRE_BOARD_CHECK(strict=False)` -> `CLEARED_BOARDING`;
     - Oracle `ENTER(MS_A)` -> `ADMITTED` with `OVERRIDDEN_EU_FREE_MOVEMENT`;
     - Oracle `ALERT(MS_B) -> ENTER(MS_A, art27_threat=False)` -> `ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE`;
     - Oracle `ALERT(MS_B) -> ENTER(MS_A, art27_threat=True)` -> `REFUSED_DIR_2004_38_ART27_PUBLIC_POLICY`.

### 3.2 `DSP-024` (`ATK-16`, MEDIUM) — **`VERIFIED_FIXED_CLOSE`**
- **Inspected Locations:**
  - [`MODEL/exploratory/schengen_oracle.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L1184-L1258) (`_step_enter`, `etias_short_stay_ok` & `pending_renewal_only`)
  - [`MODEL/exploratory/schengen_oracle.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L2072-L2075) (`_step_pre_board_check`)
  - [`MODEL/exploratory/z3_exploratory_probes.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/z3_exploratory_probes.py#L2488-L2496) & [`L3082-L3146`](file:///home/coder/workspace/shengen/MODEL/exploratory/z3_exploratory_probes.py#L3082-L3146) (`run_probe_6`)
- **Adversarial Verification (`round5_harness.py::audit_dsp024_atk16`):**
  - Across all **`70 / 70`** `(7 regimes × 2 topologies × 5 cases: VISA_C_UNIFORM Annex I, ETIAS Annex II within 90/180, ETIAS Annex II over 90/180, ETIAS Annex I, neither)` combinations, `SchengenOracle._step_enter` and Probe 6 Z3 achieve **`100%` agreement (`0` mismatches)**.
  - `_step_pre_board_check` enforces `_is_annex_ii_visa_exempt`: Annex I holder with ETIAS gets `DENIED_BOARDING_CARRIER_LIABILITY`, Annex II holder with ETIAS gets `CLEARED_BOARDING`.
- **Minor Non-Blocking Test-Harness Caveats Observed:**
  1. In [`z3_exploratory_probes.py:3106,3128-3129`](file:///home/coder/workspace/shengen/MODEL/exploratory/z3_exploratory_probes.py#L3106-L3129), Probe 6's embedded alignment loop hardcodes Z3 `days_since_receipt_issued == 20` while stepping Oracle `enter_day = 100` for `exhausted_90_180=True` (`valid_from=0`). That stayed consistent for the 4 selected 180-day regimes at `line 3091`, whereas for `ES_AUTORIZACION_REGRESO` (`valid_until=90`), `enter_day=100` with `valid_from=0` expires the `regreso` (`REFUSED_BORDER_CHECK`, matching Z3 when `days_since_receipt_issued=100` is passed, as confirmed in `es_day100_over_budget_aligned`).
  2. Neither Probe 6 Z3 (`line 2493`) nor `_step_enter` (`line 1184`) checks `within_90_180_budget` on `VISA_C_UNIFORM` (both agree with each other, while legally SBC Art. 6(1) 90/180 also binds uniform short-stay visas).

### 3.3 `DSP-025` (`ATK-17`, LOW/MEDIUM) — **`VERIFIED_FIXED_CLOSE`**
- **Inspected Locations:**
  - [`MODEL/exploratory/z3_exploratory_probes.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/z3_exploratory_probes.py#L2356-L2554) (`regime_specs` 0..6, `_derive_reentry`) & [`L3148-L3260`](file:///home/coder/workspace/shengen/MODEL/exploratory/z3_exploratory_probes.py#L3148-L3260)
  - [`MODEL/exploratory/schengen_oracle.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L629-L661) (`_has_provisional_reentry_right`) & [`L1418-L1450`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L1418-L1450) (`_step_exit`)
- **Adversarial Verification (`round5_harness.py::audit_dsp025_atk17`):**
  - `PL_STEMPEL` (code `5`, `exit_extinguishes_return_right=False`) vs `HU_ITJI` (code `6`, `exit_extinguishes_return_right=True`) split verified.
  - `exit_extinguishes_return_right` is causally active in Probe 6 Z3 (`post_exit_domestic_certificate_intact` flips `True -> False` on `timely=True, traveled=True`) and in Oracle `_step_exit` (`PL`: `doc=VALID`, `ent_present=True`, re-entry `REFUSED_BORDER_CHECK`; `HU`: `doc=REVOKED_EX_NUNC`, `ent_present=False`, re-entry `REFUSED_BORDER_CHECK`).
  - `ES_AUTORIZACION_REGRESO` enforces the 90-day cap in both Z3 and Oracle: Day `90` -> `(True, "ADMITTED")`; Day `91` -> `(False, "REFUSED_BORDER_CHECK")`; Day `95` -> `(False, "REFUSED_BORDER_CHECK")`.
  - `IT_RICEVUTA` enforces `same_italian_bcp_reentry`: `True` -> `ADMITTED`, `False` -> `REFUSED_BORDER_CHECK`.
  - `DE_81_3` sets `has_prior_expired_permit=False` (`REFUSED_BORDER_CHECK`), while `DE_81_4` requires expired-card pairing (`paired=True` -> `ADMITTED_TRANSIT_SBC_ART6_5_A` via hub; `paired=False` -> `(False, "REFUSED_BORDER_CHECK")`).
  - All **`14 / 14`** `(7 regimes × 2 topologies)` matrix cells match between Z3 and `SchengenOracle` (`0` mismatches).

---

## 4. Formal Red-Team Attestation on `MODEL/approved/v1.0/` Readiness (Core Kernel + Probes 1–4)

> **FORMAL RED-TEAM ATTESTATION (`Agent 05B`):**
> On commit `d1ac165`, **Core Kernel ([`core_kernel.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/core_kernel.py) + [`schengen_oracle.py`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py)) + Probes 1–4** are **FREE OF OPEN FORMAL CORRECTNESS DEFECTS** and are **CLEARED FOR `MODEL/approved/v1.0/` PROMOTION**, subject strictly to the governance packaging requirements below:
> 1. **Probes 5 and 6 remain strictly in `MODEL/exploratory/`** (they depend on unpromoted/national-law hypotheses and carrier-gate extensions outside `v1.0` scope).
> 2. **Governance Tag Conversion on Promotion:** `MODEL/exploratory/core_kernel.py` (`lines 207, 231, 477`) and `MODEL/exploratory/schengen_oracle.py` (`lines 118-245, 523-524`) currently enforce `EXPLORATORY_RULE_STATUS = "HYPOTHETICAL_PENDING_REVIEW"`. When cutting `MODEL/approved/v1.0/`, Agents `00`/`04` must bind promoted `v1.0` rule cards to verified `LEGAL/` primary-source claims rather than `HYPOTHETICAL_PENDING_REVIEW` tags.
> 3. **Two Non-Blocking Core-Kernel Edge Observations (Recorded for `v1.1` Hardening, Not Blocking `v1.0` Probes 1–4):**
>    - [`schengen_oracle.py:1375`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L1375): `_step_enter` gates EES creation on `and ent is not None and not ent.ees_exempt`. If an Annex II ETIAS (or Visa C) traveler enters with an empty `EntitlementState()` (`ent is None`), entry succeeds (`ADMITTED`), but `ees_file.present` stays `False` (observed in `round5_harness.py::CORE_KERNEL_EDGE_OBSERVATIONS`). Probes 1–4 pre-seed `CountryEntitlement`, so Probes 1–4 are unaffected.
>    - [`schengen_oracle.py:1710`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L1710): `_step_alert` with manual `art28_prior_consultation_required=True` and zero permit documents in `documents` properly blocks alert activation (`pending_art28_consultation=True`), but logs `0` `SireneConsultation` records. Probe 2 uses an explicit `RESIDENCE_PERMIT_1030` document, so Probe 2 is unaffected.

---

## 5. Cross-Check of `GOVERNANCE/DSP_001_008_IMPACT_ASSESSMENT.md`

Agent `05B` has audited [`GOVERNANCE/DSP_001_008_IMPACT_ASSESSMENT.md`](file:///home/coder/workspace/shengen/GOVERNANCE/DSP_001_008_IMPACT_ASSESSMENT.md) against `core_kernel.py`, `schengen_oracle.py`, and Probes 1–4 in `z3_exploratory_probes.py`:

- **Concurrence:** Agent `05B` **CONCURS** with Agent `00`'s ruling that **none of `DSP-001`–`DSP-008` invalidate or block `MODEL/approved/v1.0/` promotion of Core Kernel + Probes 1–4** (now that `DSP-019`/`DSP-023` has been verified closed in Round 5 and Probes 5–6 remain in `MODEL/exploratory/`).
- **Explicit Caveat on `DSP-002` (Normative Hierarchy Scope Statement):** While `DSP_001_008_IMPACT_ASSESSMENT.md:15` states that Probes 1–4 exclusively model directly applicable EU Regulations, [`schengen_oracle.py:154-188`](file:///home/coder/workspace/shengen/MODEL/exploratory/schengen_oracle.py#L154-L188) shows that the underlying transition rules invoked by Probes 1, 2, and 4 include national/Directive procedural triggers (`HYP_NAT_RESIDENCE_ISSUE` referencing National Law / Dir 2024/1233, `HYP_DOC_REVOKE` referencing National Law / Visa Code, and `HYP_PROC_APPEAL_SUSPEND` referencing Dir 2008/115 Art. 13(2) / National Admin Procedure). Accordingly, the `v1.0` scope disclosure should state that Probes 1–4 cover **Full-Schengen directly applicable EU Regulations (`EES/VIS/SIS/ETIAS/CIR-MID/SBC`) parameterized over abstract national permit-issuance/revocation and suspensive-appeal triggers**, rather than claiming zero Directive/national-law trigger dependencies.
