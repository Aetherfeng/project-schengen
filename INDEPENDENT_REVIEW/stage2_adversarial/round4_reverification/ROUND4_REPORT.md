# Stage 2 Round-4 Adversarial Red-Team Verification Report (Agent 05B)

- **Reviewer:** Agent `05B` (Independent Red Team — Stage 2, Round-4 Adversarial Audit)
- **Target Commit:** `c068e78` (`feat(04-wave3): remediate DSP-015/019-022 and add PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY (6/6 SAT, 19/19 checks)`)
- **Write-Boundary Compliance:** All Round-4 artifacts reside exclusively in `INDEPENDENT_REVIEW/stage2_adversarial/round4_reverification/`. Zero files modified in `MODEL/`, `EXPERIMENTS/`, `LEGAL/`, `GOVERNANCE/`, or prior Round 1–3 review directories.
- **Leakage & Prior Checksum Verification:**
  - `rg -n "HYPOTHETICAL_PENDING_REVIEW|HYP_" MODEL/approved/ LEGAL/ GOVERNANCE/CLAIM_LEDGER.csv` -> `ZERO_LEAKAGE_HITS`; `MODEL/approved/` contains `.gitkeep` only.
  - Round-1, Round-2, and Round-3 `SHA256SUMS.txt` all verify `OK`.
- **Executable Reproduction Commands:**
  ```bash
  python3 /home/coder/workspace/shengen/INDEPENDENT_REVIEW/stage2_adversarial/round4_reverification/round4_harness.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/verify_atk_remediation.py
  python3 /home/coder/workspace/shengen/MODEL/exploratory/run_exploratory.py \
    --manifest-path /home/coder/.gemini/antigravity-cli/brain/ab82b8bd-dd18-4a61-8b59-6b698ad83a6c/scratch/repro_manifest.json \
    --questions-path /home/coder/.gemini/antigravity-cli/brain/ab82b8bd-dd18-4a61-8b59-6b698ad83a6c/scratch/repro_questions.md
  ```

---

## 1. Master Dispute Verdict Table (`DSP-009`..`DSP-022`)

| Dispute ID | Attack ID | Round-4 Formal Verdict | Summary of Observed Evidence (`round4_harness.py`) |
|---|---|---|---|
| `DSP-009` | `ATK-01` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Backward-time `t_execution (10) < t_decision (100)` rejected by `validate_lawful_timestamps(0)` (`non_regression_9_closed.DSP-009: true`). |
| `DSP-010` | `ATK-02` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Pre-visibility ETIAS (`clock=120 < visible_at=130`) yields `REFUSED_BORDER_CHECK`; `clock=130` yields `ADMITTED`. |
| `DSP-011` | `ATK-03` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | `compute_rolling_180_days` returns `96` (`[0..59]+[65..100]@100`), `90` (same-day merge `@89`), and `40` (slide-off `@235`). |
| `DSP-012` | `ATK-04` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | `TCN_RESIDENT -> TCN_SHORT_STAY` without permit strips `NATIONAL_RESIDENCE` and sets `ees_exempt=False`. |
| `DSP-013` | `ATK-05` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Probe 1 `primary=SAT`, `art35_6_erasure_lag_days <= 7`, 4/4 controls pass. |
| `DSP-014` | `ATK-06` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Probe 2 `primary=SAT`, 3/3 controls pass, `t_service` boundary aligned. |
| **`DSP-015`** | `ATK-07` | **`VERIFIED_FIXED_CLOSE`** | Un-seeded `MS_C` Art. 6(5)(a) transit admits (`ADMITTED_TRANSIT_SBC_ART6_5_A`), national alert blocks transit (`REFUSED_BORDER_CHECK`), and Art. 28 prior consultation residual (`ATK-14`) is resolved (see `DSP-022`). |
| `DSP-016` | `ATK-08` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Probe 3 `primary=SAT`, 4/4 controls pass, `CORRECT("MID")` resolves `YELLOW -> WHITE` (Reg 2019/817 Art. 33). |
| `DSP-017` | `ATK-09` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | Probe 4 `primary=SAT`, 3/3 controls pass, discovers all 3 non-commuting pairs `(Revoke, Synchronize)`, `(Revoke, ChangeResidenceStatus)`, `(Synchronize, Delete)` with 100% Oracle confirmation. |
| `DSP-018` | `ATK-10` | **`VERIFIED_FIXED_CLOSE`** *(Non-Regression OK)* | External `run_exploratory.py` passes (`rc=0`) and reproduces exact manifest counts: `probe_count=6`, `total_distinct_queries=51`, `total_solver_calls=57`, `primary_sat=6`, `control_sat=4`, `optimize_passes=6`, `total_sat=19`, `total_unsat=32`, `total_unknown=0`, `all_differential_oracle_checks_passed=True`. |
| **`DSP-019`** | `ATK-11` / **`ATK-15`** | **`PARTIAL_REMAINS_OPEN`** | Genuine mobile-sponsor Dir 2004/38 derivation, *Commission v Spain* (`C-503/03`) routine-SIS override, Art. 27 threat refusal, and expired-card rejection now work; **HOWEVER**, **NEW `ATK-15`** breaks `_step_enter` (`schengen_oracle.py:1178,1188,1202`), `_step_pre_board_check` (`line 1996`), and Z3 (`z3_exploratory_probes.py:1936`): a *McCarthy* (`C-434/09`) **static EU sponsor** or **unaccompanied** holder of an un-notified `IE` Art. 10/20 card (`dir_2004_38_derived=False`) is STILL `ADMITTED` at `ENTER` without a visa/ETIAS and STILL overrides SIS Art. 24 alerts (`ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE`). |
| **`DSP-020`** | `ATK-12` | **`VERIFIED_FIXED_CLOSE`** | `_doc_bound_and_valid` (`schengen_oracle.py:569-590`) blocks mismatched `linked_passport_id`, mismatched `bio_profile`, invalid `territorial_scope`, and expired cards (`DENIED_BOARDING_CARRIER_LIABILITY`); `sbc_art39_notified` is independent for `MS_A` (`SAT`); *Touring Tours* (`C-412/17`) blocks `INTERNAL_SCHENGEN_{COACH,AIR,FERRY}` without Art. 25 controls and passes non-tautology control (`SAT`). |
| **`DSP-021`** | `ATK-13` | **`VERIFIED_FIXED_CLOSE`** | `PRE_BOARD_CHECK` precondition (`schengen_oracle.py:1068`) & step (`line 1948`) align on `t_pre_boarding_check`; `validate_lawful_timestamps` (`core_kernel.py:155`) rejects `t_pre_boarding_check < clock`; `APPLY` enforces `clock <= t_application <= t_decision` and stores `filed_at=t_application`; `t_cutover` (`Reg (EU) 2025/1534`) separates pre-cutover manual stamping (`ees_operational=False, ees_file.present=False`) from post-cutover EES activation (`ees_operational=True, ees_file.present=True`). |
| **`DSP-022`** | `ATK-14` | **`VERIFIED_FIXED_CLOSE`** | `_step_alert` (`schengen_oracle.py:1559-1653`) auto-blocks unilateral alerts when a valid `RESIDENCE_PERMIT_1030` or `VISA_D_LONG_STAY` exists in another MS even with `art28_prior_consultation_required=False`, updates `AdminDecision`/`SISAlert24`/`SireneConsultation` in-place on same-ID resolution (zero duplicates), and completes `APPEAL -> SUSPEND -> WITHDRAW_ALERT -> SYNCHRONIZE -> ENTER`. *(Non-blocking note: manual `art28_prior_consultation_required=True` without a permit document in `documents` blocks activation but logs `0` `SireneConsultation` records at `line 1620`.)* |

---

## 2. Exploratory Probe Survival Table (Probes 1–6)

| Probe ID | Round-4 Formal Disposition | Key Findings |
|---|---|---|
| `PROBE_1_EES_ART35_6_DAY91_OVERSTAY` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `5/5` queries (`2 SAT, 3 UNSAT, 0 UNKNOWN`), `<= 7d` Art. 35(6) ceiling intact, 100% Oracle agreement. |
| `PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | Upgraded from `CONDITIONALLY_SURVIVES`: `DSP-015`/`DSP-022` closed (`4/4` queries, `1 SAT, 3 UNSAT, 0 UNKNOWN`), Art. 6(5)(a) transit & `t_service` sweep intact. |
| `PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `5/5` queries (`1 SAT, 4 UNSAT, 0 UNKNOWN`), derived entitlement & `WHITE` MID (Art. 33) intact. |
| `PROBE_4_LEAN_P5_NON_COMMUTATIVITY` | **`SURVIVES_AS_EXPLORATORY_QUESTION`** | `10/10` queries (`4 SAT, 6 UNSAT, 0 UNKNOWN`), discovers all 3 non-commuting pairs from verified reachable states. |
| `PROBE_5_CARRIER_PREBOARD_RYANAIR_DENIAL` | **`FRAGILE_NEEDS_REVISION`** | Core *Ryanair* (`C-754/18`) & *Touring Tours* (`C-412/17`) controls pass (`9/9` queries, `3 SAT, 6 UNSAT, 0 UNKNOWN`), **but** open `ATK-15` allows *McCarthy* static sponsors / unaccompanied cardholders through `ENTER` and SIS Art. 24 overrides (`schengen_oracle.py:1178,1188,1202`) and lets static sponsors clear boarding in Z3 (`z3_exploratory_probes.py:1936`). |
| `PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY` | **`FRAGILE_NEEDS_REVISION`** | `18/18` queries (`8 SAT, 10 UNSAT, 0 UNKNOWN`), `12/12` regime × border matrix cells agree with Oracle, and `exit_extinguishes_validity` blocks `PL_STEMPEL_OR_HU_ITJI` re-entry in Oracle; **however**, **`ATK-16`** reveals a Z3-vs-Oracle mismatch on `ETIAS_AUTH` (`has_separate_visa_or_etias`), **`ATK-17`** proves `exit_extinguishes_return_right` is causally dead (`0/128` flips) in Z3 and conflates `PL` Art. 108 with `HU` Btátv. 20. § (5) ITJI, plus Annex 22 / national nuances noted in §4. |

---

## 3. New Adversarial Defects Discovered (`ATK-15`..`ATK-17`)

### `ATK-15` (HIGH — Blocks `DSP-019` Closure): `or has_eu_family_card` Bypasses Dir 2004/38 Art. 3(1) & *McCarthy* (`C-434/09`) in `ENTER` / `PRE_BOARD_CHECK`
- **Locations:**
  - `MODEL/exploratory/schengen_oracle.py:1178, 1188, 1202` (`_step_enter`) and `line 1996` (`_step_pre_board_check`)
  - `MODEL/exploratory/z3_exploratory_probes.py:1936` (`run_probe_5::carrier_clears_boarding`)
- **Mechanism:** Although `derive_dir_2004_38_entitlement` (`schengen_oracle.py:664-693`) returns `False` for static EU sponsors (`host_ms == nationality_ms`, *McCarthy* `C-434/09`) and unaccompanied family members (`accompanying_or_joining_eu_sponsor=False`), `_step_enter` adds `or has_eu_family_card` unconditionally to `etias_ok` (`line 1178`), `substantive_ok` (`line 1188`), and the Art. 27 / *Commission v Spain* SIS override (`line 1202`). Likewise, Z3 `carrier_clears_boarding` (`line 1936`) clears any valid card when `carrier_strict_art39_gate=False` without requiring `dir_2004_38_derived` when `sbc_art39_notified=False`.
- **Observed Counterexamples (`round4_harness.py::audit_dsp019_dir_2004_38`):**
  - Static EU citizen (`MS_A == MS_A`) holding non-Art.-39 `IE` card, no ETIAS/visa: `entitlements.get(MS_A) is None` (`atk15_static_mccarthy_pbc_entitlement_none: true`), yet `PRE_BOARD_CHECK(strict=False)` returns `CLEARED_BOARDING`, `ENTER(MS_A)` returns `ADMITTED`, and `ENTER(MS_A)` with an active SIS Art. 24 alert returns `ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE`.
  - Unaccompanied `IE` Art. 10/20 cardholder (`accompanying=False`), no ETIAS/visa: `ENTER(MS_A)` returns `ADMITTED` and overrides SIS Art. 24 (`ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE`).
  - Z3 Probe 5 static sponsor (`host_ms == eu_sponsor_nationality_ms`, `carrier_strict_art39_gate=False`, `sbc_art39_notified=False`): `dir_2004_38_derived == False` and `carrier_clears == True` is `SAT`.

### `ATK-16` (MEDIUM — Z3-vs-Oracle Mismatch in Probe 6): `has_separate_visa_or_etias` Admits ETIAS Holders in Z3 but Refuses Them in `SchengenOracle`
- **Locations:**
  - `MODEL/exploratory/z3_exploratory_probes.py:2409, 2448` (`run_probe_6`)
  - `MODEL/exploratory/schengen_oracle.py:1167-1172` (`_step_enter`, `pending_renewal_only` branch)
- **Mechanism:** Probe 6 Z3 treats `has_separate_visa_or_etias == True` as sufficient for `external_schengen_reentry_allowed == True` across all 6 regimes (`line 2448`). In `SchengenOracle._step_enter` (`lines 1167-1172`), `pending_renewal_only` sets `substantive_ok = provisional_reentry_ok or has_valid_uniform_visa` — omitting ETIAS!
- **Observed Counterexample (`round4_harness.py::audit_probe6_renewal_asymmetry`):**
  - `PL_STEMPEL_OR_HU_ITJI` with valid `VISA_C_UNIFORM` -> `atk16_oracle_visa_c_outcome: "ADMITTED"` (matches Z3).
  - `PL_STEMPEL_OR_HU_ITJI` with valid `ETIAS_AUTH` -> `atk16_oracle_etias_alone_outcome: "REFUSED_BORDER_CHECK"` (contradicts Z3 `reentry_ok=True`).

### `ATK-17` (LOW/MEDIUM — Dead Z3 Variable & Regime Conflation in Probe 6): `exit_extinguishes_return_right` Is Non-Causal in Z3 & Overstates Polish Law
- **Locations:**
  - `MODEL/exploratory/z3_exploratory_probes.py:2379-2387, 2432-2452` (`PL_STEMPEL_OR_HU_ITJI`)
  - `MODEL/exploratory/schengen_oracle.py:1355-1360` (`_step_exit`)
- **Mechanism & Observed Counterexample:**
  - Exhaustive evaluation of Z3 Probe 6's boolean formula over all `2^7 = 128` input assignments for Regime 5 shows flipping `exit_extinguishes_return_right` (`True -> False`) alters **`0 / 128`** outputs (`atk17_z3_exit_extinguishes_causal_diffs_out_of_128: 0`), because `annex22_notified=False` and `direct_national_reentry_exception=False` already force `schengen_annex22_ok=False` and `direct_only_ok=False`.
  - In `SchengenOracle`, `_step_exit` correctly prevents a `PL_STEMPEL_OR_HU_ITJI` holder from sneaking back in (`REFUSED_BORDER_CHECK` on both direct and hub routes; receipt flips to `REVOKED_EX_NUNC`), **but** `entitlements` still retains `StayBasis.PENDING_RENEWAL_DOMESTIC` and `PL` Art. 108 is conflated with `HU` Btátv. 20. § (5) (see §4).

---

## 4. Probe 6 Cross-Check Against DG HOME Annex 22 (`annex22_provisional_documents_extract.md`) & National Evidence Cards

| Regime in Probe 6 | Annex 22 Extract (`annex22_provisional_documents_extract.md`) & `LEGAL/NATIONAL/` | Modeling Fidelity & Legal Nuances |
|---|---|---|
| `DE_81_4` (`annex22=True, pair=True`) | `DE` Section 2 = `True` (`12159` chars; terms include `fiktionsbescheinigung`); `DE/evidence_card.md:22,25` confirms Box 3 (§ 81(4) AufenthG) is SBC Art. 39 notified **only** paired with expired residence permit + passport. *(Note: the `.md` excerpt truncates at 1500 chars before the Fiktionsbescheinigung paragraph itself.)* | **Accurate.** |
| `DE_81_3` (`annex22=False, pair=False`) | `DE/evidence_card.md:23,26` confirms Boxes 1–2 (§ 81(3) AufenthG) are explicitly excluded from SBC Art. 39 re-entry. | **Accurate with caveat:** § 81(3) applies to *initial*/late applications with no prior title, whereas Probe 6 Query 6A asserts `has_expired_card_in_hand=True`. |
| `FR_RECEPISSE_RENEWAL` (`annex22=True, pair=True`) | `annex22_provisional_documents_extract.md:22` **verbatim** confirms `Récépissés de renouvellement` and `Attestation de prolongation d'instruction` **accompanied by expired permit or 4–12m D-visa** (excluding `Dispense temporaire de carte de séjour`). `FR/evidence_card.md:27` confirms first-time récépissés are excluded. | **Accurate** (subject to D-visa exclusion & renewal-only scope). |
| `IT_RICEVUTA` (`annex22=False, direct=True, pair=True`) | `annex22_provisional_documents_extract.md:25` confirms `IT` Section 2 = `False` (`3040` chars, uniform cards + EU/WA cards only). `IT/evidence_card.md:21-22` confirms Art. 5(9-bis) TUI + Nota `400/C/2006` direct-only re-entry paired with expired card. | **Nuance omitted:** Nota `400/C/2006` requires non-stop travel **through the same Italian border crossing point**, not any arbitrary IT external BCP. |
| `ES_AUTORIZACION_REGRESO` (`annex22=False, direct=True, pair=False`) | `annex22_provisional_documents_extract.md:31-34` confirms `ES` Section 2 lists EU/student/Gibraltar/MFA cards, **not** `autorización de regreso`. `ES/evidence_card.md:22-24` confirms Art. 5 RD 1155/2024 direct ES-border-only re-entry. | **Buglet & nuance:** `_build_regime_oracle_state` (`z3_exploratory_probes.py:2642`) sets `valid_until=180`, exceeding Spain's statutory **90-day maximum** (`ES/evidence_card.md:23`), and omits the separate discretionary urgency application / `silencio desestimatorio`. |
| `PL_STEMPEL_OR_HU_ITJI` (`annex22=False, direct=False, exit_ext=True`) | `annex22_provisional_documents_extract.md:55,73` confirms `PL` and `HU` Section 2 = `False`. `HU/evidence_card.md:23` confirms Btátv. 20. § (5) ITJI loses validity and is surrendered at the border on exit. `PL/evidence_card.md:20-22` confirms Art. 108 stamp confers domestic stay only and no re-entry. | **Conflation caveat (`ATK-17`):** `HU` ITJI literally extinguishes & is surrendered on exit (and `HU/evidence_card.md:24` notes `[L5] INSUFFICIENT_PRIMARY_EVIDENCE` for standard HU renewal receipts), whereas `PL` Art. 108 does **not** revoke/confiscate pending domestic lawful stay on exit — it simply lacks re-entry effect. |
