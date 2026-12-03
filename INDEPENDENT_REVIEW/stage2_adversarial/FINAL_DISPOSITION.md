# FINAL DISPOSITION — Stage 2 Adversarial Review (Agent 05B)

- **Target Baseline**: `ffc964bba673fd2b225d9630593f0a1aba0a7d4b`
- **Epistemic Status**: All 4 Wave-1 probes live exclusively in `MODEL/exploratory/` (`HYPOTHETICAL_PENDING_REVIEW`). Zero leakage into `MODEL/approved/`, `LEGAL/`, or `GOVERNANCE/CLAIM_LEDGER.csv`.

---

## 1. Per-Probe Adversarial Disposition

| Probe ID | Disposition | Reasoning & Surviving Core vs. Failed Encoding |
|---|---|---|
| **`PROBE_1_EES_ART35_6_DAY91_OVERSTAY`** | **INCONCLUSIVE** *(Research question survives within 5-working-day statutory window; Z3/Oracle encoding fails general soundness)* | **What survives**: Under `EU-EES-02` (Reg 2017/2226 Art. 35(6)), lawful erasure allows up to 5 working days from status acquisition, so a Day-89 permit grant with Day-91 erasure legitimately exposes a transient Day-91 Art. 12(3) database flag (`t_eval=90, t_erase_db_visible=91`). **Why it is INCONCLUSIVE (not SURVIVES)**: (1) Z3 omits the 5-working-day upper bound and accepts unlawful 149-day lags under `LAWFUL_STATUTORY_ACT` (`ATK-05`); (2) `actual_overstay` in Z3 is algebraically impossible (`ATK-05`); (3) `SchengenOracle` ignores rolling 90/180 multi-entry accumulation (`ATK-03`), ignores document expiry (`ATK-02`), leaks `NATIONAL_RESIDENCE` on status downgrade (`ATK-04`), and omits SBC Art. 12(2) / EES Art. 35(5) rebuttal safeguards. |
| **`PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL`** | **FAILS** *(Fails both Z3-vs-Oracle semantic consistency and EU statutory encoding)* | **Fatal defects**: (1) **CRITICAL Z3-vs-Oracle semantic mismatch (`ATK-06`)**: Z3 defines `judicial_suspension_active` from `t_service`, whereas `SchengenOracle._step_suspend` + `run_exploratory.py:76` activate suspension immediately at `t_decision` (diverging whenever `t_approach_ms_c < t_suspend_service`); (2) **Legal omission (`ATK-07`)**: `_step_enter` unconditionally emits `REFUSED_SIS_ART24` while ignoring the **mandatory SBC Art. 6(5)(a) transit-to-MS-A override**, `non_refoulement_shield`, `eu_citizen`, and Reg 2018/1861 Art. 28 prior consultation; (3) `WITHDRAW_ALERT` assumes `suspended` triggers Art. 40(1)(a) deletion despite the unencoded Art. 40(1)(a) vs 40(2) textual gap. |
| **`PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT`** | **FAILS** *(Tautological Z3 encoding + statutory error on MID YELLOW refusal + wrong MID link color)* | **Fatal defects**: (1) Z3 hardcodes `substantive_entitlement == True` as an axiom (`z3_exploratory_probes.py:740`); (2) `_step_enter` converts an unverified MID `YELLOW` link directly into a formal `AdminDecision(decision_kind="REFUSAL")`, contradicting Reg 2019/817 Art. 1(2) & Art. 29 (`ATK-08`); (3) `_step_correct("MID")` assigns `MIDLinkColor.GREEN` (different persons, Art. 31) instead of `MIDLinkColor.WHITE` (same person, Art. 33) (`ATK-08`); (4) ETIAS `visible_at` and document expiry are ignored (`ATK-02`). |
| **`PROBE_4_LEAN_P5_NON_COMMUTATIVITY`** | **FAILS** *(Mislabeled control query, 2 Z3-vs-Oracle mismatches, unreachable initial state, incomplete search)* | **Fatal defects**: (1) Control Query 1 (`z3_exploratory_probes.py:1094`) is mislabeled as testing `Revoke vs Synchronize` while actually encoding `ChangeResidenceStatus vs Delete`; (2) **2 Z3-vs-Oracle semantic mismatches (`ATK-09`)**: `Delete(EES)` precondition diverges when `res_valid=True, ees_exempt=False`, and `Synchronize` VIS precedence diverges on FIFO `[REVOKED, VALID]` queues; (3) Z3 misses `(Revoke, ChangeResidenceStatus)` (16 of 32 non-commuting instances in the 4-action subset) and starts Probe 4's witness from an unverified-reachable contradictory state (`RES_1=VALID`, `VIS=REVOKED`, `sync_queue=[VALID]`). |

---

## 2. Independent Assessment of External Stage 1 (`05A`) Critiques (`DSP-001`..`DSP-008`)

- **Confirmed Holding against `MODEL/exploratory/`**: `DSP-001` (no carrier/pre-boarding layer), `DSP-002` (unstratified `precedence_tier`, Protocol 22/AFMP not modeled), `DSP-003` (missing `t_application`, `t_pre_boarding_check`, `t_cutover`), `DSP-004` (no Eurodac/ECRIS-TCN/GDPR/LED, dead `legal_fiction_non_entry`), `DSP-005`/`DSP-006` (3-state `MS_A/B/C` abstraction omits `CY`, `ES-CM`, microstates, `UK`), and `DSP-008` (passive `SireneConsultation`, unencoded non-Art. 39 national receipt rules).
- **Partially Holding**: `DSP-007` — `LegalCategory` omits key rights categories (Temporary Protection, Blue Card, EU family members), though `MODEL/exploratory` does not yet misclassify dual-national rights as loopholes because dual nationality transitions are unimplemented.

---

## 3. Mandatory Dispute Register Escalation (`GOVERNANCE/DISPUTE_REGISTER.md`)

Per `05B_MANDATE.md`, Agent 05B has not modified `GOVERNANCE/DISPUTE_REGISTER.md` directly and reports **10 new executable disputes (`ATK-01`..`ATK-10`)** in `05_counterexamples.json` to Agent 00 for mandatory registration in `GOVERNANCE/DISPUTE_REGISTER.md` before any Wave-2 modeling or `MODEL/approved/` promotion.
