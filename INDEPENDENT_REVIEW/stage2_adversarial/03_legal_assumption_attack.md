# 03 — Legal-Assumption Attack Report (Work Package 05B-3)

This report separates **code defects**, **model-assumption defects**, and **genuine unresolved EU/national legal questions** by auditing `MODEL/exploratory/schengen_oracle.py` and `MODEL/exploratory/z3_exploratory_probes.py` directly against `LEGAL/EU/wave1_core_rule_cards.json`, `LEGAL/CASE_LAW/wave1_cjeu_cases.md`, and `LEGAL/NATIONAL/{DE,PL,PT,DK,CH}/evidence_card.md`.

---

## 1. Conflated Legal Planes in the Exploratory Model

Although `MODEL/state_machine/state_variable_design.md` specifies 6 distinct planes, `schengen_oracle.py` collapses critical legal distinctions:

| Distinct Legal Concept | Actual Legal Basis | How `schengen_oracle.py` / Z3 Conflates It |
|---|---|---|
| **Substantive entitlement** vs **Border decision** | `EU-SBC-01` (Art. 6), `EU-FM-01` (*Ryanair* C-754/18), `EU-IO-01` (Reg 2019/817 Art. 1(2)) | `_step_enter()` (`schengen_oracle.py:719-751`) converts an unverified MID `YELLOW` link directly into a formal `AdminDecision(decision_kind="REFUSAL")` (`REFUSED_BORDER_CHECK`), conflating second-line verification with an SBC Art. 14 refusal. |
| **Lawful domestic stay** vs **Intra-Schengen travel / re-entry** | `DE` § 81(3) vs § 81(4) Box 3; `PL` Arts. 108/206; `PT` Art. 78; `DK` TBT; `CH` Art. 59(2) VZAE & *Rückreisevisum* | `_step_issue()` (`schengen_oracle.py:850`) hardcodes `sbc_art39_notified=True` for all issued documents including `RENEWAL_RECEIPT`, and `_step_enter()` never inspects `sbc_art39_notified` or `territorial_scope`. |
| **Database status** vs **Substantive permit validity** | `EU-EES-02` (Art. 35(5)-(6)); `EU-SIS-03` (Art. 40); `EU-IO-01` (Art. 1(2)) | `_has_valid_residence_permit()` and `_active_valid_passport()` ignore `valid_from`/`valid_until` and `physical_possession`; `_etias_valid_for_active_passport()` ignores `visible_at` (`schengen_oracle.py:462-504`). |
| **Carrier pre-boarding gate** vs **External border check** | `EU-CAR-01` (Dir 2001/51/EC, CISA Art. 26); *Touring Tours* (C-412/17) | Carrier boarding checks (`t_pre_boarding_check`, `DSP-001`/`DSP-003`) are completely absent; Probe 3 treats carrier/first-line lockout and formal border refusal as identical. |

---

## 2. Rule-by-Rule Primary-Source Audit (`HYPOTHETICAL_RULES`, `schengen_oracle.py:109-208`)

1. **`HYP_SBC_ART6_ENTER` (`schengen_oracle.py:110-116, 709-781`)**:
   - *Primary basis*: Reg (EU) 2016/399 Arts. 6(1), 6(5)(a), 14 (`EU-SBC-01`, `EU-SBC-02`, `EU-SBC-03`).
   - *Model-assumption defect (`ATK-07`)*: Omits the **mandatory** Art. 6(5)(a) transit override (*"shall be authorised to enter"* to reach permit-issuing MS-A unless on MS-C's *national* alert list, `EU-SBC-02`), ignores `non_refoulement_shield`, and ignores EU free-movement safeguards (`EU-FM-01`, *Commission v Spain* C-503/03).
2. **`HYP_EES_ART12_CALC` (`schengen_oracle.py:124-130, 507-526, 1140-1144`)**:
   - *Primary basis*: Reg (EU) 2017/2226 Arts. 11–12; Reg (EU) 2025/1534 (progressive start 2025-10-12 to 2026-04-10, `EU-EES-01`, `EU-EES-02`).
   - *Model-assumption defects*: (a) Single-stay formula `clock - entry_day + 1 > 90` ignores rolling 180-day multi-entry accumulation (`ATK-03`); (b) omits Reg 2025/1534 progressive-start suspension of automated presumptions (`EU-EES-01`); (c) ignores SBC Art. 12(2) / EES Art. 35(5) rebuttable presumption when the traveler presents a valid Reg 1030/2002 residence permit (`RES_1`).
3. **`HYP_EES_ART35_6_ERASURE` (`schengen_oracle.py:131-137, 886-897`)**:
   - *Primary basis*: Reg (EU) 2017/2226 Art. 35(6) (`EU-EES-02`).
   - *Model-assumption defect (`ATK-05`)*: Art. 35(6) mandates erasure *"without delay, and in any event not later than five working days"* from status acquisition. Probe 1 Z3 imposes **no** upper bound on `t_erase_db_visible - t_permit_decision`, allowing a 61-to-149-day lag (`t_erase_db_visible = 150`) to be classified as `LAWFUL_STATUTORY_ACT`. Within the genuine `<= 5` working-day statutory window (e.g., Day 89 -> Day 91), the database lag is real (`EU-EES-02`), **but** legal consequences depend on whether SBC Art. 12(2) / EES Art. 35(5) rebuttal prevents border refusal (`EU-SBC-03`), which Probe 1 does not model.
4. **`HYP_SIS_ART24_ALERT` & `HYP_SIS_ART40_WITHDRAW` (`schengen_oracle.py:159-172, 610-619, 964-1037`)**:
   - *Primary basis*: Reg (EU) 2018/1861 Arts. 24, 27–30, 40; CISA Art. 25 (`EU-SIS-02`, `EU-SIS-03`, `EU-CISA-02`).
   - *Model-assumption & legal disputes*:
     - Under Reg 2018/1861 Art. 28 (`EU-SIS-03`), prior SIRENE consultation is mandatory **before** entering a SIS Art. 24 alert on a person already holding a valid MS-A residence permit; `_step_alert()` enters the active alert immediately and only opens a `PENDING` consultation after the fact.
     - Under `EU-SIS-03` (`wave1_core_rule_cards.json:285,296`), Art. 40(1)(a) mandates deletion when an Art. 24 decision is *"withdrawn or annulled"*—NOT explicitly *"suspended"* (unlike Art. 40(2) for restrictive measures). Thus `schengen_oracle.py:617` (`dec.suspended or not dec.active`) assumes an unresolved statutory trigger for `WITHDRAW_ALERT`.
5. **`HYP_PROC_APPEAL_SUSPEND` (`schengen_oracle.py:173-179, 1055-1070`)**:
   - *Primary basis*: Dir 2008/115/EC Art. 13(2); *Gnandi* (C-181/16); `DE` § 84 AufenthG; `DK` Udlændingenævnet; `CH` Art. 55 VwVG.
   - *Defects*: `APPEAL` hardcodes `auto_suspensive=False` (`line 1047`), ignoring automatic suspensive effect regimes (*Gnandi* asylum appeals; national statutory exceptions), while `_step_suspend()` activates `d.suspended=True` at `t_decision` rather than `t_service` (`ATK-06`).
6. **`HYP_ETIAS_PASSPORT_BIND` & `HYP_MID_BIO_MATCH` (`schengen_oracle.py:180-193, 1076-1080, 1156-1220`)**:
   - *Primary basis*: Reg (EU) 2018/1240 Art. 36; Reg (EU) 2019/817 Arts. 1(2), 25–34 (`EU-IO-01`).
   - *Model-assumption & code defects (`ATK-08`)*: (a) Probe 3 hardcodes `substantive_entitlement == True` in Z3 (`z3_exploratory_probes.py:740`); (b) Reg 2019/817 Art. 1(2) bars MID from creating new substantive entry-refusal grounds, so treating an unverified `YELLOW` link as an automatic border `REFUSAL` conflates Art. 29 manual verification with SBC Art. 14 refusal; (c) `_step_correct("MID")` assigns `GREEN` (different persons, Art. 31) instead of `WHITE` (same person, Art. 33).

---

## 3. Evaluation of Stage 1 (`05A`) Critiques Against Checked-In Legal & Model Files

| Stage 1 (`05A`) Critique (`DSP-001`..`DSP-008`) | Verdict After Stage 2 Inspection |
|---|---|
| **`DSP-001` (Carrier omission / *Touring Tours*)** | **HOLDS.** Confirmed absent in `MODEL/exploratory/`; `LEGAL/EU/wave1_core_rule_cards.json:432-454` (`EU-CAR-01`) and `LEGAL/CASE_LAW/wave1_cjeu_cases.md:73-78` subsequently added it to `LEGAL/`, but `MODEL/exploratory/` still has no `CarrierCheck` gate. |
| **`DSP-002` (Normative hierarchy / Directives / Protocols / Treaties)** | **HOLDS.** Confirmed by `DK` Protocol 22 opt-out (`DK/evidence_card.md:11`) and `CH` EU–CH AFMP (`CH/evidence_card.md:11`). `RuleCard.precedence_tier` in `core_kernel.py:115` is an unstratified string (`"UNVERIFIED_EXPLORATORY"`). |
| **`DSP-003` (Missing `t_application`, `t_pre_boarding_check`, `t_cutover`)** | **HOLDS.** `core_kernel.py:66-79` retains 6 timestamps; `t_application` is approximated ad hoc in `ApplicationRecord.filed_at` (`schengen_oracle.py:316`), while `t_pre_boarding_check` and `t_cutover` (Reg 2025/1534) are entirely absent. |
| **`DSP-004` (Eurodac / ECRIS-TCN / GDPR & LED)** | **HOLDS.** Neither `Eurodac` nor `ECRIS-TCN` nor GDPR/LED constraints exist anywhere in `MODEL/exploratory/` (even `legal_fiction_non_entry` in `SpatialState` is dead code). |
| **`DSP-005` & `DSP-006` (`UK`/`UK-GI`/Microstates/`CY`/`ES-CM` omissions)** | **HOLDS (Scope Gap).** `schengen_oracle.py:34-38` abstracts all jurisdictions to `{MS_A, MS_B, MS_C, THIRD_COUNTRY}`, unable to distinguish `CY`, `ES-CM`, `AD/MC/SM/VA`, `UK`, or `DK-GLFO`. |
| **`DSP-007` (Rights catalog & RQ6 framing)** | **PARTIALLY HOLDS.** `LegalCategory` (`schengen_oracle.py:41-45`) has only 4 categories (missing Temporary Protection, UK WA, Blue Card, ICT, EU family members). However, `MODEL/exploratory` does *not* misclassify dual-national rights as loopholes because dual nationality is not yet modeled in transitions. |
| **`DSP-008` (Concurrent consultations, modality, module legend)** | **HOLDS.** `SireneConsultation` (`schengen_oracle.py:342-348`) is appended passively and never resolved/expired; `DE`/`PL`/`PT`/`DK`/`CH` evidence cards expose concrete non-Art. 39 receipt divergences not yet captured by `SchengenOracle`. |
