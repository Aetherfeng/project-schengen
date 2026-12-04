# Wave 2 Exploratory Edge-Regime Probes (`PROBE_7`..`PROBE_10`) — Research Questions for Legal Team (Agents 01 & 02)

> **GOVERNANCE BANNER**: `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
> **RULE APPROVAL STATUS**: `HYPOTHETICAL_PENDING_REVIEW`
> **PROVENANCE FILTER**: All traces restricted to `ActProvenance.LAWFUL_STATUTORY_ACT`.
> Every witness below is a **FORMAL RESEARCH QUESTION** generated from hypothetical provisional rules, **NEVER** a confirmed legal finding.

---

## 7. `PROBE_7_CYPRUS_DEC565_VISA_EXHAUSTION` — Cyprus Decision 565/2014/EU External-Border EES Exit & Visa Entry-Count Exhaustion Trap

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `C_CROSS_BORDER, E_RIGHTS_LOSS`
- **Target Property Tested**: `cy_admitted AND refused_visa_entries_exhausted AND NOT schengen_reentry_allowed (vs intra-Schengen MS_A <-> MS_B succeeding)`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=1, unsat=4, optimize_passes=1, unknown=0, controls=5/5)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`, `matrix=24/24` cells 100% agreed)
- **Hypothetical Rules Invoked**: `HYP_CY_DEC565_ART2_1, HYP_VC_ART24_ENTRY_COUNT, HYP_EES_EXT_BORDER_EXIT`

### Minimized Witness Assignment
```json
{'visa_entries_allowed': 2, 'side_trip_count': 2, 'dest_is_cy': True, 'has_separate_cy_visa': True, 'has_valid_passport': True, 'within_90_180_budget': True, 'entries_used_before_refusal': 2, 'triggers_ees_exit': True, 'cy_admitted': True, 'schengen_reentry_allowed': False, 'refused_visa_entries_exhausted': True}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `EnterSchengen` (jurisdiction=`MS_A`, actor=`BORDER_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`1`, t_exec=`1`): Initial Schengen entry at MS_A (visa_entries=2).
1. **Step 1** `ExitSchengenToDest` (jurisdiction=`CY`, actor=`BORDER_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`2`, t_exec=`2`): Trip 1: external Schengen exit MS_A -> CY (EES clock paused).
1. **Step 2** `EnterNonSchengenDest` (jurisdiction=`CY`, actor=`BORDER_CY`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`3`, t_exec=`3`): Trip 1: CY entry check under Decision 565/2014/EU / national CY visa.
1. **Step 3** `ReenterSchengen` (jurisdiction=`MS_A`, actor=`BORDER_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`4`, t_exec=`4`): Trip 1: attempted external Schengen re-entry CY -> MS_A.
1. **Step 4** `ExitSchengenToDest` (jurisdiction=`CY`, actor=`BORDER_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`5`, t_exec=`5`): Trip 2: external Schengen exit MS_A -> CY (EES clock paused).
1. **Step 5** `EnterNonSchengenDest` (jurisdiction=`CY`, actor=`BORDER_CY`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`6`, t_exec=`6`): Trip 2: CY entry check under Decision 565/2014/EU / national CY visa.
1. **Step 6** `ReenterSchengen` (jurisdiction=`MS_A`, actor=`BORDER_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`7`, t_exec=`7`): Trip 2: attempted external Schengen re-entry CY -> MS_A.

**Comparison Control Trace**:
- **Step 0** `EnterSchengen` (`MS_A`): Initial Schengen entry at MS_A (visa_entries=2).
- **Step 1** `IntraSchengenMove` (`MS_B`): Trip 1: intra-Schengen flight MS_A -> MS_B (no external border).
- **Step 2** `IntraSchengenMove` (`MS_A`): Trip 1: intra-Schengen return MS_B -> MS_A (entries_used unchanged).
- **Step 3** `IntraSchengenMove` (`MS_B`): Trip 2: intra-Schengen flight MS_A -> MS_B (no external border).
- **Step 4** `IntraSchengenMove` (`MS_A`): Trip 2: intra-Schengen return MS_B -> MS_A (entries_used unchanged).

### Formal Research Questions for Agents 01 & 02
- [ ] When an Annex I TCN takes a 2nd side-trip to EU Member State CY on a double-entry C-visa (or 1st side-trip on a single-entry visa paired with a national CY visa), does EES external-border exit at MS_A -> CY lawfully exhaust Schengen re-entry under Visa Code Art. 24 despite intra-EU travel?
- [ ] Under Decision 565/2014/EU Art. 2(1), because Cyprus lacks EES/VIS integration, can a CY border guard detect that a double-entry Schengen C-visa already consumed both entries upon prior CY -> MS_A return, creating an asymmetric admission-vs-return stranding trap?

---

## 8. `PROBE_8_MICROSTATE_AND_FAROE_MISSING_EES_EXIT_OVERSTAY` — San Marino Enclave & Faroe Islands Missing EES Exit False-Overstay Trap (vs Greenland Manual Workflow & Art. 2(3)(g))

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `A_CONFLICT, C_CROSS_BORDER, D_DB_INCONSISTENCY, E_RIGHTS_LOSS`
- **Target Property Tested**: `pre_rebuttal_ees_automated_flag AND NOT actual_schengen_overstay (for lawful SM/FO TCN residents)`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=3, unsat=4, optimize_passes=1, unknown=0, controls=7/7)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`, `matrix=32/32` cells 100% agreed)
- **Hypothetical Rules Invoked**: `HYP_SM_LEGGE118_OPEN_ENCLAVE, HYP_DK_FO_GL_EES_SPLIT, HYP_SBC_ART12_REBUTTAL`

### Minimized Witness Assignment
```json
{'regime_code': 1, 'regime_name': 'SAN_MARINO_ENCLAVE', 'is_microstate_national': False, 'lawful_local_permit': True, 'manual_exit_form_processed': False, 'sbc_art12_rebuttal_proof': False, 'days_in_schengen': 15, 'days_in_local_territory': 76, 'ees_calculated_days': 91, 'pre_rebuttal_ees_automated_flag': True, 'actual_schengen_overstay': False}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `LocalResidenceStay` (jurisdiction=`SAN_MARINO_ENCLAVE`, actor=`AUTHORITY_SAN_MARINO_ENCLAVE`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`10`, t_exec=`10`): Transit Schengen (15d) + local residence in SAN_MARINO_ENCLAVE (76d).
1. **Step 1** `ManualEesExitForm` (jurisdiction=`SAN_MARINO_ENCLAVE`, actor=`SIRI_OR_NO_WORKFLOW`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`11`, t_exec=`11`): Manual EES exit workflow processed=False (effective iff regime supports manual form).
1. **Step 2** `SbcArt12Rebuttal` (jurisdiction=`SCHENGEN_BORDER`, actor=`BORDER_GUARD`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`12`, t_exec=`12`): SBC Art. 12 rebuttal proof presented=False.

**Comparison Control Trace**:
- **Step 0** `LocalResidenceStay` (`GREENLAND_MANUAL_EES_EXIT`): Transit Schengen (15d) + local residence in GREENLAND_MANUAL_EES_EXIT (100d).
- **Step 1** `ManualEesExitForm` (`GREENLAND_MANUAL_EES_EXIT`): Manual EES exit workflow processed=True (effective iff regime supports manual form).
- **Step 2** `SbcArt12Rebuttal` (`SCHENGEN_BORDER`): SBC Art. 12 rebuttal proof presented=False.

### Formal Research Questions for Agents 01 & 02
- [ ] For TCN holders of San Marino permits (Legge 118/2010) or Faroe Islands permits (Útlendingastovan, TFEU Art. 355(5)(a)) who are excluded from EES Art. 2(3)(g), does the absence of an automated or manual EES exit channel systematically trigger EES Art. 12(3) automated overstay flags despite <=90 days in Schengen?
- [ ] Why does nyidanmark.dk (2026-06-02) document a manual EES exit-registration request form for Greenland permit holders but no equivalent Útlendingastovan workflow for Faroe Islands permit holders, and what documentary standard suffices under SBC Art. 12 to rebut the false overstay presumption at later Schengen re-entry?

---

## 9. `PROBE_9_SCREENING_NON_ENTRY_FICTION_EURODAC_EES_SPLIT` — 2024 Border Pact Screening Non-Entry Fiction, Eurodac/CIR Enrollment, Gnandi/Ouhrami Deadlock & SBC Art. 23a

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `A_CONFLICT, B_TEMPORAL, D_DB_INCONSISTENCY, E_RIGHTS_LOSS`
- **Target Property Tested**: `physically_present_eu AND NOT legally_entered_schengen AND NOT ees_entry_record_present AND eurodac_biometric_enrolled AND cir_mid_indexed AND removal_barred_gnandi AND NOT ouhrami_entry_ban_clock_started`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=2, unsat=7, optimize_passes=1, unknown=0, controls=9/9)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`, `matrix=48/48` cells 100% agreed)
- **Hypothetical Rules Invoked**: `HYP_SCR_2024_1356_ART6, HYP_EURODAC_CIR_2024_1358, HYP_GNANDI_OUHRAMI_RET, HYP_SBC_2024_1717_ART23A`

### Minimized Witness Assignment
```json
{'zone': 'EXTERNAL_BORDER_SCREENING', 't_encounter': 10, 't_pact_application': 10, 'screening_days': 1, 'age_years': 6, 'lawful_screening_held': True, 'physically_present_eu': True, 'legally_entered_schengen': False, 'ees_entry_record_present': False, 'eurodac_biometric_enrolled': True, 'cir_mid_indexed': True, 'asylum_claim_lodged': True, 'asylum_appeal_pending': True, 'sis_art24_entry_ban_present': True, 'actual_departure_from_eu': False, 'removal_barred_gnandi': True, 'ouhrami_entry_ban_clock_started': False}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `ScreeningEncounter` (jurisdiction=`EXT_BORDER`, actor=`SCREENING_EXT_BORDER`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`10`, t_exec=`10`): 2024 Pact screening encounter at EXT_BORDER (1d).
1. **Step 1** `EurodacCirIndex` (jurisdiction=`EU_LISA_CIR`, actor=`EU_LISA_EURODAC`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`11`, t_exec=`11`): Eurodac biometric enrollment & CIR/MID indexing (age=6).
1. **Step 2** `InternalBorderArt23aCheck` (jurisdiction=`EXT_BORDER`, actor=`JOINT_BORDER_POLICE`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`12`, t_exec=`12`): Evaluate SBC Art. 23a rapid bilateral transfer eligibility.
1. **Step 3** `ActualEuDeparture` (jurisdiction=`EXTERNAL_EU_EXIT`, actor=`RETURN_AUTHORITY`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`13`, t_exec=`13`): Actual EU departure status=False (Ouhrami clock evaluation).

**Comparison Control Trace**:
- **Step 0** `ScreeningEncounter` (`INTERNAL_BORDER_ZONE`): 2024 Pact screening encounter at INTERNAL_BORDER_ZONE (2d).
- **Step 1** `EurodacCirIndex` (`EU_LISA_CIR`): Eurodac biometric enrollment & CIR/MID indexing (age=6).
- **Step 2** `InternalBorderArt23aCheck` (`INTERNAL_BORDER_ZONE`): Evaluate SBC Art. 23a rapid bilateral transfer eligibility.
- **Step 3** `ActualEuDeparture` (`EXTERNAL_EU_EXIT`): Actual EU departure status=True (Ouhrami clock evaluation).

### Formal Research Questions for Agents 01 & 02
- [ ] During Reg (EU) 2024/1356 Art. 6 non-entry fiction (up to 7 days at external borders / 3 days inland), how does Eurodac Reg 2024/1358 + CIR/MID indexing interact with EES absence when a later ETIAS/visa/border check encounters an un-removed person shielded by Gnandi (C-181/16)?
- [ ] Because Ouhrami (C-225/16) ties SIS Art. 24 entry-ban duration start to actual departure from EU territory, does a prolonged Gnandi suspension inside the non-entry fiction leave the entry-ban clock unstarted indefinitely while CIR/Eurodac retain active records?
- [ ] Under SBC Art. 23a (Reg 2024/1717), what operational documentation prevents rapid internal-border transfer when an asylum claim or Directive 2004/38 EU family-member status is asserted during a joint police check?

---

## 10. `PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2` — Uniformity Fractures: Reg 2018/1806 Art. 6(3) Gainful Activity, Soysal/Demirkan Carrier Friction & CISA Art. 20(2c) Exit-Border Trap

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `A_CONFLICT, C_CROSS_BORDER, D_DB_INCONSISTENCY, E_RIGHTS_LOSS`
- **Target Property Tested**: `10A(lawful MS_A entry AND unlawful MS_B gainful act) AND 10B(substantive Soysal exemption AND carrier denial) AND 10C(valid bilateral MS_A shield AND MS_B hub exit EES overstay)`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=3, unsat=5, optimize_passes=1, unknown=0, controls=8/8)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`, `matrix=40/40` cells 100% agreed)
- **Hypothetical Rules Invoked**: `HYP_VL_2018_1806_ART6_3, HYP_TUR_ART41_SOYSAL_DEMIRKAN, HYP_CISA_ART20_2C_EES_ART60_2`

### Minimized Witness Assignment
```json
{'branch_10a_art6_3_gainful': {'is_annex_ii': True, 'has_valid_etias': True, 'stay_days': 1, 'gainful_activity': True, 'ms_b_art6_3_gainful_visa_required': True, 'has_ms_b_national_visa': False, 'external_entry_ms_a_lawful': True, 'lawful_activity_in_ms_b': False}, 'branch_10b_soysal_carrier_friction': {'is_turkish_national': True, 'ms_standstill_bound': True, 'active_service_provision': True, 'has_schengen_visa_c': False, 'carrier_uniform_annex1_gate': True, 'substantive_visa_exemption_soysal': True, 'carrier_boarding_allowed': False}, 'branch_10c_cisa20_2c_exit_trap': {'is_annex_ii': True, 'bilateral_ext_ms_a': True, 'bilateral_logged_in_ees': True, 'stay_days': 105, 'exit_ms': 'MS_B', 'bilateral_shield_valid': True, 'exit_lawful_no_overstay': False, 'ees_overstay_flag': True}}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `MsBGainfulActivity` (jurisdiction=`MS_B`, actor=`INSPECTORATE_MS_B`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`1`, t_exec=`1`): 10A: Annex II ETIAS traveler performs gainful=True in MS_B (art6_3=True, nat_visa=False).
1. **Step 1** `CarrierPreboardCheck` (jurisdiction=`MS_A`, actor=`PRIVATE_CARRIER`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`2`, t_exec=`2`): 10B: Carrier check for Turkish national (standstill=True, active_svc=True, gate=True).
1. **Step 2** `LogBilateralInEes` (jurisdiction=`MS_A`, actor=`IMMIGRATION_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`3`, t_exec=`3`): 10C: CISA Art. 20(2b) EES bilateral logging status=True.
1. **Step 3** `ExitWithBilateralExt` (jurisdiction=`MS_B`, actor=`BORDER_EXIT`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`4`, t_exec=`4`): 10C: Day 105 external exit via MS_B.

**Comparison Control Trace**:
- **Step 0** `MsBGainfulActivity` (`MS_B`): 10A: Annex II ETIAS traveler performs gainful=False in MS_B (art6_3=True, nat_visa=False).
- **Step 1** `CarrierPreboardCheck` (`MS_A`): 10B: Carrier check for Turkish national (standstill=True, active_svc=True, gate=False).
- **Step 2** `LogBilateralInEes` (`MS_A`): 10C: CISA Art. 20(2b) EES bilateral logging status=True.
- **Step 3** `ExitWithBilateralExt` (`MS_A`): 10C: Day 105 external exit via MS_A.

### Formal Research Questions for Agents 01 & 02
- [ ] Under Reg (EU) 2018/1806 Art. 6(3), because internal Schengen borders lack routine checks, how can an Annex II ETIAS traveler entering lawfully at MS_A reliably know whether short-term paid/gainful activity in MS_B triggers a national visa obligation absent ETIAS screening?
- [ ] When a Turkish active service provider holds a directly effective Art. 41(1) Soysal exemption (C-228/06) in a standstill-bound MS, yet faces private carrier denial because automated Annex I / ETIAS gateways lack standstill coding, does Charter Art. 47 or CISA Art. 26 provide any pre-boarding remedy?
- [ ] Under CISA Art. 20(2c) and EES Art. 60(2), when an Annex II traveler holds a valid MS_A pre-Schengen bilateral extension (logged in EES per Art. 20(2b)) at Day 105, how is an inadvertent hub-airport exit via MS_B treated relative to SBC Art. 12 and Return Directive Art. 6?

---
