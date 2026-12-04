# Wave 1 Exploratory Formal Probes — Research Questions for Legal Team (Agents 01 & 02)

> **GOVERNANCE BANNER**: `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
> **RULE APPROVAL STATUS**: `HYPOTHETICAL_PENDING_REVIEW`
> **PROVENANCE FILTER**: All traces restricted to `ActProvenance.LAWFUL_STATUTORY_ACT`.
> Every witness below is a **FORMAL RESEARCH QUESTION** generated from hypothetical provisional rules, **NEVER** a confirmed legal finding.

---

## 1. `PROBE_1_EES_ART35_6_DAY91_OVERSTAY` — Short-Stay EES Entry -> In-Country Residence Permit -> Lawful 5-Working-Day Art. 35(6) Window -> Day-91 Overstayer Flag

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `B_TEMPORAL, D_DB_INCONSISTENCY, E_RIGHTS_LOSS`
- **Target Property Tested**: `ees_reports_overstayer(S) AND NOT actual_overstayer(S)`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=1, unsat=3, optimize_passes=1, unknown=0)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`)
- **Hypothetical Rules Invoked**: `HYP_SBC_ART6_ENTER, HYP_NAT_RESIDENCE_ISSUE, HYP_EES_ART35_6_ERASURE, HYP_STATUS_CHANGE, HYP_EES_ART12_CALC, HYP_IO_SYNC`

### Minimized Witness Assignment
```json
{'t_enter': 0, 't_apply': 1, 't_permit_effect': 1, 't_permit_decision': 90, 't_permit_service': 90, 't_erase_db_entry': 90, 't_erase_db_visible': 91, 't_eval': 90, 'inclusive_ees_days_at_eval': 91, 'art35_6_erasure_lag_days': 1}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `Enter` (country=`MS_A`, actor=`BORDER_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`0`, t_service=`0`, t_db_visible=`0`, t_exec=`0`): Lawful short-stay entry recorded in crossing_history and EES.
1. **Step 1** `Apply` (country=`MS_A`, actor=`APPLICANT`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`1`, t_service=`1`, t_db_visible=`1`, t_exec=`1`): Timely in-country residence permit application.
1. **Step 2** `Issue` (country=`MS_A`, actor=`IMMIGRATION_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`1`, t_service=`90`, t_db_visible=`91`, t_exec=`90`): Permit issued; EES Art. 35(6) erasure queued within <=5 working days (<=7 calendar days).
1. **Step 3** `ChangeResidenceStatus` (country=`MS_A`, actor=`STATUTORY_STATUS`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`1`, t_service=`90`, t_db_visible=`90`, t_exec=`90`): Status shifts from TCN_SHORT_STAY to TCN_RESIDENT (EES-exempt).
1. **Step 4** `Synchronize` (country=`MS_A`, actor=`EU_LISA_EES`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`90`, t_service=`90`, t_db_visible=`90`, t_exec=`90`): Day-91 automated EES calculator runs within lawful 5-working-day Art. 35(6) erasure lag.

### Formal Research Questions for Agents 01 & 02
- [ ] Even within the lawful 5-working-day ceiling of EES Reg Art. 35(6) (<=7 calendar days), when a residence permit is granted near Day 84-89, an automated Day-91 EES overstayer flag can fire before erasure completes: does Art. 35(5)/SBC Art. 12(2) automatically suppress adverse consequences without border-guard rebuttal?
- [ ] When an automated EES Art. 12 overstayer flag is generated solely during the lawful 5-working-day Art. 35(6) erasure window while domestic residence is already in effect, what carrier/border safeguards prevent wrongful Art. 14 refusal or SIS return-alert escalation?
- [ ] Does an in-country RENEWAL_RECEIPT (not notified under SBC Art. 39) also trigger EES Art. 35(6) erasure, or is EES erasure restricted to issued residence permits / D-visas?

---

## 2. `PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL` — MS-A Residence Permit + MS-B SIS Art. 24 Alert -> Judicial Suspension at t_service -> Delayed t_db_visible Deletion -> MS-C Non-Transit Refusal

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `B_TEMPORAL, C_CROSS_BORDER, D_DB_INCONSISTENCY, E_RIGHTS_LOSS`
- **Target Property Tested**: `judicial_suspension_active(S) AND valid_MS_A_permit(S) AND non_transit_border_refusal_at_MS_C(S)`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=0, unsat=3, optimize_passes=1, unknown=0)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`)
- **Hypothetical Rules Invoked**: `HYP_SIS_ART24_ALERT, HYP_PROC_APPEAL_SUSPEND, HYP_SIS_ART40_WITHDRAW, HYP_IO_SYNC, HYP_SBC_ART6_ENTER`

### Minimized Witness Assignment
```json
{'t_alert_effect': 1, 't_alert_visible': 1, 't_appeal': 2, 't_suspend_decision': 3, 't_suspend_service': 3, 't_withdraw_db_entry': 3, 't_withdraw_db_visible': 4, 't_approach_ms_c': 3, 'transit_to_issuing_ms': False, 'on_ms_c_national_alert': False}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `Alert` (country=`MS_B`, actor=`N_SIS_MS_B`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`1`, t_service=`1`, t_db_visible=`1`, t_exec=`1`): MS-B enters SIS Art. 24 refusal alert after Reg 2018/1861 Art. 28 SIRENE consultation concludes.
1. **Step 1** `Appeal` (country=`MS_B`, actor=`TRAVELER`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`2`, t_service=`2`, t_db_visible=`2`, t_exec=`2`): Traveler appeals MS-B decision underlying SIS Art. 24 alert.
1. **Step 2** `Suspend` (country=`MS_B`, actor=`COURT_MS_B`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`3`, t_service=`3`, t_db_visible=`3`, t_exec=`3`): Court issues suspension decision at t_decision, taking legal effect upon service at t_service.
1. **Step 3** `WithdrawAlert` (country=`MS_B`, actor=`N_SIS_MS_B`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`3`, t_service=`3`, t_db_visible=`4`, t_exec=`3`): MS-B initiates Art. 40 withdrawal; central SIS visibility lags until t_withdraw_db_visible.
1. **Step 4** `Synchronize` (country=`MS_C`, actor=`EU_LISA_SIS`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`3`, t_service=`3`, t_db_visible=`3`, t_exec=`3`): Sync tick at approach time before SIS withdrawal becomes centrally visible.
1. **Step 5** `Enter` (country=`MS_C`, actor=`BORDER_MS_C`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`3`, t_service=`3`, t_db_visible=`3`, t_exec=`3`): Ordinary non-transit external border entry into MS-C sees stale SIS alert and refuses entry.

### Formal Research Questions for Agents 01 & 02
- [ ] Under Reg 2018/1861 Art. 40(1)(a) and Art. 24, when MS-B's court grants judicial suspension effective at t_service while central SIS still shows the alert due to sync lag, must MS-C refuse an ordinary non-transit short-stay entry or recognize the served suspension order?
- [ ] Under Reg 2018/1861 Art. 28, can MS-B even enter or maintain an active SIS Art. 24 alert while a SIRENE consultation with permit-issuing MS-A is still PENDING, or must entry of the alert await prior consultation?
- [ ] Where the traveler instead transits via MS-C to permit-issuing MS-A (`transit_to_issuing_ms=True`) and is not on MS-C's national alert list, SBC Art. 6(5)(a) overrides SIS refusal: does an un-notified national renewal receipt trigger the same Art. 6(5)(a) transit right?

---

## 3. `PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT` — Passport Replacement + Transliteration Change -> ETIAS Invalidation + MID YELLOW Link -> Border Lockout Despite Derived Entitlement

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `D_DB_INCONSISTENCY, E_RIGHTS_LOSS, F_CIRCUMVENTION`
- **Target Property Tested**: `substantive_entitlement(S) AND formal_border_refusal(S) AND mid_yellow_unverified(S)`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=0, unsat=4, optimize_passes=1, unknown=0)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`)
- **Hypothetical Rules Invoked**: `HYP_ETIAS_PASSPORT_BIND, HYP_MID_BIO_MATCH, HYP_IO_SYNC, HYP_SBC_ART6_ENTER`

### Minimized Witness Assignment
```json
{'t_change_pp': 1, 't_sync': 2, 't_border': 3, 'has_valid_passport': True, 'has_valid_stay_basis': True, 'has_sis_refusal_alert': False, 'bio_changed': True, 'new_etias_issued': False, 'mid_verified': False, 'substantive_entitlement': True}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `ChangePassport` (country=`MS_A`, actor=`TRAVELER`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`1`, t_service=`1`, t_db_visible=`1`, t_exec=`1`): Lawful passport renewal with transliteration change BIO_V1 -> BIO_V2 invalidates PP_OLD-bound ETIAS.
1. **Step 1** `Synchronize` (country=`MS_A`, actor=`EU_LISA_MID`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`2`, t_service=`2`, t_db_visible=`2`, t_exec=`2`): CIR/MID matching detects BIO_V2 vs CIR BIO_V1 divergence and emits YELLOW link.
1. **Step 2** `Enter` (country=`MS_A`, actor=`BORDER_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`3`, t_service=`3`, t_db_visible=`3`, t_exec=`3`): Border check refuses entry due to invalidated ETIAS while unverified YELLOW MID link requires manual Art. 33 verification (WHITE).

### Formal Research Questions for Agents 01 & 02
- [ ] Under Reg 2018/1240 (ETIAS) Art. 36, does passport replacement with a transliteration change require an entirely new ETIAS application, and can an automated MID YELLOW link under Reg 2019/817 Arts. 28-33 stall a newly applied ETIAS or residence-permit holder in second-line manual verification?
- [ ] Under Reg 2019/817 Art. 33, which authority bears statutory competence to manually verify and resolve a MID YELLOW link to WHITE (same person) before physical arrival at the external border?
- [ ] Confirmed in model: per Reg 2019/817 Arts. 1(2) & 29, an unverified MID YELLOW link alone triggers manual verification hold, not formal SBC Art. 14 refusal — does carrier liability under Art. 26 CISA still create de facto boarding denial prior to border arrival?

---

## 4. `PROBE_4_LEAN_P5_NON_COMMUTATIVITY` — Lean P5 Non-Commutativity: Full 4-Action Pair Matrix From Verified Reachable States

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `P5_NON_COMMUTATIVITY, B_TEMPORAL, D_DB_INCONSISTENCY`
- **Target Property Tested**: `T_A(T_B(S)) == T_B(T_A(S)) (P5 commutativity fails)`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=0, unsat=6, optimize_passes=1, unknown=0)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`)
- **Hypothetical Rules Invoked**: `HYP_DOC_REVOKE, HYP_IO_SYNC, HYP_STATUS_CHANGE, HYP_EES_ART35_6_ERASURE`

### Minimized Witness Assignment
```json
{'op_a_code': 0, 'op_a_name': 'Revoke', 'op_b_code': 1, 'op_b_name': 'Synchronize', 'init_res_valid': True, 'init_ees_present': True, 'init_ees_erased': False, 'init_ees_exempt': True, 'init_ees_open': True, 'init_ees_calc_days': 1, 'init_vis_status': 'VALID', 'init_q_ees_erase': True, 'non_commuting_pairs_discovered': ['(Revoke, Synchronize)', '(Revoke, ChangeResidenceStatus)', '(Synchronize, Delete)'], 'pair_matrix_scan': [{'pair': '(Revoke, Synchronize)', 'result': 'SAT'}, {'pair': '(Revoke, ChangeResidenceStatus)', 'result': 'SAT'}, {'pair': '(Revoke, Delete)', 'result': 'UNSAT'}, {'pair': '(Synchronize, ChangeResidenceStatus)', 'result': 'UNSAT'}, {'pair': '(Synchronize, Delete)', 'result': 'SAT'}, {'pair': '(ChangeResidenceStatus, Delete)', 'result': 'UNSAT'}]}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `Revoke` (country=`MS_A`, actor=`IMMIGRATION_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`10`, t_service=`10`, t_db_visible=`10`, t_exec=`10`): Revokes RES_1 and enqueues VIS revocation visible at t=10.
1. **Step 1** `Synchronize` (country=`MS_A`, actor=`EU_LISA_VIS`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`10`, t_service=`10`, t_db_visible=`10`, t_exec=`10`): Flushes pending sync_queue messages with visible_at <= 10 and updates open non-erased EES calc_days.

**Permuted Order (`B` then `A`)**:
- **Step 0** `Synchronize`: Flushes pending sync_queue messages with visible_at <= 10 and updates open non-erased EES calc_days.
- **Step 1** `Revoke`: Revokes RES_1 and enqueues VIS revocation visible at t=10.
- **Divergence Observed in Oracle**: AB VIS=`['REVOKED_EX_NUNC']` queue_len=`0` vs BA VIS=`['VALID']` queue_len=`1`

### Formal Research Questions for Agents 01 & 02
- [ ] When an administrative revocation (Revoke) and an eu-LISA central synchronization batch (Synchronize) occur at the same legal instant, does EU law specify deterministic serialization so stale VALID status does not persist in VIS?
- [ ] When Revoke(RES_1) and ChangeResidenceStatus(TCN_RESIDENT) occur in the same tick, which legal rule establishes serialization priority between document revocation and statutory residence-status transition?
- [ ] When Synchronize (EES rolling 90/180 calculator) and Delete(EES) under Art. 35(6) execute in the same tick without clearing prior calc_days, should EES erasure legally zero out historical calc_days alongside setting erased=True?
- [ ] In Lean 4 P5 partial-order reduction (POR), which pairs of legal transitions can be proved genuinely independent (commuting) vs. requiring explicit serialization barriers?

---

## 5. `PROBE_5_CARRIER_PREBOARD_RYANAIR_DENIAL` — Carrier Pre-Boarding Gatekeeping (Dir 2001/51 / CISA Art. 26) vs. Derived Dir 2004/38 Ryanair C-754/18 EU Family Card

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `A_CONFLICT, C_CROSS_BORDER, E_RIGHTS_LOSS`
- **Target Property Tested**: `derived_substantive_entry_right(S) == OVERRIDDEN_EU_FREE_MOVEMENT AND denied_boarding_carrier_liability(S) AND no_sbc_art14_decision(S) AND no_ees_refusal(S)`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=2, unsat=8, optimize_passes=1, unknown=0)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`)
- **Hypothetical Rules Invoked**: `HYP_CARRIER_PREBOARD_CHECK, HYP_DIR_2004_38_DERIVED_ART27`

### Minimized Witness Assignment
```json
{'t_card_valid_from': 0, 't_pre_boarding_check': 1, 't_card_valid_until': 1, 't_execution': 5, 'card_issuing_ms': 'IE', 'eu_sponsor_nationality_ms': 'IE', 'host_ms': 'MS_A', 'accompanying_or_joining': True, 'sbc_art39_notified': False, 'has_valid_passport': True, 'has_eu_family_card': True, 'card_linked_to_active_passport': True, 'card_bio_matches_passport': True, 'card_scope_covers_dest': True, 'carrier_strict_art39_gate': True, 'route_mode': 'EXTERNAL_AIR'}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `PreBoardCheck` (country=`MS_A`, actor=`PRIVATE_CARRIER_AIRLINE`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`1`, t_service=`1`, t_db_visible=`1`, t_exec=`5`): Air carrier strict SBC Art. 39 gate denies boarding to IE Art. 10/20 cardholder at t_pre_boarding_check without SBC Art. 14 written decision or EES refusal, while SchengenOracle derives Dir 2004/38 Art. 3(1) entitlement from mobile EU sponsor primary facts.

### Formal Research Questions for Agents 01 & 02
- [ ] When an air carrier facing Dir 2001/51/EC / CISA Art. 26 penalties enforces a strict SBC Art. 39 list check and denies boarding to an IE/CY Dir 2004/38 Art. 10/20 cardholder (Ryanair C-754/18), does the absence of an SBC Art. 14 written refusal or EES refusal record violate Charter Art. 47 effective-remedy guarantees (El Hassani C-403/16)?
- [ ] Does API transmission (Dir 2004/82/EC) or PNR transfer (Dir 2016/681) provide any carrier safe harbor from CISA Art. 26 return/penalty liability for non-uniform Dir 2004/38, EU-WA-01, or EU-TPD-01 proofs?
- [ ] Under Dir 2004/38 Art. 27 and Commission v Spain (C-503/03), what operational SIRENE/carrier-gate mechanism prevents a routine SIS Art. 24 overstay alert from blocking a mobile EU citizen's family member before border arrival?

---

## 6. `PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY` — Multi-Country Provisional Renewal & Territorial Asymmetry (DE §81(4)/§81(3), FR Récépissé, IT Ricevuta, ES Regreso, PL Stempel, HU ITJI)

- **Epistemic Status**: `HYPOTHETICAL_PENDING_REVIEW` | `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING`
- **Engines**: `C_CROSS_BORDER, E_RIGHTS_LOSS`
- **Target Property Tested**: `timely_renewal_filed AND lawful_domestic_stay AND no_sis_alert AND external_schengen_reentry_allowed(RegimeA) AND NOT external_schengen_reentry_allowed(RegimeB)`
- **Z3 Primary Result**: `SAT` (primary_sat=1, control_sat=3, unsat=33, optimize_passes=1, unknown=0)
- **Oracle Differential Replay Agreed**: `True` (`replay_ok=True`)
- **Hypothetical Rules Invoked**: `HYP_SBC_ART8_EXIT, HYP_SBC_ART6_ENTER, HYP_NAT_PROVISIONAL_RENEWAL_ANNEX22`

### Minimized Witness Assignment
```json
{'regime_a_code': 0, 'regime_a_name': 'DE_81_4', 'regime_b_code': 3, 'regime_b_name': 'IT_RICEVUTA', 'timely_renewal_filed': True, 'has_valid_passport': True, 'has_expired_card_in_hand': True, 'no_sis_alert': True, 'has_separate_uniform_visa': False, 'has_valid_etias': False, 'is_annex_ii_visa_exempt': False, 'within_90_180_budget': False, 'direct_issuing_ms_border': False, 'same_italian_bcp_reentry': True, 'days_since_receipt_issued': 20, 'traveled_outside_issuing_ms': True, 'external_schengen_reentry_allowed_a': True, 'external_schengen_reentry_allowed_b': False, 'regime_matrix_14_cells': [{'regime': 'DE_81_4', 'direct_issuing_ms_border': True, 'has_prior_expired_permit': True, 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'DE_81_4', 'direct_issuing_ms_border': False, 'has_prior_expired_permit': True, 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED_TRANSIT_SBC_ART6_5_A', 'agreed': True}, {'regime': 'DE_81_3', 'direct_issuing_ms_border': True, 'has_prior_expired_permit': False, 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'DE_81_3', 'direct_issuing_ms_border': False, 'has_prior_expired_permit': False, 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'FR_RECEPISSE_RENEWAL', 'direct_issuing_ms_border': True, 'has_prior_expired_permit': True, 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'FR_RECEPISSE_RENEWAL', 'direct_issuing_ms_border': False, 'has_prior_expired_permit': True, 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED_TRANSIT_SBC_ART6_5_A', 'agreed': True}, {'regime': 'IT_RICEVUTA', 'direct_issuing_ms_border': True, 'has_prior_expired_permit': True, 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'IT_RICEVUTA', 'direct_issuing_ms_border': False, 'has_prior_expired_permit': True, 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'ES_AUTORIZACION_REGRESO', 'direct_issuing_ms_border': True, 'has_prior_expired_permit': True, 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'ES_AUTORIZACION_REGRESO', 'direct_issuing_ms_border': False, 'has_prior_expired_permit': True, 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'PL_STEMPEL', 'direct_issuing_ms_border': True, 'has_prior_expired_permit': True, 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'PL_STEMPEL', 'direct_issuing_ms_border': False, 'has_prior_expired_permit': True, 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'HU_ITJI', 'direct_issuing_ms_border': True, 'has_prior_expired_permit': True, 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'HU_ITJI', 'direct_issuing_ms_border': False, 'has_prior_expired_permit': True, 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}], 'etias_visa_alignment_cells': [{'regime': 'DE_81_3', 'direct_issuing_ms_border': True, 'case': 'VISA_C_UNIFORM_ANNEX_I', 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'DE_81_3', 'direct_issuing_ms_border': True, 'case': 'ETIAS_AUTH_ANNEX_II_WITHIN_90_180', 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'DE_81_3', 'direct_issuing_ms_border': True, 'case': 'ETIAS_AUTH_ANNEX_I_FORBIDDEN', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'DE_81_3', 'direct_issuing_ms_border': True, 'case': 'ETIAS_AUTH_ANNEX_II_OVER_90_180', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'DE_81_3', 'direct_issuing_ms_border': True, 'case': 'NEITHER_VISA_NOR_ETIAS', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'IT_RICEVUTA', 'direct_issuing_ms_border': False, 'case': 'VISA_C_UNIFORM_ANNEX_I', 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'IT_RICEVUTA', 'direct_issuing_ms_border': False, 'case': 'ETIAS_AUTH_ANNEX_II_WITHIN_90_180', 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'IT_RICEVUTA', 'direct_issuing_ms_border': False, 'case': 'ETIAS_AUTH_ANNEX_I_FORBIDDEN', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'IT_RICEVUTA', 'direct_issuing_ms_border': False, 'case': 'ETIAS_AUTH_ANNEX_II_OVER_90_180', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'IT_RICEVUTA', 'direct_issuing_ms_border': False, 'case': 'NEITHER_VISA_NOR_ETIAS', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'PL_STEMPEL', 'direct_issuing_ms_border': True, 'case': 'VISA_C_UNIFORM_ANNEX_I', 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'PL_STEMPEL', 'direct_issuing_ms_border': True, 'case': 'ETIAS_AUTH_ANNEX_II_WITHIN_90_180', 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'PL_STEMPEL', 'direct_issuing_ms_border': True, 'case': 'ETIAS_AUTH_ANNEX_I_FORBIDDEN', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'PL_STEMPEL', 'direct_issuing_ms_border': True, 'case': 'ETIAS_AUTH_ANNEX_II_OVER_90_180', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'PL_STEMPEL', 'direct_issuing_ms_border': True, 'case': 'NEITHER_VISA_NOR_ETIAS', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'HU_ITJI', 'direct_issuing_ms_border': True, 'case': 'VISA_C_UNIFORM_ANNEX_I', 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'HU_ITJI', 'direct_issuing_ms_border': True, 'case': 'ETIAS_AUTH_ANNEX_II_WITHIN_90_180', 'z3_reentry_allowed': True, 'oracle_reentry_allowed': True, 'oracle_outcome': 'ADMITTED', 'agreed': True}, {'regime': 'HU_ITJI', 'direct_issuing_ms_border': True, 'case': 'ETIAS_AUTH_ANNEX_I_FORBIDDEN', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'HU_ITJI', 'direct_issuing_ms_border': True, 'case': 'ETIAS_AUTH_ANNEX_II_OVER_90_180', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'regime': 'HU_ITJI', 'direct_issuing_ms_border': True, 'case': 'NEITHER_VISA_NOR_ETIAS', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}], 'precision_differential_cells': [{'check': 'IT_RICEVUTA_DIFFERENT_BCP', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'check': 'ES_AUTORIZACION_REGRESO_DAY_95_EXPIRED', 'z3_reentry_allowed': False, 'oracle_reentry_allowed': False, 'oracle_outcome': 'REFUSED_BORDER_CHECK', 'agreed': True}, {'check': 'PL_STEMPEL_POST_EXIT_CERTIFICATE_INTACT', 'z3_expected_intact': True, 'z3_query_sat': True, 'oracle_certificate_intact': True, 'oracle_doc_status': 'VALID', 'agreed': True}, {'check': 'HU_ITJI_POST_EXIT_CERTIFICATE_INTACT', 'z3_expected_intact': False, 'z3_query_sat': True, 'oracle_certificate_intact': False, 'oracle_doc_status': 'REVOKED_EX_NUNC', 'agreed': True}]}
```

### Step-by-Step Exploratory Trace
1. **Step 0** `Exit` (country=`MS_A`, actor=`BORDER_MS_A`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`10`, t_service=`10`, t_db_visible=`10`, t_exec=`10`): [DE_81_4] Renewing TCN exits issuing MS_A outside Schengen.
1. **Step 1** `Enter` (country=`MS_B`, actor=`BORDER_MS_B`, provenance=`LAWFUL_STATUTORY_ACT`, t_effect=`20`, t_service=`20`, t_db_visible=`20`, t_exec=`20`): [DE_81_4] Attempts re-entry at MS_B (third-MS hub transit).

**Comparison Regime B Trace**:
- **Step 0** `Exit`: [IT_RICEVUTA] Renewing TCN exits issuing MS_A outside Schengen.
- **Step 1** `Enter`: [IT_RICEVUTA] Attempts re-entry at MS_B (third-MS hub transit).
- **Divergence Observed in Oracle**: Regime A=`ADMITTED_TRANSIT_SBC_ART6_5_A` vs Regime B=`REFUSED_BORDER_CHECK` (14/14 regime matrix + 20/20 ETIAS/Visa + 4/4 precision cells agreed)

### Formal Research Questions for Agents 01 & 02
- [ ] Under SBC Art. 2(16)(b) and Art. 39 Annex 22, when an identically situated timely-renewing TCN holds a domestically lawful provisional document (e.g., IT ricevuta under TUI Art. 5(9-bis) / Nota 400/C/2006 same-BCP rule or ES autorización de regreso under RD 1155/2024 Art. 5 90-day cap), does lack of Annex 22 notification lawfully expose the traveler to hub-airport transit refusal in MS-B (and enclave containment traps in Campione d'Italia / Llívia)?
- [ ] Under PL Art. 108 (domestic stay preserved post-exit, no re-entry right) vs HU Btátv. 20. § (5) (exit extinguishes validity / border surrender of ITJI), how does EES exit registration interact with domestic renewal continuity if the TCN inadvertently exits Schengen or transits a juxtaposed border?
- [ ] Would uniform EU-wide Annex 22 notification of timely-renewal receipts (without exit-surrender rules) eliminate cross-border renewal asymmetry under CISA Art. 21 and SBC Art. 6(5)(a)?

---
