# Dynamic Multi-Step Stateful 50-Jurisdiction Z3 Bounded Model Checker Report (v3)

> **Governance Status**: `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING` (`HYPOTHETICAL_PENDING_REVIEW`)
> **Charter Standard**: `PROJECT_CHARTER.md v2.1.0 §7 (DEC-028)`
> **Scope & Open-Horizon Disclosure**: Bounded search over depths k=1..6, max_per_bucket=10, max_cegar_attempts_per_bucket=(120 for k=1..3; 200 for k=4..6), and encoded 78-field state transitions across 49 physical European jurisdictions + 1 external sentinel. EXHAUSTED_UNSAT proves absence only within depth k and the encoded model; BUDGET_CAP_REACHED / CEGAR_ATTEMPT_CAP_REACHED means enumeration stopped at the cap, NOT exhaustion; chains at depth > max_depth or outside modeled statutes remain unexplored.

## 1. Search Architecture & Differential Verification Summary

- **Jurisdictions Modeled**: `49` physical European territories (`AT..ES-LLIVIA`) + `1` `EXTERNAL_THIRD_COUNTRY` sentinel (`50` total slots; `THIRD-BILAT` eliminated as physical location)
- **State Vector Width**: `78` explicit symbolic fields carried forward across `S[0] -> ... -> S[k]`
- **Timelines Modeled**: `9` distinct active timestamps (`clock, t_application, t_decision, t_service, t_issue, t_sync_visible, t_pre_board_check, t_cutover, t_execution`)
- **Action Alphabet**: `12` free symbolic actions (`0..11`) × `50` slots × `dt ∈ [1..180]` for `WAIT_STAY` (`dt == 0` for all other actions)
- **Z3 Version**: `4.15.4`
- **Depths Searched**: `k = 1..6` (extensible to arbitrary `k > 6`)
- **Total Solver Checks**: `2344` (`Accepted SAT=83`, `Raw SAT Candidates=2337`, `Rejected Reducible=2254`, `UNSAT=7`, `UNKNOWN=0`)
- **Total Wall-Clock Runtime**: `88.8379s`
- **Zero-Z3 Python Differential Replay**: `83/83` traces verified across `378` state snapshots (`0` mismatches, **100.0%** exact field-by-field agreement)
- **Generalized Causal Irreducibility (`is_causally_irreducible`)**: `27/27` anomaly traces verified (**100.0%**)

## 2. Per-Depth (`k = 1..N`) × 4-Category Discovery Matrix

| Depth | Outcome Category | Accepted SAT | Raw SAT | Rejected Reducible | UNSAT Checks | UNKNOWN | Termination Reason | Runtime (s) |
|---|---|---:|---:|---:|---:|---:|---|---:|
| `k=1` | `LAWFUL_NORMAL_TRAJECTORY` | 6 | 6 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0649 |
| `k=1` | `ADMIN_FRICTION_TRAJECTORY` | 1 | 1 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.1849 |
| `k=1` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 0 | 0 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.164 |
| `k=1` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 1 | 1 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.1683 |
| `k=2` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1284 |
| `k=2` | `ADMIN_FRICTION_TRAJECTORY` | 6 | 8 | 2 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.6019 |
| `k=2` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 1 | 1 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.3655 |
| `k=2` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 0 | 120 | 120 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 1.3437 |
| `k=3` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1957 |
| `k=3` | `ADMIN_FRICTION_TRAJECTORY` | 4 | 120 | 116 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 2.8695 |
| `k=3` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 3 | 120 | 117 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 3.1341 |
| `k=3` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 1 | 120 | 119 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 2.5776 |
| `k=4` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.5155 |
| `k=4` | `ADMIN_FRICTION_TRAJECTORY` | 3 | 200 | 197 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 5.8365 |
| `k=4` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 0 | 190 | 190 | 1 | 0 | `EXHAUSTED_UNSAT` | 6.0516 |
| `k=4` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 1 | 200 | 199 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 5.3436 |
| `k=5` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.632 |
| `k=5` | `ADMIN_FRICTION_TRAJECTORY` | 2 | 200 | 198 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 8.205 |
| `k=5` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 0 | 200 | 200 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 8.42 |
| `k=5` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 1 | 200 | 199 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 7.0389 |
| `k=6` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.734 |
| `k=6` | `ADMIN_FRICTION_TRAJECTORY` | 0 | 200 | 200 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 8.5592 |
| `k=6` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 2 | 200 | 198 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 9.8617 |
| `k=6` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 1 | 200 | 199 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 9.497 |

## 3. Genuinely Causally Irreducible Multi-Step Emergent Chains (`k = 3, 4, 5, 6`)

Every non-lawful trace listed below satisfies BOTH `emerges_strictly_at_step_k` AND generalized causal irreducibility (`is_causally_irreducible == True`: resists single-step deletion, wait-merging, 2/3-step detour collapse, and S[0]-origin collapse).

### Depth `k = 3` Irreducible Chains

#### `BMC_K3_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `NO -> NO-SJ -> NO` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_SINGLE_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`NO`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`NO`, clock=0d, actual_days=0d | clean
  - `E[2]` **EXIT_JURISDICTION**(`NO-SJ`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`NO-SJ`, clock=0d, actual_days=0d | clean
  - `E[3]` **ENTER_JURISDICTION**(`NO`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[3]`: loc=`NO-SJ`, clock=0d, actual_days=0d | BORDER_REFUSED, STRANDED, LEGAL_CONFLICT

#### `BMC_K3_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `ES -> AD -> AD` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **EXIT_JURISDICTION**(`AD`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`AD`, clock=0d, actual_days=0d | ees_days=0
  - `E[3]` **WAIT_STAY**(`AD`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[3]`: loc=`AD`, clock=91d, actual_days=0d | ees_days=91, EES_OVERSTAY_FLAG, SYS_DATA_ERR

#### `BMC_K3_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> GRANT_CISA20_2_BILATERAL_EXT -> WAIT_STAY`
- **Jurisdiction Chain**: `IS -> IS -> IS` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`IS`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`IS`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **GRANT_CISA20_2_BILATERAL_EXT**(`IS`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`IS`, clock=0d, actual_days=0d | ees_days=0, CISA_EXT(IS)
  - `E[3]` **WAIT_STAY**(`IS`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[3]`: loc=`IS`, clock=91d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, CISA_EXT(IS), SYS_DATA_ERR

#### `BMC_K3_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> ENTER_JURISDICTION -> REVOKE_PERMIT_AND_SIS_ALERT`
- **Jurisdiction Chain**: `CH -> SK -> SK` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`CH`, clock=0d, actual_days=0d | clean
  - `E[2]` **ENTER_JURISDICTION**(`SK`, dt=0d, gainful=True) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`SK`, clock=0d, actual_days=0d | clean
  - `E[3]` **REVOKE_PERMIT_AND_SIS_ALERT**(`SK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`SK`, clock=0d, actual_days=0d | SIS(SK, susp_not_del=False), REMOVAL_EXPOSED

#### `BMC_K3_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `APPLY_RENEWAL_OR_PERMIT -> WAIT_STAY -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `MC -> MC -> FR` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`MICROSTATE_ART2_3_G_NATIONAL`, visa=`NONE`, loc=`MC`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **APPLY_RENEWAL_OR_PERMIT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MC`, clock=0d, actual_days=0d | PROV(MC, mode=0)
  - `E[2]` **WAIT_STAY**(`MC`, dt=91d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`MC`, clock=91d, actual_days=91d | PROV(MC, mode=0)
  - `E[3]` **ENTER_JURISDICTION**(`FR`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`MC`, clock=91d, actual_days=91d | PROV(MC, mode=0), BORDER_REFUSED, STRANDED

### Depth `k = 4` Irreducible Chains

#### `BMC_K4_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> EXIT_JURISDICTION`
- **Jurisdiction Chain**: `NL-OCT -> NL-OCT -> NL-OCT -> FR-OR` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_MULTI_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`NL-OCT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`NL-OCT`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`NL-OCT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`NL-OCT`, clock=0d, actual_days=0d | PROV(NL-OCT, mode=3)
  - `E[3]` **GRANT_RESIDENCE_PERMIT**(`NL-OCT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`NL-OCT`, clock=0d, actual_days=0d | RP(NL-OCT, uniform=False)
  - `E[4]` **EXIT_JURISDICTION**(`FR-OR`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[4]`: loc=`FR-OR`, clock=0d, actual_days=0d | STRANDED, LEGAL_CONFLICT

- **`SYSTEM_DATA_ERROR_TRAJECTORY`**: `0` irreducible witnesses (`EXHAUSTED_UNSAT` at `k=4`).

#### `BMC_K4_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> RENEW_PASSPORT_TRANSLIT_DRIFT -> EXIT_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `ES -> ES -> EXTERNAL_THIRD_COUNTRY -> NO` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **RENEW_PASSPORT_TRANSLIT_DRIFT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[3]` **EXIT_JURISDICTION**(`EXTERNAL_THIRD_COUNTRY`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`EXTERNAL_THIRD_COUNTRY`, clock=0d, actual_days=0d | clean
  - `E[4]` **ENTER_JURISDICTION**(`NO`, dt=0d, gainful=True) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[4]`: loc=`EXTERNAL_THIRD_COUNTRY`, clock=0d, actual_days=0d | BORDER_REFUSED, BORDER_REFUSED_LAWFUL, ADMIN_FRICTION

#### `BMC_K4_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> RENEW_PASSPORT_TRANSLIT_DRIFT -> EXIT_JURISDICTION -> CARRIER_PRE_BOARD_CHECK`
- **Jurisdiction Chain**: `ES -> ES -> ES-CM -> NO` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **RENEW_PASSPORT_TRANSLIT_DRIFT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[3]` **EXIT_JURISDICTION**(`ES-CM`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`ES-CM`, clock=0d, actual_days=0d | clean
  - `E[4]` **CARRIER_PRE_BOARD_CHECK**(`NO`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[4]`: loc=`ES-CM`, clock=0d, actual_days=0d | CARRIER_BLOCKED, ADMIN_FRICTION

### Depth `k = 5` Irreducible Chains

#### `BMC_K5_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> ENTER_JURISDICTION -> ENTER_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `IT -> IT -> CH -> DE-BUSINGEN -> CH` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`IT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`IT`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`IT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`IT`, clock=0d, actual_days=0d | ees_days=0, PROV(IT, mode=2)
  - `E[3]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0, PROV(IT, mode=2)
  - `E[4]` **ENTER_JURISDICTION**(`DE-BUSINGEN`, dt=0d, gainful=True) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`DE-BUSINGEN`, clock=0d, actual_days=0d | ees_days=0, PROV(IT, mode=2)
  - `E[5]` **ENTER_JURISDICTION**(`CH`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[5]`: loc=`DE-BUSINGEN`, clock=0d, actual_days=0d | ees_days=0, PROV(IT, mode=2), BORDER_REFUSED, STRANDED, LEGAL_CONFLICT

- **`SYSTEM_DATA_ERROR_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=5`).

#### `BMC_K5_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> GRANT_CISA20_2_BILATERAL_EXT -> ENTER_JURISDICTION -> ENTER_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `CH -> CH -> DE-BUSINGEN -> CH -> CH` (total elapsed `180d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **GRANT_CISA20_2_BILATERAL_EXT**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0, CISA_EXT(CH)
  - `E[3]` **ENTER_JURISDICTION**(`DE-BUSINGEN`, dt=0d, gainful=True) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`DE-BUSINGEN`, clock=0d, actual_days=0d | ees_days=0, CISA_EXT(CH)
  - `E[4]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0, CISA_EXT(CH)
  - `E[5]` **WAIT_STAY**(`CH`, dt=180d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`CH`, clock=180d, actual_days=180d | ees_days=180, EES_OVERSTAY_FLAG, CISA_EXT(CH)

#### `BMC_K5_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> RENEW_PASSPORT_TRANSLIT_DRIFT -> EXIT_JURISDICTION -> EXIT_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `FR -> FR -> FR-OR -> NL-OCT -> NL` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`FR`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`FR`, clock=0d, actual_days=0d | clean
  - `E[2]` **RENEW_PASSPORT_TRANSLIT_DRIFT**(`FR`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`FR`, clock=0d, actual_days=0d | clean
  - `E[3]` **EXIT_JURISDICTION**(`FR-OR`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`FR-OR`, clock=0d, actual_days=0d | clean
  - `E[4]` **EXIT_JURISDICTION**(`NL-OCT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`NL-OCT`, clock=0d, actual_days=0d | clean
  - `E[5]` **ENTER_JURISDICTION**(`NL`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[5]`: loc=`NL-OCT`, clock=0d, actual_days=0d | BORDER_REFUSED, ADMIN_FRICTION

### Depth `k = 6` Irreducible Chains

#### `BMC_K6_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> EXIT_JURISDICTION -> REVOKE_PERMIT_AND_SIS_ALERT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `NO -> NO -> NO -> EXTERNAL_THIRD_COUNTRY -> NO -> NO` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`DIR_2004_38_FAMILY_TCN`, visa=`DIR2004_38_RESIDENCE_CARD`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`NO`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`NO`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`NO`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`NO`, clock=0d, actual_days=0d | PROV(NO, mode=0)
  - `E[3]` **GRANT_RESIDENCE_PERMIT**(`NO`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`NO`, clock=0d, actual_days=0d | RP(NO, uniform=True)
  - `E[4]` **EXIT_JURISDICTION**(`EXTERNAL_THIRD_COUNTRY`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`EXTERNAL_THIRD_COUNTRY`, clock=0d, actual_days=0d | RP(NO, uniform=True)
  - `E[5]` **REVOKE_PERMIT_AND_SIS_ALERT**(`NO`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`EXTERNAL_THIRD_COUNTRY`, clock=0d, actual_days=0d | SIS(NO, susp_not_del=False)
  - `E[6]` **ENTER_JURISDICTION**(`NO`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[6]`: loc=`EXTERNAL_THIRD_COUNTRY`, clock=0d, actual_days=0d | SIS(NO, susp_not_del=False), BORDER_REFUSED, LEGAL_CONFLICT

#### `BMC_K6_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> GRANT_CISA20_2_BILATERAL_EXT -> EXIT_JURISDICTION -> WAIT_STAY -> ENTER_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `ES -> ES -> CY -> CY -> ES -> ES` (total elapsed `101d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **GRANT_CISA20_2_BILATERAL_EXT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | CISA_EXT(ES)
  - `E[3]` **EXIT_JURISDICTION**(`CY`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`CY`, clock=0d, actual_days=0d | CISA_EXT(ES)
  - `E[4]` **WAIT_STAY**(`CY`, dt=10d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`CY`, clock=10d, actual_days=0d | CISA_EXT(ES)
  - `E[5]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`ES`, clock=10d, actual_days=0d | ees_days=0, CISA_EXT(ES)
  - `E[6]` **WAIT_STAY**(`ES`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[6]`: loc=`ES`, clock=101d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, CISA_EXT(ES), SYS_DATA_ERR

#### `BMC_K6_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> EXIT_JURISDICTION -> WAIT_STAY -> ENTER_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `ES -> ES -> UK-GI -> UK-GI -> ES -> ES` (total elapsed `101d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | PROV(ES, mode=2)
  - `E[3]` **EXIT_JURISDICTION**(`UK-GI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`UK-GI`, clock=0d, actual_days=0d | PROV(ES, mode=2)
  - `E[4]` **WAIT_STAY**(`UK-GI`, dt=10d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`UK-GI`, clock=10d, actual_days=0d | PROV(ES, mode=2)
  - `E[5]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`ES`, clock=10d, actual_days=0d | ees_days=0, PROV(ES, mode=2)
  - `E[6]` **WAIT_STAY**(`ES`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[6]`: loc=`ES`, clock=101d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, PROV(ES, mode=2), SYS_DATA_ERR

- **`ADMIN_FRICTION_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=6`).

