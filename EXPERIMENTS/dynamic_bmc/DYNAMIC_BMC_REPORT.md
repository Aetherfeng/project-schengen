# Dynamic Multi-Step Stateful 50-Jurisdiction Z3 Bounded Model Checker Report (v4)

> **Governance Status**: `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING` (`HYPOTHETICAL_PENDING_REVIEW`)
> **Charter Standard**: `PROJECT_CHARTER.md v2.1.0 §7 (DEC-028)`
> **Scope & Open-Horizon Disclosure**: Bounded search over depths k=1..6, max_per_bucket=10, max_cegar_attempts_per_bucket=(120 for k=1..3; 200 for k=4..6), and encoded 78-field state transitions across 49 physical European jurisdictions + 1 external sentinel. EXHAUSTED_UNSAT proves absence only within depth k and the encoded model; BUDGET_CAP_REACHED / CEGAR_ATTEMPT_CAP_REACHED means enumeration stopped at the cap, NOT exhaustion; chains at depth > max_depth or outside modeled statutes remain unexplored.

> **Publication boundary**: This is the archived raw search report. The 37/37 figure refers to the engine’s internal check. Round 11 found two further reductions. For the 5 + 1 + 11 dispositions, consult [the freeze record](V4_FREEZE.md) and [the trace register](V4_TRACE_DISPOSITION.csv).

## 1. Search Architecture & Differential Verification Summary

- **Jurisdictions Modeled**: `49` physical European territories (`AT..ES-LLIVIA`) + `1` `EXTERNAL_THIRD_COUNTRY` sentinel (`50` total slots; `THIRD-BILAT` eliminated as physical location)
- **State Vector Width**: `78` explicit symbolic fields carried forward across `S[0] -> ... -> S[k]`
- **Timelines Modeled**: `9` distinct active timestamps (`clock, t_application, t_decision, t_service, t_issue, t_sync_visible, t_pre_board_check, t_cutover, t_execution`)
- **Action Alphabet**: `12` free symbolic actions (`0..11`) × `50` slots × `dt ∈ [1..180]` for `WAIT_STAY` (`dt == 0` for all other actions)
- **Z3 Version**: `4.15.4`
- **Depths Searched**: `k = 1..6` (extensible to arbitrary `k > 6`)
- **Total Solver Checks**: `2346` (`Accepted SAT=93`, `Raw SAT Candidates=2339`, `Rejected Reducible=2246`, `UNSAT=7`, `UNKNOWN=0`)
- **Total Wall-Clock Runtime**: `98.2385s`
- **Zero-Z3 Python Differential Replay**: `93/93` traces verified across `424` state snapshots (`0` mismatches, **100.0%** exact field-by-field agreement)
- **Generalized Causal Irreducibility (`is_causally_irreducible`)**: `37/37` anomaly traces verified (**100.0%**)

## 2. Per-Depth (`k = 1..N`) × 4-Category Discovery Matrix

| Depth | Outcome Category | Accepted SAT | Raw SAT | Rejected Reducible | UNSAT Checks | UNKNOWN | Termination Reason | Runtime (s) |
|---|---|---:|---:|---:|---:|---:|---|---:|
| `k=1` | `LAWFUL_NORMAL_TRAJECTORY` | 6 | 6 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0622 |
| `k=1` | `ADMIN_FRICTION_TRAJECTORY` | 1 | 1 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.1769 |
| `k=1` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 0 | 0 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.1985 |
| `k=1` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 1 | 1 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.19 |
| `k=2` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1507 |
| `k=2` | `ADMIN_FRICTION_TRAJECTORY` | 6 | 10 | 4 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.8027 |
| `k=2` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 1 | 1 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.5527 |
| `k=2` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 0 | 120 | 120 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 1.7762 |
| `k=3` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.3004 |
| `k=3` | `ADMIN_FRICTION_TRAJECTORY` | 4 | 120 | 116 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 2.9686 |
| `k=3` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 3 | 120 | 117 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 2.6648 |
| `k=3` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 4 | 120 | 116 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 3.0367 |
| `k=4` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.4148 |
| `k=4` | `ADMIN_FRICTION_TRAJECTORY` | 7 | 200 | 193 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 7.0893 |
| `k=4` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 0 | 190 | 190 | 1 | 0 | `EXHAUSTED_UNSAT` | 6.2194 |
| `k=4` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 5 | 200 | 195 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 5.564 |
| `k=5` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.5223 |
| `k=5` | `ADMIN_FRICTION_TRAJECTORY` | 2 | 200 | 198 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 9.0877 |
| `k=5` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 0 | 200 | 200 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 8.7426 |
| `k=5` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 0 | 200 | 200 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 8.6912 |
| `k=6` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.78 |
| `k=6` | `ADMIN_FRICTION_TRAJECTORY` | 0 | 200 | 200 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 10.2705 |
| `k=6` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 0 | 200 | 200 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 11.0527 |
| `k=6` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 3 | 200 | 197 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 11.147 |

## 3. Genuinely Causally Irreducible Multi-Step Emergent Chains (`k = 3, 4, 5, 6`)

Every non-lawful trace listed below satisfies BOTH `emerges_strictly_at_step_k` AND generalized causal irreducibility (`is_causally_irreducible == True`: resists single-step deletion, wait-merging, 2/3-step detour collapse, and S[0]-origin collapse).

### Depth `k = 3` Irreducible Chains

#### `BMC_K3_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `ES -> ES-CM -> ES` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_SINGLE_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **EXIT_JURISDICTION**(`ES-CM`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES-CM`, clock=0d, actual_days=0d | clean
  - `E[3]` **ENTER_JURISDICTION**(`ES`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[3]`: loc=`ES-CM`, clock=0d, actual_days=0d | BORDER_REFUSED, STRANDED, LEGAL_CONFLICT

#### `BMC_K3_LEGAL__02` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> CARRIER_PRE_BOARD_CHECK`
- **Jurisdiction Chain**: `ES-CM -> ES-CM -> ES` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES-CM`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES-CM`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`ES-CM`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES-CM`, clock=0d, actual_days=0d | PROV(ES-CM, mode=0)
  - `E[3]` **CARRIER_PRE_BOARD_CHECK**(`ES`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[3]`: loc=`ES-CM`, clock=0d, actual_days=0d | PROV(ES-CM, mode=0), CARRIER_BLOCKED, STRANDED, LEGAL_CONFLICT

#### `BMC_K3_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `ES -> AD -> AD` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **EXIT_JURISDICTION**(`AD`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`AD`, clock=0d, actual_days=0d | ees_days=0
  - `E[3]` **WAIT_STAY**(`AD`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[3]`: loc=`AD`, clock=91d, actual_days=0d | ees_days=91, EES_OVERSTAY_FLAG, SYS_DATA_ERR

#### `BMC_K3_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> WAIT_STAY`
- **Jurisdiction Chain**: `ES -> ES -> ES` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0, PROV(ES, mode=2)
  - `E[3]` **WAIT_STAY**(`ES`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[3]`: loc=`ES`, clock=91d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, PROV(ES, mode=2), SYS_DATA_ERR

#### `BMC_K3_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> ENTER_JURISDICTION -> REVOKE_PERMIT_AND_SIS_ALERT`
- **Jurisdiction Chain**: `DE -> AT -> AT` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`TURKISH_SERVICE_PROVIDER`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`DE`, dt=0d, gainful=True) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`DE`, clock=0d, actual_days=0d | clean
  - `E[2]` **ENTER_JURISDICTION**(`AT`, dt=0d, gainful=True) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`AT`, clock=0d, actual_days=0d | clean
  - `E[3]` **REVOKE_PERMIT_AND_SIS_ALERT**(`AT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`AT`, clock=0d, actual_days=0d | SIS(AT, susp_not_del=False), REMOVAL_EXPOSED

#### `BMC_K3_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `IE -> IE -> CH` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`DIR_2004_38_FAMILY_TCN`, visa=`DIR2004_38_RESIDENCE_CARD`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`IE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`IE`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`IE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`IE`, clock=0d, actual_days=0d | PROV(IE, mode=0)
  - `E[3]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`IE`, clock=0d, actual_days=0d | PROV(IE, mode=0), BORDER_REFUSED, BORDER_REFUSED_LAWFUL, STRANDED

### Depth `k = 4` Irreducible Chains

#### `BMC_K4_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> ENTER_JURISDICTION -> REVOKE_PERMIT_AND_SIS_ALERT -> APPEAL_AND_JUDICIAL_SUSPENSION`
- **Jurisdiction Chain**: `AT -> LI -> LI -> LI` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`AT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`AT`, clock=0d, actual_days=0d | clean
  - `E[2]` **ENTER_JURISDICTION**(`LI`, dt=0d, gainful=True) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`LI`, clock=0d, actual_days=0d | clean
  - `E[3]` **REVOKE_PERMIT_AND_SIS_ALERT**(`LI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`LI`, clock=0d, actual_days=0d | SIS(LI, susp_not_del=False), REMOVAL_EXPOSED
  - `E[4]` **APPEAL_AND_JUDICIAL_SUSPENSION**(`LI`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[4]`: loc=`LI`, clock=0d, actual_days=0d | SIS(LI, susp_not_del=False), REMOVAL_EXPOSED, LEGAL_CONFLICT

#### `BMC_K4_LEGAL__02` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> CARRIER_PRE_BOARD_CHECK`
- **Jurisdiction Chain**: `ES -> ES-CM -> ES-CM -> DE` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **EXIT_JURISDICTION**(`ES-CM`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES-CM`, clock=0d, actual_days=0d | clean
  - `E[3]` **APPLY_RENEWAL_OR_PERMIT**(`ES-CM`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`ES-CM`, clock=0d, actual_days=0d | PROV(ES-CM, mode=0)
  - `E[4]` **CARRIER_PRE_BOARD_CHECK**(`DE`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[4]`: loc=`ES-CM`, clock=0d, actual_days=0d | PROV(ES-CM, mode=0), CARRIER_BLOCKED, STRANDED, LEGAL_CONFLICT

- **`SYSTEM_DATA_ERROR_TRAJECTORY`**: `0` irreducible witnesses (`EXHAUSTED_UNSAT` at `k=4`).

#### `BMC_K4_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> WAIT_STAY -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `DK -> DK -> DK -> CH` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_SINGLE_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`DK`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`DK`, clock=0d, actual_days=0d | PROV(DK, mode=0)
  - `E[3]` **WAIT_STAY**(`DK`, dt=91d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`DK`, clock=91d, actual_days=91d | PROV(DK, mode=0)
  - `E[4]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`DK`, clock=91d, actual_days=91d | PROV(DK, mode=0), BORDER_REFUSED, STRANDED

#### `BMC_K4_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> GRANT_CISA20_2_BILATERAL_EXT -> WAIT_STAY -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `DK -> DK -> DK -> CH` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`DK`, clock=0d, actual_days=0d | clean
  - `E[2]` **GRANT_CISA20_2_BILATERAL_EXT**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`DK`, clock=0d, actual_days=0d | CISA_EXT(DK)
  - `E[3]` **WAIT_STAY**(`DK`, dt=91d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`DK`, clock=91d, actual_days=91d | CISA_EXT(DK)
  - `E[4]` **ENTER_JURISDICTION**(`CH`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[4]`: loc=`CH`, clock=91d, actual_days=91d | ACTUAL_OVERSTAY, ADMIN_FRICTION

### Depth `k = 5` Irreducible Chains

- **`LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=5`).

- **`SYSTEM_DATA_ERROR_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=5`).

#### `BMC_K5_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> ENTER_JURISDICTION -> ENTER_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `FR-OR -> FR-OR -> FR -> GR -> GR-ATHOS` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`TURKISH_SERVICE_PROVIDER`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`FR-OR`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`FR-OR`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`FR-OR`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`FR-OR`, clock=0d, actual_days=0d | PROV(FR-OR, mode=1)
  - `E[3]` **ENTER_JURISDICTION**(`FR`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`FR`, clock=0d, actual_days=0d | PROV(FR-OR, mode=1)
  - `E[4]` **ENTER_JURISDICTION**(`GR`, dt=0d, gainful=True) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`GR`, clock=0d, actual_days=0d | PROV(FR-OR, mode=1)
  - `E[5]` **ENTER_JURISDICTION**(`GR-ATHOS`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[5]`: loc=`GR`, clock=0d, actual_days=0d | PROV(FR-OR, mode=1), BORDER_REFUSED, ADMIN_FRICTION

#### `BMC_K5_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> ENTER_JURISDICTION -> EXIT_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `ES-CM -> ES-CM -> ES -> EXTERNAL_THIRD_COUNTRY -> CH` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_SINGLE_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES-CM`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES-CM`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`ES-CM`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES-CM`, clock=0d, actual_days=0d | PROV(ES-CM, mode=0)
  - `E[3]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`ES`, clock=0d, actual_days=0d | PROV(ES-CM, mode=0)
  - `E[4]` **EXIT_JURISDICTION**(`EXTERNAL_THIRD_COUNTRY`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`EXTERNAL_THIRD_COUNTRY`, clock=0d, actual_days=0d | PROV(ES-CM, mode=0)
  - `E[5]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`EXTERNAL_THIRD_COUNTRY`, clock=0d, actual_days=0d | PROV(ES-CM, mode=0), BORDER_REFUSED, BORDER_REFUSED_LAWFUL, STRANDED

### Depth `k = 6` Irreducible Chains

#### `BMC_K6_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> EXIT_JURISDICTION -> REVOKE_PERMIT_AND_SIS_ALERT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `ES -> ES -> ES -> UK-GI -> ES -> NO` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`DIR_2004_38_FAMILY_TCN`, visa=`DIR2004_38_RESIDENCE_CARD`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | PROV(ES, mode=2)
  - `E[3]` **GRANT_RESIDENCE_PERMIT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`ES`, clock=0d, actual_days=0d | RP(ES, uniform=True)
  - `E[4]` **EXIT_JURISDICTION**(`UK-GI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`UK-GI`, clock=0d, actual_days=0d | RP(ES, uniform=True)
  - `E[5]` **REVOKE_PERMIT_AND_SIS_ALERT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`UK-GI`, clock=0d, actual_days=0d | SIS(ES, susp_not_del=False)
  - `E[6]` **ENTER_JURISDICTION**(`NO`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[6]`: loc=`UK-GI`, clock=0d, actual_days=0d | SIS(ES, susp_not_del=False), BORDER_REFUSED, LEGAL_CONFLICT

#### `BMC_K6_LEGAL__02` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> GRANT_CISA20_2_BILATERAL_EXT -> WAIT_STAY -> ENTER_JURISDICTION -> REVOKE_PERMIT_AND_SIS_ALERT -> APPEAL_AND_JUDICIAL_SUSPENSION`
- **Jurisdiction Chain**: `ES -> ES -> ES -> EE -> EE -> EE` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **GRANT_CISA20_2_BILATERAL_EXT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | CISA_EXT(ES)
  - `E[3]` **WAIT_STAY**(`ES`, dt=91d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`ES`, clock=91d, actual_days=91d | CISA_EXT(ES)
  - `E[4]` **ENTER_JURISDICTION**(`EE`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[4]`: loc=`EE`, clock=91d, actual_days=91d | ACTUAL_OVERSTAY, ADMIN_FRICTION
  - `E[5]` **REVOKE_PERMIT_AND_SIS_ALERT**(`EE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`EE`, clock=91d, actual_days=91d | ACTUAL_OVERSTAY, SIS(EE, susp_not_del=False), REMOVAL_EXPOSED, ADMIN_FRICTION
  - `E[6]` **APPEAL_AND_JUDICIAL_SUSPENSION**(`EE`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[6]`: loc=`EE`, clock=91d, actual_days=91d | ACTUAL_OVERSTAY, SIS(EE, susp_not_del=False), REMOVAL_EXPOSED, LEGAL_CONFLICT, ADMIN_FRICTION

- **`SYSTEM_DATA_ERROR_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=6`).

- **`ADMIN_FRICTION_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=6`).

