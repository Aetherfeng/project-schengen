# Dynamic Multi-Step Stateful 50-Jurisdiction Z3 Bounded Model Checker Report (v2)

> **Governance Status**: `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING` (`HYPOTHETICAL_PENDING_REVIEW`)
> **Charter Standard**: `PROJECT_CHARTER.md v2.1.0 §7 (DEC-028)`
> **Scope & Open-Horizon Disclosure**: Bounded search over depths k=1..6, max_per_bucket=10, max_cegar_attempts_per_bucket=150, and encoded 78-field state transitions across 49 physical European jurisdictions + 1 external sentinel. EXHAUSTED_UNSAT proves absence only within depth k and the encoded model; BUDGET_CAP_REACHED / CEGAR_ATTEMPT_CAP_REACHED means enumeration stopped at the cap, NOT exhaustion; chains at depth > max_depth or outside modeled statutes remain unexplored.

## 1. Search Architecture & Differential Verification Summary

- **Jurisdictions Modeled**: `49` physical European territories (`AT..ES-LLIVIA`) + `1` `EXTERNAL_THIRD_COUNTRY` sentinel (`50` total slots; `THIRD-BILAT` eliminated as physical location)
- **State Vector Width**: `78` explicit symbolic fields carried forward across `S[0] -> ... -> S[k]`
- **Timelines Modeled**: `9` distinct active timestamps (`clock, t_application, t_decision, t_service, t_issue, t_sync_visible, t_pre_board_check, t_cutover, t_execution`)
- **Action Alphabet**: `12` free symbolic actions (`0..11`) × `50` slots × dynamic `dt ∈ [0..180]`
- **Z3 Version**: `4.15.4`
- **Depths Searched**: `k = 1..6` (extensible to arbitrary `k > 6`)
- **Total Solver Checks**: `2029` (`Accepted SAT=102`, `Raw SAT Candidates=2023`, `Rejected Reducible=1921`, `UNSAT=6`, `UNKNOWN=0`)
- **Total Wall-Clock Runtime**: `57.9739s`
- **Zero-Z3 Python Differential Replay**: `102/102` traces verified across `466` state snapshots (`0` mismatches, **100.0%** exact field-by-field agreement)
- **Single-Step Causal Irreducibility (`is_causally_irreducible`)**: `45/45` anomaly traces verified (**100.0%**)

## 2. Per-Depth (`k = 1..N`) × 4-Category Discovery Matrix

| Depth | Outcome Category | Accepted SAT | Raw SAT | Rejected Reducible | UNSAT Checks | UNKNOWN | Termination Reason | Runtime (s) |
|---|---|---:|---:|---:|---:|---:|---|---:|
| `k=1` | `LAWFUL_NORMAL_TRAJECTORY` | 7 | 7 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.053 |
| `k=1` | `ADMIN_FRICTION_TRAJECTORY` | 1 | 1 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0097 |
| `k=1` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 0 | 0 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0009 |
| `k=1` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 1 | 1 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0058 |
| `k=2` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1694 |
| `k=2` | `ADMIN_FRICTION_TRAJECTORY` | 9 | 13 | 4 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.1956 |
| `k=2` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 1 | 1 | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0339 |
| `k=2` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 0 | 150 | 150 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 1.282 |
| `k=3` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.3409 |
| `k=3` | `ADMIN_FRICTION_TRAJECTORY` | 4 | 150 | 146 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 2.6069 |
| `k=3` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 3 | 150 | 147 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 2.349 |
| `k=3` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 5 | 150 | 145 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 2.4083 |
| `k=4` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.4295 |
| `k=4` | `ADMIN_FRICTION_TRAJECTORY` | 0 | 150 | 150 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 4.0945 |
| `k=4` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 5 | 150 | 145 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 3.8045 |
| `k=4` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 6 | 150 | 144 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 3.2377 |
| `k=5` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.4183 |
| `k=5` | `ADMIN_FRICTION_TRAJECTORY` | 2 | 150 | 148 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 4.5913 |
| `k=5` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 3 | 150 | 147 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 4.5073 |
| `k=5` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 0 | 150 | 150 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 4.3964 |
| `k=6` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 10 | 0 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.6633 |
| `k=6` | `ADMIN_FRICTION_TRAJECTORY` | 0 | 150 | 150 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 4.9804 |
| `k=6` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 5 | 150 | 145 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 6.1173 |
| `k=6` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 0 | 150 | 150 | 0 | 0 | `CEGAR_ATTEMPT_CAP_REACHED` | 5.6392 |

## 3. Genuinely Causally Irreducible Multi-Step Emergent Chains (`k = 3, 4, 5, 6`)

Every non-lawful trace listed below satisfies BOTH `emerges_strictly_at_step_k` AND `is_causally_irreducible == True` (deleting ANY single step `i in 1..k` breaks a precondition or loses the target category).

### Depth `k = 3` Irreducible Chains

#### `BMC_K3_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> CARRIER_PRE_BOARD_CHECK`
- **Jurisdiction Chain**: `CY -> CY -> CH` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_MULTI_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`CY`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`CY`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`CY`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`CY`, clock=0d, actual_days=0d | PROV(CY, mode=0)
  - `E[3]` **CARRIER_PRE_BOARD_CHECK**(`CH`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[3]`: loc=`CY`, clock=0d, actual_days=0d | PROV(CY, mode=0), CARRIER_BLOCKED, STRANDED, LEGAL_CONFLICT

#### `BMC_K3_LEGAL__02` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> CARRIER_PRE_BOARD_CHECK`
- **Jurisdiction Chain**: `BG -> CY -> IS` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`DIR_2004_38_FAMILY_TCN`, visa=`DIR2004_38_RESIDENCE_CARD`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`BG`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`BG`, clock=0d, actual_days=0d | clean
  - `E[2]` **EXIT_JURISDICTION**(`CY`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`CY`, clock=0d, actual_days=0d | clean
  - `E[3]` **CARRIER_PRE_BOARD_CHECK**(`IS`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[3]`: loc=`CY`, clock=0d, actual_days=0d | CARRIER_BLOCKED, LEGAL_CONFLICT

#### `BMC_K3_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `IS -> DK-FO -> DK-FO` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_MULTI_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`IS`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`IS`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **EXIT_JURISDICTION**(`DK-FO`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`DK-FO`, clock=0d, actual_days=0d | ees_days=0
  - `E[3]` **WAIT_STAY**(`DK-FO`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[3]`: loc=`DK-FO`, clock=91d, actual_days=0d | ees_days=91, EES_OVERSTAY_FLAG, SYS_DATA_ERR

#### `BMC_K3_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> WAIT_STAY`
- **Jurisdiction Chain**: `ES -> ES -> ES` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0, PROV(ES, mode=2)
  - `E[3]` **WAIT_STAY**(`ES`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[3]`: loc=`ES`, clock=91d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, PROV(ES, mode=2), SYS_DATA_ERR

#### `BMC_K3_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `IE -> IE -> IS` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`IE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`IE`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`IE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`IE`, clock=0d, actual_days=0d | PROV(IE, mode=0)
  - `E[3]` **ENTER_JURISDICTION**(`IS`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[3]`: loc=`IE`, clock=0d, actual_days=0d | PROV(IE, mode=0), BORDER_REFUSED, STRANDED, ADMIN_FRICTION

#### `BMC_K3_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> RENEW_PASSPORT_TRANSLIT_DRIFT`
- **Jurisdiction Chain**: `ES -> AD -> AD` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **EXIT_JURISDICTION**(`AD`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`AD`, clock=0d, actual_days=0d | ees_days=0
  - `E[3]` **RENEW_PASSPORT_TRANSLIT_DRIFT**(`AD`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[3]`: loc=`AD`, clock=0d, actual_days=0d | ees_days=0, MID_YELLOW, ADMIN_FRICTION

### Depth `k = 4` Irreducible Chains

#### `BMC_K4_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> EXIT_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `ES -> ES -> AD -> FR` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | PROV(ES, mode=2)
  - `E[3]` **EXIT_JURISDICTION**(`AD`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`AD`, clock=0d, actual_days=0d | PROV(ES, mode=2)
  - `E[4]` **ENTER_JURISDICTION**(`FR`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[4]`: loc=`AD`, clock=0d, actual_days=0d | PROV(ES, mode=2), BORDER_REFUSED, STRANDED, LEGAL_CONFLICT, ADMIN_FRICTION

#### `BMC_K4_LEGAL__02` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> CARRIER_PRE_BOARD_CHECK`
- **Jurisdiction Chain**: `ES -> CY -> CY -> NO` (total elapsed `0d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | clean
  - `E[2]` **EXIT_JURISDICTION**(`CY`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`CY`, clock=0d, actual_days=0d | clean
  - `E[3]` **APPLY_RENEWAL_OR_PERMIT**(`CY`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`CY`, clock=0d, actual_days=0d | PROV(CY, mode=0)
  - `E[4]` **CARRIER_PRE_BOARD_CHECK**(`NO`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[4]`: loc=`CY`, clock=0d, actual_days=0d | PROV(CY, mode=0), CARRIER_BLOCKED, STRANDED, LEGAL_CONFLICT

#### `BMC_K4_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> WAIT_STAY -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT`
- **Jurisdiction Chain**: `MT -> MT -> MT -> MT` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_MULTI_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`MT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MT`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **WAIT_STAY**(`MT`, dt=90d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`MT`, clock=90d, actual_days=90d | ees_days=90
  - `E[3]` **APPLY_RENEWAL_OR_PERMIT**(`MT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`MT`, clock=90d, actual_days=90d | ees_days=90, PROV(MT, mode=0)
  - `E[4]` **GRANT_RESIDENCE_PERMIT**(`MT`, dt=1d) [DATA_ERROR_OR_OMISSION] -> `S[4]`: loc=`MT`, clock=91d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, RP(MT, uniform=True), SYS_DATA_ERR

#### `BMC_K4_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> WAIT_STAY -> APPLY_RENEWAL_OR_PERMIT -> WAIT_STAY`
- **Jurisdiction Chain**: `MT -> MT -> MT -> MT` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_MULTI_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`MT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MT`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **WAIT_STAY**(`MT`, dt=90d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`MT`, clock=90d, actual_days=90d | ees_days=90
  - `E[3]` **APPLY_RENEWAL_OR_PERMIT**(`MT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`MT`, clock=90d, actual_days=90d | ees_days=90, PROV(MT, mode=0)
  - `E[4]` **WAIT_STAY**(`MT`, dt=1d) [DATA_ERROR_OR_OMISSION] -> `S[4]`: loc=`MT`, clock=91d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, PROV(MT, mode=0), SYS_DATA_ERR

- **`ADMIN_FRICTION_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=4`).

### Depth `k = 5` Irreducible Chains

- **`LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=5`).

#### `BMC_K5_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> WAIT_STAY -> REVOKE_PERMIT_AND_SIS_ALERT`
- **Jurisdiction Chain**: `CH -> CH -> CH -> CH -> CH` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_SINGLE_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0, PROV(CH, mode=0)
  - `E[3]` **GRANT_RESIDENCE_PERMIT**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0, RP(CH, uniform=True)
  - `E[4]` **WAIT_STAY**(`CH`, dt=88d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[4]`: loc=`CH`, clock=88d, actual_days=88d | ees_days=88, RP(CH, uniform=True), ADMIN_FRICTION
  - `E[5]` **REVOKE_PERMIT_AND_SIS_ALERT**(`CH`, dt=3d) [DATA_ERROR_OR_OMISSION] -> `S[5]`: loc=`CH`, clock=91d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, SIS(CH, susp_not_del=False), REMOVAL_EXPOSED, SYS_DATA_ERR, ADMIN_FRICTION

#### `BMC_K5_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> ENTER_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `CH -> CH -> CH -> LI -> LI` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_SINGLE_ENTRY`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0, PROV(CH, mode=0)
  - `E[3]` **GRANT_RESIDENCE_PERMIT**(`CH`, dt=1d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`CH`, clock=1d, actual_days=1d | ees_days=1, RP(CH, uniform=True)
  - `E[4]` **ENTER_JURISDICTION**(`LI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`LI`, clock=1d, actual_days=1d | ees_days=1, RP(CH, uniform=True)
  - `E[5]` **WAIT_STAY**(`LI`, dt=90d) [DATA_ERROR_OR_OMISSION] -> `S[5]`: loc=`LI`, clock=91d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, RP(CH, uniform=True), SYS_DATA_ERR, ADMIN_FRICTION

#### `BMC_K5_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> ENTER_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `CH -> CH -> CH -> IT-CAMPIONE -> IT-CAMPIONE` (total elapsed `9d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`CH`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`CH`, clock=0d, actual_days=0d | ees_days=0, PROV(CH, mode=0)
  - `E[3]` **GRANT_RESIDENCE_PERMIT**(`CH`, dt=3d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`CH`, clock=3d, actual_days=3d | ees_days=3, RP(CH, uniform=True)
  - `E[4]` **ENTER_JURISDICTION**(`IT-CAMPIONE`, dt=0d, gainful=True) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`IT-CAMPIONE`, clock=3d, actual_days=3d | ees_days=3, RP(CH, uniform=True)
  - `E[5]` **WAIT_STAY**(`IT-CAMPIONE`, dt=6d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[5]`: loc=`IT-CAMPIONE`, clock=9d, actual_days=9d | ees_days=9, RP(CH, uniform=True), ADMIN_FRICTION

#### `BMC_K5_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> ENTER_JURISDICTION -> APPEAL_AND_JUDICIAL_SUSPENSION`
- **Jurisdiction Chain**: `NL-OCT -> NL-OCT -> NL-OCT -> NL -> NL` (total elapsed `10d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`DIR_2004_38_FAMILY_TCN`, visa=`DIR2004_38_RESIDENCE_CARD`, loc=`EXTERNAL_THIRD_COUNTRY`, clock=`0`, t_cutover=`10`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`NL-OCT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`NL-OCT`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`NL-OCT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`NL-OCT`, clock=0d, actual_days=0d | PROV(NL-OCT, mode=3)
  - `E[3]` **GRANT_RESIDENCE_PERMIT**(`NL-OCT`, dt=5d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`NL-OCT`, clock=5d, actual_days=0d | RP(NL-OCT, uniform=False)
  - `E[4]` **ENTER_JURISDICTION**(`NL`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`NL-OCT`, clock=5d, actual_days=0d | RP(NL-OCT, uniform=False), BORDER_REFUSED_LAWFUL
  - `E[5]` **APPEAL_AND_JUDICIAL_SUSPENSION**(`NL`, dt=5d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[5]`: loc=`NL-OCT`, clock=10d, actual_days=0d | RP(NL-OCT, uniform=False), BORDER_REFUSED_LAWFUL, ADMIN_FRICTION

### Depth `k = 6` Irreducible Chains

- **`LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=6`).

#### `BMC_K6_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> REVOKE_PERMIT_AND_SIS_ALERT -> EXIT_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `ES -> ES -> ES -> ES -> AD -> AD` (total elapsed `94d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0, PROV(ES, mode=2)
  - `E[3]` **GRANT_RESIDENCE_PERMIT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0, RP(ES, uniform=True)
  - `E[4]` **REVOKE_PERMIT_AND_SIS_ALERT**(`ES`, dt=4d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`ES`, clock=4d, actual_days=4d | ees_days=4, SIS(ES, susp_not_del=False), REMOVAL_EXPOSED
  - `E[5]` **EXIT_JURISDICTION**(`AD`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`AD`, clock=4d, actual_days=4d | ees_days=4, SIS(ES, susp_not_del=False), REMOVAL_EXPOSED
  - `E[6]` **WAIT_STAY**(`AD`, dt=90d) [DATA_ERROR_OR_OMISSION] -> `S[6]`: loc=`AD`, clock=94d, actual_days=0d | ees_days=94, EES_OVERSTAY_FLAG, SIS(ES, susp_not_del=False), REMOVAL_EXPOSED, SYS_DATA_ERR, ADMIN_FRICTION

#### `BMC_K6_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> WAIT_STAY -> EXIT_JURISDICTION -> WAIT_STAY`
- **Jurisdiction Chain**: `ES -> ES -> ES -> ES -> AD -> AD` (total elapsed `91d`, `causally_irreducible=True`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, t_cutover=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0, PROV(ES, mode=2)
  - `E[3]` **GRANT_RESIDENCE_PERMIT**(`ES`, dt=1d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`ES`, clock=1d, actual_days=1d | ees_days=1, RP(ES, uniform=True)
  - `E[4]` **WAIT_STAY**(`ES`, dt=78d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[4]`: loc=`ES`, clock=79d, actual_days=79d | ees_days=79, RP(ES, uniform=True), ADMIN_FRICTION
  - `E[5]` **EXIT_JURISDICTION**(`AD`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`AD`, clock=79d, actual_days=79d | ees_days=79, RP(ES, uniform=True), ADMIN_FRICTION
  - `E[6]` **WAIT_STAY**(`AD`, dt=12d) [DATA_ERROR_OR_OMISSION] -> `S[6]`: loc=`AD`, clock=91d, actual_days=79d | ees_days=91, EES_OVERSTAY_FLAG, RP(ES, uniform=True), SYS_DATA_ERR, ADMIN_FRICTION

- **`ADMIN_FRICTION_TRAJECTORY`**: `0` irreducible witnesses (`CEGAR_ATTEMPT_CAP_REACHED` at `k=6`).

