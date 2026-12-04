# Dynamic Multi-Step Stateful 50-Jurisdiction Z3 Bounded Model Checker Report

> **Governance Status**: `EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING` (`HYPOTHETICAL_PENDING_REVIEW`)
> **Charter Standard**: `PROJECT_CHARTER.md v2.1.0 §7 (DEC-028)`
> **Scope & Open-Horizon Disclosure**: Bounded search over depths k=1..6, max_per_bucket=10, and encoded 64-field state transitions across 50 jurisdiction profiles. EXHAUSTED_UNSAT at depth k proves absence only within depth k and the encoded model; BUDGET_CAP_REACHED means enumeration stopped at the per-bucket cap, NOT exhaustion; chains at depth > max_depth or outside modeled statutes remain unexplored.

## 1. Search Architecture & Differential Verification Summary

- **Jurisdictions Modeled**: `50 / 50` (`AT..THIRD-BILAT` via `jurisdiction_profiles_50.py`)
- **State Vector Width**: `64` explicit symbolic fields carried forward across `S[0] -> ... -> S[k]`
- **Action Alphabet**: `12` free symbolic actions (`0..11`) × `50` jurisdictions × dynamic `dt ∈ [0..110]`
- **Z3 Version**: `4.15.4`
- **Depths Searched**: `k = 1..6` (extensible to arbitrary `k > 6`)
- **Total Solver Checks**: `199` (`SAT=192`, `UNSAT=7`, `UNKNOWN=0`)
- **Total Wall-Clock Runtime**: `8.0653s`
- **Zero-Z3 Python Differential Replay**: `192/192` traces verified across `961` state snapshots (`0` mismatches, **100.0%** exact field-by-field agreement)

## 2. Per-Depth (`k = 1..N`) × 4-Category Discovery Matrix

| Depth | Outcome Category | SAT Count | UNSAT Checks | UNKNOWN | Termination Reason | Runtime (s) |
|---|---|---:|---:|---:|---|---:|
| `k=1` | `LAWFUL_NORMAL_TRAJECTORY` | 7 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0513 |
| `k=1` | `ADMIN_FRICTION_TRAJECTORY` | 2 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0098 |
| `k=1` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 0 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0006 |
| `k=1` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 2 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0084 |
| `k=2` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1294 |
| `k=2` | `ADMIN_FRICTION_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1377 |
| `k=2` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 1 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0088 |
| `k=2` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 4 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.0448 |
| `k=3` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1668 |
| `k=3` | `ADMIN_FRICTION_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1279 |
| `k=3` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 6 | 1 | 0 | `EXHAUSTED_UNSAT` | 0.1089 |
| `k=3` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1594 |
| `k=4` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.201 |
| `k=4` | `ADMIN_FRICTION_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1573 |
| `k=4` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.2422 |
| `k=4` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.1868 |
| `k=5` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.2731 |
| `k=5` | `ADMIN_FRICTION_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.258 |
| `k=5` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.2115 |
| `k=5` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.369 |
| `k=6` | `LAWFUL_NORMAL_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.2739 |
| `k=6` | `ADMIN_FRICTION_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.2794 |
| `k=6` | `SYSTEM_DATA_ERROR_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.3809 |
| `k=6` | `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY` | 10 | 0 | 0 | `BUDGET_CAP_REACHED` | 0.2657 |

## 3. Highlighted Genuine Multi-Step Emergent Chains (`k = 4, 5, 6`)

All traces below satisfy `emerges_strictly_at_step_k` (verified in pure Python: clean prior to step `k`, emerging strictly at step `k`).

### Depth `k = 4` Emergent Chains

#### `BMC_K4_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> REVOKE_PERMIT_AND_SIS_ALERT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `LT -> LT -> LT -> EE` (total elapsed `0d`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`LT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`LT`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`LT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`LT`, clock=0d, actual_days=0d | ees_days=0, PROV(LT, mode=0)
  - `E[3]` **REVOKE_PERMIT_AND_SIS_ALERT**(`LT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`LT`, clock=0d, actual_days=0d | ees_days=0, PROV(LT, mode=0), SIS(LT, susp_not_del=False), REMOVAL_EXPOSED
  - `E[4]` **ENTER_JURISDICTION**(`EE`, dt=0d, gainful=True) [UNLAWFUL_ADMIN_ACT] -> `S[4]`: loc=`LT`, clock=0d, actual_days=0d | ees_days=0, PROV(LT, mode=0), SIS(LT, susp_not_del=False), BORDER_REFUSED, REMOVAL_EXPOSED, LEGAL_CONFLICT

#### `BMC_K4_LEGAL__02` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> RENEW_PASSPORT_TRANSLIT_DRIFT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `LT -> LT -> LT -> EE` (total elapsed `0d`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`LT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`LT`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`LT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`LT`, clock=0d, actual_days=0d | ees_days=0, PROV(LT, mode=0)
  - `E[3]` **RENEW_PASSPORT_TRANSLIT_DRIFT**(`LT`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[3]`: loc=`LT`, clock=0d, actual_days=0d | ees_days=0, PROV(LT, mode=0), MID_YELLOW, ADMIN_FRICTION
  - `E[4]` **ENTER_JURISDICTION**(`EE`, dt=0d, gainful=True) [UNLAWFUL_ADMIN_ACT] -> `S[4]`: loc=`LT`, clock=0d, actual_days=0d | ees_days=0, PROV(LT, mode=0), MID_YELLOW, BORDER_REFUSED, LEGAL_CONFLICT, ADMIN_FRICTION

#### `BMC_K4_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> WAIT_STAY -> APPLY_RENEWAL_OR_PERMIT -> REVOKE_PERMIT_AND_SIS_ALERT`
- **Jurisdiction Chain**: `DK -> DK -> DK -> NL` (total elapsed `92d`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_DOUBLE_ENTRY`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`DK`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **WAIT_STAY**(`DK`, dt=87d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`DK`, clock=87d, actual_days=87d | ees_days=87
  - `E[3]` **APPLY_RENEWAL_OR_PERMIT**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`DK`, clock=87d, actual_days=87d | ees_days=87, PROV(DK, mode=0)
  - `E[4]` **REVOKE_PERMIT_AND_SIS_ALERT**(`NL`, dt=5d) [DATA_ERROR_OR_OMISSION] -> `S[4]`: loc=`DK`, clock=92d, actual_days=92d | ees_days=92, EES_OVERSTAY_FLAG, PROV(DK, mode=0), SIS(NL, susp_not_del=False), SYS_DATA_ERR

#### `BMC_K4_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> WAIT_STAY -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT`
- **Jurisdiction Chain**: `DK -> DK -> DK -> DK` (total elapsed `94d`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_DOUBLE_ENTRY`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`DK`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **WAIT_STAY**(`DK`, dt=90d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`DK`, clock=90d, actual_days=90d | ees_days=90
  - `E[3]` **APPLY_RENEWAL_OR_PERMIT**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`DK`, clock=90d, actual_days=90d | ees_days=90, PROV(DK, mode=0)
  - `E[4]` **GRANT_RESIDENCE_PERMIT**(`DK`, dt=4d) [DATA_ERROR_OR_OMISSION] -> `S[4]`: loc=`DK`, clock=94d, actual_days=94d | ees_days=94, EES_OVERSTAY_FLAG, RP(DK, uniform=True), SYS_DATA_ERR

#### `BMC_K4_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `GRANT_RESIDENCE_PERMIT -> ENTER_JURISDICTION -> EXIT_JURISDICTION -> REVOKE_PERMIT_AND_SIS_ALERT`
- **Jurisdiction Chain**: `MC -> DK -> NL-OCT -> MC` (total elapsed `1d`)
  - `S[0]` (Clean Init): class=`MICROSTATE_ART2_3_G_NATIONAL`, visa=`NONE`, loc=`MC`, clock=`0`, schengen_days=`0`
  - `E[1]` **GRANT_RESIDENCE_PERMIT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MC`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[2]` **ENTER_JURISDICTION**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`DK`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[3]` **EXIT_JURISDICTION**(`NL-OCT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`NL-OCT`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[4]` **REVOKE_PERMIT_AND_SIS_ALERT**(`MC`, dt=1d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`NL-OCT`, clock=1d, actual_days=0d | SIS(MC, susp_not_del=False)

#### `BMC_K4_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `GRANT_RESIDENCE_PERMIT -> ENTER_JURISDICTION -> EXIT_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `MC -> DK -> THIRD-BILAT -> GR-ATHOS` (total elapsed `0d`)
  - `S[0]` (Clean Init): class=`MICROSTATE_ART2_3_G_NATIONAL`, visa=`NONE`, loc=`MC`, clock=`0`, schengen_days=`0`
  - `E[1]` **GRANT_RESIDENCE_PERMIT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MC`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[2]` **ENTER_JURISDICTION**(`DK`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`DK`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[3]` **EXIT_JURISDICTION**(`THIRD-BILAT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`THIRD-BILAT`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[4]` **ENTER_JURISDICTION**(`GR-ATHOS`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[4]`: loc=`THIRD-BILAT`, clock=0d, actual_days=0d | RP(MC, uniform=True), BORDER_REFUSED, ADMIN_FRICTION

### Depth `k = 5` Emergent Chains

#### `BMC_K5_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> REVOKE_PERMIT_AND_SIS_ALERT -> GRANT_RESIDENCE_PERMIT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `MC -> MC -> MC -> MC -> GR-ATHOS` (total elapsed `4d`)
  - `S[0]` (Clean Init): class=`DIR_2004_38_FAMILY_TCN`, visa=`DIR2004_38_RESIDENCE_CARD`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0, PROV(MC, mode=0)
  - `E[3]` **REVOKE_PERMIT_AND_SIS_ALERT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0, PROV(MC, mode=0), SIS(MC, susp_not_del=False), REMOVAL_EXPOSED
  - `E[4]` **GRANT_RESIDENCE_PERMIT**(`MC`, dt=4d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`MC`, clock=4d, actual_days=4d | ees_days=4, RP(MC, uniform=True), SIS(MC, susp_not_del=False), REMOVAL_EXPOSED
  - `E[5]` **ENTER_JURISDICTION**(`GR-ATHOS`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[5]`: loc=`MC`, clock=4d, actual_days=4d | ees_days=4, RP(MC, uniform=True), SIS(MC, susp_not_del=False), BORDER_REFUSED, REMOVAL_EXPOSED, LEGAL_CONFLICT, ADMIN_FRICTION

#### `BMC_K5_LEGAL__02` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> GRANT_RESIDENCE_PERMIT -> REVOKE_PERMIT_AND_SIS_ALERT -> GRANT_RESIDENCE_PERMIT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `MC -> MC -> MC -> MC -> GR-ATHOS` (total elapsed `3d`)
  - `S[0]` (Clean Init): class=`DIR_2004_38_FAMILY_TCN`, visa=`DIR2004_38_RESIDENCE_CARD`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **GRANT_RESIDENCE_PERMIT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0, RP(MC, uniform=True)
  - `E[3]` **REVOKE_PERMIT_AND_SIS_ALERT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0, SIS(MC, susp_not_del=False), REMOVAL_EXPOSED
  - `E[4]` **GRANT_RESIDENCE_PERMIT**(`MC`, dt=3d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`MC`, clock=3d, actual_days=3d | ees_days=3, RP(MC, uniform=True), SIS(MC, susp_not_del=False), REMOVAL_EXPOSED
  - `E[5]` **ENTER_JURISDICTION**(`GR-ATHOS`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[5]`: loc=`MC`, clock=3d, actual_days=3d | ees_days=3, RP(MC, uniform=True), SIS(MC, susp_not_del=False), BORDER_REFUSED, REMOVAL_EXPOSED, LEGAL_CONFLICT, ADMIN_FRICTION

#### `BMC_K5_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `CARRIER_PRE_BOARD_CHECK -> ENTER_JURISDICTION -> RENEW_PASSPORT_TRANSLIT_DRIFT -> GRANT_CISA20_2_BILATERAL_EXT -> WAIT_STAY`
- **Jurisdiction Chain**: `FI -> FI -> FI -> FI -> FI` (total elapsed `91d`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **CARRIER_PRE_BOARD_CHECK**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`THIRD-BILAT`, clock=0d, actual_days=0d | clean
  - `E[2]` **ENTER_JURISDICTION**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`FI`, clock=0d, actual_days=0d | ees_days=0
  - `E[3]` **RENEW_PASSPORT_TRANSLIT_DRIFT**(`FI`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[3]`: loc=`FI`, clock=0d, actual_days=0d | ees_days=0, MID_YELLOW, ADMIN_FRICTION
  - `E[4]` **GRANT_CISA20_2_BILATERAL_EXT**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`FI`, clock=0d, actual_days=0d | ees_days=0, CISA_EXT(FI), MID_YELLOW, ADMIN_FRICTION
  - `E[5]` **WAIT_STAY**(`FI`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[5]`: loc=`FI`, clock=91d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, CISA_EXT(FI), MID_YELLOW, SYS_DATA_ERR, ADMIN_FRICTION

#### `BMC_K5_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> ENTER_JURISDICTION -> RENEW_PASSPORT_TRANSLIT_DRIFT -> GRANT_CISA20_2_BILATERAL_EXT -> WAIT_STAY`
- **Jurisdiction Chain**: `GR-ATHOS -> FI -> FI -> FI -> FI` (total elapsed `91d`)
  - `S[0]` (Clean Init): class=`ANNEX_II_VISA_EXEMPT`, visa=`NONE`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`GR-ATHOS`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[1]`: loc=`THIRD-BILAT`, clock=0d, actual_days=0d | BORDER_REFUSED, ADMIN_FRICTION
  - `E[2]` **ENTER_JURISDICTION**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`FI`, clock=0d, actual_days=0d | ees_days=0, ADMIN_FRICTION
  - `E[3]` **RENEW_PASSPORT_TRANSLIT_DRIFT**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`FI`, clock=0d, actual_days=0d | ees_days=0, MID_YELLOW, ADMIN_FRICTION
  - `E[4]` **GRANT_CISA20_2_BILATERAL_EXT**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`FI`, clock=0d, actual_days=0d | ees_days=0, CISA_EXT(FI), MID_YELLOW, ADMIN_FRICTION
  - `E[5]` **WAIT_STAY**(`FI`, dt=91d) [DATA_ERROR_OR_OMISSION] -> `S[5]`: loc=`FI`, clock=91d, actual_days=91d | ees_days=91, EES_OVERSTAY_FLAG, CISA_EXT(FI), MID_YELLOW, SYS_DATA_ERR, ADMIN_FRICTION

#### `BMC_K5_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> EXIT_JURISDICTION -> GRANT_RESIDENCE_PERMIT -> REVOKE_PERMIT_AND_SIS_ALERT`
- **Jurisdiction Chain**: `FI -> FI -> SM -> FI -> FI` (total elapsed `5d`)
  - `S[0]` (Clean Init): class=`MICROSTATE_ART2_3_G_NATIONAL`, visa=`NONE`, loc=`MC`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`FI`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`FI`, clock=0d, actual_days=0d | PROV(FI, mode=0)
  - `E[3]` **EXIT_JURISDICTION**(`SM`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`SM`, clock=0d, actual_days=0d | PROV(FI, mode=0)
  - `E[4]` **GRANT_RESIDENCE_PERMIT**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`SM`, clock=0d, actual_days=0d | RP(FI, uniform=True)
  - `E[5]` **REVOKE_PERMIT_AND_SIS_ALERT**(`FI`, dt=5d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`SM`, clock=5d, actual_days=0d | SIS(FI, susp_not_del=False)

#### `BMC_K5_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> WAIT_STAY -> GRANT_RESIDENCE_PERMIT -> REVOKE_PERMIT_AND_SIS_ALERT`
- **Jurisdiction Chain**: `FI -> FI -> FI -> FI -> FI` (total elapsed `38d`)
  - `S[0]` (Clean Init): class=`MICROSTATE_ART2_3_G_NATIONAL`, visa=`NONE`, loc=`MC`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`FI`, clock=0d, actual_days=0d | clean
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`FI`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`FI`, clock=0d, actual_days=0d | PROV(FI, mode=0)
  - `E[3]` **WAIT_STAY**(`FI`, dt=31d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`FI`, clock=31d, actual_days=31d | PROV(FI, mode=0)
  - `E[4]` **GRANT_RESIDENCE_PERMIT**(`FI`, dt=2d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`FI`, clock=33d, actual_days=33d | RP(FI, uniform=True)
  - `E[5]` **REVOKE_PERMIT_AND_SIS_ALERT**(`FI`, dt=5d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`FI`, clock=38d, actual_days=38d | SIS(FI, susp_not_del=False), REMOVAL_EXPOSED

### Depth `k = 6` Emergent Chains

#### `BMC_K6_LEGAL__01` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> REVOKE_PERMIT_AND_SIS_ALERT -> APPLY_RENEWAL_OR_PERMIT -> APPEAL_AND_JUDICIAL_SUSPENSION -> CARRIER_PRE_BOARD_CHECK`
- **Jurisdiction Chain**: `ES -> IE -> ES-LLIVIA -> IE -> SE -> ES` (total elapsed `2d`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **EXIT_JURISDICTION**(`IE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`IE`, clock=0d, actual_days=0d | clean
  - `E[3]` **REVOKE_PERMIT_AND_SIS_ALERT**(`ES-LLIVIA`, dt=1d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`IE`, clock=1d, actual_days=0d | SIS(ES-LLIVIA, susp_not_del=False)
  - `E[4]` **APPLY_RENEWAL_OR_PERMIT**(`IE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`IE`, clock=1d, actual_days=0d | PROV(IE, mode=0), SIS(ES-LLIVIA, susp_not_del=False)
  - `E[5]` **APPEAL_AND_JUDICIAL_SUSPENSION**(`SE`, dt=1d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[5]`: loc=`IE`, clock=2d, actual_days=0d | PROV(IE, mode=0), SIS(ES-LLIVIA, susp_not_del=True), ADMIN_FRICTION
  - `E[6]` **CARRIER_PRE_BOARD_CHECK**(`ES`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[6]`: loc=`IE`, clock=2d, actual_days=0d | PROV(IE, mode=0), SIS(ES-LLIVIA, susp_not_del=True), CARRIER_BLOCKED, STRANDED, LEGAL_CONFLICT, ADMIN_FRICTION

#### `BMC_K6_LEGAL__02` — `LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> EXIT_JURISDICTION -> RENEW_PASSPORT_TRANSLIT_DRIFT -> APPLY_RENEWAL_OR_PERMIT -> GRANT_RESIDENCE_PERMIT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `ES -> IE -> IE -> IE -> IE -> MC` (total elapsed `0d`)
  - `S[0]` (Clean Init): class=`WA_OR_AFMP_BENEFICIARY`, visa=`GIBRALTAR_ES_ANNEX22_CARD`, loc=`UK-GI`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`ES`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`ES`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **EXIT_JURISDICTION**(`IE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`IE`, clock=0d, actual_days=0d | clean
  - `E[3]` **RENEW_PASSPORT_TRANSLIT_DRIFT**(`IE`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[3]`: loc=`IE`, clock=0d, actual_days=0d | MID_YELLOW, ADMIN_FRICTION
  - `E[4]` **APPLY_RENEWAL_OR_PERMIT**(`IE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`IE`, clock=0d, actual_days=0d | PROV(IE, mode=0), MID_YELLOW, ADMIN_FRICTION
  - `E[5]` **GRANT_RESIDENCE_PERMIT**(`IE`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`IE`, clock=0d, actual_days=0d | RP(IE, uniform=False), MID_YELLOW, ADMIN_FRICTION
  - `E[6]` **ENTER_JURISDICTION**(`MC`, dt=0d) [UNLAWFUL_ADMIN_ACT] -> `S[6]`: loc=`IE`, clock=0d, actual_days=0d | RP(IE, uniform=False), MID_YELLOW, BORDER_REFUSED, STRANDED, LEGAL_CONFLICT, ADMIN_FRICTION

#### `BMC_K6_SYSTEM_01` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> REVOKE_PERMIT_AND_SIS_ALERT -> GRANT_RESIDENCE_PERMIT -> EXIT_JURISDICTION -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `MC -> MC -> BG -> MC -> THIRD-BILAT -> GR-ATHOS` (total elapsed `6d`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_MULTI_ENTRY`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0, PROV(MC, mode=0)
  - `E[3]` **REVOKE_PERMIT_AND_SIS_ALERT**(`BG`, dt=1d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`MC`, clock=1d, actual_days=1d | ees_days=1, PROV(MC, mode=0), SIS(BG, susp_not_del=False)
  - `E[4]` **GRANT_RESIDENCE_PERMIT**(`MC`, dt=5d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`MC`, clock=6d, actual_days=6d | ees_days=6, RP(MC, uniform=True), SIS(BG, susp_not_del=False)
  - `E[5]` **EXIT_JURISDICTION**(`THIRD-BILAT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`THIRD-BILAT`, clock=6d, actual_days=6d | RP(MC, uniform=True), SIS(BG, susp_not_del=False)
  - `E[6]` **ENTER_JURISDICTION**(`GR-ATHOS`, dt=0d) [DATA_ERROR_OR_OMISSION] -> `S[6]`: loc=`THIRD-BILAT`, clock=6d, actual_days=6d | RP(MC, uniform=True), SIS(BG, susp_not_del=False), BORDER_REFUSED, SYS_DATA_ERR, ADMIN_FRICTION

#### `BMC_K6_SYSTEM_02` — `SYSTEM_DATA_ERROR_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> APPLY_RENEWAL_OR_PERMIT -> REVOKE_PERMIT_AND_SIS_ALERT -> GRANT_RESIDENCE_PERMIT -> RENEW_PASSPORT_TRANSLIT_DRIFT -> ENTER_JURISDICTION`
- **Jurisdiction Chain**: `MC -> MC -> BG -> MC -> MC -> GR-ATHOS` (total elapsed `6d`)
  - `S[0]` (Clean Init): class=`ANNEX_I_VISA_REQ`, visa=`UNIFORM_C_MULTI_ENTRY`, loc=`THIRD-BILAT`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0
  - `E[2]` **APPLY_RENEWAL_OR_PERMIT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`MC`, clock=0d, actual_days=0d | ees_days=0, PROV(MC, mode=0)
  - `E[3]` **REVOKE_PERMIT_AND_SIS_ALERT**(`BG`, dt=1d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`MC`, clock=1d, actual_days=1d | ees_days=1, PROV(MC, mode=0), SIS(BG, susp_not_del=False)
  - `E[4]` **GRANT_RESIDENCE_PERMIT**(`MC`, dt=5d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`MC`, clock=6d, actual_days=6d | ees_days=6, RP(MC, uniform=True), SIS(BG, susp_not_del=False)
  - `E[5]` **RENEW_PASSPORT_TRANSLIT_DRIFT**(`MC`, dt=0d) [INTERPRETIVE_DISPUTE_BRANCH] -> `S[5]`: loc=`MC`, clock=6d, actual_days=6d | ees_days=6, RP(MC, uniform=True), SIS(BG, susp_not_del=False), MID_YELLOW, ADMIN_FRICTION
  - `E[6]` **ENTER_JURISDICTION**(`GR-ATHOS`, dt=0d) [DATA_ERROR_OR_OMISSION] -> `S[6]`: loc=`MC`, clock=6d, actual_days=6d | ees_days=6, RP(MC, uniform=True), SIS(BG, susp_not_del=False), MID_YELLOW, BORDER_REFUSED, SYS_DATA_ERR, ADMIN_FRICTION

#### `BMC_K6_ADMIN__01` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `GRANT_RESIDENCE_PERMIT -> EXIT_JURISDICTION -> EXIT_JURISDICTION -> EXIT_JURISDICTION -> WAIT_STAY -> REVOKE_PERMIT_AND_SIS_ALERT`
- **Jurisdiction Chain**: `MC -> FR-OR -> NL-OCT -> THIRD-BILAT -> THIRD-BILAT -> MC` (total elapsed `60d`)
  - `S[0]` (Clean Init): class=`MICROSTATE_ART2_3_G_NATIONAL`, visa=`NONE`, loc=`MC`, clock=`0`, schengen_days=`0`
  - `E[1]` **GRANT_RESIDENCE_PERMIT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MC`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[2]` **EXIT_JURISDICTION**(`FR-OR`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`FR-OR`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[3]` **EXIT_JURISDICTION**(`NL-OCT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`NL-OCT`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[4]` **EXIT_JURISDICTION**(`THIRD-BILAT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`THIRD-BILAT`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[5]` **WAIT_STAY**(`THIRD-BILAT`, dt=59d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`THIRD-BILAT`, clock=59d, actual_days=0d | RP(MC, uniform=True)
  - `E[6]` **REVOKE_PERMIT_AND_SIS_ALERT**(`MC`, dt=1d) [LAWFUL_STATUTORY_ACT] -> `S[6]`: loc=`THIRD-BILAT`, clock=60d, actual_days=0d | SIS(MC, susp_not_del=False)

#### `BMC_K6_ADMIN__02` — `ADMIN_FRICTION_TRAJECTORY`
- **Action Chain**: `ENTER_JURISDICTION -> GRANT_RESIDENCE_PERMIT -> EXIT_JURISDICTION -> EXIT_JURISDICTION -> WAIT_STAY -> REVOKE_PERMIT_AND_SIS_ALERT`
- **Jurisdiction Chain**: `MC -> MC -> DK-FO -> THIRD-BILAT -> THIRD-BILAT -> MC` (total elapsed `18d`)
  - `S[0]` (Clean Init): class=`MICROSTATE_ART2_3_G_NATIONAL`, visa=`NONE`, loc=`SM`, clock=`0`, schengen_days=`0`
  - `E[1]` **ENTER_JURISDICTION**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[1]`: loc=`MC`, clock=0d, actual_days=0d | clean
  - `E[2]` **GRANT_RESIDENCE_PERMIT**(`MC`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[2]`: loc=`MC`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[3]` **EXIT_JURISDICTION**(`DK-FO`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[3]`: loc=`DK-FO`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[4]` **EXIT_JURISDICTION**(`THIRD-BILAT`, dt=0d) [LAWFUL_STATUTORY_ACT] -> `S[4]`: loc=`THIRD-BILAT`, clock=0d, actual_days=0d | RP(MC, uniform=True)
  - `E[5]` **WAIT_STAY**(`THIRD-BILAT`, dt=17d) [LAWFUL_STATUTORY_ACT] -> `S[5]`: loc=`THIRD-BILAT`, clock=17d, actual_days=0d | RP(MC, uniform=True)
  - `E[6]` **REVOKE_PERMIT_AND_SIS_ALERT**(`MC`, dt=1d) [LAWFUL_STATUTORY_ACT] -> `S[6]`: loc=`THIRD-BILAT`, clock=18d, actual_days=0d | SIS(MC, susp_not_del=False)

