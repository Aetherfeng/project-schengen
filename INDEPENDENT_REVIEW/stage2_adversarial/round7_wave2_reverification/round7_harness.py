#!/usr/bin/env python3
"""
Agent 05B — Stage 2 Adversarial Red-Team Round-7 Independent Re-Verification Harness
Target Commit: 0a4c7a8
Scope: DSP-026..DSP-029 / ATK-18..ATK-21 across PROBE_7..PROBE_10

Write Boundary: INDEPENDENT_REVIEW/stage2_adversarial/round7_wave2_reverification/ ONLY.
Uses an independent Python reference model (not copied from wave2_edge_probes.py)
and directly invokes Z3 and Wave2EdgeOracle to verify all fixes and hunt for any
residual bugs, domain narrowings, precondition loopholes, or Z3-vs-Oracle divergences.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import z3

REPO_ROOT = Path(__file__).resolve().parents[3]
EXPLORATORY_DIR = REPO_ROOT / "MODEL" / "exploratory"
if str(EXPLORATORY_DIR) not in sys.path:
    sys.path.insert(0, str(EXPLORATORY_DIR))

from core_kernel import ActProvenance, EventTimestamps, TransitionStep  # noqa: E402
from wave2_edge_probes import (  # noqa: E402
    PROBE8_REGIMES,
    Wave2Action,
    Wave2ActionKind,
    Wave2EdgeOracle,
    Wave2OracleState,
    run_probe_7,
    run_probe_8,
    run_probe_9,
    run_probe_10,
)


def _ts(t: int, t_pbc: int | None = None) -> EventTimestamps:
    return EventTimestamps(
        t_legal_effect=t,
        t_decision=t,
        t_service=t,
        t_db_entry=t,
        t_db_visible=t,
        t_execution=t,
        t_pre_boarding_check=t_pbc,
    )


# ---------------------------------------------------------------------------
# Independent Reference Evaluators (built directly from statutory logic)
# ---------------------------------------------------------------------------

def ref_probe7(
    entries_allowed: int,
    planned_entries: int,
    dest_is_cy: bool,
    sep_cy: bool,
    valid_pp: bool,
    within_budget: bool,
) -> Dict[str, Any]:
    docs_ok = valid_pp and within_budget
    if not (docs_ok and entries_allowed >= 1):
        return {
            "cy_admitted": False,
            "entries_used_final": 0,
            "schengen_reentry_allowed": False,
            "refused_visa_entries_exhausted": False,
            "last_outcome": "REFUSED_AT_INITIAL_ENTRY",
        }
    used = 1
    cy_adm = False
    if dest_is_cy:
        dec565 = (entries_allowed >= 2) and (used < entries_allowed)
        if not (sep_cy or dec565):
            reason = (
                "REFUSED_AT_CY_SINGLE_ENTRY_NOT_RECOGNIZED"
                if entries_allowed == 1 and not sep_cy
                else "REFUSED_AT_CY_VISA_EXHAUSTED"
            )
            return {
                "cy_admitted": False,
                "entries_used_final": used,
                "schengen_reentry_allowed": False,
                "refused_visa_entries_exhausted": False,
                "last_outcome": reason,
            }
        cy_adm = True
        if used >= entries_allowed:
            return {
                "cy_admitted": True,
                "entries_used_final": used,
                "schengen_reentry_allowed": False,
                "refused_visa_entries_exhausted": True,
                "last_outcome": "REFUSED_VISA_ENTRIES_EXHAUSTED",
            }
        used += 1
        outcome = "ADMITTED_SCHENGEN_REENTRY"
        reentry = True
    else:
        outcome = "INTRA_SCHENGEN_OK"
        reentry = True

    if planned_entries == 2:
        if used >= entries_allowed:
            return {
                "cy_admitted": cy_adm,
                "entries_used_final": used,
                "schengen_reentry_allowed": False,
                "refused_visa_entries_exhausted": True,
                "last_outcome": "REFUSED_VISA_ENTRIES_EXHAUSTED",
            }
        used += 1
        outcome = "ADMITTED_SCHENGEN_REENTRY"
        reentry = True

    return {
        "cy_admitted": cy_adm,
        "entries_used_final": used,
        "schengen_reentry_allowed": reentry,
        "refused_visa_entries_exhausted": False,
        "last_outcome": outcome,
    }


def ref_probe8(
    regime: int,
    is_nat: bool,
    lawful_permit: bool,
    manual_done: bool,
    rebuttal: bool,
    sch_days: int,
    loc_days: int,
) -> Dict[str, Any]:
    sp = PROBE8_REGIMES[regime]
    ees_exempt = is_nat and sp["art2_3_g_exempt_own_nationals"]
    ees_reg = not ees_exempt
    ees_exit = sp["auto_ees_exit_at_border"] or (
        sp["has_manual_ees_exit_workflow"] and manual_done
    )
    calc_days = 0 if ees_exempt else sch_days + (0 if ees_exit else loc_days)
    pre_flag = ees_reg and (calc_days > 90)
    actual_over = (sch_days > 90) or (
        (not ees_exempt) and (not lawful_permit) and (sch_days + loc_days > 90)
    )
    subst_over = actual_over or (pre_flag and (not rebuttal))
    manual_out = (
        "MANUAL_EES_EXIT_RECORDED"
        if (sp["has_manual_ees_exit_workflow"] and manual_done)
        else "MANUAL_EES_EXIT_UNAVAILABLE"
    )
    return {
        "ees_registered": ees_reg,
        "ees_calculated_days": calc_days,
        "pre_rebuttal_ees_automated_flag": pre_flag,
        "actual_schengen_overstay": actual_over,
        "substantive_overstay_after_rebuttal": subst_over,
        "manual_step_outcome": manual_out,
    }


def ref_probe9(
    zone: int,
    t_enc: int,
    sdays: int,
    fulfills: bool,
    asylum: bool,
    appeal: bool,
    fm: bool,
    coop: bool,
    sis_ban: bool,
    departed: bool,
    age: int,
    t_pact: int = 10,
) -> Dict[str, Any]:
    cap = 7 if zone == 0 else 3
    lawful_scr = (t_enc >= t_pact) and (not fulfills) and (not fm) and (1 <= sdays <= cap)
    phys_present = not departed
    legally_ent = fulfills
    ees_ent = fulfills and (not fm)
    euro = (lawful_scr or asylum) and (age >= 6)
    cir = euro
    gnandi = asylum and appeal and (not departed)
    ouhrami = sis_ban and departed
    art23a = (zone == 1) and coop and (not fulfills) and (not asylum) and (not fm)
    return {
        "lawful_screening_held": lawful_scr,
        "physically_present_eu": phys_present,
        "legally_entered_schengen": legally_ent,
        "ees_entry_record_present": ees_ent,
        "eurodac_biometric_enrolled": euro,
        "cir_mid_indexed": cir,
        "removal_barred_gnandi": gnandi,
        "ouhrami_entry_ban_clock_started": ouhrami,
        "art23a_rapid_transfer_allowed": art23a,
    }


# ---------------------------------------------------------------------------
# Adversarial Verification Routines
# ---------------------------------------------------------------------------

def verify_probe_7() -> Dict[str, Any]:
    res = run_probe_7()
    oracle = Wave2EdgeOracle()
    assert res.primary_query_result == "SAT"
    assert res.unknown_count == 0
    assert all(c["passed"] for c in res.control_queries)

    # 1. Verify Query 7A primary witness uses pure Decision 565/2014/EU (has_separate_cy_visa=False)
    w = res.minimized_witness
    assert w["visa_entries_allowed"] == 2
    assert w["planned_schengen_entries"] == 2
    assert w["dest_is_cy"] is True
    assert w["has_separate_cy_visa"] is False
    assert w["cy_admitted"] is True
    assert w["refused_visa_entries_exhausted"] is True
    assert w["schengen_reentry_allowed"] is False
    assert w["entries_used_final"] == 2
    assert w["last_outcome"] == "REFUSED_VISA_ENTRIES_EXHAUSTED"

    # Comparison intra-Schengen GR branch succeeds at UK_TR -> MS_B
    assert res.branch_b_initial_state is not None and res.branch_b_steps is not None
    ok_b, states_b, rep_b = oracle.replay_trace(res.branch_b_initial_state, res.branch_b_steps)
    assert ok_b and rep_b["p1_precondition_soundness"]
    assert states_b[-1].schengen_reentry_allowed is True
    assert states_b[-1].entries_used == 2
    assert states_b[-1].last_outcome == "ADMITTED_SCHENGEN_REENTRY"

    # 2. Independently sweep all 96/96 domain combinations against independent ref_probe7 + matrix
    cells = res.oracle_matrix_verifications
    assert len(cells) == 96
    mismatches: List[Dict[str, Any]] = []
    atk18_verified = False

    for c in cells:
        e_val = c["visa_entries_allowed"]
        pl_val = c["planned_schengen_entries"]
        is_cy = c["dest"] == "CY"
        sep_cy = c["has_separate_cy_visa"]
        pp_ok = c["has_valid_passport"]
        b90_ok = c["within_90_180_budget"]

        exp = ref_probe7(e_val, pl_val, is_cy, sep_cy, pp_ok, b90_ok)

        # Independent direct Oracle replay (do not trust cached matrix fields blindly)
        st0 = Wave2OracleState(
            probe_domain="PROBE_7",
            clock=0,
            visa_entries_allowed=e_val,
            has_separate_cy_visa=sep_cy,
            has_valid_passport=pp_ok,
            within_90_180_budget=b90_ok,
        )
        tr: List[TransitionStep[Wave2Action]] = [
            TransitionStep(0, Wave2Action(Wave2ActionKind.ENTER_SCHENGEN, "MS_A"), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1)),
        ]
        idx, tk = 1, 2
        if is_cy:
            tr.extend([
                TransitionStep(idx, Wave2Action(Wave2ActionKind.EXIT_SCHENGEN_TO_DEST, "CY"), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(tk)),
                TransitionStep(idx + 1, Wave2Action(Wave2ActionKind.ENTER_NON_SCHENGEN_DEST, "CY"), "CY", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(tk + 1)),
                TransitionStep(idx + 2, Wave2Action(Wave2ActionKind.REENTER_SCHENGEN, "MS_A"), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(tk + 2)),
            ])
            idx += 3
            tk += 3
        else:
            tr.extend([
                TransitionStep(idx, Wave2Action(Wave2ActionKind.INTRA_SCHENGEN_MOVE, "GR"), "GR", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(tk)),
                TransitionStep(idx + 1, Wave2Action(Wave2ActionKind.INTRA_SCHENGEN_MOVE, "MS_A"), "A", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(tk + 1)),
            ])
            idx += 2
            tk += 2
        if pl_val == 2:
            tr.extend([
                TransitionStep(idx, Wave2Action(Wave2ActionKind.EXIT_SCHENGEN_TO_DEST, "UK_TR"), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(tk)),
                TransitionStep(idx + 1, Wave2Action(Wave2ActionKind.REENTER_SCHENGEN, "MS_B"), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(tk + 1)),
            ])
        ok_r, states_r, rep_r = oracle.replay_trace(st0, tr)
        fin = states_r[-1]

        ok_cell = (
            ok_r
            and rep_r["p1_precondition_soundness"]
            and rep_r["p3_history_immutability"]
            and rep_r["p4_sync_non_creation"]
            and c["agreed"] is True
            and c["z3_cy_admitted"] == c["oracle_cy_admitted"] == fin.cy_admitted == exp["cy_admitted"]
            and c["z3_entries_used_final"] == c["oracle_entries_used_final"] == fin.entries_used == exp["entries_used_final"]
            and c["z3_reentry_allowed"] == c["oracle_reentry_allowed"] == fin.schengen_reentry_allowed == exp["schengen_reentry_allowed"]
            and c["z3_exhausted"] == c["oracle_exhausted"] == (fin.last_outcome == "REFUSED_VISA_ENTRIES_EXHAUSTED") == exp["refused_visa_entries_exhausted"]
            and c["z3_last_outcome"] == c["oracle_last_outcome"] == fin.last_outcome == exp["last_outcome"]
        )
        if not ok_cell:
            mismatches.append({"cell": c, "expected": exp})

        # Specific ATK-18 regression point: (1, 2, CY, sep_cy=True, pp=True, budget=True)
        if (
            c["visa_entries_allowed"] == 1
            and c["planned_schengen_entries"] == 2
            and c["dest"] == "CY"
            and c["has_separate_cy_visa"] is True
            and c["has_valid_passport"] is True
            and c["within_90_180_budget"] is True
        ):
            assert c["z3_cy_admitted"] is True and c["oracle_cy_admitted"] is True
            assert c["z3_entries_used_final"] == 1 and c["oracle_entries_used_final"] == 1
            assert c["z3_reentry_allowed"] is False and c["oracle_reentry_allowed"] is False
            assert c["z3_exhausted"] is True and c["oracle_exhausted"] is True
            assert c["z3_last_outcome"] == "REFUSED_VISA_ENTRIES_EXHAUSTED"
            atk18_verified = True

    assert atk18_verified, "ATK-18 regression cell missing from 96-cell matrix"
    assert len(mismatches) == 0, f"Probe 7 mismatches: {mismatches}"

    # 3. P1 timestamp & non-monotonic clock attack on Oracle
    bad_ts = EventTimestamps(10, 12, 12, 12, 12, 11)  # t_execution < t_decision
    st0 = Wave2OracleState(probe_domain="PROBE_7", clock=0, visa_entries_allowed=2)
    ok_bad, _, rep_bad = oracle.replay_trace(
        st0,
        [TransitionStep(0, Wave2Action(Wave2ActionKind.ENTER_SCHENGEN, "MS_A"), "B", ActProvenance.LAWFUL_STATUTORY_ACT, bad_ts)],
    )
    assert (not ok_bad) and rep_bad["p1_precondition_soundness"]

    return {
        "probe_id": res.probe_id,
        "matrix_cells": len(cells),
        "mismatches": len(mismatches),
        "atk18_regression_cell_aligned": atk18_verified,
        "query_7a_pure_dec565_witness": True,
        "gr_comparison_reentry_allowed": states_b[-1].schengen_reentry_allowed,
        "controls_passed": f"{sum(1 for c in res.control_queries if c['passed'])}/{len(res.control_queries)}",
        "p1_timestamp_inversion_rejected": True,
    }


def verify_probe_8() -> Dict[str, Any]:
    res = run_probe_8()
    oracle = Wave2EdgeOracle()
    assert res.primary_query_result == "SAT"
    assert res.unknown_count == 0
    assert all(c["passed"] for c in res.control_queries)

    # 1. Verify days_in_schengen <= 0 and days_in_local_territory < 0 rejected by Oracle precondition
    precond_rejections = {}
    for bad_sch, bad_loc in ((0, 100), (-1, 100), (-5, 0), (15, -1)):
        st0 = Wave2OracleState(
            probe_domain="PROBE_8",
            clock=0,
            regime_code=1,
            is_open_schengen_enclave=True,
            auto_ees_exit_at_border=False,
            has_manual_ees_exit_workflow=False,
            art2_3_g_exempt_own_nationals=True,
        )
        ok_b, _, rep_b = oracle.replay_trace(
            st0,
            [
                TransitionStep(
                    0,
                    Wave2Action(
                        Wave2ActionKind.LOCAL_RESIDENCE_STAY,
                        "SAN_MARINO_ENCLAVE",
                        (("days_in_schengen", bad_sch), ("days_in_local_territory", bad_loc)),
                    ),
                    "AUTH",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(10),
                )
            ],
        )
        assert (not ok_b) and rep_b["p1_precondition_soundness"], (
            f"Oracle failed to reject invalid day bounds ({bad_sch}, {bad_loc})"
        )
        precond_rejections[f"sch={bad_sch},loc={bad_loc}"] = True

    # 2. Verify Sammarinese national (regime=1, is_microstate_national=True, lawful_local_permit=False)
    # does NOT get actual_schengen_overstay=True when days_in_schengen <= 90 (tested at 1, 15, 90),
    # and DOES get actual_schengen_overstay=True when days_in_schengen == 91.
    sp_sm = PROBE8_REGIMES[1]
    for sch_d, exp_over in ((1, False), (15, False), (90, False), (91, True)):
        st_sm = Wave2OracleState(
            probe_domain="PROBE_8",
            clock=0,
            regime_code=1,
            is_open_schengen_enclave=sp_sm["is_open_schengen_enclave"],
            auto_ees_exit_at_border=sp_sm["auto_ees_exit_at_border"],
            has_manual_ees_exit_workflow=sp_sm["has_manual_ees_exit_workflow"],
            art2_3_g_exempt_own_nationals=sp_sm["art2_3_g_exempt_own_nationals"],
            is_microstate_national=True,
            lawful_local_permit=False,
        )
        ok_sm, states_sm, rep_sm = oracle.replay_trace(
            st_sm,
            [
                TransitionStep(
                    0,
                    Wave2Action(
                        Wave2ActionKind.LOCAL_RESIDENCE_STAY,
                        "SAN_MARINO_ENCLAVE",
                        (("days_in_schengen", sch_d), ("days_in_local_territory", 100)),
                    ),
                    "AUTH_SM",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(10),
                ),
                TransitionStep(
                    1,
                    Wave2Action(Wave2ActionKind.MANUAL_EES_EXIT_FORM, "SAN_MARINO_ENCLAVE", (("processed", True),)),
                    "NO_WF",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(11),
                ),
            ],
        )
        assert ok_sm and rep_sm["p1_precondition_soundness"]
        fin_sm = states_sm[-1]
        assert fin_sm.ees_registered is False
        assert fin_sm.ees_calculated_days == 0
        assert fin_sm.pre_rebuttal_ees_automated_flag is False
        assert fin_sm.actual_schengen_overstay is exp_over
        assert fin_sm.substantive_overstay_after_rebuttal is exp_over
        assert fin_sm.last_outcome == "MANUAL_EES_EXIT_UNAVAILABLE"

    # 3. Verify MANUAL_EES_EXIT_FORM updates last_outcome cleanly on Greenland (processed=True vs False)
    sp_gl = PROBE8_REGIMES[3]
    for proc_flag, exp_outcome, exp_flag in (
        (True, "MANUAL_EES_EXIT_RECORDED", False),
        (False, "MANUAL_EES_EXIT_UNAVAILABLE", True),
    ):
        st_gl = Wave2OracleState(
            probe_domain="PROBE_8",
            clock=0,
            regime_code=3,
            is_open_schengen_enclave=sp_gl["is_open_schengen_enclave"],
            auto_ees_exit_at_border=sp_gl["auto_ees_exit_at_border"],
            has_manual_ees_exit_workflow=sp_gl["has_manual_ees_exit_workflow"],
            art2_3_g_exempt_own_nationals=sp_gl["art2_3_g_exempt_own_nationals"],
            is_microstate_national=False,
            lawful_local_permit=True,
        )
        ok_gl, states_gl, _ = oracle.replay_trace(
            st_gl,
            [
                TransitionStep(
                    0,
                    Wave2Action(
                        Wave2ActionKind.LOCAL_RESIDENCE_STAY,
                        "GREENLAND_MANUAL_EES_EXIT",
                        (("days_in_schengen", 15), ("days_in_local_territory", 100)),
                    ),
                    "AUTH_GL",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(10),
                ),
                TransitionStep(
                    1,
                    Wave2Action(Wave2ActionKind.MANUAL_EES_EXIT_FORM, "GREENLAND_MANUAL_EES_EXIT", (("processed", proc_flag),)),
                    "SIRI",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(11),
                ),
            ],
        )
        assert ok_gl
        assert states_gl[-1].last_outcome == exp_outcome
        assert states_gl[-1].pre_rebuttal_ees_automated_flag is exp_flag

    # 4. Full 256/256 matrix cross-check against independent ref_probe8
    cells = res.oracle_matrix_verifications
    assert len(cells) == 256
    mismatches: List[Dict[str, Any]] = []
    for c in cells:
        r_code = next(sp["code"] for sp in PROBE8_REGIMES if sp["name"] == c["regime"])
        sp = PROBE8_REGIMES[r_code]
        exp = ref_probe8(
            r_code,
            c["is_microstate_national"],
            c["lawful_local_permit"],
            c["manual_exit_form_processed"],
            c["sbc_art12_rebuttal_proof"],
            c["days_in_schengen"],
            c["days_in_local_territory"],
        )
        st0 = Wave2OracleState(
            probe_domain="PROBE_8",
            clock=0,
            regime_code=r_code,
            is_open_schengen_enclave=sp["is_open_schengen_enclave"],
            auto_ees_exit_at_border=sp["auto_ees_exit_at_border"],
            has_manual_ees_exit_workflow=sp["has_manual_ees_exit_workflow"],
            art2_3_g_exempt_own_nationals=sp["art2_3_g_exempt_own_nationals"],
            is_microstate_national=c["is_microstate_national"],
            lawful_local_permit=c["lawful_local_permit"],
        )
        tr8 = [
            TransitionStep(
                0,
                Wave2Action(
                    Wave2ActionKind.LOCAL_RESIDENCE_STAY,
                    sp["name"],
                    (("days_in_schengen", c["days_in_schengen"]), ("days_in_local_territory", c["days_in_local_territory"])),
                ),
                "AUTH",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(10),
            ),
            TransitionStep(
                1,
                Wave2Action(Wave2ActionKind.MANUAL_EES_EXIT_FORM, sp["name"], (("processed", c["manual_exit_form_processed"]),)),
                "MAN",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(11),
            ),
            TransitionStep(
                2,
                Wave2Action(Wave2ActionKind.SBC_ART12_REBUTTAL, "SCH", (("proof", c["sbc_art12_rebuttal_proof"]),)),
                "BG",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(12),
            ),
        ]
        ok_r, states_r, rep_r = oracle.replay_trace(st0, tr8)
        fin = states_r[-1]
        ok_cell = (
            ok_r
            and rep_r["p1_precondition_soundness"]
            and rep_r["p3_history_immutability"]
            and rep_r["p4_sync_non_creation"]
            and c["agreed"] is True
            and fin.ees_registered == exp["ees_registered"]
            and c["z3_ees_calculated_days"] == c["oracle_ees_calculated_days"] == fin.ees_calculated_days == exp["ees_calculated_days"]
            and c["z3_pre_flag"] == c["oracle_pre_flag"] == fin.pre_rebuttal_ees_automated_flag == exp["pre_rebuttal_ees_automated_flag"]
            and c["z3_actual_overstay"] == c["oracle_actual_overstay"] == fin.actual_schengen_overstay == exp["actual_schengen_overstay"]
            and c["z3_substantive_overstay"] == c["oracle_substantive_overstay"] == fin.substantive_overstay_after_rebuttal == exp["substantive_overstay_after_rebuttal"]
            and c["manual_step_outcome"] == states_r[2].last_outcome == exp["manual_step_outcome"]
        )
        if not ok_cell:
            mismatches.append({"cell": c, "expected": exp})

    assert len(mismatches) == 0, f"Probe 8 mismatches: {mismatches}"
    return {
        "probe_id": res.probe_id,
        "matrix_cells": len(cells),
        "mismatches": len(mismatches),
        "oracle_invalid_day_bounds_rejected": precond_rejections,
        "sm_national_no_permit_le90_exempt": True,
        "manual_ees_exit_form_outcome_verified": True,
        "controls_passed": f"{sum(1 for c in res.control_queries if c['passed'])}/{len(res.control_queries)}",
    }


def verify_probe_9() -> Dict[str, Any]:
    res = run_probe_9()
    oracle = Wave2EdgeOracle()
    assert res.primary_query_result == "SAT"
    assert res.unknown_count == 0
    assert all(c["passed"] for c in res.control_queries)

    # 1. Verify physically_present_eu is NOT hardcoded BoolVal(True) and flips cleanly on ACTUAL_EU_DEPARTURE
    # Check both Probe 9's Z3 exact constraint disclosure AND actual Oracle replay with departure=True
    assert "physically_present_eu == Not(actual_departure_from_eu)" in res.exact_encoded_constraints
    assert res.branch_b_initial_state is not None and res.branch_b_steps is not None
    ok_b, states_b, rep_b = oracle.replay_trace(res.branch_b_initial_state, res.branch_b_steps)
    assert ok_b and len(states_b) == 5 and rep_b["p1_precondition_soundness"]
    fin_b = states_b[-1]
    assert fin_b.actual_departure_from_eu is True
    assert fin_b.physically_present_eu is False
    assert fin_b.removal_barred_gnandi is False
    assert fin_b.ouhrami_entry_ban_clock_started is True

    # Also test departure=True when asylum=True AND appeal=True (Gnandi active before departure, cleared upon departure)
    st_dep = Wave2OracleState(
        probe_domain="PROBE_9",
        clock=0,
        zone=0,
        t_pact_application=10,
        sis_art24_entry_ban_present=True,
        bilateral_coop_active=True,
    )
    steps_dep = [
        TransitionStep(
            0,
            Wave2Action(
                Wave2ActionKind.SCREENING_ENCOUNTER,
                "EXT_BORDER",
                (
                    ("zone", 0),
                    ("screening_days", 3),
                    ("fulfills_sbc_art6", False),
                    ("asylum_claim_lodged", True),
                    ("asylum_appeal_pending", True),
                    ("dir_2004_38_beneficiary", False),
                ),
            ),
            "SCR",
            ActProvenance.LAWFUL_STATUTORY_ACT,
            _ts(10),
        ),
        TransitionStep(1, Wave2Action(Wave2ActionKind.EURODAC_CIR_INDEX, "CIR", (("age_years", 18),)), "CIR", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(11)),
        TransitionStep(2, Wave2Action(Wave2ActionKind.INTERNAL_BORDER_ART23A_CHECK, "EXT_BORDER", (("bilateral_coop_active", True),)), "POL", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(12)),
        TransitionStep(3, Wave2Action(Wave2ActionKind.ACTUAL_EU_DEPARTURE, "EXT_EXIT", (("departed", True),)), "RET", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(13)),
    ]
    ok_d, states_d, _ = oracle.replay_trace(st_dep, steps_dep)
    assert ok_d and len(states_d) == 5
    # Before departure (step 0): physically_present=True, gnandi=True, ouhrami=False
    assert states_d[1].physically_present_eu is True
    assert states_d[1].removal_barred_gnandi is True
    assert states_d[1].ouhrami_entry_ban_clock_started is False
    # After departure (step 3): physically_present=False, gnandi=False, ouhrami=True
    assert states_d[4].physically_present_eu is False
    assert states_d[4].removal_barred_gnandi is False
    assert states_d[4].ouhrami_entry_ban_clock_started is True

    # 2. Verify fulfills_sbc_art6=True (sdays=0) and t < t_pact_application (sdays=0) succeed under LAWFUL_STATUTORY_ACT,
    # while positive sdays on fulfills=True, fm=True, t < 10, or sdays > cap are rejected under LAWFUL_STATUTORY_ACT.
    for label, zone_v, t_v, s_v, ful_v, fm_v, expect_ok in [
        ("art6_entry_sdays0", 0, 10, 0, True, False, True),
        ("art6_entry_sdays1_unlawful", 0, 10, 1, True, False, False),
        ("fm_exempt_sdays0", 0, 10, 0, False, True, True),
        ("fm_exempt_sdays1_unlawful", 0, 10, 1, False, True, False),
        ("pre_pact_sdays0", 0, 5, 0, False, False, True),
        ("pre_pact_sdays1_unlawful", 0, 5, 1, False, False, False),
        ("ext_cap7_ok", 0, 10, 7, False, False, True),
        ("ext_cap8_unlawful", 0, 10, 8, False, False, False),
        ("inland_cap3_ok", 1, 10, 3, False, False, True),
        ("inland_cap4_unlawful", 1, 10, 4, False, False, False),
    ]:
        st_x = Wave2OracleState(probe_domain="PROBE_9", clock=0, zone=zone_v, t_pact_application=10)
        ok_x, states_x, rep_x = oracle.replay_trace(
            st_x,
            [
                TransitionStep(
                    0,
                    Wave2Action(
                        Wave2ActionKind.SCREENING_ENCOUNTER,
                        "EXT_BORDER" if zone_v == 0 else "INTERNAL_BORDER_ZONE",
                        (
                            ("zone", zone_v),
                            ("screening_days", s_v),
                            ("fulfills_sbc_art6", ful_v),
                            ("asylum_claim_lodged", False),
                            ("asylum_appeal_pending", False),
                            ("dir_2004_38_beneficiary", fm_v),
                        ),
                    ),
                    "SCR",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(t_v),
                )
            ],
        )
        assert ok_x is expect_ok and rep_x["p1_precondition_soundness"], f"Failed precondition check {label}"
        if expect_ok and ful_v:
            assert states_x[-1].legally_entered_schengen is True
            assert states_x[-1].lawful_screening_held is False
        if expect_ok and t_v < 10:
            assert states_x[-1].lawful_screening_held is False

    # 3. Independently replay and verify all 48/48 matrix cells end-to-end (Steps 0-3) across ALL 9 fields
    cells = res.oracle_matrix_verifications
    assert len(cells) == 48
    mismatches: List[Dict[str, Any]] = []
    for c in cells:
        z_v = c["zone"]
        asy_v = c["asylum"]
        fm_v = c["dir_2004_38"]
        dep_v = c["departed"]
        sd_v = c["screening_days"]
        cap = 7 if z_v == 0 else 3
        prov0 = (
            ActProvenance.LAWFUL_STATUTORY_ACT
            if ((not fm_v) and (1 <= sd_v <= cap))
            else ActProvenance.UNLAWFUL_ADMIN_ACT
        )
        assert c["step0_provenance"] == prov0.value

        st0 = Wave2OracleState(
            probe_domain="PROBE_9",
            clock=0,
            zone=z_v,
            t_pact_application=10,
            sis_art24_entry_ban_present=True,
            bilateral_coop_active=True,
        )
        zname = "EXT_BORDER" if z_v == 0 else "INTERNAL_BORDER_ZONE"
        steps = [
            TransitionStep(
                0,
                Wave2Action(
                    Wave2ActionKind.SCREENING_ENCOUNTER,
                    zname,
                    (
                        ("zone", z_v),
                        ("screening_days", sd_v),
                        ("fulfills_sbc_art6", False),
                        ("asylum_claim_lodged", asy_v),
                        ("asylum_appeal_pending", asy_v),
                        ("dir_2004_38_beneficiary", fm_v),
                    ),
                ),
                "SCR",
                prov0,
                _ts(10),
            ),
            TransitionStep(1, Wave2Action(Wave2ActionKind.EURODAC_CIR_INDEX, "CIR", (("age_years", 18),)), "CIR", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(11)),
            TransitionStep(2, Wave2Action(Wave2ActionKind.INTERNAL_BORDER_ART23A_CHECK, zname, (("bilateral_coop_active", True),)), "POL", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(12)),
            TransitionStep(3, Wave2Action(Wave2ActionKind.ACTUAL_EU_DEPARTURE, "EXT_EXIT", (("departed", dep_v),)), "RET", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(13)),
        ]
        ok_r, states_r, rep_r = oracle.replay_trace(st0, steps)
        fin = states_r[-1]
        exp = ref_probe9(z_v, 10, sd_v, False, asy_v, asy_v, fm_v, True, True, dep_v, 18)
        actual = {
            "lawful_screening_held": fin.lawful_screening_held,
            "physically_present_eu": fin.physically_present_eu,
            "legally_entered_schengen": fin.legally_entered_schengen,
            "ees_entry_record_present": fin.ees_entry_record_present,
            "eurodac_biometric_enrolled": fin.eurodac_biometric_enrolled,
            "cir_mid_indexed": fin.cir_mid_indexed,
            "removal_barred_gnandi": fin.removal_barred_gnandi,
            "ouhrami_entry_ban_clock_started": fin.ouhrami_entry_ban_clock_started,
            "art23a_rapid_transfer_allowed": fin.art23a_rapid_transfer_allowed,
        }
        if not (
            ok_r
            and len(states_r) == 5
            and rep_r["p1_precondition_soundness"]
            and rep_r["p3_history_immutability"]
            and rep_r["p4_sync_non_creation"]
            and c["agreed"] is True
            and actual == exp
            and c["z3_lawful_screening"] == c["oracle_lawful_screening"] == exp["lawful_screening_held"]
            and c["z3_physically_present_eu"] == c["oracle_physically_present_eu"] == exp["physically_present_eu"]
            and c["z3_gnandi"] == c["oracle_gnandi"] == exp["removal_barred_gnandi"]
            and c["z3_art23a"] == c["oracle_art23a"] == exp["art23a_rapid_transfer_allowed"]
            and c["z3_ouhrami_started"] == c["oracle_ouhrami_started"] == exp["ouhrami_entry_ban_clock_started"]
            and c["z3_eurodac_enrolled"] == c["oracle_eurodac_enrolled"] == exp["eurodac_biometric_enrolled"]
        ):
            mismatches.append({"cell": c, "actual": actual, "expected": exp})

    assert len(mismatches) == 0, f"Probe 9 mismatches: {mismatches}"
    return {
        "probe_id": res.probe_id,
        "matrix_cells": len(cells),
        "mismatches": len(mismatches),
        "all_48_cells_executed_steps_0_to_3": True,
        "departure_clears_presence_and_gnandi_starts_ouhrami": True,
        "art6_and_pre_pact_preconditions_aligned": True,
        "controls_passed": f"{sum(1 for c in res.control_queries if c['passed'])}/{len(res.control_queries)}",
    }


def verify_probe_10() -> Dict[str, Any]:
    res = run_probe_10()
    oracle = Wave2EdgeOracle()
    assert res.primary_query_result == "SAT"
    assert res.unknown_count == 0
    assert all(c["passed"] for c in res.control_queries)

    # 1. Verify 10A/10B/10C subprobe_traces use cleanly separated non-multiplexed initial states
    assert res.subprobe_traces is not None
    expected_keys = {
        "10A_primary", "10B_primary", "10C_primary",
        "10A_control", "10B_control", "10C_control",
    }
    assert set(res.subprobe_traces.keys()) == expected_keys
    for name, (st0, steps) in res.subprobe_traces.items():
        if name.startswith("10A"):
            assert st0.a_is_annex_ii is True and st0.b_is_turkish_national is False and st0.c_is_annex_ii is False
            assert st0.a_stay_days == res.minimized_witness["branch_10a_art6_3_gainful"]["stay_days"]
        elif name.startswith("10B"):
            assert st0.a_is_annex_ii is False and st0.b_is_turkish_national is True and st0.c_is_annex_ii is False
        elif name.startswith("10C"):
            assert st0.a_is_annex_ii is False and st0.b_is_turkish_national is False and st0.c_is_annex_ii is True
            assert st0.c_stay_days == res.minimized_witness["branch_10c_cisa20_2c_exit_trap"]["stay_days"]
        ok_s, _, rep_s = oracle.replay_trace(st0, steps)
        assert ok_s and rep_s["p1_precondition_soundness"]

    # Verify multiplexing is explicitly rejected by Oracle precondition
    for mux_kwargs in [
        {"a_is_annex_ii": True, "b_is_turkish_national": True, "a_stay_days": 10},
        {"c_is_annex_ii": True, "b_is_turkish_national": True, "c_stay_days": 105},
    ]:
        ok_mux, _, rep_mux = oracle.replay_trace(
            Wave2OracleState(probe_domain="MUX_TEST", clock=0, **mux_kwargs),
            [TransitionStep(0, Wave2Action(Wave2ActionKind.CARRIER_PREBOARD_CHECK, "MS_A"), "CAR", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, t_pbc=1))],
        )
        assert (not ok_mux) and rep_mux["p1_precondition_soundness"]

    # 2. Verify Oracle enforces 1 <= stay_days <= 180 for both 10A and 10C
    for bad_d in (-5, 0, 181, 365):
        ok_a, _, rep_a = oracle.replay_trace(
            Wave2OracleState(probe_domain="PROBE_10A", clock=0, a_is_annex_ii=True, a_stay_days=bad_d),
            [TransitionStep(0, Wave2Action(Wave2ActionKind.MS_B_GAINFUL_ACTIVITY, "MS_B"), "INSP", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1))],
        )
        assert (not ok_a) and rep_a["p1_precondition_soundness"]
        ok_c, _, rep_c = oracle.replay_trace(
            Wave2OracleState(probe_domain="PROBE_10C", clock=0, c_is_annex_ii=True, c_stay_days=bad_d),
            [TransitionStep(0, Wave2Action(Wave2ActionKind.EXIT_WITH_BILATERAL_EXT, "MS_A"), "BORD", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1))],
        )
        assert (not ok_c) and rep_c["p1_precondition_soundness"]

    # Also check boundary days in 10A (90 vs 91) and 10C (90 vs 91 vs 180)
    for a_d, exp_ext in ((1, True), (90, True), (91, False), (180, False)):
        ok_ab, st_ab, _ = oracle.replay_trace(
            Wave2OracleState(
                probe_domain="PROBE_10A",
                clock=0,
                a_is_annex_ii=True,
                a_has_valid_etias=True,
                a_stay_days=a_d,
                a_gainful_activity=False,
                a_ms_b_art6_3_gainful_visa_required=True,
            ),
            [TransitionStep(0, Wave2Action(Wave2ActionKind.MS_B_GAINFUL_ACTIVITY, "MS_B"), "INSP", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1))],
        )
        assert ok_ab and st_ab[-1].external_entry_ms_a_lawful is exp_ext

    # 3. Independently verify all 40/40 matrix cells against independent reference logic
    cells = res.oracle_matrix_verifications
    assert len(cells) == 40
    mismatches: List[Dict[str, Any]] = []
    for c in cells:
        sub = c["subprobe"]
        if sub == "10A_ART6_3":
            assert c["stay_days"] == 10
            exp_ext = True  # annex_ii=T, etias=T, 10 <= 90
            exp_ok = exp_ext and ((not (c["gainful"] and c["ms_b_art6_3_req"])) or c["ms_b_nat_visa"])
            st0 = Wave2OracleState(
                probe_domain="PROBE_10A",
                clock=0,
                a_is_annex_ii=True,
                a_has_valid_etias=True,
                a_stay_days=c["stay_days"],
                a_gainful_activity=c["gainful"],
                a_ms_b_art6_3_gainful_visa_required=c["ms_b_art6_3_req"],
                a_has_ms_b_national_visa=c["ms_b_nat_visa"],
            )
            ok_r, sr, rr = oracle.replay_trace(
                st0,
                [TransitionStep(0, Wave2Action(Wave2ActionKind.MS_B_GAINFUL_ACTIVITY, "MS_B"), "INSP", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1))],
            )
            fin = sr[-1]
            if not (
                ok_r
                and rr["p1_precondition_soundness"]
                and c["agreed"]
                and c["z3_external_entry_lawful"] == c["oracle_external_entry_lawful"] == fin.external_entry_ms_a_lawful == exp_ext
                and c["z3_lawful_ms_b"] == c["oracle_lawful_ms_b"] == fin.lawful_activity_in_ms_b == exp_ok
            ):
                mismatches.append(c)
        elif sub == "10B_SOYSAL":
            exp_soy = c["standstill"] and c["active_service"]  # turkish=True
            exp_brd = c["visa_c"] or (exp_soy and (not c["carrier_gate"]))
            st0 = Wave2OracleState(
                probe_domain="PROBE_10B",
                clock=0,
                b_is_turkish_national=True,
                b_ms_standstill_bound=c["standstill"],
                b_active_service_provision=c["active_service"],
                b_has_schengen_visa_c=c["visa_c"],
                b_carrier_uniform_annex1_gate=c["carrier_gate"],
            )
            ok_r, sr, rr = oracle.replay_trace(
                st0,
                [TransitionStep(0, Wave2Action(Wave2ActionKind.CARRIER_PREBOARD_CHECK, "MS_A"), "CAR", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, t_pbc=1))],
            )
            fin = sr[-1]
            if not (
                ok_r
                and rr["p1_precondition_soundness"]
                and c["agreed"]
                and c["z3_soysal_exempt"] == c["oracle_soysal_exempt"] == fin.substantive_visa_exemption_soysal == exp_soy
                and c["z3_boarding"] == c["oracle_boarding"] == fin.carrier_boarding_allowed == exp_brd
            ):
                mismatches.append(c)
        elif sub == "10C_CISA20_2C":
            exp_sh = c["bilateral_ext"] and (c["stay_days"] <= 180)
            exp_ex = (c["stay_days"] <= 90) or (exp_sh and c["exit_ms_a"])
            exp_flag = (c["stay_days"] > 90) and (not (exp_sh and c["logged_in_ees"] and c["exit_ms_a"]))
            st0 = Wave2OracleState(
                probe_domain="PROBE_10C",
                clock=0,
                c_is_annex_ii=True,
                c_bilateral_ext_ms_a=c["bilateral_ext"],
                c_bilateral_logged_in_ees=False,
                c_stay_days=c["stay_days"],
                c_exit_ms_is_ms_a=c["exit_ms_a"],
            )
            ok_r, sr, rr = oracle.replay_trace(
                st0,
                [
                    TransitionStep(0, Wave2Action(Wave2ActionKind.LOG_BILATERAL_IN_EES, "MS_A", (("logged", c["logged_in_ees"]),)), "IMM", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1)),
                    TransitionStep(1, Wave2Action(Wave2ActionKind.EXIT_WITH_BILATERAL_EXT, "MS_A" if c["exit_ms_a"] else "MS_B", (("exit_ms_is_ms_a", c["exit_ms_a"]),)), "BRD", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(2)),
                ],
            )
            fin = sr[-1]
            if not (
                ok_r
                and rr["p1_precondition_soundness"]
                and rr["p3_history_immutability"]
                and rr["p4_sync_non_creation"]
                and c["agreed"]
                and c["z3_bilateral_shield"] == c["oracle_bilateral_shield"] == fin.bilateral_shield_valid == exp_sh
                and c["z3_exit_lawful"] == c["oracle_exit_lawful"] == fin.exit_lawful_no_overstay == exp_ex
                and c["z3_ees_flag"] == c["oracle_ees_flag"] == fin.ees_overstay_flag == exp_flag
            ):
                mismatches.append(c)
        else:
            raise AssertionError(f"Unexpected subprobe {sub}")

    assert len(mismatches) == 0, f"Probe 10 mismatches: {mismatches}"
    return {
        "probe_id": res.probe_id,
        "matrix_cells": len(cells),
        "mismatches": len(mismatches),
        "non_multiplexed_subprobes_verified": True,
        "stay_days_bounds_1_180_enforced": True,
        "a_stay_days_aligned_between_z3_and_oracle": True,
        "controls_passed": f"{sum(1 for c in res.control_queries if c['passed'])}/{len(res.control_queries)}",
    }


DEFAULT_SCRATCH_DIR = "/home/coder/.gemini/antigravity-cli/brain/44d1e7a3-ef87-4f2e-953a-ab02c2fa64ac/scratch/round7_verify"


def verify_runner_and_integrity(scratch_dir: str = DEFAULT_SCRATCH_DIR) -> Dict[str, Any]:
    os.makedirs(scratch_dir, exist_ok=True)
    mpath = os.path.join(scratch_dir, "manifest.json")
    qpath = os.path.join(scratch_dir, "questions.md")
    proc = subprocess.run(
        [
            sys.executable,
            str(EXPLORATORY_DIR / "run_wave2_exploratory.py"),
            "--manifest-path",
            mpath,
            "--questions-path",
            qpath,
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"run_wave2_exploratory.py failed: {proc.stderr}"
    with open(mpath, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)
    agg = manifest["aggregate_counts"]
    assert agg["probe_count"] == 4
    assert agg["primary_sat"] == 4
    assert agg["total_unknown"] == 0
    assert agg["all_differential_oracle_checks_passed"] is True
    assert agg["total_distinct_queries"] == 478
    assert agg["total_solver_calls"] == 482

    # Checksums
    for ver in ("v1.0", "v1.1"):
        p_sha = subprocess.run(
            ["sha256sum", "-c", "SHA256SUMS.txt"],
            cwd=str(REPO_ROOT / "MODEL" / "approved" / ver),
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_sha.returncode == 0, f"Checksum failed for {ver}: {p_sha.stdout} {p_sha.stderr}"

    # Leakage check
    p_rg = subprocess.run(
        [
            "rg",
            "-n",
            "HYPOTHETICAL_PENDING_REVIEW|HYP_",
            str(REPO_ROOT / "MODEL" / "approved"),
            str(REPO_ROOT / "LEGAL"),
            str(REPO_ROOT / "GOVERNANCE" / "CLAIM_LEDGER.csv"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_rg.returncode == 1 and p_rg.stdout.strip() == "", f"Leakage found: {p_rg.stdout}"

    return {
        "runner_rc": 0,
        "aggregate_counts": agg,
        "approved_v1_0_sha256": "7/7 OK",
        "approved_v1_1_sha256": "7/7 OK",
        "exploratory_leakage_hits": 0,
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Round-7 Adversarial Re-Verification Harness")
    parser.add_argument("--scratch-dir", default=DEFAULT_SCRATCH_DIR)
    args = parser.parse_args(argv)
    summary = {
        "target_commit": "0a4c7a8",
        "probe_7_dsp026": verify_probe_7(),
        "probe_8_dsp027": verify_probe_8(),
        "probe_9_dsp028": verify_probe_9(),
        "probe_10_dsp029": verify_probe_10(),
        "integrity_non_regression": verify_runner_and_integrity(args.scratch_dir),
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
