#!/usr/bin/env python3
"""
Stage 2 Round-6 Independent Adversarial Red-Team Attack Harness (Agent 05B)
Target: Wave-2 Edge-Regime Exploratory Probes (PROBE_7 .. PROBE_10) on commit 3a2a593.

Write boundary: executes read-only imports from MODEL/exploratory/ and writes
any temporary runner artifacts strictly to the scratch directory if requested.
"""

from __future__ import annotations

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


def _ts(t: int, *, t_dec: int | None = None, t_db_e: int | None = None, t_db_v: int | None = None, t_pbc: int | None = None) -> EventTimestamps:
    td = t if t_dec is None else t_dec
    de = t if t_db_e is None else t_db_e
    dv = t if t_db_v is None else t_db_v
    return EventTimestamps(
        t_legal_effect=t,
        t_decision=td,
        t_service=max(t, td),
        t_db_entry=de,
        t_db_visible=dv,
        t_execution=t,
        t_pre_boarding_check=t_pbc,
    )


# ---------------------------------------------------------------------------
# 0. Integrity & Non-Regression Checks
# ---------------------------------------------------------------------------

def audit_integrity_and_non_regression() -> Dict[str, Any]:
    v1_sha = subprocess.run(
        ["sha256sum", "-c", "SHA256SUMS.txt"],
        cwd=str(REPO_ROOT / "MODEL" / "approved" / "v1.0"),
        capture_output=True,
        text=True,
        check=False,
    )
    v1_1_sha = subprocess.run(
        ["sha256sum", "-c", "SHA256SUMS.txt"],
        cwd=str(REPO_ROOT / "MODEL" / "approved" / "v1.1"),
        capture_output=True,
        text=True,
        check=False,
    )
    leak_scan = subprocess.run(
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

    manifest_path = REPO_ROOT / "EXPERIMENTS" / "discovery" / "exploratory_wave2_manifest.json"
    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)

    agg = manifest["aggregate_counts"]
    counts_ok = (
        agg["probe_count"] == 4
        and agg["total_distinct_queries"] == 177
        and agg["total_solver_calls"] == 181
        and agg["primary_sat"] == 4
        and agg["control_sat"] == 9
        and agg["optimize_passes"] == 4
        and agg["total_sat"] == 157
        and agg["total_unsat"] == 20
        and agg["total_unknown"] == 0
        and agg["all_differential_oracle_checks_passed"] is True
    )

    return {
        "v1_0_sha256_ok": v1_sha.returncode == 0,
        "v1_1_sha256_ok": v1_1_sha.returncode == 0,
        "zero_hypothetical_leakage": (leak_scan.returncode == 1 and leak_scan.stdout.strip() == ""),
        "manifest_counts_verified": counts_ok,
        "manifest_aggregate_counts": agg,
    }


# ---------------------------------------------------------------------------
# 1. PROBE 7 Adversarial Attacks
# ---------------------------------------------------------------------------

def _z3_probe7_eval(
    entries: int,
    trips: int,
    dest_is_cy: bool,
    sep_cy: bool,
    valid_pp: bool,
    within_budget: bool,
) -> Dict[str, Any]:
    s = z3.Solver()
    base_docs_ok = valid_pp and within_budget
    init_enter_ok = base_docs_ok and (entries >= 1)
    used_0 = 1 if init_enter_ok else 0
    dec565_t1 = (entries >= 2) and (used_0 < entries)
    cy_admit_t1 = (init_enter_ok and base_docs_ok and (sep_cy or dec565_t1)) if dest_is_cy else init_enter_ok
    reenter_t1 = (cy_admit_t1 and base_docs_ok and (used_0 < entries)) if dest_is_cy else init_enter_ok
    used_1 = used_0 + 1 if (dest_is_cy and reenter_t1) else used_0

    dec565_t2 = (entries >= 2) and (used_1 < entries)
    if trips == 2:
        cy_admit_t2 = (reenter_t1 and base_docs_ok and (sep_cy or dec565_t2)) if dest_is_cy else reenter_t1
        reenter_t2 = (cy_admit_t2 and base_docs_ok and (used_1 < entries)) if dest_is_cy else reenter_t1
    else:
        cy_admit_t2 = cy_admit_t1
        reenter_t2 = reenter_t1

    cy_admitted = dest_is_cy and (cy_admit_t1 if trips == 1 else cy_admit_t2)
    exh_t1 = dest_is_cy and cy_admit_t1 and base_docs_ok and (used_0 >= entries)
    exh_t2 = (trips == 2) and dest_is_cy and reenter_t1 and cy_admit_t2 and base_docs_ok and (used_1 >= entries)
    return {
        "cy_admitted": cy_admitted,
        "schengen_reentry_allowed": reenter_t2,
        "refused_visa_entries_exhausted": (exh_t1 or exh_t2),
    }


def _replay_probe7(
    entries: int,
    trips: int,
    dest_is_cy: bool,
    sep_cy: bool,
    valid_pp: bool = True,
    within_budget: bool = True,
    start_entries_used: int = 0,
) -> Tuple[bool, Wave2OracleState, Dict[str, Any]]:
    oracle = Wave2EdgeOracle()
    st0 = Wave2OracleState(
        probe_domain="PROBE_7",
        clock=0,
        visa_entries_allowed=entries,
        entries_used=start_entries_used,
        has_separate_cy_visa=sep_cy,
        has_valid_passport=valid_pp,
        within_90_180_budget=within_budget,
    )
    steps: List[TransitionStep[Wave2Action]] = [
        TransitionStep(0, Wave2Action(Wave2ActionKind.ENTER_SCHENGEN, "MS_A"), "B_A", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1))
    ]
    idx, t = 1, 2
    for _ in range(trips):
        if dest_is_cy:
            steps.extend([
                TransitionStep(idx, Wave2Action(Wave2ActionKind.EXIT_SCHENGEN_TO_DEST, "CY"), "B_A", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(t)),
                TransitionStep(idx + 1, Wave2Action(Wave2ActionKind.ENTER_NON_SCHENGEN_DEST, "CY"), "B_CY", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(t + 1)),
                TransitionStep(idx + 2, Wave2Action(Wave2ActionKind.REENTER_SCHENGEN, "MS_A"), "B_A", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(t + 2)),
            ])
            idx += 3
            t += 3
        else:
            steps.extend([
                TransitionStep(idx, Wave2Action(Wave2ActionKind.INTRA_SCHENGEN_MOVE, "MS_B"), "A_B", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(t)),
                TransitionStep(idx + 1, Wave2Action(Wave2ActionKind.INTRA_SCHENGEN_MOVE, "MS_A"), "A_A", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(t + 1)),
            ])
            idx += 2
            t += 2
    ok, states, rep = oracle.replay_trace(st0, steps)
    return ok, states[-1], rep


def audit_probe_7() -> Dict[str, Any]:
    p7 = run_probe_7()
    oracle = Wave2EdgeOracle()

    # Attack 7.1: Does Decision 565/2014/EU ALONE (has_separate_cy_visa=False) work for Query 7A (entries=2, trips=2)?
    s_no_sep = z3.Solver()
    entries_v = z3.Int("e")
    sep_v = z3.Bool("sep")
    s_no_sep.add(entries_v == 2, sep_v == False)
    used_0 = 1
    dec565_t1 = z3.And(entries_v >= 2, used_0 < entries_v)
    cy_t1 = z3.Or(sep_v, dec565_t1)
    reen_t1 = z3.And(cy_t1, used_0 < entries_v)
    used_1 = z3.If(reen_t1, 2, 1)
    dec565_t2 = z3.And(entries_v >= 2, used_1 < entries_v)
    cy_t2 = z3.And(reen_t1, z3.Or(sep_v, dec565_t2))
    s_no_sep.add(cy_t2 == True)
    trip2_double_without_sep_cy_res = str(s_no_sep.check()).upper()

    # Attack 7.2: Full 96-point domain sweep INCLUDING cy_admitted comparison!
    mismatches_96: List[Dict[str, Any]] = []
    for e_val in (1, 2, 99):
        for tr_val in (1, 2):
            for cy_f in (False, True):
                for sep_f in (False, True):
                    for pp_f in (False, True):
                        for b90_f in (False, True):
                            zres = _z3_probe7_eval(e_val, tr_val, cy_f, sep_f, pp_f, b90_f)
                            ok_r, fin, _ = _replay_probe7(e_val, tr_val, cy_f, sep_f, pp_f, b90_f)
                            or_cy = bool(fin.cy_admitted)
                            or_re = bool(fin.schengen_reentry_allowed)
                            or_ex = (fin.last_outcome == "REFUSED_VISA_ENTRIES_EXHAUSTED")
                            if (
                                not ok_r
                                or zres["cy_admitted"] != or_cy
                                or zres["schengen_reentry_allowed"] != or_re
                                or zres["refused_visa_entries_exhausted"] != or_ex
                            ):
                                mismatches_96.append({
                                    "cell": (e_val, tr_val, cy_f, sep_f, pp_f, b90_f),
                                    "z3": zres,
                                    "oracle": {
                                        "cy_admitted": or_cy,
                                        "schengen_reentry_allowed": or_re,
                                        "refused_visa_entries_exhausted": or_ex,
                                        "last_outcome": fin.last_outcome,
                                    },
                                })

    # Attack 7.3: Edge cases: entries_used starting > 0, trips_to_dest=0, backward timestamps
    _, fin_used1, _ = _replay_probe7(2, 1, True, False, True, True, start_entries_used=1)
    _, fin_zero_trips, _ = _replay_probe7(1, 0, True, False, True, True, start_entries_used=0)

    bad_backward, _, rep_backward = oracle.replay_trace(
        Wave2OracleState(probe_domain="PROBE_7", clock=10),
        [TransitionStep(0, Wave2Action(Wave2ActionKind.ENTER_SCHENGEN, "MS_A"), "B_A", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(5))],
    )
    bad_inverted, _, rep_inverted = oracle.replay_trace(
        Wave2OracleState(probe_domain="PROBE_7", clock=0),
        [TransitionStep(0, Wave2Action(Wave2ActionKind.ENTER_SCHENGEN, "MS_A"), "B_A", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(5, t_dec=10))],
    )

    return {
        "primary_witness_has_separate_cy_visa": p7.minimized_witness["has_separate_cy_visa"],
        "trip2_double_without_separate_cy_visa_z3": trip2_double_without_sep_cy_res,
        "full_96_point_mismatch_count": len(mismatches_96),
        "full_96_point_mismatches": mismatches_96,
        "start_entries_used_1_of_2_cy_outcome": fin_used1.last_outcome,
        "zero_trips_outcome": fin_zero_trips.last_outcome,
        "backward_clock_rejected": (not bad_backward) and rep_backward["p1_precondition_soundness"],
        "inverted_t_exec_lt_t_dec_rejected": (not bad_inverted) and rep_inverted["p1_precondition_soundness"],
    }


# ---------------------------------------------------------------------------
# 2. PROBE 8 Adversarial Attacks
# ---------------------------------------------------------------------------

def _replay_probe8(
    reg_code: int,
    is_nat: bool,
    lawful_permit: bool,
    manual_done: bool,
    rebuttal: bool,
    sch_days: int,
    loc_days: int,
) -> Tuple[bool, Wave2OracleState, Dict[str, Any]]:
    oracle = Wave2EdgeOracle()
    sp = PROBE8_REGIMES[reg_code]
    st0 = Wave2OracleState(
        probe_domain="PROBE_8",
        clock=0,
        regime_code=reg_code,
        is_open_schengen_enclave=sp["is_open_schengen_enclave"],
        auto_ees_exit_at_border=sp["auto_ees_exit_at_border"],
        has_manual_ees_exit_workflow=sp["has_manual_ees_exit_workflow"],
        art2_3_g_exempt_own_nationals=sp["art2_3_g_exempt_own_nationals"],
        is_microstate_national=is_nat,
        lawful_local_permit=lawful_permit,
    )
    steps = [
        TransitionStep(
            0,
            Wave2Action(Wave2ActionKind.LOCAL_RESIDENCE_STAY, sp["name"], (("days_in_schengen", sch_days), ("days_in_local_territory", loc_days))),
            "AUTH",
            ActProvenance.LAWFUL_STATUTORY_ACT,
            _ts(10),
        ),
        TransitionStep(
            1,
            Wave2Action(Wave2ActionKind.MANUAL_EES_EXIT_FORM, sp["name"], (("processed", manual_done),)),
            "SIRI",
            ActProvenance.LAWFUL_STATUTORY_ACT,
            _ts(11),
        ),
        TransitionStep(
            2,
            Wave2Action(Wave2ActionKind.SBC_ART12_REBUTTAL, "SCHENGEN_BORDER", (("proof", rebuttal),)),
            "GUARD",
            ActProvenance.LAWFUL_STATUTORY_ACT,
            _ts(12),
        ),
    ]
    ok, states, rep = oracle.replay_trace(st0, steps)
    return ok, states[-1], rep


def audit_probe_8() -> Dict[str, Any]:
    # Attack 8.1: Boundary day values (90 vs 91, loc=0, permit=False)
    _, fin_90_0, _ = _replay_probe8(1, False, True, False, False, 90, 0)
    _, fin_90_1, _ = _replay_probe8(1, False, True, False, False, 90, 1)
    _, fin_91_0, _ = _replay_probe8(1, False, True, False, False, 91, 0)
    _, fin_nopermit, _ = _replay_probe8(1, False, False, False, False, 15, 100)

    # Attack 8.2: EES Art. 2(3)(g) scoping on Faroe (regime=2) & Greenland (regime=3) vs San Marino (regime=1)
    _, fin_fo_nat, _ = _replay_probe8(2, True, True, False, False, 15, 100)
    _, fin_gl_nat, _ = _replay_probe8(3, True, True, False, False, 15, 100)
    _, fin_sm_nat_true_perm, _ = _replay_probe8(1, True, True, False, False, 15, 100)

    # Attack 8.3: DEFECT CHECK — SM citizen (is_microstate_national=True, regime=1) with lawful_local_permit=False!
    _, fin_sm_nat_no_perm, _ = _replay_probe8(1, True, False, False, False, 15, 100)

    # Attack 8.4: Negative/zero days in Oracle precondition vs Z3 domain [1,120] x [0,180]
    ok_zero_days, fin_zero_days, _ = _replay_probe8(1, False, True, False, False, 0, 100)
    ok_neg_days, fin_neg_days, _ = _replay_probe8(1, False, True, False, False, -5, 100)

    # Attack 8.5: Greenland manual form leaves stale last_outcome="EES_FLAG_TRIGGERED"
    oracle = Wave2EdgeOracle()
    st_gl = Wave2OracleState(
        probe_domain="PROBE_8",
        clock=0,
        regime_code=3,
        is_open_schengen_enclave=False,
        auto_ees_exit_at_border=False,
        has_manual_ees_exit_workflow=True,
        art2_3_g_exempt_own_nationals=False,
        is_microstate_national=False,
        lawful_local_permit=True,
    )
    _, gl_states, _ = oracle.replay_trace(
        st_gl,
        [
            TransitionStep(0, Wave2Action(Wave2ActionKind.LOCAL_RESIDENCE_STAY, "GL", (("days_in_schengen", 15), ("days_in_local_territory", 100))), "A", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10)),
            TransitionStep(1, Wave2Action(Wave2ActionKind.MANUAL_EES_EXIT_FORM, "GL", (("processed", True),)), "SIRI", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(11)),
        ],
    )
    gl_after_manual = gl_states[-1]

    # Attack 8.6: 256-point Z3-vs-Oracle sweep across boundaries & permit=False
    mismatches_256 = 0
    for rc in (0, 1, 2, 3):
        sp = PROBE8_REGIMES[rc]
        for nat in (False, True):
            for perm in (False, True):
                for man in (False, True):
                    for reb in (False, True):
                        for sd, ld in ((15, 100), (90, 0), (90, 1), (91, 0)):
                            ees_ex = nat and sp["art2_3_g_exempt_own_nationals"]
                            ees_rec = sp["auto_ees_exit_at_border"] or (sp["has_manual_ees_exit_workflow"] and man)
                            calc = 0 if ees_ex else sd + (0 if ees_rec else ld)
                            z_pre = (not ees_ex) and (calc > 90)
                            z_act = (sd > 90) or ((not perm) and (sd + ld > 90))
                            z_sub = z_act or (z_pre and not reb)
                            ok_r, fin, rep = _replay_probe8(rc, nat, perm, man, reb, sd, ld)
                            if (
                                not ok_r
                                or not (rep["p1_precondition_soundness"] and rep["p3_history_immutability"] and rep["p4_sync_non_creation"])
                                or z_pre != fin.pre_rebuttal_ees_automated_flag
                                or z_act != fin.actual_schengen_overstay
                                or z_sub != fin.substantive_overstay_after_rebuttal
                            ):
                                mismatches_256 += 1

    return {
        "boundary_90_0": (fin_90_0.pre_rebuttal_ees_automated_flag, fin_90_0.actual_schengen_overstay),
        "boundary_90_1": (fin_90_1.pre_rebuttal_ees_automated_flag, fin_90_1.actual_schengen_overstay),
        "boundary_91_0": (fin_91_0.pre_rebuttal_ees_automated_flag, fin_91_0.actual_schengen_overstay),
        "no_local_permit_15_100": (fin_nopermit.pre_rebuttal_ees_automated_flag, fin_nopermit.actual_schengen_overstay),
        "faroe_microstate_nat_toggle_exempt": (not fin_fo_nat.ees_registered),
        "greenland_microstate_nat_toggle_exempt": (not fin_gl_nat.ees_registered),
        "sm_nat_true_permit_flags": (fin_sm_nat_true_perm.ees_registered, fin_sm_nat_true_perm.actual_schengen_overstay),
        "sm_nat_no_permit_defect": {
            "ees_registered": fin_sm_nat_no_perm.ees_registered,
            "ees_calculated_days": fin_sm_nat_no_perm.ees_calculated_days,
            "pre_rebuttal_ees_automated_flag": fin_sm_nat_no_perm.pre_rebuttal_ees_automated_flag,
            "actual_schengen_overstay": fin_sm_nat_no_perm.actual_schengen_overstay,
            "substantive_overstay_after_rebuttal": fin_sm_nat_no_perm.substantive_overstay_after_rebuttal,
        },
        "oracle_accepts_zero_days_in_schengen": ok_zero_days,
        "oracle_accepts_negative_days_in_schengen": ok_neg_days and (fin_neg_days.days_in_schengen == -5),
        "greenland_after_manual_exit": {
            "pre_flag": gl_after_manual.pre_rebuttal_ees_automated_flag,
            "substantive_overstay": gl_after_manual.substantive_overstay_after_rebuttal,
            "stale_last_outcome": gl_after_manual.last_outcome,
        },
        "sweep_256_mismatches": mismatches_256,
    }


# ---------------------------------------------------------------------------
# 3. PROBE 9 Adversarial Attacks
# ---------------------------------------------------------------------------

def _replay_probe9(
    zone: int,
    t_enc: int,
    sdays: int,
    fulfills: bool = False,
    asylum: bool = False,
    appeal: bool = False,
    fm: bool = False,
    coop: bool = True,
    ban: bool = True,
    departed: bool = False,
    age: int = 18,
) -> Tuple[bool, List[Wave2OracleState], Dict[str, Any]]:
    oracle = Wave2EdgeOracle()
    st0 = Wave2OracleState(
        probe_domain="PROBE_9",
        clock=0,
        zone=zone,
        t_pact_application=10,
        sis_art24_entry_ban_present=ban,
        bilateral_coop_active=coop,
    )
    steps = [
        TransitionStep(
            0,
            Wave2Action(
                Wave2ActionKind.SCREENING_ENCOUNTER,
                "EXT" if zone == 0 else "INL",
                (
                    ("zone", zone),
                    ("screening_days", sdays),
                    ("fulfills_sbc_art6", fulfills),
                    ("asylum_claim_lodged", asylum),
                    ("asylum_appeal_pending", appeal),
                    ("dir_2004_38_beneficiary", fm),
                ),
            ),
            "SCR",
            ActProvenance.LAWFUL_STATUTORY_ACT,
            _ts(t_enc),
        ),
        TransitionStep(1, Wave2Action(Wave2ActionKind.EURODAC_CIR_INDEX, "CIR", (("age_years", age),)), "EUR", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(t_enc + 1)),
        TransitionStep(2, Wave2Action(Wave2ActionKind.INTERNAL_BORDER_ART23A_CHECK, "INL", (("bilateral_coop_active", coop),)), "POL", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(t_enc + 2)),
        TransitionStep(3, Wave2Action(Wave2ActionKind.ACTUAL_EU_DEPARTURE, "EXT", (("departed", departed),)), "RET", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(t_enc + 3)),
    ]
    return oracle.replay_trace(st0, steps)


def audit_probe_9() -> Dict[str, Any]:
    # Attack 9.1: Screening cap boundaries {0, 1, 3, 4, 7, 8} across zone in {0, 1}
    cap_results: Dict[str, Any] = {}
    for z in (0, 1):
        for sd in (0, 1, 3, 4, 7, 8):
            ok_r, states_r, _ = _replay_probe9(z, 10, sd)
            cap_results[f"zone{z}_days{sd}"] = {
                "replay_ok": ok_r,
                "lawful_screening_held": states_r[-1].lawful_screening_held if ok_r else None,
            }

    # Attack 9.2: Pre-Pact vs Pact date (t_enc = 9 vs 10) AND fulfills_sbc_art6=True with sdays=0
    ok_pre_pact, _, rep_pre_pact = _replay_probe9(0, 9, 3)
    ok_fulfills_sdays0, _, rep_fulfills_sdays0 = _replay_probe9(0, 10, 0, fulfills=True)
    ok_fulfills_pre_pact, _, _ = _replay_probe9(0, 5, 0, fulfills=True)

    # Check Z3 allows fulfills_sbc_art6=True, screening_days=0, t_encounter=5 as SAT
    s_z3_reg_entry = z3.Solver()
    t_enc = z3.IntVal(5)
    sdays = z3.IntVal(0)
    fulfills = z3.BoolVal(True)
    lawful_scr = z3.And(t_enc >= 10, z3.Not(fulfills), sdays >= 1, sdays <= 7)
    s_z3_reg_entry.add(lawful_scr == False, fulfills == True)
    z3_allows_regular_entry_pre_pact_0days = str(s_z3_reg_entry.check()).upper()

    # Attack 9.3: Gnandi + Ouhrami + physically_present_eu after ACTUAL_EU_DEPARTURE(departed=True)
    ok_dep, states_dep, _ = _replay_probe9(0, 10, 2, asylum=True, appeal=True, departed=True)
    fin_dep = states_dep[-1]

    # Attack 9.4: SBC Art. 23a matrix across (zone, coop, fulfills, asylum, fm)
    art23a_mismatches = 0
    for z in (0, 1):
        for coop in (False, True):
            for ful in (False, True):
                for asy in (False, True):
                    for fm in (False, True):
                        z_a23 = (z == 1) and coop and (not ful) and (not asy) and (not fm)
                        ok_r, states_r, _ = _replay_probe9(z, 10, 1, fulfills=ful, asylum=asy, appeal=asy, fm=fm, coop=coop)
                        if not ok_r or states_r[-1].art23a_rapid_transfer_allowed != z_a23:
                            art23a_mismatches += 1

    # Attack 9.5: Eurodac age 5 vs 6
    _, st_age5, _ = _replay_probe9(0, 10, 1, age=5)
    _, st_age6, _ = _replay_probe9(0, 10, 1, age=6)

    # Attack 9.6: Count how many of Probe 9's 48 matrix cells aborted at Step 0
    p9 = run_probe_9()
    aborted_cells = sum(1 for c in p9.oracle_matrix_verifications if c.get("oracle_step0_rejected_over_cap", False))

    return {
        "cap_results": cap_results,
        "pre_pact_t9_rejected": (not ok_pre_pact) and rep_pre_pact["p1_precondition_soundness"],
        "z3_vs_oracle_mismatch_fulfills_art6_sdays0": {
            "z3_result": z3_allows_regular_entry_pre_pact_0days,
            "oracle_sdays0_t10_ok": ok_fulfills_sdays0,
            "oracle_sdays0_t5_ok": ok_fulfills_pre_pact,
            "oracle_rejection_reason": rep_fulfills_sdays0["steps"][0]["violation_reason"],
        },
        "gnandi_ouhrami_after_actual_departure": {
            "replay_ok": ok_dep,
            "actual_departure_from_eu": fin_dep.actual_departure_from_eu,
            "ouhrami_entry_ban_clock_started": fin_dep.ouhrami_entry_ban_clock_started,
            "physically_present_eu_still_true": fin_dep.physically_present_eu,
            "removal_barred_gnandi_still_true": fin_dep.removal_barred_gnandi,
        },
        "art23a_32_cell_mismatches": art23a_mismatches,
        "eurodac_age5_enrolled": st_age5[-1].eurodac_biometric_enrolled,
        "eurodac_age6_enrolled": st_age6[-1].eurodac_biometric_enrolled,
        "probe9_matrix_cells_aborted_at_step0": aborted_cells,
        "probe9_matrix_total_cells": len(p9.oracle_matrix_verifications),
    }


# ---------------------------------------------------------------------------
# 4. PROBE 10 Adversarial Attacks
# ---------------------------------------------------------------------------

def _replay_probe10(
    *,
    a_annex_ii: bool = True,
    a_etias: bool = True,
    a_days: int = 10,
    a_gainful: bool = True,
    a_art6_3_req: bool = True,
    a_nat_visa: bool = False,
    b_turkish: bool = True,
    b_standstill: bool = True,
    b_active_svc: bool = True,
    b_visa_c: bool = False,
    b_carrier_gate: bool = True,
    c_annex_ii: bool = True,
    c_bilat: bool = True,
    c_logged: bool = True,
    c_days: int = 105,
    c_exit_ms_a: bool = False,
) -> Tuple[bool, Wave2OracleState, Dict[str, Any]]:
    oracle = Wave2EdgeOracle()
    st0 = Wave2OracleState(
        probe_domain="PROBE_10",
        clock=0,
        a_is_annex_ii=a_annex_ii,
        a_has_valid_etias=a_etias,
        a_stay_days=a_days,
        a_gainful_activity=a_gainful,
        a_ms_b_art6_3_gainful_visa_required=a_art6_3_req,
        a_has_ms_b_national_visa=a_nat_visa,
        b_is_turkish_national=b_turkish,
        b_ms_standstill_bound=b_standstill,
        b_active_service_provision=b_active_svc,
        b_has_schengen_visa_c=b_visa_c,
        b_carrier_uniform_annex1_gate=b_carrier_gate,
        c_is_annex_ii=c_annex_ii,
        c_bilateral_ext_ms_a=c_bilat,
        c_bilateral_logged_in_ees=False,
        c_stay_days=c_days,
        c_exit_ms_is_ms_a=c_exit_ms_a,
    )
    steps = [
        TransitionStep(0, Wave2Action(Wave2ActionKind.MS_B_GAINFUL_ACTIVITY, "MS_B"), "INSP", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1)),
        TransitionStep(1, Wave2Action(Wave2ActionKind.CARRIER_PREBOARD_CHECK, "MS_A"), "CARR", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(2, t_pbc=2)),
        TransitionStep(2, Wave2Action(Wave2ActionKind.LOG_BILATERAL_IN_EES, "MS_A", (("logged", c_logged),)), "IMM", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(3)),
        TransitionStep(3, Wave2Action(Wave2ActionKind.EXIT_WITH_BILATERAL_EXT, "MS_A" if c_exit_ms_a else "MS_B", (("exit_ms_is_ms_a", c_exit_ms_a),)), "BORD", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(4)),
    ]
    ok, states, rep = oracle.replay_trace(st0, steps)
    return ok, states[-1], rep


def audit_probe_10() -> Dict[str, Any]:
    # 10A Attacks
    _, fin_10a_nat_visa, _ = _replay_probe10(a_nat_visa=True)
    _, fin_10a_non_gainful, _ = _replay_probe10(a_gainful=False)
    _, fin_10a_no_art6_3, _ = _replay_probe10(a_art6_3_req=False)
    _, fin_10a_day90, _ = _replay_probe10(a_days=90, a_gainful=False)
    _, fin_10a_day91, _ = _replay_probe10(a_days=91, a_gainful=False)

    # 10B Attacks
    _, fin_10b_gate_false, _ = _replay_probe10(b_carrier_gate=False)
    _, fin_10b_visa_c, _ = _replay_probe10(b_visa_c=True, b_carrier_gate=True)
    _, fin_10b_non_turkish, _ = _replay_probe10(b_turkish=False, b_carrier_gate=False)
    _, fin_10b_no_standstill, _ = _replay_probe10(b_standstill=False, b_carrier_gate=False)
    _, fin_10b_demirkan, _ = _replay_probe10(b_active_svc=False, b_carrier_gate=False)

    # 10C Attacks
    _, fin_10c_unlogged_ms_a, _ = _replay_probe10(c_logged=False, c_exit_ms_a=True, c_days=105)
    _, fin_10c_day90, _ = _replay_probe10(c_logged=False, c_exit_ms_a=False, c_days=90)
    _, fin_10c_day180, _ = _replay_probe10(c_logged=True, c_exit_ms_a=True, c_days=180)
    _, fin_10c_day181, _ = _replay_probe10(c_logged=True, c_exit_ms_a=True, c_days=181)

    return {
        "10a_nat_visa_lawful_ms_b": fin_10a_nat_visa.lawful_activity_in_ms_b,
        "10a_non_gainful_lawful_ms_b": fin_10a_non_gainful.lawful_activity_in_ms_b,
        "10a_no_art6_3_req_lawful_ms_b": fin_10a_no_art6_3.lawful_activity_in_ms_b,
        "10a_day90_lawful_ms_b": fin_10a_day90.lawful_activity_in_ms_b,
        "10a_day91_lawful_ms_b": fin_10a_day91.lawful_activity_in_ms_b,
        "10b_gate_false_boarding": fin_10b_gate_false.carrier_boarding_allowed,
        "10b_visa_c_with_gate_true_boarding": fin_10b_visa_c.carrier_boarding_allowed,
        "10b_non_turkish_soysal_and_boarding": (fin_10b_non_turkish.substantive_visa_exemption_soysal, fin_10b_non_turkish.carrier_boarding_allowed),
        "10b_no_standstill_soysal_and_boarding": (fin_10b_no_standstill.substantive_visa_exemption_soysal, fin_10b_no_standstill.carrier_boarding_allowed),
        "10b_demirkan_soysal_and_boarding": (fin_10b_demirkan.substantive_visa_exemption_soysal, fin_10b_demirkan.carrier_boarding_allowed),
        "10c_unlogged_exit_ms_a_105": (fin_10c_unlogged_ms_a.exit_lawful_no_overstay, fin_10c_unlogged_ms_a.ees_overstay_flag),
        "10c_day90_exit_ms_b": (fin_10c_day90.exit_lawful_no_overstay, fin_10c_day90.ees_overstay_flag),
        "10c_day180_exit_ms_a": (fin_10c_day180.bilateral_shield_valid, fin_10c_day180.exit_lawful_no_overstay, fin_10c_day180.ees_overstay_flag),
        "10c_day181_exit_ms_a": (fin_10c_day181.bilateral_shield_valid, fin_10c_day181.exit_lawful_no_overstay, fin_10c_day181.ees_overstay_flag),
    }


def main() -> int:
    report = {
        "integrity": audit_integrity_and_non_regression(),
        "probe_7": audit_probe_7(),
        "probe_8": audit_probe_8(),
        "probe_9": audit_probe_9(),
        "probe_10": audit_probe_10(),
    }
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
