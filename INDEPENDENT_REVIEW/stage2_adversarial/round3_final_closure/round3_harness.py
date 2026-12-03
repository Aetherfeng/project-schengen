#!/usr/bin/env python3
"""
Agent 05B (Independent Red Team) — Round 3 Final Closure & Probe 5 Adversarial Harness.

Evaluates Agent 04's Wave-2 commit `131305e` (HEAD `b7a8258`):
  1. Closure verification for residual disputes DSP-009, DSP-015, DSP-017
  2. Non-regression spot checks for the 7 already-closed disputes (DSP-010..014, 016, 018)
  3. Adversarial attacks on Action #19 PRE_BOARD_CHECK, Probe 5, 9-timestamp upgrade,
     and Reg 2018/1861 Art. 28 default-opt-in gating (ATK-11..ATK-14)
  4. Governance isolation, leakage check, and manifest reproducibility

Write boundary: lives strictly under INDEPENDENT_REVIEW/stage2_adversarial/round3_final_closure/.
Never modifies MODEL/, EXPERIMENTS/, LEGAL/, GOVERNANCE/, or Round-1/Round-2 files.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

import z3

REPO_ROOT = Path("/home/coder/workspace/shengen")
EXPLORATORY_DIR = REPO_ROOT / "MODEL" / "exploratory"
MANIFEST_PATH = REPO_ROOT / "EXPERIMENTS" / "discovery" / "exploratory_wave1_manifest.json"
QUESTIONS_PATH = REPO_ROOT / "EXPERIMENTS" / "counterexamples" / "exploratory_wave1_questions_for_legal_team.md"

sys.path.insert(0, str(EXPLORATORY_DIR))

from core_kernel import ActProvenance, EventTimestamps, TransitionStep  # noqa: E402
import schengen_oracle as so  # noqa: E402
import z3_exploratory_probes as zp  # noqa: E402


def _ts(
    t_eff: int,
    t_dec: int,
    t_srv: int,
    t_db_e: int,
    t_db_v: int,
    t_exec: int,
    t_app: int | None = None,
    t_pbc: int | None = None,
    t_cut: int | None = None,
) -> EventTimestamps:
    return EventTimestamps(
        t_legal_effect=t_eff,
        t_decision=t_dec,
        t_service=t_srv,
        t_db_entry=t_db_e,
        t_db_visible=t_db_v,
        t_execution=t_exec,
        t_application=t_app,
        t_pre_boarding_check=t_pbc,
        t_cutover=t_cut,
    )


def _base_ts(t: int) -> EventTimestamps:
    return _ts(t, t, t, t, t, t)


def verify_isolation_and_manifest() -> Dict[str, Any]:
    approved_files = sorted(p.name for p in (REPO_ROOT / "MODEL" / "approved").iterdir())

    leakage_hits: List[str] = []
    for target in [REPO_ROOT / "MODEL" / "approved", REPO_ROOT / "LEGAL", REPO_ROOT / "GOVERNANCE" / "CLAIM_LEDGER.csv"]:
        files = [target] if target.is_file() else [p for p in target.rglob("*") if p.is_file()]
        for f in files:
            txt = f.read_text(encoding="utf-8", errors="replace")
            if "HYPOTHETICAL_PENDING_REVIEW" in txt or "HYP_" in txt:
                leakage_hits.append(str(f))

    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    agg = manifest["aggregate_counts"]
    manifest_ok = (
        agg["probe_count"] == 5
        and agg["total_distinct_queries"] == 28
        and agg["total_solver_calls"] == 33
        and agg["primary_sat"] == 5
        and agg["control_sat"] == 1
        and agg["optimize_passes"] == 5
        and agg["total_sat"] == 9
        and agg["total_unsat"] == 19
        and agg["total_unknown"] == 0
        and agg["all_differential_oracle_checks_passed"] is True
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_manifest = Path(tmpdir) / "manifest.json"
        tmp_questions = Path(tmpdir) / "questions.md"
        proc = subprocess.run(
            [
                sys.executable,
                str(EXPLORATORY_DIR / "run_exploratory.py"),
                "--manifest-path",
                str(tmp_manifest),
                "--questions-path",
                str(tmp_questions),
            ],
            cwd="/home/coder/workspace",
            capture_output=True,
            text=True,
            check=True,
        )
        repro_q = tmp_questions.read_text(encoding="utf-8")
        orig_q = QUESTIONS_PATH.read_text(encoding="utf-8")
        questions_byte_identical = repro_q == orig_q
        repro_m = json.loads(tmp_manifest.read_text(encoding="utf-8"))
        repro_agg_match = repro_m["aggregate_counts"] == agg

    return {
        "approved_dir_entries": approved_files,
        "approved_empty_except_gitkeep": approved_files == [".gitkeep"],
        "leakage_hits": leakage_hits,
        "manifest_aggregate_counts": agg,
        "manifest_reconciliation_ok": manifest_ok,
        "external_cwd_repro_exit_code": proc.returncode,
        "questions_byte_identical": questions_byte_identical,
        "repro_aggregate_counts_match": repro_agg_match,
    }


def verify_dsp_009() -> Dict[str, Any]:
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("R3_09", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord(
                    "PP_09",
                    so.DocType.PASSPORT,
                    so.CountryCode.THIRD_COUNTRY,
                    None,
                    (so.CountryCode.MS_A,),
                    0,
                    3650,
                    False,
                    so.DocLegalStatus.VALID,
                    True,
                    "BIO_V1",
                    _base_ts(0),
                ),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(
                    so.CountryCode.MS_A,
                    so.EntryRight.PERMITTED,
                    (so.StayBasis.SHORT_STAY_90_180,),
                    etias_exempt=True,
                ),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )

    # 1. Round-2 residual witness: Apply with t_decision=100, t_execution=10 MUST be rejected
    ok_inv, _, rep_inv = oracle.replay_trace(
        init,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030),
                "APPLICANT",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(100, 100, 100, 100, 100, 10),
            )
        ],
    )

    # 2. Optional Wave-2 timestamps validation checks
    opt_checks = {
        "valid_9_timestamps_accepted": _ts(10, 10, 10, 10, 12, 15, t_app=5, t_pbc=14, t_cut=100).validate_lawful_timestamps(0)[0],
        "t_application_gt_t_decision_rejected": not _ts(10, 10, 10, 10, 10, 15, t_app=11).validate_lawful_timestamps(0)[0],
        "t_pre_boarding_check_gt_t_execution_rejected": not _ts(10, 10, 10, 10, 10, 15, t_pbc=16).validate_lawful_timestamps(0)[0],
        "negative_t_application_rejected": not _ts(10, 10, 10, 10, 10, 15, t_app=-1).validate_lawful_timestamps(0)[0],
        "negative_t_pre_boarding_check_rejected": not _ts(10, 10, 10, 10, 10, 15, t_pbc=-1).validate_lawful_timestamps(0)[0],
        "negative_t_cutover_rejected": not _ts(10, 10, 10, 10, 10, 15, t_cut=-1).validate_lawful_timestamps(0)[0],
    }

    # 3. ATK-13: Split-clock & unchecked optional timestamp flaws
    init_pp_exp = so.SchengenState(
        identity=so.IdentityState("ATK13_A", ("ANNEX_I_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_EXP", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 5, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                so.DocumentRecord("EFC_A", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.MS_A, "PP_EXP", (so.CountryCode.MS_A,), 0, 100, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_split_a, _, rep_split_a = oracle.replay_trace(
        init_pp_exp,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A),
                "CARRIER",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(4, 4, 4, 4, 4, 6, t_pbc=4),
            )
        ],
    )

    init_pp_fut = so.SchengenState(
        identity=init_pp_exp.identity,
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_FUT", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 5, 100, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                so.DocumentRecord("EFC_A", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.MS_A, "PP_FUT", (so.CountryCode.MS_A,), 0, 100, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_split_b, st_split_b, _ = oracle.replay_trace(
        init_pp_fut,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A),
                "CARRIER",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(6, 6, 6, 6, 6, 6, t_pbc=2),
            )
        ],
    )

    init_clk50_docs = so.DocumentState(
        documents=(
            so.DocumentRecord("PP_50", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 100, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            so.DocumentRecord("EFC_A50", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.MS_A, "PP_50", (so.CountryCode.MS_A,), 0, 100, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
        )
    )
    ok_retro_pbc, st_retro_pbc, _ = oracle.replay_trace(
        so.SchengenState(
            identity=init_pp_exp.identity,
            documents=init_clk50_docs,
            entitlements=init.entitlements,
            spatial=so.SpatialState(),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(),
            clock=50,
        ),
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A),
                "CARRIER",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(50, 50, 50, 50, 50, 50, t_pbc=1, t_cut=999),
            )
        ],
    )

    ok_apply_ign, st_apply_ign, _ = oracle.replay_trace(
        init,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030, target_id="APP_1"),
                "APPLICANT",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(10, 10, 10, 10, 10, 10, t_app=2),
            )
        ],
    )

    dsp009_core_fixed = (not ok_inv) and rep_inv["p1_precondition_soundness"] and all(opt_checks.values())
    return {
        "dispute_id": "DSP-009",
        "verdict": "VERIFIED_FIXED_CLOSE" if dsp009_core_fixed else "REMAINS_OPEN",
        "t_execution_lt_t_decision_rejected": not ok_inv,
        "p1_soundness": rep_inv["p1_precondition_soundness"],
        "rejection_reason": rep_inv["steps"][0].get("violation_reason"),
        "optional_timestamp_checks": opt_checks,
        "atk13_new_wave2_defects": {
            "split_clock_valid_at_tpbc_rejected_at_texec": (not ok_split_a),
            "split_clock_valid_at_texec_denied_at_tpbc": (ok_split_b and st_split_b[-1].spatial.last_border_outcome == "DENIED_BOARDING_CARRIER_LIABILITY"),
            "retroactive_tpbc_lt_clock_accepted": ok_retro_pbc,
            "retroactive_checked_at_recorded": st_retro_pbc[-1].databases.api_pnr_submissions[0].checked_at if ok_retro_pbc else None,
            "apply_ignores_t_application_filed_at": st_apply_ign[-1].admin_proc.pending_applications[0].filed_at if ok_apply_ign else None,
        },
    }


def verify_dsp_015() -> Dict[str, Any]:
    oracle = so.SchengenOracle()
    init_no_msc = so.SchengenState(
        identity=so.IdentityState("R3_15", ("TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_15", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A, so.CountryCode.MS_C), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                so.DocumentRecord("RES_A", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, "PP_15", (so.CountryCode.MS_A,), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.NATIONAL_RESIDENCE,), True, True, True),)
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )

    # 1. Un-seeded MS_C SBC Art. 6(5)(a) transit
    ok_tr, st_tr, _ = oracle.replay_trace(
        init_no_msc,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_1", consultation_resolved=True), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=True), "BORDER_MS_C", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    # National alert at MS_C still blocks transit
    init_nat = so.SchengenState(
        identity=init_no_msc.identity,
        documents=init_no_msc.documents,
        entitlements=init_no_msc.entitlements,
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(national_alert_countries=(so.CountryCode.MS_C,)),
        clock=0,
    )
    ok_nat, st_nat, _ = oracle.replay_trace(
        init_nat,
        [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=True), "BORDER_MS_C", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))],
    )

    # 2. Explicit Art. 28 blocking & resolution on separate ID
    ok_blk, st_blk, _ = oracle.replay_trace(
        init_no_msc,
        [TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_PRE", art28_prior_consultation_required=True, consultation_resolved=False), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1))],
    )
    ok_res, st_res, _ = oracle.replay_trace(
        st_blk[-1],
        [TransitionStep(1, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_POST", consultation_resolved=True), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))],
    )

    # 3. Probe 2 5-point sweep
    p2 = zp.run_probe_2()
    base_steps = [
        TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_24_1", consultation_resolved=True), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 2, 2)),
        TransitionStep(1, so.SchengenAction(so.ActionType.APPEAL, so.CountryCode.MS_B, target_id="DEC_SIS_24_1"), "TRV", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(3)),
        TransitionStep(2, so.SchengenAction(so.ActionType.SUSPEND, so.CountryCode.MS_B, target_id="DEC_SIS_24_1"), "CRT", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 4, 10, 4, 10, 4)),
        TransitionStep(3, so.SchengenAction(so.ActionType.WITHDRAW_ALERT, so.CountryCode.MS_B, target_id="SIS_24_1"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 4, 10, 4, 12, 4)),
    ]
    sweep_results = []
    for t in [5, 9, 10, 11, 12]:
        ok_s, st_s, _ = oracle.replay_trace(
            p2.initial_state,
            base_steps + [
                TransitionStep(4, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_C), "EU_LISA", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(t)),
                TransitionStep(5, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=False), "BORDER_MS_C", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(t)),
            ],
        )
        susp = so.judicial_suspension_active(st_s[-1])
        outcome = st_s[-1].spatial.last_border_outcome
        expected_susp = t >= 10
        expected_outcome = "REFUSED_SIS_ART24" if t < 12 else "ADMITTED"
        sweep_results.append({
            "t": t,
            "ok": ok_s,
            "suspension_active": susp,
            "outcome": outcome,
            "agreed": ok_s and (susp == expected_susp) and (outcome == expected_outcome),
        })

    # 4. ATK-14 residual defects in _step_alert:
    # (a) Default ALERT (art28_prior_consultation_required=False) still activates SISAlert24 unilaterally with PENDING SIRENE!
    ok_def, st_def, _ = oracle.replay_trace(
        init_no_msc,
        [TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_DEF"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1))],
    )
    default_alert_active = st_def[-1].databases.sis_border_alerts[0].active
    default_sirene_status = st_def[-1].admin_proc.sirene_consultations[0].status
    default_visible = so._has_visible_active_sis_alert(st_def[-1])

    # (b) Same-ID resolution duplicates SIS_PRE / DEC_SIS_PRE and breaks Appeal / WithdrawAlert
    ok_same, st_same, _ = oracle.replay_trace(
        st_blk[-1],
        [TransitionStep(1, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_PRE", consultation_resolved=True), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))],
    )
    ok_app_same, _, rep_app_same = oracle.replay_trace(
        st_same[-1],
        [TransitionStep(2, so.SchengenAction(so.ActionType.APPEAL, so.CountryCode.MS_B, target_id="DEC_SIS_PRE"), "TRV", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(3))],
    )

    return {
        "dispute_id": "DSP-015",
        "verdict": "PARTIAL_REMAINS_OPEN",
        "unseeded_msc_transit_admitted": ok_tr and st_tr[-1].spatial.last_border_outcome == "ADMITTED_TRANSIT_SBC_ART6_5_A",
        "unseeded_msc_transit_ees_exempt": ok_tr and (not st_tr[-1].databases.ees_file.present),
        "national_alert_blocks_transit": ok_nat and st_nat[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK",
        "explicit_art28_blocked_when_unresolved": (not st_blk[-1].databases.sis_border_alerts[0].active) and (not so._has_visible_active_sis_alert(st_blk[-1])),
        "explicit_art28_resolved_on_new_id": so._has_visible_active_sis_alert(st_res[-1]) and st_res[-1].admin_proc.sirene_consultations[0].status == "RESOLVED_ALLOW_ALERT",
        "probe2_5pt_sweep_all_agreed": all(r["agreed"] for r in sweep_results),
        "probe2_5pt_sweep": sweep_results,
        "atk14_art28_residual_defects": {
            "default_alert_unilaterally_active": default_alert_active,
            "default_alert_sirene_status": default_sirene_status,
            "default_alert_visible_active": default_visible,
            "same_id_resolution_duplicate_count": len(st_same[-1].databases.sis_border_alerts),
            "same_id_resolution_actives": [a.active for a in st_same[-1].databases.sis_border_alerts],
            "appeal_on_same_id_resolved_alert_ok": ok_app_same,
            "appeal_on_same_id_failure_reason": rep_app_same["steps"][0].get("violation_reason"),
        },
    }


def verify_dsp_017() -> Dict[str, Any]:
    p4 = zp.run_probe_4()
    pair_map = {x["pair"]: x["result"] for x in p4.minimized_witness["pair_matrix_scan"]}

    init_aligned = (
        p4.minimized_witness["init_res_valid"] is True
        and p4.minimized_witness["init_ees_present"] == p4.initial_state.databases.ees_file.present
        and p4.minimized_witness["init_ees_erased"] == p4.initial_state.databases.ees_file.erased
        and p4.minimized_witness["init_ees_exempt"] is True
        and p4.minimized_witness["init_ees_calc_days"] == p4.initial_state.databases.ees_file.calc_days
        and p4.minimized_witness["init_q_ees_erase"] == any(
            m.payload_kind == "EES_ERASE" for m in p4.initial_state.databases.sync_queue
        )
    )

    # Exhaustive 12-ordered-pair (6 unordered pairs) check in SchengenOracle over diverse reachable states
    oracle = so.SchengenOracle()
    s_p4 = zp._build_reachable_probe4_state(oracle)
    s_sd = zp._build_reachable_probe4_sync_delete_state(oracle)

    clean_no_sync = so.SchengenState(
        identity=s_p4.identity,
        documents=s_p4.documents,
        entitlements=s_p4.entitlements,
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    _, st_erased, _ = oracle.replay_trace(
        clean_no_sync,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(0)),
            TransitionStep(1, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030), "A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
            TransitionStep(2, so.SchengenAction(so.ActionType.ISSUE, so.CountryCode.MS_A, doc_id="RES_1", doc_type=so.DocType.RESIDENCE_PERMIT_1030, valid_until=370), "I", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(2, 2, 2, 2, 3, 2)),
            TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_A), "S", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(3)),
        ],
    )
    s_erased = st_erased[-1]

    clean_short_stay = so.SchengenState(
        identity=so.IdentityState("P4_SS", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_SS", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), ees_exempt=False, etias_exempt=True),)
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    _, st_ss, _ = oracle.replay_trace(
        clean_short_stay,
        [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(0))],
    )
    s_ss = st_ss[-1]

    op_builders = {
        0: ("Revoke", lambda idx: TransitionStep(idx, so.SchengenAction(so.ActionType.REVOKE, so.CountryCode.MS_A, doc_id="RES_1"), "IMM", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10))),
        1: ("Synchronize", lambda idx: TransitionStep(idx, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_A), "SYNC", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10))),
        2: ("ChangeResidenceStatus", lambda idx: TransitionStep(idx, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_RESIDENT), "STAT", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10))),
        3: ("Delete", lambda idx: TransitionStep(idx, so.SchengenAction(so.ActionType.DELETE, so.CountryCode.MS_A, target_id="EES"), "DEL", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10))),
    }
    oracle_non_comm = set()
    for state_label, init_s in [("probe4_init", s_p4), ("sync_del_init", s_sd), ("ees_erased", s_erased), ("short_stay_no_res", s_ss)]:
        for a in range(4):
            for b in range(a + 1, 4):
                ok_ab, st_ab, _ = oracle.replay_trace(init_s, [op_builders[a][1](0), op_builders[b][1](1)])
                ok_ba, st_ba, _ = oracle.replay_trace(init_s, [op_builders[b][1](0), op_builders[a][1](1)])
                if ok_ab and ok_ba and st_ab[-1] != st_ba[-1]:
                    oracle_non_comm.add(f"({op_builders[a][0]}, {op_builders[b][0]})")

    z3_non_comm = set(p4.minimized_witness["non_commuting_pairs_discovered"])
    expected_3 = {"(Revoke, Synchronize)", "(Revoke, ChangeResidenceStatus)", "(Synchronize, Delete)"}
    all_3_verified = (
        z3_non_comm == expected_3
        and oracle_non_comm == expected_3
        and init_aligned
        and len(p4.additional_pair_verifications or []) == 3
        and all(pv["non_commutative_confirmed"] for pv in (p4.additional_pair_verifications or []))
    )

    return {
        "dispute_id": "DSP-017",
        "verdict": "VERIFIED_FIXED_CLOSE" if all_3_verified else "REMAINS_OPEN",
        "pair_matrix_scan": pair_map,
        "z3_non_commuting_pairs": sorted(z3_non_comm),
        "oracle_non_commuting_pairs": sorted(oracle_non_comm),
        "fourth_non_commuting_pair_found": bool(oracle_non_comm - expected_3),
        "initial_state_1to1_aligned": init_aligned,
        "additional_pair_verifications": p4.additional_pair_verifications,
    }


def non_regression_7_closed() -> Dict[str, Any]:
    oracle = so.SchengenOracle()
    results: Dict[str, Any] = {}

    # DSP-010: expired/future passport & pre-visibility ETIAS rejected
    init10 = so.SchengenState(
        identity=so.IdentityState("NR10", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_E", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 100, 150, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=False),)
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(etias_record=so.ETIASRecord("ET1", "PP_E", so.DocLegalStatus.VALID, "BIO_V1", visible_at=130)),
        clock=0,
    )
    ok_fut, _, _ = oracle.replay_trace(init10, [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(50))])
    ok_pre_et, st_pre_et, _ = oracle.replay_trace(init10, [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(120))])
    ok_vis_et, st_vis_et, _ = oracle.replay_trace(init10, [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(130))])
    results["DSP-010"] = {
        "status": "NON_REGRESSION_VERIFIED" if (not ok_fut and ok_pre_et and st_pre_et[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK" and ok_vis_et and st_vis_et[-1].spatial.last_border_outcome == "ADMITTED") else "REGRESSION",
    }

    # DSP-011: rolling 90/180
    d_96 = so.compute_rolling_180_days(((0, 59), (65, 100)), 100)
    d_90 = so.compute_rolling_180_days(((0, 59), (59, 89)), 89)
    d_40 = so.compute_rolling_180_days(((0, 59), (200, 235)), 235)
    results["DSP-011"] = {
        "status": "NON_REGRESSION_VERIFIED" if (d_96 == 96 and d_90 == 90 and d_40 == 40) else "REGRESSION",
        "counts": {"d_96": d_96, "d_90": d_90, "d_40": d_40},
    }

    # DSP-012: downgrade cleanup
    init12 = so.SchengenState(
        identity=so.IdentityState("NR12", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(documents=(so.DocumentRecord("PP_12", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),)),
        entitlements=so.EntitlementState(by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=False),)),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(etias_record=so.ETIASRecord("ET12", "PP_12", so.DocLegalStatus.VALID, "BIO_V1", 0)),
        clock=0,
    )
    ok12, st12, _ = oracle.replay_trace(
        init12,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_RESIDENT), "S", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_SHORT_STAY), "S", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    ent12 = st12[-1].entitlements.get(so.CountryCode.MS_A)
    results["DSP-012"] = {
        "status": "NON_REGRESSION_VERIFIED" if (ok12 and ent12 and so.StayBasis.NATIONAL_RESIDENCE not in ent12.stay_basis and not ent12.ees_exempt and not ent12.etias_exempt) else "REGRESSION",
    }

    # DSP-013: Probe 1 Art. 35(6) <= 7d ceiling
    p1 = zp.run_probe_1()
    ok13_8, _, _ = oracle.replay_trace(
        p1.initial_state,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(0)),
            TransitionStep(1, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030), "A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(2, so.SchengenAction(so.ActionType.ISSUE, so.CountryCode.MS_A, doc_id="R", doc_type=so.DocType.RESIDENCE_PERMIT_1030), "I", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 9, 1)),
        ],
    )
    results["DSP-013"] = {
        "status": "NON_REGRESSION_VERIFIED" if (p1.primary_query_result == "SAT" and p1.minimized_witness["art35_6_erasure_lag_days"] <= 7 and not ok13_8) else "REGRESSION",
    }

    # DSP-014: Probe 2 t_service alignment
    p2 = zp.run_probe_2()
    results["DSP-014"] = {
        "status": "NON_REGRESSION_VERIFIED" if (p2.primary_query_result == "SAT" and all(c["passed"] for c in p2.control_queries)) else "REGRESSION",
    }

    # DSP-016: Probe 3 WHITE MID & hold vs refusal
    p3 = zp.run_probe_3()
    ok16, st16, _ = oracle.replay_trace(
        p3.initial_state,
        list(p3.witness_steps[:4]) + [
            TransitionStep(4, so.SchengenAction(so.ActionType.CORRECT, so.CountryCode.MS_A, target_id="MID"), "SIRENE", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(5)),
        ],
    )
    results["DSP-016"] = {
        "status": "NON_REGRESSION_VERIFIED" if (p3.primary_query_result == "SAT" and ok16 and all(m.color == so.MIDLinkColor.WHITE for m in st16[-1].databases.mid_links)) else "REGRESSION",
    }

    # DSP-018: Manifest counts & unknown=0
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    agg = manifest["aggregate_counts"]
    results["DSP-018"] = {
        "status": "NON_REGRESSION_VERIFIED" if (agg["probe_count"] == 5 and agg["total_distinct_queries"] == 28 and agg["total_solver_calls"] == 33 and agg["total_unknown"] == 0) else "REGRESSION",
    }
    return results


def attack_probe5_and_preboard() -> Dict[str, Any]:
    oracle = so.SchengenOracle()
    p5 = zp.run_probe_5()

    # ATK-11: Probe 5 hardcodes CountryEntitlement(MS_A) & omits Dir 2004/38 Art. 3(1) accompanying/joining & mobile EU citizen
    init_no_ent = so.SchengenState(
        identity=so.IdentityState("ATK11_NOENT", ("ANNEX_I_TCN",), ("BIO_V1",), "BIO_V1", eu_citizen=False, identity_categories=(so.LegalCategory.TCN_SHORT_STAY,)),
        documents=p5.initial_state.documents,
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_noent, st_noent, _ = oracle.replay_trace(init_no_ent, p5.witness_steps)

    init_expired_card_hardcoded_ent = so.SchengenState(
        identity=p5.initial_state.identity,
        documents=so.DocumentState(
            documents=(
                p5.initial_state.documents.documents[0],
                so.DocumentRecord("EFC_EXP", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.IE, "PP_5", (so.CountryCode.MS_A,), 0, 0, False, so.DocLegalStatus.EXPIRED, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=p5.initial_state.entitlements,
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_exp_ent, st_exp_ent, _ = oracle.replay_trace(init_expired_card_hardcoded_ent, p5.witness_steps)
    hardcoded_ent_persists_with_expired_card = (
        ok_exp_ent
        and st_exp_ent[-1].entitlements.get(so.CountryCode.MS_A).entry_right == so.EntryRight.OVERRIDDEN_EU_FREE_MOVEMENT
    )

    # Unaccompanied / non-mobile Art. 10 cardholder entering MS_A with active SIS alert -> unconditional REFUSED_SIS_ART24 without Art. 27 check
    init_sis_efc = so.SchengenState(
        identity=p5.initial_state.identity,
        documents=p5.initial_state.documents,
        entitlements=p5.initial_state.entitlements,
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_sis_efc, st_sis_efc, _ = oracle.replay_trace(
        init_sis_efc,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_EFC"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )

    # ATK-12: Z3-vs-Oracle mismatches & tautological Touring Tours control
    # (a) Mismatched linked_passport_id + bio_profile + LTV territorial_scope still CLEARS boarding in Oracle
    s_mismatch = so.SchengenState(
        identity=so.IdentityState("ATK12_MISM", ("ANNEX_I_TCN",), ("BIO_V1", "BIO_V2"), "BIO_V2"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_OLD", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 100, False, so.DocLegalStatus.SUPERSEDED, True, "BIO_V1", _base_ts(0)),
                so.DocumentRecord("PP_NEW", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 100, False, so.DocLegalStatus.VALID, True, "BIO_V2", _base_ts(0)),
                so.DocumentRecord("EFC_OLD", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.MS_A, "PP_OLD", (so.CountryCode.MS_B,), 0, 100, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_mism, st_mism, _ = oracle.replay_trace(
        s_mismatch,
        [TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 10, 10, 10, 10, 10, t_pbc=10))],
    )

    # (b) Internal Schengen non-coach routes bypass Touring Tours precondition
    ok_int_air, st_int_air, _ = oracle.replay_trace(
        init_no_ent,
        [TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A, route_kind="INTERNAL_SCHENGEN_AIR"), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 1, 1, t_pbc=1))],
    )

    # (c) Z3 Control Query 2 is tautological even if enforce_touring_tours were False (because Not(is_internal_schengen_coach) is inside denied_boarding_carrier_liability)
    s_taut = z3.Solver()
    is_coach = z3.Bool("is_internal_schengen_coach")
    has_pp = z3.Bool("has_valid_passport")
    clears = z3.Bool("carrier_clears_boarding")
    denied_def = z3.And(z3.Not(is_coach), has_pp, z3.Not(clears))
    s_taut.add(is_coach == True, has_pp == True, denied_def == True)
    taut_res = str(s_taut.check()).upper()

    # (d) Expired card is properly denied in Oracle, while Z3 globally asserts t_card_valid_from <= t_pre_boarding_check <= t_card_valid_until
    ok_exp_deny, st_exp_deny, _ = oracle.replay_trace(
        init_expired_card_hardcoded_ent,
        [TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 1, 1, t_pbc=1))],
    )

    return {
        "probe5_primary": p5.primary_query_result,
        "probe5_witness": p5.minimized_witness,
        "probe5_controls_passed": all(c["passed"] for c in p5.control_queries),
        "atk11_hardcoded_entitlement_and_missing_art3_1": {
            "without_preseeded_entitlement_oracle_reports_NONE": (ok_noent and st_noent[-1].entitlements.get(so.CountryCode.MS_A) is None),
            "expired_card_still_reports_OVERRIDDEN_EU_FREE_MOVEMENT": hardcoded_ent_persists_with_expired_card,
            "sis_alert_refuses_art10_cardholder_without_art27_check": (ok_sis_efc and st_sis_efc[-1].spatial.last_border_outcome == "REFUSED_SIS_ART24"),
        },
        "atk12_probe5_semantic_mismatches_and_touring_tours": {
            "mismatched_passport_bio_scope_card_clears_boarding": (ok_mism and st_mism[-1].spatial.last_border_outcome == "CLEARED_BOARDING"),
            "internal_schengen_air_accepted_by_precondition": (ok_int_air and st_int_air[-1].spatial.last_border_outcome == "DENIED_BOARDING_CARRIER_LIABILITY"),
            "z3_touring_tours_control_tautological_even_without_enforce_flag": taut_res,
            "oracle_denies_expired_card_at_preboard": (ok_exp_deny and st_exp_deny[-1].spatial.last_border_outcome == "DENIED_BOARDING_CARRIER_LIABILITY"),
        },
    }


def main() -> int:
    payload = {
        "reviewer": "Agent 05B — Stage 2 Round 3 Final Closure & Probe 5 Adversarial Attack",
        "target_commit": "131305e",
        "isolation_and_manifest": verify_isolation_and_manifest(),
        "residual_closure_verdicts": {
            "DSP-009": verify_dsp_009(),
            "DSP-015": verify_dsp_015(),
            "DSP-017": verify_dsp_017(),
        },
        "non_regression_7_closed": non_regression_7_closed(),
        "probe5_and_wave2_attacks": attack_probe5_and_preboard(),
    }
    print(json.dumps(payload, indent=2, sort_keys=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
