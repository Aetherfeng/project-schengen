#!/usr/bin/env python3
"""
Agent 05B — Round 2 Independent Adversarial Re-Verification Harness.

Targets Agent 04's remediation commit e14b7a8 (HEAD b281b4a) by directly importing
the live modules in MODEL/exploratory/ (`core_kernel.py`, `schengen_oracle.py`,
`z3_exploratory_probes.py`, `run_exploratory.py`) and testing:
  1. All 10 Round-1 attacks ATK-01..ATK-10 (DSP-009..DSP-018).
  2. Adversarial boundary and new regression/incomplete-fix edge cases.

Each check returns an explicit status (`VERIFIED_FIXED_CLOSE` or
`PARTIAL_REMAINS_OPEN`) along with exact observed solver/oracle outputs.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Callable, Dict, List

REPO_ROOT = Path(__file__).resolve().parents[3]
MODEL_DIR = REPO_ROOT / "MODEL" / "exploratory"
if str(MODEL_DIR) not in sys.path:
    sys.path.insert(0, str(MODEL_DIR))

import z3  # noqa: E402
import core_kernel as ck  # noqa: E402
import run_exploratory as rexp  # noqa: E402
import schengen_oracle as so  # noqa: E402
import z3_exploratory_probes as zp  # noqa: E402


def _ts(eff: int, dec: int, srv: int, dbe: int, dbv: int, exe: int) -> ck.EventTimestamps:
    return ck.EventTimestamps(
        t_legal_effect=eff,
        t_decision=dec,
        t_service=srv,
        t_db_entry=dbe,
        t_db_visible=dbv,
        t_execution=exe,
    )


def _bts(t: int) -> ck.EventTimestamps:
    return _ts(t, t, t, t, t, t)


def _pp(doc_id: str = "PP_1", valid_from: int = 0, valid_until: int = 3650, bio: str = "BIO_V1", poss: bool = True) -> so.DocumentRecord:
    return so.DocumentRecord(
        doc_id=doc_id,
        doc_type=so.DocType.PASSPORT,
        issuing_state=so.CountryCode.THIRD_COUNTRY,
        linked_passport_id=None,
        territorial_scope=(so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C),
        valid_from=valid_from,
        valid_until=valid_until,
        sbc_art39_notified=False,
        legal_status=so.DocLegalStatus.VALID,
        physical_possession=poss,
        bio_profile=bio,
        timestamps=_bts(0),
    )


def _res_permit(
    doc_id: str = "RES_1",
    country: so.CountryCode = so.CountryCode.MS_A,
    valid_from: int = 0,
    valid_until: int = 365,
    art39: bool = True,
    poss: bool = True,
    scope: tuple[so.CountryCode, ...] = (so.CountryCode.MS_A,),
) -> so.DocumentRecord:
    return so.DocumentRecord(
        doc_id=doc_id,
        doc_type=so.DocType.RESIDENCE_PERMIT_1030,
        issuing_state=country,
        linked_passport_id="PP_1",
        territorial_scope=scope,
        valid_from=valid_from,
        valid_until=valid_until,
        sbc_art39_notified=art39,
        legal_status=so.DocLegalStatus.VALID,
        physical_possession=poss,
        bio_profile="BIO_V1",
        timestamps=_bts(0),
    )


def verify_dsp_009_atk_01() -> Dict[str, Any]:
    """ATK-01 / DSP-009: Non-monotone & inverted timestamps."""
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("P_09", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState((_pp(),)),
        entitlements=so.EntitlementState((
            so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=True),
        )),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )

    # 1. Original ATK-01 backward-time Exit + negative t_service
    ok_orig, st_orig, rep_orig = oracle.replay_trace(
        init,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(100)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.EXIT, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 50, -5, 1, 2, 10)),
        ],
    )
    assert not ok_orig and rep_orig["p1_precondition_soundness"] is True

    # 2. Negative t_execution on step 0
    ok_neg, _, _ = oracle.replay_trace(
        init,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030), "A", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(-1))],
    )
    assert not ok_neg

    # 3. NEW EDGE CASE: t_execution < t_decision (causal inversion on non-exit action)
    # Apply executed at t_execution=10 for a t_decision=100 -> filed_at=100, then granted at t=50!
    ok_inv, st_inv, rep_inv = oracle.replay_trace(
        init,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030, target_id="APP_INV"), "A", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(100, 100, 100, 100, 100, 10)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.ISSUE, so.CountryCode.MS_A, doc_id="RES_INV", doc_type=so.DocType.RESIDENCE_PERMIT_1030), "I", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(50)),
        ],
    )
    assert ok_inv, "Expected core_kernel.py to permit t_execution < t_decision (remaining defect)"
    filed_at = st_inv[-1].admin_proc.pending_applications[0].filed_at
    granted_at = st_inv[-1].clock
    assert filed_at == 100 and granted_at == 50

    return {
        "dispute_id": "DSP-009",
        "attack_id": "ATK-01",
        "verdict": "PARTIAL_REMAINS_OPEN",
        "original_attack_blocked": (not ok_orig) and (not ok_neg),
        "new_edge_case_bypass": {
            "description": "EventTimestamps.validate_lawful_timestamps() omits t_execution >= t_decision; Apply at t_exec=10, t_decision=100 is granted at clock=50",
            "replay_ok": ok_inv,
            "app_filed_at": filed_at,
            "permit_granted_clock": granted_at,
            "p1_soundness": rep_inv["p1_precondition_soundness"],
        },
    }


def verify_dsp_010_atk_02() -> Dict[str, Any]:
    """ATK-02 / DSP-010: Document expiry, valid_from, and ETIAS visible_at."""
    oracle = so.SchengenOracle()
    init_expired = so.SchengenState(
        identity=so.IdentityState("P_10", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState((_pp("PP_EXP", 0, 5), _res_permit("RES_EXP", so.CountryCode.MS_A, 0, 10))),
        entitlements=so.EntitlementState((
            so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=False),
        )),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(etias_record=so.ETIASRecord("ET1", "PP_EXP", so.DocLegalStatus.VALID, "BIO_V1", 999)),
        clock=500,
    )
    ok_exp, st_exp, _ = oracle.replay_trace(
        init_expired,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(500))],
    )
    assert not ok_exp
    assert so.has_valid_res_permit(st_exp[-1], so.CountryCode.MS_A) is False
    assert so._etias_valid_for_active_passport(st_exp[-1]) is False

    # Future valid_from passport & future ETIAS visible_at boundary checks
    init_future = so.SchengenState(
        identity=init_expired.identity,
        documents=so.DocumentState((
            _pp("PP_FUT", 100, 500),
            so.DocumentRecord("ET_1", so.DocType.ETIAS_AUTH, so.CountryCode.MS_A, "PP_FUT", (so.CountryCode.MS_A,), 0, 1000, False, so.DocLegalStatus.VALID, True, "BIO_V1", _bts(0)),
        )),
        entitlements=init_expired.entitlements,
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(etias_record=so.ETIASRecord("ET_1", "PP_FUT", so.DocLegalStatus.VALID, "BIO_V1", 200)),
        clock=50,
    )
    ok_fut_pp, _, _ = oracle.replay_trace(
        init_future,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(50))],
    )
    assert not ok_fut_pp
    ok_fut_etias, st_fut_etias, _ = oracle.replay_trace(
        init_future,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(150))],
    )
    assert ok_fut_etias and st_fut_etias[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK"

    ok_vis_etias, st_vis_etias, _ = oracle.replay_trace(
        init_future,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(200))],
    )
    assert ok_vis_etias and st_vis_etias[-1].spatial.last_border_outcome == "ADMITTED"

    return {
        "dispute_id": "DSP-010",
        "attack_id": "ATK-02",
        "verdict": "VERIFIED_FIXED_CLOSE",
        "expired_rejected": not ok_exp,
        "future_passport_rejected": not ok_fut_pp,
        "future_etias_refused_at_150": st_fut_etias[-1].spatial.last_border_outcome,
        "visible_etias_admitted_at_200": st_vis_etias[-1].spatial.last_border_outcome,
    }


def verify_dsp_011_atk_03() -> Dict[str, Any]:
    """ATK-03 / DSP-011: Rolling 90/180 calculation + same-day/boundary checks."""
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("P_11", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState((_pp(),)),
        entitlements=so.EntitlementState((
            so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=True),
        )),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )

    # 1. [0..59] (60d) + [65..100] (36d) = 96d -> overstay
    ok1, st1, _ = oracle.replay_trace(
        init,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(0)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.EXIT, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(59)),
            ck.TransitionStep(2, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(65)),
            ck.TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_A), "E", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(100)),
        ],
    )
    assert ok1 and st1[-1].databases.ees_file.calc_days == 96
    assert so.ees_reports_overstayer(st1[-1]) is True and so.actual_overstayer(st1[-1]) is True

    # 2. Same-day exit+re-entry boundary: [0..59] + [59..89] = 90d (NOT overstay), Day 90 = 91d (overstay)
    ok2, st2, _ = oracle.replay_trace(
        init,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(0)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.EXIT, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(59)),
            ck.TransitionStep(2, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(59)),
            ck.TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_A), "E", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(89)),
        ],
    )
    assert ok2 and st2[-1].databases.ees_file.calc_days == 90
    assert so.ees_reports_overstayer(st2[-1]) is False and so.actual_overstayer(st2[-1]) is False

    ok3, st3, _ = oracle.replay_trace(
        st2[-1],
        [ck.TransitionStep(4, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_A), "E", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(90))],
    )
    assert ok3 and st3[-1].databases.ees_file.calc_days == 91
    assert so.ees_reports_overstayer(st3[-1]) is True and so.actual_overstayer(st3[-1]) is True

    return {
        "dispute_id": "DSP-011",
        "attack_id": "ATK-03",
        "verdict": "VERIFIED_FIXED_CLOSE",
        "multi_entry_calc_days": st1[-1].databases.ees_file.calc_days,
        "same_day_reentry_day89_days": st2[-1].databases.ees_file.calc_days,
        "same_day_reentry_day90_days": st3[-1].databases.ees_file.calc_days,
    }


def verify_dsp_012_atk_04() -> Dict[str, Any]:
    """ATK-04 / DSP-012: Status downgrade clears NATIONAL_RESIDENCE & etias_exempt."""
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("P_12", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState((_pp(),)),
        entitlements=so.EntitlementState((
            so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), False, False, False),
        )),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(etias_record=so.ETIASRecord("ET1", "PP_1", so.DocLegalStatus.VALID, "BIO_V1", 0)),
        clock=0,
    )
    ok, st, _ = oracle.replay_trace(
        init,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_RESIDENT), "S", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(1)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_SHORT_STAY), "S", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(2)),
            ck.TransitionStep(2, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(3)),
            ck.TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_A), "E", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(120)),
        ],
    )
    assert ok
    ent = st[-1].entitlements.get(so.CountryCode.MS_A)
    assert ent is not None
    assert so.StayBasis.NATIONAL_RESIDENCE not in ent.stay_basis
    assert ent.ees_exempt is False and ent.etias_exempt is False and ent.intra_schengen_move is False
    assert so.ees_reports_overstayer(st[-1]) is True and so.actual_overstayer(st[-1]) is True

    # New non-ATK-04 edge observation: EU citizen or valid permit holder gets ees_exempt=False on ChangeResidenceStatus(ASYLUM_APPLICANT)
    init_eu = so.SchengenState(
        identity=so.IdentityState("EU_12", ("DE",), ("BIO_V1",), "BIO_V1", eu_citizen=True),
        documents=so.DocumentState((_pp(), _res_permit())),
        entitlements=so.EntitlementState((
            so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.NATIONAL_RESIDENCE,), True, True, True),
        )),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_eu, st_eu, _ = oracle.replay_trace(
        init_eu,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, so.CountryCode.MS_A, new_category=so.LegalCategory.ASYLUM_APPLICANT), "S", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(1))],
    )
    assert ok_eu
    eu_ees_exempt_bug = st_eu[-1].entitlements.get(so.CountryCode.MS_A).ees_exempt

    return {
        "dispute_id": "DSP-012",
        "attack_id": "ATK-04",
        "verdict": "VERIFIED_FIXED_CLOSE",
        "downgraded_stay_basis": [b.value for b in ent.stay_basis],
        "downgraded_ees_exempt": ent.ees_exempt,
        "downgraded_etias_exempt": ent.etias_exempt,
        "new_edge_observation_eu_or_permit_ees_exempt": eu_ees_exempt_bug,
    }


def verify_dsp_013_atk_05() -> Dict[str, Any]:
    """ATK-05 / DSP-013: Probe 1 5-working-day ceiling (<=7 cal days) & actual_overstay."""
    p1 = zp.run_probe_1()
    assert p1.primary_query_result == "SAT"
    assert p1.minimized_witness["art35_6_erasure_lag_days"] <= 7
    ctrl = {c["query_name"]: c["actual"] for c in p1.control_queries}
    assert ctrl["art35_6_erasure_lag_gt_7_days_unlawful"] == "UNSAT"
    assert ctrl["actual_overstay_satisfiable_without_valid_stay_basis"] == "SAT"

    # Check non-retroactive Day-89 -> Day-91 witness also satisfiable in Probe 1 Z3 domain
    s = z3.Solver()
    t_enter, t_dec, t_eff, t_vis, t_eval = z3.Ints("t_enter t_dec t_eff t_vis t_eval")
    s.add(
        t_enter == 0,
        t_eff == t_dec,
        t_dec == 89,
        t_vis == 91,
        t_eval == 90,
        (t_vis - t_dec) <= 7,
        t_eval < t_vis,
        (t_eval - t_enter + 1) > 90,
        z3.Not(z3.And(t_eval < t_eff, (t_eval - t_enter + 1) > 90)),
    )
    non_retro_res = str(s.check()).upper()
    assert non_retro_res == "SAT"

    # Check exact Oracle boundary: lag=8 rejected, lag=7 accepted
    oracle = so.SchengenOracle()
    for lag, expected_ok in [(8, False), (7, True), (149, False)]:
        ok, _, _ = oracle.replay_trace(
            p1.initial_state,
            [
                ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(0)),
                ck.TransitionStep(1, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030), "A", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(1)),
                ck.TransitionStep(2, so.SchengenAction(so.ActionType.ISSUE, so.CountryCode.MS_A, doc_id="R1", doc_type=so.DocType.RESIDENCE_PERMIT_1030), "I", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(89, 89, 89, 89, 89 + lag, 89)),
            ],
        )
        assert ok is expected_ok, f"Expected ok={expected_ok} for lag={lag}, got {ok}"

    return {
        "dispute_id": "DSP-013",
        "attack_id": "ATK-05",
        "verdict": "VERIFIED_FIXED_CLOSE",
        "probe1_witness_lag_days": p1.minimized_witness["art35_6_erasure_lag_days"],
        "probe1_witness_retroactive_gap_days": p1.minimized_witness["t_permit_decision"] - p1.minimized_witness["t_permit_effect"],
        "non_retroactive_day89_day91_sat": non_retro_res,
        "oracle_lag8_rejected": True,
        "oracle_lag7_accepted": True,
    }


def verify_dsp_014_atk_06() -> Dict[str, Any]:
    """ATK-06 / DSP-014: Probe 2 Z3-vs-Oracle suspension effective-time differential sweep."""
    oracle = so.SchengenOracle()
    p2 = zp.run_probe_2()
    init = p2.initial_state

    # Sweep t_approach across pre-service (t=5 < 10), at-service (t=10 == 10), post-service before withdraw visible (t=11 < 12), post-withdraw visible (t=12 == 12)
    sweep_results: List[Dict[str, Any]] = []
    for t_app, withdraw_vis in [(5, 12), (9, 12), (10, 12), (11, 12), (12, 12)]:
        steps = [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_24_1"), "N", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(1)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.APPEAL, so.CountryCode.MS_B, target_id="DEC_SIS_24_1"), "T", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(2)),
            ck.TransitionStep(2, so.SchengenAction(so.ActionType.SUSPEND, so.CountryCode.MS_B, target_id="DEC_SIS_24_1"), "C", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 3, 10, 3, 10, 3)),
            ck.TransitionStep(3, so.SchengenAction(so.ActionType.WITHDRAW_ALERT, so.CountryCode.MS_B, target_id="SIS_24_1"), "N", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 3, 10, 3, withdraw_vis, 3)),
            ck.TransitionStep(4, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_C), "E", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(t_app)),
            ck.TransitionStep(5, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=False), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(t_app)),
        ]
        ok, states, _ = oracle.replay_trace(init, steps)
        assert ok
        oracle_susp = so.judicial_suspension_active(states[-1])
        oracle_refused = states[-1].spatial.last_border_outcome == "REFUSED_SIS_ART24"

        # Independent Z3 check at the exact same timestamp tuple
        zs = z3.Solver()
        z_susp = t_app >= 10
        z_sis = (t_app >= 1) and (t_app < withdraw_vis)
        assert oracle_susp == z_susp
        assert oracle_refused == z_sis
        zs.add(z3.BoolVal(oracle_susp) == z3.BoolVal(z_susp), z3.BoolVal(oracle_refused) == z3.BoolVal(z_sis))
        assert zs.check() == z3.sat

        sweep_results.append({
            "t_approach": t_app,
            "t_service": 10,
            "t_withdraw_visible": withdraw_vis,
            "oracle_susp_active": oracle_susp,
            "z3_susp_active": z_susp,
            "oracle_outcome": states[-1].spatial.last_border_outcome,
            "agreed": True,
        })

    return {
        "dispute_id": "DSP-014",
        "attack_id": "ATK-06",
        "verdict": "VERIFIED_FIXED_CLOSE",
        "differential_sweep": sweep_results,
    }


def verify_dsp_015_atk_07() -> Dict[str, Any]:
    """ATK-07 / DSP-015: Statutory overrides vs transit-without-MS_C-entitlement & Art. 28 SIRENE."""
    oracle = so.SchengenOracle()

    def make_state(eu_citizen: bool = False, non_ref: bool = False, include_msc_ent: bool = True, nat_alerts=()):
        ents = [so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.NATIONAL_RESIDENCE,), True, True, True)]
        if include_msc_ent:
            ents.append(so.CountryEntitlement(so.CountryCode.MS_C, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), True, True, True, non_refoulement_shield=non_ref))
        return so.SchengenState(
            identity=so.IdentityState("P_15", ("TCN",), ("BIO_V1",), "BIO_V1", eu_citizen=eu_citizen),
            documents=so.DocumentState((_pp(), _res_permit("RES_A", so.CountryCode.MS_A, 0, 365, True, True, (so.CountryCode.MS_A,)))),
            entitlements=so.EntitlementState(tuple(ents)),
            spatial=so.SpatialState(),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(national_alert_countries=nat_alerts),
            clock=0,
        )

    alert_step = ck.TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_1"), "N", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(1))

    # Fixed overrides (when MS_C entitlement pre-populated)
    ok_nr, st_nr, _ = oracle.replay_trace(make_state(non_ref=True), [alert_step, ck.TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(2))])
    ok_eu, st_eu, _ = oracle.replay_trace(make_state(eu_citizen=True), [alert_step, ck.TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(2))])
    ok_tr, st_tr, _ = oracle.replay_trace(make_state(), [alert_step, ck.TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=True), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(2))])
    ok_na, st_na, _ = oracle.replay_trace(make_state(nat_alerts=(so.CountryCode.MS_C,)), [alert_step, ck.TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=True), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(2))])

    assert ok_nr and st_nr[-1].spatial.last_border_outcome == "ADMITTED_NON_REFOULEMENT_OVERRIDE"
    assert ok_eu and st_eu[-1].spatial.last_border_outcome == "ADMITTED_EU_CITIZEN_OVERRIDE"
    assert ok_tr and st_tr[-1].spatial.last_border_outcome == "ADMITTED_TRANSIT_SBC_ART6_5_A"
    assert ok_na and st_na[-1].spatial.last_border_outcome == "REFUSED_SIS_ART24"

    # RENEWAL_RECEIPT sbc_art39_notified=False
    ok_rr, st_rr, _ = oracle.replay_trace(
        make_state(),
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RENEWAL_RECEIPT), "A", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(1)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.ISSUE, so.CountryCode.MS_A, doc_id="RR_1", doc_type=so.DocType.RENEWAL_RECEIPT), "I", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(2)),
        ],
    )
    assert ok_rr
    rr_doc = next(d for d in st_rr[-1].documents.documents if d.doc_id == "RR_1")
    assert rr_doc.sbc_art39_notified is False

    # REMAINING DEFECT 1: SBC Art. 6(5)(a) transit through MS_C WITHOUT pre-seeded CountryEntitlement(MS_C)
    ok_no_msc, st_no_msc, _ = oracle.replay_trace(
        make_state(include_msc_ent=False),
        [alert_step, ck.TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=True), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(2))],
    )
    assert ok_no_msc
    assert st_no_msc[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK"

    # REMAINING DEFECT 2: Reg 2018/1861 Art. 28 prior SIRENE consultation never blocks alert entry & stays PENDING
    sirene_status = st_tr[-1].admin_proc.sirene_consultations[0].status
    sis_active_despite_pending = st_tr[-1].databases.sis_border_alerts[0].active
    assert sirene_status == "PENDING" and sis_active_despite_pending is True

    return {
        "dispute_id": "DSP-015",
        "attack_id": "ATK-07",
        "verdict": "PARTIAL_REMAINS_OPEN",
        "fixed_overrides": {
            "non_refoulement": st_nr[-1].spatial.last_border_outcome,
            "eu_citizen": st_eu[-1].spatial.last_border_outcome,
            "transit_with_msc_ent": st_tr[-1].spatial.last_border_outcome,
            "national_alert_blocks_transit": st_na[-1].spatial.last_border_outcome,
            "renewal_receipt_art39": rr_doc.sbc_art39_notified,
        },
        "remaining_defect_transit_without_msc_ent": st_no_msc[-1].spatial.last_border_outcome,
        "remaining_defect_art28_sirene_passive": {
            "sirene_status": sirene_status,
            "alert_immediately_active": sis_active_despite_pending,
        },
    }


def verify_dsp_016_atk_08() -> Dict[str, Any]:
    """ATK-08 / DSP-016: Probe 3 derived entitlement, MID WHITE, hold-then-resolve cycle."""
    p3 = zp.run_probe_3()
    ctrl = {c["query_name"]: c["actual"] for c in p3.control_queries}
    assert ctrl["invalid_passport_cannot_confer_substantive_entitlement"] == "UNSAT"
    assert ctrl["mid_yellow_alone_with_valid_new_etias_cannot_issue_formal_refusal"] == "UNSAT"

    oracle = so.SchengenOracle()
    ok_full, st_full, _ = oracle.replay_trace(
        p3.initial_state,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_PASSPORT, so.CountryCode.MS_A, doc_id="PP_NEW", new_bio_profile="BIO_V2"), "T", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(1)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.ETIAS_AUTH, target_id="APP_E2"), "T", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(2)),
            ck.TransitionStep(2, so.SchengenAction(so.ActionType.ISSUE, so.CountryCode.MS_A, doc_id="ETIAS_2", doc_type=so.DocType.ETIAS_AUTH, target_id="PP_NEW"), "E", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(3)),
            ck.TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_A), "M", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(4)),
            ck.TransitionStep(4, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(5)),
            ck.TransitionStep(5, so.SchengenAction(so.ActionType.CORRECT, so.CountryCode.MS_A, target_id="MID"), "S", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(6)),
            ck.TransitionStep(6, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(7)),
        ],
    )
    assert ok_full
    hold_state = st_full[5]
    corrected_state = st_full[6]
    admitted_state = st_full[7]

    assert hold_state.spatial.last_border_outcome == "HELD_PENDING_MID_VERIFICATION"
    assert hold_state.spatial.legal_fiction_non_entry is True
    assert hold_state.admin_proc.active_decisions == ()
    assert [m.color for m in corrected_state.databases.mid_links] == [so.MIDLinkColor.WHITE]
    assert admitted_state.spatial.last_border_outcome == "ADMITTED"
    assert admitted_state.spatial.legal_fiction_non_entry is False

    return {
        "dispute_id": "DSP-016",
        "attack_id": "ATK-08",
        "verdict": "VERIFIED_FIXED_CLOSE",
        "hold_outcome": hold_state.spatial.last_border_outcome,
        "hold_formal_refusals": len(hold_state.admin_proc.active_decisions),
        "corrected_mid_colors": [m.color.value for m in corrected_state.databases.mid_links],
        "post_correction_entry_outcome": admitted_state.spatial.last_border_outcome,
    }


def verify_dsp_017_atk_09() -> Dict[str, Any]:
    """ATK-09 / DSP-017: Probe 4 pair matrix, reachability, and newly exposed (Synchronize, Delete) omission."""
    p4 = zp.run_probe_4()
    oracle = so.SchengenOracle()

    # Check fixed items
    assert p4.control_queries[0]["query_name"] == "change_residence_status_vs_delete_fails_when_not_exempt_and_no_permit"
    assert all(c["passed"] for c in p4.control_queries)
    assert set(p4.minimized_witness["non_commuting_pairs_discovered"]) == {"(Revoke, Synchronize)", "(Revoke, ChangeResidenceStatus)"}
    assert p4.additional_pair_verifications is not None
    assert all(pv["non_commutative_confirmed"] for pv in p4.additional_pair_verifications)

    # Check FIFO Synchronize alignment
    init_fifo = so.SchengenState(
        identity=so.IdentityState("P_FIFO", ("TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState((_res_permit("RES_1"),)),
        entitlements=so.EntitlementState((so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.NATIONAL_RESIDENCE,), True, True, True),)),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(
            vis_records=(so.VISRecord("RES_1", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, so.DocLegalStatus.VALID, 0),),
            sync_queue=(
                so.PendingSyncMessage("M_REV", "IMM", "VIS", "VIS_STATUS", "RES_1", so.DocLegalStatus.REVOKED_EX_NUNC.value, 10),
                so.PendingSyncMessage("M_VAL", "IMM", "VIS", "VIS_STATUS", "RES_1", so.DocLegalStatus.VALID.value, 10),
            ),
        ),
        clock=10,
    )
    ok_f, st_f, _ = oracle.replay_trace(init_fifo, [ck.TransitionStep(0, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_A), "V", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(10))])
    assert ok_f and st_f[-1].databases.vis_records[0].status == so.DocLegalStatus.VALID

    # REMAINING DEFECT 1: Z3 pair_matrix_scan claims (Synchronize, Delete) is UNSAT,
    # YET SchengenOracle exhibits reachable non-commutativity on (Synchronize, Delete) at clock=10!
    clean = so.SchengenState(
        identity=so.IdentityState("P_SD", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState((_pp(),)),
        entitlements=so.EntitlementState((so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=True),)),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_reach, st_reach, _ = oracle.replay_trace(
        clean,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(0)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_RESIDENT), "S", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(5)),
        ],
    )
    assert ok_reach
    r_state = st_reach[-1]
    sync_step = lambda i: ck.TransitionStep(i, so.SchengenAction(so.ActionType.SYNCHRONIZE, so.CountryCode.MS_A), "E", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(10))
    del_step = lambda i: ck.TransitionStep(i, so.SchengenAction(so.ActionType.DELETE, so.CountryCode.MS_A, target_id="EES"), "E", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _bts(10))
    ok_sd, st_sd, _ = oracle.replay_trace(r_state, [sync_step(0), del_step(1)])
    ok_ds, st_ds, _ = oracle.replay_trace(r_state, [del_step(0), sync_step(1)])
    assert ok_sd and ok_ds
    sd_calc = st_sd[-1].databases.ees_file.calc_days
    ds_calc = st_ds[-1].databases.ees_file.calc_days
    assert sd_calc == 11 and ds_calc == 1 and st_sd[-1] != st_ds[-1]

    z3_sd_entry = next(x for x in p4.minimized_witness["pair_matrix_scan"] if x["pair"] == "(Synchronize, Delete)")
    assert z3_sd_entry["result"] == "UNSAT"

    # REMAINING DEFECT 2: Z3 minimized_witness initial state != Oracle init_state
    z3_ees_present = p4.minimized_witness["init_ees_present"]
    oracle_ees_present = p4.initial_state.databases.ees_file.present
    z3_q_ees = p4.minimized_witness["init_q_ees_erase"]
    oracle_q_ees = any(m.payload_kind == "EES_ERASE" for m in p4.initial_state.databases.sync_queue)
    assert (z3_ees_present != oracle_ees_present) and (z3_q_ees != oracle_q_ees)

    return {
        "dispute_id": "DSP-017",
        "attack_id": "ATK-09",
        "verdict": "PARTIAL_REMAINS_OPEN",
        "fixed_controls_and_fifo": True,
        "remaining_defect_missed_pair_sync_delete": {
            "z3_pair_matrix_result": z3_sd_entry["result"],
            "oracle_both_ok": ok_sd and ok_ds,
            "oracle_states_equal": st_sd[-1] == st_ds[-1],
            "oracle_sync_then_delete_ees_calc_days": sd_calc,
            "oracle_delete_then_sync_ees_calc_days": ds_calc,
        },
        "remaining_defect_witness_vs_oracle_init_mismatch": {
            "z3_init_ees_present": z3_ees_present,
            "oracle_init_ees_present": oracle_ees_present,
            "z3_init_q_ees_erase": z3_q_ees,
            "oracle_init_q_ees_erase": oracle_q_ees,
        },
    }


def verify_dsp_018_atk_10() -> Dict[str, Any]:
    """ATK-10 / DSP-018: Repo-relative paths, opt.model() guard, manifest count reconciliation."""
    runner_src = (MODEL_DIR / "run_exploratory.py").read_text(encoding="utf-8")
    probes_src = (MODEL_DIR / "z3_exploratory_probes.py").read_text(encoding="utf-8")
    manifest = json.loads((REPO_ROOT / "EXPERIMENTS" / "discovery" / "exploratory_wave1_manifest.json").read_text(encoding="utf-8"))

    assert "/home/coder/workspace/shengen" not in runner_src
    assert Path(rexp.MANIFEST_PATH) == REPO_ROOT / "EXPERIMENTS" / "discovery" / "exploratory_wave1_manifest.json"
    assert "if opt_check == z3.sat:" in probes_src

    agg = manifest["aggregate_counts"]
    probes = manifest["probes"]
    assert agg["probe_count"] == len(probes) == 4
    assert agg["primary_sat"] == sum(p["primary_sat"] for p in probes) == 4
    assert agg["control_sat"] == sum(p["control_sat"] for p in probes) == 1
    assert agg["optimize_passes"] == sum(p["optimize_passes"] for p in probes) == 4
    assert agg["total_sat"] == sum(p["sat_count"] for p in probes) == 7
    assert agg["total_unsat"] == sum(p["unsat_count"] for p in probes) == 17
    assert agg["total_unknown"] == sum(p["unknown_count"] for p in probes) == 0
    assert agg["total_distinct_queries"] == sum(p["searched_combinations"] for p in probes) == 24
    assert agg["total_solver_calls"] == sum(p["total_solver_calls"] for p in probes) == 28
    assert agg["total_sat"] + agg["total_unsat"] + agg["total_unknown"] == agg["total_distinct_queries"]
    assert agg["total_distinct_queries"] + agg["optimize_passes"] == agg["total_solver_calls"]

    return {
        "dispute_id": "DSP-018",
        "attack_id": "ATK-10",
        "verdict": "VERIFIED_FIXED_CLOSE",
        "aggregate_counts": agg,
    }


def main() -> int:
    checks: List[Callable[[], Dict[str, Any]]] = [
        verify_dsp_009_atk_01,
        verify_dsp_010_atk_02,
        verify_dsp_011_atk_03,
        verify_dsp_012_atk_04,
        verify_dsp_013_atk_05,
        verify_dsp_014_atk_06,
        verify_dsp_015_atk_07,
        verify_dsp_016_atk_08,
        verify_dsp_017_atk_09,
        verify_dsp_018_atk_10,
    ]
    results = [fn() for fn in checks]
    print(json.dumps({"reverification_results": results}, indent=2))
    closed = sum(1 for r in results if r["verdict"] == "VERIFIED_FIXED_CLOSE")
    open_cnt = sum(1 for r in results if r["verdict"] != "VERIFIED_FIXED_CLOSE")
    print(f"\nSUMMARY: VERIFIED_FIXED_CLOSE={closed}/10, PARTIAL_REMAINS_OPEN={open_cnt}/10")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
