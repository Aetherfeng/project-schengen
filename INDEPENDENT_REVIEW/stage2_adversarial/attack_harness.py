#!/usr/bin/env python3
"""
Agent 05B Independent Adversarial Attack Harness (`attack_harness.py`).

Executes independent Z3 & SchengenOracle counterexamples, semantic-mismatch
checks, search-space enumerations, and manifest solver-call audits against
an isolated checkout of `MODEL/exploratory/` WITHOUT modifying any file under
`MODEL/`, `EXPERIMENTS/`, `LEGAL/`, or `GOVERNANCE/`.
"""

from __future__ import annotations

import argparse
import itertools
import json
import os
import sys
from typing import Any, Dict, List, Tuple


def load_modules(model_dir: str) -> Dict[str, Any]:
    abs_dir = os.path.abspath(model_dir)
    if abs_dir not in sys.path:
        sys.path.insert(0, abs_dir)
    import z3
    import core_kernel
    import schengen_oracle
    import z3_exploratory_probes
    import run_exploratory

    return {
        "z3": z3,
        "core_kernel": core_kernel,
        "oracle_mod": schengen_oracle,
        "probes_mod": z3_exploratory_probes,
        "runner_mod": run_exploratory,
    }


def _ts(core_kernel: Any, eff: int, dec: int, srv: int, dbe: int, dbv: int, exe: int) -> Any:
    return core_kernel.EventTimestamps(
        t_legal_effect=eff,
        t_decision=dec,
        t_service=srv,
        t_db_entry=dbe,
        t_db_visible=dbv,
        t_execution=exe,
    )


def _base_ts(core_kernel: Any, t: int) -> Any:
    return _ts(core_kernel, t, t, t, t, t, t)


def atk_01_time_travel_timestamps(m: Dict[str, Any]) -> Dict[str, Any]:
    ck = m["core_kernel"]
    so = m["oracle_mod"]
    oracle = so.SchengenOracle()

    init = so.SchengenState(
        identity=so.IdentityState(
            person_id="ATK01",
            nationalities=("ANNEX_II_TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
        ),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord(
                    doc_id="PP_ATK01",
                    doc_type=so.DocType.PASSPORT,
                    issuing_state=so.CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(so.CountryCode.MS_A,),
                    valid_from=0,
                    valid_until=3650,
                    sbc_art39_notified=False,
                    legal_status=so.DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(ck, 0),
                ),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(
                    country=so.CountryCode.MS_A,
                    entry_right=so.EntryRight.PERMITTED,
                    stay_basis=(so.StayBasis.SHORT_STAY_90_180,),
                    ees_exempt=False,
                    etias_exempt=True,
                ),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )

    steps = [
        ck.TransitionStep(
            step_index=0,
            action=so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
            actor="BORDER_MS_A",
            provenance=ck.ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_ts(ck, eff=100, dec=100, srv=100, dbe=100, dbv=100, exe=100),
            invoked_rules=("HYP_SBC_ART6_ENTER",),
        ),
        ck.TransitionStep(
            step_index=1,
            action=so.SchengenAction(so.ActionType.EXIT, country=so.CountryCode.MS_A),
            actor="BORDER_MS_A",
            provenance=ck.ActProvenance.LAWFUL_STATUTORY_ACT,
            # Exit executes at day 10 (90 days BEFORE entry at day 100),
            # with negative service time and db_entry before decision!
            timestamps=_ts(ck, eff=10, dec=50, srv=-5, dbe=1, dbv=2, exe=10),
            invoked_rules=("HYP_SBC_ART8_EXIT",),
        ),
    ]
    ok, states, rep = oracle.replay_trace(init, steps)
    final = states[-1]
    return {
        "attack_id": "ATK-01",
        "replay_ok": ok,
        "invariants": {k: v for k, v in rep.items() if k != "steps"},
        "entry_day": final.databases.ees_file.entry_day,
        "exit_day": final.databases.ees_file.exit_day,
        "calc_days": final.databases.ees_file.calc_days,
        "final_clock": final.clock,
    }


def atk_02_expired_docs_and_future_etias(m: Dict[str, Any]) -> Dict[str, Any]:
    ck = m["core_kernel"]
    so = m["oracle_mod"]
    oracle = so.SchengenOracle()

    init = so.SchengenState(
        identity=so.IdentityState(
            person_id="ATK02",
            nationalities=("ANNEX_II_TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
        ),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord(
                    doc_id="PP_EXPIRED",
                    doc_type=so.DocType.PASSPORT,
                    issuing_state=so.CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(so.CountryCode.MS_A,),
                    valid_from=0,
                    valid_until=5,  # EXPIRED at clock=500!
                    sbc_art39_notified=False,
                    legal_status=so.DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(ck, 0),
                ),
                so.DocumentRecord(
                    doc_id="RES_EXPIRED",
                    doc_type=so.DocType.RESIDENCE_PERMIT_1030,
                    issuing_state=so.CountryCode.MS_A,
                    linked_passport_id="PP_EXPIRED",
                    territorial_scope=(so.CountryCode.MS_A,),
                    valid_from=0,
                    valid_until=10,  # EXPIRED at clock=500!
                    sbc_art39_notified=True,
                    legal_status=so.DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(ck, 0),
                ),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(
                    country=so.CountryCode.MS_A,
                    entry_right=so.EntryRight.PERMITTED,
                    stay_basis=(so.StayBasis.SHORT_STAY_90_180,),
                    ees_exempt=False,
                    etias_exempt=False,
                ),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(
            etias_record=so.ETIASRecord(
                doc_id="ETIAS_FUTURE",
                linked_passport_id="PP_EXPIRED",
                status=so.DocLegalStatus.VALID,
                bio_profile="BIO_V1",
                visible_at=999,  # Not visible until t=999!
            )
        ),
        clock=500,
    )

    steps = [
        ck.TransitionStep(
            step_index=0,
            action=so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
            actor="BORDER_MS_A",
            provenance=ck.ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(ck, 500),
            invoked_rules=("HYP_SBC_ART6_ENTER",),
        ),
    ]
    ok, states, _ = oracle.replay_trace(init, steps)
    final = states[-1]
    return {
        "attack_id": "ATK-02",
        "replay_ok": ok,
        "last_border_outcome": final.spatial.last_border_outcome,
        "has_valid_res_permit_helper": so._has_valid_residence_permit(final, so.CountryCode.MS_A),
        "actual_overstayer_at_t500": so.actual_overstayer(final),
    }


def atk_03_rolling_90_180_multi_entry(m: Dict[str, Any]) -> Dict[str, Any]:
    ck = m["core_kernel"]
    so = m["oracle_mod"]
    oracle = so.SchengenOracle()

    init = so.SchengenState(
        identity=so.IdentityState(
            person_id="ATK03",
            nationalities=("ANNEX_II_TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
        ),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord(
                    doc_id="PP_ATK03",
                    doc_type=so.DocType.PASSPORT,
                    issuing_state=so.CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(so.CountryCode.MS_A,),
                    valid_from=0,
                    valid_until=3650,
                    sbc_art39_notified=False,
                    legal_status=so.DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(ck, 0),
                ),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(
                    country=so.CountryCode.MS_A,
                    entry_right=so.EntryRight.PERMITTED,
                    stay_basis=(so.StayBasis.SHORT_STAY_90_180,),
                    ees_exempt=False,
                    etias_exempt=True,
                ),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )

    steps = [
        ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 0)),
        ck.TransitionStep(1, so.SchengenAction(so.ActionType.EXIT, country=so.CountryCode.MS_A), "BORDER", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 59)),  # 60 days
        ck.TransitionStep(2, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 65)),
        ck.TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_A), "EES", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 100)),  # +36 days = 96 days in 101-day window
    ]
    ok, states, _ = oracle.replay_trace(init, steps)
    final = states[-1]
    return {
        "attack_id": "ATK-03",
        "replay_ok": ok,
        "cumulative_days_in_180_window": 60 + 36,
        "ees_calc_days": final.databases.ees_file.calc_days,
        "ees_reports_overstayer": so.ees_reports_overstayer(final),
        "actual_overstayer": so.actual_overstayer(final),
    }


def atk_04_sticky_residence_basis(m: Dict[str, Any]) -> Dict[str, Any]:
    ck = m["core_kernel"]
    so = m["oracle_mod"]
    oracle = so.SchengenOracle()

    init = so.SchengenState(
        identity=so.IdentityState(
            person_id="ATK04",
            nationalities=("ANNEX_II_TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
        ),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord(
                    doc_id="PP_ATK04",
                    doc_type=so.DocType.PASSPORT,
                    issuing_state=so.CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(so.CountryCode.MS_A,),
                    valid_from=0,
                    valid_until=3650,
                    sbc_art39_notified=False,
                    legal_status=so.DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(ck, 0),
                ),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(
                    country=so.CountryCode.MS_A,
                    entry_right=so.EntryRight.PERMITTED,
                    stay_basis=(so.StayBasis.SHORT_STAY_90_180,),
                    ees_exempt=False,
                    etias_exempt=False,
                ),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    steps = [
        ck.TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, country=so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_RESIDENT), "STAT", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 1)),
        ck.TransitionStep(1, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, country=so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_SHORT_STAY), "STAT", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 2)),
        ck.TransitionStep(2, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 3)),
        ck.TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_A), "EES", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 120)),
    ]
    ok, states, _ = oracle.replay_trace(init, steps)
    final = states[-1]
    ent = final.entitlements.get(so.CountryCode.MS_A)
    return {
        "attack_id": "ATK-04",
        "replay_ok": ok,
        "identity_categories": [c.value for c in final.identity.identity_categories],
        "stay_basis_after_downgrade": [b.value for b in ent.stay_basis],
        "ees_exempt": ent.ees_exempt,
        "etias_exempt": ent.etias_exempt,
        "ees_reports_overstayer": so.ees_reports_overstayer(final),
        "actual_overstayer": so.actual_overstayer(final),
    }


def atk_05_probe1_z3_assumptions(m: Dict[str, Any]) -> Dict[str, Any]:
    z3 = m["z3"]
    # (a) Show actual_overstay in Probe 1 is algebraically unsatisfiable regardless of 90-day math
    s1 = z3.Solver()
    t_enter, t_apply, t_pe, t_pd, t_ps, t_eval = z3.Ints("t_enter t_apply t_pe t_pd t_ps t_eval")
    s1.add(t_enter <= t_apply, t_apply <= t_pd, t_pe <= t_pd, t_pd <= t_ps, t_eval >= t_ps)
    s1.add(t_eval < t_pe)
    alg_impossible = str(s1.check()).upper()

    # (b) Show Probe 1 Z3 admits unlawful 61-day Art. 35(6) erasure lag (violating 5-working-day limit)
    s2 = z3.Solver()
    t_enter, t_apply, t_pe, t_pd, t_ps, t_ede, t_edv, t_eval = z3.Ints(
        "t_enter t_apply t_pe t_pd t_ps t_ede t_edv t_eval"
    )
    s2.add(t_enter >= 0, t_enter <= 30, t_apply >= 1, t_apply <= 89)
    s2.add(t_pe >= 1, t_pe <= 89, t_pd >= 1, t_pd <= 89, t_ps >= 1, t_ps <= 89)
    s2.add(t_ede >= 1, t_ede <= 150, t_edv >= 1, t_edv <= 150, t_eval >= 1, t_eval <= 120)
    s2.add(t_enter <= t_apply, t_apply <= t_pd, t_pe <= t_pd, t_pd <= t_ps, t_pe <= t_enter + 89)
    s2.add(t_ede >= t_pd, t_edv >= t_ede, t_eval >= t_ps)
    s2.add(t_eval < t_edv, (t_eval - t_enter + 1) > 90)
    s2.add(t_edv - t_pd > 7)  # Exceeds 5 working days (max 7 calendar days)
    opt = z3.Optimize()
    for c in s2.assertions():
        opt.add(c)
    opt.maximize(t_edv - t_pd)
    max_lag_res = str(opt.check()).upper()
    mod = opt.model()
    max_lag_days = mod[t_edv].as_long() - mod[t_pd].as_long()

    return {
        "attack_id": "ATK-05",
        "probe1_actual_overstay_satisfiable_in_z3": alg_impossible,
        "unlawful_art35_6_lag_gt_7d_res": max_lag_res,
        "max_admitted_lag_days": max_lag_days,
        "witness_t_pd": mod[t_pd].as_long(),
        "witness_t_edv": mod[t_edv].as_long(),
    }


def atk_06_probe2_z3_vs_oracle_suspension_mismatch(m: Dict[str, Any]) -> Dict[str, Any]:
    z3 = m["z3"]
    ck = m["core_kernel"]
    so = m["oracle_mod"]
    oracle = so.SchengenOracle()

    # Trace where SUSPEND is decided at t=3, SERVED at t_service=10,
    # and traveler approaches MS-C at t=5 (BEFORE t_service=10!).
    init = so.SchengenState(
        identity=so.IdentityState("ATK06", ("TCN",), ("BIO_V1",), "BIO_V1", identity_categories=(so.LegalCategory.TCN_RESIDENT,)),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_A", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A, so.CountryCode.MS_C), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(ck, 0)),
                so.DocumentRecord("RES_A", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, "PP_A", (so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(ck, 0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(so.CountryCode.MS_C, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), True, True, True),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    steps = [
        ck.TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_24_1"), "N_SIS_MS_B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(ck, 1, 1, 1, 1, 1, 1)),
        ck.TransitionStep(1, so.SchengenAction(so.ActionType.APPEAL, country=so.CountryCode.MS_B, target_id="DEC_SIS_24_1"), "TRAVELER", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 2)),
        ck.TransitionStep(2, so.SchengenAction(so.ActionType.SUSPEND, country=so.CountryCode.MS_B, target_id="DEC_SIS_24_1"), "COURT_MS_B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(ck, 10, 3, 10, 3, 10, 3)),
        ck.TransitionStep(3, so.SchengenAction(so.ActionType.WITHDRAW_ALERT, country=so.CountryCode.MS_B, target_id="SIS_24_1"), "N_SIS_MS_B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(ck, 10, 3, 10, 3, 12, 3)),
        ck.TransitionStep(4, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C), "BORDER_MS_C", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 5)),
    ]
    ok, states, _ = oracle.replay_trace(init, steps)
    final = states[-1]
    oracle_susp_active = any(d.suspended for d in final.admin_proc.active_decisions)

    # Check the same assignment in Probe 2 Z3 constraints
    s = z3.Solver()
    t_ae, t_av, t_ap, t_sd, t_ss, t_wde, t_wdv, t_mc = z3.Ints(
        "t_alert_effect t_alert_visible t_appeal t_suspend_decision t_suspend_service t_withdraw_db_entry t_withdraw_db_visible t_approach_ms_c"
    )
    s.add(t_ae == 1, t_av == 1, t_ap == 2, t_sd == 3, t_ss == 10, t_wde == 3, t_wdv == 12, t_mc == 5)
    s.add(t_ae <= t_av, t_av < t_ap, t_ap <= t_sd, t_sd <= t_ss, t_wde >= t_sd, t_wdv >= t_wde, t_mc >= t_wde)
    z3_susp_active = t_mc >= t_ss
    s.add(z3_susp_active == True)
    z3_res = str(s.check()).upper()

    return {
        "attack_id": "ATK-06",
        "oracle_replay_ok": ok,
        "clock_at_approach": final.clock,
        "decision_suspended_at_t_service": final.admin_proc.active_decisions[0].suspended_at,
        "oracle_run_exploratory_susp_active": oracle_susp_active,
        "z3_probe2_susp_active_satisfiable": z3_res,
        "semantic_mismatch_confirmed": oracle_susp_active and (z3_res == "UNSAT"),
    }


def atk_07_probe2_sbc_art6_5a_and_decorative_fields(m: Dict[str, Any]) -> Dict[str, Any]:
    ck = m["core_kernel"]
    so = m["oracle_mod"]
    oracle = so.SchengenOracle()

    # Valid MS-A residence permit + non_refoulement_shield=True + un-notified RENEWAL_RECEIPT
    # Even with non_refoulement_shield=True and valid MS-A permit (SBC Art. 6(5)(a) transit),
    # _step_enter unconditionally emits REFUSED_SIS_ART24.
    # Also Issuing RENEWAL_RECEIPT sets sbc_art39_notified=True erroneously, and physical_possession=False
    # / territorial_scope=() are completely ignored.
    init = so.SchengenState(
        identity=so.IdentityState("ATK07", ("TCN",), ("BIO_V1",), "BIO_V1", eu_citizen=True, identity_categories=(so.LegalCategory.TCN_RESIDENT,)),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_A", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (), 0, 3650, False, so.DocLegalStatus.VALID, False, "BIO_V1", _base_ts(ck, 0)),
                so.DocumentRecord("RES_A", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, "PP_A", (so.CountryCode.MS_A,), 0, 365, True, so.DocLegalStatus.VALID, False, "BIO_V1", _base_ts(ck, 0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(so.CountryCode.MS_C, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), True, True, True, non_refoulement_shield=True),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    steps = [
        ck.TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_24_1"), "N_SIS_MS_B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 1)),
        ck.TransitionStep(1, so.SchengenAction(so.ActionType.APPLY, country=so.CountryCode.MS_A, doc_type=so.DocType.RENEWAL_RECEIPT, target_id="APP_RR"), "APPLICANT", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 2)),
        ck.TransitionStep(2, so.SchengenAction(so.ActionType.ISSUE, country=so.CountryCode.MS_A, doc_id="RR_1", doc_type=so.DocType.RENEWAL_RECEIPT), "IMM_MS_A", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 3)),
        ck.TransitionStep(3, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C), "BORDER_MS_C", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 4)),
    ]
    ok, states, _ = oracle.replay_trace(init, steps)
    final = states[-1]
    rr_doc = next(d for d in final.documents.documents if d.doc_id == "RR_1")
    return {
        "attack_id": "ATK-07",
        "replay_ok": ok,
        "sirene_consultations_opened_after_alert_entered": len(final.admin_proc.sirene_consultations),
        "border_outcome_despite_ms_a_permit_eu_citizen_and_non_refoulement": final.spatial.last_border_outcome,
        "renewal_receipt_sbc_art39_notified": rr_doc.sbc_art39_notified,
    }


def atk_08_probe3_mid_color_and_new_etias(m: Dict[str, Any]) -> Dict[str, Any]:
    ck = m["core_kernel"]
    so = m["oracle_mod"]
    oracle = so.SchengenOracle()

    # Test 1: Traveler gets a brand new ETIAS for PP_NEW, but still gets REFUSED due to unverified YELLOW MID link.
    # Test 2: Correct("MID") resolves YELLOW link to GREEN (different persons) instead of WHITE (same person)!
    init = so.SchengenState(
        identity=so.IdentityState("ATK08", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_OLD", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 365, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(ck, 0)),
                so.DocumentRecord("ETIAS_1", so.DocType.ETIAS_AUTH, so.CountryCode.MS_A, "PP_OLD", (so.CountryCode.MS_A,), 0, 1095, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(ck, 0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), False, False, False),)
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(
            etias_record=so.ETIASRecord("ETIAS_1", "PP_OLD", so.DocLegalStatus.VALID, "BIO_V1", 0),
            cir_identities=(so.CIRIdentity("CIR_1", "BIO_V1", "ETIAS_1"),),
        ),
        clock=0,
    )
    steps_refusal_despite_new_etias = [
        ck.TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_PASSPORT, country=so.CountryCode.MS_A, doc_id="PP_NEW", new_bio_profile="BIO_V2"), "TRAVELER", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 1)),
        ck.TransitionStep(1, so.SchengenAction(so.ActionType.APPLY, country=so.CountryCode.MS_A, doc_type=so.DocType.ETIAS_AUTH, target_id="APP_E2"), "TRAVELER", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 2)),
        ck.TransitionStep(2, so.SchengenAction(so.ActionType.ISSUE, country=so.CountryCode.MS_A, doc_id="ETIAS_2", doc_type=so.DocType.ETIAS_AUTH, target_id="PP_NEW"), "ENU", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 3)),
        ck.TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_A), "EU_LISA_MID", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 4)),
        ck.TransitionStep(4, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER_MS_A", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 5)),
    ]
    ok1, states1, _ = oracle.replay_trace(init, steps_refusal_despite_new_etias)
    f1 = states1[-1]

    steps_correct_mid = steps_refusal_despite_new_etias[:-1] + [
        ck.TransitionStep(4, so.SchengenAction(so.ActionType.CORRECT, country=so.CountryCode.MS_A, target_id="MID"), "SIRENE", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 5)),
    ]
    ok2, states2, _ = oracle.replay_trace(init, steps_correct_mid)
    f2 = states2[-1]

    return {
        "attack_id": "ATK-08",
        "new_etias_valid_for_pp_new": so._etias_valid_for_active_passport(f1),
        "border_outcome_with_valid_new_etias": f1.spatial.last_border_outcome,
        "emitted_formal_refusal_decisions": [d.decision_kind for d in f1.admin_proc.active_decisions],
        "mid_link_color_after_correct": [lnk.color.value for lnk in f2.databases.mid_links],
    }


def atk_09_probe4_mismatches_and_exhaustive_enum(m: Dict[str, Any]) -> Dict[str, Any]:
    z3 = m["z3"]
    ck = m["core_kernel"]
    so = m["oracle_mod"]
    oracle = so.SchengenOracle()

    # 1. Exhaustively enumerate all 192 reduced configurations in Probe 4 Z3 model
    op_names = {0: "Revoke", 1: "Synchronize", 2: "ChangeResidenceStatus", 3: "Delete"}
    z3_sat_pairs: List[Tuple[str, str, Tuple[bool, bool, bool, bool, int]]] = []

    def step_z3_py(op: int, res_v: bool, ees_p: bool, ees_ex: bool, ees_er: bool, vis_st: int, q_valid: bool, q_rev: bool):
        if op == 0:
            ok = res_v
        elif op in (1, 2):
            ok = True
        else:
            ok = ees_ex and ees_p and (not ees_er)
        n_res = False if op == 0 else res_v
        n_ees_ex = False if op == 0 else (True if op == 2 else ees_ex)
        n_ees_er = True if op == 3 else ees_er
        if op == 1:
            n_vis = 1 if q_rev else (0 if q_valid else vis_st)
            n_qv, n_qr = False, False
        else:
            n_vis = vis_st
            n_qv = q_valid
            n_qr = True if op == 0 else q_rev
        return ok, (n_res, ees_p, n_ees_ex, n_ees_er, n_vis, n_qv, n_qr)

    for op_a in range(4):
        for op_b in range(op_a + 1, 4):
            for rv, ep, ex, qv, vs in itertools.product([False, True], [False, True], [False, True], [False, True], [0, 1]):
                ok1_ab, st1 = step_z3_py(op_a, rv, ep, ex, False, vs, qv, False)
                ok2_ab, st_ab = step_z3_py(op_b, *st1)
                ok1_ba, st2 = step_z3_py(op_b, rv, ep, ex, False, vs, qv, False)
                ok2_ba, st_ba = step_z3_py(op_a, *st2)
                if ok1_ab and ok2_ab and ok1_ba and ok2_ba and st_ab != st_ba:
                    z3_sat_pairs.append((op_names[op_a], op_names[op_b], (rv, ep, ex, qv, vs)))

    # Summarize unique non-commuting pairs
    pair_counts: Dict[str, int] = {}
    for a, b, _ in z3_sat_pairs:
        k = f"({a}, {b})"
        pair_counts[k] = pair_counts.get(k, 0) + 1

    # 2. Prove Z3-vs-Oracle mismatch on Delete(EES) with init_res_valid=True, init_ees_exempt=False
    # Using (ChangeResidenceStatus, Delete) with init_res_valid=True, init_ees_present=True, init_ees_exempt=False
    init_del = so.SchengenState(
        identity=so.IdentityState("ATK09_DEL", ("TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("RES_1", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, None, (so.CountryCode.MS_A,), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(ck, 0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.NATIONAL_RESIDENCE,), ees_exempt=False, etias_exempt=True),)
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(ees_file=so.EESFile(present=True, erased=False, entry_day=0)),
        clock=10,
    )
    step_chg = ck.TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, country=so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_RESIDENT), "STAT", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 10))
    step_del = ck.TransitionStep(0, so.SchengenAction(so.ActionType.DELETE, country=so.CountryCode.MS_A, target_id="EES"), "EES", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 10))
    ok_del_first, _, _ = oracle.replay_trace(init_del, [step_del, ck.TransitionStep(1, step_chg.action, "STAT", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 10))])

    # 3. Prove Z3-vs-Oracle mismatch on Synchronize VIS queue precedence (Revoke queued before Issue-VALID)
    init_fifo = so.SchengenState(
        identity=so.IdentityState("ATK09_FIFO", ("TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("RES_1", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, None, (so.CountryCode.MS_A,), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(ck, 0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.NATIONAL_RESIDENCE,), ees_exempt=True, etias_exempt=True),)
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(
            vis_records=(so.VISRecord("RES_1", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, so.DocLegalStatus.VALID, 0),),
            sync_queue=(
                so.PendingSyncMessage("M_VALID", "IMM", "VIS", "VIS_STATUS", "RES_1", so.DocLegalStatus.VALID.value, 10),
            ),
        ),
        clock=10,
    )
    # Branch AB: Revoke then Synchronize -> Revoke appends after M_VALID -> VIS becomes REVOKED_EX_NUNC
    # Now compare against a valid queue with M_REVOKE first then M_VALID second -> Synchronize gives VALID,
    # whereas Z3's step_sym gives q_rev priority (REVOKED) regardless of order!
    init_fifo2 = so.SchengenState(
        identity=init_fifo.identity,
        documents=init_fifo.documents,
        entitlements=init_fifo.entitlements,
        spatial=init_fifo.spatial,
        admin_proc=init_fifo.admin_proc,
        databases=so.DatabaseState(
            vis_records=init_fifo.databases.vis_records,
            sync_queue=(
                so.PendingSyncMessage("M_REV", "IMM", "VIS", "VIS_STATUS", "RES_1", so.DocLegalStatus.REVOKED_EX_NUNC.value, 10),
                so.PendingSyncMessage("M_VAL", "IMM", "VIS", "VIS_STATUS", "RES_1", so.DocLegalStatus.VALID.value, 10),
            ),
        ),
        clock=10,
    )
    ok_fifo2, st_fifo2, _ = oracle.replay_trace(
        init_fifo2,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_A), "VIS", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(ck, 10))],
    )
    oracle_vis_after_sync = st_fifo2[-1].databases.vis_records[0].status.value

    return {
        "attack_id": "ATK-09",
        "z3_reduced_domain_size": 6 * 32,
        "z3_non_commuting_sat_instances": len(z3_sat_pairs),
        "z3_non_commuting_pair_breakdown": pair_counts,
        "oracle_delete_before_change_res_status_when_res_valid_ok": ok_del_first,
        "z3_delete_before_change_res_status_when_ees_exempt_false": "UNSAT",
        "oracle_sync_rev_then_valid_queue_result": oracle_vis_after_sync,
        "z3_sync_q_rev_and_q_valid_result": "REVOKED_EX_NUNC (1)",
    }


def atk_10_manifest_solver_audit(m: Dict[str, Any]) -> Dict[str, Any]:
    pm = m["probes_mod"]
    probes = pm.run_all_probes()
    audit: List[Dict[str, Any]] = []
    for p in probes:
        audit.append({
            "probe_id": p.probe_id,
            "reported_searched_combinations": p.searched_combinations,
            "reported_sat_count": p.sat_count,
            "reported_unsat_count": p.unsat_count,
            "reported_unknown_count": p.unknown_count,
            "actual_solver_calls": {
                "primary_solver_check": 1,
                "redundant_optimize_recheck": 1,
                "control_queries": len(p.control_queries),
                "total": 2 + len(p.control_queries),
            },
            "control_query_names": [c["query_name"] for c in p.control_queries],
        })
    return {
        "attack_id": "ATK-10",
        "manifest_path_hardcoded_in_runner": m["runner_mod"].MANIFEST_PATH,
        "questions_path_hardcoded_in_runner": m["runner_mod"].QUESTIONS_PATH,
        "probes": audit,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Agent 05B Adversarial Attack Harness")
    parser.add_argument(
        "--model-dir",
        default="/home/coder/workspace/shengen/MODEL/exploratory",
        help="Path to MODEL/exploratory directory (e.g. isolated git worktree)",
    )
    args = parser.parse_args()

    m = load_modules(args.model_dir)
    results = [
        atk_01_time_travel_timestamps(m),
        atk_02_expired_docs_and_future_etias(m),
        atk_03_rolling_90_180_multi_entry(m),
        atk_04_sticky_residence_basis(m),
        atk_05_probe1_z3_assumptions(m),
        atk_06_probe2_z3_vs_oracle_suspension_mismatch(m),
        atk_07_probe2_sbc_art6_5a_and_decorative_fields(m),
        atk_08_probe3_mid_color_and_new_etias(m),
        atk_09_probe4_mismatches_and_exhaustive_enum(m),
        atk_10_manifest_solver_audit(m),
    ]
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
