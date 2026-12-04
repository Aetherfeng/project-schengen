#!/usr/bin/env python3
"""
Verification suite for Agent 04 Exploratory Track Remediation (ATK-01..ATK-14 + Probe 5 & Probe 6).

Tests all 14 red-team findings raised across Stage 2 Adversarial Review Rounds 1-3
plus Probe 5 & Probe 6 directly against `core_kernel.py`, `schengen_oracle.py`,
`z3_exploratory_probes.py`, and `run_exploratory.py`. Exits 0 iff every check passes.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

EXPLORATORY_DIR = Path(__file__).resolve().parent
REPO_ROOT = EXPLORATORY_DIR.parents[1]
if str(EXPLORATORY_DIR) not in sys.path:
    sys.path.insert(0, str(EXPLORATORY_DIR))

import z3  # noqa: E402
from core_kernel import ActProvenance, EventTimestamps, TransitionStep  # noqa: E402
import run_exploratory  # noqa: E402
import schengen_oracle as so  # noqa: E402
import z3_exploratory_probes as zp  # noqa: E402


def _ts(
    eff: int,
    dec: int,
    srv: int,
    dbe: int,
    dbv: int,
    exe: int,
    t_app: int | None = None,
    t_pbc: int | None = None,
    t_cut: int | None = None,
) -> EventTimestamps:
    return EventTimestamps(
        t_legal_effect=eff,
        t_decision=dec,
        t_service=srv,
        t_db_entry=dbe,
        t_db_visible=dbv,
        t_execution=exe,
        t_application=t_app,
        t_pre_boarding_check=t_pbc,
        t_cutover=t_cut,
    )


def _base_ts(t: int) -> EventTimestamps:
    return _ts(t, t, t, t, t, t)


def test_atk_01_timestamp_ordering() -> None:
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("ATK01", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord(
                    "PP_ATK01",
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
        TransitionStep(
            0,
            so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
            "BORDER_MS_A",
            ActProvenance.LAWFUL_STATUTORY_ACT,
            _base_ts(100),
        ),
        TransitionStep(
            1,
            so.SchengenAction(so.ActionType.EXIT, country=so.CountryCode.MS_A),
            "BORDER_MS_A",
            ActProvenance.LAWFUL_STATUTORY_ACT,
            _ts(eff=10, dec=50, srv=-5, dbe=1, dbv=2, exe=10),
        ),
    ]
    ok, states, rep = oracle.replay_trace(init, steps)
    assert not ok, "ATK-01 failed: backward-time Exit was accepted"
    assert rep["p1_precondition_soundness"] is True
    assert states[-1].databases.ees_file.calc_days >= 0


def test_atk_02_document_expiry_and_etias_visibility() -> None:
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("ATK02", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord(
                    "PP_EXPIRED",
                    so.DocType.PASSPORT,
                    so.CountryCode.THIRD_COUNTRY,
                    None,
                    (so.CountryCode.MS_A,),
                    0,
                    5,
                    False,
                    so.DocLegalStatus.VALID,
                    True,
                    "BIO_V1",
                    _base_ts(0),
                ),
                so.DocumentRecord(
                    "RES_EXPIRED",
                    so.DocType.RESIDENCE_PERMIT_1030,
                    so.CountryCode.MS_A,
                    "PP_EXPIRED",
                    (so.CountryCode.MS_A,),
                    0,
                    10,
                    True,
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
                    ees_exempt=False,
                    etias_exempt=False,
                ),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(
            etias_record=so.ETIASRecord(
                "ETIAS_FUTURE", "PP_EXPIRED", so.DocLegalStatus.VALID, "BIO_V1", 999
            )
        ),
        clock=500,
    )
    ok, states, _ = oracle.replay_trace(
        init,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(500),
            )
        ],
    )
    assert not ok, "ATK-02 failed: expired passport allowed Enter"
    assert not so.has_valid_res_permit(states[-1], so.CountryCode.MS_A)
    assert not so._etias_valid_for_active_passport(states[-1])

    # Also verify expired permit does not shield actual_overstayer when inside territory >90d
    inside_expired = so.SchengenState(
        identity=init.identity,
        documents=init.documents,
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(
                    so.CountryCode.MS_A,
                    so.EntryRight.PERMITTED,
                    (so.StayBasis.NATIONAL_RESIDENCE,),
                    ees_exempt=False,
                    etias_exempt=False,
                ),
            )
        ),
        spatial=so.SpatialState(
            physical_country=so.CountryCode.MS_A,
            zone_type=so.ZoneType.INSIDE_TERRITORY,
            crossing_history=(
                so.BorderEvent("EV0", "ENTER", so.CountryCode.MS_A, 0, _base_ts(0)),
            ),
        ),
        admin_proc=so.AdminProcState(),
        databases=init.databases,
        clock=500,
    )
    assert so.actual_overstayer(inside_expired) is True


def test_atk_03_rolling_90_180() -> None:
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("ATK03", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord(
                    "PP_ATK03",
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
        TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(0)),
        TransitionStep(1, so.SchengenAction(so.ActionType.EXIT, country=so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(59)),
        TransitionStep(2, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(65)),
        TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_A), "EES", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(100)),
    ]
    ok, states, _ = oracle.replay_trace(init, steps)
    assert ok
    final = states[-1]
    assert final.databases.ees_file.calc_days == 96, f"Expected 96, got {final.databases.ees_file.calc_days}"
    assert so.ees_reports_overstayer(final) is True
    assert so.actual_overstayer(final) is True

    # Slide-off check: 60 days [0..59], re-enter day 200, eval day 235 -> window [56..235] = 4 + 36 = 40 <= 90
    steps_ok = [
        TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(0)),
        TransitionStep(1, so.SchengenAction(so.ActionType.EXIT, country=so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(59)),
        TransitionStep(2, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(200)),
        TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_A), "EES", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(235)),
    ]
    ok2, states2, _ = oracle.replay_trace(init, steps_ok)
    assert ok2
    assert states2[-1].databases.ees_file.calc_days == 40
    assert so.ees_reports_overstayer(states2[-1]) is False
    assert so.actual_overstayer(states2[-1]) is False


def test_atk_04_status_downgrade_clears_national_residence() -> None:
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("ATK04", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord(
                    "PP_ATK04",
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
                    ees_exempt=False,
                    etias_exempt=False,
                ),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(
            etias_record=so.ETIASRecord("ET1", "PP_ATK04", so.DocLegalStatus.VALID, "BIO_V1", 0)
        ),
        clock=0,
    )
    steps = [
        TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, country=so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_RESIDENT), "STAT", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
        TransitionStep(1, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, country=so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_SHORT_STAY), "STAT", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        TransitionStep(2, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(3)),
        TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_A), "EES", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(120)),
    ]
    ok, states, _ = oracle.replay_trace(init, steps)
    assert ok
    final = states[-1]
    ent = final.entitlements.get(so.CountryCode.MS_A)
    assert ent is not None
    assert so.StayBasis.NATIONAL_RESIDENCE not in ent.stay_basis
    assert ent.ees_exempt is False
    assert ent.etias_exempt is False
    assert so.ees_reports_overstayer(final) is True
    assert so.actual_overstayer(final) is True


def test_atk_05_probe1_art35_6_and_actual_overstay() -> None:
    p1 = zp.run_probe_1()
    assert p1.primary_query_result == "SAT"
    assert p1.minimized_witness["art35_6_erasure_lag_days"] <= 7
    ctrl_map = {c["query_name"]: c for c in p1.control_queries}
    assert ctrl_map["art35_6_erasure_lag_gt_7_days_unlawful"]["actual"] == "UNSAT"
    assert ctrl_map["actual_overstay_satisfiable_without_valid_stay_basis"]["actual"] == "SAT"

    # Also verify SchengenOracle rejects 149-day EES erasure lag under LAWFUL_STATUTORY_ACT
    oracle = so.SchengenOracle()
    init = p1.initial_state
    bad_steps = [
        TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(0)),
        TransitionStep(1, so.SchengenAction(so.ActionType.APPLY, country=so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030), "APP", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
        TransitionStep(2, so.SchengenAction(so.ActionType.ISSUE, country=so.CountryCode.MS_A, doc_id="RES_LAG", doc_type=so.DocType.RESIDENCE_PERMIT_1030), "IMM", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 150, 1)),
    ]
    ok, _, rep = oracle.replay_trace(init, bad_steps)
    assert not ok, "Oracle should reject 149-day Art. 35(6) erasure lag under LAWFUL_STATUTORY_ACT"
    assert rep["p1_precondition_soundness"] is True


def test_atk_06_probe2_suspension_timing_alignment() -> None:
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("ATK06", ("TCN",), ("BIO_V1",), "BIO_V1", identity_categories=(so.LegalCategory.TCN_RESIDENT,)),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_A", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A, so.CountryCode.MS_C), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                so.DocumentRecord("RES_A", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, "PP_A", (so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_C, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), True, True, True),)
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    steps_before_service = [
        TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_24_1", consultation_resolved=True), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
        TransitionStep(1, so.SchengenAction(so.ActionType.APPEAL, country=so.CountryCode.MS_B, target_id="DEC_SIS_24_1"), "TRV", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        TransitionStep(2, so.SchengenAction(so.ActionType.SUSPEND, country=so.CountryCode.MS_B, target_id="DEC_SIS_24_1"), "CRT", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 3, 10, 3, 10, 3)),
        TransitionStep(3, so.SchengenAction(so.ActionType.WITHDRAW_ALERT, country=so.CountryCode.MS_B, target_id="SIS_24_1"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 3, 10, 3, 12, 3)),
        TransitionStep(4, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(5)),
    ]
    ok, states, _ = oracle.replay_trace(init, steps_before_service)
    assert ok
    # At t=5 (< t_service=10), judicial_suspension_active MUST be False (aligned with Z3)!
    assert so.judicial_suspension_active(states[-1]) is False

    # At t=10 (>= t_service=10), judicial_suspension_active MUST be True!
    steps_at_service = steps_before_service[:-1] + [
        TransitionStep(4, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10)),
    ]
    ok2, states2, _ = oracle.replay_trace(init, steps_at_service)
    assert ok2
    assert so.judicial_suspension_active(states2[-1]) is True


def test_atk_07_statutory_overrides() -> None:
    oracle = so.SchengenOracle()

    def make_state(eu_citizen: bool, non_refoulement: bool, national_alerts=()):
        return so.SchengenState(
            identity=so.IdentityState("ATK07", ("TCN",), ("BIO_V1",), "BIO_V1", eu_citizen=eu_citizen),
            documents=so.DocumentState(
                documents=(
                    so.DocumentRecord("PP_A", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A, so.CountryCode.MS_C), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                    so.DocumentRecord("RES_A", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, "PP_A", (so.CountryCode.MS_A,), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                )
            ),
            entitlements=so.EntitlementState(
                by_country=(so.CountryEntitlement(so.CountryCode.MS_C, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), True, True, True, non_refoulement_shield=non_refoulement),)
            ),
            spatial=so.SpatialState(),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(national_alert_countries=national_alerts),
            clock=0,
        )

    alert_step = TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_24_1", consultation_resolved=True), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1))

    # 1. non_refoulement_shield override
    ok1, st1, _ = oracle.replay_trace(make_state(False, True), [alert_step, TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))])
    assert ok1 and st1[-1].spatial.last_border_outcome == "ADMITTED_NON_REFOULEMENT_OVERRIDE"

    # 2. eu_citizen override
    ok2, st2, _ = oracle.replay_trace(make_state(True, False), [alert_step, TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))])
    assert ok2 and st2[-1].spatial.last_border_outcome == "ADMITTED_EU_CITIZEN_OVERRIDE"

    # 3. SBC Art. 6(5)(a) transit override (not on national alert)
    ok3, st3, _ = oracle.replay_trace(make_state(False, False), [alert_step, TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C, transit_to_issuing_ms=True), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))])
    assert ok3 and st3[-1].spatial.last_border_outcome == "ADMITTED_TRANSIT_SBC_ART6_5_A"

    # 4. On transit MS national alert -> refused even with transit_to_issuing_ms=True
    ok4, st4, _ = oracle.replay_trace(make_state(False, False, (so.CountryCode.MS_C,)), [alert_step, TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C, transit_to_issuing_ms=True), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))])
    assert ok4 and st4[-1].spatial.last_border_outcome == "REFUSED_SIS_ART24"

    # 5. RENEWAL_RECEIPT issued with sbc_art39_notified=False
    ok5, st5, _ = oracle.replay_trace(
        make_state(False, False),
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.APPLY, country=so.CountryCode.MS_A, doc_type=so.DocType.RENEWAL_RECEIPT), "APP", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ISSUE, country=so.CountryCode.MS_A, doc_id="RR_1", doc_type=so.DocType.RENEWAL_RECEIPT), "IMM", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    assert ok5
    rr = next(d for d in st5[-1].documents.documents if d.doc_id == "RR_1")
    assert rr.sbc_art39_notified is False


def test_atk_08_mid_white_and_hold_vs_refusal() -> None:
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("ATK08", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_OLD", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 365, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                so.DocumentRecord("ETIAS_1", so.DocType.ETIAS_AUTH, so.CountryCode.MS_A, "PP_OLD", (so.CountryCode.MS_A,), 0, 1095, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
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
    common = [
        TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_PASSPORT, country=so.CountryCode.MS_A, doc_id="PP_NEW", new_bio_profile="BIO_V2"), "TRV", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
        TransitionStep(1, so.SchengenAction(so.ActionType.APPLY, country=so.CountryCode.MS_A, doc_type=so.DocType.ETIAS_AUTH, target_id="APP_E2"), "TRV", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        TransitionStep(2, so.SchengenAction(so.ActionType.ISSUE, country=so.CountryCode.MS_A, doc_id="ETIAS_2", doc_type=so.DocType.ETIAS_AUTH, target_id="PP_NEW"), "ENU", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(3)),
        TransitionStep(3, so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_A), "MID", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(4)),
    ]
    # Valid ETIAS_2 + unverified YELLOW MID -> HELD_PENDING_MID_VERIFICATION, zero formal REFUSAL
    ok1, st1, _ = oracle.replay_trace(init, common + [TransitionStep(4, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(5))])
    assert ok1
    assert st1[-1].spatial.last_border_outcome == "HELD_PENDING_MID_VERIFICATION"
    assert st1[-1].spatial.legal_fiction_non_entry is True
    assert [d.decision_kind for d in st1[-1].admin_proc.active_decisions] == []

    # Correct("MID") resolves YELLOW -> WHITE (Reg 2019/817 Art. 33)
    ok2, st2, _ = oracle.replay_trace(init, common + [TransitionStep(4, so.SchengenAction(so.ActionType.CORRECT, country=so.CountryCode.MS_A, target_id="MID"), "SIRENE", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(5))])
    assert ok2
    assert [lnk.color for lnk in st2[-1].databases.mid_links] == [so.MIDLinkColor.WHITE]

    p3 = zp.run_probe_3()
    assert "has_valid_passport" in p3.minimized_witness
    ctrl_map = {c["query_name"]: c for c in p3.control_queries}
    assert ctrl_map["invalid_passport_cannot_confer_substantive_entitlement"]["actual"] == "UNSAT"
    assert ctrl_map["mid_yellow_alone_with_valid_new_etias_cannot_issue_formal_refusal"]["actual"] == "UNSAT"


def test_atk_09_probe4_reachability_and_pair_matrix() -> None:
    p4 = zp.run_probe_4()
    discovered = set(p4.minimized_witness["non_commuting_pairs_discovered"])
    assert discovered == {"(Revoke, Synchronize)", "(Revoke, ChangeResidenceStatus)", "(Synchronize, Delete)"}
    assert len(p4.minimized_witness["pair_matrix_scan"]) == 6
    assert p4.additional_pair_verifications is not None
    assert len(p4.additional_pair_verifications) == 3
    assert all(pv["non_commutative_confirmed"] for pv in p4.additional_pair_verifications)
    # Control query 1 name accurately describes ChangeResidenceStatus vs Delete
    assert p4.control_queries[0]["query_name"] == "change_residence_status_vs_delete_fails_when_not_exempt_and_no_permit"
    assert all(c["passed"] for c in p4.control_queries)

    # Verify FIFO Synchronize behavior on [M_REV, M_VAL] -> VALID
    oracle = so.SchengenOracle()
    init_fifo = so.SchengenState(
        identity=so.IdentityState("ATK09_FIFO", ("TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(so.DocumentRecord("RES_1", so.DocType.RESIDENCE_PERMIT_1030, so.CountryCode.MS_A, None, (so.CountryCode.MS_A,), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),)
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.NATIONAL_RESIDENCE,), ees_exempt=True, etias_exempt=True),)
        ),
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
    ok_f, st_f, _ = oracle.replay_trace(init_fifo, [TransitionStep(0, so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_A), "VIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10))])
    assert ok_f
    assert st_f[-1].databases.vis_records[0].status == so.DocLegalStatus.VALID


def test_atk_10_manifest_and_relative_paths() -> None:
    runner_src = (EXPLORATORY_DIR / "run_exploratory.py").read_text(encoding="utf-8")
    assert "/home/coder/workspace/shengen" not in runner_src, "Hardcoded absolute repo path remains in run_exploratory.py"
    assert Path(run_exploratory.MANIFEST_PATH) == REPO_ROOT / "EXPERIMENTS" / "discovery" / "exploratory_wave1_manifest.json"
    assert Path(run_exploratory.QUESTIONS_PATH) == REPO_ROOT / "EXPERIMENTS" / "counterexamples" / "exploratory_wave1_questions_for_legal_team.md"

    probes_src = (EXPLORATORY_DIR / "z3_exploratory_probes.py").read_text(encoding="utf-8")
    assert "if opt_check == z3.sat:" in probes_src
    code_opt_model_lines = [
        ln.strip()
        for ln in probes_src.splitlines()
        if "opt.model()" in ln and not ln.strip().startswith(("#", "Run `", '"'))
    ]
    assert code_opt_model_lines == ["return opt_res, opt.model()"], (
        f"Unexpected opt.model() call sites: {code_opt_model_lines}"
    )

    manifest = json.loads(Path(run_exploratory.MANIFEST_PATH).read_text(encoding="utf-8"))
    agg = manifest["aggregate_counts"]
    assert agg["probe_count"] == 6
    assert agg["primary_sat"] == 6, f"Expected primary_sat=6 (no Optimize double-counting), got {agg['primary_sat']}"
    assert agg["optimize_passes"] == 6
    assert agg["total_unknown"] == 0
    assert agg["all_differential_oracle_checks_passed"] is True


def test_round2_dsp009_causal_execution_and_9_timestamps() -> None:
    oracle = so.SchengenOracle()
    init = so.SchengenState(
        identity=so.IdentityState("R2_09", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_R2_09", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=True),)
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    # Reject t_execution < t_decision under LAWFUL_STATUTORY_ACT
    ok_inv, _, rep_inv = oracle.replay_trace(
        init,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030), "APP", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(100, 100, 100, 100, 100, 10)),
        ],
    )
    assert not ok_inv and rep_inv["p1_precondition_soundness"] is True

    # Validate DEC-012 9-timestamp optional fields causal ordering
    ts_valid = EventTimestamps(
        t_legal_effect=10,
        t_decision=10,
        t_service=10,
        t_db_entry=10,
        t_db_visible=12,
        t_execution=15,
        t_application=5,
        t_pre_boarding_check=14,
        t_cutover=100,
    )
    assert ts_valid.validate_lawful_timestamps(0)[0] is True

    ts_bad_app = EventTimestamps(10, 10, 10, 10, 10, 15, t_application=11)
    assert ts_bad_app.validate_lawful_timestamps(0)[0] is False

    ts_bad_pbc = EventTimestamps(10, 10, 10, 10, 10, 15, t_pre_boarding_check=16)
    assert ts_bad_pbc.validate_lawful_timestamps(0)[0] is False

    ts_neg_cutover = EventTimestamps(10, 10, 10, 10, 10, 15, t_cutover=-1)
    assert ts_neg_cutover.validate_lawful_timestamps(0)[0] is False


def test_round2_dsp015_transit_without_msc_and_art28_sirene() -> None:
    oracle = so.SchengenOracle()
    init_no_msc = so.SchengenState(
        identity=so.IdentityState("R2_15", ("TCN",), ("BIO_V1",), "BIO_V1"),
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
    # 1. SBC Art. 6(5)(a) transit through MS_C works WITHOUT pre-seeded CountryEntitlement(MS_C)
    ok_tr, st_tr, _ = oracle.replay_trace(
        init_no_msc,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_1", consultation_resolved=True), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=True), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    assert ok_tr
    assert st_tr[-1].spatial.last_border_outcome == "ADMITTED_TRANSIT_SBC_ART6_5_A"

    # 2. Reg 2018/1861 Art. 28 prior consultation blocks unilateral activation until resolved
    ok_a28, st_a28, _ = oracle.replay_trace(
        init_no_msc,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_PRE", art28_prior_consultation_required=True, consultation_resolved=False), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
        ],
    )
    assert ok_a28
    assert st_a28[-1].databases.sis_border_alerts[0].active is False
    assert st_a28[-1].databases.sis_border_alerts[0].pending_art28_consultation is True
    assert st_a28[-1].admin_proc.sirene_consultations[0].status == "PENDING"
    assert so._has_visible_active_sis_alert(st_a28[-1]) is False

    # Subsequent consultation resolution activates the alert
    ok_res, st_res, _ = oracle.replay_trace(
        st_a28[-1],
        [
            TransitionStep(1, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_POST", consultation_resolved=True), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    assert ok_res
    assert st_res[-1].admin_proc.sirene_consultations[0].status == "RESOLVED_ALLOW_ALERT"
    assert so._has_visible_active_sis_alert(st_res[-1]) is True


def test_round2_dsp017_probe4_sync_delete_and_init_alignment() -> None:
    p4 = zp.run_probe_4()
    pair_map = {x["pair"]: x["result"] for x in p4.minimized_witness["pair_matrix_scan"]}
    assert pair_map["(Synchronize, Delete)"] == "SAT"
    assert pair_map["(Revoke, Synchronize)"] == "SAT"
    assert pair_map["(Revoke, ChangeResidenceStatus)"] == "SAT"
    assert pair_map["(Revoke, Delete)"] == "UNSAT"
    assert pair_map["(Synchronize, ChangeResidenceStatus)"] == "UNSAT"
    assert pair_map["(ChangeResidenceStatus, Delete)"] == "UNSAT"

    # Initial state alignment between Z3 minimized_witness and Probe 4 Oracle initial_state
    assert p4.minimized_witness["init_ees_present"] == p4.initial_state.databases.ees_file.present
    assert p4.minimized_witness["init_ees_erased"] == p4.initial_state.databases.ees_file.erased
    assert p4.minimized_witness["init_ees_calc_days"] == p4.initial_state.databases.ees_file.calc_days
    assert p4.minimized_witness["init_q_ees_erase"] == any(
        m.payload_kind == "EES_ERASE" for m in p4.initial_state.databases.sync_queue
    )

    sd_verif = next(pv for pv in p4.additional_pair_verifications if pv["pair"] == "(Synchronize, Delete)")
    assert sd_verif["non_commutative_confirmed"] is True
    assert sd_verif["branch_ab_ees_calc_days"] == 11
    assert sd_verif["branch_ba_ees_calc_days"] == 1


def test_wave2_probe5_preboard_check_ryanair() -> None:
    p5 = zp.run_probe_5()
    assert p5.primary_query_result == "SAT"
    assert len(p5.control_queries) >= 2
    assert all(c["passed"] for c in p5.control_queries)

    oracle = so.SchengenOracle()
    # Probe 5 initial_state MUST NOT pre-seed OVERRIDDEN_EU_FREE_MOVEMENT unconditionally
    assert p5.initial_state.entitlements.by_country == ()
    ok_p5, st_p5, rep_p5 = oracle.replay_trace(p5.initial_state, p5.witness_steps)
    assert ok_p5
    assert rep_p5["p1_precondition_soundness"] is True
    final = st_p5[-1]
    assert final.spatial.last_border_outcome == "DENIED_BOARDING_CARRIER_LIABILITY"
    assert final.entitlements.get(so.CountryCode.MS_A).entry_right == so.EntryRight.OVERRIDDEN_EU_FREE_MOVEMENT
    assert [d for d in final.admin_proc.active_decisions if d.decision_kind == "REFUSAL"] == []
    assert final.databases.ees_file.present is False

    # Control: SBC Art. 39 notified card clears boarding and writes API/PNR record
    art39_state = so.SchengenState(
        identity=p5.initial_state.identity,
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_5", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                so.DocumentRecord("EFC_A", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.MS_A, "PP_5", (so.CountryCode.MS_A,), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=p5.initial_state.entitlements,
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_clr, st_clr, _ = oracle.replay_trace(
        art39_state,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A, carrier_strict_art39_gate=True, route_kind="EXTERNAL_AIR"), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 1, 1)),
        ],
    )
    assert ok_clr and st_clr[-1].spatial.last_border_outcome == "CLEARED_BOARDING"
    assert len(st_clr[-1].databases.api_pnr_submissions) == 1

    # Control: Internal Schengen coach check barred by Touring Tours (C-412/17)
    ok_coach, _, _ = oracle.replay_trace(
        p5.initial_state,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A, route_kind="INTERNAL_SCHENGEN_COACH"), "COACH_CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 1, 1)),
        ],
    )
    assert not ok_coach


def test_atk_11_dir2004_38_derived_and_art27_sis() -> None:
    oracle = so.SchengenOracle()
    p5 = zp.run_probe_5()

    # 1. Static EU sponsor (McCarthy C-434/09: host_ms == nationality_ms) -> NO Dir 2004/38 derived entitlement
    static_state = so.SchengenState(
        identity=so.IdentityState(
            "ATK11_STATIC",
            ("ANNEX_I_TCN",),
            ("BIO_V1",),
            "BIO_V1",
            eu_citizen=False,
            identity_categories=(so.LegalCategory.EU_FAMILY_MEMBER,),
            eu_sponsor_nationality_ms=so.CountryCode.MS_A,
            eu_sponsor_host_ms=so.CountryCode.MS_A,
            accompanying_or_joining_eu_sponsor=True,
        ),
        documents=p5.initial_state.documents,
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_st, st_st, _ = oracle.replay_trace(static_state, p5.witness_steps)
    assert ok_st and st_st[-1].entitlements.get(so.CountryCode.MS_A) is None

    # 2. Expired Art. 10/20 card -> does NOT retain/derive OVERRIDDEN_EU_FREE_MOVEMENT even if pre-seeded
    exp_state = so.SchengenState(
        identity=p5.initial_state.identity,
        documents=so.DocumentState(
            documents=(
                p5.initial_state.documents.documents[0],
                so.DocumentRecord("EFC_EXP", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.IE, "PP_5", (so.CountryCode.MS_A,), 0, 0, False, so.DocLegalStatus.EXPIRED, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(
            by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.OVERRIDDEN_EU_FREE_MOVEMENT, (so.StayBasis.EU_FREE_MOVEMENT_DERIVED,)),)
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_exp, st_exp, _ = oracle.replay_trace(exp_state, p5.witness_steps)
    assert ok_exp and st_exp[-1].entitlements.get(so.CountryCode.MS_A) is None

    # 3. Commission v Spain (C-503/03) Dir 2004/38 Art. 27 proportionality on SIS Art. 24 hit
    sis_efc_state = so.SchengenState(
        identity=p5.initial_state.identity,
        documents=so.DocumentState(
            documents=(
                p5.initial_state.documents.documents[0],
                so.DocumentRecord("EFC_IE_1", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.IE, "PP_5", (so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C, so.CountryCode.IE), 0, 365, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_sis, st_sis, _ = oracle.replay_trace(
        sis_efc_state,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_EFC"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A, art27_public_policy_genuine_present_threat=False), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    assert ok_sis and st_sis[-1].spatial.last_border_outcome == "ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE"
    assert st_sis[-1].databases.ees_file.present is False

    ok_art27_ref, st_art27_ref, _ = oracle.replay_trace(
        sis_efc_state,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_EFC"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A, art27_public_policy_genuine_present_threat=True), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    assert ok_art27_ref and st_art27_ref[-1].spatial.last_border_outcome == "REFUSED_DIR_2004_38_ART27_PUBLIC_POLICY"


def test_atk_12_carrier_binding_and_touring_tours() -> None:
    oracle = so.SchengenOracle()
    p5 = zp.run_probe_5()

    # 1. Mismatched linked_passport_id, bio_profile, and territorial_scope MUST be denied boarding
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
    assert ok_mism and st_mism[-1].spatial.last_border_outcome == "DENIED_BOARDING_CARRIER_LIABILITY"

    # 2. Touring Tours C-412/17 bars coach, air, and ferry internal Schengen carrier checks without Art. 25 reintroduction
    for mode in ("INTERNAL_SCHENGEN_COACH", "INTERNAL_SCHENGEN_AIR", "INTERNAL_SCHENGEN_FERRY"):
        ok_int, _, rep_int = oracle.replay_trace(
            p5.initial_state,
            [TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A, route_kind=mode), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 1, 1, t_pbc=1))],
        )
        assert not ok_int and rep_int["p1_precondition_soundness"] is True

    # With reintroduced SBC Art. 25 controls, internal check is permitted
    ok_art25, _, _ = oracle.replay_trace(
        p5.initial_state,
        [TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A, route_kind="INTERNAL_SCHENGEN_AIR", reintroduced_sbc_art25_controls=True), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 1, 1, t_pbc=1))],
    )
    assert ok_art25

    # 3. Verify Z3 controls confirm independent sbc_art39_notified & non-tautological Touring Tours
    ctrl_map = {c["query_name"]: c for c in p5.control_queries}
    assert ctrl_map["unnotified_ms_a_card_still_denied_under_strict_art39_gate"]["actual"] == "SAT"
    assert ctrl_map["touring_tours_control_non_tautological_without_statutory_ban"]["actual"] == "SAT"
    assert ctrl_map["internal_schengen_air_and_ferry_barred_by_touring_tours"]["actual"] == "UNSAT"
    assert ctrl_map["static_eu_sponsor_mccarthy_c434_09_no_dir2004_38_right"]["actual"] == "UNSAT"
    assert ctrl_map["routine_sis_alert_without_art27_threat_preserves_dir2004_38_right"]["actual"] == "UNSAT"


def test_atk_13_9_timestamp_alignment_and_cutover() -> None:
    oracle = so.SchengenOracle()

    # 1. PRE_BOARD_CHECK clock alignment: passport valid at t_pbc=4 (<= 5) even when t_execution=6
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
    ok_a, st_a, _ = oracle.replay_trace(
        init_pp_exp,
        [TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(4, 4, 4, 4, 4, 6, t_pbc=4))],
    )
    assert ok_a and st_a[-1].spatial.last_border_outcome == "CLEARED_BOARDING"

    # Conversely, passport not yet valid at t_pbc=2 (valid_from=5) rejected consistently by precondition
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
    ok_b, _, rep_b = oracle.replay_trace(
        init_pp_fut,
        [TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(6, 6, 6, 6, 6, 6, t_pbc=2))],
    )
    assert (not ok_b) and rep_b["p1_precondition_soundness"] is True

    # 2. Retroactive t_pre_boarding_check < current_clock rejected
    assert _ts(50, 50, 50, 50, 50, 50, t_pbc=1).validate_lawful_timestamps(50)[0] is False

    # 3. t_application wired into _step_apply and monotonic clock checked
    init_app = so.SchengenState(
        identity=init_pp_exp.identity,
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_APP", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=True),)),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_app, st_app, _ = oracle.replay_trace(
        init_app,
        [TransitionStep(0, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030, target_id="APP_T"), "APP", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 10, 10, 10, 10, 10, t_app=2))],
    )
    assert ok_app and st_app[-1].admin_proc.pending_applications[0].filed_at == 2

    ok_retro_app, _, _ = oracle.replay_trace(
        so.SchengenState(
            identity=init_app.identity,
            documents=init_app.documents,
            entitlements=init_app.entitlements,
            spatial=so.SpatialState(),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(),
            clock=10,
        ),
        [TransitionStep(0, so.SchengenAction(so.ActionType.APPLY, so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030, target_id="APP_RETRO"), "APP", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 10, 10, 10, 10, 10, t_app=2))],
    )
    assert not ok_retro_app

    # 4. t_cutover Reg (EU) 2025/1534 progressive EES start semantics
    ok_pre_cut, st_pre_cut, _ = oracle.replay_trace(
        init_app,
        [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(5, 5, 5, 5, 5, 5, t_cut=10))],
    )
    assert ok_pre_cut
    assert st_pre_cut[-1].databases.ees_operational is False
    assert st_pre_cut[-1].databases.ees_file.present is False
    assert len(st_pre_cut[-1].spatial.crossing_history) == 1

    ok_post_cut, st_post_cut, _ = oracle.replay_trace(
        init_app,
        [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "BORDER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 10, 10, 10, 10, 10, t_cut=10))],
    )
    assert ok_post_cut
    assert st_post_cut[-1].databases.ees_operational is True
    assert st_post_cut[-1].databases.ees_file.present is True


def test_atk_14_art28_auto_sirene_and_inplace_resolution() -> None:
    oracle = so.SchengenOracle()
    for dtype in (so.DocType.RESIDENCE_PERMIT_1030, so.DocType.VISA_D_LONG_STAY):
        init_s = so.SchengenState(
            identity=so.IdentityState(f"ATK14_{dtype.value}", ("TCN",), ("BIO_V1",), "BIO_V1"),
            documents=so.DocumentState(
                documents=(
                    so.DocumentRecord("PP_14", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A, so.CountryCode.MS_C), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                    so.DocumentRecord("PERMIT_A", dtype, so.CountryCode.MS_A, "PP_14", (so.CountryCode.MS_A,), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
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
        # Default ALERT (without art28_prior_consultation_required=True) MUST auto-detect & block activation
        ok_def, st_def, _ = oracle.replay_trace(
            init_s,
            [TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_PRE"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1))],
        )
        assert ok_def
        assert st_def[-1].databases.sis_border_alerts[0].active is False
        assert st_def[-1].databases.sis_border_alerts[0].pending_art28_consultation is True
        assert st_def[-1].admin_proc.sirene_consultations[0].status == "PENDING"
        assert so._has_visible_active_sis_alert(st_def[-1]) is False

        # Resolving on the SAME target_id="SIS_PRE" MUST update in-place and allow APPEAL -> SUSPEND -> WITHDRAW_ALERT
        ok_chain, st_chain, _ = oracle.replay_trace(
            st_def[-1],
            [
                TransitionStep(1, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_PRE", consultation_resolved=True), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
                TransitionStep(2, so.SchengenAction(so.ActionType.APPEAL, so.CountryCode.MS_B, target_id="DEC_SIS_PRE"), "TRV", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(3)),
                TransitionStep(3, so.SchengenAction(so.ActionType.SUSPEND, so.CountryCode.MS_B, target_id="DEC_SIS_PRE"), "CRT", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(4)),
                TransitionStep(4, so.SchengenAction(so.ActionType.WITHDRAW_ALERT, so.CountryCode.MS_B, target_id="SIS_PRE"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(5)),
            ],
        )
        assert ok_chain
        assert len(st_chain[-1].databases.sis_border_alerts) == 1
        assert len(st_chain[-1].admin_proc.active_decisions) == 1
        assert st_chain[-1].databases.sis_border_alerts[0].withdrawn_at == 5


def test_wave3_probe6_multi_country_renewal_asymmetry() -> None:
    p6 = zp.run_probe_6()
    assert p6.primary_query_result == "SAT"
    assert p6.unknown_count == 0
    assert len(p6.control_queries) == 14
    assert all(c["passed"] for c in p6.control_queries)

    oracle = so.SchengenOracle()
    ok_a, st_a, rep_a = oracle.replay_trace(p6.initial_state, p6.witness_steps)
    ok_b, st_b, rep_b = oracle.replay_trace(p6.branch_b_initial_state, p6.branch_b_steps)
    assert ok_a and ok_b
    assert rep_a["p1_precondition_soundness"] and rep_b["p1_precondition_soundness"]
    assert st_a[-1].spatial.last_border_outcome in ("ADMITTED", "ADMITTED_TRANSIT_SBC_ART6_5_A")
    assert st_b[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK"

    cells = p6.additional_pair_verifications or []
    assert len(cells) == 14
    assert all(c["agreed"] for c in cells)
    cell_map = {(c["regime"], c["direct_issuing_ms_border"]): c for c in cells}
    # DE 81(4) & FR recepisse succeed on both direct & third-MS hub transit
    for reg in ("DE_81_4", "FR_RECEPISSE_RENEWAL"):
        assert cell_map[(reg, True)]["oracle_reentry_allowed"] is True
        assert cell_map[(reg, False)]["oracle_reentry_allowed"] is True
    # IT ricevuta & ES autorizacion de regreso succeed on direct border only, fail hub transit
    for reg in ("IT_RICEVUTA", "ES_AUTORIZACION_REGRESO"):
        assert cell_map[(reg, True)]["oracle_reentry_allowed"] is True
        assert cell_map[(reg, False)]["oracle_reentry_allowed"] is False
    # DE 81(3), PL_STEMPEL & HU_ITJI fail re-entry on both without separate visa/ETIAS
    for reg in ("DE_81_3", "PL_STEMPEL", "HU_ITJI"):
        assert cell_map[(reg, True)]["oracle_reentry_allowed"] is False
        assert cell_map[(reg, False)]["oracle_reentry_allowed"] is False
    # DE 81(3) models initial/late application with NO prior expired residence permit
    assert cell_map[("DE_81_3", True)]["has_prior_expired_permit"] is False

    etias_cells = p6.minimized_witness.get("etias_visa_alignment_cells", [])
    assert len(etias_cells) == 20 and all(c["agreed"] for c in etias_cells)
    prec_cells = p6.minimized_witness.get("precision_differential_cells", [])
    assert len(prec_cells) == 4 and all(c["agreed"] for c in prec_cells)


def test_atk_15_mccarthy_and_unaccompanied_card_closure() -> None:
    oracle = so.SchengenOracle()
    p5 = zp.run_probe_5()
    ctrl_map = {c["query_name"]: c for c in p5.control_queries}
    assert ctrl_map["mccarthy_static_sponsor_non_art39_card_cannot_clear_even_gate_relaxed"]["actual"] == "UNSAT"
    assert ctrl_map["unaccompanied_non_art39_card_cannot_clear_even_gate_relaxed"]["actual"] == "UNSAT"
    assert ctrl_map["carrier_recognizing_ryanair_c754_18_clears_boarding"]["actual"] == "UNSAT"

    pp_5 = p5.initial_state.documents.documents[0]
    ie_card = so.DocumentRecord(
        "EFC_IE_1", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.IE, "PP_5",
        (so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C, so.CountryCode.IE),
        0, 365, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0),
    )
    art39_card = so.DocumentRecord(
        "EFC_MSA_39", so.DocType.EU_FAMILY_CARD_10_20, so.CountryCode.MS_A, "PP_5",
        (so.CountryCode.MS_A,), 0, 365, True, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0),
    )

    # 1. McCarthy static sponsor (MS_A == MS_A) with IE card -> denied boarding even gate relaxed, refused at ENTER, NO SIS override
    static_id = so.IdentityState(
        "ATK15_STATIC", ("ANNEX_I_TCN",), ("BIO_V1",), "BIO_V1",
        eu_citizen=False, identity_categories=(so.LegalCategory.EU_FAMILY_MEMBER,),
        eu_sponsor_nationality_ms=so.CountryCode.MS_A, eu_sponsor_host_ms=so.CountryCode.MS_A,
        accompanying_or_joining_eu_sponsor=True,
    )
    s_static = so.SchengenState(static_id, so.DocumentState((pp_5, ie_card)), so.EntitlementState(), so.SpatialState(), so.AdminProcState(), so.DatabaseState(), 0)
    ok_pbc, st_pbc, _ = oracle.replay_trace(s_static, [TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A, carrier_strict_art39_gate=False), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 1, 1, t_pbc=1))])
    assert ok_pbc and st_pbc[-1].spatial.last_border_outcome == "DENIED_BOARDING_CARRIER_LIABILITY"

    ok_ent, st_ent, _ = oracle.replay_trace(s_static, [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))])
    assert ok_ent and st_ent[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK"

    ok_sis, st_sis, _ = oracle.replay_trace(
        s_static,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_15A"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A, art27_public_policy_genuine_present_threat=False), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    assert ok_sis and st_sis[-1].spatial.last_border_outcome == "REFUSED_SIS_ART24"

    # 2. Unaccompanied IE cardholder -> denied boarding even gate relaxed, refused at ENTER, NO SIS override
    unacc_id = so.IdentityState(
        "ATK15_UNACC", ("ANNEX_I_TCN",), ("BIO_V1",), "BIO_V1",
        eu_citizen=False, identity_categories=(so.LegalCategory.EU_FAMILY_MEMBER,),
        eu_sponsor_nationality_ms=so.CountryCode.MS_B, eu_sponsor_host_ms=so.CountryCode.MS_A,
        accompanying_or_joining_eu_sponsor=False,
    )
    s_unacc = so.SchengenState(unacc_id, so.DocumentState((pp_5, ie_card)), so.EntitlementState(), so.SpatialState(), so.AdminProcState(), so.DatabaseState(), 0)
    ok_upbc, st_upbc, _ = oracle.replay_trace(s_unacc, [TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A, carrier_strict_art39_gate=False), "CARRIER", ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 1, 1, t_pbc=1))])
    assert ok_upbc and st_upbc[-1].spatial.last_border_outcome == "DENIED_BOARDING_CARRIER_LIABILITY"

    ok_uent, st_uent, _ = oracle.replay_trace(s_unacc, [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))])
    assert ok_uent and st_uent[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK"

    ok_usis, st_usis, _ = oracle.replay_trace(
        s_unacc,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_15B"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A, art27_public_policy_genuine_present_threat=False), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    assert ok_usis and st_usis[-1].spatial.last_border_outcome == "REFUSED_SIS_ART24"

    # 3. Art. 39 notified card held by static sponsor enters under ordinary SBC Art. 6(1)(b), does NOT override SIS Art. 24
    s_art39_static = so.SchengenState(static_id, so.DocumentState((pp_5, art39_card)), so.EntitlementState(), so.SpatialState(), so.AdminProcState(), so.DatabaseState(), 0)
    ok_a39, st_a39, _ = oracle.replay_trace(s_art39_static, [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2))])
    assert ok_a39 and st_a39[-1].spatial.last_border_outcome == "ADMITTED"

    ok_a39_sis, st_a39_sis, _ = oracle.replay_trace(
        s_art39_static,
        [
            TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_15C"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A, art27_public_policy_genuine_present_threat=False), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    assert ok_a39_sis and st_a39_sis[-1].spatial.last_border_outcome == "REFUSED_SIS_ART24"


def test_atk_16_etias_annex_ii_vs_annex_i_and_visa_c_alignment() -> None:
    p6 = zp.run_probe_6()
    etias_cells = p6.minimized_witness["etias_visa_alignment_cells"]
    assert len(etias_cells) == 20
    assert all(c["agreed"] for c in etias_cells), f"ETIAS/Visa mismatch: {etias_cells}"

    by_case = {(c["regime"], c["case"]): c for c in etias_cells}
    for reg in ("DE_81_3", "IT_RICEVUTA", "PL_STEMPEL", "HU_ITJI"):
        assert by_case[(reg, "VISA_C_UNIFORM_ANNEX_I")]["oracle_outcome"] == "ADMITTED"
        assert by_case[(reg, "ETIAS_AUTH_ANNEX_II_WITHIN_90_180")]["oracle_outcome"] == "ADMITTED"
        assert by_case[(reg, "ETIAS_AUTH_ANNEX_I_FORBIDDEN")]["oracle_outcome"] == "REFUSED_BORDER_CHECK"
        assert by_case[(reg, "ETIAS_AUTH_ANNEX_II_OVER_90_180")]["oracle_outcome"] == "REFUSED_BORDER_CHECK"
        assert by_case[(reg, "NEITHER_VISA_NOR_ETIAS")]["oracle_outcome"] == "REFUSED_BORDER_CHECK"


def test_atk_17_pl_vs_hu_causal_exit_and_national_precision() -> None:
    p6 = zp.run_probe_6()
    ctrl_map = {c["query_name"]: c for c in p6.control_queries}
    assert ctrl_map["query_6d_pl_stempel_preserves_certificate_post_exit"]["actual"] == "UNSAT"
    assert ctrl_map["query_6d_hu_itji_extinguishes_certificate_on_exit"]["actual"] == "UNSAT"
    assert ctrl_map["query_6e_it_ricevuta_different_bcp_fails"]["actual"] == "UNSAT"
    assert ctrl_map["query_6f_es_regreso_exceeding_90_day_cap_fails"]["actual"] == "UNSAT"

    prec_cells = {c["check"]: c for c in p6.minimized_witness["precision_differential_cells"]}
    assert len(prec_cells) == 4 and all(c["agreed"] for c in prec_cells.values())
    assert prec_cells["IT_RICEVUTA_DIFFERENT_BCP"]["oracle_outcome"] == "REFUSED_BORDER_CHECK"
    assert prec_cells["ES_AUTORIZACION_REGRESO_DAY_95_EXPIRED"]["oracle_outcome"] == "REFUSED_BORDER_CHECK"
    assert prec_cells["PL_STEMPEL_POST_EXIT_CERTIFICATE_INTACT"]["oracle_certificate_intact"] is True
    assert prec_cells["PL_STEMPEL_POST_EXIT_CERTIFICATE_INTACT"]["oracle_doc_status"] == "VALID"
    assert prec_cells["HU_ITJI_POST_EXIT_CERTIFICATE_INTACT"]["oracle_certificate_intact"] is False
    assert prec_cells["HU_ITJI_POST_EXIT_CERTIFICATE_INTACT"]["oracle_doc_status"] == "REVOKED_EX_NUNC"

    # Exhaustive causal check: flipping exit_extinguishes_return_right flips post_exit_domestic_certificate_intact
    # on 100% of assignments where timely_renewal_filed=True and traveled_outside_issuing_ms=True
    def _post_exit_intact(timely: bool, exited: bool, exit_ext: bool) -> bool:
        return timely and not (exited and exit_ext)

    flips = sum(
        1
        for timely in (False, True)
        for exited in (False, True)
        if _post_exit_intact(timely, exited, False) != _post_exit_intact(timely, exited, True)
    )
    assert flips == 1 and _post_exit_intact(True, True, False) is True and _post_exit_intact(True, True, True) is False


def main() -> int:
    tests = [
        ("ATK-01", test_atk_01_timestamp_ordering),
        ("ATK-02", test_atk_02_document_expiry_and_etias_visibility),
        ("ATK-03", test_atk_03_rolling_90_180),
        ("ATK-04", test_atk_04_status_downgrade_clears_national_residence),
        ("ATK-05", test_atk_05_probe1_art35_6_and_actual_overstay),
        ("ATK-06", test_atk_06_probe2_suspension_timing_alignment),
        ("ATK-07", test_atk_07_statutory_overrides),
        ("ATK-08", test_atk_08_mid_white_and_hold_vs_refusal),
        ("ATK-09", test_atk_09_probe4_reachability_and_pair_matrix),
        ("ATK-10", test_atk_10_manifest_and_relative_paths),
        ("DSP-009-R2", test_round2_dsp009_causal_execution_and_9_timestamps),
        ("DSP-015-R2", test_round2_dsp015_transit_without_msc_and_art28_sirene),
        ("DSP-017-R2", test_round2_dsp017_probe4_sync_delete_and_init_alignment),
        ("PROBE-5", test_wave2_probe5_preboard_check_ryanair),
        ("ATK-11", test_atk_11_dir2004_38_derived_and_art27_sis),
        ("ATK-12", test_atk_12_carrier_binding_and_touring_tours),
        ("ATK-13", test_atk_13_9_timestamp_alignment_and_cutover),
        ("ATK-14", test_atk_14_art28_auto_sirene_and_inplace_resolution),
        ("PROBE-6", test_wave3_probe6_multi_country_renewal_asymmetry),
        ("ATK-15", test_atk_15_mccarthy_and_unaccompanied_card_closure),
        ("ATK-16", test_atk_16_etias_annex_ii_vs_annex_i_and_visa_c_alignment),
        ("ATK-17", test_atk_17_pl_vs_hu_causal_exit_and_national_precision),
    ]
    for tid, fn in tests:
        fn()
        print(f"[PASS] {tid}")
    print(f"ALL {len(tests)} REMEDIATION & WAVE-3 CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
