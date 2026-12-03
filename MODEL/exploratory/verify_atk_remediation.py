#!/usr/bin/env python3
"""
Verification suite for Agent 04 Exploratory Track Remediation (ATK-01..ATK-10).

Tests all 10 findings raised in Stage 2 Adversarial Review directly against
`core_kernel.py`, `schengen_oracle.py`, `z3_exploratory_probes.py`, and
`run_exploratory.py`. Exits 0 iff every check passes.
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


def _ts(eff: int, dec: int, srv: int, dbe: int, dbv: int, exe: int) -> EventTimestamps:
    return EventTimestamps(
        t_legal_effect=eff,
        t_decision=dec,
        t_service=srv,
        t_db_entry=dbe,
        t_db_visible=dbv,
        t_execution=exe,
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
        TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_24_1"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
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

    alert_step = TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_24_1"), "N_SIS", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1))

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
    assert agg["probe_count"] == 5
    assert agg["primary_sat"] == 5, f"Expected primary_sat=5 (no Optimize double-counting), got {agg['primary_sat']}"
    assert agg["optimize_passes"] == 5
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
    ]
    for tid, fn in tests:
        fn()
        print(f"[PASS] {tid}")
    print(f"ALL {len(tests)} REMEDIATION & WAVE-2 CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
