#!/usr/bin/env python3
"""
Stage 2 Adversarial Red-Team Round-4 Independent Verification Harness (`round4_harness.py`).

Independently audits Agent 04 Wave-3 code (commit c068e78) in MODEL/exploratory/:
  1. Re-verifies all 4 open disputes: DSP-015/DSP-022 (ATK-14), DSP-019 (ATK-11),
     DSP-020 (ATK-12), DSP-021 (ATK-13).
  2. Runs a full non-regression sweep on all 9 previously closed disputes (DSP-009..014, 016..018)
     and verifies run_exploratory.py manifest integrity & zero HYPOTHETICAL leakage.
  3. Adversarially attacks PROBE_5 and NEW PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY
     (12-cell Z3-vs-Oracle matrix, pairing/visa/ETIAS/exit_extinguishes attacks,
     causality analysis of exit_extinguishes_return_right, and Annex 22 / national cross-check).

WRITE BOUNDARY: Writes nothing outside round4_reverification/ (uses scratch only if passed).
"""

from __future__ import annotations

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
if str(EXPLORATORY_DIR) not in sys.path:
    sys.path.insert(0, str(EXPLORATORY_DIR))

from core_kernel import (  # noqa: E402
    EXPLORATORY_DISCLAIMER,
    EXPLORATORY_RULE_STATUS,
    ActProvenance,
    EventTimestamps,
    TransitionStep,
)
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


def _passport(
    doc_id: str = "PP_1",
    valid_from: int = 0,
    valid_until: int = 3650,
    bio: str = "BIO_V1",
    scope: tuple[so.CountryCode, ...] = (so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C),
) -> so.DocumentRecord:
    return so.DocumentRecord(
        doc_id=doc_id,
        doc_type=so.DocType.PASSPORT,
        issuing_state=so.CountryCode.THIRD_COUNTRY,
        linked_passport_id=None,
        territorial_scope=scope,
        valid_from=valid_from,
        valid_until=valid_until,
        sbc_art39_notified=False,
        legal_status=so.DocLegalStatus.VALID,
        physical_possession=True,
        bio_profile=bio,
        timestamps=_base_ts(0),
    )


# ---------------------------------------------------------------------------
# 1. RE-VERIFICATION OF OPEN DISPUTES (DSP-015/022, DSP-019, DSP-020, DSP-021)
# ---------------------------------------------------------------------------


def audit_dsp015_dsp022_art28() -> Dict[str, Any]:
    """Attack Reg 2018/1861 Art. 28 SIRENE prior consultation & same-ID resolution."""
    oracle = so.SchengenOracle()

    def _run_permit_test(permit_type: so.DocType) -> Dict[str, Any]:
        init = so.SchengenState(
            identity=so.IdentityState("P_ART28", ("TCN",), ("BIO_V1",), "BIO_V1"),
            documents=so.DocumentState(
                documents=(
                    _passport("PP_28"),
                    so.DocumentRecord(
                        doc_id=f"DOC_{permit_type.name}",
                        doc_type=permit_type,
                        issuing_state=so.CountryCode.MS_A,
                        linked_passport_id="PP_28",
                        territorial_scope=(so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C),
                        valid_from=0,
                        valid_until=365,
                        sbc_art39_notified=True,
                        legal_status=so.DocLegalStatus.VALID,
                        physical_possession=True,
                        bio_profile="BIO_V1",
                        timestamps=_base_ts(0),
                    ),
                )
            ),
            entitlements=so.EntitlementState(
                by_country=(
                    so.CountryEntitlement(
                        so.CountryCode.MS_C,
                        so.EntryRight.PERMITTED,
                        (so.StayBasis.SHORT_STAY_90_180,),
                        ees_exempt=True,
                        etias_exempt=True,
                    ),
                )
            ),
            spatial=so.SpatialState(),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(),
            clock=0,
        )

        # Attack: omit art28_prior_consultation_required (default False)
        step_bypass = TransitionStep(
            0,
            so.SchengenAction(
                so.ActionType.ALERT,
                country=so.CountryCode.MS_B,
                target_id="SIS_ART28",
                art28_prior_consultation_required=False,
                consultation_resolved=False,
            ),
            "N_SIS_MS_B",
            ActProvenance.LAWFUL_STATUTORY_ACT,
            _base_ts(5),
        )
        ok1, st1, _ = oracle.replay_trace(init, [step_bypass])
        s1 = st1[-1]

        # Attempt ordinary entry at MS_C while consultation is PENDING
        ok_enter_pending, st_ep, _ = oracle.replay_trace(
            s1,
            [
                TransitionStep(
                    1,
                    so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C),
                    "BORDER_MS_C",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _base_ts(6),
                )
            ],
        )

        # Resolve consultation using SAME target_id="SIS_ART28", then APPEAL -> SUSPEND -> WITHDRAW_ALERT -> SYNC -> ENTER
        steps_resolve_lifecycle = [
            TransitionStep(
                1,
                so.SchengenAction(
                    so.ActionType.ALERT,
                    country=so.CountryCode.MS_B,
                    target_id="SIS_ART28",
                    art28_prior_consultation_required=False,
                    consultation_resolved=True,
                ),
                "N_SIS_MS_B",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(10),
            ),
            TransitionStep(
                2,
                so.SchengenAction(so.ActionType.APPEAL, country=so.CountryCode.MS_B, target_id="DEC_SIS_ART28"),
                "TRAVELER",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(12),
            ),
            TransitionStep(
                3,
                so.SchengenAction(so.ActionType.SUSPEND, country=so.CountryCode.MS_B, target_id="DEC_SIS_ART28"),
                "COURT_MS_B",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(15),
            ),
            TransitionStep(
                4,
                so.SchengenAction(so.ActionType.WITHDRAW_ALERT, country=so.CountryCode.MS_B, target_id="SIS_ART28"),
                "N_SIS_MS_B",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(15, 15, 15, 16, 20, 16),
            ),
            TransitionStep(
                5,
                so.SchengenAction(so.ActionType.SYNCHRONIZE, country=so.CountryCode.MS_C),
                "EU_LISA_SIS",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(20),
            ),
            TransitionStep(
                6,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C),
                "BORDER_MS_C",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(21),
            ),
        ]
        ok_life, st_life, rep_life = oracle.replay_trace(s1, steps_resolve_lifecycle)
        s_resolved = st_life[1]
        s_final = st_life[-1]

        return {
            "bypass_blocked": (
                ok1
                and len(s1.databases.sis_border_alerts) == 1
                and s1.databases.sis_border_alerts[0].active is False
                and s1.databases.sis_border_alerts[0].pending_art28_consultation is True
                and s1.admin_proc.active_decisions[0].active is False
                and len(s1.admin_proc.sirene_consultations) == 1
                and s1.admin_proc.sirene_consultations[0].status == "PENDING"
                and s1.admin_proc.sirene_consultations[0].blocking_activation is True
                and so._has_visible_active_sis_alert(s1) is False
            ),
            "pending_entry_not_refused": ok_enter_pending and st_ep[-1].spatial.last_border_outcome == "ADMITTED",
            "same_id_zero_duplicates": (
                len(s_resolved.databases.sis_border_alerts) == 1
                and len(s_resolved.admin_proc.active_decisions) == 1
                and len(s_resolved.admin_proc.sirene_consultations) == 1
                and s_resolved.databases.sis_border_alerts[0].active is True
                and s_resolved.admin_proc.active_decisions[0].active is True
                and s_resolved.admin_proc.sirene_consultations[0].status == "RESOLVED_ALLOW_ALERT"
            ),
            "lifecycle_appeal_suspend_withdraw_enter_ok": (
                ok_life
                and rep_life["p1_precondition_soundness"]
                and s_final.databases.sis_border_alerts[0].active is False
                and s_final.spatial.last_border_outcome == "ADMITTED"
            ),
        }

    res_permit = _run_permit_test(so.DocType.RESIDENCE_PERMIT_1030)
    visa_d = _run_permit_test(so.DocType.VISA_D_LONG_STAY)

    # Probe 2 5-point sweep & Art. 6(5)(a) transit without CountryEntitlement(MS_C)
    p2 = zp.run_probe_2()
    transit_init = so.SchengenState(
        identity=p2.initial_state.identity,
        documents=p2.initial_state.documents,
        entitlements=so.EntitlementState(
            by_country=(p2.initial_state.entitlements.get(so.CountryCode.MS_A),)  # NO MS_C!
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=p2.initial_state.databases,
        clock=0,
    )
    ok_tr, st_tr, _ = oracle.replay_trace(
        transit_init,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_TR", consultation_resolved=True),
                "N_SIS_MS_B",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(1),
            ),
            TransitionStep(
                1,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C, transit_to_issuing_ms=True),
                "BORDER_MS_C",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(5),
            ),
        ],
    )
    nat_alert_init = so.SchengenState(
        identity=transit_init.identity,
        documents=transit_init.documents,
        entitlements=transit_init.entitlements,
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(national_alert_countries=(so.CountryCode.MS_C,)),
        clock=0,
    )
    ok_na, st_na, _ = oracle.replay_trace(
        nat_alert_init,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_C, transit_to_issuing_ms=True),
                "BORDER_MS_C",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(5),
            )
        ],
    )

    # Minor edge case check: manual art28_prior_consultation_required=True without other_ms_permits in documents
    empty_doc_state = so.SchengenState(
        identity=so.IdentityState("P_NO_DOC", ("TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(documents=(_passport("PP_ND"),)),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    _, st_manual, _ = oracle.replay_trace(
        empty_doc_state,
        [
            TransitionStep(
                0,
                so.SchengenAction(
                    so.ActionType.ALERT,
                    country=so.CountryCode.MS_B,
                    target_id="SIS_MAN",
                    art28_prior_consultation_required=True,
                    consultation_resolved=False,
                ),
                "N_SIS_MS_B",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(5),
            )
        ],
    )

    return {
        "residence_permit_1030": res_permit,
        "visa_d_long_stay": visa_d,
        "unseeded_ms_c_art6_5a_transit_admitted": ok_tr and st_tr[-1].spatial.last_border_outcome == "ADMITTED_TRANSIT_SBC_ART6_5_A",
        "national_alert_blocks_transit": ok_na and st_na[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK",
        "manual_flag_without_doc_logs_sirene_record": len(st_manual[-1].admin_proc.sirene_consultations),
        "core_remediated": all(res_permit.values()) and all(visa_d.values()),
    }


def audit_dsp019_dir_2004_38() -> Dict[str, Any]:
    """Attack Dir 2004/38 derived entitlement & Art. 27 / Commission v Spain C-503/03."""
    oracle = so.SchengenOracle()

    def _make_state(
        nat_ms: so.CountryCode,
        host_ms: so.CountryCode,
        accompanying: bool,
        card_valid_until: int = 365,
        family_link_proven: bool = False,
        issuing_ms: so.CountryCode = so.CountryCode.IE,
        art39: bool = False,
    ) -> so.SchengenState:
        return so.SchengenState(
            identity=so.IdentityState(
                person_id="P_2004_38",
                nationalities=("ANNEX_I_TCN",),
                biographical_variants=("BIO_V1",),
                active_bio_profile="BIO_V1",
                eu_citizen=False,
                identity_categories=(so.LegalCategory.EU_FAMILY_MEMBER,),
                eu_sponsor_nationality_ms=nat_ms,
                eu_sponsor_host_ms=host_ms,
                accompanying_or_joining_eu_sponsor=accompanying,
                family_link_proven=family_link_proven,
            ),
            documents=so.DocumentState(
                documents=(
                    _passport("PP_19"),
                    so.DocumentRecord(
                        doc_id="EFC_19",
                        doc_type=so.DocType.EU_FAMILY_CARD_10_20,
                        issuing_state=issuing_ms,
                        linked_passport_id="PP_19",
                        territorial_scope=(so.CountryCode.MS_A, so.CountryCode.MS_B, issuing_ms),
                        valid_from=0,
                        valid_until=card_valid_until,
                        sbc_art39_notified=art39,
                        legal_status=so.DocLegalStatus.VALID,
                        physical_possession=True,
                        bio_profile="BIO_V1",
                        timestamps=_base_ts(0),
                    ),
                )
            ),
            entitlements=so.EntitlementState(),  # NEVER pre-seeded!
            spatial=so.SpatialState(),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(),
            clock=0,
        )

    # 1. Genuine mobile EU sponsor (MS_B in MS_A) + accompanying + routine SIS alert vs Art. 27 threat
    genuine = _make_state(so.CountryCode.MS_B, so.CountryCode.MS_A, True)
    ok_pbc, st_pbc, _ = oracle.replay_trace(
        genuine,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, country=so.CountryCode.MS_A, carrier_strict_art39_gate=True),
                "AIRLINE",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(5, 5, 5, 5, 5, 5, t_pbc=5),
            )
        ],
    )
    ok_sis_admit, st_sis_admit, _ = oracle.replay_trace(
        genuine,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_19A"),
                "N_SIS_MS_B",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(2),
            ),
            TransitionStep(
                1,
                so.SchengenAction(
                    so.ActionType.ENTER,
                    country=so.CountryCode.MS_A,
                    art27_public_policy_genuine_present_threat=False,
                ),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(5),
            ),
        ],
    )
    ok_sis_refuse, st_sis_refuse, _ = oracle.replay_trace(
        genuine,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_19B"),
                "N_SIS_MS_B",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(2),
            ),
            TransitionStep(
                1,
                so.SchengenAction(
                    so.ActionType.ENTER,
                    country=so.CountryCode.MS_A,
                    art27_public_policy_genuine_present_threat=True,
                ),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(5),
            ),
        ],
    )

    # 2. ATK-15 ATTACK A: Static EU sponsor (McCarthy C-434/09: MS_A == MS_A) with IE non-Art39 card
    static_st = _make_state(so.CountryCode.MS_A, so.CountryCode.MS_A, True)
    ok_static_pbc, st_static_pbc, _ = oracle.replay_trace(
        static_st,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, country=so.CountryCode.MS_A, carrier_strict_art39_gate=False),
                "AIRLINE",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(5, 5, 5, 5, 5, 5, t_pbc=5),
            )
        ],
    )
    ok_static_enter, st_static_enter, _ = oracle.replay_trace(
        static_st,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(5),
            )
        ],
    )
    ok_static_sis, st_static_sis, _ = oracle.replay_trace(
        static_st,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_STAT"),
                "N_SIS_MS_B",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(2),
            ),
            TransitionStep(
                1,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(5),
            ),
        ],
    )

    # 3. ATK-15 ATTACK B: Unaccompanied Art. 10/20 cardholder (accompanying=False) with IE non-Art39 card
    unacc_st = _make_state(so.CountryCode.MS_B, so.CountryCode.MS_A, False)
    ok_unacc_enter, st_unacc_enter, _ = oracle.replay_trace(
        unacc_st,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(5),
            )
        ],
    )
    ok_unacc_sis, st_unacc_sis, _ = oracle.replay_trace(
        unacc_st,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ALERT, country=so.CountryCode.MS_B, target_id="SIS_UNACC"),
                "N_SIS_MS_B",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(2),
            ),
            TransitionStep(
                1,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(5),
            ),
        ],
    )

    # 4. Expired card (valid_until=3 at clock=10, family_link_proven=False)
    expired_st = _make_state(so.CountryCode.MS_B, so.CountryCode.MS_A, True, card_valid_until=3, family_link_proven=False)
    ok_exp_pbc, st_exp_pbc, _ = oracle.replay_trace(
        expired_st,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, country=so.CountryCode.MS_A, carrier_strict_art39_gate=False),
                "AIRLINE",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(10, 10, 10, 10, 10, 10, t_pbc=10),
            )
        ],
    )
    ok_exp_enter, st_exp_enter, _ = oracle.replay_trace(
        expired_st,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(10),
            )
        ],
    )

    # 5. Z3 Probe 5 check: static sponsor with carrier_strict_art39_gate=False clears boarding despite substantive_eu_right=False
    s_z3 = z3.Solver()
    has_valid_passport = z3.Bool("has_valid_passport")
    is_eu_citizen = z3.Bool("is_eu_citizen")
    eu_sponsor_nat = z3.Int("eu_sponsor_nationality_ms")
    host_ms = z3.Int("host_ms")
    accompanying = z3.Bool("accompanying_or_joining")
    family_link_proven = z3.Bool("family_link_proven")
    card_bound = z3.Bool("card_legally_valid_and_bound")
    sbc_art39 = z3.Bool("sbc_art39_notified")
    carrier_strict = z3.Bool("carrier_strict_art39_gate")
    has_etias_visa = z3.Bool("has_valid_etias_or_visa")
    dir_2004_38_derived = z3.And(
        has_valid_passport,
        host_ms != eu_sponsor_nat,
        accompanying,
        z3.Or(card_bound, family_link_proven),
    )
    carrier_clears = z3.And(
        has_valid_passport,
        z3.Or(
            is_eu_citizen,
            has_etias_visa,
            z3.And(card_bound, z3.Or(sbc_art39, z3.Not(carrier_strict))),
            z3.And(dir_2004_38_derived, z3.Not(carrier_strict)),
        ),
    )
    s_z3.add(
        has_valid_passport == True,
        is_eu_citizen == False,
        host_ms == eu_sponsor_nat,
        card_bound == True,
        sbc_art39 == False,
        has_etias_visa == False,
        carrier_strict == False,
        dir_2004_38_derived == False,
        carrier_clears == True,
    )
    z3_static_clears_sat = str(s_z3.check()).upper() == "SAT"

    return {
        "genuine_derives_overridden": st_pbc[-1].entitlements.get(so.CountryCode.MS_A).entry_right == so.EntryRight.OVERRIDDEN_EU_FREE_MOVEMENT,
        "genuine_denied_strict_art39": ok_pbc and st_pbc[-1].spatial.last_border_outcome == "DENIED_BOARDING_CARRIER_LIABILITY",
        "genuine_routine_sis_c503_03_admitted": ok_sis_admit and st_sis_admit[-1].spatial.last_border_outcome == "ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE",
        "genuine_art27_threat_refused": ok_sis_refuse and st_sis_refuse[-1].spatial.last_border_outcome == "REFUSED_DIR_2004_38_ART27_PUBLIC_POLICY",
        "expired_card_denied_and_no_entitlement": (
            ok_exp_pbc
            and st_exp_pbc[-1].spatial.last_border_outcome == "DENIED_BOARDING_CARRIER_LIABILITY"
            and st_exp_pbc[-1].entitlements.get(so.CountryCode.MS_A) is None
            and ok_exp_enter
            and st_exp_enter[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK"
        ),
        "atk15_static_mccarthy_pbc_entitlement_none": st_static_pbc[-1].entitlements.get(so.CountryCode.MS_A) is None,
        "atk15_static_mccarthy_pbc_unblocked_clears_boarding": ok_static_pbc and st_static_pbc[-1].spatial.last_border_outcome == "CLEARED_BOARDING",
        "atk15_static_mccarthy_enter_admitted_without_visa": ok_static_enter and st_static_enter[-1].spatial.last_border_outcome == "ADMITTED",
        "atk15_static_mccarthy_enter_overrides_sis_art24": ok_static_sis and st_static_sis[-1].spatial.last_border_outcome == "ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE",
        "atk15_unaccompanied_enter_admitted_without_visa": ok_unacc_enter and st_unacc_enter[-1].spatial.last_border_outcome == "ADMITTED",
        "atk15_unaccompanied_enter_overrides_sis_art24": ok_unacc_sis and st_unacc_sis[-1].spatial.last_border_outcome == "ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE",
        "atk15_z3_static_sponsor_clears_boarding_sat": z3_static_clears_sat,
    }


def audit_dsp020_carrier_and_touring_tours() -> Dict[str, Any]:
    """Attack _step_pre_board_check binding checks, sbc_art39_notified freedom, and Touring Tours."""
    oracle = so.SchengenOracle()

    def _test_card_attack(
        linked_pp: str = "PP_20",
        card_bio: str = "BIO_V1",
        scope: tuple[so.CountryCode, ...] = (so.CountryCode.MS_A,),
        valid_until: int = 365,
    ) -> str:
        st = so.SchengenState(
            identity=so.IdentityState(
                "P_20",
                ("TCN",),
                ("BIO_V1", "BIO_V2"),
                "BIO_V1",
                eu_sponsor_nationality_ms=so.CountryCode.MS_B,
                eu_sponsor_host_ms=so.CountryCode.MS_A,
                accompanying_or_joining_eu_sponsor=True,
            ),
            documents=so.DocumentState(
                documents=(
                    _passport("PP_20", bio="BIO_V1"),
                    so.DocumentRecord(
                        doc_id="EFC_20",
                        doc_type=so.DocType.EU_FAMILY_CARD_10_20,
                        issuing_state=so.CountryCode.MS_A,
                        linked_passport_id=linked_pp,
                        territorial_scope=scope,
                        valid_from=0,
                        valid_until=valid_until,
                        sbc_art39_notified=True,
                        legal_status=so.DocLegalStatus.VALID,
                        physical_possession=True,
                        bio_profile=card_bio,
                        timestamps=_base_ts(0),
                    ),
                )
            ),
            entitlements=so.EntitlementState(),
            spatial=so.SpatialState(),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(),
            clock=0,
        )
        ok, states, _ = oracle.replay_trace(
            st,
            [
                TransitionStep(
                    0,
                    so.SchengenAction(
                        so.ActionType.PRE_BOARD_CHECK,
                        country=so.CountryCode.MS_A,
                        carrier_strict_art39_gate=True,
                    ),
                    "AIRLINE",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(10, 10, 10, 10, 10, 10, t_pbc=10),
                )
            ],
        )
        assert ok
        return states[-1].spatial.last_border_outcome

    # Touring Tours across 3 internal modes (without and with Art. 25 controls)
    tt_base = so.SchengenState(
        identity=so.IdentityState("P_TT", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1", eu_citizen=True),
        documents=so.DocumentState(documents=(_passport("PP_TT"),)),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    tt_modes: Dict[str, Dict[str, bool]] = {}
    for mode in ("INTERNAL_SCHENGEN_COACH", "INTERNAL_SCHENGEN_AIR", "INTERNAL_SCHENGEN_FERRY"):
        ok_no25, _, _ = oracle.replay_trace(
            tt_base,
            [
                TransitionStep(
                    0,
                    so.SchengenAction(
                        so.ActionType.PRE_BOARD_CHECK,
                        country=so.CountryCode.MS_A,
                        route_kind=mode,
                        reintroduced_sbc_art25_controls=False,
                    ),
                    "CARRIER",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(5, 5, 5, 5, 5, 5, t_pbc=5),
                )
            ],
        )
        ok_with25, st_with25, _ = oracle.replay_trace(
            tt_base,
            [
                TransitionStep(
                    0,
                    so.SchengenAction(
                        so.ActionType.PRE_BOARD_CHECK,
                        country=so.CountryCode.MS_A,
                        route_kind=mode,
                        reintroduced_sbc_art25_controls=True,
                    ),
                    "CARRIER",
                    ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(5, 5, 5, 5, 5, 5, t_pbc=5),
                )
            ],
        )
        tt_modes[mode] = {
            "without_art25_rejected": not ok_no25,
            "with_art25_accepted": ok_with25 and st_with25[-1].spatial.last_border_outcome == "CLEARED_BOARDING",
        }

    # Probe 5 Z3 checks
    p5 = zp.run_probe_5()
    ctrl_map = {c["query_name"]: c["actual"] for c in p5.control_queries}

    return {
        "valid_bound_card": _test_card_attack(),
        "mismatched_linked_passport": _test_card_attack(linked_pp="PP_OLD"),
        "mismatched_bio_profile": _test_card_attack(card_bio="BIO_V2"),
        "invalid_territorial_scope": _test_card_attack(scope=(so.CountryCode.MS_B,)),
        "expired_card": _test_card_attack(valid_until=5),
        "touring_tours_oracle_modes": tt_modes,
        "probe5_z3_primary": p5.primary_query_result,
        "probe5_z3_controls": ctrl_map,
        "all_card_binding_attacks_denied": all(
            _test_card_attack(**kw) == "DENIED_BOARDING_CARRIER_LIABILITY"
            for kw in (
                {"linked_pp": "PP_OLD"},
                {"card_bio": "BIO_V2"},
                {"scope": (so.CountryCode.MS_B,)},
                {"valid_until": 5},
            )
        ),
        "touring_tours_all_3_modes_ok": all(
            v["without_art25_rejected"] and v["with_art25_accepted"] for v in tt_modes.values()
        ),
        "probe5_non_tautological_and_art39_free": (
            ctrl_map.get("unnotified_ms_a_card_still_denied_under_strict_art39_gate") == "SAT"
            and ctrl_map.get("internal_schengen_coach_barred_by_touring_tours") == "UNSAT"
            and ctrl_map.get("internal_schengen_air_and_ferry_barred_by_touring_tours") == "UNSAT"
            and ctrl_map.get("touring_tours_control_non_tautological_without_statutory_ban") == "SAT"
        ),
    }


def audit_dsp021_timestamps_and_cutover() -> Dict[str, Any]:
    """Attack 9-timestamp ordering, PRE_BOARD_CHECK clock split, APPLY t_application, and t_cutover."""
    oracle = so.SchengenOracle()

    # 1. PRE_BOARD_CHECK divergent t_pre_boarding_check vs t_execution
    st_pbc_exp = so.SchengenState(
        identity=so.IdentityState("P_21A", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1", eu_citizen=True),
        documents=so.DocumentState(documents=(_passport("PP_21A", valid_from=0, valid_until=5),)),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_valid_at_tpbc, st_tpbc, _ = oracle.replay_trace(
        st_pbc_exp,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, country=so.CountryCode.MS_A),
                "AIRLINE",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(6, 6, 6, 6, 6, 6, t_pbc=4),
            )
        ],
    )
    st_pbc_fut = so.SchengenState(
        identity=st_pbc_exp.identity,
        documents=so.DocumentState(documents=(_passport("PP_21B", valid_from=5, valid_until=20),)),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_not_valid_at_tpbc, _, _ = oracle.replay_trace(
        st_pbc_fut,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, country=so.CountryCode.MS_A),
                "AIRLINE",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(6, 6, 6, 6, 6, 6, t_pbc=2),
            )
        ],
    )

    # 2. Retroactive t_pre_boarding_check < current_clock
    retro_ok, _ = _ts(50, 50, 50, 50, 50, 50, t_pbc=1).validate_lawful_timestamps(50)

    # 3. APPLY t_application > t_decision, < clock, and valid < t_decision
    st_app = so.SchengenState(
        identity=so.IdentityState("P_21C", ("TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(documents=(_passport("PP_21C"),)),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=10,
    )
    ok_app_gt_dec, _, _ = oracle.replay_trace(
        st_app,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.APPLY, country=so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030),
                "APPLICANT",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(12, 10, 10, 10, 10, 12, t_app=12),
            )
        ],
    )
    ok_app_lt_clk, _, _ = oracle.replay_trace(
        st_app,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.APPLY, country=so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030),
                "APPLICANT",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(10, 10, 10, 10, 10, 10, t_app=5),
            )
        ],
    )
    ok_app_valid, st_app_valid, _ = oracle.replay_trace(
        st_app,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.APPLY, country=so.CountryCode.MS_A, doc_type=so.DocType.RESIDENCE_PERMIT_1030),
                "APPLICANT",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(15, 15, 15, 15, 15, 15, t_app=10),
            )
        ],
    )

    # 4. t_cutover (Reg (EU) 2025/1534): pre-cutover manual stamp vs post-cutover EES active
    st_cut = so.SchengenState(
        identity=so.IdentityState("P_CUT", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(documents=(_passport("PP_CUT"),)),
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
    ok_pre_cut, st_pre_cut, _ = oracle.replay_trace(
        st_cut,
        [
            TransitionStep(
                0,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(10, 10, 10, 10, 10, 10, t_cut=50),
            )
        ],
    )
    ok_post_cut, st_post_cut, _ = oracle.replay_trace(
        st_pre_cut[-1],
        [
            TransitionStep(
                1,
                so.SchengenAction(so.ActionType.EXIT, country=so.CountryCode.MS_A),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(20, 20, 20, 20, 20, 20, t_cut=50),
            ),
            TransitionStep(
                2,
                so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A),
                "BORDER_MS_A",
                ActProvenance.LAWFUL_STATUTORY_ACT,
                _ts(50, 50, 50, 50, 50, 50, t_cut=50),
            ),
        ],
    )

    return {
        "valid_at_tpbc_expired_at_texec_cleared": ok_valid_at_tpbc and st_tpbc[-1].spatial.last_border_outcome == "CLEARED_BOARDING",
        "invalid_at_tpbc_valid_at_texec_rejected": not ok_not_valid_at_tpbc,
        "retroactive_tpbc_lt_clock_rejected": not retro_ok,
        "apply_t_app_gt_t_dec_rejected": not ok_app_gt_dec,
        "apply_t_app_lt_clock_rejected": not ok_app_lt_clk,
        "apply_uses_t_application_for_filed_at": ok_app_valid and st_app_valid[-1].admin_proc.pending_applications[0].filed_at == 10,
        "pre_cutover_manual_stamp_no_ees": (
            ok_pre_cut
            and st_pre_cut[-1].spatial.last_border_outcome == "ADMITTED"
            and st_pre_cut[-1].databases.ees_operational is False
            and st_pre_cut[-1].databases.ees_file.present is False
        ),
        "post_cutover_ees_active": (
            ok_post_cut
            and st_post_cut[-1].databases.ees_operational is True
            and st_post_cut[-1].databases.ees_file.present is True
            and st_post_cut[-1].databases.ees_file.calc_days == 1
        ),
    }


# ---------------------------------------------------------------------------
# 2. NON-REGRESSION SWEEP ON ALL 9 PREVIOUSLY CLOSED DISPUTES
# ---------------------------------------------------------------------------


def non_regression_9_closed() -> Dict[str, Any]:
    oracle = so.SchengenOracle()
    out: Dict[str, bool] = {}

    # DSP-009 (ATK-01): backward-time rejected
    ts_bad = _ts(10, 100, 100, 100, 100, 10)
    out["DSP-009"] = not ts_bad.validate_lawful_timestamps(0)[0]

    # DSP-010 (ATK-02): expired & pre-visibility ETIAS rejected/refused
    st10 = so.SchengenState(
        identity=so.IdentityState("P10", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(documents=(_passport("PP_10", valid_from=0, valid_until=365),)),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=False),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(etias_record=so.ETIASRecord("ET10", "PP_10", so.DocLegalStatus.VALID, "BIO_V1", 130)),
        clock=120,
    )
    ok10_pre, st10_pre, _ = oracle.replay_trace(
        st10,
        [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(120))],
    )
    ok10_vis, st10_vis, _ = oracle.replay_trace(
        st10,
        [TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, country=so.CountryCode.MS_A), "B", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(130))],
    )
    out["DSP-010"] = (
        ok10_pre
        and st10_pre[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK"
        and ok10_vis
        and st10_vis[-1].spatial.last_border_outcome == "ADMITTED"
    )

    # DSP-011 (ATK-03): rolling 180-day multi-entry
    out["DSP-011"] = (
        so.compute_rolling_180_days(((0, 59), (65, 100)), 100) == 96
        and so.compute_rolling_180_days(((0, 59), (59, 89)), 89) == 90
        and so.compute_rolling_180_days(((0, 59), (200, 235)), 235) == 40
    )

    # DSP-012 (ATK-04): status downgrade clears NATIONAL_RESIDENCE
    st12 = so.SchengenState(
        identity=so.IdentityState("P12", ("TCN",), ("BIO_V1",), "BIO_V1", identity_categories=(so.LegalCategory.TCN_RESIDENT,)),
        documents=so.DocumentState(documents=(_passport("PP_12"),)),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.NATIONAL_RESIDENCE,), intra_schengen_move=True, ees_exempt=True, etias_exempt=True),
            )
        ),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok12, st12_res, _ = oracle.replay_trace(
        st12,
        [TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, country=so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_SHORT_STAY), "S", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10))],
    )
    ent12 = st12_res[-1].entitlements.get(so.CountryCode.MS_A)
    out["DSP-012"] = ok12 and ent12 is not None and so.StayBasis.NATIONAL_RESIDENCE not in ent12.stay_basis and not ent12.ees_exempt

    # DSP-013 (ATK-05): Probe 1 <= 7d Art. 35(6) ceiling
    p1 = zp.run_probe_1()
    out["DSP-013"] = p1.primary_query_result == "SAT" and p1.minimized_witness["art35_6_erasure_lag_days"] <= 7 and all(c["passed"] for c in p1.control_queries)

    # DSP-014 (ATK-06): Probe 2 t_service alignment
    p2 = zp.run_probe_2()
    out["DSP-014"] = p2.primary_query_result == "SAT" and all(c["passed"] for c in p2.control_queries)

    # DSP-016 (ATK-08): Probe 3 derived entitlement + WHITE MID (Art. 33)
    p3 = zp.run_probe_3()
    _, st3_rep, _ = oracle.replay_trace(p3.initial_state, p3.witness_steps)
    ok3_cor, st3_cor, _ = oracle.replay_trace(
        st3_rep[-1],
        [TransitionStep(3, so.SchengenAction(so.ActionType.CORRECT, country=so.CountryCode.MS_A, target_id="MID"), "CIR", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(20))],
    )
    out["DSP-016"] = (
        p3.primary_query_result == "SAT"
        and all(c["passed"] for c in p3.control_queries)
        and ok3_cor
        and all(m.color == so.MIDLinkColor.WHITE and m.verified for m in st3_cor[-1].databases.mid_links)
    )

    # DSP-017 (ATK-09): Probe 4 all 3 non-commuting pairs
    p4 = zp.run_probe_4()
    out["DSP-017"] = (
        p4.primary_query_result == "SAT"
        and all(c["passed"] for c in p4.control_queries)
        and set(p4.minimized_witness["non_commuting_pairs_discovered"]) == {
            "(Revoke, Synchronize)",
            "(Revoke, ChangeResidenceStatus)",
            "(Synchronize, Delete)",
        }
        and all(v["non_commutative_confirmed"] for v in (p4.additional_pair_verifications or []))
    )

    # DSP-018 (ATK-10): run_exploratory.py external execution + exact manifest counts
    with tempfile.TemporaryDirectory() as tmpd:
        m_path = Path(tmpd) / "m.json"
        q_path = Path(tmpd) / "q.md"
        proc = subprocess.run(
            [
                sys.executable,
                str(EXPLORATORY_DIR / "run_exploratory.py"),
                "--manifest-path",
                str(m_path),
                "--questions-path",
                str(q_path),
            ],
            cwd="/home/coder/workspace",
            capture_output=True,
            text=True,
            check=False,
        )
        m_repro = json.loads(m_path.read_text(encoding="utf-8"))
        m_orig = json.loads((REPO_ROOT / "EXPERIMENTS" / "discovery" / "exploratory_wave1_manifest.json").read_text(encoding="utf-8"))
        agg = m_repro["aggregate_counts"]
        out["DSP-018"] = (
            proc.returncode == 0
            and agg == m_orig["aggregate_counts"]
            and agg["probe_count"] == 6
            and agg["total_distinct_queries"] == 51
            and agg["total_solver_calls"] == 57
            and agg["primary_sat"] == 6
            and agg["control_sat"] == 4
            and agg["optimize_passes"] == 6
            and agg["total_sat"] == 19
            and agg["total_unsat"] == 32
            and agg["total_unknown"] == 0
            and agg["all_differential_oracle_checks_passed"] is True
        )

    return out


# ---------------------------------------------------------------------------
# 3. ADVERSARIAL ATTACK ON PROBE 6 (MULTI-COUNTRY RENEWAL ASYMMETRY)
# ---------------------------------------------------------------------------


def audit_probe6_renewal_asymmetry() -> Dict[str, Any]:
    oracle = so.SchengenOracle()
    p6 = zp.run_probe_6()
    cells = p6.additional_pair_verifications or []

    # 1. Verify all 12 cells independently + test missing expired card pairing
    regime_specs = [
        ("DE_81_4", True, False, False, True),
        ("DE_81_3", False, False, False, False),
        ("FR_RECEPISSE_RENEWAL", True, False, False, True),
        ("IT_RICEVUTA", False, True, False, True),
        ("ES_AUTORIZACION_REGRESO", False, True, False, False),
        ("PL_STEMPEL_OR_HU_ITJI", False, False, True, False),
    ]

    def _oracle_state(
        name: str,
        annex22: bool,
        direct_exc: bool,
        exit_ext: bool,
        req_pair: bool,
        paired_present: bool = True,
        extra_docs: tuple[so.DocumentRecord, ...] = (),
        extra_etias: so.ETIASRecord | None = None,
    ) -> so.SchengenState:
        return so.SchengenState(
            identity=so.IdentityState(f"P6_{name}", ("ANNEX_I_TCN",), ("BIO_V1",), "BIO_V1", identity_categories=(so.LegalCategory.TCN_RESIDENT,)),
            documents=so.DocumentState(
                documents=(
                    _passport("PP_6"),
                    so.DocumentRecord(
                        doc_id=f"PROV_{name}",
                        doc_type=so.DocType.RENEWAL_RECEIPT,
                        issuing_state=so.CountryCode.MS_A,
                        linked_passport_id="PP_6",
                        territorial_scope=(so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C) if annex22 else (so.CountryCode.MS_A,),
                        valid_from=0,
                        valid_until=180,
                        sbc_art39_notified=annex22,
                        legal_status=so.DocLegalStatus.VALID,
                        physical_possession=True,
                        bio_profile="BIO_V1",
                        timestamps=_base_ts(0),
                        direct_issuing_ms_reentry_only=direct_exc,
                        exit_extinguishes_validity=exit_ext,
                        requires_expired_card_pairing=req_pair,
                        paired_expired_card_present=paired_present,
                    ),
                )
                + extra_docs
            ),
            entitlements=so.EntitlementState(
                by_country=(
                    so.CountryEntitlement(
                        so.CountryCode.MS_A,
                        so.EntryRight.PERMITTED,
                        (so.StayBasis.PENDING_RENEWAL_DOMESTIC,),
                        intra_schengen_move=annex22,
                        ees_exempt=True,
                        etias_exempt=annex22,
                    ),
                )
            ),
            spatial=so.SpatialState(physical_country=so.CountryCode.MS_A, zone_type=so.ZoneType.INSIDE_TERRITORY),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(etias_record=extra_etias),
            clock=0,
        )

    def _trace(direct: bool) -> List[TransitionStep[so.SchengenAction]]:
        target = so.CountryCode.MS_A if direct else so.CountryCode.MS_B
        return [
            TransitionStep(0, so.SchengenAction(so.ActionType.EXIT, country=so.CountryCode.MS_A), "BORDER_MS_A", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10)),
            TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, country=target, transit_to_issuing_ms=(not direct)), f"BORDER_{target.value}", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(20)),
        ]

    # Check missing expired card pairing in Oracle across all 6 regimes (direct entry)
    unpaired_outcomes: Dict[str, str] = {}
    for name, a22, dexc, eext, rpair in regime_specs:
        st_np = _oracle_state(name, a22, dexc, eext, rpair, paired_present=False)
        _, res_np, _ = oracle.replay_trace(st_np, _trace(True))
        unpaired_outcomes[name] = res_np[-1].spatial.last_border_outcome

    # Check exit_extinguishes_validity in Oracle: can PL/HU sneak back in?
    pl_hu_direct = _oracle_state("PL_STEMPEL_OR_HU_ITJI", False, False, True, False)
    ok_pl_dir, st_pl_dir, _ = oracle.replay_trace(pl_hu_direct, _trace(True))
    ok_pl_hub, st_pl_hub, _ = oracle.replay_trace(pl_hu_direct, _trace(False))

    # ATK-16: Z3-vs-Oracle Mismatch on has_separate_visa_or_etias (ETIAS vs VISA_C_UNIFORM)
    # In Z3, has_separate_visa_or_etias=True makes reentry_ok=True for DE_81_3 / PL_STEMPEL_OR_HU_ITJI.
    # In Oracle, VISA_C_UNIFORM admits, whereas ETIAS_AUTH alone is REFUSED_BORDER_CHECK!
    etias_doc = so.DocumentRecord(
        doc_id="ETIAS_P6",
        doc_type=so.DocType.ETIAS_AUTH,
        issuing_state=so.CountryCode.MS_A,
        linked_passport_id="PP_6",
        territorial_scope=(so.CountryCode.MS_A, so.CountryCode.MS_B),
        valid_from=0,
        valid_until=1095,
        sbc_art39_notified=False,
        legal_status=so.DocLegalStatus.VALID,
        physical_possession=True,
        bio_profile="BIO_V1",
        timestamps=_base_ts(0),
    )
    etias_rec = so.ETIASRecord("ETIAS_P6", "PP_6", so.DocLegalStatus.VALID, "BIO_V1", 0)
    st_pl_etias = _oracle_state("PL_STEMPEL_OR_HU_ITJI", False, False, True, False, extra_docs=(etias_doc,), extra_etias=etias_rec)
    ok_pl_etias, res_pl_etias, _ = oracle.replay_trace(st_pl_etias, _trace(True))

    visa_c_doc = so.DocumentRecord(
        doc_id="VISAC_P6",
        doc_type=so.DocType.VISA_C_UNIFORM,
        issuing_state=so.CountryCode.MS_A,
        linked_passport_id="PP_6",
        territorial_scope=(so.CountryCode.MS_A, so.CountryCode.MS_B),
        valid_from=0,
        valid_until=90,
        sbc_art39_notified=False,
        legal_status=so.DocLegalStatus.VALID,
        physical_possession=True,
        bio_profile="BIO_V1",
        timestamps=_base_ts(0),
    )
    st_pl_visac = _oracle_state("PL_STEMPEL_OR_HU_ITJI", False, False, True, False, extra_docs=(visa_c_doc,))
    ok_pl_visac, res_pl_visac, _ = oracle.replay_trace(st_pl_visac, _trace(True))

    # ATK-17: Exhaustive truth-table causality check of exit_extinguishes_return_right in Z3 Probe 6
    # Over all 6 regimes x 2^7 boolean inputs = 768 combinations, does flipping exit_extinguishes_return_right
    # in Regime 5 (PL/HU) change external_schengen_reentry_allowed in ANY cell?
    def _eval_reentry(reg_idx: int, timely: bool, pp: bool, exp_card: bool, no_sis: bool, sep_visa: bool, direct: bool, traveled: bool, override_exit_ext: bool | None = None) -> bool:
        _, a22, dexc, eext, rpair = regime_specs[reg_idx]
        if override_exit_ext is not None:
            eext = override_exit_ext
        law_dom = timely and True
        doc_valid = (not traveled) or (not eext)
        pair_ok = (not rpair) or exp_card
        s_a22 = a22 and pair_ok and doc_valid
        d_only = direct and dexc and pair_ok and doc_valid
        return pp and no_sis and law_dom and (sep_visa or s_a22 or d_only)

    exit_ext_diffs = 0
    for timely in (False, True):
        for pp in (False, True):
            for exp_card in (False, True):
                for no_sis in (False, True):
                    for sep_visa in (False, True):
                        for direct in (False, True):
                            for traveled in (False, True):
                                orig = _eval_reentry(5, timely, pp, exp_card, no_sis, sep_visa, direct, traveled, override_exit_ext=True)
                                flipped = _eval_reentry(5, timely, pp, exp_card, no_sis, sep_visa, direct, traveled, override_exit_ext=False)
                                if orig != flipped:
                                    exit_ext_diffs += 1

    # Check if PL_STEMPEL_OR_HU_ITJI retains PENDING_RENEWAL_DOMESTIC after exit extinguishes receipt
    pl_stay_basis_after_exit = [b.value for b in st_pl_dir[1].entitlements.get(so.CountryCode.MS_A).stay_basis]
    pl_doc_status_after_exit = [d.legal_status.value for d in st_pl_dir[1].documents.documents if d.doc_type == so.DocType.RENEWAL_RECEIPT][0]

    return {
        "probe6_primary": p6.primary_query_result,
        "probe6_controls_passed": all(c["passed"] for c in p6.control_queries),
        "probe6_12_cells_agreed": len(cells) == 12 and all(c["agreed"] for c in cells),
        "probe6_12_cells_matrix": cells,
        "unpaired_expired_card_direct_entry_outcomes": unpaired_outcomes,
        "pl_hu_exit_extinguishes_cannot_sneak_in_direct": ok_pl_dir and st_pl_dir[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK",
        "pl_hu_exit_extinguishes_cannot_sneak_in_hub": ok_pl_hub and st_pl_hub[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK",
        "pl_hu_doc_status_after_exit": pl_doc_status_after_exit,
        "pl_hu_stay_basis_after_exit": pl_stay_basis_after_exit,
        "atk16_oracle_etias_alone_outcome": res_pl_etias[-1].spatial.last_border_outcome if ok_pl_etias else "FAILED",
        "atk16_oracle_visa_c_outcome": res_pl_visac[-1].spatial.last_border_outcome if ok_pl_visac else "FAILED",
        "atk17_z3_exit_extinguishes_causal_diffs_out_of_128": exit_ext_diffs,
    }


def main() -> int:
    results = {
        "dsp015_dsp022": audit_dsp015_dsp022_art28(),
        "dsp019": audit_dsp019_dir_2004_38(),
        "dsp020": audit_dsp020_carrier_and_touring_tours(),
        "dsp021": audit_dsp021_timestamps_and_cutover(),
        "non_regression_9_closed": non_regression_9_closed(),
        "probe6_audit": audit_probe6_renewal_asymmetry(),
    }
    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
