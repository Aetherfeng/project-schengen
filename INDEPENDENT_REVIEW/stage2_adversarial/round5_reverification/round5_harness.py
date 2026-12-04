#!/usr/bin/env python3
"""
Stage 2 Adversarial Red-Team Round-5 Verification Harness (Agent 05B).

Targets commit d1ac165:
  1. Re-verifies ALL 3 open Wave-4 disputes:
       - DSP-019 / DSP-023 (ATK-15, HIGH): Dir 2004/38 Art. 3(1) / McCarthy (C-434/09) /
         unaccompanied holder / Art. 39 vs non-Art. 39 card / Art. 27 SIS override
       - DSP-024 (ATK-16, MEDIUM): Probe 6 Z3 vs SchengenOracle._step_enter on
         pending_renewal_only across 7 regimes x 2 topologies x 5 visa/ETIAS cases (70 cells)
       - DSP-025 (ATK-17, LOW/MEDIUM): PL_STEMPEL vs HU_ITJI split, causal
         exit_extinguishes_return_right in Z3 & Oracle, ES 90d cap, IT same-BCP,
         DE_81_3 vs DE_81_4 expired-card pairing, and 14/14 matrix agreement
  2. Full non-regression sweep across all 13 previously closed disputes:
       DSP-009..DSP-018, DSP-020..DSP-022
  3. Core Kernel + Probes 1-4 readiness audit & external runner verification.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path
from typing import Any, Dict, List, Tuple

import z3

REPO_ROOT = Path(__file__).resolve().parents[3]
EXPLORATORY_DIR = REPO_ROOT / "MODEL" / "exploratory"
sys.path.insert(0, str(EXPLORATORY_DIR))

import core_kernel as ck  # noqa: E402
import schengen_oracle as so  # noqa: E402
import z3_exploratory_probes as zp  # noqa: E402


def _ts(
    eff: int,
    dec: int,
    srv: int,
    dbe: int,
    dbv: int,
    exe: int,
    *,
    t_app: int | None = None,
    t_pbc: int | None = None,
    t_cut: int | None = None,
) -> ck.EventTimestamps:
    return ck.EventTimestamps(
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


def _base_ts(t: int) -> ck.EventTimestamps:
    return _ts(t, t, t, t, t, t)


def _make_probe5_z3_base(
    *,
    is_eu_citizen: bool = False,
    host_ms: int = 2,
    eu_sponsor_nationality_ms: int = 3,
    accompanying_or_joining: bool = True,
    family_link_proven: bool = False,
    has_valid_passport: bool = True,
    has_eu_family_card: bool = True,
    card_linked_to_active_passport: bool = True,
    card_bio_matches_passport: bool = True,
    card_scope_covers_dest: bool = True,
    card_issuing_ms: int = 0,
    sbc_art39_notified: bool = False,
    has_valid_etias_or_visa: bool = False,
    has_sis_art24_alert: bool = False,
    art27_threat: bool = False,
    carrier_strict_art39_gate: bool = False,
    t_pbc: int = 5,
    t_exec: int = 6,
    t_from: int = 0,
    t_until: int = 365,
) -> Tuple[str, Dict[str, bool]]:
    """Independent Z3 encoding mirroring Probe 5 exact_encoded_constraints."""
    s = z3.Solver()
    s.set("timeout", 5000)

    v_from = z3.Int("t_card_valid_from")
    v_pbc = z3.Int("t_pre_boarding_check")
    v_until = z3.Int("t_card_valid_until")
    v_exec = z3.Int("t_execution")
    v_pp = z3.Bool("has_valid_passport")
    v_eu = z3.Bool("is_eu_citizen")
    v_nat = z3.Int("eu_sponsor_nationality_ms")
    v_host = z3.Int("host_ms")
    v_acc = z3.Bool("accompanying_or_joining")
    v_flp = z3.Bool("family_link_proven")
    v_card = z3.Bool("has_eu_family_card")
    v_lnk = z3.Bool("card_linked_to_active_passport")
    v_bio = z3.Bool("card_bio_matches_passport")
    v_scp = z3.Bool("card_scope_covers_dest")
    v_ims = z3.Int("card_issuing_ms")
    v_a39 = z3.Bool("sbc_art39_notified")
    v_vis = z3.Bool("has_valid_etias_or_visa")
    v_sis = z3.Bool("has_sis_art24_alert")
    v_a27 = z3.Bool("art27_public_policy_genuine_present_threat")
    v_gate = z3.Bool("carrier_strict_art39_gate")

    s.add(
        v_from == t_from,
        v_pbc == t_pbc,
        v_until == t_until,
        v_exec == t_exec,
        v_pp == has_valid_passport,
        v_eu == is_eu_citizen,
        v_nat == eu_sponsor_nationality_ms,
        v_host == host_ms,
        v_acc == accompanying_or_joining,
        v_flp == family_link_proven,
        v_card == has_eu_family_card,
        v_lnk == card_linked_to_active_passport,
        v_bio == card_bio_matches_passport,
        v_scp == card_scope_covers_dest,
        v_ims == card_issuing_ms,
        v_a39 == sbc_art39_notified,
        v_vis == has_valid_etias_or_visa,
        v_sis == has_sis_art24_alert,
        v_a27 == art27_threat,
        v_gate == carrier_strict_art39_gate,
    )
    s.add(z3.Implies(z3.Or(v_ims == 0, v_ims == 1), z3.Not(v_a39)))

    card_valid = z3.And(v_from <= v_pbc, v_pbc <= v_until)
    card_bound = z3.And(v_card, card_valid, v_lnk, v_bio, v_scp)
    mobile = v_host != v_nat
    dir_2004_38 = z3.And(v_pp, mobile, v_acc, z3.Or(card_bound, v_flp))
    substantive_eu = z3.And(
        z3.Or(v_eu, dir_2004_38),
        z3.Implies(v_sis, z3.Not(v_a27)),
    )
    clears = z3.And(
        v_pp,
        z3.Or(
            v_eu,
            v_vis,
            z3.And(card_bound, v_a39),
            z3.And(dir_2004_38, z3.Not(v_gate)),
        ),
    )

    res = str(s.check()).upper()
    if res != "SAT":
        return res, {}
    m = s.model()
    return res, {
        "dir_2004_38_derived": z3.is_true(m.eval(dir_2004_38)),
        "substantive_eu_right": z3.is_true(m.eval(substantive_eu)),
        "carrier_clears_boarding": z3.is_true(m.eval(clears)),
    }


def audit_dsp019_dsp023_atk15() -> Dict[str, Any]:
    """
    Adversarial attack on DSP-019 / DSP-023 (ATK-15, HIGH):
      - McCarthy (C-434/09) static EU sponsor + non-Art.39 IE card
      - Unaccompanied holder + non-Art.39 IE card
      - Static EU sponsor + valid SBC Art. 39 notified Schengen card
      - Genuine mobile EU sponsor + accompanying/joining + valid card
    """
    oracle = so.SchengenOracle()
    p5 = zp.run_probe_5()
    ctrl_map = {c["query_name"]: c["actual"] for c in p5.control_queries}

    pp = so.DocumentRecord(
        doc_id="PP_ATK15",
        doc_type=so.DocType.PASSPORT,
        issuing_state=so.CountryCode.THIRD_COUNTRY,
        linked_passport_id=None,
        territorial_scope=(so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C),
        valid_from=0,
        valid_until=3650,
        sbc_art39_notified=False,
        legal_status=so.DocLegalStatus.VALID,
        physical_possession=True,
        bio_profile="BIO_V1",
        timestamps=_base_ts(0),
    )
    ie_card = so.DocumentRecord(
        doc_id="EFC_IE_ATK15",
        doc_type=so.DocType.EU_FAMILY_CARD_10_20,
        issuing_state=so.CountryCode.IE,
        linked_passport_id="PP_ATK15",
        territorial_scope=(so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C, so.CountryCode.IE),
        valid_from=0,
        valid_until=365,
        sbc_art39_notified=False,
        legal_status=so.DocLegalStatus.VALID,
        physical_possession=True,
        bio_profile="BIO_V1",
        timestamps=_base_ts(0),
    )
    art39_card = so.DocumentRecord(
        doc_id="EFC_MSA_ART39",
        doc_type=so.DocType.EU_FAMILY_CARD_10_20,
        issuing_state=so.CountryCode.MS_A,
        linked_passport_id="PP_ATK15",
        territorial_scope=(so.CountryCode.MS_A, so.CountryCode.MS_B),
        valid_from=0,
        valid_until=365,
        sbc_art39_notified=True,
        legal_status=so.DocLegalStatus.VALID,
        physical_possession=True,
        bio_profile="BIO_V1",
        timestamps=_base_ts(0),
    )

    def _run_case(
        identity: so.IdentityState,
        card: so.DocumentRecord,
        *,
        strict_gate: bool,
        with_sis: bool,
        art27_threat: bool = False,
    ) -> Tuple[str, str, str | None]:
        st0 = so.SchengenState(
            identity=identity,
            documents=so.DocumentState(documents=(pp, card)),
            entitlements=so.EntitlementState(),
            spatial=so.SpatialState(),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(),
            clock=0,
        )
        ok_pbc, st_pbc, _ = oracle.replay_trace(
            st0,
            [
                ck.TransitionStep(
                    0,
                    so.SchengenAction(
                        so.ActionType.PRE_BOARD_CHECK,
                        so.CountryCode.MS_A,
                        carrier_strict_art39_gate=strict_gate,
                    ),
                    "CARRIER",
                    ck.ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(1, 1, 1, 1, 1, 1, t_pbc=1),
                )
            ],
        )
        pbc_out = st_pbc[-1].spatial.last_border_outcome if ok_pbc else "PRECOND_FAIL"

        steps: List[ck.TransitionStep[so.SchengenAction]] = []
        if with_sis:
            steps.append(
                ck.TransitionStep(
                    0,
                    so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="SIS_ATK15"),
                    "N_SIS_MS_B",
                    ck.ActProvenance.LAWFUL_STATUTORY_ACT,
                    _base_ts(1),
                )
            )
        steps.append(
            ck.TransitionStep(
                len(steps),
                so.SchengenAction(
                    so.ActionType.ENTER,
                    so.CountryCode.MS_A,
                    art27_public_policy_genuine_present_threat=art27_threat,
                ),
                "BORDER_MS_A",
                ck.ActProvenance.LAWFUL_STATUTORY_ACT,
                _base_ts(2),
            )
        )
        ok_ent, st_ent, _ = oracle.replay_trace(st0, steps)
        ent_out = st_ent[-1].spatial.last_border_outcome if ok_ent else "PRECOND_FAIL"
        ent_a = st_ent[-1].entitlements.get(so.CountryCode.MS_A)
        return pbc_out, ent_out, (ent_a.entry_right.value if ent_a else None)

    # Case 1: McCarthy static EU sponsor (MS_A == MS_A) + IE non-Art.39 card
    id_static = so.IdentityState(
        "P_STATIC",
        ("ANNEX_I_TCN",),
        ("BIO_V1",),
        "BIO_V1",
        eu_citizen=False,
        identity_categories=(so.LegalCategory.EU_FAMILY_MEMBER,),
        eu_sponsor_nationality_ms=so.CountryCode.MS_A,
        eu_sponsor_host_ms=so.CountryCode.MS_A,
        accompanying_or_joining_eu_sponsor=True,
    )
    static_pbc_relaxed, static_enter, static_ent = _run_case(
        id_static, ie_card, strict_gate=False, with_sis=False
    )
    _, static_enter_sis, _ = _run_case(id_static, ie_card, strict_gate=False, with_sis=True)
    _, z3_static = _make_probe5_z3_base(
        host_ms=2, eu_sponsor_nationality_ms=2, accompanying_or_joining=True,
        card_issuing_ms=0, sbc_art39_notified=False, carrier_strict_art39_gate=False,
    )

    # Case 2: Unaccompanied holder + mobile sponsor + IE non-Art.39 card
    id_unacc = so.IdentityState(
        "P_UNACC",
        ("ANNEX_I_TCN",),
        ("BIO_V1",),
        "BIO_V1",
        eu_citizen=False,
        identity_categories=(so.LegalCategory.EU_FAMILY_MEMBER,),
        eu_sponsor_nationality_ms=so.CountryCode.MS_B,
        eu_sponsor_host_ms=so.CountryCode.MS_A,
        accompanying_or_joining_eu_sponsor=False,
    )
    unacc_pbc_relaxed, unacc_enter, unacc_ent = _run_case(
        id_unacc, ie_card, strict_gate=False, with_sis=False
    )
    _, unacc_enter_sis, _ = _run_case(id_unacc, ie_card, strict_gate=False, with_sis=True)
    _, z3_unacc = _make_probe5_z3_base(
        host_ms=2, eu_sponsor_nationality_ms=3, accompanying_or_joining=False,
        card_issuing_ms=0, sbc_art39_notified=False, carrier_strict_art39_gate=False,
    )

    # Case 3: Static EU sponsor + valid SBC Art. 39 notified card
    a39_static_pbc, a39_static_enter, a39_static_ent = _run_case(
        id_static, art39_card, strict_gate=True, with_sis=False
    )
    _, a39_static_enter_sis, _ = _run_case(
        id_static, art39_card, strict_gate=True, with_sis=True, art27_threat=False
    )
    _, z3_a39_static = _make_probe5_z3_base(
        host_ms=2, eu_sponsor_nationality_ms=2, accompanying_or_joining=True,
        card_issuing_ms=2, sbc_art39_notified=True, carrier_strict_art39_gate=True,
    )

    # Case 4: Genuine mobile EU sponsor (MS_B != MS_A) + accompanying + IE card
    id_mobile = so.IdentityState(
        "P_MOBILE",
        ("ANNEX_I_TCN",),
        ("BIO_V1",),
        "BIO_V1",
        eu_citizen=False,
        identity_categories=(so.LegalCategory.EU_FAMILY_MEMBER,),
        eu_sponsor_nationality_ms=so.CountryCode.MS_B,
        eu_sponsor_host_ms=so.CountryCode.MS_A,
        accompanying_or_joining_eu_sponsor=True,
    )
    mob_pbc_strict, mob_enter, mob_ent = _run_case(
        id_mobile, ie_card, strict_gate=True, with_sis=False
    )
    mob_pbc_relaxed, mob_enter_sis_no_threat, _ = _run_case(
        id_mobile, ie_card, strict_gate=False, with_sis=True, art27_threat=False
    )
    _, mob_enter_sis_threat, _ = _run_case(
        id_mobile, ie_card, strict_gate=False, with_sis=True, art27_threat=True
    )
    _, z3_mob_relaxed = _make_probe5_z3_base(
        host_ms=2, eu_sponsor_nationality_ms=3, accompanying_or_joining=True,
        card_issuing_ms=0, sbc_art39_notified=False, carrier_strict_art39_gate=False,
    )

    # Case 5: Static EU sponsor + family_link_proven=True (adversarial bypass attempt)
    id_static_flp = replace(id_static, family_link_proven=True)
    flp_pbc_relaxed, flp_enter, _ = _run_case(
        id_static_flp, ie_card, strict_gate=False, with_sis=False
    )

    all_passed = (
        p5.primary_query_result == "SAT"
        and p5.unknown_count == 0
        and all(c["passed"] for c in p5.control_queries)
        and ctrl_map["mccarthy_static_sponsor_non_art39_card_cannot_clear_even_gate_relaxed"] == "UNSAT"
        and ctrl_map["unaccompanied_non_art39_card_cannot_clear_even_gate_relaxed"] == "UNSAT"
        and static_pbc_relaxed == "DENIED_BOARDING_CARRIER_LIABILITY"
        and static_enter == "REFUSED_BORDER_CHECK"
        and static_enter_sis == "REFUSED_SIS_ART24"
        and static_ent is None
        and z3_static == {"dir_2004_38_derived": False, "substantive_eu_right": False, "carrier_clears_boarding": False}
        and unacc_pbc_relaxed == "DENIED_BOARDING_CARRIER_LIABILITY"
        and unacc_enter == "REFUSED_BORDER_CHECK"
        and unacc_enter_sis == "REFUSED_SIS_ART24"
        and unacc_ent is None
        and z3_unacc == {"dir_2004_38_derived": False, "substantive_eu_right": False, "carrier_clears_boarding": False}
        and a39_static_pbc == "CLEARED_BOARDING"
        and a39_static_enter == "ADMITTED"
        and a39_static_enter_sis == "REFUSED_SIS_ART24"
        and a39_static_ent is None
        and z3_a39_static == {"dir_2004_38_derived": False, "substantive_eu_right": False, "carrier_clears_boarding": True}
        and mob_pbc_strict == "DENIED_BOARDING_CARRIER_LIABILITY"
        and mob_pbc_relaxed == "CLEARED_BOARDING"
        and mob_enter == "ADMITTED"
        and mob_ent == "OVERRIDDEN_EU_FREE_MOVEMENT"
        and mob_enter_sis_no_threat == "ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE"
        and mob_enter_sis_threat == "REFUSED_DIR_2004_38_ART27_PUBLIC_POLICY"
        and z3_mob_relaxed == {"dir_2004_38_derived": True, "substantive_eu_right": True, "carrier_clears_boarding": True}
        and flp_pbc_relaxed == "DENIED_BOARDING_CARRIER_LIABILITY"
        and flp_enter == "REFUSED_BORDER_CHECK"
    )
    return {
        "passed": all_passed,
        "probe5_primary": p5.primary_query_result,
        "probe5_controls": f"{sum(c['passed'] for c in p5.control_queries)}/{len(p5.control_queries)}",
        "static_mccarthy_ie_card": {
            "pbc_relaxed": static_pbc_relaxed,
            "enter": static_enter,
            "enter_with_sis": static_enter_sis,
            "entitlement": static_ent,
            "z3": z3_static,
        },
        "unaccompanied_ie_card": {
            "pbc_relaxed": unacc_pbc_relaxed,
            "enter": unacc_enter,
            "enter_with_sis": unacc_enter_sis,
            "entitlement": unacc_ent,
            "z3": z3_unacc,
        },
        "static_art39_card": {
            "pbc_strict": a39_static_pbc,
            "enter": a39_static_enter,
            "enter_with_sis": a39_static_enter_sis,
            "entitlement": a39_static_ent,
            "z3": z3_a39_static,
        },
        "mobile_ie_card": {
            "pbc_strict": mob_pbc_strict,
            "pbc_relaxed": mob_pbc_relaxed,
            "enter": mob_enter,
            "entitlement": mob_ent,
            "enter_sis_no_threat": mob_enter_sis_no_threat,
            "enter_sis_art27_threat": mob_enter_sis_threat,
            "z3_relaxed": z3_mob_relaxed,
        },
        "static_family_link_proven_bypass_check": {
            "pbc_relaxed": flp_pbc_relaxed,
            "enter": flp_enter,
        },
    }


def _eval_probe6_z3_formula(
    spec: Dict[str, Any],
    *,
    timely: bool = True,
    has_pp: bool = True,
    has_exp_card: bool = True,
    no_sis: bool = True,
    is_annex_ii: bool = False,
    has_visa: bool = False,
    has_etias: bool = False,
    within_90: bool = True,
    direct_border: bool = True,
    same_bcp: bool = True,
    traveled_out: bool = True,
    days_since: int = 20,
) -> Dict[str, bool]:
    """Direct independent Python evaluation of Probe 6 Z3 constraint formulas."""
    law_dom = spec["lawful_domestic_stay"]
    annex22 = spec["annex22_notified"]
    direct_exc = spec["direct_national_reentry_exception"]
    exit_ext = spec["exit_extinguishes_return_right"]
    req_pair = spec["requires_expired_card_pairing"]
    has_prior_exp = spec["has_prior_expired_permit"]
    req_same_bcp = spec["requires_same_bcp"]
    max_val = spec["max_validity_days"]

    etias_annex_ii_ok = has_etias and is_annex_ii and within_90
    sep_basis = has_visa or etias_annex_ii_ok
    lawful_dom_stay = timely and law_dom
    post_exit_intact = lawful_dom_stay and (not (traveled_out and exit_ext))
    doc_valid_after_exit = (not traveled_out) or (not exit_ext)
    within_val = days_since <= max_val
    eff_exp = has_exp_card and has_prior_exp
    pairing_ok = (not req_pair) or eff_exp
    same_bcp_ok = (not req_same_bcp) or same_bcp
    annex22_ok = annex22 and pairing_ok and within_val and doc_valid_after_exit
    direct_ok = direct_border and direct_exc and same_bcp_ok and pairing_ok and within_val and doc_valid_after_exit
    reentry_ok = has_pp and no_sis and lawful_dom_stay and (sep_basis or annex22_ok or direct_ok)
    return {
        "lawful_domestic_stay": lawful_dom_stay,
        "post_exit_domestic_certificate_intact": post_exit_intact,
        "external_schengen_reentry_allowed": reentry_ok,
    }


def _probe6_regime_specs() -> List[Dict[str, Any]]:
    return [
        {"code": 0, "name": "DE_81_4", "lawful_domestic_stay": True, "annex22_notified": True, "direct_national_reentry_exception": False, "exit_extinguishes_return_right": False, "requires_expired_card_pairing": True, "has_prior_expired_permit": True, "requires_same_bcp": False, "max_validity_days": 180, "ees_overstay_exempt": True},
        {"code": 1, "name": "DE_81_3", "lawful_domestic_stay": True, "annex22_notified": False, "direct_national_reentry_exception": False, "exit_extinguishes_return_right": False, "requires_expired_card_pairing": False, "has_prior_expired_permit": False, "requires_same_bcp": False, "max_validity_days": 180, "ees_overstay_exempt": True},
        {"code": 2, "name": "FR_RECEPISSE_RENEWAL", "lawful_domestic_stay": True, "annex22_notified": True, "direct_national_reentry_exception": False, "exit_extinguishes_return_right": False, "requires_expired_card_pairing": True, "has_prior_expired_permit": True, "requires_same_bcp": False, "max_validity_days": 180, "ees_overstay_exempt": True},
        {"code": 3, "name": "IT_RICEVUTA", "lawful_domestic_stay": True, "annex22_notified": False, "direct_national_reentry_exception": True, "exit_extinguishes_return_right": False, "requires_expired_card_pairing": True, "has_prior_expired_permit": True, "requires_same_bcp": True, "max_validity_days": 180, "ees_overstay_exempt": True},
        {"code": 4, "name": "ES_AUTORIZACION_REGRESO", "lawful_domestic_stay": True, "annex22_notified": False, "direct_national_reentry_exception": True, "exit_extinguishes_return_right": False, "requires_expired_card_pairing": False, "has_prior_expired_permit": True, "requires_same_bcp": False, "max_validity_days": 90, "ees_overstay_exempt": True},
        {"code": 5, "name": "PL_STEMPEL", "lawful_domestic_stay": True, "annex22_notified": False, "direct_national_reentry_exception": False, "exit_extinguishes_return_right": False, "requires_expired_card_pairing": False, "has_prior_expired_permit": True, "requires_same_bcp": False, "max_validity_days": 180, "ees_overstay_exempt": True},
        {"code": 6, "name": "HU_ITJI", "lawful_domestic_stay": True, "annex22_notified": False, "direct_national_reentry_exception": False, "exit_extinguishes_return_right": True, "requires_expired_card_pairing": False, "has_prior_expired_permit": True, "requires_same_bcp": False, "max_validity_days": 180, "ees_overstay_exempt": True},
    ]


def _build_p6_oracle_state(
    spec: Dict[str, Any],
    *,
    is_annex_ii: bool = False,
    add_uniform_visa: bool = False,
    add_etias: bool = False,
    exhausted_90_180: bool = False,
    override_paired_expired_card: bool | None = None,
    receipt_valid_from: int = 0,
) -> so.SchengenState:
    paired = spec["has_prior_expired_permit"] if override_paired_expired_card is None else override_paired_expired_card
    docs: List[so.DocumentRecord] = [
        so.DocumentRecord(
            "PP_R5",
            so.DocType.PASSPORT,
            so.CountryCode.THIRD_COUNTRY,
            None,
            (so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C),
            0,
            3650,
            False,
            so.DocLegalStatus.VALID,
            True,
            "BIO_V1",
            _base_ts(0),
        ),
        so.DocumentRecord(
            f"PROV_{spec['name']}",
            so.DocType.RENEWAL_RECEIPT,
            so.CountryCode.MS_A,
            "PP_R5",
            (so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C)
            if spec["annex22_notified"]
            else (so.CountryCode.MS_A,),
            receipt_valid_from,
            receipt_valid_from + spec["max_validity_days"],
            spec["annex22_notified"],
            so.DocLegalStatus.VALID,
            True,
            "BIO_V1",
            _base_ts(receipt_valid_from),
            direct_issuing_ms_reentry_only=spec["direct_national_reentry_exception"],
            exit_extinguishes_validity=spec["exit_extinguishes_return_right"],
            requires_expired_card_pairing=spec["requires_expired_card_pairing"],
            paired_expired_card_present=paired,
            requires_same_bcp_reentry=spec["requires_same_bcp"],
        ),
    ]
    if add_uniform_visa:
        docs.append(
            so.DocumentRecord(
                "VISA_C_R5",
                so.DocType.VISA_C_UNIFORM,
                so.CountryCode.MS_A,
                "PP_R5",
                (so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C),
                0,
                365,
                False,
                so.DocLegalStatus.VALID,
                True,
                "BIO_V1",
                _base_ts(0),
            )
        )
    etias_rec = None
    if add_etias:
        docs.append(
            so.DocumentRecord(
                "ETIAS_R5",
                so.DocType.ETIAS_AUTH,
                so.CountryCode.MS_A,
                "PP_R5",
                (so.CountryCode.MS_A, so.CountryCode.MS_B, so.CountryCode.MS_C),
                0,
                1095,
                False,
                so.DocLegalStatus.VALID,
                True,
                "BIO_V1",
                _base_ts(0),
            )
        )
        etias_rec = so.ETIASRecord("ETIAS_R5", "PP_R5", so.DocLegalStatus.VALID, "BIO_V1", 0)

    prior_history: Tuple[so.BorderEvent, ...] = ()
    if exhausted_90_180:
        prior_history = (
            so.BorderEvent("EV_IN_0", "ENTER", so.CountryCode.MS_A, 0, _base_ts(0)),
            so.BorderEvent("EV_OUT_89", "EXIT", so.CountryCode.MS_A, 89, _base_ts(89)),
        )

    return so.SchengenState(
        identity=so.IdentityState(
            f"P6_{spec['name']}",
            ("ANNEX_II_TCN",) if is_annex_ii else ("ANNEX_I_TCN",),
            ("BIO_V1",),
            "BIO_V1",
            identity_categories=(so.LegalCategory.TCN_RESIDENT,),
        ),
        documents=so.DocumentState(documents=tuple(docs)),
        entitlements=so.EntitlementState(
            by_country=(
                so.CountryEntitlement(
                    country=so.CountryCode.MS_A,
                    entry_right=so.EntryRight.PERMITTED,
                    stay_basis=(so.StayBasis.PENDING_RENEWAL_DOMESTIC,),
                    intra_schengen_move=spec["annex22_notified"],
                    ees_exempt=spec["ees_overstay_exempt"],
                    etias_exempt=spec["annex22_notified"],
                ),
            )
        ),
        spatial=so.SpatialState(
            physical_country=so.CountryCode.MS_A,
            zone_type=so.ZoneType.INSIDE_TERRITORY,
            crossing_history=prior_history,
        ),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(etias_record=etias_rec),
        clock=89 if exhausted_90_180 else 0,
    )


def _run_p6_oracle_trace(
    oracle: so.SchengenOracle,
    state: so.SchengenState,
    direct_entry: bool,
    *,
    exit_day: int = 10,
    enter_day: int = 20,
    same_bcp: bool = True,
) -> Tuple[bool, str, so.SchengenState]:
    entry_ms = so.CountryCode.MS_A if direct_entry else so.CountryCode.MS_B
    steps = [
        ck.TransitionStep(
            0,
            so.SchengenAction(so.ActionType.EXIT, country=so.CountryCode.MS_A),
            "BORDER_MS_A",
            ck.ActProvenance.LAWFUL_STATUTORY_ACT,
            _base_ts(exit_day),
        ),
        ck.TransitionStep(
            1,
            so.SchengenAction(
                so.ActionType.ENTER,
                country=entry_ms,
                transit_to_issuing_ms=(not direct_entry),
                same_italian_bcp_reentry=same_bcp,
            ),
            f"BORDER_{entry_ms.value}",
            ck.ActProvenance.LAWFUL_STATUTORY_ACT,
            _base_ts(enter_day),
        ),
    ]
    ok, states, rep = oracle.replay_trace(state, steps)
    return (
        ok and rep["p1_precondition_soundness"],
        states[-1].spatial.last_border_outcome,
        states[-1],
    )


def audit_dsp024_atk16() -> Dict[str, Any]:
    """
    Exhaustive 70-cell (7 regimes x 2 topologies x 5 visa/ETIAS cases) cross-check
    between Probe 6 Z3 formulas and SchengenOracle._step_enter, plus PRE_BOARD_CHECK
    ETIAS Annex I vs Annex II and Visa C over-90/180 check.
    """
    oracle = so.SchengenOracle()
    specs = _probe6_regime_specs()
    cases = [
        ("VISA_C_UNIFORM_ANNEX_I", False, True, False, True),
        ("ETIAS_AUTH_ANNEX_II_WITHIN_90_180", True, False, True, True),
        ("ETIAS_AUTH_ANNEX_II_OVER_90_180", True, False, True, False),
        ("ETIAS_AUTH_ANNEX_I_FORBIDDEN", False, False, True, True),
        ("NEITHER_VISA_NOR_ETIAS", True, False, False, True),
    ]
    admitted = ("ADMITTED", "ADMITTED_TRANSIT_SBC_ART6_5_A")
    mismatches: List[Dict[str, Any]] = []
    cells_checked = 0

    for spec in specs:
        for direct in (True, False):
            for label, is_a2, has_visa, has_etias, within_90 in cases:
                cells_checked += 1
                receipt_from = 85 if not within_90 else 0
                exit_d = 95 if not within_90 else 10
                enter_d = 100 if not within_90 else 20
                days_since = enter_d - receipt_from
                z3_val = _eval_probe6_z3_formula(
                    spec,
                    has_exp_card=spec["has_prior_expired_permit"],
                    is_annex_ii=is_a2,
                    has_visa=has_visa,
                    has_etias=has_etias,
                    within_90=within_90,
                    direct_border=direct,
                    same_bcp=True,
                    days_since=days_since,
                )["external_schengen_reentry_allowed"]

                st = _build_p6_oracle_state(
                    spec,
                    is_annex_ii=is_a2,
                    add_uniform_visa=has_visa,
                    add_etias=has_etias,
                    exhausted_90_180=(not within_90),
                    receipt_valid_from=receipt_from,
                )
                ok, out, _ = _run_p6_oracle_trace(
                    oracle, st, direct, exit_day=exit_d, enter_day=enter_d
                )
                ora_val = ok and (out in admitted)
                if z3_val != ora_val:
                    mismatches.append(
                        {
                            "regime": spec["name"],
                            "direct": direct,
                            "case": label,
                            "z3": z3_val,
                            "oracle": ora_val,
                            "oracle_outcome": out,
                        }
                    )

    # Also verify ES_AUTORIZACION_REGRESO when receipt_valid_from=0 and enter_d=100 (both Z3 days_since=100 and Oracle refuse)
    es_exp_z3 = _eval_probe6_z3_formula(
        specs[4], is_annex_ii=True, has_etias=True, within_90=False, direct_border=True, days_since=100
    )["external_schengen_reentry_allowed"]
    _, es_exp_out, _ = _run_p6_oracle_trace(
        oracle,
        _build_p6_oracle_state(specs[4], is_annex_ii=True, add_etias=True, exhausted_90_180=True, receipt_valid_from=0),
        True,
        exit_day=95,
        enter_day=100,
    )

    # Also verify PRE_BOARD_CHECK rejects ETIAS for Annex I and admits ETIAS for Annex II
    pbc_results: Dict[str, str] = {}
    for nat_tag, key in (("ANNEX_I_TCN", "annex_i_etias_pbc"), ("ANNEX_II_TCN", "annex_ii_etias_pbc")):
        st_pbc = so.SchengenState(
            identity=so.IdentityState(f"PBC_{nat_tag}", (nat_tag,), ("BIO_V1",), "BIO_V1"),
            documents=so.DocumentState(
                documents=(
                    so.DocumentRecord("PP_X", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                    so.DocumentRecord("ETIAS_X", so.DocType.ETIAS_AUTH, so.CountryCode.MS_A, "PP_X", (so.CountryCode.MS_A,), 0, 1095, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                )
            ),
            entitlements=so.EntitlementState(),
            spatial=so.SpatialState(),
            admin_proc=so.AdminProcState(),
            databases=so.DatabaseState(etias_record=so.ETIASRecord("ETIAS_X", "PP_X", so.DocLegalStatus.VALID, "BIO_V1", 0)),
            clock=0,
        )
        ok_pbc, st_res, _ = oracle.replay_trace(
            st_pbc,
            [
                ck.TransitionStep(
                    0,
                    so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A),
                    "CARRIER",
                    ck.ActProvenance.LAWFUL_STATUTORY_ACT,
                    _ts(1, 1, 1, 1, 1, 1, t_pbc=1),
                )
            ],
        )
        pbc_results[key] = st_res[-1].spatial.last_border_outcome if ok_pbc else "PRECOND_FAIL"

    # Also verify Probe 6's embedded 20 etias_visa_alignment_cells
    p6 = zp.run_probe_6()
    p6_etias_cells = p6.minimized_witness["etias_visa_alignment_cells"]

    passed = (
        cells_checked == 70
        and len(mismatches) == 0
        and es_exp_z3 is False
        and es_exp_out == "REFUSED_BORDER_CHECK"
        and pbc_results["annex_i_etias_pbc"] == "DENIED_BOARDING_CARRIER_LIABILITY"
        and pbc_results["annex_ii_etias_pbc"] == "CLEARED_BOARDING"
        and len(p6_etias_cells) == 20
        and all(c["agreed"] for c in p6_etias_cells)
    )
    return {
        "passed": passed,
        "exhaustive_cells_checked": cells_checked,
        "mismatches": mismatches,
        "es_day100_over_budget_aligned": {"z3": es_exp_z3, "oracle": es_exp_out},
        "pbc_etias_checks": pbc_results,
        "probe6_embedded_etias_cells": f"{sum(c['agreed'] for c in p6_etias_cells)}/{len(p6_etias_cells)}",
    }


def audit_dsp025_atk17() -> Dict[str, Any]:
    """
    Adversarial verification of DSP-025 (ATK-17):
      - PL_STEMPEL (code 5, exit_extinguishes=False) vs HU_ITJI (code 6, True)
      - Exhaustive causal check of exit_extinguishes_return_right in Z3 formula + Oracle _step_exit
      - ES_AUTORIZACION_REGRESO 90-day boundary (day 90 admitted, day 91 & 95 refused)
      - IT_RICEVUTA same_italian_bcp_reentry (True admitted, False refused)
      - DE_81_3 (has_expired_card_in_hand=False) vs DE_81_4 (True, pairing required)
      - Full 14/14 (7 regimes x 2 topologies) matrix parity between Z3 & Oracle
    """
    oracle = so.SchengenOracle()
    specs = _probe6_regime_specs()
    p6 = zp.run_probe_6()
    admitted = ("ADMITTED", "ADMITTED_TRANSIT_SBC_ART6_5_A")

    # 1. Exhaustive 14/14 matrix
    matrix_mismatches: List[Dict[str, Any]] = []
    for spec in specs:
        for direct in (True, False):
            z3_allows = _eval_probe6_z3_formula(
                spec,
                has_exp_card=spec["has_prior_expired_permit"],
                direct_border=direct,
                same_bcp=True,
            )["external_schengen_reentry_allowed"]
            ok, out, _ = _run_p6_oracle_trace(
                oracle, _build_p6_oracle_state(spec), direct, exit_day=10, enter_day=20
            )
            ora_allows = ok and (out in admitted)
            if z3_allows != ora_allows:
                matrix_mismatches.append(
                    {"regime": spec["name"], "direct": direct, "z3": z3_allows, "oracle": ora_allows, "outcome": out}
                )

    # 2. Causal activity check of exit_extinguishes_return_right over ALL 2^4 assignments
    #    where regime flags match PL/HU (law_dom=True, annex22=False, direct=False)
    causal_flips = 0
    for timely in (False, True):
        for traveled in (False, True):
            r_pl = _eval_probe6_z3_formula(specs[5], timely=timely, traveled_out=traveled)
            r_hu = _eval_probe6_z3_formula(specs[6], timely=timely, traveled_out=traveled)
            if r_pl["post_exit_domestic_certificate_intact"] != r_hu["post_exit_domestic_certificate_intact"]:
                causal_flips += 1

    # 3. Oracle _step_exit check for PL_STEMPEL vs HU_ITJI (and multi-basis preservation)
    _, _, st_pl_exit = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[5]), True)
    # Run just EXIT step to inspect post-exit certificate state directly
    ok_pl_x, s_pl_x, _ = oracle.replay_trace(
        _build_p6_oracle_state(specs[5]),
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.EXIT, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10))],
    )
    ok_hu_x, s_hu_x, _ = oracle.replay_trace(
        _build_p6_oracle_state(specs[6]),
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.EXIT, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(10))],
    )
    pl_doc = s_pl_x[-1].documents.documents[1].legal_status.value
    pl_ent = s_pl_x[-1].entitlements.get(so.CountryCode.MS_A)
    hu_doc = s_hu_x[-1].documents.documents[1].legal_status.value
    hu_ent = s_hu_x[-1].entitlements.get(so.CountryCode.MS_A)
    _, out_pl_reenter, _ = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[5]), True)
    _, out_hu_reenter, _ = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[6]), True)

    # 4. ES_AUTORIZACION_REGRESO boundary: Day 90 vs Day 91 vs Day 95
    _, es_d90_out, _ = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[4]), True, exit_day=10, enter_day=90)
    _, es_d91_out, _ = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[4]), True, exit_day=10, enter_day=91)
    _, es_d95_out, _ = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[4]), True, exit_day=10, enter_day=95)
    z3_es_d90 = _eval_probe6_z3_formula(specs[4], direct_border=True, days_since=90)["external_schengen_reentry_allowed"]
    z3_es_d91 = _eval_probe6_z3_formula(specs[4], direct_border=True, days_since=91)["external_schengen_reentry_allowed"]
    z3_es_d95 = _eval_probe6_z3_formula(specs[4], direct_border=True, days_since=95)["external_schengen_reentry_allowed"]

    # 5. IT_RICEVUTA same_italian_bcp_reentry True vs False
    _, it_same_out, _ = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[3]), True, same_bcp=True)
    _, it_diff_out, _ = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[3]), True, same_bcp=False)

    # 6. DE_81_3 (no expired card) vs DE_81_4 (paired expired card required)
    _, de813_out, _ = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[1]), True)
    _, de814_ok_out, _ = _run_p6_oracle_trace(oracle, _build_p6_oracle_state(specs[0]), False)
    _, de814_unpaired_out, _ = _run_p6_oracle_trace(
        oracle, _build_p6_oracle_state(specs[0], override_paired_expired_card=False), True
    )
    z3_de814_unpaired = _eval_probe6_z3_formula(specs[0], has_exp_card=False, direct_border=True)["external_schengen_reentry_allowed"]

    passed = (
        p6.primary_query_result == "SAT"
        and p6.unknown_count == 0
        and all(c["passed"] for c in p6.control_queries)
        and len(matrix_mismatches) == 0
        and len(p6.additional_pair_verifications or []) == 14
        and all(c["agreed"] for c in (p6.additional_pair_verifications or []))
        and specs[5]["name"] == "PL_STEMPEL"
        and specs[5]["exit_extinguishes_return_right"] is False
        and specs[6]["name"] == "HU_ITJI"
        and specs[6]["exit_extinguishes_return_right"] is True
        and causal_flips == 1
        and ok_pl_x and pl_doc == "VALID"
        and pl_ent is not None and so.StayBasis.PENDING_RENEWAL_DOMESTIC in pl_ent.stay_basis
        and ok_hu_x and hu_doc == "REVOKED_EX_NUNC"
        and hu_ent is None
        and out_pl_reenter == "REFUSED_BORDER_CHECK"
        and out_hu_reenter == "REFUSED_BORDER_CHECK"
        and z3_es_d90 is True and es_d90_out == "ADMITTED"
        and z3_es_d91 is False and es_d91_out == "REFUSED_BORDER_CHECK"
        and z3_es_d95 is False and es_d95_out == "REFUSED_BORDER_CHECK"
        and it_same_out == "ADMITTED" and it_diff_out == "REFUSED_BORDER_CHECK"
        and de813_out == "REFUSED_BORDER_CHECK"
        and de814_ok_out in admitted
        and z3_de814_unpaired is False and de814_unpaired_out == "REFUSED_BORDER_CHECK"
    )
    return {
        "passed": passed,
        "matrix_14_mismatches": matrix_mismatches,
        "pl_vs_hu_causal_flips_on_4_assignments": causal_flips,
        "pl_post_exit": {"doc": pl_doc, "ent_present": pl_ent is not None, "reenter": out_pl_reenter},
        "hu_post_exit": {"doc": hu_doc, "ent_present": hu_ent is not None, "reenter": out_hu_reenter},
        "es_90d_boundary": {"d90": (z3_es_d90, es_d90_out), "d91": (z3_es_d91, es_d91_out), "d95": (z3_es_d95, es_d95_out)},
        "it_bcp": {"same": it_same_out, "different": it_diff_out},
        "de_81_3_vs_81_4": {
            "de813_direct": de813_out,
            "de814_hub_paired": de814_ok_out,
            "de814_unpaired": (z3_de814_unpaired, de814_unpaired_out),
        },
    }


def audit_non_regression_13_closed() -> Dict[str, Any]:
    """Independently re-verify all 13 closed disputes (DSP-009..018, DSP-020..022)."""
    oracle = so.SchengenOracle()
    res: Dict[str, bool] = {}

    # DSP-009: backward-time t_execution < t_decision rejected
    res["DSP-009"] = not _ts(100, 100, 100, 100, 100, 10).validate_lawful_timestamps(0)[0]

    # DSP-010: expired permit & pre-visibility ETIAS rejected
    st10 = so.SchengenState(
        identity=so.IdentityState("P10", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP10", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                so.DocumentRecord("ET10", so.DocType.ETIAS_AUTH, so.CountryCode.MS_A, "PP10", (so.CountryCode.MS_A,), 0, 1095, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.SHORT_STAY_90_180,), etias_exempt=False),)),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(etias_record=so.ETIASRecord("ET10", "PP10", so.DocLegalStatus.VALID, "BIO_V1", visible_at=130)),
        clock=0,
    )
    ok10a, st10a, _ = oracle.replay_trace(st10, [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(120))])
    ok10b, st10b, _ = oracle.replay_trace(st10, [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(130))])
    res["DSP-010"] = (
        ok10a and st10a[-1].spatial.last_border_outcome == "REFUSED_BORDER_CHECK"
        and ok10b and st10b[-1].spatial.last_border_outcome == "ADMITTED"
    )

    # DSP-011: rolling 180-day multi-entry & same-day merge
    res["DSP-011"] = (
        so.compute_rolling_180_days(((0, 59), (65, 100)), 100) == 96
        and so.compute_rolling_180_days(((0, 44), (44, 89)), 89) == 90
        and so.compute_rolling_180_days(((0, 59), (200, 235)), 235) == 40
    )

    # DSP-012: status downgrade strips NATIONAL_RESIDENCE
    st12 = so.SchengenState(
        identity=so.IdentityState("P12", ("TCN",), ("BIO_V1",), "BIO_V1", identity_categories=(so.LegalCategory.TCN_RESIDENT,)),
        documents=so.DocumentState(),
        entitlements=so.EntitlementState(by_country=(so.CountryEntitlement(so.CountryCode.MS_A, so.EntryRight.PERMITTED, (so.StayBasis.NATIONAL_RESIDENCE,), True, True, True),)),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok12, st12_after, _ = oracle.replay_trace(
        st12,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.CHANGE_RESIDENCE_STATUS, so.CountryCode.MS_A, new_category=so.LegalCategory.TCN_SHORT_STAY), "S", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(5))],
    )
    ent12 = st12_after[-1].entitlements.get(so.CountryCode.MS_A)
    res["DSP-012"] = ok12 and ent12 is not None and so.StayBasis.NATIONAL_RESIDENCE not in ent12.stay_basis and not ent12.ees_exempt

    # DSP-013: Probe 1
    p1 = zp.run_probe_1()
    res["DSP-013"] = (
        p1.primary_query_result == "SAT"
        and p1.unknown_count == 0
        and p1.minimized_witness["art35_6_erasure_lag_days"] <= 7
        and all(c["passed"] for c in p1.control_queries)
    )

    # DSP-014: Probe 2 t_service alignment
    p2 = zp.run_probe_2()
    res["DSP-014"] = (
        p2.primary_query_result == "SAT"
        and p2.unknown_count == 0
        and all(c["passed"] for c in p2.control_queries)
    )

    # DSP-015: SBC Art. 6(5)(a) transit override vs national alert
    st15 = p2.initial_state
    ok15a, s15a, _ = oracle.replay_trace(
        st15,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="S15", consultation_resolved=True), "N_SIS", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=True), "B_MSC", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    st15_nat = replace(st15, databases=replace(st15.databases, national_alert_countries=(so.CountryCode.MS_C,)))
    ok15b, s15b, _ = oracle.replay_trace(
        st15_nat,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="S15B", consultation_resolved=True), "N_SIS", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_C, transit_to_issuing_ms=True), "B_MSC", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    res["DSP-015"] = (
        ok15a and s15a[-1].spatial.last_border_outcome == "ADMITTED_TRANSIT_SBC_ART6_5_A"
        and ok15b and s15b[-1].spatial.last_border_outcome == "REFUSED_SIS_ART24"
    )

    # DSP-016: Probe 3 WHITE MID (Art. 33) & manual hold
    p3 = zp.run_probe_3()
    ok3, s3, _ = oracle.replay_trace(
        p3.initial_state,
        p3.witness_steps
        + [ck.TransitionStep(3, so.SchengenAction(so.ActionType.CORRECT, so.CountryCode.MS_A, target_id="MID"), "SIRENE", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(p3.witness_steps[-1].timestamps.t_execution + 1))],
    )
    res["DSP-016"] = (
        p3.primary_query_result == "SAT"
        and p3.unknown_count == 0
        and all(c["passed"] for c in p3.control_queries)
        and ok3
        and s3[-1].databases.mid_links[0].color == so.MIDLinkColor.WHITE
        and s3[-1].databases.mid_links[0].verified is True
    )

    # DSP-017: Probe 4 all 3 non-commuting pairs
    p4 = zp.run_probe_4()
    res["DSP-017"] = (
        p4.primary_query_result == "SAT"
        and p4.unknown_count == 0
        and all(c["passed"] for c in p4.control_queries)
        and len(p4.minimized_witness["non_commuting_pairs_discovered"]) == 3
        and all(pv["non_commutative_confirmed"] for pv in (p4.additional_pair_verifications or []))
    )

    # DSP-018: run_exploratory.py subprocess with scratch paths
    with tempfile.TemporaryDirectory() as td:
        mpath = os.path.join(td, "manifest.json")
        qpath = os.path.join(td, "questions.md")
        proc = subprocess.run(
            [sys.executable, str(EXPLORATORY_DIR / "run_exploratory.py"), "--manifest-path", mpath, "--questions-path", qpath],
            capture_output=True,
            text=True,
            check=False,
        )
        manifest = json.loads(Path(mpath).read_text(encoding="utf-8")) if proc.returncode == 0 else {}
    agg = manifest.get("aggregate_counts", {})
    res["DSP-018"] = (
        proc.returncode == 0
        and agg.get("probe_count") == 6
        and agg.get("total_unknown") == 0
        and agg.get("all_differential_oracle_checks_passed") is True
    )

    # DSP-020: Touring Tours across COACH/AIR/FERRY & passport/bio binding
    p5 = zp.run_probe_5()
    tt_fails = []
    for rk in ("INTERNAL_SCHENGEN_COACH", "INTERNAL_SCHENGEN_AIR", "INTERNAL_SCHENGEN_FERRY"):
        ok_tt, _, _ = oracle.replay_trace(
            p5.initial_state,
            [ck.TransitionStep(0, so.SchengenAction(so.ActionType.PRE_BOARD_CHECK, so.CountryCode.MS_A, route_kind=rk, reintroduced_sbc_art25_controls=False), "CARRIER", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(1, 1, 1, 1, 1, 1, t_pbc=1))],
        )
        tt_fails.append(not ok_tt)
    res["DSP-020"] = all(tt_fails) and all(c["passed"] for c in p5.control_queries)

    # DSP-021: 9-timestamp alignment & cutover progressive start
    pre_cut_ok, pre_cut_st, _ = oracle.replay_trace(
        p1.initial_state,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(5, 5, 5, 5, 5, 5, t_cut=10))],
    )
    post_cut_ok, post_cut_st, _ = oracle.replay_trace(
        p1.initial_state,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _ts(10, 10, 10, 10, 10, 10, t_cut=10))],
    )
    res["DSP-021"] = (
        not _ts(50, 50, 50, 50, 50, 50, t_pbc=1).validate_lawful_timestamps(50)[0]
        and pre_cut_ok and not pre_cut_st[-1].databases.ees_operational and not pre_cut_st[-1].databases.ees_file.present
        and post_cut_ok and post_cut_st[-1].databases.ees_operational and post_cut_st[-1].databases.ees_file.present
    )

    # DSP-022: Art. 28 auto-trigger & in-place resolution
    ok22, s22, _ = oracle.replay_trace(
        p2.initial_state,
        [
            ck.TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="S22", art28_prior_consultation_required=False), "N_SIS", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1)),
            ck.TransitionStep(1, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="S22", consultation_resolved=True), "N_SIS", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(2)),
        ],
    )
    res["DSP-022"] = (
        ok22
        and len(s22[1].databases.sis_border_alerts) == 1
        and s22[1].databases.sis_border_alerts[0].pending_art28_consultation is True
        and len(s22[2].databases.sis_border_alerts) == 1
        and s22[2].databases.sis_border_alerts[0].active is True
        and s22[2].admin_proc.sirene_consultations[0].status == "RESOLVED_ALLOW_ALERT"
    )

    return {
        "passed": all(res.values()),
        "results": res,
        "manifest_aggregate_counts": agg,
    }


def audit_core_kernel_edge_observations() -> Dict[str, Any]:
    """
    Probe subtle edge cases in Core Kernel (schengen_oracle.py) for v1.0 readiness:
      1. Line 1375: Visa C / ETIAS-only entry without pre-seeded CountryEntitlement skips EES creation.
      2. Line 1710: Manual art28_prior_consultation_required=True without permit doc logs 0 SireneConsultation records.
    """
    oracle = so.SchengenOracle()
    # Edge 1: Annex II ETIAS traveler with empty EntitlementState()
    st_empty_ent = so.SchengenState(
        identity=so.IdentityState("P_E1", ("ANNEX_II_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(
            documents=(
                so.DocumentRecord("PP_E1", so.DocType.PASSPORT, so.CountryCode.THIRD_COUNTRY, None, (so.CountryCode.MS_A,), 0, 3650, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
                so.DocumentRecord("ET_E1", so.DocType.ETIAS_AUTH, so.CountryCode.MS_A, "PP_E1", (so.CountryCode.MS_A,), 0, 1095, False, so.DocLegalStatus.VALID, True, "BIO_V1", _base_ts(0)),
            )
        ),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(etias_record=so.ETIASRecord("ET_E1", "PP_E1", so.DocLegalStatus.VALID, "BIO_V1", 0)),
        clock=0,
    )
    ok_e1, st_e1, _ = oracle.replay_trace(
        st_empty_ent,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ENTER, so.CountryCode.MS_A), "B", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(5))],
    )
    # Edge 2: Manual art28_prior_consultation_required=True without permit doc
    st_no_perm = so.SchengenState(
        identity=so.IdentityState("P_E2", ("ANNEX_I_TCN",), ("BIO_V1",), "BIO_V1"),
        documents=so.DocumentState(),
        entitlements=so.EntitlementState(),
        spatial=so.SpatialState(),
        admin_proc=so.AdminProcState(),
        databases=so.DatabaseState(),
        clock=0,
    )
    ok_e2, st_e2, _ = oracle.replay_trace(
        st_no_perm,
        [ck.TransitionStep(0, so.SchengenAction(so.ActionType.ALERT, so.CountryCode.MS_B, target_id="S_E2", art28_prior_consultation_required=True), "N_SIS", ck.ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1))],
    )
    return {
        "edge1_etias_empty_entitlement_admitted": ok_e1 and st_e1[-1].spatial.last_border_outcome == "ADMITTED",
        "edge1_ees_file_present": st_e1[-1].databases.ees_file.present,
        "edge2_manual_art28_blocked": ok_e2 and st_e2[-1].databases.sis_border_alerts[0].pending_art28_consultation,
        "edge2_sirene_records_logged": len(st_e2[-1].admin_proc.sirene_consultations),
    }


def main() -> int:
    report = {
        "DSP-019_DSP-023_ATK-15": audit_dsp019_dsp023_atk15(),
        "DSP-024_ATK-16": audit_dsp024_atk16(),
        "DSP-025_ATK-17": audit_dsp025_atk17(),
        "NON_REGRESSION_13_CLOSED": audit_non_regression_13_closed(),
        "CORE_KERNEL_EDGE_OBSERVATIONS": audit_core_kernel_edge_observations(),
    }
    print(json.dumps(report, indent=2))
    all_ok = (
        report["DSP-019_DSP-023_ATK-15"]["passed"]
        and report["DSP-024_ATK-16"]["passed"]
        and report["DSP-025_ATK-17"]["passed"]
        and report["NON_REGRESSION_13_CLOSED"]["passed"]
    )
    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
