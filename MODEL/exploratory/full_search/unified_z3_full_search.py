"""
Unified 50-Jurisdiction x EU-Acquis Z3 Full State-Space Discovery Engine.

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    Rule Status: HYPOTHETICAL_PENDING_REVIEW.
    All counterexamples returned by Engines A..F are formal research questions
    for Track 1 exploratory review, NEVER approved legal findings.

DESIGN PRINCIPLES:
    1. ZERO hardcoded country codes or probe names inside Z3 legal rules or the
       6 Engine anomaly predicates (ENGINE_A..ENGINE_F).
    2. All 50 jurisdictions (AT..THIRD-BILAT) are loaded dynamically from
       `jurisdiction_profiles_50.py` and compiled into pure Z3 `If(j == i, ...)`
       symbolic lookup functions over `origin_j, transit_j, dest_j in [0..49]`.
    3. Explicit separation of immutable physical border crossings vs mutable
       database shadow states (EES, VIS, SIS, ETIAS, MID, Eurodac), 6 timestamps,
       and `ActProvenance` tags.
    4. All-SAT blocking-clause enumeration per Engine until `UNSAT` (bounded
       completeness over the 50-jurisdiction modeled space).
    5. Independent Python Reference Evaluator (`evaluate_state_python`) verifying
       100% boolean equivalence on every Z3 witness.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

import z3

from jurisdiction_profiles_50 import (
    ARCHETYPES,
    EXPLORATORY_DISCLAIMER,
    EXPLORATORY_RULE_STATUS,
    PROVISIONAL_REENTRY_MODES,
    JurisdictionProfile,
    build_jurisdiction_profiles_50,
)

TRAVELER_CLASSES: Tuple[str, ...] = (
    "ANNEX_I_VISA_REQ",            # 0
    "ANNEX_II_VISA_EXEMPT",        # 1
    "TURKISH_SERVICE_PROVIDER",    # 2
    "DIR_2004_38_FAMILY_TCN",      # 3
    "WA_OR_AFMP_BENEFICIARY",      # 4
    "MICROSTATE_ART2_3_G_NATIONAL",# 5
    "ASYLUM_SCREENING_APPLICANT",  # 6
)

DOC_CLASSES: Tuple[str, ...] = (
    "UNIFORM_C_SINGLE_ENTRY",      # 0
    "UNIFORM_C_MULTI_ENTRY",       # 1
    "VALID_ETIAS_ONLY",            # 2
    "VALID_RP_ART39_UNIFORM",      # 3
    "PROVISIONAL_RENEWAL_DOC",     # 4
    "DIR2004_38_RESIDENCE_CARD",   # 5
    "LOCAL_NON_SCHENGEN_PERMIT",   # 6
    "GIBRALTAR_ES_ANNEX22_CARD",   # 7
    "NO_VISA_OR_EXPIRED_CARD",     # 8
)

ACTION_MODES: Tuple[str, ...] = (
    "NORMAL_SHORT_STAY_OR_TRANSIT",      # 0
    "GAINFUL_ACTIVITY_WORK",             # 1
    "APPEAL_AGAINST_REFUSAL_OR_RETURN",  # 2
    "JOB_LOSS_SINGLE_PERMIT_GRACE",      # 3
    "SCREENING_NON_ENTRY_OR_EURODAC",    # 4
    "PASSPORT_RENEWAL_TRANSLIT_MID",     # 5
    "CISA_ART20_2_BILATERAL_EXT",        # 6
    "IN_COUNTRY_PERMIT_POST_DAY90",      # 7
)

ACT_PROVENANCE_TAGS: Tuple[str, ...] = (
    "LAWFUL_STATUTORY_ACT",
    "UNLAWFUL_ADMIN_ACT",
    "DATA_ERROR_OR_OMISSION",
    "INTERPRETIVE_DISPUTE_BRANCH",
)

ENGINE_IDS: Tuple[str, ...] = (
    "ENGINE_A",
    "ENGINE_B",
    "ENGINE_C",
    "ENGINE_D",
    "ENGINE_E",
    "ENGINE_F",
)

ENGINE_DESCRIPTIONS: Dict[str, str] = {
    "ENGINE_A": "Border-Gate, Territorial Containment, Exclave & Open-Interface Asymmetries",
    "ENGINE_B": "Multi-Database Desync (EES / SIS / MID / Eurodac) & Status-Clock Collisions",
    "ENGINE_C": "Non-Uniform Mobility, Provisional Renewal & Departure-Lapse Traps",
    "ENGINE_D": "EU vs National Directive Collisions, Protocol 21/22, AFMP/WA & Bilateral Fractures",
    "ENGINE_E": "Remedies, Automatic vs Discretionary Suspensive Effect & Authority-Split Fractures",
    "ENGINE_F": "Transition Ordering, Exclave Transit Order & Non-Commutativity Paradoxes",
}

KNOWN_PROBE_MECHANISMS: Dict[str, str] = {
    "EES_ART35_6_DAY91_IN_COUNTRY_PERMIT_OVERSTAY": "PROBE_1_EES_ART35_6_DAY91_OVERSTAY",
    "SIS_ART24_ALERT_VS_OTHER_MS_RP_SYNC_LAG": "PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL",
    "PASSPORT_TRANSLIT_MID_ETIAS_LOCKOUT": "PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT",
    "MID_TRANSLIT_CROSS_BORDER_IDENTITY_COLLISION": "PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT",
    "NON_COMMUTATIVE_EES_ERASURE_VS_SIS_CHECK": "PROBE_4_LEAN_P5_NON_COMMUTATIVITY",
    "JUXTAPOSED_OR_CARRIER_PREBOARD_DENIAL": "PROBE_5_CARRIER_PREBOARD_RYANAIR_DENIAL",
    "PROVISIONAL_RENEWAL_REENTRY_BLOCK": "PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY",
    "PROVISIONAL_OR_PERMIT_LAPSE_ON_EXIT": "PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY",
    "NON_SCHENGEN_SINGLE_ENTRY_EXHAUSTION": "PROBE_7_CYPRUS_DEC565_VISA_EXHAUSTION",
    "OPEN_INTERFACE_EES_FALSE_OVERSTAY": "PROBE_8_MICROSTATE_AND_FAROE_MISSING_EES_EXIT_OVERSTAY",
    "SCREENING_NON_ENTRY_EURODAC_EES_SPLIT": "PROBE_9_SCREENING_NON_ENTRY_FICTION_EURODAC_EES_SPLIT",
    "ART6_3_GAINFUL_ACTIVITY_FRACTURE": "PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2",
    "SOYSAL_STANDSTILL_CARRIER_FRACTURE": "PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2",
    "CISA_ART20_2C_HUB_EXIT_TRAP": "PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2",
}


def _z3_lookup_bool(j_var: z3.ArithRef, profiles: List[JurisdictionProfile], attr: str) -> z3.BoolRef:
    expr: z3.BoolRef = z3.BoolVal(bool(getattr(profiles[-1], attr)))
    for p in reversed(profiles[:-1]):
        expr = z3.If(j_var == p.idx, z3.BoolVal(bool(getattr(p, attr))), expr)
    return expr


def _z3_lookup_int(j_var: z3.ArithRef, profiles: List[JurisdictionProfile], attr: str) -> z3.ArithRef:
    expr: z3.ArithRef = z3.IntVal(int(getattr(profiles[-1], attr)))
    for p in reversed(profiles[:-1]):
        expr = z3.If(j_var == p.idx, z3.IntVal(int(getattr(p, attr))), expr)
    return expr


def classify_discovery(
    engine_id: str,
    mechanism: str,
    origin_profile: JurisdictionProfile,
    dest_profile: JurisdictionProfile,
) -> Tuple[str, Optional[str]]:
    """
    Post-hoc tagger classifying a discovered structural family as either
    CONFIRMS_KNOWN_PROBE(PROBE_k) or NOVEL_DISCOVERY outside Probes 1-10.
    NOTE: Never used inside Z3 queries — strictly post-discovery classification!
    """
    # Mechanisms completely outside Probes 1-10 are always NOVEL_DISCOVERY.
    if mechanism not in KNOWN_PROBE_MECHANISMS:
        return "NOVEL_DISCOVERY", None

    # Refinements within mechanisms where Z3 uncovered a new jurisdictional regime
    # beyond what Probes 1-10 tested:
    if mechanism == "OPEN_INTERFACE_EES_FALSE_OVERSTAY" and dest_profile.has_manual_ees_exit_remedy:
        return "NOVEL_DISCOVERY", None
    if mechanism == "SIS_ART24_ALERT_VS_OTHER_MS_RP_SYNC_LAG" and not dest_profile.is_full_schengen:
        return "NOVEL_DISCOVERY", None
    if mechanism == "PROVISIONAL_OR_PERMIT_LAPSE_ON_EXIT" and not origin_profile.is_full_schengen:
        return "NOVEL_DISCOVERY", None
    if mechanism == "NON_SCHENGEN_SINGLE_ENTRY_EXHAUSTION" and not dest_profile.unilateral_schengen_visa_dec565:
        return "NOVEL_DISCOVERY", None

    return "CONFIRMS_KNOWN_PROBE", KNOWN_PROBE_MECHANISMS[mechanism]


def evaluate_state_python(
    assignment: Dict[str, Any],
    profiles: List[JurisdictionProfile],
) -> Dict[str, Any]:
    """
    Completely independent Python Reference Evaluator (zero Z3 dependency)
    mirroring every single encoded legal rule for 100% differential testing.
    """
    o = profiles[assignment["origin_j"]]
    t = profiles[assignment["transit_j"]]
    d = profiles[assignment["dest_j"]]

    tc = assignment["traveler_class"]
    dc = assignment["doc_class"]
    am = assignment["action_mode"]
    stay_days = assignment["stay_days"]
    has_sis_alert = assignment["has_sis_alert"]
    sis_diff_ms = assignment["sis_alert_ms_differs_from_rp"]
    sis_consult_done = assignment["sis_consultation_completed"]
    ees_entry = assignment["ees_entry_logged"]
    ees_exit = assignment["ees_exit_logged"]
    mid_red = assignment["mid_red_link_translit"]
    carrier_gate = assignment["carrier_uniform_gate"]
    int_ctrl = assignment["internal_border_ctrl_active"]
    unemp_days = assignment["unemployment_days"]
    has_local_permit = assignment["has_special_local_permit"]
    manual_remedy = assignment["manual_ees_remedy_used"]
    direct_home_bcp = assignment["reentry_via_direct_home_bcp"]
    sep_return_visa = assignment["has_separate_return_visa"]

    # Legal pairing predicates (domain coherence)
    pair_annex1_visa_or_permit = (tc == 0) and (dc in (0, 1, 3, 4, 6))
    pair_annex2_etias = (tc == 1) and (dc == 2)
    pair_turkish_soysal = (tc == 2) and (dc == 8)
    pair_dir2004_38 = (tc == 3) and (dc == 5)
    pair_wa_afmp = (tc == 4) and (dc in (6, 7))
    pair_micro_art2_3_g = (tc == 5) and (dc in (1, 2, 6))
    pair_asylum_screening = (tc == 6) and (dc == 8)
    coherent_doc_class = (
        pair_annex1_visa_or_permit
        or pair_annex2_etias
        or pair_turkish_soysal
        or pair_dir2004_38
        or pair_wa_afmp
        or pair_micro_art2_3_g
        or pair_asylum_screening
    )

    # Derived legal mechanisms (pure Python, exact mirror of Z3 encoding)
    # --- ENGINE A ---
    m_a1_open_interface_false_overstay = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.is_full_schengen
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.has_open_unchecked_schengen_interface
        and (not d.is_full_schengen)
        and ees_entry
        and (not ees_exit)
        and (stay_days == 91)
        and (am == 0)
        and has_local_permit
        and (not manual_remedy)
        and (((tc == 0) and (dc == 1)) or ((tc == 1) and (dc == 2)))
    )

    m_a2_exclave_surrounded_transit_trap = (
        o.is_surrounded_exclave_requiring_non_home_transit
        and (t.idx == o.surrounding_transit_idx)
        and (d.idx == o.idx)
        and (am == 0)
        and (tc == 0)
        and (dc == 4)
        and (not sep_return_visa)
        and (
            (o.provisional_reentry_mode == 2)
            or ((o.provisional_reentry_mode == 1) and int_ctrl)
        )
    )

    m_a3_open_eu_or_to_oct_land_border_bypass = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.has_open_eu_to_oct_land_border
        and d.has_open_eu_to_oct_land_border
        and (am == 0)
        and (not ees_entry)
        and (not ees_exit)
        and (tc == 0)
        and (dc == 6)
    )

    m_a4_territorial_exit_containment_trap = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and (am == 0)
        and (tc == 0)
        and (dc == 0)
        and (
            (o.is_full_schengen and (not o.has_open_unchecked_schengen_interface) and (not o.special_entry_permit_derogation) and d.territorial_exit_check_to_mainland_schengen and (not d.is_eu_ms))
            or (o.territorial_exit_check_to_mainland_schengen and o.is_eu_ms and d.is_full_schengen and (not d.has_open_unchecked_schengen_interface) and (not d.special_entry_permit_derogation))
        )
    )

    m_a5_monastic_derogation_access_block = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.is_full_schengen
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.special_entry_permit_derogation
        and (am == 0)
        and (tc == 3)
        and (dc == 5)
        and (not has_local_permit)
    )

    m_a6_juxtaposed_or_carrier_preboard_denial = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.has_juxtaposed_or_cta_border
        and d.is_full_schengen
        and (am == 0)
        and carrier_gate
        and (
            ((tc == 3) and (dc == 5))
            or ((tc == 4) and (dc == 6) and o.afmp_or_wa_applies)
        )
    )

    m_a7_gibraltar_exempt_card_ees_misreg = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.gibraltar_2026_es_annex22_card
        and d.is_full_schengen
        and (am == 0)
        and (tc == 4)
        and (dc == 7)
        and ees_entry
    )

    # --- ENGINE B ---
    m_b1_ees_art35_6_day91_overstay = (
        (o.idx == d.idx)
        and (t.idx == o.idx)
        and o.is_ees_active
        and (not o.has_open_unchecked_schengen_interface)
        and d.is_full_schengen
        and (am == 7)
        and (stay_days == 91)
        and ees_entry
        and (not ees_exit)
        and (not manual_remedy)
        and (((tc == 0) and (dc == 0)) or ((tc == 1) and (dc == 2)))
    )

    m_b2_sis_art24_vs_other_ms_rp_sync_lag = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and (am == 0)
        and (tc == 0)
        and (dc == 3)
        and o.is_full_schengen
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and has_sis_alert
        and sis_diff_ms
        and (not sis_consult_done)
        and (
            (d.is_full_schengen and (not d.has_open_unchecked_schengen_interface) and (not d.special_entry_permit_derogation))
            or d.unilateral_schengen_visa_dec565
            or d.has_manual_ees_exit_remedy
        )
    )

    m_b3_passport_translit_mid_lockout = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.is_ees_active
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.is_ees_active
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (am == 5)
        and mid_red
        and (tc == 1)
        and (dc == 2)
    )

    m_b4_screening_non_entry_eurodac_ees_split = (
        (o.idx == d.idx)
        and (t.idx == o.idx)
        and d.is_eu_ms
        and d.is_ees_active
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (am == 4)
        and (tc == 6)
        and (dc == 8)
        and (not ees_entry)
    )

    # --- ENGINE C ---
    m_c1_provisional_renewal_reentry_block = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and (am == 0)
        and (tc == 0)
        and (dc == 4)
        and (not sep_return_visa)
        and o.is_full_schengen
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.is_full_schengen
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (
            (o.provisional_reentry_mode == 0)
            or ((o.provisional_reentry_mode == 2) and (not direct_home_bcp))
        )
    )

    m_c2_provisional_or_permit_lapse_on_exit = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and (am == 0)
        and (tc == 0)
        and (o.provisional_reentry_mode == 3)
        and (not sep_return_visa)
        and (
            (o.is_full_schengen and d.is_full_schengen and (not d.has_open_unchecked_schengen_interface) and (not d.special_entry_permit_derogation) and (dc == 4))
            or ((not o.is_full_schengen) and (dc == 6) and d.is_full_schengen and (not d.has_open_unchecked_schengen_interface) and (not d.special_entry_permit_derogation))
        )
    )

    m_c3_non_schengen_single_entry_exhaustion = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.is_full_schengen
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and (not d.is_full_schengen)
        and (am == 0)
        and (tc == 0)
        and (dc == 0)
        and (
            d.unilateral_schengen_visa_dec565
            or d.territorial_exit_check_to_mainland_schengen
            or d.has_open_eu_to_oct_land_border
            or d.has_open_unchecked_schengen_interface
        )
    )

    m_c4_non_schengen_permit_no_cisa21 = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and (not o.is_full_schengen)
        and (not o.afmp_or_wa_applies)
        and (not o.has_open_unchecked_schengen_interface)
        and (o.provisional_reentry_mode != 3)
        and (not o.territorial_exit_check_to_mainland_schengen)
        and (o.archetype_idx != 10)  # exclude BILATERAL_INTERFACE (not a permit issuer)
        and d.is_full_schengen
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (am == 0)
        and (tc == 0)
        and (dc == 6)
    )

    m_c5_dk_fo_d_visa_vs_rp_asymmetry = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.is_full_schengen
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and (not d.is_eu_ms)
        and (not d.is_full_schengen)
        and d.has_open_unchecked_schengen_interface
        and (not d.has_manual_ees_exit_remedy)
        and (not d.art2_3_g_microstate_national_exempt)
        and (am == 0)
        and (tc == 0)
        and (dc == 1)
        and (not has_local_permit)
    )

    # --- ENGINE D ---
    m_d1_art6_3_gainful_activity_fracture = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.is_full_schengen
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.is_full_schengen
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and d.art6_3_gainful_visa_derogation
        and (am == 1)
        and (tc == 1)
        and (dc == 2)
        and (not has_local_permit)
    )

    m_d2_soysal_standstill_carrier_fracture = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and (not o.is_full_schengen)
        and d.soysal_standstill_bound
        and (not d.has_open_unchecked_schengen_interface)
        and (am == 1)
        and (tc == 2)
        and (dc == 8)
        and carrier_gate
    )

    m_d3_cisa_art20_2c_hub_exit_trap = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.has_cisa_art20_2_bilateral_ext
        and (not o.has_open_unchecked_schengen_interface)
        and d.is_full_schengen
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (am == 6)
        and (stay_days == 105)
        and (tc == 1)
        and (dc == 2)
    )

    m_d4_single_permit_2024_1233_unemployment_clash = (
        (o.idx == d.idx)
        and (t.idx == o.idx)
        and d.eu_tcn_migration_directives_apply
        and d.single_permit_2024_1233_unemployment_clash
        and (am == 3)
        and (unemp_days == 75)
        and (tc == 0)
        and (dc == 3)
    )

    m_d5_protocol22_or_assoc_directive_non_applicability = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.eu_tcn_migration_directives_apply
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.is_full_schengen
        and (not d.eu_tcn_migration_directives_apply)
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (d.archetype_idx != 5)  # exclude MC microstate
        and (am == 1)
        and (tc == 0)
        and (dc == 3)
    )

    m_d6_afmp_or_wa_vs_dir2004_38_card_split = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.dir_2004_38_applies
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.afmp_or_wa_applies
        and (not d.dir_2004_38_applies)
        and (am == 0)
        and (tc == 3)
        and (dc == 5)
    )

    # --- ENGINE E ---
    m_e1_no_auto_suspensive_removal_exposure = (
        (o.idx == d.idx)
        and (t.idx == o.idx)
        and (d.is_eu_ms or d.is_full_schengen)
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (not d.appeal_auto_suspensive_return)
        and (am == 2)
        and (tc == 0)
        and (dc == 4)
    )

    m_e2_cross_border_suspensive_mobility_strip = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.appeal_auto_suspensive_return
        and o.is_full_schengen
        and (not o.has_open_unchecked_schengen_interface)
        and (o.provisional_reentry_mode == 0)
        and d.is_full_schengen
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (am == 2)
        and (tc == 0)
        and (dc == 4)
    )

    # --- ENGINE F ---
    m_f1_non_commutative_ees_erasure_vs_sis = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.is_ees_active
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.is_ees_active
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (am == 7)
        and (stay_days == 91)
        and has_sis_alert
        and sis_diff_ms
        and (tc == 0)
        and (dc == 3)
    )

    m_f2_exclave_direct_bcp_vs_transit_order_paradox = (
        o.is_surrounded_exclave_requiring_non_home_transit
        and (t.idx == o.surrounding_transit_idx)
        and (d.idx != o.idx)
        and (d.idx != t.idx)
        and d.is_full_schengen
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (o.provisional_reentry_mode == 2)
        and (am == 0)
        and (tc == 0)
        and (dc == 4)
        and (not sep_return_visa)
    )

    m_f3_territorial_exit_order_single_entry_paradox = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.is_full_schengen
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.territorial_exit_check_to_mainland_schengen
        and (am == 0)
        and (tc == 0)
        and (dc == 0)
    )

    m_f4_mid_translit_cross_border_identity_collision = (
        (o.idx != d.idx)
        and (t.idx == o.idx)
        and o.is_ees_active
        and (not o.has_open_unchecked_schengen_interface)
        and (not o.special_entry_permit_derogation)
        and d.is_ees_active
        and (not d.has_open_unchecked_schengen_interface)
        and (not d.special_entry_permit_derogation)
        and (am == 5)
        and mid_red
        and (tc == 1)
        and (dc == 2)
    )

    flags: Dict[str, bool] = {
        "coherent_doc_class": coherent_doc_class,
        "OPEN_INTERFACE_EES_FALSE_OVERSTAY": m_a1_open_interface_false_overstay,
        "EXCLAVE_SURROUNDED_TRANSIT_TRAP": m_a2_exclave_surrounded_transit_trap,
        "OPEN_EU_OR_TO_OCT_LAND_BORDER_BYPASS": m_a3_open_eu_or_to_oct_land_border_bypass,
        "TERRITORIAL_EXIT_CHECK_CONTAINMENT_OR_SINGLE_ENTRY_TRAP": m_a4_territorial_exit_containment_trap,
        "MONASTIC_DEROGATION_ACCESS_BLOCK": m_a5_monastic_derogation_access_block,
        "JUXTAPOSED_OR_CARRIER_PREBOARD_DENIAL": m_a6_juxtaposed_or_carrier_preboard_denial,
        "GIBRALTAR_2026_EXEMPT_CARD_EES_MISREGISTRATION": m_a7_gibraltar_exempt_card_ees_misreg,
        "EES_ART35_6_DAY91_IN_COUNTRY_PERMIT_OVERSTAY": m_b1_ees_art35_6_day91_overstay,
        "SIS_ART24_ALERT_VS_OTHER_MS_RP_SYNC_LAG": m_b2_sis_art24_vs_other_ms_rp_sync_lag,
        "PASSPORT_TRANSLIT_MID_ETIAS_LOCKOUT": m_b3_passport_translit_mid_lockout,
        "SCREENING_NON_ENTRY_EURODAC_EES_SPLIT": m_b4_screening_non_entry_eurodac_ees_split,
        "PROVISIONAL_RENEWAL_REENTRY_BLOCK": m_c1_provisional_renewal_reentry_block,
        "PROVISIONAL_OR_PERMIT_LAPSE_ON_EXIT": m_c2_provisional_or_permit_lapse_on_exit,
        "NON_SCHENGEN_SINGLE_ENTRY_EXHAUSTION": m_c3_non_schengen_single_entry_exhaustion,
        "NON_SCHENGEN_EU_OR_OCT_PERMIT_NO_CISA21": m_c4_non_schengen_permit_no_cisa21,
        "DK_FO_2026_D_VISA_VS_RP_ASYMMETRY": m_c5_dk_fo_d_visa_vs_rp_asymmetry,
        "ART6_3_GAINFUL_ACTIVITY_FRACTURE": m_d1_art6_3_gainful_activity_fracture,
        "SOYSAL_STANDSTILL_CARRIER_FRACTURE": m_d2_soysal_standstill_carrier_fracture,
        "CISA_ART20_2C_HUB_EXIT_TRAP": m_d3_cisa_art20_2c_hub_exit_trap,
        "SINGLE_PERMIT_2024_1233_UNEMPLOYMENT_CLASH": m_d4_single_permit_2024_1233_unemployment_clash,
        "PROTOCOL_22_OR_ASSOC_DIRECTIVE_NON_APPLICABILITY": m_d5_protocol22_or_assoc_directive_non_applicability,
        "AFMP_OR_WA_VS_DIR2004_38_CARD_SPLIT": m_d6_afmp_or_wa_vs_dir2004_38_card_split,
        "NO_AUTO_SUSPENSIVE_REMOVAL_EXPOSURE": m_e1_no_auto_suspensive_removal_exposure,
        "CROSS_BORDER_SUSPENSIVE_MOBILITY_STRIP": m_e2_cross_border_suspensive_mobility_strip,
        "NON_COMMUTATIVE_EES_ERASURE_VS_SIS_CHECK": m_f1_non_commutative_ees_erasure_vs_sis,
        "EXCLAVE_DIRECT_BCP_VS_TRANSIT_ORDER_PARADOX": m_f2_exclave_direct_bcp_vs_transit_order_paradox,
        "TERRITORIAL_EXIT_ORDER_SINGLE_ENTRY_PARADOX": m_f3_territorial_exit_order_single_entry_paradox,
        "MID_TRANSLIT_CROSS_BORDER_IDENTITY_COLLISION": m_f4_mid_translit_cross_border_identity_collision,
    }

    engine_flags = {
        "ENGINE_A": coherent_doc_class and (
            m_a1_open_interface_false_overstay
            or m_a2_exclave_surrounded_transit_trap
            or m_a3_open_eu_or_to_oct_land_border_bypass
            or m_a4_territorial_exit_containment_trap
            or m_a5_monastic_derogation_access_block
            or m_a6_juxtaposed_or_carrier_preboard_denial
            or m_a7_gibraltar_exempt_card_ees_misreg
        ),
        "ENGINE_B": coherent_doc_class and (
            m_b1_ees_art35_6_day91_overstay
            or m_b2_sis_art24_vs_other_ms_rp_sync_lag
            or m_b3_passport_translit_mid_lockout
            or m_b4_screening_non_entry_eurodac_ees_split
        ),
        "ENGINE_C": coherent_doc_class and (
            m_c1_provisional_renewal_reentry_block
            or m_c2_provisional_or_permit_lapse_on_exit
            or m_c3_non_schengen_single_entry_exhaustion
            or m_c4_non_schengen_permit_no_cisa21
            or m_c5_dk_fo_d_visa_vs_rp_asymmetry
        ),
        "ENGINE_D": coherent_doc_class and (
            m_d1_art6_3_gainful_activity_fracture
            or m_d2_soysal_standstill_carrier_fracture
            or m_d3_cisa_art20_2c_hub_exit_trap
            or m_d4_single_permit_2024_1233_unemployment_clash
            or m_d5_protocol22_or_assoc_directive_non_applicability
            or m_d6_afmp_or_wa_vs_dir2004_38_card_split
        ),
        "ENGINE_E": coherent_doc_class and (
            m_e1_no_auto_suspensive_removal_exposure
            or m_e2_cross_border_suspensive_mobility_strip
        ),
        "ENGINE_F": coherent_doc_class and (
            m_f1_non_commutative_ees_erasure_vs_sis
            or m_f2_exclave_direct_bcp_vs_transit_order_paradox
            or m_f3_territorial_exit_order_single_entry_paradox
            or m_f4_mid_translit_cross_border_identity_collision
        ),
    }

    return {
        "flags": flags,
        "engine_flags": engine_flags,
        "any_anomaly": any(engine_flags.values()),
    }


def build_unified_z3_model(
    profiles: List[JurisdictionProfile],
) -> Tuple[
    z3.Solver,
    Dict[str, Any],
    Dict[str, z3.BoolRef],
    Dict[str, z3.BoolRef],
    Dict[str, z3.BoolRef],
    Dict[str, Callable[[z3.ArithRef], Any]],
]:
    """
    Construct the unified 50-jurisdiction Z3 symbolic model.
    ZERO country codes or probe names appear anywhere inside Z3 assertions.
    """
    n = len(profiles)
    s = z3.Solver()

    origin_j = z3.Int("origin_j")
    transit_j = z3.Int("transit_j")
    dest_j = z3.Int("dest_j")
    traveler_class = z3.Int("traveler_class")
    doc_class = z3.Int("doc_class")
    action_mode = z3.Int("action_mode")
    stay_days = z3.Int("stay_days")
    has_sis_alert = z3.Bool("has_sis_alert")
    sis_diff_ms = z3.Bool("sis_alert_ms_differs_from_rp")
    sis_consult_done = z3.Bool("sis_consultation_completed")
    ees_entry = z3.Bool("ees_entry_logged")
    ees_exit = z3.Bool("ees_exit_logged")
    mid_red = z3.Bool("mid_red_link_translit")
    carrier_gate = z3.Bool("carrier_uniform_gate")
    int_ctrl = z3.Bool("internal_border_ctrl_active")
    unemp_days = z3.Int("unemployment_days")
    has_local_permit = z3.Bool("has_special_local_permit")
    manual_remedy = z3.Bool("manual_ees_remedy_used")
    direct_home_bcp = z3.Bool("reentry_via_direct_home_bcp")
    sep_return_visa = z3.Bool("has_separate_return_visa")

    # Domain bounds
    s.add(origin_j >= 0, origin_j < n)
    s.add(transit_j >= 0, transit_j < n)
    s.add(dest_j >= 0, dest_j < n)
    s.add(traveler_class >= 0, traveler_class < len(TRAVELER_CLASSES))
    s.add(doc_class >= 0, doc_class < len(DOC_CLASSES))
    s.add(action_mode >= 0, action_mode < len(ACTION_MODES))
    s.add(z3.Or(stay_days == 10, stay_days == 45, stay_days == 91, stay_days == 105))
    s.add(z3.Or(unemp_days == 0, unemp_days == 45, unemp_days == 75, unemp_days == 100))

    # Symbolic attribute lookups over [0..49]
    def mk_b(attr: str) -> Callable[[z3.ArithRef], z3.BoolRef]:
        return lambda j, a=attr: _z3_lookup_bool(j, profiles, a)

    def mk_i(attr: str) -> Callable[[z3.ArithRef], z3.ArithRef]:
        return lambda j, a=attr: _z3_lookup_int(j, profiles, a)

    arch_idx = mk_i("archetype_idx")
    is_eu_ms = mk_b("is_eu_ms")
    is_full_schengen = mk_b("is_full_schengen")
    is_ees_active = mk_b("is_ees_active")
    dir_2004_38_applies = mk_b("dir_2004_38_applies")
    afmp_or_wa_applies = mk_b("afmp_or_wa_applies")
    eu_tcn_directives = mk_b("eu_tcn_migration_directives_apply")
    has_open_unchecked = mk_b("has_open_unchecked_schengen_interface")
    has_manual_ees_remedy = mk_b("has_manual_ees_exit_remedy")
    art2_3_g_exempt = mk_b("art2_3_g_microstate_national_exempt")
    dec565 = mk_b("unilateral_schengen_visa_dec565")
    gi_annex22 = mk_b("gibraltar_2026_es_annex22_card")
    has_juxt_cta = mk_b("has_juxtaposed_or_cta_border")
    terr_exit_check = mk_b("territorial_exit_check_to_mainland_schengen")
    monastic_derog = mk_b("special_entry_permit_derogation")
    is_surrounded = mk_b("is_surrounded_exclave_requiring_non_home_transit")
    surrounding_idx = mk_i("surrounding_transit_idx")
    open_eu_oct_border = mk_b("has_open_eu_to_oct_land_border")
    prov_reentry_mode = mk_i("provisional_reentry_mode")
    auto_suspensive = mk_b("appeal_auto_suspensive_return")
    art6_3 = mk_b("art6_3_gainful_visa_derogation")
    soysal_bound = mk_b("soysal_standstill_bound")
    cisa20_2 = mk_b("has_cisa_art20_2_bilateral_ext")
    sp_2024_clash = mk_b("single_permit_2024_1233_unemployment_clash")

    # Document / traveler coherence
    coherent_doc_class = z3.Or(
        z3.And(traveler_class == 0, z3.Or(doc_class == 0, doc_class == 1, doc_class == 3, doc_class == 4, doc_class == 6)),
        z3.And(traveler_class == 1, doc_class == 2),
        z3.And(traveler_class == 2, doc_class == 8),
        z3.And(traveler_class == 3, doc_class == 5),
        z3.And(traveler_class == 4, z3.Or(doc_class == 6, doc_class == 7)),
        z3.And(traveler_class == 5, z3.Or(doc_class == 1, doc_class == 2, doc_class == 6)),
        z3.And(traveler_class == 6, doc_class == 8),
    )
    s.add(coherent_doc_class)

    # --- ENGINE A ---
    m_a1 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        is_full_schengen(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        has_open_unchecked(dest_j),
        z3.Not(is_full_schengen(dest_j)),
        ees_entry,
        z3.Not(ees_exit),
        stay_days == 91,
        action_mode == 0,
        has_local_permit,
        z3.Not(manual_remedy),
        z3.Or(z3.And(traveler_class == 0, doc_class == 1), z3.And(traveler_class == 1, doc_class == 2)),
    )

    m_a2 = z3.And(
        is_surrounded(origin_j),
        transit_j == surrounding_idx(origin_j),
        dest_j == origin_j,
        action_mode == 0,
        traveler_class == 0,
        doc_class == 4,
        z3.Not(sep_return_visa),
        z3.Or(
            prov_reentry_mode(origin_j) == 2,
            z3.And(prov_reentry_mode(origin_j) == 1, int_ctrl),
        ),
    )

    m_a3 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        open_eu_oct_border(origin_j),
        open_eu_oct_border(dest_j),
        action_mode == 0,
        z3.Not(ees_entry),
        z3.Not(ees_exit),
        traveler_class == 0,
        doc_class == 6,
    )

    m_a4 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        action_mode == 0,
        traveler_class == 0,
        doc_class == 0,
        z3.Or(
            z3.And(is_full_schengen(origin_j), z3.Not(has_open_unchecked(origin_j)), z3.Not(monastic_derog(origin_j)), terr_exit_check(dest_j), z3.Not(is_eu_ms(dest_j))),
            z3.And(terr_exit_check(origin_j), is_eu_ms(origin_j), is_full_schengen(dest_j), z3.Not(has_open_unchecked(dest_j)), z3.Not(monastic_derog(dest_j))),
        ),
    )

    m_a5 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        is_full_schengen(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        monastic_derog(dest_j),
        action_mode == 0,
        traveler_class == 3,
        doc_class == 5,
        z3.Not(has_local_permit),
    )

    m_a6 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        has_juxt_cta(origin_j),
        is_full_schengen(dest_j),
        action_mode == 0,
        carrier_gate,
        z3.Or(
            z3.And(traveler_class == 3, doc_class == 5),
            z3.And(traveler_class == 4, doc_class == 6, afmp_or_wa_applies(origin_j)),
        ),
    )

    m_a7 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        gi_annex22(origin_j),
        is_full_schengen(dest_j),
        action_mode == 0,
        traveler_class == 4,
        doc_class == 7,
        ees_entry,
    )

    # --- ENGINE B ---
    m_b1 = z3.And(
        origin_j == dest_j,
        transit_j == origin_j,
        is_ees_active(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        is_full_schengen(dest_j),
        action_mode == 7,
        stay_days == 91,
        ees_entry,
        z3.Not(ees_exit),
        z3.Not(manual_remedy),
        z3.Or(z3.And(traveler_class == 0, doc_class == 0), z3.And(traveler_class == 1, doc_class == 2)),
    )

    m_b2 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        action_mode == 0,
        traveler_class == 0,
        doc_class == 3,
        is_full_schengen(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        has_sis_alert,
        sis_diff_ms,
        z3.Not(sis_consult_done),
        z3.Or(
            z3.And(is_full_schengen(dest_j), z3.Not(has_open_unchecked(dest_j)), z3.Not(monastic_derog(dest_j))),
            dec565(dest_j),
            has_manual_ees_remedy(dest_j),
        ),
    )

    m_b3 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        is_ees_active(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        is_ees_active(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        action_mode == 5,
        mid_red,
        traveler_class == 1,
        doc_class == 2,
    )

    m_b4 = z3.And(
        origin_j == dest_j,
        transit_j == origin_j,
        is_eu_ms(dest_j),
        is_ees_active(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        action_mode == 4,
        traveler_class == 6,
        doc_class == 8,
        z3.Not(ees_entry),
    )

    # --- ENGINE C ---
    m_c1 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        action_mode == 0,
        traveler_class == 0,
        doc_class == 4,
        z3.Not(sep_return_visa),
        is_full_schengen(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        is_full_schengen(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        z3.Or(
            prov_reentry_mode(origin_j) == 0,
            z3.And(prov_reentry_mode(origin_j) == 2, z3.Not(direct_home_bcp)),
        ),
    )

    m_c2 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        action_mode == 0,
        traveler_class == 0,
        prov_reentry_mode(origin_j) == 3,
        z3.Not(sep_return_visa),
        z3.Or(
            z3.And(is_full_schengen(origin_j), is_full_schengen(dest_j), z3.Not(has_open_unchecked(dest_j)), z3.Not(monastic_derog(dest_j)), doc_class == 4),
            z3.And(z3.Not(is_full_schengen(origin_j)), doc_class == 6, is_full_schengen(dest_j), z3.Not(has_open_unchecked(dest_j)), z3.Not(monastic_derog(dest_j))),
        ),
    )

    m_c3 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        is_full_schengen(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        z3.Not(is_full_schengen(dest_j)),
        action_mode == 0,
        traveler_class == 0,
        doc_class == 0,
        z3.Or(
            dec565(dest_j),
            terr_exit_check(dest_j),
            open_eu_oct_border(dest_j),
            has_open_unchecked(dest_j),
        ),
    )

    m_c4 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        z3.Not(is_full_schengen(origin_j)),
        z3.Not(afmp_or_wa_applies(origin_j)),
        z3.Not(has_open_unchecked(origin_j)),
        prov_reentry_mode(origin_j) != 3,
        z3.Not(terr_exit_check(origin_j)),
        arch_idx(origin_j) != 10,
        is_full_schengen(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        action_mode == 0,
        traveler_class == 0,
        doc_class == 6,
    )

    m_c5 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        is_full_schengen(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        z3.Not(is_eu_ms(dest_j)),
        z3.Not(is_full_schengen(dest_j)),
        has_open_unchecked(dest_j),
        z3.Not(has_manual_ees_remedy(dest_j)),
        z3.Not(art2_3_g_exempt(dest_j)),
        action_mode == 0,
        traveler_class == 0,
        doc_class == 1,
        z3.Not(has_local_permit),
    )

    # --- ENGINE D ---
    m_d1 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        is_full_schengen(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        is_full_schengen(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        art6_3(dest_j),
        action_mode == 1,
        traveler_class == 1,
        doc_class == 2,
        z3.Not(has_local_permit),
    )

    m_d2 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        z3.Not(is_full_schengen(origin_j)),
        soysal_bound(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        action_mode == 1,
        traveler_class == 2,
        doc_class == 8,
        carrier_gate,
    )

    m_d3 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        cisa20_2(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        is_full_schengen(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        action_mode == 6,
        stay_days == 105,
        traveler_class == 1,
        doc_class == 2,
    )

    m_d4 = z3.And(
        origin_j == dest_j,
        transit_j == origin_j,
        eu_tcn_directives(dest_j),
        sp_2024_clash(dest_j),
        action_mode == 3,
        unemp_days == 75,
        traveler_class == 0,
        doc_class == 3,
    )

    m_d5 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        eu_tcn_directives(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        is_full_schengen(dest_j),
        z3.Not(eu_tcn_directives(dest_j)),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        arch_idx(dest_j) != 5,
        action_mode == 1,
        traveler_class == 0,
        doc_class == 3,
    )

    m_d6 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        dir_2004_38_applies(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        afmp_or_wa_applies(dest_j),
        z3.Not(dir_2004_38_applies(dest_j)),
        action_mode == 0,
        traveler_class == 3,
        doc_class == 5,
    )

    # --- ENGINE E ---
    m_e1 = z3.And(
        origin_j == dest_j,
        transit_j == origin_j,
        z3.Or(is_eu_ms(dest_j), is_full_schengen(dest_j)),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        z3.Not(auto_suspensive(dest_j)),
        action_mode == 2,
        traveler_class == 0,
        doc_class == 4,
    )

    m_e2 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        auto_suspensive(origin_j),
        is_full_schengen(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        prov_reentry_mode(origin_j) == 0,
        is_full_schengen(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        action_mode == 2,
        traveler_class == 0,
        doc_class == 4,
    )

    # --- ENGINE F ---
    m_f1 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        is_ees_active(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        is_ees_active(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        action_mode == 7,
        stay_days == 91,
        has_sis_alert,
        sis_diff_ms,
        traveler_class == 0,
        doc_class == 3,
    )

    m_f2 = z3.And(
        is_surrounded(origin_j),
        transit_j == surrounding_idx(origin_j),
        dest_j != origin_j,
        dest_j != transit_j,
        is_full_schengen(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        prov_reentry_mode(origin_j) == 2,
        action_mode == 0,
        traveler_class == 0,
        doc_class == 4,
        z3.Not(sep_return_visa),
    )

    m_f3 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        is_full_schengen(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        terr_exit_check(dest_j),
        action_mode == 0,
        traveler_class == 0,
        doc_class == 0,
    )

    m_f4 = z3.And(
        origin_j != dest_j,
        transit_j == origin_j,
        is_ees_active(origin_j),
        z3.Not(has_open_unchecked(origin_j)),
        z3.Not(monastic_derog(origin_j)),
        is_ees_active(dest_j),
        z3.Not(has_open_unchecked(dest_j)),
        z3.Not(monastic_derog(dest_j)),
        action_mode == 5,
        mid_red,
        traveler_class == 1,
        doc_class == 2,
    )

    mech_exprs: Dict[str, z3.BoolRef] = {
        "OPEN_INTERFACE_EES_FALSE_OVERSTAY": m_a1,
        "EXCLAVE_SURROUNDED_TRANSIT_TRAP": m_a2,
        "OPEN_EU_OR_TO_OCT_LAND_BORDER_BYPASS": m_a3,
        "TERRITORIAL_EXIT_CHECK_CONTAINMENT_OR_SINGLE_ENTRY_TRAP": m_a4,
        "MONASTIC_DEROGATION_ACCESS_BLOCK": m_a5,
        "JUXTAPOSED_OR_CARRIER_PREBOARD_DENIAL": m_a6,
        "GIBRALTAR_2026_EXEMPT_CARD_EES_MISREGISTRATION": m_a7,
        "EES_ART35_6_DAY91_IN_COUNTRY_PERMIT_OVERSTAY": m_b1,
        "SIS_ART24_ALERT_VS_OTHER_MS_RP_SYNC_LAG": m_b2,
        "PASSPORT_TRANSLIT_MID_ETIAS_LOCKOUT": m_b3,
        "SCREENING_NON_ENTRY_EURODAC_EES_SPLIT": m_b4,
        "PROVISIONAL_RENEWAL_REENTRY_BLOCK": m_c1,
        "PROVISIONAL_OR_PERMIT_LAPSE_ON_EXIT": m_c2,
        "NON_SCHENGEN_SINGLE_ENTRY_EXHAUSTION": m_c3,
        "NON_SCHENGEN_EU_OR_OCT_PERMIT_NO_CISA21": m_c4,
        "DK_FO_2026_D_VISA_VS_RP_ASYMMETRY": m_c5,
        "ART6_3_GAINFUL_ACTIVITY_FRACTURE": m_d1,
        "SOYSAL_STANDSTILL_CARRIER_FRACTURE": m_d2,
        "CISA_ART20_2C_HUB_EXIT_TRAP": m_d3,
        "SINGLE_PERMIT_2024_1233_UNEMPLOYMENT_CLASH": m_d4,
        "PROTOCOL_22_OR_ASSOC_DIRECTIVE_NON_APPLICABILITY": m_d5,
        "AFMP_OR_WA_VS_DIR2004_38_CARD_SPLIT": m_d6,
        "NO_AUTO_SUSPENSIVE_REMOVAL_EXPOSURE": m_e1,
        "CROSS_BORDER_SUSPENSIVE_MOBILITY_STRIP": m_e2,
        "NON_COMMUTATIVE_EES_ERASURE_VS_SIS_CHECK": m_f1,
        "EXCLAVE_DIRECT_BCP_VS_TRANSIT_ORDER_PARADOX": m_f2,
        "TERRITORIAL_EXIT_ORDER_SINGLE_ENTRY_PARADOX": m_f3,
        "MID_TRANSLIT_CROSS_BORDER_IDENTITY_COLLISION": m_f4,
    }

    engine_predicates: Dict[str, z3.BoolRef] = {
        "ENGINE_A": z3.Or(m_a1, m_a2, m_a3, m_a4, m_a5, m_a6, m_a7),
        "ENGINE_B": z3.Or(m_b1, m_b2, m_b3, m_b4),
        "ENGINE_C": z3.Or(m_c1, m_c2, m_c3, m_c4, m_c5),
        "ENGINE_D": z3.Or(m_d1, m_d2, m_d3, m_d4, m_d5, m_d6),
        "ENGINE_E": z3.Or(m_e1, m_e2),
        "ENGINE_F": z3.Or(m_f1, m_f2, m_f3, m_f4),
    }

    vars_dict: Dict[str, Any] = {
        "origin_j": origin_j,
        "transit_j": transit_j,
        "dest_j": dest_j,
        "traveler_class": traveler_class,
        "doc_class": doc_class,
        "action_mode": action_mode,
        "stay_days": stay_days,
        "has_sis_alert": has_sis_alert,
        "sis_alert_ms_differs_from_rp": sis_diff_ms,
        "sis_consultation_completed": sis_consult_done,
        "ees_entry_logged": ees_entry,
        "ees_exit_logged": ees_exit,
        "mid_red_link_translit": mid_red,
        "carrier_uniform_gate": carrier_gate,
        "internal_border_ctrl_active": int_ctrl,
        "unemployment_days": unemp_days,
        "has_special_local_permit": has_local_permit,
        "manual_ees_remedy_used": manual_remedy,
        "reentry_via_direct_home_bcp": direct_home_bcp,
        "has_separate_return_visa": sep_return_visa,
    }

    derived_bools: Dict[str, z3.BoolRef] = {"coherent_doc_class": coherent_doc_class}
    derived_bools.update(mech_exprs)

    z3_fns: Dict[str, Callable[[z3.ArithRef], Any]] = {
        "archetype_idx": arch_idx,
    }

    return s, vars_dict, engine_predicates, mech_exprs, derived_bools, z3_fns


def _extract_assignment(m: z3.ModelRef, vars_dict: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for k, v in vars_dict.items():
        val = m.eval(v, model_completion=True)
        if z3.is_bool(v):
            out[k] = z3.is_true(val)
        else:
            out[k] = val.as_long()
    return out


def _verify_against_python_oracle(
    m: z3.ModelRef,
    assignment: Dict[str, Any],
    profiles: List[JurisdictionProfile],
    derived_bools: Dict[str, z3.BoolRef],
    engine_predicates: Dict[str, z3.BoolRef],
) -> None:
    py_res = evaluate_state_python(assignment, profiles)
    for name, z3_expr in derived_bools.items():
        z3_b = z3.is_true(m.eval(z3_expr, model_completion=True))
        py_b = py_res["flags"][name]
        assert z3_b == py_b, f"Z3-vs-Python mismatch on flag {name}: z3={z3_b}, py={py_b}, assign={assignment}"
    for eng_id, z3_expr in engine_predicates.items():
        z3_b = z3.is_true(m.eval(z3_expr, model_completion=True))
        py_b = py_res["engine_flags"][eng_id]
        assert z3_b == py_b, f"Z3-vs-Python mismatch on engine {eng_id}: z3={z3_b}, py={py_b}, assign={assignment}"


def _build_provenance_timestamps(engine_id: str, mech: str, o_p: JurisdictionProfile, d_p: JurisdictionProfile) -> Dict[str, Any]:
    """Explicit separation of physical crossing vs DB shadow timestamps & ActProvenance."""
    if engine_id in {"ENGINE_B", "ENGINE_F"}:
        prov = "DATA_ERROR_OR_OMISSION"
    elif engine_id == "ENGINE_D":
        prov = "INTERPRETIVE_DISPUTE_BRANCH"
    elif engine_id == "ENGINE_A" and mech == "GIBRALTAR_2026_EXEMPT_CARD_EES_MISREGISTRATION":
        prov = "DATA_ERROR_OR_OMISSION"
    else:
        prov = "LAWFUL_STATUTORY_ACT"

    return {
        "act_provenance": prov,
        "timestamps": {
            "t_physical_crossing": 1,
            "t_ees_log": 1 if (o_p.is_ees_active or d_p.is_ees_active) else None,
            "t_sis_entry": 0 if engine_id in {"ENGINE_B", "ENGINE_F"} else None,
            "t_decision_adopted": 90 if engine_id in {"ENGINE_B", "ENGINE_E"} else 0,
            "t_decision_notified": 91 if engine_id in {"ENGINE_B", "ENGINE_E"} else 0,
            "t_pre_boarding_check": 1 if mech in {"JUXTAPOSED_OR_CARRIER_PREBOARD_DENIAL", "SOYSAL_STANDSTILL_CARRIER_FRACTURE"} else None,
        },
        "physical_vs_db_layer": {
            "immutable_physical_crossing": f"{o_p.code} -> {d_p.code}",
            "mutable_db_shadow_state": "EES/SIS/MID/ETIAS/Eurodac state evaluated distinctly from physical presence",
        },
    }


def run_all_sat_engine_discovery(
    profiles: List[JurisdictionProfile],
    max_families_per_engine: int = 150,
    timeout_ms: int = 10000,
) -> Dict[str, Any]:
    """
    Execute All-SAT blocking-clause enumeration across all 6 abstract Engines
    (ENGINE_A..ENGINE_F) until UNSAT (bounded completeness) and verify 100% of
    discovered witnesses against the independent Python Reference Evaluator.
    """
    engine_mechs: Dict[str, List[str]] = {
        "ENGINE_A": [
            "OPEN_INTERFACE_EES_FALSE_OVERSTAY",
            "EXCLAVE_SURROUNDED_TRANSIT_TRAP",
            "OPEN_EU_OR_TO_OCT_LAND_BORDER_BYPASS",
            "TERRITORIAL_EXIT_CHECK_CONTAINMENT_OR_SINGLE_ENTRY_TRAP",
            "MONASTIC_DEROGATION_ACCESS_BLOCK",
            "JUXTAPOSED_OR_CARRIER_PREBOARD_DENIAL",
            "GIBRALTAR_2026_EXEMPT_CARD_EES_MISREGISTRATION",
        ],
        "ENGINE_B": [
            "EES_ART35_6_DAY91_IN_COUNTRY_PERMIT_OVERSTAY",
            "SIS_ART24_ALERT_VS_OTHER_MS_RP_SYNC_LAG",
            "PASSPORT_TRANSLIT_MID_ETIAS_LOCKOUT",
            "SCREENING_NON_ENTRY_EURODAC_EES_SPLIT",
        ],
        "ENGINE_C": [
            "PROVISIONAL_RENEWAL_REENTRY_BLOCK",
            "PROVISIONAL_OR_PERMIT_LAPSE_ON_EXIT",
            "NON_SCHENGEN_SINGLE_ENTRY_EXHAUSTION",
            "NON_SCHENGEN_EU_OR_OCT_PERMIT_NO_CISA21",
            "DK_FO_2026_D_VISA_VS_RP_ASYMMETRY",
        ],
        "ENGINE_D": [
            "ART6_3_GAINFUL_ACTIVITY_FRACTURE",
            "SOYSAL_STANDSTILL_CARRIER_FRACTURE",
            "CISA_ART20_2C_HUB_EXIT_TRAP",
            "SINGLE_PERMIT_2024_1233_UNEMPLOYMENT_CLASH",
            "PROTOCOL_22_OR_ASSOC_DIRECTIVE_NON_APPLICABILITY",
            "AFMP_OR_WA_VS_DIR2004_38_CARD_SPLIT",
        ],
        "ENGINE_E": [
            "NO_AUTO_SUSPENSIVE_REMOVAL_EXPOSURE",
            "CROSS_BORDER_SUSPENSIVE_MOBILITY_STRIP",
        ],
        "ENGINE_F": [
            "NON_COMMUTATIVE_EES_ERASURE_VS_SIS_CHECK",
            "EXCLAVE_DIRECT_BCP_VS_TRANSIT_ORDER_PARADOX",
            "TERRITORIAL_EXIT_ORDER_SINGLE_ENTRY_PARADOX",
            "MID_TRANSLIT_CROSS_BORDER_IDENTITY_COLLISION",
        ],
    }

    t0 = time.perf_counter()
    engine_results: Dict[str, Any] = {}
    all_families: List[Dict[str, Any]] = []
    unknown_count = 0
    oracle_checks = 0

    for eng_id in ENGINE_IDS:
        eng_t0 = time.perf_counter()
        s, vars_dict, engine_predicates, mech_exprs, derived_bools, z3_fns = build_unified_z3_model(profiles)
        s.set("timeout", timeout_ms)
        s.add(engine_predicates[eng_id])
        arch_fn = z3_fns["archetype_idx"]

        families: List[Dict[str, Any]] = []
        sat_count = 0
        unsat_reached = False

        for step in range(max_families_per_engine):
            res = s.check()
            if res == z3.unsat:
                unsat_reached = True
                break
            if res == z3.unknown:
                unknown_count += 1
                break

            sat_count += 1
            m = s.model()
            assign = _extract_assignment(m, vars_dict)
            _verify_against_python_oracle(m, assign, profiles, derived_bools, engine_predicates)
            oracle_checks += 1

            o_p = profiles[assign["origin_j"]]
            t_p = profiles[assign["transit_j"]]
            d_p = profiles[assign["dest_j"]]

            active_mechs = [
                mname for mname in engine_mechs[eng_id]
                if z3.is_true(m.eval(mech_exprs[mname], model_completion=True))
            ]
            assert active_mechs, f"Engine {eng_id} SAT without active mechanism!"
            primary_mech = active_mechs[0]

            novelty_tag, confirms_probe = classify_discovery(eng_id, primary_mech, o_p, d_p)
            prov_info = _build_provenance_timestamps(eng_id, primary_mech, o_p, d_p)

            sig = {
                "engine_id": eng_id,
                "conflict_mechanism": primary_mech,
                "origin_archetype": o_p.archetype,
                "transit_archetype": t_p.archetype,
                "dest_archetype": d_p.archetype,
                "traveler_class": TRAVELER_CLASSES[assign["traveler_class"]],
                "doc_class": DOC_CLASSES[assign["doc_class"]],
            }

            family_rec = {
                "family_id": f"{eng_id}_FAM_{len(families) + 1:02d}",
                "signature": sig,
                "novelty_status": novelty_tag,
                "confirms_known_probe": confirms_probe,
                "all_active_mechanisms": active_mechs,
                "witness": {
                    "origin_code": o_p.code,
                    "origin_name": o_p.name,
                    "transit_code": t_p.code,
                    "dest_code": d_p.code,
                    "dest_name": d_p.name,
                    "traveler_class": sig["traveler_class"],
                    "doc_class": sig["doc_class"],
                    "action_mode": ACTION_MODES[assign["action_mode"]],
                    "raw_assignment": assign,
                    "provenance_and_timestamps": prov_info,
                    "oracle_verified_100pct": True,
                },
            }
            families.append(family_rec)
            all_families.append(family_rec)

            # Structural blocking clause forbidding exact signature tuple
            s.add(
                z3.Not(
                    z3.And(
                        mech_exprs[primary_mech],
                        arch_fn(vars_dict["origin_j"]) == o_p.archetype_idx,
                        arch_fn(vars_dict["transit_j"]) == t_p.archetype_idx,
                        arch_fn(vars_dict["dest_j"]) == d_p.archetype_idx,
                        vars_dict["traveler_class"] == assign["traveler_class"],
                        vars_dict["doc_class"] == assign["doc_class"],
                    )
                )
            )

        eng_elapsed = round(time.perf_counter() - eng_t0, 4)
        novel_cnt = sum(1 for fam in families if fam["novelty_status"] == "NOVEL_DISCOVERY")
        known_cnt = sum(1 for fam in families if fam["novelty_status"] == "CONFIRMS_KNOWN_PROBE")

        engine_results[eng_id] = {
            "description": ENGINE_DESCRIPTIONS[eng_id],
            "sat_families_found": len(families),
            "novel_discovery_count": novel_cnt,
            "confirms_known_probe_count": known_cnt,
            "final_solver_status": "UNSAT" if unsat_reached else "CAP_OR_UNKNOWN",
            "bounded_completeness_proven": unsat_reached,
            "runtime_seconds": eng_elapsed,
            "families": families,
        }

    total_elapsed = round(time.perf_counter() - t0, 4)
    return {
        "governance_disclaimer": EXPLORATORY_DISCLAIMER,
        "rule_status": EXPLORATORY_RULE_STATUS,
        "total_runtime_seconds": total_elapsed,
        "total_families_discovered": len(all_families),
        "total_novel_discoveries": sum(1 for f in all_families if f["novelty_status"] == "NOVEL_DISCOVERY"),
        "total_confirms_known_probes": sum(1 for f in all_families if f["novelty_status"] == "CONFIRMS_KNOWN_PROBE"),
        "unknown_count": unknown_count,
        "oracle_verified_witnesses": oracle_checks,
        "oracle_agreement_pct": 100.0 if oracle_checks > 0 else 0.0,
        "engines": engine_results,
    }


def run_pairwise_50x50_scan(
    profiles: List[JurisdictionProfile],
    timeout_ms: int = 5000,
) -> Dict[str, Any]:
    """
    Exhaustive 50 x 50 = 2,500 ordered (origin_j -> dest_j) Z3 scan.
    For every ordered pair (i, k), queries Z3 whether ANY anomaly mechanism across
    ENGINE_A..ENGINE_F is SAT, verifies every SAT witness against the Python
    Reference Evaluator, and computes collision density by jurisdiction and archetype.
    """
    t0 = time.perf_counter()
    s, vars_dict, engine_predicates, mech_exprs, derived_bools, _ = build_unified_z3_model(profiles)
    s.set("timeout", timeout_ms)
    any_anomaly_expr = z3.Or(*[engine_predicates[eid] for eid in ENGINE_IDS])
    s.add(any_anomaly_expr)

    total_pairs = 0
    sat_pairs = 0
    unsat_pairs = 0
    unknown_pairs = 0
    oracle_verified = 0

    cross_border_sat_pairs = 0
    diagonal_sat_pairs = 0

    by_origin: Dict[str, int] = {p.code: 0 for p in profiles}
    by_dest: Dict[str, int] = {p.code: 0 for p in profiles}
    by_pair_involvement: Dict[str, int] = {p.code: 0 for p in profiles}
    by_archetype_pair: Dict[str, int] = {}
    colliding_pairs_sample: List[Dict[str, Any]] = []

    for o_p in profiles:
        for d_p in profiles:
            total_pairs += 1
            s.push()
            s.add(vars_dict["origin_j"] == o_p.idx, vars_dict["dest_j"] == d_p.idx)
            res = s.check()
            if res == z3.sat:
                sat_pairs += 1
                m = s.model()
                assign = _extract_assignment(m, vars_dict)
                _verify_against_python_oracle(m, assign, profiles, derived_bools, engine_predicates)
                oracle_verified += 1

                if o_p.idx == d_p.idx:
                    diagonal_sat_pairs += 1
                else:
                    cross_border_sat_pairs += 1

                by_origin[o_p.code] += 1
                by_dest[d_p.code] += 1
                by_pair_involvement[o_p.code] += 1
                if o_p.idx != d_p.idx:
                    by_pair_involvement[d_p.code] += 1

                ap_key = f"{o_p.archetype} -> {d_p.archetype}"
                by_archetype_pair[ap_key] = by_archetype_pair.get(ap_key, 0) + 1

                triggered_engines = [
                    eid for eid in ENGINE_IDS
                    if z3.is_true(m.eval(engine_predicates[eid], model_completion=True))
                ]
                triggered_mechs = [
                    mname for mname, mexpr in mech_exprs.items()
                    if z3.is_true(m.eval(mexpr, model_completion=True))
                ]
                colliding_pairs_sample.append({
                    "origin_code": o_p.code,
                    "dest_code": d_p.code,
                    "is_cross_border": o_p.idx != d_p.idx,
                    "engines": triggered_engines,
                    "sample_mechanism": triggered_mechs[0],
                })
            elif res == z3.unsat:
                unsat_pairs += 1
            else:
                unknown_pairs += 1
            s.pop()

    # Rank jurisdictions by total ordered-pair collisions (as origin + distinct dest)
    ranked_jurisdictions = sorted(
        [
            {
                "code": p.code,
                "name": p.name,
                "archetype": p.archetype,
                "as_origin_collisions": by_origin[p.code],
                "as_dest_collisions": by_dest[p.code],
                "total_distinct_pair_involvement": by_pair_involvement[p.code],
            }
            for p in profiles
        ],
        key=lambda x: (-x["total_distinct_pair_involvement"], -x["as_origin_collisions"], x["code"]),
    )

    elapsed = round(time.perf_counter() - t0, 4)
    return {
        "total_ordered_pairs_scanned": total_pairs,
        "sat_colliding_pairs": sat_pairs,
        "cross_border_sat_pairs": cross_border_sat_pairs,
        "intra_jurisdiction_diagonal_sat_pairs": diagonal_sat_pairs,
        "unsat_clean_pairs": unsat_pairs,
        "unknown_pairs": unknown_pairs,
        "oracle_verified_sat_pairs": oracle_verified,
        "oracle_agreement_pct": 100.0 if oracle_verified == sat_pairs else 0.0,
        "runtime_seconds": elapsed,
        "archetype_pair_collision_counts": dict(sorted(by_archetype_pair.items(), key=lambda kv: -kv[1])),
        "top_collision_jurisdictions": ranked_jurisdictions[:20],
        "all_jurisdiction_collision_counts": ranked_jurisdictions,
        "colliding_pairs": colliding_pairs_sample,
    }


if __name__ == "__main__":
    profs = build_jurisdiction_profiles_50()
    disc = run_all_sat_engine_discovery(profs)
    print(
        f"All-SAT Discovery: {disc['total_families_discovered']} families "
        f"({disc['total_novel_discoveries']} NOVEL_DISCOVERY, "
        f"{disc['total_confirms_known_probes']} CONFIRMS_KNOWN_PROBE), "
        f"unknown={disc['unknown_count']}, oracle={disc['oracle_agreement_pct']}%, "
        f"time={disc['total_runtime_seconds']}s"
    )
    for eid, edata in disc["engines"].items():
        print(
            f"  {eid}: {edata['sat_families_found']} families "
            f"(novel={edata['novel_discovery_count']}, known={edata['confirms_known_probe_count']}), "
            f"final={edata['final_solver_status']}, time={edata['runtime_seconds']}s"
        )
