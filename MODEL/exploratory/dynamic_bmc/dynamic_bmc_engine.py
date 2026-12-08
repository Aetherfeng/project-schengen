"""
Dynamic Multi-Step Stateful 50-Jurisdiction Z3 Bounded Model Checker v4 (Track 1 Exploratory).

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    Rule Status: HYPOTHETICAL_PENDING_REVIEW.
    Compliant with GOVERNANCE/PROJECT_CHARTER.md v2.1.0 §7 (DEC-028).

CORE DESIGN (v3 baseline inherited by v4 — Remediating ATK-30..ATK-33 / DSP-033, DSP-034, DSP-036, DSP-038..041):
    1. True Forward State Inheritance: S[0] -> E[1] -> S[1] -> ... -> E[k] -> S[k].
       S[0] is strictly clean and lawful (zero pre-seeded anomalies).
    2. 49 Physical European Jurisdictions (0..48: AT..ES-LLIVIA) from
       `jurisdiction_profiles_50.py` PLUS index 49 = `EXTERNAL_THIRD_COUNTRY` sentinel
       (NEVER `THIRD-BILAT` as a physical location).
    3. Plugs BOTH Z3 lazy cheats directly in Z3 constraints (ATK-30 / DSP-034, DSP-038):
       - Eliminates dt-splitting (`act != 0 => dt == 0`, `act == 0 => dt >= 1`, no consecutive
         WAIT_STAY, and intermediate WAIT_STAY must cross an exact statutory state boundary).
       - Eliminates location-detour / A->B->A ping-pong / S[0]-origin detours.
    4. Fixes ATK-31 (SYNC_EU_DATABASES competence & clearing stale appeal/judicial/ban flags &
       no missed_ees_window on revoked RP), ATK-32 (CISA 20(2) requires not unlawful_activity &
       REVOKE never triggers ees_false_overstay), ATK-33 (valid C-visa overrides non-Schengen receipt).
    5. Generalized Causal Minimality Verifier (`is_causally_irreducible`) resists single-step
       deletion, wait-merging deletion, contiguous 2/3-step detour collapse, and S[0]-origin
       collapse across 100% of accepted anomaly traces, plus independent Python replay oracle.
"""

from __future__ import annotations

import itertools
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import z3

_THIS_DIR = Path(__file__).resolve().parent
_FULL_SEARCH_DIR = _THIS_DIR.parent / "full_search"
if str(_FULL_SEARCH_DIR) not in sys.path:
    sys.path.insert(0, str(_FULL_SEARCH_DIR))

from jurisdiction_profiles_50 import (  # noqa: E402
    EXPLORATORY_DISCLAIMER,
    EXPLORATORY_RULE_STATUS,
    JurisdictionProfile,
    build_jurisdiction_profiles_50,
)

# ---------------------------------------------------------------------------
# Controlled Vocabularies
# ---------------------------------------------------------------------------

TRAVELER_CLASS_NAMES: Tuple[str, ...] = (
    "ANNEX_I_VISA_REQ",              # 0
    "ANNEX_II_VISA_EXEMPT",          # 1
    "TURKISH_SERVICE_PROVIDER",      # 2
    "DIR_2004_38_FAMILY_TCN",        # 3
    "WA_OR_AFMP_BENEFICIARY",        # 4
    "MICROSTATE_ART2_3_G_NATIONAL",  # 5
    "ASYLUM_SCREENING_APPLICANT",    # 6
)

VISA_TYPE_NAMES: Tuple[str, ...] = (
    "NONE",                          # 0
    "UNIFORM_C_SINGLE_ENTRY",        # 1
    "UNIFORM_C_DOUBLE_ENTRY",        # 2
    "UNIFORM_C_MULTI_ENTRY",         # 3
    "DIR2004_38_RESIDENCE_CARD",     # 4
    "GIBRALTAR_ES_ANNEX22_CARD",     # 5
)

ACTION_NAMES: Tuple[str, ...] = (
    "WAIT_STAY",                     # 0
    "ENTER_JURISDICTION",            # 1
    "EXIT_JURISDICTION",             # 2
    "APPLY_RENEWAL_OR_PERMIT",       # 3
    "GRANT_RESIDENCE_PERMIT",        # 4
    "REVOKE_PERMIT_AND_SIS_ALERT",   # 5
    "APPEAL_AND_JUDICIAL_SUSPENSION",# 6
    "SYNC_EU_DATABASES",             # 7
    "RENEW_PASSPORT_TRANSLIT_DRIFT", # 8
    "CARRIER_PRE_BOARD_CHECK",       # 9
    "GRANT_CISA20_2_BILATERAL_EXT",  # 10
    "SCREENING_OR_ASYLUM_2024_PACT", # 11
)

ACT_PROVENANCE_NAMES: Tuple[str, ...] = (
    "LAWFUL_STATUTORY_ACT",          # 0
    "UNLAWFUL_ADMIN_ACT",            # 1
    "DATA_ERROR_OR_OMISSION",        # 2
    "INTERPRETIVE_DISPUTE_BRANCH",   # 3
)

CATEGORY_NAMES: Tuple[str, ...] = (
    "LAWFUL_NORMAL_TRAJECTORY",             # 0
    "ADMIN_FRICTION_TRAJECTORY",            # 1
    "SYSTEM_DATA_ERROR_TRAJECTORY",         # 2
    "LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY",# 3
)

EXTERNAL_THIRD_COUNTRY_IDX = 49
MAX_DT_WAIT = 180
MAX_DT_ADMIN = 0
T_CUTOVER_OPTIONS: Tuple[int, ...] = (0, 10)


@dataclass(frozen=True)
class BMCJurisdictionProfile:
    """Enriched jurisdiction profile for dynamic BMC (49 physical territories + external sentinel)."""
    idx: int
    code: str
    name: str
    archetype: str
    archetype_idx: int
    is_eu_ms: bool
    is_full_schengen: bool
    is_ees_active: bool
    dir_2004_38_applies: bool
    afmp_or_wa_applies: bool
    has_open_unchecked_schengen_interface: bool
    has_manual_ees_exit_remedy: bool
    art2_3_g_microstate_national_exempt: bool
    unilateral_schengen_visa_dec565: bool
    gibraltar_2026_es_annex22_card: bool
    territorial_exit_check_to_mainland_schengen: bool
    special_entry_permit_derogation: bool
    is_surrounded_exclave_requiring_non_home_transit: bool
    surrounding_transit_idx: int
    has_open_eu_to_oct_land_border: bool
    provisional_reentry_mode: int
    appeal_auto_suspensive_return: bool
    art6_3_gainful_visa_derogation: bool
    soysal_standstill_bound: bool
    has_cisa_art20_2_bilateral_ext: bool
    single_permit_2024_1233_unemployment_clash: bool
    # Derived competence & physical border topology flags (no hardcoded codes in rules):
    is_sis_sovereign_state: bool
    is_pact_competent_ms: bool
    has_external_air_sea_border: bool
    has_restricted_neighbors: bool
    gateway_idx_1: int
    gateway_idx_2: int
    gateway_idx_3: int
    equiv_class_id: int


def build_bmc_jurisdiction_profiles() -> List[BMCJurisdictionProfile]:
    """
    Build the 50-entry BMC jurisdiction table:
      - indices 0..48: AT..ES-LLIVIA from jurisdiction_profiles_50.py
      - index 49: EXTERNAL_THIRD_COUNTRY sentinel (replacing abstract THIRD-BILAT)
    """
    raw = build_jurisdiction_profiles_50()
    code_to_idx = {p.code: p.idx for p in raw}
    code_to_idx["EXTERNAL_THIRD_COUNTRY"] = EXTERNAL_THIRD_COUNTRY_IDX

    restricted_gateways: Dict[str, Tuple[str, str, str]] = {
        "DE-BUSINGEN": ("CH", "CH", "CH"),
        "IT-CAMPIONE": ("CH", "CH", "CH"),
        "ES-LLIVIA": ("FR", "FR", "FR"),
        "GR-ATHOS": ("GR", "GR", "GR"),
        "LI": ("CH", "AT", "CH"),
        "SM": ("IT", "IT", "IT"),
        "VA": ("IT", "IT", "IT"),
        "AD": ("FR", "ES", "FR"),
        "MC": ("FR", "FR", "FR"),
        "NO-SJ": ("NO", "NO", "NO"),
        "DK-GL": ("DK", "IS", "DK"),
        "DK-FO": ("DK", "IS", "DK"),
        "ES-CM": ("ES", "EXTERNAL_THIRD_COUNTRY", "ES"),
        "NL-OCT": ("NL", "FR-OR", "EXTERNAL_THIRD_COUNTRY"),
        "NL-BQ": ("NL", "EXTERNAL_THIRD_COUNTRY", "NL"),
        "FR-OR": ("FR", "NL-OCT", "EXTERNAL_THIRD_COUNTRY"),
        "FR-OCT": ("FR", "EXTERNAL_THIRD_COUNTRY", "FR"),
    }

    prelim: List[Dict[str, Any]] = []
    for p in raw:
        if p.idx == EXTERNAL_THIRD_COUNTRY_IDX:
            prelim.append({
                "idx": EXTERNAL_THIRD_COUNTRY_IDX,
                "code": "EXTERNAL_THIRD_COUNTRY",
                "name": "External Third Country (Non-European Origin/Destination Sentinel)",
                "archetype": "EXTERNAL_THIRD_COUNTRY",
                "archetype_idx": 10,
                "is_eu_ms": False,
                "is_full_schengen": False,
                "is_ees_active": False,
                "dir_2004_38_applies": False,
                "afmp_or_wa_applies": False,
                "has_open_unchecked_schengen_interface": False,
                "has_manual_ees_exit_remedy": False,
                "art2_3_g_microstate_national_exempt": False,
                "unilateral_schengen_visa_dec565": False,
                "gibraltar_2026_es_annex22_card": False,
                "territorial_exit_check_to_mainland_schengen": False,
                "special_entry_permit_derogation": False,
                "is_surrounded_exclave_requiring_non_home_transit": False,
                "surrounding_transit_idx": -1,
                "has_open_eu_to_oct_land_border": False,
                "provisional_reentry_mode": 0,
                "appeal_auto_suspensive_return": False,
                "art6_3_gainful_visa_derogation": False,
                "soysal_standstill_bound": False,
                "has_cisa_art20_2_bilateral_ext": False,
                "single_permit_2024_1233_unemployment_clash": False,
                "is_sis_sovereign_state": False,
                "is_pact_competent_ms": False,
                "has_external_air_sea_border": False,
                "has_restricted_neighbors": False,
                "gateway_idx_1": -1,
                "gateway_idx_2": -1,
                "gateway_idx_3": -1,
            })
            continue

        is_sis_sov = p.is_full_schengen and (p.archetype_idx in (0, 1))
        is_pact_ms = (
            p.is_eu_ms
            and p.is_full_schengen
            and not p.is_surrounded_exclave_requiring_non_home_transit
            and not p.special_entry_permit_derogation
        )
        has_ext_air_sea = is_sis_sov and (p.code != "LI")
        gws = restricted_gateways.get(p.code)
        gw1 = code_to_idx[gws[0]] if gws else -1
        gw2 = code_to_idx[gws[1]] if gws else -1
        gw3 = code_to_idx[gws[2]] if gws else -1

        prelim.append({
            "idx": p.idx,
            "code": p.code,
            "name": p.name,
            "archetype": p.archetype,
            "archetype_idx": p.archetype_idx,
            "is_eu_ms": p.is_eu_ms,
            "is_full_schengen": p.is_full_schengen,
            "is_ees_active": p.is_ees_active,
            "dir_2004_38_applies": p.dir_2004_38_applies,
            "afmp_or_wa_applies": p.afmp_or_wa_applies,
            "has_open_unchecked_schengen_interface": p.has_open_unchecked_schengen_interface,
            "has_manual_ees_exit_remedy": p.has_manual_ees_exit_remedy,
            "art2_3_g_microstate_national_exempt": p.art2_3_g_microstate_national_exempt,
            "unilateral_schengen_visa_dec565": p.unilateral_schengen_visa_dec565,
            "gibraltar_2026_es_annex22_card": p.gibraltar_2026_es_annex22_card,
            "territorial_exit_check_to_mainland_schengen": p.territorial_exit_check_to_mainland_schengen,
            "special_entry_permit_derogation": p.special_entry_permit_derogation,
            "is_surrounded_exclave_requiring_non_home_transit": p.is_surrounded_exclave_requiring_non_home_transit,
            "surrounding_transit_idx": p.surrounding_transit_idx,
            "has_open_eu_to_oct_land_border": p.has_open_eu_to_oct_land_border,
            "provisional_reentry_mode": p.provisional_reentry_mode,
            "appeal_auto_suspensive_return": p.appeal_auto_suspensive_return,
            "art6_3_gainful_visa_derogation": p.art6_3_gainful_visa_derogation,
            "soysal_standstill_bound": p.soysal_standstill_bound,
            "has_cisa_art20_2_bilateral_ext": p.has_cisa_art20_2_bilateral_ext,
            "single_permit_2024_1233_unemployment_clash": p.single_permit_2024_1233_unemployment_clash,
            "is_sis_sovereign_state": is_sis_sov,
            "is_pact_competent_ms": is_pact_ms,
            "has_external_air_sea_border": has_ext_air_sea,
            "has_restricted_neighbors": bool(gws),
            "gateway_idx_1": gw1,
            "gateway_idx_2": gw2,
            "gateway_idx_3": gw3,
        })

    # Compute deterministic behavioral equivalence classes for sound CEGAR blocking
    # Include idx if referenced as a gateway target so gateway targets keep unique IDs.
    gateway_targets = {
        d[k] for d in prelim for k in ("gateway_idx_1", "gateway_idx_2", "gateway_idx_3") if d[k] >= 0
    }
    sig_to_id: Dict[Tuple[Any, ...], int] = {}
    profiles: List[BMCJurisdictionProfile] = []
    for d in prelim:
        sig = (
            d["idx"] if d["idx"] in gateway_targets else -1,
            d["archetype_idx"],
            d["is_eu_ms"],
            d["is_full_schengen"],
            d["is_ees_active"],
            d["dir_2004_38_applies"],
            d["afmp_or_wa_applies"],
            d["has_open_unchecked_schengen_interface"],
            d["has_manual_ees_exit_remedy"],
            d["art2_3_g_microstate_national_exempt"],
            d["unilateral_schengen_visa_dec565"],
            d["gibraltar_2026_es_annex22_card"],
            d["territorial_exit_check_to_mainland_schengen"],
            d["special_entry_permit_derogation"],
            d["is_surrounded_exclave_requiring_non_home_transit"],
            d["surrounding_transit_idx"],
            d["has_open_eu_to_oct_land_border"],
            d["provisional_reentry_mode"],
            d["appeal_auto_suspensive_return"],
            d["art6_3_gainful_visa_derogation"],
            d["soysal_standstill_bound"],
            d["has_cisa_art20_2_bilateral_ext"],
            d["single_permit_2024_1233_unemployment_clash"],
            d["is_sis_sovereign_state"],
            d["is_pact_competent_ms"],
            d["has_external_air_sea_border"],
            d["has_restricted_neighbors"],
            d["gateway_idx_1"],
            d["gateway_idx_2"],
            d["gateway_idx_3"],
        )
        if sig not in sig_to_id:
            sig_to_id[sig] = len(sig_to_id)
        d["equiv_class_id"] = sig_to_id[sig]
        profiles.append(BMCJurisdictionProfile(**d))
    return profiles


# ---------------------------------------------------------------------------
# State Vector & Event Schema (78 Explicit Fields, 9 Distinct Timelines)
# ---------------------------------------------------------------------------

INT_STATE_FIELDS: Tuple[str, ...] = (
    "traveler_class",
    "microstate_home_j",
    "clock",
    "t_application",
    "t_decision",
    "t_service",
    "t_issue",
    "t_sync_visible",
    "t_pre_board_check",
    "t_cutover",
    "t_execution",
    "location",
    "prev_location",
    "actual_schengen_days",
    "other_schengen_ms_days",
    "days_outside_schengen_continuous",
    "entered_schengen_ms",
    "cisa_bilat_days_in_ms",
    "visa_type",
    "visa_entries_remaining",
    "etias_passport_version",
    "passport_version",
    "rp_ms",
    "rp_expiry",
    "provisional_mode",
    "provisional_ms",
    "provisional_issued_day",
    "cisa_ext_ms",
    "cisa_ext_expiry",
    "ees_recorded_days",
    "ees_pending_sync_deadline",
    "ees_passport_version",
    "sis_alert_ms",
    "appeal_ms",
    "last_adverse_ms",
    "non_entry_ms",
    "non_entry_expiry",
    "entry_ban_start_day",
)

BOOL_STATE_FIELDS: Tuple[str, ...] = (
    "has_bilateral_cisa20_2_nationality",
    "mobile_eu_sponsor",
    "accompanying_eu_sponsor",
    "providing_cross_border_service",
    "gainful_activity_active",
    "unlawful_activity",
    "actual_overstay",
    "etias_valid",
    "rp_active",
    "rp_revoked",
    "rp_is_uniform_art39",
    "rp_is_local_non_schengen",
    "provisional_active",
    "cisa_ext_active",
    "has_ees_record",
    "ees_clock_running",
    "ees_exempt_in_db",
    "ees_overstay_flag",
    "sis_alert_active",
    "sis_suspended_not_deleted",
    "judicial_suspension_served",
    "sis_prior_consultation_needed",
    "sis_prior_consultation_done",
    "mid_yellow_link",
    "eurodac_enrolled",
    "appeal_pending",
    "appeal_suspensive",
    "non_entry_fiction_active",
    "asylum_shield_active",
    "entry_ban_active",
    "entry_ban_clock_started",
    "border_refused",
    "border_refused_lawful",
    "carrier_blocked",
    "carrier_blocked_lawful",
    "stranded_no_reentry",
    "removal_exposed",
    "admin_friction_triggered",
    "system_data_error_triggered",
    "legal_conflict_triggered",
)

STATE_FIELD_NAMES: Tuple[str, ...] = INT_STATE_FIELDS + BOOL_STATE_FIELDS


@dataclass(frozen=True)
class StateSnapshot:
    traveler_class: int
    microstate_home_j: int
    clock: int
    t_application: int
    t_decision: int
    t_service: int
    t_issue: int
    t_sync_visible: int
    t_pre_board_check: int
    t_cutover: int
    t_execution: int
    location: int
    prev_location: int
    actual_schengen_days: int
    other_schengen_ms_days: int
    days_outside_schengen_continuous: int
    entered_schengen_ms: int
    cisa_bilat_days_in_ms: int
    visa_type: int
    visa_entries_remaining: int
    etias_passport_version: int
    passport_version: int
    rp_ms: int
    rp_expiry: int
    provisional_mode: int
    provisional_ms: int
    provisional_issued_day: int
    cisa_ext_ms: int
    cisa_ext_expiry: int
    ees_recorded_days: int
    ees_pending_sync_deadline: int
    ees_passport_version: int
    sis_alert_ms: int
    appeal_ms: int
    last_adverse_ms: int
    non_entry_ms: int
    non_entry_expiry: int
    entry_ban_start_day: int
    has_bilateral_cisa20_2_nationality: bool
    mobile_eu_sponsor: bool
    accompanying_eu_sponsor: bool
    providing_cross_border_service: bool
    gainful_activity_active: bool
    unlawful_activity: bool
    actual_overstay: bool
    etias_valid: bool
    rp_active: bool
    rp_revoked: bool
    rp_is_uniform_art39: bool
    rp_is_local_non_schengen: bool
    provisional_active: bool
    cisa_ext_active: bool
    has_ees_record: bool
    ees_clock_running: bool
    ees_exempt_in_db: bool
    ees_overstay_flag: bool
    sis_alert_active: bool
    sis_suspended_not_deleted: bool
    judicial_suspension_served: bool
    sis_prior_consultation_needed: bool
    sis_prior_consultation_done: bool
    mid_yellow_link: bool
    eurodac_enrolled: bool
    appeal_pending: bool
    appeal_suspensive: bool
    non_entry_fiction_active: bool
    asylum_shield_active: bool
    entry_ban_active: bool
    entry_ban_clock_started: bool
    border_refused: bool
    border_refused_lawful: bool
    carrier_blocked: bool
    carrier_blocked_lawful: bool
    stranded_no_reentry: bool
    removal_exposed: bool
    admin_friction_triggered: bool
    system_data_error_triggered: bool
    legal_conflict_triggered: bool

    def to_dict(self, profiles: List[BMCJurisdictionProfile]) -> Dict[str, Any]:
        d = asdict(self)
        d["traveler_class_name"] = TRAVELER_CLASS_NAMES[self.traveler_class]
        d["visa_type_name"] = VISA_TYPE_NAMES[self.visa_type]
        d["location_code"] = profiles[self.location].code
        d["prev_location_code"] = profiles[self.prev_location].code if self.prev_location >= 0 else None
        d["rp_ms_code"] = profiles[self.rp_ms].code if self.rp_ms >= 0 else None
        d["provisional_ms_code"] = profiles[self.provisional_ms].code if self.provisional_ms >= 0 else None
        d["cisa_ext_ms_code"] = profiles[self.cisa_ext_ms].code if self.cisa_ext_ms >= 0 else None
        d["sis_alert_ms_code"] = profiles[self.sis_alert_ms].code if self.sis_alert_ms >= 0 else None
        d["appeal_ms_code"] = profiles[self.appeal_ms].code if self.appeal_ms >= 0 else None
        d["last_adverse_ms_code"] = profiles[self.last_adverse_ms].code if self.last_adverse_ms >= 0 else None
        d["non_entry_ms_code"] = profiles[self.non_entry_ms].code if self.non_entry_ms >= 0 else None
        d["entered_schengen_ms_code"] = profiles[self.entered_schengen_ms].code if self.entered_schengen_ms >= 0 else None
        return d


@dataclass(frozen=True)
class EventStep:
    step_idx: int
    act: int
    act_j: int
    dt: int
    gainful_activity: bool
    act_provenance: int

    def to_dict(self, profiles: List[BMCJurisdictionProfile]) -> Dict[str, Any]:
        return {
            "step_idx": self.step_idx,
            "act": self.act,
            "act_name": ACTION_NAMES[self.act],
            "act_j": self.act_j,
            "act_j_code": profiles[self.act_j].code,
            "dt": self.dt,
            "gainful_activity": self.gainful_activity,
            "act_provenance": ACT_PROVENANCE_NAMES[self.act_provenance],
        }


# ---------------------------------------------------------------------------
# Pure-Python Statutory Transition & Verification Oracle (ZERO Z3 dependency)
# ---------------------------------------------------------------------------

def initial_state_valid_python(s: StateSnapshot, profiles: List[BMCJurisdictionProfile]) -> bool:
    if not (0 <= s.traveler_class < len(TRAVELER_CLASS_NAMES)):
        return False
    if s.clock != 0 or s.t_execution != 0 or s.t_cutover not in T_CUTOVER_OPTIONS:
        return False
    if any(
        v != -1
        for v in (
            s.t_application, s.t_decision, s.t_service, s.t_issue,
            s.t_sync_visible, s.t_pre_board_check, s.prev_location,
            s.entered_schengen_ms, s.rp_ms, s.rp_expiry, s.provisional_ms,
            s.provisional_issued_day, s.cisa_ext_ms, s.cisa_ext_expiry,
            s.ees_pending_sync_deadline, s.sis_alert_ms, s.appeal_ms,
            s.last_adverse_ms, s.non_entry_ms, s.non_entry_expiry,
            s.entry_ban_start_day,
        )
    ):
        return False
    if any(
        v != 0
        for v in (
            s.actual_schengen_days, s.other_schengen_ms_days,
            s.days_outside_schengen_continuous, s.cisa_bilat_days_in_ms,
            s.provisional_mode, s.ees_recorded_days, s.ees_passport_version,
        )
    ):
        return False
    if s.etias_passport_version != 1 or s.passport_version != 1:
        return False
    if any(
        v
        for v in (
            s.gainful_activity_active, s.unlawful_activity, s.actual_overstay,
            s.rp_active, s.rp_revoked, s.rp_is_uniform_art39,
            s.rp_is_local_non_schengen, s.provisional_active, s.cisa_ext_active,
            s.has_ees_record, s.ees_clock_running, s.ees_exempt_in_db,
            s.ees_overstay_flag, s.sis_alert_active, s.sis_suspended_not_deleted,
            s.judicial_suspension_served, s.sis_prior_consultation_needed,
            s.sis_prior_consultation_done, s.mid_yellow_link, s.eurodac_enrolled,
            s.appeal_pending, s.appeal_suspensive, s.non_entry_fiction_active,
            s.asylum_shield_active, s.entry_ban_active, s.entry_ban_clock_started,
            s.border_refused, s.border_refused_lawful, s.carrier_blocked,
            s.carrier_blocked_lawful, s.stranded_no_reentry, s.removal_exposed,
            s.admin_friction_triggered, s.system_data_error_triggered,
            s.legal_conflict_triggered,
        )
    ):
        return False

    # Class-specific S[0] flags (strictly non-tautological!)
    if s.traveler_class != 1 and s.has_bilateral_cisa20_2_nationality:
        return False
    if s.traveler_class != 2 and s.providing_cross_border_service:
        return False
    if s.traveler_class != 3 and (s.mobile_eu_sponsor or s.accompanying_eu_sponsor):
        return False

    # Valid starting location & documents (all outside Schengen unless microstate home)
    if s.traveler_class == 5:  # MICROSTATE_ART2_3_G_NATIONAL
        if not (0 <= s.microstate_home_j < 50 and profiles[s.microstate_home_j].art2_3_g_microstate_national_exempt):
            return False
        if s.location not in (EXTERNAL_THIRD_COUNTRY_IDX, s.microstate_home_j):
            return False
    else:
        if s.microstate_home_j != -1:
            return False
        if s.traveler_class == 4 and s.visa_type == 5:
            if not (s.location == EXTERNAL_THIRD_COUNTRY_IDX or profiles[s.location].gibraltar_2026_es_annex22_card):
                return False
        elif s.location != EXTERNAL_THIRD_COUNTRY_IDX:
            return False

    if s.traveler_class == 0:
        if s.visa_type not in (1, 2, 3) or s.etias_valid:
            return False
    elif s.traveler_class == 1:
        if s.visa_type != 0 or not s.etias_valid:
            return False
    elif s.traveler_class == 2:
        if s.visa_type != 0 or s.etias_valid:
            return False
    elif s.traveler_class == 3:
        if s.visa_type != 4 or s.etias_valid:
            return False
    elif s.traveler_class == 4:
        if s.visa_type not in (0, 5) or s.etias_valid:
            return False
    elif s.traveler_class in (5, 6):
        if s.visa_type != 0 or s.etias_valid:
            return False

    expected_entries = {0: 0, 1: 1, 2: 2, 3: 99, 4: 99, 5: 99}[s.visa_type]
    if s.visa_entries_remaining != expected_entries:
        return False

    return True


def _py_neighbor_ok(src_p: BMCJurisdictionProfile, dst_p: BMCJurisdictionProfile) -> bool:
    if dst_p.has_restricted_neighbors and src_p.idx not in (dst_p.gateway_idx_1, dst_p.gateway_idx_2, dst_p.gateway_idx_3):
        return False
    if src_p.has_restricted_neighbors and dst_p.idx not in (src_p.gateway_idx_1, src_p.gateway_idx_2, src_p.gateway_idx_3):
        return False
    return True


def _py_advance_time(
    s: StateSnapshot,
    dt: int,
    profiles: List[BMCJurisdictionProfile],
) -> Dict[str, Any]:
    loc_p = profiles[s.location]
    new_clock = s.clock + dt
    in_schengen_phys = loc_p.is_full_schengen and not s.non_entry_fiction_active
    rp_still_active = s.rp_active and (new_clock <= s.rp_expiry)
    cisa_still_active = s.cisa_ext_active and (new_clock <= s.cisa_ext_expiry)
    ne_expired = s.non_entry_fiction_active and (new_clock > s.non_entry_expiry)
    ne_still_active = s.non_entry_fiction_active and not ne_expired

    if in_schengen_phys:
        new_days_outside = 0
        new_actual = s.actual_schengen_days + dt
        new_other_ms = (
            s.other_schengen_ms_days + dt
            if (rp_still_active and s.rp_is_uniform_art39 and s.location != s.rp_ms)
            else s.other_schengen_ms_days
        )
    else:
        raw_outside = s.days_outside_schengen_continuous + dt
        rolled_reset = (not s.non_entry_fiction_active) and (raw_outside >= 90)
        new_days_outside = raw_outside
        new_actual = 0 if rolled_reset else s.actual_schengen_days
        new_other_ms = 0 if rolled_reset else s.other_schengen_ms_days

    new_bilat = (
        s.cisa_bilat_days_in_ms + dt
        if (s.cisa_ext_active and s.location == s.cisa_ext_ms)
        else s.cisa_bilat_days_in_ms
    )

    ees_active_now = s.ees_clock_running and not s.ees_exempt_in_db and (new_clock >= s.t_cutover)
    rolled_ees_reset = (not in_schengen_phys) and (not s.non_entry_fiction_active) and (new_days_outside >= 90) and (not s.ees_clock_running)
    if rolled_ees_reset:
        new_ees_days = 0
    elif ees_active_now:
        new_ees_days = s.ees_recorded_days + dt
    else:
        new_ees_days = s.ees_recorded_days

    # CISA Art. 21(1) Other-MS 90-day cap breach
    other_ms_overstay = rp_still_active and s.rp_is_uniform_art39 and (new_other_ms > 90)
    new_actual_overstay = s.actual_overstay or other_ms_overstay

    ees_overstay = s.ees_overstay_flag or (ees_active_now and new_ees_days > 90)

    substantive_lawful = (
        (not new_actual_overstay)
        and (not s.unlawful_activity)
        and (
            (not loc_p.is_full_schengen)
            or (new_actual <= 90)
            or (rp_still_active and (s.rp_is_uniform_art39 or s.rp_ms == s.location))
            or (cisa_still_active and s.cisa_ext_ms == s.location and new_actual <= 180)
            or s.asylum_shield_active
            or (s.provisional_active and s.provisional_ms == s.location)
        )
    )
    ees_false_overstay = ees_active_now and (new_ees_days > 90) and substantive_lawful

    eurodac_split = ne_expired and s.eurodac_enrolled and (not s.has_ees_record) and loc_p.is_full_schengen

    missed_ees_window = (
        s.rp_active
        and rp_still_active
        and s.ees_pending_sync_deadline != -1
        and s.t_issue != -1
        and (s.t_sync_visible < s.t_issue)
        and new_clock > (s.t_issue + 5)
        and not s.ees_exempt_in_db
    )

    return {
        "clock": new_clock,
        "actual_schengen_days": new_actual,
        "other_schengen_ms_days": new_other_ms,
        "days_outside_schengen_continuous": new_days_outside,
        "cisa_bilat_days_in_ms": new_bilat,
        "ees_recorded_days": new_ees_days,
        "rp_active": rp_still_active,
        "cisa_ext_active": cisa_still_active,
        "non_entry_fiction_active": ne_still_active,
        "actual_overstay": new_actual_overstay,
        "ees_overstay_flag": ees_overstay,
        "last_adverse_ms": s.location if (other_ms_overstay or (ees_active_now and new_ees_days > 90)) else s.last_adverse_ms,
        "admin_friction_triggered": s.admin_friction_triggered or missed_ees_window or other_ms_overstay,
        "system_data_error_triggered": s.system_data_error_triggered or ees_false_overstay or eurodac_split,
    }


def _py_has_lawful_stay_for_wait(s: StateSnapshot, dt: int, profiles: List[BMCJurisdictionProfile]) -> bool:
    loc_p = profiles[s.location]
    if not loc_p.is_full_schengen or s.non_entry_fiction_active or s.asylum_shield_active:
        return True
    if s.unlawful_activity:
        return False
    new_actual = s.actual_schengen_days + dt
    new_clock = s.clock + dt
    if new_actual <= 90:
        return True
    if s.rp_active and (new_clock <= s.rp_expiry) and (s.rp_is_uniform_art39 or s.rp_ms == s.location):
        return True
    if s.cisa_ext_active and (new_clock <= s.cisa_ext_expiry) and s.cisa_ext_ms == s.location and (new_actual <= 180):
        return True
    if s.provisional_active and s.provisional_ms == s.location and (s.t_application != -1) and (new_clock - s.t_application <= 180):
        return True
    if s.traveler_class == 5 and loc_p.art2_3_g_microstate_national_exempt:
        return True
    return False


def step_python(
    s: StateSnapshot,
    e: EventStep,
    profiles: List[BMCJurisdictionProfile],
) -> Tuple[bool, StateSnapshot]:
    """Independent zero-Z3 statutory transition evaluator."""
    if not (0 <= e.act <= 11 and 0 <= e.act_j < 50):
        return False, s

    loc_p = profiles[s.location]
    actj_p = profiles[e.act_j]
    updates: Dict[str, Any] = {}
    precond = False

    if e.act == 0:  # WAIT_STAY
        has_active_reason = (
            loc_p.is_full_schengen
            or (s.actual_schengen_days > 0)
            or s.ees_clock_running
            or s.rp_active
            or s.provisional_active
            or s.cisa_ext_active
            or s.non_entry_fiction_active
        )
        precond = (
            1 <= e.dt <= MAX_DT_WAIT
            and e.act_j == s.location
            and not e.gainful_activity
            and s.clock >= s.t_execution
            and has_active_reason
            and _py_has_lawful_stay_for_wait(s, e.dt, profiles)
        )
        if precond:
            updates = _py_advance_time(s, e.dt, profiles)
            updates["t_execution"] = updates["clock"]

    elif e.act == 1:  # ENTER_JURISDICTION
        ext_schengen_entry = actj_p.is_full_schengen and not loc_p.is_full_schengen
        leaving_schengen = loc_p.is_full_schengen and not actj_p.is_full_schengen
        exclave_pre = (not actj_p.is_surrounded_exclave_requiring_non_home_transit) or (s.location == actj_p.surrounding_transit_idx)
        exclave_exit_pre = (not loc_p.is_surrounded_exclave_requiring_non_home_transit) or (e.act_j == loc_p.surrounding_transit_idx)
        neighbor_ok = _py_neighbor_ok(loc_p, actj_p)
        non_entry_ok = not (s.non_entry_fiction_active and actj_p.is_full_schengen and e.act_j != s.non_entry_ms)
        gainful_ok = (not e.gainful_activity) or (s.traveler_class in (1, 2))
        is_gib_es_target = (
            actj_p.is_eu_ms
            and actj_p.is_full_schengen
            and actj_p.provisional_reentry_mode == 2
            and not actj_p.soysal_standstill_bound
        )
        dir2004_derived = (
            s.traveler_class == 3
            and s.visa_type == 4
            and actj_p.dir_2004_38_applies
            and s.mobile_eu_sponsor
            and s.accompanying_eu_sponsor
        )
        soysal_entitled = (
            s.traveler_class == 2
            and actj_p.soysal_standstill_bound
            and s.providing_cross_border_service
            and e.gainful_activity
        )
        has_cred = (
            (not ext_schengen_entry)
            or (s.traveler_class == 5 and actj_p.art2_3_g_microstate_national_exempt)
            or (s.traveler_class == 3 and s.visa_type == 4)
            or soysal_entitled
            or (s.traveler_class == 4 and s.visa_type == 5 and is_gib_es_target)
            or (s.traveler_class == 4 and actj_p.afmp_or_wa_applies)
            or s.rp_active
            or s.provisional_active
            or (s.visa_type in (1, 2, 3))
            or s.etias_valid
        )
        # Decision 565 EU MS CY entry check when entering CY from external
        cy_dec565_entry_ok = (
            (not actj_p.unilateral_schengen_visa_dec565)
            or s.rp_active
            or (s.traveler_class != 0)
            or (s.visa_type in (2, 3))
        )
        precond = (
            e.dt == 0
            and e.act_j != s.location
            and e.act_j != EXTERNAL_THIRD_COUNTRY_IDX
            and not leaving_schengen
            and exclave_pre
            and exclave_exit_pre
            and neighbor_ok
            and non_entry_ok
            and gainful_ok
            and has_cred
            and cy_dec565_entry_ok
            and s.clock >= s.t_execution
            and (s.t_pre_board_check == -1 or s.clock >= s.t_pre_board_check)
            and not s.stranded_no_reentry
        )
        if precond:
            border_checked = ext_schengen_entry or actj_p.special_entry_permit_derogation
            exclave_or_ext = ext_schengen_entry or loc_p.is_surrounded_exclave_requiring_non_home_transit

            special_permit_missing = actj_p.special_entry_permit_derogation and not (s.rp_active and s.rp_ms == e.act_j)
            etias_mismatch = (
                border_checked
                and s.etias_valid
                and (s.etias_passport_version != s.passport_version)
                and actj_p.is_full_schengen
                and not s.rp_active
                and s.visa_type == 0
            )
            gib_invalid_origin = (
                border_checked
                and s.visa_type == 5
                and actj_p.is_full_schengen
                and not (loc_p.gibraltar_2026_es_annex22_card and is_gib_es_target)
                and not s.rp_active
            )

            # SIS checks only at external Schengen border checks
            sis_dir2004_clash = (
                border_checked
                and s.sis_alert_active
                and actj_p.is_full_schengen
                and dir2004_derived
            )
            sis_stale_susp = (
                border_checked
                and s.sis_alert_active
                and actj_p.is_full_schengen
                and s.sis_suspended_not_deleted
                and s.judicial_suspension_served
                and (s.t_service != -1)
                and (s.t_decision != -1)
                and (s.t_service >= s.t_decision)
                and (s.clock >= s.t_service)
                and not sis_dir2004_clash
            )
            sis_consult_lag = (
                border_checked
                and s.sis_alert_active
                and actj_p.is_full_schengen
                and not sis_dir2004_clash
                and not sis_stale_susp
                and s.rp_active
                and ((s.sis_prior_consultation_needed and not s.sis_prior_consultation_done) or s.sis_alert_ms != s.rp_ms)
            )
            sis_lawful_refusal = (
                border_checked
                and s.sis_alert_active
                and actj_p.is_full_schengen
                and not sis_dir2004_clash
                and not sis_stale_susp
                and not sis_consult_lag
            )

            # Provisional doc & exclave corridor checks (valid C-visa, derived Dir 2004/38, and Annex II <90d ETIAS exempt)
            has_valid_c_visa = (
                (s.visa_type in (1, 2, 3))
                and (s.visa_entries_remaining > 0)
                and (s.actual_schengen_days < 90)
                and (s.ees_recorded_days < 90)
            )
            has_valid_annex2_etias = (
                (s.traveler_class == 1)
                and s.etias_valid
                and (s.etias_passport_version == s.passport_version)
                and (s.actual_schengen_days < 90)
                and (s.ees_recorded_days < 90)
            )
            prov_check_scope = (
                s.provisional_active
                and not s.rp_active
                and not has_valid_c_visa
                and not dir2004_derived
                and not has_valid_annex2_etias
                and actj_p.is_full_schengen
                and (
                    (not loc_p.is_full_schengen)
                    or loc_p.is_surrounded_exclave_requiring_non_home_transit
                    or (s.actual_schengen_days > 90)
                )
            )
            prov_none_block = prov_check_scope and (s.provisional_mode == 0)
            prov_hub_block = prov_check_scope and (s.provisional_mode == 2) and (e.act_j != s.provisional_ms)
            prov_cap_block = (
                prov_check_scope
                and (s.provisional_mode == 2)
                and (e.act_j == s.provisional_ms)
                and (s.t_application != -1)
                and ((s.clock - s.t_application) > 90)
            )
            prov_lapsed_block = prov_check_scope and (s.provisional_mode == 3)

            # Art. 6(3) gainful activity & Soysal checks at external border (LAWFUL statutory refusal!)
            art6_3_lawful_refusal = (
                border_checked
                and e.gainful_activity
                and actj_p.is_full_schengen
                and s.traveler_class == 1
                and actj_p.art6_3_gainful_visa_derogation
                and s.visa_type == 0
                and not s.rp_active
            )
            soysal_non_standstill_refusal = (
                border_checked
                and e.gainful_activity
                and actj_p.is_full_schengen
                and s.traveler_class == 2
                and (not actj_p.soysal_standstill_bound or not s.providing_cross_border_service)
                and actj_p.art6_3_gainful_visa_derogation
                and s.visa_type == 0
                and not s.rp_active
            )

            # Internal Schengen unauthorized gainful activity (discovered after entry -> unlawful_activity)
            internal_unlawful_gainful = (
                (not border_checked)
                and e.gainful_activity
                and actj_p.is_full_schengen
                and not s.rp_active
                and (
                    (s.traveler_class == 1 and actj_p.art6_3_gainful_visa_derogation)
                    or (s.traveler_class == 2 and (not actj_p.soysal_standstill_bound or not s.providing_cross_border_service) and actj_p.art6_3_gainful_visa_derogation)
                )
            )

            # CISA Art. 20(2) invalid cross-MS entry when actual_schengen_days > 90
            cisa_other_ms_overstay_entry = (
                actj_p.is_full_schengen
                and not s.rp_active
                and s.cisa_ext_active
                and (e.act_j != s.cisa_ext_ms)
                and (s.actual_schengen_days > 90)
            )

            # Visa entry consumption / exhaustion
            uses_uniform_visa = (
                ext_schengen_entry
                and s.visa_type in (1, 2)
                and not s.rp_active
                and not (s.provisional_active and s.provisional_mode == 1)
                and not dir2004_derived
                and not soysal_entitled
                and not (s.traveler_class == 5 and actj_p.art2_3_g_microstate_national_exempt)
            )
            visa_exhausted = uses_uniform_visa and (s.visa_entries_remaining <= 0)
            # Exhausted visa on CY Dec 565 or NO-SJ/ES-CM territorial containment -> conflict; normal external -> lawful refusal
            visa_exhausted_trap = visa_exhausted and (
                loc_p.unilateral_schengen_visa_dec565 or loc_p.territorial_exit_check_to_mainland_schengen
            )
            visa_exhausted_lawful = visa_exhausted and not visa_exhausted_trap

            # Non-uniform local RP crossing into Schengen:
            # - From normal outside (IE/NL-OCT/etc.) without Schengen visa -> LAWFUL SBC Art. 6(1)(b) refusal
            # - From surrounded exclave (IT-CAMPIONE/ES-LLIVIA) -> exclave local-RP conflict
            local_rp_block = (
                s.rp_active
                and not s.rp_is_uniform_art39
                and s.rp_ms != e.act_j
                and actj_p.is_full_schengen
                and exclave_or_ext
            )
            local_rp_exclave_conflict = local_rp_block and loc_p.is_surrounded_exclave_requiring_non_home_transit
            local_rp_lawful_refusal = local_rp_block and not local_rp_exclave_conflict

            # Static McCarthy / unaccompanied Dir 2004/38 non-Schengen cardholder without Schengen visa -> LAWFUL refusal
            static_dir2004_lawful_refusal = (
                border_checked
                and actj_p.is_full_schengen
                and s.traveler_class == 3
                and s.visa_type == 4
                and not dir2004_derived
                and not s.rp_active
            )

            mid_hold = s.mid_yellow_link and actj_p.is_ees_active and border_checked

            lawful_refusal_now = (
                art6_3_lawful_refusal
                or soysal_non_standstill_refusal
                or visa_exhausted_lawful
                or local_rp_lawful_refusal
                or static_dir2004_lawful_refusal
                or sis_lawful_refusal
            )
            adverse_refusal_now = (
                special_permit_missing
                or etias_mismatch
                or gib_invalid_origin
                or sis_dir2004_clash
                or sis_stale_susp
                or sis_consult_lag
                or prov_none_block
                or prov_hub_block
                or prov_cap_block
                or prov_lapsed_block
                or visa_exhausted_trap
                or local_rp_exclave_conflict
            )
            refused_now = lawful_refusal_now or adverse_refusal_now

            stranded_now = (
                prov_none_block
                or prov_hub_block
                or prov_cap_block
                or prov_lapsed_block
                or visa_exhausted_trap
                or local_rp_exclave_conflict
            )
            friction_now = special_permit_missing or etias_mismatch or mid_hold or gib_invalid_origin or sis_consult_lag
            data_err_now = sis_stale_susp
            conflict_now = (
                sis_dir2004_clash
                or prov_hub_block
                or prov_cap_block
                or prov_lapsed_block
                or visa_exhausted_trap
                or local_rp_exclave_conflict
            )

            if refused_now:
                updates = {
                    "t_execution": s.clock,
                    "border_refused": adverse_refusal_now,
                    "border_refused_lawful": lawful_refusal_now,
                    "last_adverse_ms": e.act_j,
                    "stranded_no_reentry": s.stranded_no_reentry or stranded_now,
                    "admin_friction_triggered": s.admin_friction_triggered or friction_now,
                    "system_data_error_triggered": s.system_data_error_triggered or data_err_now,
                    "legal_conflict_triggered": s.legal_conflict_triggered or conflict_now,
                }
            else:
                new_entries = s.visa_entries_remaining - 1 if uses_uniform_visa else s.visa_entries_remaining
                new_entered_ms = e.act_j if (ext_schengen_entry and s.entered_schengen_ms == -1) else s.entered_schengen_ms
                # EES Art. 2(3)(a) Exemption: Art. 39 uniform RP holders and derived Dir 2004/38 cardholders are EXEMPT!
                ees_art2_3_a_exempt = (
                    (s.rp_active and s.rp_is_uniform_art39)
                    or dir2004_derived
                    or (s.traveler_class == 5 and actj_p.art2_3_g_microstate_national_exempt)
                )
                logs_ees = (
                    ext_schengen_entry
                    and actj_p.is_ees_active
                    and (s.clock >= s.t_cutover)
                    and not ees_art2_3_a_exempt
                    and not s.non_entry_fiction_active
                )
                cisa_enter_clear = s.cisa_ext_active and (e.act_j != s.cisa_ext_ms)
                updates = {
                    "location": e.act_j,
                    "prev_location": s.location,
                    "t_execution": s.clock,
                    "days_outside_schengen_continuous": 0 if actj_p.is_full_schengen else s.days_outside_schengen_continuous,
                    "gainful_activity_active": s.gainful_activity_active or e.gainful_activity,
                    "unlawful_activity": s.unlawful_activity or internal_unlawful_gainful,
                    "actual_overstay": s.actual_overstay or cisa_other_ms_overstay_entry,
                    "cisa_ext_active": False if cisa_enter_clear else s.cisa_ext_active,
                    "cisa_ext_ms": -1 if cisa_enter_clear else s.cisa_ext_ms,
                    "cisa_ext_expiry": -1 if cisa_enter_clear else s.cisa_ext_expiry,
                    "visa_entries_remaining": new_entries,
                    "entered_schengen_ms": new_entered_ms,
                    "has_ees_record": s.has_ees_record or logs_ees,
                    "ees_passport_version": s.passport_version if logs_ees else s.ees_passport_version,
                    "ees_clock_running": (not s.ees_exempt_in_db) if logs_ees else s.ees_clock_running,
                    "border_refused": False,
                    "border_refused_lawful": False,
                    "admin_friction_triggered": s.admin_friction_triggered or friction_now or cisa_other_ms_overstay_entry,
                }

    elif e.act == 2:  # EXIT_JURISDICTION
        exclave_exit_ok = (not loc_p.is_surrounded_exclave_requiring_non_home_transit) or (e.act_j == loc_p.surrounding_transit_idx)
        neighbor_ok = _py_neighbor_ok(loc_p, actj_p)
        valid_exit_route = (
            e.act_j == EXTERNAL_THIRD_COUNTRY_IDX
            or loc_p.is_full_schengen
            or (loc_p.has_open_eu_to_oct_land_border and actj_p.has_open_eu_to_oct_land_border)
        )
        cy_dec565_exit_ok = (
            (not actj_p.unilateral_schengen_visa_dec565)
            or s.rp_active
            or (s.traveler_class != 0)
            or (s.visa_type in (2, 3))
        )
        precond = (
            e.dt == 0
            and s.location != EXTERNAL_THIRD_COUNTRY_IDX
            and e.act_j != s.location
            and not actj_p.is_full_schengen
            and valid_exit_route
            and exclave_exit_ok
            and neighbor_ok
            and cy_dec565_exit_ok
            and s.clock >= s.t_execution
            and not e.gainful_activity
            and not s.stranded_no_reentry
        )
        if precond:
            exiting_schengen = loc_p.is_full_schengen and not actj_p.is_full_schengen
            open_iface = loc_p.has_open_unchecked_schengen_interface or actj_p.has_open_unchecked_schengen_interface
            ees_still_running = s.ees_clock_running if (not exiting_schengen or open_iface) else False
            manual_remedy = exiting_schengen and actj_p.has_manual_ees_exit_remedy

            has_valid_c_visa = (
                (s.visa_type in (1, 2, 3))
                and (s.visa_entries_remaining > 0)
                and (s.actual_schengen_days < 90)
                and (s.ees_recorded_days < 90)
            )
            has_valid_dir2004_derived2 = (
                (s.traveler_class == 3)
                and (s.visa_type == 4)
                and s.mobile_eu_sponsor
                and s.accompanying_eu_sponsor
            )
            has_valid_annex2_etias2 = (
                (s.traveler_class == 1)
                and s.etias_valid
                and (s.etias_passport_version == s.passport_version)
                and (s.actual_schengen_days < 90)
                and (s.ees_recorded_days < 90)
            )
            prov_surrender = s.provisional_active and (s.provisional_mode == 3) and (s.location == s.provisional_ms) and (s.t_application != -1)
            prov_surrender_stranded = prov_surrender and not (has_valid_c_visa or has_valid_dir2004_derived2 or has_valid_annex2_etias2)
            oct_local_lapse = (
                loc_p.has_open_eu_to_oct_land_border
                and (loc_p.provisional_reentry_mode == 3)
                and s.rp_active
                and (s.rp_ms == s.location)
                and s.rp_is_local_non_schengen
            )
            cisa_wrong_exit = (
                exiting_schengen
                and not open_iface
                and s.cisa_ext_active
                and (s.location != s.cisa_ext_ms)
                and (s.actual_schengen_days > 90)
            )
            cisa_exit_clear = s.cisa_ext_active and (e.act_j != s.cisa_ext_ms)
            ban_starts = (
                s.entry_ban_active
                and not s.entry_ban_clock_started
                and not actj_p.is_eu_ms
                and not actj_p.is_full_schengen
            )

            updates = {
                "location": e.act_j,
                "prev_location": s.location,
                "t_execution": s.clock,
                "ees_clock_running": ees_still_running,
                "entered_schengen_ms": -1 if (exiting_schengen and not open_iface) else s.entered_schengen_ms,
                "non_entry_fiction_active": False if s.non_entry_fiction_active else s.non_entry_fiction_active,
                "asylum_shield_active": False if s.non_entry_fiction_active else s.asylum_shield_active,
                "provisional_active": False if (prov_surrender or oct_local_lapse) else s.provisional_active,
                "rp_active": False if oct_local_lapse else s.rp_active,
                "cisa_ext_active": False if cisa_exit_clear else s.cisa_ext_active,
                "cisa_ext_ms": -1 if cisa_exit_clear else s.cisa_ext_ms,
                "cisa_ext_expiry": -1 if cisa_exit_clear else s.cisa_ext_expiry,
                "stranded_no_reentry": s.stranded_no_reentry or prov_surrender_stranded or oct_local_lapse,
                "ees_overstay_flag": s.ees_overstay_flag or cisa_wrong_exit,
                "entry_ban_clock_started": s.entry_ban_clock_started or ban_starts,
                "entry_ban_start_day": s.clock if ban_starts else s.entry_ban_start_day,
                "last_adverse_ms": s.location if (manual_remedy or prov_surrender_stranded or oct_local_lapse or cisa_wrong_exit) else s.last_adverse_ms,
                "admin_friction_triggered": s.admin_friction_triggered or manual_remedy,
                "legal_conflict_triggered": s.legal_conflict_triggered or prov_surrender_stranded or oct_local_lapse or cisa_wrong_exit,
            }

    elif e.act == 3:  # APPLY_RENEWAL_OR_PERMIT
        precond = (
            e.dt == 0
            and e.act_j == s.location
            and e.act_j != EXTERNAL_THIRD_COUNTRY_IDX
            and (actj_p.is_eu_ms or actj_p.is_full_schengen or actj_p.has_open_eu_to_oct_land_border)
            and not actj_p.special_entry_permit_derogation
            and not actj_p.is_surrounded_exclave_requiring_non_home_transit
            and (s.traveler_class != 6 or s.rp_active)
            and not s.non_entry_fiction_active
            and not e.gainful_activity
            and not s.border_refused
            and not s.border_refused_lawful
            and not s.stranded_no_reentry
            and not s.provisional_active
            and not s.sis_alert_active
            and not s.actual_overstay
            and not s.unlawful_activity
            and s.clock >= s.t_execution
            and (not s.rp_active or (s.rp_expiry - s.clock) <= 60)
        )
        if precond:
            updates = {
                "t_application": s.clock,
                "provisional_active": True,
                "provisional_mode": actj_p.provisional_reentry_mode,
                "provisional_ms": e.act_j,
                "provisional_issued_day": s.clock,
            }

    elif e.act == 4:  # GRANT_RESIDENCE_PERMIT
        precond = (
            e.dt == 0
            and e.act_j == s.location
            and e.act_j != EXTERNAL_THIRD_COUNTRY_IDX
            and (actj_p.is_eu_ms or actj_p.is_full_schengen or actj_p.has_open_eu_to_oct_land_border)
            and not actj_p.special_entry_permit_derogation
            and not actj_p.is_surrounded_exclave_requiring_non_home_transit
            and s.provisional_active
            and s.provisional_ms == e.act_j
            and s.t_application != -1
            and s.clock >= s.t_application
            and (s.clock - s.t_application) <= 180
            and s.clock >= s.t_execution
            and (s.t_sync_visible == -1 or s.clock >= s.t_sync_visible)
            and not s.sis_alert_active
            and not (s.rp_active and s.rp_ms == e.act_j and (s.rp_expiry - s.clock) > 60)
            and not s.non_entry_fiction_active
            and not e.gainful_activity
            and not s.border_refused
            and not s.border_refused_lawful
            and not s.stranded_no_reentry
            and not s.actual_overstay
            and not s.unlawful_activity
            and (s.actual_schengen_days <= 90 or (s.rp_active and s.rp_ms == e.act_j))
        )
        if precond:
            updates = _py_advance_time(s, 0, profiles)
            new_clock = updates["clock"]
            needs_ees_sync = actj_p.is_full_schengen and s.has_ees_record and not s.ees_exempt_in_db and (new_clock >= s.t_cutover)
            updates.update({
                "t_decision": s.clock,
                "t_service": new_clock,
                "t_issue": new_clock,
                "rp_active": True,
                "rp_revoked": False,
                "rp_ms": e.act_j,
                "rp_expiry": new_clock + 365,
                "rp_is_uniform_art39": actj_p.is_full_schengen,
                "rp_is_local_non_schengen": not actj_p.is_full_schengen,
                "provisional_active": False,
                "ees_pending_sync_deadline": (new_clock + 5) if needs_ees_sync else s.ees_pending_sync_deadline,
            })

    elif e.act == 5:  # REVOKE_PERMIT_AND_SIS_ALERT
        has_nexus = (
            (s.rp_active and s.rp_is_uniform_art39 and s.rp_ms == e.act_j)
            or (s.location == e.act_j and (s.actual_overstay or s.unlawful_activity))
        )
        precond = (
            e.dt == 0
            and actj_p.is_sis_sovereign_state
            and has_nexus
            and not s.sis_alert_active
            and not e.gainful_activity
            and s.clock >= s.t_execution
        )
        if precond:
            updates = _py_advance_time(s, 0, profiles)
            new_clock = updates["clock"]
            revokes_rp = s.rp_active and (s.rp_ms == e.act_j)
            single_permit_clash = (
                revokes_rp
                and actj_p.single_permit_2024_1233_unemployment_clash
                and (s.t_issue != -1)
                and ((new_clock - s.t_issue) > 30)
                and ((new_clock - s.t_issue) <= 90)
            )
            rp_remains_other_ms = updates["rp_active"] and not revokes_rp
            consult_needed = rp_remains_other_ms and (s.rp_ms != e.act_j)
            exposed = (not actj_p.appeal_auto_suspensive_return) and (s.location == e.act_j) and (not s.asylum_shield_active)
            updates.update({
                "t_decision": s.clock,
                "t_service": new_clock,
                "rp_active": False if revokes_rp else updates["rp_active"],
                "rp_revoked": s.rp_revoked or revokes_rp,
                "ees_pending_sync_deadline": -1 if revokes_rp else s.ees_pending_sync_deadline,
                "sis_alert_active": True,
                "sis_alert_ms": e.act_j,
                "entry_ban_active": True,
                "last_adverse_ms": e.act_j,
                "sis_prior_consultation_needed": s.sis_prior_consultation_needed or consult_needed,
                "removal_exposed": s.removal_exposed or exposed,
                "admin_friction_triggered": s.admin_friction_triggered,
                "system_data_error_triggered": s.system_data_error_triggered,
                "legal_conflict_triggered": s.legal_conflict_triggered or single_permit_clash,
            })

    elif e.act == 6:  # APPEAL_AND_JUDICIAL_SUSPENSION
        appealable = (
            s.sis_alert_active
            or s.rp_revoked
            or s.border_refused
            or s.border_refused_lawful
            or s.removal_exposed
            or s.ees_overstay_flag
            or s.carrier_blocked
            or s.carrier_blocked_lawful
        )
        if s.sis_alert_active:
            competent_court = (e.act_j == s.sis_alert_ms)
        elif s.rp_revoked:
            competent_court = (e.act_j == s.rp_ms)
        else:
            competent_court = (s.last_adverse_ms != -1) and (e.act_j == s.last_adverse_ms)

        precond = (
            e.dt == 0
            and e.act_j != EXTERNAL_THIRD_COUNTRY_IDX
            and not actj_p.special_entry_permit_derogation
            and not actj_p.is_surrounded_exclave_requiring_non_home_transit
            and appealable
            and competent_court
            and (s.t_decision == -1 or s.clock >= s.t_decision)
            and s.clock >= s.t_execution
            and not s.appeal_pending
            and not e.gainful_activity
        )
        if precond:
            updates = _py_advance_time(s, 0, profiles)
            new_clock = updates["clock"]
            auto_susp = actj_p.appeal_auto_suspensive_return or s.asylum_shield_active
            timely_appeal = (s.t_service == -1) or (new_clock - s.t_service <= 30)
            sis_kept = auto_susp and s.sis_alert_active
            jud_served = auto_susp and (new_clock >= s.clock)
            non_susp_removal_conflict = (not auto_susp) and s.removal_exposed and timely_appeal
            discretionary_stay_friction = (not auto_susp) and (not s.removal_exposed)
            exposed = (not auto_susp) and (s.removal_exposed or s.sis_alert_active)
            updates.update({
                "t_decision": s.clock,
                "t_service": new_clock,
                "appeal_pending": True,
                "appeal_ms": e.act_j,
                "appeal_suspensive": auto_susp,
                "removal_exposed": False if auto_susp else exposed,
                "sis_suspended_not_deleted": s.sis_suspended_not_deleted or sis_kept,
                "judicial_suspension_served": s.judicial_suspension_served or jud_served,
                "admin_friction_triggered": s.admin_friction_triggered or discretionary_stay_friction,
                "legal_conflict_triggered": s.legal_conflict_triggered or non_susp_removal_conflict,
            })

    elif e.act == 7:  # SYNC_EU_DATABASES
        ees_sync_ready = (s.ees_pending_sync_deadline != -1) and s.rp_active and (e.act_j == s.rp_ms)
        cons_ready = s.sis_prior_consultation_needed and (not s.sis_prior_consultation_done) and (e.act_j == s.sis_alert_ms)
        mid_resolved = s.mid_yellow_link and actj_p.is_ees_active and ((not s.rp_active) or (e.act_j == s.rp_ms))
        something_to_sync = ees_sync_ready or mid_resolved or cons_ready
        precond = (
            e.dt == 0
            and actj_p.is_sis_sovereign_state
            and something_to_sync
            and (s.t_sync_visible == -1 or s.clock >= s.t_sync_visible)
            and s.clock >= s.t_execution
            and not e.gainful_activity
        )
        if precond:
            ees_late = ees_sync_ready and (s.t_issue != -1) and (s.clock > s.t_issue + 5)
            updates = {
                "t_sync_visible": s.clock,
                "ees_exempt_in_db": True if ees_sync_ready else s.ees_exempt_in_db,
                "ees_clock_running": False if ees_sync_ready else s.ees_clock_running,
                "ees_pending_sync_deadline": -1 if ees_sync_ready else s.ees_pending_sync_deadline,
                "mid_yellow_link": False if mid_resolved else s.mid_yellow_link,
                "ees_passport_version": s.passport_version if mid_resolved else s.ees_passport_version,
                "sis_prior_consultation_done": True if cons_ready else s.sis_prior_consultation_done,
                "sis_prior_consultation_needed": False if cons_ready else s.sis_prior_consultation_needed,
                "sis_alert_active": False if cons_ready else s.sis_alert_active,
                "sis_suspended_not_deleted": False if cons_ready else s.sis_suspended_not_deleted,
                "judicial_suspension_served": False if cons_ready else s.judicial_suspension_served,
                "appeal_pending": False if cons_ready else s.appeal_pending,
                "appeal_suspensive": False if cons_ready else s.appeal_suspensive,
                "appeal_ms": -1 if cons_ready else s.appeal_ms,
                "entry_ban_active": False if cons_ready else s.entry_ban_active,
                "entry_ban_clock_started": False if cons_ready else s.entry_ban_clock_started,
                "entry_ban_start_day": -1 if cons_ready else s.entry_ban_start_day,
                "removal_exposed": False if cons_ready else s.removal_exposed,
                "sis_alert_ms": -1 if cons_ready else s.sis_alert_ms,
                "admin_friction_triggered": s.admin_friction_triggered or (ees_late and not s.ees_overstay_flag),
                "system_data_error_triggered": s.system_data_error_triggered or (ees_late and s.ees_overstay_flag),
            }

    elif e.act == 8:  # RENEW_PASSPORT_TRANSLIT_DRIFT
        precond = (
            e.dt == 0
            and e.act_j == s.location
            and s.passport_version == 1
            and (s.has_ees_record or (s.etias_valid and s.passport_version == s.etias_passport_version))
            and s.clock >= s.t_execution
            and not e.gainful_activity
        )
        if precond:
            mid_trig = s.has_ees_record
            updates = {
                "passport_version": s.passport_version + 1,
                "mid_yellow_link": s.mid_yellow_link or mid_trig,
                "admin_friction_triggered": s.admin_friction_triggered or mid_trig,
            }

    elif e.act == 9:  # CARRIER_PRE_BOARD_CHECK
        precond = (
            e.dt == 0
            and not loc_p.is_full_schengen
            and actj_p.has_external_air_sea_border
            and not loc_p.has_open_unchecked_schengen_interface
            and not loc_p.is_surrounded_exclave_requiring_non_home_transit
            and not (loc_p.has_open_eu_to_oct_land_border and actj_p.has_open_eu_to_oct_land_border)
            and e.act_j != s.location
            and (s.t_pre_board_check == -1 or s.clock >= s.t_pre_board_check)
            and s.clock >= s.t_execution
            and not e.gainful_activity
            and not s.carrier_blocked
            and not s.carrier_blocked_lawful
        )
        if precond:
            dir2004_derived = (
                s.traveler_class == 3
                and s.visa_type == 4
                and actj_p.dir_2004_38_applies
                and s.mobile_eu_sponsor
                and s.accompanying_eu_sponsor
            )
            block_dir2004_conflict = dir2004_derived and not s.rp_is_uniform_art39
            block_dir2004_lawful = (
                s.traveler_class == 3
                and s.visa_type == 4
                and not dir2004_derived
                and not s.rp_active
            )
            block_soysal_conflict = (
                s.traveler_class == 2
                and actj_p.soysal_standstill_bound
                and s.providing_cross_border_service
                and s.visa_type == 0
                and not s.rp_active
            )
            block_soysal_lawful = (
                s.traveler_class == 2
                and not s.providing_cross_border_service
                and s.visa_type == 0
                and not s.rp_active
            )
            block_etias = (
                s.etias_valid
                and (s.etias_passport_version != s.passport_version)
                and not s.rp_active
            )
            has_valid_c_visa9 = (
                (s.visa_type in (1, 2, 3))
                and (s.visa_entries_remaining > 0)
                and (s.actual_schengen_days < 90)
                and (s.ees_recorded_days < 90)
            )
            has_valid_annex2_etias9 = (
                (s.traveler_class == 1)
                and s.etias_valid
                and (s.etias_passport_version == s.passport_version)
                and (s.actual_schengen_days < 90)
                and (s.ees_recorded_days < 90)
            )
            block_prov = (
                s.provisional_active
                and not s.rp_active
                and not has_valid_c_visa9
                and not dir2004_derived
                and not has_valid_annex2_etias9
                and (s.provisional_mode != 1)
                and ((s.provisional_mode in (0, 3)) or (e.act_j != s.provisional_ms))
            )
            adverse_block = block_dir2004_conflict or block_soysal_conflict or block_etias or block_prov
            lawful_block = block_dir2004_lawful or block_soysal_lawful
            updates = {
                "t_pre_board_check": s.clock,
                "carrier_blocked": s.carrier_blocked or adverse_block,
                "carrier_blocked_lawful": s.carrier_blocked_lawful or lawful_block,
                "last_adverse_ms": e.act_j if (adverse_block or lawful_block) else s.last_adverse_ms,
                "stranded_no_reentry": s.stranded_no_reentry or block_prov,
                "admin_friction_triggered": s.admin_friction_triggered or block_etias,
                "legal_conflict_triggered": s.legal_conflict_triggered or block_dir2004_conflict or block_soysal_conflict or block_prov,
            }

    elif e.act == 10:  # GRANT_CISA20_2_BILATERAL_EXT
        precond = (
            e.dt == 0
            and e.act_j == s.location
            and actj_p.has_cisa_art20_2_bilateral_ext
            and s.traveler_class == 1
            and s.has_bilateral_cisa20_2_nationality
            and not s.cisa_ext_active
            and not s.rp_active
            and not s.sis_alert_active
            and not s.entry_ban_active
            and not s.non_entry_fiction_active
            and not s.unlawful_activity
            and not s.actual_overstay
            and s.actual_schengen_days <= 90
            and s.clock >= s.t_execution
            and not e.gainful_activity
            and not s.border_refused
            and not s.border_refused_lawful
        )
        if precond:
            updates = {
                "t_decision": s.clock,
                "t_service": s.clock,
                "t_issue": s.clock,
                "cisa_ext_active": True,
                "cisa_ext_ms": e.act_j,
                "cisa_ext_expiry": s.clock + (180 - s.actual_schengen_days),
            }

    elif e.act == 11:  # SCREENING_OR_ASYLUM_2024_PACT
        precond = (
            e.dt == 0
            and actj_p.is_pact_competent_ms
            and not loc_p.is_full_schengen
            and _py_neighbor_ok(loc_p, actj_p)
            and s.clock >= s.t_cutover
            and s.clock >= s.t_execution
            and s.traveler_class == 6
            and not s.non_entry_fiction_active
            and not s.eurodac_enrolled
            and not e.gainful_activity
            and not s.border_refused
            and not s.border_refused_lawful
            and not s.stranded_no_reentry
        )
        if precond:
            updates = {
                "location": e.act_j,
                "prev_location": s.location,
                "t_application": s.clock,
                "t_execution": s.clock,
                "non_entry_fiction_active": True,
                "non_entry_ms": e.act_j,
                "non_entry_expiry": s.clock + 7,
                "eurodac_enrolled": True,
                "asylum_shield_active": True,
            }

    if not precond:
        return False, s

    next_dict = asdict(s)
    next_dict.update(updates)
    return True, StateSnapshot(**next_dict)


def classify_state_category_python(s: StateSnapshot) -> int:
    if s.legal_conflict_triggered:
        return 3
    if s.system_data_error_triggered:
        return 2
    if (
        s.admin_friction_triggered
        or s.border_refused
        or s.carrier_blocked
        or s.stranded_no_reentry
        or s.removal_exposed
        or s.mid_yellow_link
        or s.sis_alert_active
        or s.ees_overstay_flag
        or s.actual_overstay
        or s.sis_prior_consultation_needed
    ):
        return 1
    return 0


def compute_provenance_python(prev_s: StateSnapshot, next_s: StateSnapshot) -> int:
    if next_s.system_data_error_triggered and not prev_s.system_data_error_triggered:
        return 2  # DATA_ERROR_OR_OMISSION
    if next_s.legal_conflict_triggered and not prev_s.legal_conflict_triggered:
        return 1  # UNLAWFUL_ADMIN_ACT
    if next_s.admin_friction_triggered and not prev_s.admin_friction_triggered:
        return 3  # INTERPRETIVE_DISPUTE_BRANCH
    return 0  # LAWFUL_STATUTORY_ACT


def _check_statutory_invariants(
    prev_s: StateSnapshot,
    ev: EventStep,
    next_s: StateSnapshot,
    profiles: List[BMCJurisdictionProfile],
) -> List[str]:
    """Independent statutory invariant assertions checked during Python differential replay."""
    errs: List[str] = []
    # 1. Timestamp monotonicity & legal precedence
    if next_s.clock < prev_s.clock:
        errs.append(f"clock decreased: {prev_s.clock} -> {next_s.clock}")
    if ev.act != 0 and ev.dt != 0:
        errs.append(f"DSP-034/ATK-30 violation: non-WAIT_STAY act {ACTION_NAMES[ev.act]} had dt={ev.dt} != 0")
    if next_s.t_service != -1 and next_s.t_decision != -1 and next_s.t_service < next_s.t_decision:
        errs.append(f"t_service ({next_s.t_service}) < t_decision ({next_s.t_decision})")
    if next_s.t_cutover != prev_s.t_cutover:
        errs.append("t_cutover mutated across transition")
    if ev.act == 3 and next_s.t_issue != prev_s.t_issue:
        errs.append("APPLY_RENEWAL_OR_PERMIT illegally overwrote t_issue")

    # 2. Judicial competence invariant (DSP-030)
    if ev.act == 6:
        if prev_s.sis_alert_active and ev.act_j != prev_s.sis_alert_ms:
            errs.append(f"DSP-030 violation: appeal in {profiles[ev.act_j].code} != sis_alert_ms {profiles[prev_s.sis_alert_ms].code}")
        if (not prev_s.sis_alert_active) and prev_s.rp_revoked and ev.act_j != prev_s.rp_ms:
            errs.append(f"DSP-030 violation: appeal in {profiles[ev.act_j].code} != rp_ms")

    # 3. Territorial & statutory SIS nexus invariant (DSP-031)
    if ev.act == 5:
        aj_p = profiles[ev.act_j]
        if not aj_p.is_sis_sovereign_state:
            errs.append(f"DSP-031 violation: SIS alert issued by non-sovereign {aj_p.code}")
        has_rp = prev_s.rp_active and prev_s.rp_is_uniform_art39 and prev_s.rp_ms == ev.act_j
        has_terr = prev_s.location == ev.act_j and (prev_s.actual_overstay or prev_s.unlawful_activity)
        if not (has_rp or has_terr):
            errs.append(f"DSP-031 violation: extraterritorial ungrounded SIS alert by {aj_p.code}")
        if next_s.system_data_error_triggered != prev_s.system_data_error_triggered:
            errs.append("ATK-32B violation: REVOKE_PERMIT_AND_SIS_ALERT triggered system_data_error")

    # 4. SYNC_EU_DATABASES competence & stale-flag cleanup (ATK-31)
    if ev.act == 7:
        if (not prev_s.ees_exempt_in_db) and next_s.ees_exempt_in_db and ev.act_j != prev_s.rp_ms:
            errs.append(f"ATK-31B violation: EES RP exemption synced by {profiles[ev.act_j].code} != rp_ms")
        if prev_s.sis_prior_consultation_needed and next_s.sis_prior_consultation_done:
            if ev.act_j != prev_s.sis_alert_ms:
                errs.append(f"ATK-31A violation: Art. 28 SIS deletion by {profiles[ev.act_j].code} != sis_alert_ms")
            if (
                next_s.sis_alert_active
                or next_s.judicial_suspension_served
                or next_s.appeal_pending
                or next_s.sis_suspended_not_deleted
                or next_s.entry_ban_active
            ):
                errs.append("ATK-31A violation: stale SIS/appeal/suspension/ban flags remained after Art. 28 deletion")

    # 5. Revoked RP cannot trigger missed_ees_window (ATK-31C)
    if ev.act == 0 and (not prev_s.rp_active) and prev_s.rp_revoked:
        if (not prev_s.admin_friction_triggered) and next_s.admin_friction_triggered and (not next_s.actual_overstay):
            errs.append("ATK-31C violation: revoked RP triggered missed_ees_window friction")

    # 6. GRANT_CISA20_2_BILATERAL_EXT requires not unlawful_activity (ATK-32A)
    if ev.act == 10 and prev_s.unlawful_activity:
        errs.append("ATK-32A violation: CISA 20(2) granted despite unlawful_activity")

    # 7. Valid uniform C-visa, derived Dir 2004/38, or Annex II <90d ETIAS not blocked by provisional receipt (ATK-33A / ATK-35)
    exempt_c = (
        (prev_s.visa_type in (1, 2, 3))
        and prev_s.visa_entries_remaining > 0
        and prev_s.actual_schengen_days < 90
        and prev_s.ees_recorded_days < 90
    )
    exempt_dir = (
        prev_s.traveler_class == 3
        and prev_s.visa_type == 4
        and profiles[ev.act_j].dir_2004_38_applies
        and prev_s.mobile_eu_sponsor
        and prev_s.accompanying_eu_sponsor
    )
    exempt_annex2 = (
        prev_s.traveler_class == 1
        and prev_s.etias_valid
        and prev_s.etias_passport_version == prev_s.passport_version
        and prev_s.actual_schengen_days < 90
        and prev_s.ees_recorded_days < 90
    )
    if ev.act in (1, 9) and (exempt_c or exempt_dir or exempt_annex2):
        if (not prev_s.stranded_no_reentry) and next_s.stranded_no_reentry and prev_s.provisional_active:
            errs.append("ATK-33A/ATK-35 violation: short-stay/Dir2004/38-entitled traveler marked stranded by provisional receipt")

    # 8. EES Art. 2(3)(a) exemption invariant
    if ev.act == 1 and not next_s.border_refused and not next_s.border_refused_lawful:
        if prev_s.rp_active and prev_s.rp_is_uniform_art39 and not prev_s.has_ees_record and next_s.has_ees_record:
            errs.append("EES Art. 2(3)(a) violation: uniform Art. 39 RP holder enrolled in EES")

    # 9. CISA Art. 21(1) cap invariant
    if next_s.other_schengen_ms_days > 90 and classify_state_category_python(next_s) == 0:
        errs.append("CISA Art. 21(1) violation: >90d in other Schengen MS classified LAWFUL_NORMAL")

    # 10. CISA Art. 20(2) territorial extinction on departing cisa_ext_ms (ATK-36B)
    if ev.act in (1, 2) and prev_s.cisa_ext_active and ev.act_j != prev_s.cisa_ext_ms:
        if not next_s.border_refused and not next_s.border_refused_lawful and next_s.cisa_ext_active:
            errs.append(f"ATK-36B violation: cisa_ext_active survived departure from {profiles[prev_s.cisa_ext_ms].code} to {profiles[ev.act_j].code}")

    return errs


def replay_trace_python(
    s0: StateSnapshot,
    events: List[EventStep],
    profiles: List[BMCJurisdictionProfile],
) -> Tuple[bool, List[StateSnapshot], List[str]]:
    """
    Independent zero-Z3 Python state-transition replay oracle + statutory invariant checker.
    """
    errors: List[str] = []
    if not initial_state_valid_python(s0, profiles):
        errors.append("S[0] failed initial_state_valid_python")
        return False, [s0], errors

    states = [s0]
    curr = s0
    for idx, ev in enumerate(events, start=1):
        ok, nxt = step_python(curr, ev, profiles)
        if not ok:
            errors.append(f"Step {idx} ({ACTION_NAMES[ev.act]} -> {profiles[ev.act_j].code}) failed precondition")
            return False, states, errors
        expected_prov = compute_provenance_python(curr, nxt)
        if ev.act_provenance != expected_prov:
            errors.append(f"Step {idx} provenance mismatch: {ev.act_provenance} != {expected_prov}")
            return False, states, errors
        inv_errs = _check_statutory_invariants(curr, ev, nxt, profiles)
        if inv_errs:
            errors.extend(f"Step {idx} invariant: {msg}" for msg in inv_errs)
            return False, states, errors
        states.append(nxt)
        curr = nxt

    return True, states, errors


def _replay_candidate_python(
    s0: StateSnapshot,
    events: List[EventStep],
    profiles: List[BMCJurisdictionProfile],
) -> Optional[StateSnapshot]:
    if not initial_state_valid_python(s0, profiles):
        return None
    curr = s0
    for idx, ev in enumerate(events, start=1):
        ev_step = EventStep(idx, ev.act, ev.act_j, ev.dt, ev.gainful_activity, 0)
        ok, nxt = step_python(curr, ev_step, profiles)
        if not ok:
            return None
        curr = nxt
    return curr


def find_generalized_reducible_python(
    s0: StateSnapshot,
    events: List[EventStep],
    profiles: List[BMCJurisdictionProfile],
    target_cat_idx: int,
) -> Optional[Dict[str, Any]]:
    """
    Generalized Causal Minimality Verifier (ATK-26 / ATK-30 / DSP-034):
    Tests whether ANY strictly shorter valid trajectory (< k steps) reaches `target_cat_idx` via:
      1. Single-step deletion (raw and location-locked act_j shift);
      2. Wait-merging deletion (merging dropped dt or consolidating WAIT_STAY dt to statutory boundaries);
      3. Contiguous 2-step & 3-step detour collapse (raw, location-shifted, and wait-consolidated);
      4. S[0]-origin collapse (replacing S[0].location with S[1].location / EXTERNAL_THIRD_COUNTRY and dropping step 1).
    """
    k = len(events)
    if k <= 1 or target_cat_idx == 0:
        return None

    # 1 & 2. Single-step deletion + location shift + wait-merging / statutory dt consolidation
    for drop_i in range(k):
        pre_s = _replay_candidate_python(s0, events[:drop_i], profiles)
        if pre_s is None:
            continue
        dropped = events[drop_i]
        prefix = events[:drop_i]
        suffix_raw = events[drop_i + 1 :]
        suffix_shift = [
            EventStep(
                ev.step_idx,
                ev.act,
                pre_s.location if ev.act_j == dropped.act_j else ev.act_j,
                ev.dt,
                ev.gainful_activity,
                ev.act_provenance,
            )
            for ev in suffix_raw
        ]

        candidates: List[Tuple[str, List[EventStep]]] = [
            ("single_step_delete", prefix + suffix_raw),
            ("single_step_delete_shift_loc", prefix + suffix_shift),
        ]

        for label_suf, suf in (("keep_loc", suffix_raw), ("shift_loc", suffix_shift)):
            for idx_w, ev_w in enumerate(suf):
                if ev_w.act == 0:
                    for new_dt in sorted({ev_w.dt + dropped.dt, 6, 31, 91, 92, 95}):
                        if 1 <= new_dt <= MAX_DT_WAIT and new_dt != ev_w.dt:
                            mod = list(suf)
                            mod[idx_w] = EventStep(
                                ev_w.step_idx, ev_w.act, ev_w.act_j, new_dt, ev_w.gainful_activity, ev_w.act_provenance
                            )
                            candidates.append((f"wait_merge_suffix_{label_suf}_{ev_w.dt}->{new_dt}", prefix + mod))
            for idx_pw, ev_pw in enumerate(prefix):
                if ev_pw.act == 0:
                    for new_dt in sorted({ev_pw.dt + dropped.dt, 6, 31, 91, 92, 95}):
                        if 1 <= new_dt <= MAX_DT_WAIT and new_dt != ev_pw.dt:
                            mod_pre = list(prefix)
                            mod_pre[idx_pw] = EventStep(
                                ev_pw.step_idx, ev_pw.act, ev_pw.act_j, new_dt, ev_pw.gainful_activity, ev_pw.act_provenance
                            )
                            candidates.append((f"wait_merge_prefix_{label_suf}_{ev_pw.dt}->{new_dt}", mod_pre + suf))

        for method, cand in candidates:
            fin = _replay_candidate_python(s0, cand, profiles)
            if fin is not None and classify_state_category_python(fin) == target_cat_idx:
                return {"method": method, "dropped_step": drop_i + 1, "reduced_k": len(cand)}

    # 3. Arbitrary proper-subsequence / detour collapse (full 2^k - 2 subset check for k <= 7; spans 2..3 for k > 7)
    #    Includes ATK-34A dynamic location-adaptation for location-locked actions (0=WAIT, 3=APPLY, 4=GRANT, 8=RENEW, 10=CISA)
    if k <= 7:
        for drop_cnt in range(1, k):
            for drop_idxs in itertools.combinations(range(k), drop_cnt):
                drop_set = set(drop_idxs)
                rem_raw = [ev for idx, ev in enumerate(events) if idx not in drop_set]
                if drop_cnt >= 2:
                    fin = _replay_candidate_python(s0, rem_raw, profiles)
                    if fin is not None and classify_state_category_python(fin) == target_cat_idx:
                        return {"method": f"drop_{drop_cnt}step_subsequence", "dropped_step": drop_idxs[0] + 1, "reduced_k": len(rem_raw)}
                if initial_state_valid_python(s0, profiles):
                    curr = s0
                    adapted: List[EventStep] = []
                    ok_all = True
                    for step_no, ev in enumerate(rem_raw, start=1):
                        aj = curr.location if (ev.act in (0, 3, 4, 8, 10) and ev.act_j != curr.location) else ev.act_j
                        cand_ev = EventStep(step_no, ev.act, aj, ev.dt, ev.gainful_activity, ev.act_provenance)
                        ok, nxt = step_python(curr, cand_ev, profiles)
                        if not ok:
                            ok_all = False
                            break
                        adapted.append(cand_ev)
                        curr = nxt
                    if ok_all and classify_state_category_python(curr) == target_cat_idx:
                        return {"method": f"subseq_loc_adapt_drop_{drop_cnt}", "dropped_step": drop_idxs[0] + 1, "reduced_k": len(adapted)}

    # 3b. Single-hop destination collapse (ATK-34B): ENTER(X); EXIT(Y) -> direct ENTER(Y) or EXIT(Y)
    for i in range(k - 1):
        if events[i].act == 1 and events[i + 1].act == 2:
            b_idx = events[i + 1].act_j
            hop_cands: List[List[EventStep]] = []
            if b_idx != EXTERNAL_THIRD_COUNTRY_IDX:
                hop_cands.append(events[:i] + [EventStep(i + 1, 1, b_idx, 0, events[i].gainful_activity, events[i].act_provenance)] + events[i + 2 :])
                if events[i].gainful_activity:
                    hop_cands.append(events[:i] + [EventStep(i + 1, 1, b_idx, 0, False, events[i].act_provenance)] + events[i + 2 :])
            hop_cands.append(events[:i] + [EventStep(i + 1, 2, b_idx, 0, False, events[i + 1].act_provenance)] + events[i + 2 :])
            for cand in hop_cands:
                fin = _replay_candidate_python(s0, cand, profiles)
                if fin is not None and classify_state_category_python(fin) == target_cat_idx:
                    return {"method": "enter_exit_single_hop_collapse", "dropped_step": i + 1, "reduced_k": len(cand)}

    for span in (2, 3):
        if k <= span:
            continue
        for i in range(k - span + 1):
            pre_s = _replay_candidate_python(s0, events[:i], profiles)
            if pre_s is None:
                continue
            rem_raw = events[:i] + events[i + span :]
            rem_shift = events[:i] + [
                EventStep(
                    ev.step_idx,
                    ev.act,
                    pre_s.location if ev.act_j == events[i + span - 1].act_j else ev.act_j,
                    ev.dt,
                    ev.gainful_activity,
                    ev.act_provenance,
                )
                for ev in events[i + span :]
            ]
            sum_dt = sum(ev.dt for ev in events[i : i + span])
            span_cands: List[Tuple[str, List[EventStep]]] = [
                (f"drop_{span}step_detour", rem_raw),
                (f"drop_{span}step_detour_shift_loc", rem_shift),
            ]
            for label, base_cand in list(span_cands):
                for idx_w, ev_w in enumerate(base_cand):
                    if ev_w.act == 0:
                        for new_dt in sorted({ev_w.dt + sum_dt, 31, 91, 92}):
                            if 1 <= new_dt <= MAX_DT_WAIT and new_dt != ev_w.dt:
                                mod = list(base_cand)
                                mod[idx_w] = EventStep(
                                    ev_w.step_idx, ev_w.act, ev_w.act_j, new_dt, ev_w.gainful_activity, ev_w.act_provenance
                                )
                                span_cands.append((f"{label}_dt({ev_w.dt}->{new_dt})", mod))
            for method, cand in span_cands:
                fin = _replay_candidate_python(s0, cand, profiles)
                if fin is not None and classify_state_category_python(fin) == target_cat_idx:
                    return {"method": method, "dropped_step": i + 1, "reduced_k": len(cand)}

    # 4. S[0]-origin collapse (replacing S[0].location with EXTERNAL_THIRD_COUNTRY or S[1].location and dropping step 1)
    s1 = _replay_candidate_python(s0, [events[0]], profiles)
    alt_locs = []
    if s0.location != EXTERNAL_THIRD_COUNTRY_IDX and events[0].act == 2 and events[0].act_j == EXTERNAL_THIRD_COUNTRY_IDX:
        alt_locs.append(EXTERNAL_THIRD_COUNTRY_IDX)
    if s1 is not None and s1.location != s0.location:
        alt_locs.append(s1.location)
    for alt_loc in alt_locs:
        alt_s0_dict = asdict(s0)
        alt_s0_dict["location"] = alt_loc
        alt_s0 = StateSnapshot(**alt_s0_dict)
        fin = _replay_candidate_python(alt_s0, events[1:], profiles)
        if fin is not None and classify_state_category_python(fin) == target_cat_idx:
            return {"method": "s0_origin_collapse", "dropped_step": 1, "reduced_k": k - 1}

    return None


def find_redundant_step_python(
    s0: StateSnapshot,
    events: List[EventStep],
    profiles: List[BMCJurisdictionProfile],
    target_cat_idx: int,
) -> Optional[int]:
    """
    Generalized causal irreducibility check (DSP-034 / ATK-30):
    Returns 0-based step index if ANY generalized reduction (single-step deletion,
    wait-merging, 2/3-step detour collapse, or S[0]-origin collapse) produces a shorter
    valid trace reaching `target_cat_idx`, or None if strictly irreducible.
    """
    res = find_generalized_reducible_python(s0, events, profiles, target_cat_idx)
    if res is not None:
        return int(res["dropped_step"]) - 1
    return None


def is_causally_irreducible(
    s0: StateSnapshot,
    events: List[EventStep],
    profiles: List[BMCJurisdictionProfile],
    target_cat_idx: Optional[int] = None,
) -> bool:
    """
    Returns True iff the trace passes independent Python replay AND resists ALL FOUR
    generalized causal minimality reductions (single-step deletion, wait-merging,
    2/3-step detour collapse, and S[0]-origin collapse).
    """
    ok, states, _ = replay_trace_python(s0, events, profiles)
    if not ok:
        return False
    final_cat = classify_state_category_python(states[-1])
    if target_cat_idx is not None and final_cat != target_cat_idx:
        return False
    if final_cat == 0:
        return True
    return find_generalized_reducible_python(s0, events, profiles, final_cat) is None


# ---------------------------------------------------------------------------
# Z3 Symbolic Lookup & Forward State-Transition Encoding
# ---------------------------------------------------------------------------

def _z3_lookup_bool(j_var: z3.ArithRef, profiles: List[BMCJurisdictionProfile], attr: str) -> z3.BoolRef:
    expr: z3.BoolRef = z3.BoolVal(bool(getattr(profiles[-1], attr)))
    for p in reversed(profiles[:-1]):
        expr = z3.If(j_var == p.idx, z3.BoolVal(bool(getattr(p, attr))), expr)
    return expr


def _z3_lookup_int(j_var: z3.ArithRef, profiles: List[BMCJurisdictionProfile], attr: str) -> z3.ArithRef:
    expr: z3.ArithRef = z3.IntVal(int(getattr(profiles[-1], attr)))
    for p in reversed(profiles[:-1]):
        expr = z3.If(j_var == p.idx, z3.IntVal(int(getattr(p, attr))), expr)
    return expr


class SymbolicState:
    def __init__(self, step: int) -> None:
        self.step = step
        self.vars: Dict[str, Any] = {}
        for name in INT_STATE_FIELDS:
            v = z3.Int(f"s{step}_{name}")
            setattr(self, name, v)
            self.vars[name] = v
        for name in BOOL_STATE_FIELDS:
            v = z3.Bool(f"s{step}_{name}")
            setattr(self, name, v)
            self.vars[name] = v


class SymbolicEvent:
    def __init__(self, step: int) -> None:
        self.step = step
        self.act = z3.Int(f"e{step}_act")
        self.act_j = z3.Int(f"e{step}_act_j")
        self.dt = z3.Int(f"e{step}_dt")
        self.gainful_activity = z3.Bool(f"e{step}_gainful")
        self.act_provenance = z3.Int(f"e{step}_prov")


@dataclass(frozen=True)
class ProfileVars:
    is_eu_ms: z3.BoolRef
    is_full_schengen: z3.BoolRef
    is_ees_active: z3.BoolRef
    dir_2004_38_applies: z3.BoolRef
    afmp_or_wa_applies: z3.BoolRef
    has_open_unchecked_schengen_interface: z3.BoolRef
    has_manual_ees_exit_remedy: z3.BoolRef
    art2_3_g_microstate_national_exempt: z3.BoolRef
    unilateral_schengen_visa_dec565: z3.BoolRef
    gibraltar_2026_es_annex22_card: z3.BoolRef
    territorial_exit_check_to_mainland_schengen: z3.BoolRef
    special_entry_permit_derogation: z3.BoolRef
    is_surrounded_exclave_requiring_non_home_transit: z3.BoolRef
    surrounding_transit_idx: z3.ArithRef
    has_open_eu_to_oct_land_border: z3.BoolRef
    provisional_reentry_mode: z3.ArithRef
    appeal_auto_suspensive_return: z3.BoolRef
    art6_3_gainful_visa_derogation: z3.BoolRef
    soysal_standstill_bound: z3.BoolRef
    has_cisa_art20_2_bilateral_ext: z3.BoolRef
    single_permit_2024_1233_unemployment_clash: z3.BoolRef
    is_sis_sovereign_state: z3.BoolRef
    is_pact_competent_ms: z3.BoolRef
    has_external_air_sea_border: z3.BoolRef
    has_restricted_neighbors: z3.BoolRef
    gateway_idx_1: z3.ArithRef
    gateway_idx_2: z3.ArithRef
    gateway_idx_3: z3.ArithRef


def _build_profile_vars(j_var: z3.ArithRef, profiles: List[BMCJurisdictionProfile]) -> ProfileVars:
    return ProfileVars(
        is_eu_ms=_z3_lookup_bool(j_var, profiles, "is_eu_ms"),
        is_full_schengen=_z3_lookup_bool(j_var, profiles, "is_full_schengen"),
        is_ees_active=_z3_lookup_bool(j_var, profiles, "is_ees_active"),
        dir_2004_38_applies=_z3_lookup_bool(j_var, profiles, "dir_2004_38_applies"),
        afmp_or_wa_applies=_z3_lookup_bool(j_var, profiles, "afmp_or_wa_applies"),
        has_open_unchecked_schengen_interface=_z3_lookup_bool(j_var, profiles, "has_open_unchecked_schengen_interface"),
        has_manual_ees_exit_remedy=_z3_lookup_bool(j_var, profiles, "has_manual_ees_exit_remedy"),
        art2_3_g_microstate_national_exempt=_z3_lookup_bool(j_var, profiles, "art2_3_g_microstate_national_exempt"),
        unilateral_schengen_visa_dec565=_z3_lookup_bool(j_var, profiles, "unilateral_schengen_visa_dec565"),
        gibraltar_2026_es_annex22_card=_z3_lookup_bool(j_var, profiles, "gibraltar_2026_es_annex22_card"),
        territorial_exit_check_to_mainland_schengen=_z3_lookup_bool(j_var, profiles, "territorial_exit_check_to_mainland_schengen"),
        special_entry_permit_derogation=_z3_lookup_bool(j_var, profiles, "special_entry_permit_derogation"),
        is_surrounded_exclave_requiring_non_home_transit=_z3_lookup_bool(j_var, profiles, "is_surrounded_exclave_requiring_non_home_transit"),
        surrounding_transit_idx=_z3_lookup_int(j_var, profiles, "surrounding_transit_idx"),
        has_open_eu_to_oct_land_border=_z3_lookup_bool(j_var, profiles, "has_open_eu_to_oct_land_border"),
        provisional_reentry_mode=_z3_lookup_int(j_var, profiles, "provisional_reentry_mode"),
        appeal_auto_suspensive_return=_z3_lookup_bool(j_var, profiles, "appeal_auto_suspensive_return"),
        art6_3_gainful_visa_derogation=_z3_lookup_bool(j_var, profiles, "art6_3_gainful_visa_derogation"),
        soysal_standstill_bound=_z3_lookup_bool(j_var, profiles, "soysal_standstill_bound"),
        has_cisa_art20_2_bilateral_ext=_z3_lookup_bool(j_var, profiles, "has_cisa_art20_2_bilateral_ext"),
        single_permit_2024_1233_unemployment_clash=_z3_lookup_bool(j_var, profiles, "single_permit_2024_1233_unemployment_clash"),
        is_sis_sovereign_state=_z3_lookup_bool(j_var, profiles, "is_sis_sovereign_state"),
        is_pact_competent_ms=_z3_lookup_bool(j_var, profiles, "is_pact_competent_ms"),
        has_external_air_sea_border=_z3_lookup_bool(j_var, profiles, "has_external_air_sea_border"),
        has_restricted_neighbors=_z3_lookup_bool(j_var, profiles, "has_restricted_neighbors"),
        gateway_idx_1=_z3_lookup_int(j_var, profiles, "gateway_idx_1"),
        gateway_idx_2=_z3_lookup_int(j_var, profiles, "gateway_idx_2"),
        gateway_idx_3=_z3_lookup_int(j_var, profiles, "gateway_idx_3"),
    )


def _z3_initial_constraints(s0: SymbolicState, profiles: List[BMCJurisdictionProfile]) -> List[z3.BoolRef]:
    cs: List[z3.BoolRef] = [
        s0.traveler_class >= 0,
        s0.traveler_class < len(TRAVELER_CLASS_NAMES),
        s0.clock == 0,
        s0.t_execution == 0,
        z3.Or(*[s0.t_cutover == v for v in T_CUTOVER_OPTIONS]),
        s0.etias_passport_version == 1,
        s0.passport_version == 1,
    ]
    for f in (
        "t_application", "t_decision", "t_service", "t_issue",
        "t_sync_visible", "t_pre_board_check", "prev_location",
        "entered_schengen_ms", "rp_ms", "rp_expiry", "provisional_ms",
        "provisional_issued_day", "cisa_ext_ms", "cisa_ext_expiry",
        "ees_pending_sync_deadline", "sis_alert_ms", "appeal_ms",
        "last_adverse_ms", "non_entry_ms", "non_entry_expiry",
        "entry_ban_start_day",
    ):
        cs.append(s0.vars[f] == -1)

    for f in (
        "actual_schengen_days", "other_schengen_ms_days",
        "days_outside_schengen_continuous", "cisa_bilat_days_in_ms",
        "provisional_mode", "ees_recorded_days", "ees_passport_version",
    ):
        cs.append(s0.vars[f] == 0)

    symbolic_init_bools = {
        "has_bilateral_cisa20_2_nationality",
        "mobile_eu_sponsor",
        "accompanying_eu_sponsor",
        "providing_cross_border_service",
        "etias_valid",
    }
    for f in BOOL_STATE_FIELDS:
        if f not in symbolic_init_bools:
            cs.append(z3.Not(s0.vars[f]))

    cs.append(z3.Implies(s0.traveler_class != 1, z3.Not(s0.has_bilateral_cisa20_2_nationality)))
    cs.append(z3.Implies(s0.traveler_class != 2, z3.Not(s0.providing_cross_border_service)))
    cs.append(z3.Implies(s0.traveler_class != 3, z3.And(z3.Not(s0.mobile_eu_sponsor), z3.Not(s0.accompanying_eu_sponsor))))

    micro_exempt_home = _z3_lookup_bool(s0.microstate_home_j, profiles, "art2_3_g_microstate_national_exempt")
    loc_gib = _z3_lookup_bool(s0.location, profiles, "gibraltar_2026_es_annex22_card")

    cs.append(
        z3.If(
            s0.traveler_class == 5,
            z3.And(
                s0.microstate_home_j >= 0,
                s0.microstate_home_j < 50,
                micro_exempt_home,
                z3.Or(s0.location == EXTERNAL_THIRD_COUNTRY_IDX, s0.location == s0.microstate_home_j),
            ),
            z3.And(
                s0.microstate_home_j == -1,
                z3.If(
                    z3.And(s0.traveler_class == 4, s0.visa_type == 5),
                    z3.Or(s0.location == EXTERNAL_THIRD_COUNTRY_IDX, loc_gib),
                    s0.location == EXTERNAL_THIRD_COUNTRY_IDX,
                ),
            ),
        )
    )

    cs.append(
        z3.If(
            s0.traveler_class == 0,
            z3.And(z3.Or(s0.visa_type == 1, s0.visa_type == 2, s0.visa_type == 3), z3.Not(s0.etias_valid)),
            z3.If(
                s0.traveler_class == 1,
                z3.And(s0.visa_type == 0, s0.etias_valid),
                z3.If(
                    s0.traveler_class == 2,
                    z3.And(s0.visa_type == 0, z3.Not(s0.etias_valid)),
                    z3.If(
                        s0.traveler_class == 3,
                        z3.And(s0.visa_type == 4, z3.Not(s0.etias_valid)),
                        z3.If(
                            s0.traveler_class == 4,
                            z3.And(z3.Or(s0.visa_type == 0, s0.visa_type == 5), z3.Not(s0.etias_valid)),
                            z3.And(s0.visa_type == 0, z3.Not(s0.etias_valid)),
                        ),
                    ),
                ),
            ),
        )
    )

    cs.append(
        s0.visa_entries_remaining == z3.If(
            s0.visa_type == 0, 0,
            z3.If(s0.visa_type == 1, 1, z3.If(s0.visa_type == 2, 2, 99)),
        )
    )
    return cs


def _z3_neighbor_ok(src_loc: z3.ArithRef, src_p: ProfileVars, dst_loc: z3.ArithRef, dst_p: ProfileVars) -> z3.BoolRef:
    return z3.And(
        z3.Implies(dst_p.has_restricted_neighbors, z3.Or(src_loc == dst_p.gateway_idx_1, src_loc == dst_p.gateway_idx_2, src_loc == dst_p.gateway_idx_3)),
        z3.Implies(src_p.has_restricted_neighbors, z3.Or(dst_loc == src_p.gateway_idx_1, dst_loc == src_p.gateway_idx_2, dst_loc == src_p.gateway_idx_3)),
    )


def _z3_advance_time(s: SymbolicState, dt: z3.ArithRef, loc_p: ProfileVars) -> Dict[str, Any]:
    new_clock = s.clock + dt
    in_schengen_phys = z3.And(loc_p.is_full_schengen, z3.Not(s.non_entry_fiction_active))
    rp_still = z3.And(s.rp_active, new_clock <= s.rp_expiry)
    cisa_still = z3.And(s.cisa_ext_active, new_clock <= s.cisa_ext_expiry)
    ne_expired = z3.And(s.non_entry_fiction_active, new_clock > s.non_entry_expiry)
    ne_still = z3.And(s.non_entry_fiction_active, z3.Not(ne_expired))

    raw_outside = s.days_outside_schengen_continuous + dt
    rolled_reset = z3.And(z3.Not(s.non_entry_fiction_active), raw_outside >= 90)

    new_days_outside = z3.If(in_schengen_phys, z3.IntVal(0), raw_outside)
    new_actual = z3.If(
        in_schengen_phys,
        s.actual_schengen_days + dt,
        z3.If(rolled_reset, z3.IntVal(0), s.actual_schengen_days),
    )
    new_other_ms = z3.If(
        in_schengen_phys,
        z3.If(
            z3.And(rp_still, s.rp_is_uniform_art39, s.location != s.rp_ms),
            s.other_schengen_ms_days + dt,
            s.other_schengen_ms_days,
        ),
        z3.If(rolled_reset, z3.IntVal(0), s.other_schengen_ms_days),
    )
    new_bilat = z3.If(
        z3.And(s.cisa_ext_active, s.location == s.cisa_ext_ms),
        s.cisa_bilat_days_in_ms + dt,
        s.cisa_bilat_days_in_ms,
    )

    ees_active_now = z3.And(s.ees_clock_running, z3.Not(s.ees_exempt_in_db), new_clock >= s.t_cutover)
    rolled_ees_reset = z3.And(z3.Not(in_schengen_phys), z3.Not(s.non_entry_fiction_active), new_days_outside >= 90, z3.Not(s.ees_clock_running))
    new_ees_days = z3.If(
        rolled_ees_reset,
        z3.IntVal(0),
        z3.If(ees_active_now, s.ees_recorded_days + dt, s.ees_recorded_days),
    )

    other_ms_overstay = z3.And(rp_still, s.rp_is_uniform_art39, new_other_ms > 90)
    new_actual_overstay = z3.Or(s.actual_overstay, other_ms_overstay)
    ees_overstay = z3.Or(s.ees_overstay_flag, z3.And(ees_active_now, new_ees_days > 90))

    substantive_lawful = z3.And(
        z3.Not(new_actual_overstay),
        z3.Not(s.unlawful_activity),
        z3.Or(
            z3.Not(loc_p.is_full_schengen),
            new_actual <= 90,
            z3.And(rp_still, z3.Or(s.rp_is_uniform_art39, s.rp_ms == s.location)),
            z3.And(cisa_still, s.cisa_ext_ms == s.location, new_actual <= 180),
            s.asylum_shield_active,
            z3.And(s.provisional_active, s.provisional_ms == s.location),
        ),
    )
    ees_false_overstay = z3.And(ees_active_now, new_ees_days > 90, substantive_lawful)
    eurodac_split = z3.And(ne_expired, s.eurodac_enrolled, z3.Not(s.has_ees_record), loc_p.is_full_schengen)
    missed_ees_window = z3.And(
        s.rp_active,
        rp_still,
        s.ees_pending_sync_deadline != -1,
        s.t_issue != -1,
        s.t_sync_visible < s.t_issue,
        new_clock > (s.t_issue + 5),
        z3.Not(s.ees_exempt_in_db),
    )

    return {
        "clock": new_clock,
        "actual_schengen_days": new_actual,
        "other_schengen_ms_days": new_other_ms,
        "days_outside_schengen_continuous": new_days_outside,
        "cisa_bilat_days_in_ms": new_bilat,
        "ees_recorded_days": new_ees_days,
        "rp_active": rp_still,
        "cisa_ext_active": cisa_still,
        "non_entry_fiction_active": ne_still,
        "actual_overstay": new_actual_overstay,
        "ees_overstay_flag": ees_overstay,
        "last_adverse_ms": z3.If(z3.Or(other_ms_overstay, z3.And(ees_active_now, new_ees_days > 90)), s.location, s.last_adverse_ms),
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, missed_ees_window, other_ms_overstay),
        "system_data_error_triggered": z3.Or(s.system_data_error_triggered, ees_false_overstay, eurodac_split),
    }


def _z3_has_lawful_stay_for_wait(s: SymbolicState, dt: z3.ArithRef, loc_p: ProfileVars) -> z3.BoolRef:
    new_clock = s.clock + dt
    new_actual = s.actual_schengen_days + dt
    return z3.Or(
        z3.Not(loc_p.is_full_schengen),
        s.non_entry_fiction_active,
        s.asylum_shield_active,
        z3.And(
            z3.Not(s.unlawful_activity),
            z3.Or(
                new_actual <= 90,
                z3.And(s.rp_active, new_clock <= s.rp_expiry, z3.Or(s.rp_is_uniform_art39, s.rp_ms == s.location)),
                z3.And(s.cisa_ext_active, new_clock <= s.cisa_ext_expiry, s.cisa_ext_ms == s.location, new_actual <= 180),
                z3.And(s.provisional_active, s.provisional_ms == s.location, s.t_application != -1, (new_clock - s.t_application) <= 180),
                z3.And(s.traveler_class == 5, loc_p.art2_3_g_microstate_national_exempt),
            ),
        ),
    )


def _z3_step_constraints(
    s: SymbolicState,
    e: SymbolicEvent,
    sn: SymbolicState,
    profiles: List[BMCJurisdictionProfile],
) -> List[z3.BoolRef]:
    cs: List[z3.BoolRef] = [
        e.act >= 0,
        e.act <= 11,
        e.act_j >= 0,
        e.act_j < 50,
    ]
    loc_p = _build_profile_vars(s.location, profiles)
    actj_p = _build_profile_vars(e.act_j, profiles)

    action_preconds: List[z3.BoolRef] = []
    action_updates: List[Dict[str, Any]] = []

    # 0 = WAIT_STAY
    has_active_reason0 = z3.Or(
        loc_p.is_full_schengen,
        s.actual_schengen_days > 0,
        s.ees_clock_running,
        s.rp_active,
        s.provisional_active,
        s.cisa_ext_active,
        s.non_entry_fiction_active,
    )
    pre0 = z3.And(
        e.dt >= 1,
        e.dt <= MAX_DT_WAIT,
        e.act_j == s.location,
        z3.Not(e.gainful_activity),
        s.clock >= s.t_execution,
        has_active_reason0,
        _z3_has_lawful_stay_for_wait(s, e.dt, loc_p),
    )
    upd0 = _z3_advance_time(s, e.dt, loc_p)
    upd0["t_execution"] = upd0["clock"]
    action_preconds.append(pre0)
    action_updates.append(upd0)

    # 1 = ENTER_JURISDICTION
    ext_schengen_entry = z3.And(actj_p.is_full_schengen, z3.Not(loc_p.is_full_schengen))
    leaving_schengen1 = z3.And(loc_p.is_full_schengen, z3.Not(actj_p.is_full_schengen))
    exclave_pre = z3.Or(z3.Not(actj_p.is_surrounded_exclave_requiring_non_home_transit), s.location == actj_p.surrounding_transit_idx)
    exclave_exit_pre = z3.Or(z3.Not(loc_p.is_surrounded_exclave_requiring_non_home_transit), e.act_j == loc_p.surrounding_transit_idx)
    neighbor_ok1 = _z3_neighbor_ok(s.location, loc_p, e.act_j, actj_p)
    non_entry_ok = z3.Not(z3.And(s.non_entry_fiction_active, actj_p.is_full_schengen, e.act_j != s.non_entry_ms))
    gainful_ok = z3.Or(z3.Not(e.gainful_activity), s.traveler_class == 1, s.traveler_class == 2)
    is_gib_es_target = z3.And(
        actj_p.is_eu_ms,
        actj_p.is_full_schengen,
        actj_p.provisional_reentry_mode == 2,
        z3.Not(actj_p.soysal_standstill_bound),
    )
    dir2004_derived = z3.And(
        s.traveler_class == 3,
        s.visa_type == 4,
        actj_p.dir_2004_38_applies,
        s.mobile_eu_sponsor,
        s.accompanying_eu_sponsor,
    )
    soysal_entitled = z3.And(
        s.traveler_class == 2,
        actj_p.soysal_standstill_bound,
        s.providing_cross_border_service,
        e.gainful_activity,
    )
    has_cred = z3.Or(
        z3.Not(ext_schengen_entry),
        z3.And(s.traveler_class == 5, actj_p.art2_3_g_microstate_national_exempt),
        z3.And(s.traveler_class == 3, s.visa_type == 4),
        soysal_entitled,
        z3.And(s.traveler_class == 4, s.visa_type == 5, is_gib_es_target),
        z3.And(s.traveler_class == 4, actj_p.afmp_or_wa_applies),
        s.rp_active,
        s.provisional_active,
        s.visa_type == 1,
        s.visa_type == 2,
        s.visa_type == 3,
        s.etias_valid,
    )
    cy_dec565_ok1 = z3.Or(
        z3.Not(actj_p.unilateral_schengen_visa_dec565),
        s.rp_active,
        s.traveler_class != 0,
        s.visa_type == 2,
        s.visa_type == 3,
    )
    pre1 = z3.And(
        e.dt == 0,
        e.act_j != s.location,
        e.act_j != EXTERNAL_THIRD_COUNTRY_IDX,
        z3.Not(leaving_schengen1),
        exclave_pre,
        exclave_exit_pre,
        neighbor_ok1,
        non_entry_ok,
        gainful_ok,
        has_cred,
        cy_dec565_ok1,
        s.clock >= s.t_execution,
        z3.Or(s.t_pre_board_check == -1, s.clock >= s.t_pre_board_check),
        z3.Not(s.stranded_no_reentry),
    )

    border_checked = z3.Or(ext_schengen_entry, actj_p.special_entry_permit_derogation)
    exclave_or_ext = z3.Or(ext_schengen_entry, loc_p.is_surrounded_exclave_requiring_non_home_transit)

    spec_missing = z3.And(actj_p.special_entry_permit_derogation, z3.Not(z3.And(s.rp_active, s.rp_ms == e.act_j)))
    etias_mismatch = z3.And(
        border_checked,
        s.etias_valid,
        s.etias_passport_version != s.passport_version,
        actj_p.is_full_schengen,
        z3.Not(s.rp_active),
        s.visa_type == 0,
    )
    gib_invalid = z3.And(
        border_checked,
        s.visa_type == 5,
        actj_p.is_full_schengen,
        z3.Not(z3.And(loc_p.gibraltar_2026_es_annex22_card, is_gib_es_target)),
        z3.Not(s.rp_active),
    )
    sis_dir2004 = z3.And(border_checked, s.sis_alert_active, actj_p.is_full_schengen, dir2004_derived)
    sis_stale_susp = z3.And(
        border_checked,
        s.sis_alert_active,
        actj_p.is_full_schengen,
        s.sis_suspended_not_deleted,
        s.judicial_suspension_served,
        s.t_service != -1,
        s.t_decision != -1,
        s.t_service >= s.t_decision,
        s.clock >= s.t_service,
        z3.Not(sis_dir2004),
    )
    sis_consult_lag = z3.And(
        border_checked,
        s.sis_alert_active,
        actj_p.is_full_schengen,
        z3.Not(sis_dir2004),
        z3.Not(sis_stale_susp),
        s.rp_active,
        z3.Or(
            z3.And(s.sis_prior_consultation_needed, z3.Not(s.sis_prior_consultation_done)),
            s.sis_alert_ms != s.rp_ms,
        ),
    )
    sis_lawful = z3.And(
        border_checked,
        s.sis_alert_active,
        actj_p.is_full_schengen,
        z3.Not(sis_dir2004),
        z3.Not(sis_stale_susp),
        z3.Not(sis_consult_lag),
    )
    has_valid_c_visa1 = z3.And(
        z3.Or(s.visa_type == 1, s.visa_type == 2, s.visa_type == 3),
        s.visa_entries_remaining > 0,
        s.actual_schengen_days < 90,
        s.ees_recorded_days < 90,
    )
    has_valid_annex2_etias1 = z3.And(
        s.traveler_class == 1,
        s.etias_valid,
        s.etias_passport_version == s.passport_version,
        s.actual_schengen_days < 90,
        s.ees_recorded_days < 90,
    )
    prov_scope = z3.And(
        s.provisional_active,
        z3.Not(s.rp_active),
        z3.Not(has_valid_c_visa1),
        z3.Not(dir2004_derived),
        z3.Not(has_valid_annex2_etias1),
        actj_p.is_full_schengen,
        z3.Or(
            z3.Not(loc_p.is_full_schengen),
            loc_p.is_surrounded_exclave_requiring_non_home_transit,
            s.actual_schengen_days > 90,
        ),
    )
    prov_none = z3.And(prov_scope, s.provisional_mode == 0)
    prov_hub = z3.And(prov_scope, s.provisional_mode == 2, e.act_j != s.provisional_ms)
    prov_cap = z3.And(prov_scope, s.provisional_mode == 2, e.act_j == s.provisional_ms, s.t_application != -1, (s.clock - s.t_application) > 90)
    prov_lapsed = z3.And(prov_scope, s.provisional_mode == 3)

    art6_3_lawful = z3.And(
        border_checked,
        e.gainful_activity,
        actj_p.is_full_schengen,
        s.traveler_class == 1,
        actj_p.art6_3_gainful_visa_derogation,
        s.visa_type == 0,
        z3.Not(s.rp_active),
    )
    soysal_lawful = z3.And(
        border_checked,
        e.gainful_activity,
        actj_p.is_full_schengen,
        s.traveler_class == 2,
        z3.Or(z3.Not(actj_p.soysal_standstill_bound), z3.Not(s.providing_cross_border_service)),
        actj_p.art6_3_gainful_visa_derogation,
        s.visa_type == 0,
        z3.Not(s.rp_active),
    )
    internal_unlawful_gainful = z3.And(
        z3.Not(border_checked),
        e.gainful_activity,
        actj_p.is_full_schengen,
        z3.Not(s.rp_active),
        z3.Or(
            z3.And(s.traveler_class == 1, actj_p.art6_3_gainful_visa_derogation),
            z3.And(
                s.traveler_class == 2,
                z3.Or(z3.Not(actj_p.soysal_standstill_bound), z3.Not(s.providing_cross_border_service)),
                actj_p.art6_3_gainful_visa_derogation,
            ),
        ),
    )
    cisa_other_ms_overstay_entry = z3.And(
        actj_p.is_full_schengen,
        z3.Not(s.rp_active),
        s.cisa_ext_active,
        e.act_j != s.cisa_ext_ms,
        s.actual_schengen_days > 90,
    )
    uses_uniform_visa = z3.And(
        ext_schengen_entry,
        z3.Or(s.visa_type == 1, s.visa_type == 2),
        z3.Not(s.rp_active),
        z3.Not(z3.And(s.provisional_active, s.provisional_mode == 1)),
        z3.Not(dir2004_derived),
        z3.Not(soysal_entitled),
        z3.Not(z3.And(s.traveler_class == 5, actj_p.art2_3_g_microstate_national_exempt)),
    )
    visa_exh = z3.And(uses_uniform_visa, s.visa_entries_remaining <= 0)
    visa_exh_trap = z3.And(visa_exh, z3.Or(loc_p.unilateral_schengen_visa_dec565, loc_p.territorial_exit_check_to_mainland_schengen))
    visa_exh_lawful = z3.And(visa_exh, z3.Not(visa_exh_trap))

    local_rp_block = z3.And(
        s.rp_active,
        z3.Not(s.rp_is_uniform_art39),
        s.rp_ms != e.act_j,
        actj_p.is_full_schengen,
        exclave_or_ext,
    )
    local_rp_exclave_conf = z3.And(local_rp_block, loc_p.is_surrounded_exclave_requiring_non_home_transit)
    local_rp_lawful = z3.And(local_rp_block, z3.Not(local_rp_exclave_conf))

    static_dir2004_lawful = z3.And(
        border_checked,
        actj_p.is_full_schengen,
        s.traveler_class == 3,
        s.visa_type == 4,
        z3.Not(dir2004_derived),
        z3.Not(s.rp_active),
    )

    mid_hold = z3.And(s.mid_yellow_link, actj_p.is_ees_active, border_checked)

    lawful_refusal_now = z3.Or(
        art6_3_lawful, soysal_lawful, visa_exh_lawful, local_rp_lawful, static_dir2004_lawful, sis_lawful
    )
    adverse_refusal_now = z3.Or(
        spec_missing, etias_mismatch, gib_invalid,
        sis_dir2004, sis_stale_susp, sis_consult_lag,
        prov_none, prov_hub, prov_cap, prov_lapsed,
        visa_exh_trap, local_rp_exclave_conf,
    )
    refused_now = z3.Or(lawful_refusal_now, adverse_refusal_now)
    stranded_now = z3.Or(prov_none, prov_hub, prov_cap, prov_lapsed, visa_exh_trap, local_rp_exclave_conf)
    friction_now = z3.Or(spec_missing, etias_mismatch, mid_hold, gib_invalid, sis_consult_lag)
    data_err_now = sis_stale_susp
    conflict_now = z3.Or(sis_dir2004, prov_hub, prov_cap, prov_lapsed, visa_exh_trap, local_rp_exclave_conf)

    ees_art2_3_a_exempt = z3.Or(
        z3.And(s.rp_active, s.rp_is_uniform_art39),
        dir2004_derived,
        z3.And(s.traveler_class == 5, actj_p.art2_3_g_microstate_national_exempt),
    )
    logs_ees = z3.And(
        ext_schengen_entry,
        actj_p.is_ees_active,
        s.clock >= s.t_cutover,
        z3.Not(ees_art2_3_a_exempt),
        z3.Not(s.non_entry_fiction_active),
    )

    cisa_enter_clear = z3.And(z3.Not(refused_now), s.cisa_ext_active, e.act_j != s.cisa_ext_ms)
    upd1 = {
        "location": z3.If(refused_now, s.location, e.act_j),
        "prev_location": z3.If(refused_now, s.prev_location, s.location),
        "t_execution": s.clock,
        "days_outside_schengen_continuous": z3.If(z3.And(z3.Not(refused_now), actj_p.is_full_schengen), z3.IntVal(0), s.days_outside_schengen_continuous),
        "gainful_activity_active": z3.If(refused_now, s.gainful_activity_active, z3.Or(s.gainful_activity_active, e.gainful_activity)),
        "unlawful_activity": z3.If(refused_now, s.unlawful_activity, z3.Or(s.unlawful_activity, internal_unlawful_gainful)),
        "actual_overstay": z3.If(refused_now, s.actual_overstay, z3.Or(s.actual_overstay, cisa_other_ms_overstay_entry)),
        "cisa_ext_active": z3.If(cisa_enter_clear, z3.BoolVal(False), s.cisa_ext_active),
        "cisa_ext_ms": z3.If(cisa_enter_clear, z3.IntVal(-1), s.cisa_ext_ms),
        "cisa_ext_expiry": z3.If(cisa_enter_clear, z3.IntVal(-1), s.cisa_ext_expiry),
        "visa_entries_remaining": z3.If(refused_now, s.visa_entries_remaining, z3.If(uses_uniform_visa, s.visa_entries_remaining - 1, s.visa_entries_remaining)),
        "entered_schengen_ms": z3.If(refused_now, s.entered_schengen_ms, z3.If(z3.And(ext_schengen_entry, s.entered_schengen_ms == -1), e.act_j, s.entered_schengen_ms)),
        "has_ees_record": z3.If(refused_now, s.has_ees_record, z3.Or(s.has_ees_record, logs_ees)),
        "ees_passport_version": z3.If(z3.And(z3.Not(refused_now), logs_ees), s.passport_version, s.ees_passport_version),
        "ees_clock_running": z3.If(z3.And(z3.Not(refused_now), logs_ees), z3.Not(s.ees_exempt_in_db), s.ees_clock_running),
        "border_refused": z3.If(refused_now, adverse_refusal_now, z3.BoolVal(False)),
        "border_refused_lawful": z3.If(refused_now, lawful_refusal_now, z3.BoolVal(False)),
        "last_adverse_ms": z3.If(refused_now, e.act_j, s.last_adverse_ms),
        "stranded_no_reentry": z3.If(refused_now, z3.Or(s.stranded_no_reentry, stranded_now), s.stranded_no_reentry),
        "admin_friction_triggered": z3.If(refused_now, z3.Or(s.admin_friction_triggered, friction_now), z3.Or(s.admin_friction_triggered, friction_now, cisa_other_ms_overstay_entry)),
        "system_data_error_triggered": z3.If(refused_now, z3.Or(s.system_data_error_triggered, data_err_now), s.system_data_error_triggered),
        "legal_conflict_triggered": z3.If(refused_now, z3.Or(s.legal_conflict_triggered, conflict_now), s.legal_conflict_triggered),
    }
    action_preconds.append(pre1)
    action_updates.append(upd1)

    # 2 = EXIT_JURISDICTION
    neighbor_ok2 = _z3_neighbor_ok(s.location, loc_p, e.act_j, actj_p)
    valid_exit_route2 = z3.Or(
        e.act_j == EXTERNAL_THIRD_COUNTRY_IDX,
        loc_p.is_full_schengen,
        z3.And(loc_p.has_open_eu_to_oct_land_border, actj_p.has_open_eu_to_oct_land_border),
    )
    cy_dec565_ok2 = z3.Or(
        z3.Not(actj_p.unilateral_schengen_visa_dec565),
        s.rp_active,
        s.traveler_class != 0,
        s.visa_type == 2,
        s.visa_type == 3,
    )
    pre2 = z3.And(
        e.dt == 0,
        s.location != EXTERNAL_THIRD_COUNTRY_IDX,
        e.act_j != s.location,
        z3.Not(actj_p.is_full_schengen),
        valid_exit_route2,
        z3.Or(z3.Not(loc_p.is_surrounded_exclave_requiring_non_home_transit), e.act_j == loc_p.surrounding_transit_idx),
        neighbor_ok2,
        cy_dec565_ok2,
        s.clock >= s.t_execution,
        z3.Not(e.gainful_activity),
        z3.Not(s.stranded_no_reentry),
    )
    exiting_schengen = z3.And(loc_p.is_full_schengen, z3.Not(actj_p.is_full_schengen))
    open_iface = z3.Or(loc_p.has_open_unchecked_schengen_interface, actj_p.has_open_unchecked_schengen_interface)
    ees_still_running = z3.If(z3.Or(z3.Not(exiting_schengen), open_iface), s.ees_clock_running, z3.BoolVal(False))
    manual_remedy = z3.And(exiting_schengen, actj_p.has_manual_ees_exit_remedy)
    has_valid_c_visa2 = z3.And(
        z3.Or(s.visa_type == 1, s.visa_type == 2, s.visa_type == 3),
        s.visa_entries_remaining > 0,
        s.actual_schengen_days < 90,
        s.ees_recorded_days < 90,
    )
    has_valid_dir2004_derived2 = z3.And(
        s.traveler_class == 3,
        s.visa_type == 4,
        s.mobile_eu_sponsor,
        s.accompanying_eu_sponsor,
    )
    has_valid_annex2_etias2 = z3.And(
        s.traveler_class == 1,
        s.etias_valid,
        s.etias_passport_version == s.passport_version,
        s.actual_schengen_days < 90,
        s.ees_recorded_days < 90,
    )
    prov_surr = z3.And(s.provisional_active, s.provisional_mode == 3, s.location == s.provisional_ms, s.t_application != -1)
    prov_surr_stranded = z3.And(
        prov_surr,
        z3.Not(z3.Or(has_valid_c_visa2, has_valid_dir2004_derived2, has_valid_annex2_etias2)),
    )
    oct_lapse = z3.And(
        loc_p.has_open_eu_to_oct_land_border,
        loc_p.provisional_reentry_mode == 3,
        s.rp_active,
        s.rp_ms == s.location,
        s.rp_is_local_non_schengen,
    )
    cisa_wrong_exit = z3.And(
        exiting_schengen,
        z3.Not(open_iface),
        s.cisa_ext_active,
        s.location != s.cisa_ext_ms,
        s.actual_schengen_days > 90,
    )
    cisa_exit_clear = z3.And(s.cisa_ext_active, e.act_j != s.cisa_ext_ms)
    ban_starts = z3.And(
        s.entry_ban_active,
        z3.Not(s.entry_ban_clock_started),
        z3.Not(actj_p.is_eu_ms),
        z3.Not(actj_p.is_full_schengen),
    )
    upd2 = {
        "location": e.act_j,
        "prev_location": s.location,
        "t_execution": s.clock,
        "ees_clock_running": ees_still_running,
        "entered_schengen_ms": z3.If(z3.And(exiting_schengen, z3.Not(open_iface)), z3.IntVal(-1), s.entered_schengen_ms),
        "non_entry_fiction_active": z3.If(s.non_entry_fiction_active, z3.BoolVal(False), s.non_entry_fiction_active),
        "asylum_shield_active": z3.If(s.non_entry_fiction_active, z3.BoolVal(False), s.asylum_shield_active),
        "provisional_active": z3.If(z3.Or(prov_surr, oct_lapse), z3.BoolVal(False), s.provisional_active),
        "rp_active": z3.If(oct_lapse, z3.BoolVal(False), s.rp_active),
        "cisa_ext_active": z3.If(cisa_exit_clear, z3.BoolVal(False), s.cisa_ext_active),
        "cisa_ext_ms": z3.If(cisa_exit_clear, z3.IntVal(-1), s.cisa_ext_ms),
        "cisa_ext_expiry": z3.If(cisa_exit_clear, z3.IntVal(-1), s.cisa_ext_expiry),
        "stranded_no_reentry": z3.Or(s.stranded_no_reentry, prov_surr_stranded, oct_lapse),
        "ees_overstay_flag": z3.Or(s.ees_overstay_flag, cisa_wrong_exit),
        "entry_ban_clock_started": z3.Or(s.entry_ban_clock_started, ban_starts),
        "entry_ban_start_day": z3.If(ban_starts, s.clock, s.entry_ban_start_day),
        "last_adverse_ms": z3.If(z3.Or(manual_remedy, prov_surr_stranded, oct_lapse, cisa_wrong_exit), s.location, s.last_adverse_ms),
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, manual_remedy),
        "legal_conflict_triggered": z3.Or(s.legal_conflict_triggered, prov_surr_stranded, oct_lapse, cisa_wrong_exit),
    }
    action_preconds.append(pre2)
    action_updates.append(upd2)

    # 3 = APPLY_RENEWAL_OR_PERMIT (NEVER overwrites t_issue!)
    pre3 = z3.And(
        e.dt == 0,
        e.act_j == s.location,
        e.act_j != EXTERNAL_THIRD_COUNTRY_IDX,
        z3.Or(actj_p.is_eu_ms, actj_p.is_full_schengen, actj_p.has_open_eu_to_oct_land_border),
        z3.Not(actj_p.special_entry_permit_derogation),
        z3.Not(actj_p.is_surrounded_exclave_requiring_non_home_transit),
        z3.Or(s.traveler_class != 6, s.rp_active),
        z3.Not(s.non_entry_fiction_active),
        z3.Not(e.gainful_activity),
        z3.Not(s.border_refused),
        z3.Not(s.border_refused_lawful),
        z3.Not(s.stranded_no_reentry),
        z3.Not(s.provisional_active),
        z3.Not(s.sis_alert_active),
        z3.Not(s.actual_overstay),
        z3.Not(s.unlawful_activity),
        s.clock >= s.t_execution,
        z3.Or(z3.Not(s.rp_active), (s.rp_expiry - s.clock) <= 60),
    )
    upd3 = {
        "t_application": s.clock,
        "provisional_active": z3.BoolVal(True),
        "provisional_mode": actj_p.provisional_reentry_mode,
        "provisional_ms": e.act_j,
        "provisional_issued_day": s.clock,
    }
    action_preconds.append(pre3)
    action_updates.append(upd3)

    # 4 = GRANT_RESIDENCE_PERMIT
    pre4 = z3.And(
        e.dt == 0,
        e.act_j == s.location,
        e.act_j != EXTERNAL_THIRD_COUNTRY_IDX,
        z3.Or(actj_p.is_eu_ms, actj_p.is_full_schengen, actj_p.has_open_eu_to_oct_land_border),
        z3.Not(actj_p.special_entry_permit_derogation),
        z3.Not(actj_p.is_surrounded_exclave_requiring_non_home_transit),
        s.provisional_active,
        s.provisional_ms == e.act_j,
        s.t_application != -1,
        s.clock >= s.t_application,
        (s.clock - s.t_application) <= 180,
        s.clock >= s.t_execution,
        z3.Or(s.t_sync_visible == -1, s.clock >= s.t_sync_visible),
        z3.Not(s.sis_alert_active),
        z3.Not(z3.And(s.rp_active, s.rp_ms == e.act_j, (s.rp_expiry - s.clock) > 60)),
        z3.Not(s.non_entry_fiction_active),
        z3.Not(e.gainful_activity),
        z3.Not(s.border_refused),
        z3.Not(s.border_refused_lawful),
        z3.Not(s.stranded_no_reentry),
        z3.Not(s.actual_overstay),
        z3.Not(s.unlawful_activity),
        z3.Or(s.actual_schengen_days <= 90, z3.And(s.rp_active, s.rp_ms == e.act_j)),
    )
    upd4 = _z3_advance_time(s, z3.IntVal(0), loc_p)
    new_clock4 = upd4["clock"]
    needs_ees_sync4 = z3.And(actj_p.is_full_schengen, s.has_ees_record, z3.Not(s.ees_exempt_in_db), new_clock4 >= s.t_cutover)
    upd4.update({
        "t_decision": s.clock,
        "t_service": new_clock4,
        "t_issue": new_clock4,
        "rp_active": z3.BoolVal(True),
        "rp_revoked": z3.BoolVal(False),
        "rp_ms": e.act_j,
        "rp_expiry": new_clock4 + 365,
        "rp_is_uniform_art39": actj_p.is_full_schengen,
        "rp_is_local_non_schengen": z3.Not(actj_p.is_full_schengen),
        "provisional_active": z3.BoolVal(False),
        "ees_pending_sync_deadline": z3.If(needs_ees_sync4, new_clock4 + 5, s.ees_pending_sync_deadline),
    })
    action_preconds.append(pre4)
    action_updates.append(upd4)

    # 5 = REVOKE_PERMIT_AND_SIS_ALERT
    has_nexus5 = z3.Or(
        z3.And(s.rp_active, s.rp_is_uniform_art39, s.rp_ms == e.act_j),
        z3.And(s.location == e.act_j, z3.Or(s.actual_overstay, s.unlawful_activity)),
    )
    pre5 = z3.And(
        e.dt == 0,
        actj_p.is_sis_sovereign_state,
        has_nexus5,
        z3.Not(s.sis_alert_active),
        z3.Not(e.gainful_activity),
        s.clock >= s.t_execution,
    )
    upd5 = _z3_advance_time(s, z3.IntVal(0), loc_p)
    new_clock5 = upd5["clock"]
    revokes_rp5 = z3.And(s.rp_active, s.rp_ms == e.act_j)
    sp_clash5 = z3.And(
        revokes_rp5,
        actj_p.single_permit_2024_1233_unemployment_clash,
        s.t_issue != -1,
        (new_clock5 - s.t_issue) > 30,
        (new_clock5 - s.t_issue) <= 90,
    )
    rp_rem_other5 = z3.And(upd5["rp_active"], z3.Not(revokes_rp5))
    consult_need5 = z3.And(rp_rem_other5, s.rp_ms != e.act_j)
    exposed5 = z3.And(z3.Not(actj_p.appeal_auto_suspensive_return), s.location == e.act_j, z3.Not(s.asylum_shield_active))
    upd5.update({
        "t_decision": s.clock,
        "t_service": new_clock5,
        "rp_active": z3.If(revokes_rp5, z3.BoolVal(False), upd5["rp_active"]),
        "rp_revoked": z3.Or(s.rp_revoked, revokes_rp5),
        "ees_pending_sync_deadline": z3.If(revokes_rp5, z3.IntVal(-1), s.ees_pending_sync_deadline),
        "sis_alert_active": z3.BoolVal(True),
        "sis_alert_ms": e.act_j,
        "entry_ban_active": z3.BoolVal(True),
        "last_adverse_ms": e.act_j,
        "sis_prior_consultation_needed": z3.Or(s.sis_prior_consultation_needed, consult_need5),
        "removal_exposed": z3.Or(s.removal_exposed, exposed5),
        "admin_friction_triggered": s.admin_friction_triggered,
        "system_data_error_triggered": s.system_data_error_triggered,
        "legal_conflict_triggered": z3.Or(s.legal_conflict_triggered, sp_clash5),
    })
    action_preconds.append(pre5)
    action_updates.append(upd5)

    # 6 = APPEAL_AND_JUDICIAL_SUSPENSION (DSP-030 Strict Judicial Competence)
    appealable6 = z3.Or(
        s.sis_alert_active, s.rp_revoked, s.border_refused, s.border_refused_lawful,
        s.removal_exposed, s.ees_overstay_flag, s.carrier_blocked, s.carrier_blocked_lawful,
    )
    competent_court6 = z3.If(
        s.sis_alert_active,
        e.act_j == s.sis_alert_ms,
        z3.If(
            s.rp_revoked,
            e.act_j == s.rp_ms,
            z3.And(s.last_adverse_ms != -1, e.act_j == s.last_adverse_ms),
        ),
    )
    pre6 = z3.And(
        e.dt == 0,
        e.act_j != EXTERNAL_THIRD_COUNTRY_IDX,
        z3.Not(actj_p.special_entry_permit_derogation),
        z3.Not(actj_p.is_surrounded_exclave_requiring_non_home_transit),
        appealable6,
        competent_court6,
        z3.Or(s.t_decision == -1, s.clock >= s.t_decision),
        s.clock >= s.t_execution,
        z3.Not(s.appeal_pending),
        z3.Not(e.gainful_activity),
    )
    upd6 = _z3_advance_time(s, z3.IntVal(0), loc_p)
    new_clock6 = upd6["clock"]
    auto_susp6 = z3.Or(actj_p.appeal_auto_suspensive_return, s.asylum_shield_active)
    timely_appeal6 = z3.Or(s.t_service == -1, (new_clock6 - s.t_service) <= 30)
    sis_kept6 = z3.And(auto_susp6, s.sis_alert_active)
    jud_served6 = z3.And(auto_susp6, new_clock6 >= s.clock)
    non_susp_removal_conf6 = z3.And(z3.Not(auto_susp6), s.removal_exposed, timely_appeal6)
    disc_stay_fric6 = z3.And(z3.Not(auto_susp6), z3.Not(s.removal_exposed))
    exposed6 = z3.And(z3.Not(auto_susp6), z3.Or(s.removal_exposed, s.sis_alert_active))
    upd6.update({
        "t_decision": s.clock,
        "t_service": new_clock6,
        "appeal_pending": z3.BoolVal(True),
        "appeal_ms": e.act_j,
        "appeal_suspensive": auto_susp6,
        "removal_exposed": z3.If(auto_susp6, z3.BoolVal(False), exposed6),
        "sis_suspended_not_deleted": z3.Or(s.sis_suspended_not_deleted, sis_kept6),
        "judicial_suspension_served": z3.Or(s.judicial_suspension_served, jud_served6),
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, disc_stay_fric6),
        "legal_conflict_triggered": z3.Or(s.legal_conflict_triggered, non_susp_removal_conf6),
    })
    action_preconds.append(pre6)
    action_updates.append(upd6)

    # 7 = SYNC_EU_DATABASES
    ees_sync7 = z3.And(s.ees_pending_sync_deadline != -1, s.rp_active, e.act_j == s.rp_ms)
    cons_res7 = z3.And(s.sis_prior_consultation_needed, z3.Not(s.sis_prior_consultation_done), e.act_j == s.sis_alert_ms)
    mid_res7 = z3.And(s.mid_yellow_link, actj_p.is_ees_active, z3.Or(z3.Not(s.rp_active), e.act_j == s.rp_ms))
    something_sync7 = z3.Or(ees_sync7, mid_res7, cons_res7)
    pre7 = z3.And(
        e.dt == 0,
        actj_p.is_sis_sovereign_state,
        something_sync7,
        z3.Or(s.t_sync_visible == -1, s.clock >= s.t_sync_visible),
        s.clock >= s.t_execution,
        z3.Not(e.gainful_activity),
    )
    ees_late7 = z3.And(ees_sync7, s.t_issue != -1, s.clock > (s.t_issue + 5))
    upd7 = {
        "t_sync_visible": s.clock,
        "ees_exempt_in_db": z3.If(ees_sync7, z3.BoolVal(True), s.ees_exempt_in_db),
        "ees_clock_running": z3.If(ees_sync7, z3.BoolVal(False), s.ees_clock_running),
        "ees_pending_sync_deadline": z3.If(ees_sync7, z3.IntVal(-1), s.ees_pending_sync_deadline),
        "mid_yellow_link": z3.If(mid_res7, z3.BoolVal(False), s.mid_yellow_link),
        "ees_passport_version": z3.If(mid_res7, s.passport_version, s.ees_passport_version),
        "sis_prior_consultation_done": z3.If(cons_res7, z3.BoolVal(True), s.sis_prior_consultation_done),
        "sis_prior_consultation_needed": z3.If(cons_res7, z3.BoolVal(False), s.sis_prior_consultation_needed),
        "sis_alert_active": z3.If(cons_res7, z3.BoolVal(False), s.sis_alert_active),
        "sis_suspended_not_deleted": z3.If(cons_res7, z3.BoolVal(False), s.sis_suspended_not_deleted),
        "judicial_suspension_served": z3.If(cons_res7, z3.BoolVal(False), s.judicial_suspension_served),
        "appeal_pending": z3.If(cons_res7, z3.BoolVal(False), s.appeal_pending),
        "appeal_suspensive": z3.If(cons_res7, z3.BoolVal(False), s.appeal_suspensive),
        "appeal_ms": z3.If(cons_res7, z3.IntVal(-1), s.appeal_ms),
        "entry_ban_active": z3.If(cons_res7, z3.BoolVal(False), s.entry_ban_active),
        "entry_ban_clock_started": z3.If(cons_res7, z3.BoolVal(False), s.entry_ban_clock_started),
        "entry_ban_start_day": z3.If(cons_res7, z3.IntVal(-1), s.entry_ban_start_day),
        "removal_exposed": z3.If(cons_res7, z3.BoolVal(False), s.removal_exposed),
        "sis_alert_ms": z3.If(cons_res7, z3.IntVal(-1), s.sis_alert_ms),
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, z3.And(ees_late7, z3.Not(s.ees_overstay_flag))),
        "system_data_error_triggered": z3.Or(s.system_data_error_triggered, z3.And(ees_late7, s.ees_overstay_flag)),
    }
    action_preconds.append(pre7)
    action_updates.append(upd7)

    # 8 = RENEW_PASSPORT_TRANSLIT_DRIFT
    pre8 = z3.And(
        e.dt == 0,
        e.act_j == s.location,
        s.passport_version == 1,
        z3.Or(s.has_ees_record, z3.And(s.etias_valid, s.passport_version == s.etias_passport_version)),
        s.clock >= s.t_execution,
        z3.Not(e.gainful_activity),
    )
    upd8 = {
        "passport_version": s.passport_version + 1,
        "mid_yellow_link": z3.Or(s.mid_yellow_link, s.has_ees_record),
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, s.has_ees_record),
    }
    action_preconds.append(pre8)
    action_updates.append(upd8)

    # 9 = CARRIER_PRE_BOARD_CHECK
    pre9 = z3.And(
        e.dt == 0,
        z3.Not(loc_p.is_full_schengen),
        actj_p.has_external_air_sea_border,
        z3.Not(loc_p.has_open_unchecked_schengen_interface),
        z3.Not(loc_p.is_surrounded_exclave_requiring_non_home_transit),
        z3.Not(z3.And(loc_p.has_open_eu_to_oct_land_border, actj_p.has_open_eu_to_oct_land_border)),
        e.act_j != s.location,
        z3.Or(s.t_pre_board_check == -1, s.clock >= s.t_pre_board_check),
        s.clock >= s.t_execution,
        z3.Not(e.gainful_activity),
        z3.Not(s.carrier_blocked),
        z3.Not(s.carrier_blocked_lawful),
    )
    dir2004_derived9 = z3.And(
        s.traveler_class == 3,
        s.visa_type == 4,
        actj_p.dir_2004_38_applies,
        s.mobile_eu_sponsor,
        s.accompanying_eu_sponsor,
    )
    blk_dir_conf = z3.And(dir2004_derived9, z3.Not(s.rp_is_uniform_art39))
    blk_dir_law = z3.And(s.traveler_class == 3, s.visa_type == 4, z3.Not(dir2004_derived9), z3.Not(s.rp_active))
    blk_soy_conf = z3.And(s.traveler_class == 2, actj_p.soysal_standstill_bound, s.providing_cross_border_service, s.visa_type == 0, z3.Not(s.rp_active))
    blk_soy_law = z3.And(s.traveler_class == 2, z3.Not(s.providing_cross_border_service), s.visa_type == 0, z3.Not(s.rp_active))
    blk_eti = z3.And(s.etias_valid, s.etias_passport_version != s.passport_version, z3.Not(s.rp_active))
    has_valid_c_visa9 = z3.And(
        z3.Or(s.visa_type == 1, s.visa_type == 2, s.visa_type == 3),
        s.visa_entries_remaining > 0,
        s.actual_schengen_days < 90,
        s.ees_recorded_days < 90,
    )
    has_valid_annex2_etias9 = z3.And(
        s.traveler_class == 1,
        s.etias_valid,
        s.etias_passport_version == s.passport_version,
        s.actual_schengen_days < 90,
        s.ees_recorded_days < 90,
    )
    blk_prv = z3.And(
        s.provisional_active,
        z3.Not(s.rp_active),
        z3.Not(has_valid_c_visa9),
        z3.Not(dir2004_derived9),
        z3.Not(has_valid_annex2_etias9),
        s.provisional_mode != 1,
        z3.Or(s.provisional_mode == 0, s.provisional_mode == 3, e.act_j != s.provisional_ms),
    )
    adverse_blk9 = z3.Or(blk_dir_conf, blk_soy_conf, blk_eti, blk_prv)
    lawful_blk9 = z3.Or(blk_dir_law, blk_soy_law)
    upd9 = {
        "t_pre_board_check": s.clock,
        "carrier_blocked": z3.Or(s.carrier_blocked, adverse_blk9),
        "carrier_blocked_lawful": z3.Or(s.carrier_blocked_lawful, lawful_blk9),
        "last_adverse_ms": z3.If(z3.Or(adverse_blk9, lawful_blk9), e.act_j, s.last_adverse_ms),
        "stranded_no_reentry": z3.Or(s.stranded_no_reentry, blk_prv),
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, blk_eti),
        "legal_conflict_triggered": z3.Or(s.legal_conflict_triggered, blk_dir_conf, blk_soy_conf, blk_prv),
    }
    action_preconds.append(pre9)
    action_updates.append(upd9)

    # 10 = GRANT_CISA20_2_BILATERAL_EXT
    pre10 = z3.And(
        e.dt == 0,
        e.act_j == s.location,
        actj_p.has_cisa_art20_2_bilateral_ext,
        s.traveler_class == 1,
        s.has_bilateral_cisa20_2_nationality,
        z3.Not(s.cisa_ext_active),
        z3.Not(s.rp_active),
        z3.Not(s.sis_alert_active),
        z3.Not(s.entry_ban_active),
        z3.Not(s.non_entry_fiction_active),
        z3.Not(s.unlawful_activity),
        z3.Not(s.actual_overstay),
        s.actual_schengen_days <= 90,
        s.clock >= s.t_execution,
        z3.Not(e.gainful_activity),
        z3.Not(s.border_refused),
        z3.Not(s.border_refused_lawful),
    )
    upd10 = {
        "t_decision": s.clock,
        "t_service": s.clock,
        "t_issue": s.clock,
        "cisa_ext_active": z3.BoolVal(True),
        "cisa_ext_ms": e.act_j,
        "cisa_ext_expiry": s.clock + (180 - s.actual_schengen_days),
    }
    action_preconds.append(pre10)
    action_updates.append(upd10)

    # 11 = SCREENING_OR_ASYLUM_2024_PACT
    neighbor_ok11 = _z3_neighbor_ok(s.location, loc_p, e.act_j, actj_p)
    pre11 = z3.And(
        e.dt == 0,
        actj_p.is_pact_competent_ms,
        z3.Not(loc_p.is_full_schengen),
        neighbor_ok11,
        s.clock >= s.t_cutover,
        s.clock >= s.t_execution,
        s.traveler_class == 6,
        z3.Not(s.non_entry_fiction_active),
        z3.Not(s.eurodac_enrolled),
        z3.Not(e.gainful_activity),
        z3.Not(s.border_refused),
        z3.Not(s.border_refused_lawful),
        z3.Not(s.stranded_no_reentry),
    )
    upd11 = {
        "location": e.act_j,
        "prev_location": s.location,
        "t_application": s.clock,
        "t_execution": s.clock,
        "non_entry_fiction_active": z3.BoolVal(True),
        "non_entry_ms": e.act_j,
        "non_entry_expiry": s.clock + 7,
        "eurodac_enrolled": z3.BoolVal(True),
        "asylum_shield_active": z3.BoolVal(True),
    }
    action_preconds.append(pre11)
    action_updates.append(upd11)

    cs.append(z3.Or([z3.And(e.act == a, action_preconds[a]) for a in range(12)]))

    for field in STATE_FIELD_NAMES:
        default_expr = s.vars[field]
        expr = action_updates[11].get(field, default_expr)
        for a in range(10, -1, -1):
            expr = z3.If(e.act == a, action_updates[a].get(field, default_expr), expr)
        cs.append(sn.vars[field] == expr)

    cs.append(
        e.act_provenance == z3.If(
            z3.And(sn.system_data_error_triggered, z3.Not(s.system_data_error_triggered)),
            2,
            z3.If(
                z3.And(sn.legal_conflict_triggered, z3.Not(s.legal_conflict_triggered)),
                1,
                z3.If(
                    z3.And(sn.admin_friction_triggered, z3.Not(s.admin_friction_triggered)),
                    3,
                    0,
                ),
            ),
        )
    )
    return cs


def _z3_category_expr(s: SymbolicState, cat_idx: int) -> z3.BoolRef:
    any_friction = z3.Or(
        s.admin_friction_triggered,
        s.border_refused,
        s.carrier_blocked,
        s.stranded_no_reentry,
        s.removal_exposed,
        s.mid_yellow_link,
        s.sis_alert_active,
        s.ees_overstay_flag,
        s.actual_overstay,
        s.sis_prior_consultation_needed,
    )
    if cat_idx == 3:
        return s.legal_conflict_triggered
    if cat_idx == 2:
        return z3.And(s.system_data_error_triggered, z3.Not(s.legal_conflict_triggered))
    if cat_idx == 1:
        return z3.And(any_friction, z3.Not(s.system_data_error_triggered), z3.Not(s.legal_conflict_triggered))
    return z3.And(z3.Not(any_friction), z3.Not(s.system_data_error_triggered), z3.Not(s.legal_conflict_triggered))


def _z3_non_loc_state_changed(s_prev: SymbolicState, s_curr: SymbolicState) -> z3.BoolRef:
    return z3.Or(
        s_curr.rp_active != s_prev.rp_active,
        s_curr.rp_revoked != s_prev.rp_revoked,
        s_curr.provisional_active != s_prev.provisional_active,
        s_curr.sis_alert_active != s_prev.sis_alert_active,
        s_curr.judicial_suspension_served != s_prev.judicial_suspension_served,
        s_curr.mid_yellow_link != s_prev.mid_yellow_link,
        s_curr.cisa_ext_active != s_prev.cisa_ext_active,
        s_curr.visa_entries_remaining != s_prev.visa_entries_remaining,
        s_curr.ees_clock_running != s_prev.ees_clock_running,
        s_curr.has_ees_record != s_prev.has_ees_record,
        s_curr.entered_schengen_ms != s_prev.entered_schengen_ms,
        s_curr.actual_schengen_days != s_prev.actual_schengen_days,
        s_curr.other_schengen_ms_days != s_prev.other_schengen_ms_days,
        s_curr.unlawful_activity != s_prev.unlawful_activity,
        s_curr.actual_overstay != s_prev.actual_overstay,
        s_curr.ees_overstay_flag != s_prev.ees_overstay_flag,
        s_curr.entry_ban_clock_started != s_prev.entry_ban_clock_started,
        s_curr.non_entry_fiction_active != s_prev.non_entry_fiction_active,
        s_curr.border_refused != s_prev.border_refused,
        s_curr.border_refused_lawful != s_prev.border_refused_lawful,
        s_curr.admin_friction_triggered != s_prev.admin_friction_triggered,
        s_curr.system_data_error_triggered != s_prev.system_data_error_triggered,
        s_curr.legal_conflict_triggered != s_prev.legal_conflict_triggered,
    )


def _z3_hygiene_constraints(
    states: List[SymbolicState],
    events: List[SymbolicEvent],
    profiles: List[BMCJurisdictionProfile],
    cat_idx: Optional[int] = None,
) -> List[z3.BoolRef]:
    """
    Sound structural anti-padding & anti-cheat constraints (100% disclosed in dynamic_bmc_manifest.json):
      1. dt == 0 for ALL non-WAIT_STAY actions (act != 0 => dt == 0) and dt >= 1 for WAIT_STAY.
      2. No WAIT_STAY at EXTERNAL_THIRD_COUNTRY on step 1 (clock==0, actual_schengen_days==0, no timers).
      3. No S[0]-origin EXIT_JURISDICTION to EXTERNAL_THIRD_COUNTRY (S[0] can start directly at EXTERNAL_THIRD_COUNTRY).
      4. No two consecutive WAIT_STAY steps.
      5. Passing CARRIER_PRE_BOARD_CHECK must immediately precede ENTER_JURISDICTION to the same destination,
         and trajectory may not end on a passing no-op CARRIER_PRE_BOARD_CHECK.
      6. Refusal/carrier block before step k must be followed immediately by APPEAL_AND_JUDICIAL_SUSPENSION.
      7. No empty non-Schengen detour or EXTERNAL_THIRD_COUNTRY roundtrip, and no inert ENTER -> EXIT.
      8. No A -> B -> A ping-pong (loc[t] == loc[t-2] when loc[t-1] != loc[t-2]) unless step t-1
         changed a non-location legal state.
      9. For anomaly searches (cat > 0):
         - Intermediate WAIT_STAY (t < k) must cross an exact statutory state-transition boundary
           (>90d Schengen/EES/other-MS stay, 90d rolling reset, >30d..90d Single Permit window with REVOKE,
            >90d provisional cap, 5d EES sync window, 60d renewal window, permit/CISA/Pact expiry, or exact t_cutover).
         - Every ENTER_JURISDICTION / EXIT_JURISDICTION must leave a durable legal/topological state change
           or be immediately required by the next action (no inert intra-Schengen hops or no-op exits).
         - Pre-EES RENEW_PASSPORT at t < k allowed only in ADMIN_FRICTION with ETIAS mismatch (disallowed in LEGAL_CONFLICT).
    """
    cs: List[z3.BoolRef] = []
    k = len(events)
    if k >= 1:
        for ev in events:
            cs.append(z3.If(ev.act == 0, ev.dt >= 1, ev.dt == 0))
        cs.append(z3.Implies(states[0].location == EXTERNAL_THIRD_COUNTRY_IDX, events[0].act != 0))
        cs.append(z3.Not(z3.And(events[0].act == 2, events[0].act_j == EXTERNAL_THIRD_COUNTRY_IDX)))
        cs.append(z3.Implies(events[-1].act == 9, z3.Or(states[-1].carrier_blocked, states[-1].carrier_blocked_lawful)))

    has_revoke = z3.Or(*[ev.act == 5 for ev in events]) if k >= 1 else z3.BoolVal(False)
    if cat_idx in (2, 3):
        for ev in events:
            cs.append(ev.act != 8)
    if cat_idx is not None and cat_idx > 0 and k >= 1:
        # Fix A: no passing no-op CARRIER_PRE_BOARD_CHECK in anomaly searches
        for t in range(k):
            cs.append(
                z3.Implies(
                    events[t].act == 9,
                    z3.Or(states[t + 1].carrier_blocked, states[t + 1].carrier_blocked_lawful),
                )
            )
        # Fix D: GRANT_CISA20_2_BILATERAL_EXT must actually enable >90d stay
        for t in range(k):
            if t < k - 1:
                cs.append(
                    z3.Implies(
                        events[t].act == 10,
                        z3.Or(*[states[j].actual_schengen_days > 90 for j in range(t + 1, k + 1)]),
                    )
                )
            else:
                cs.append(events[t].act != 10)
        # Fix F: APPLY_RENEWAL_OR_PERMIT at t < k must be consumed by GRANT, >90d stay, or provisional block/surrender
        for t in range(k - 1):
            cs.append(
                z3.Implies(
                    events[t].act == 3,
                    z3.Or(
                        *[events[j].act == 4 for j in range(t + 1, k)],
                        *[z3.And(states[j].provisional_active, states[j].actual_schengen_days > 90) for j in range(t + 1, k + 1)],
                        *[z3.And(states[j].provisional_active, z3.Not(states[j + 1].provisional_active), events[j].act == 2) for j in range(t + 1, k)],
                        *[z3.And(states[j].provisional_active, z3.Or(states[j + 1].border_refused, states[j + 1].carrier_blocked)) for j in range(t + 1, k)],
                    ),
                )
            )
        # Fix E: intermediate border_refused / carrier_blocked (lawful or adverse) cannot serve as prerequisite in cat > 0
        for t in range(k - 1):
            cs.append(z3.Not(states[t + 1].border_refused))
            cs.append(z3.Not(states[t + 1].border_refused_lawful))
            cs.append(z3.Not(states[t + 1].carrier_blocked))
            cs.append(z3.Not(states[t + 1].carrier_blocked_lawful))
        # Fix G: no redundant CISA 20(2) + APPLY stacking, and no SYNC immediately before REVOKE at same MS
        for t in range(k - 1):
            cs.append(
                z3.Not(
                    z3.And(
                        events[t].act == 7,
                        events[t + 1].act == 5,
                        events[t + 1].act_j == events[t].act_j,
                    )
                )
            )
            cs.append(z3.Not(z3.And(states[t].provisional_active, events[t].act == 10)))
            cs.append(z3.Not(z3.And(states[t].cisa_ext_active, events[t].act == 3)))
        # Fix H2: intermediate APPEAL (t < k) in cat > 0 only when appealing an active SIS alert (for sis_stale_susp)
        for t in range(k - 1):
            cs.append(
                z3.Implies(
                    events[t].act == 6,
                    z3.And(states[t].sis_alert_active, states[t + 1].sis_suspended_not_deleted),
                )
            )

    # Ping-pong guard: forbid loc[t] == loc[t-2] when loc[t-1] != loc[t-2] unless non-loc legal state changed
    for t in range(2, k + 1):
        cs.append(
            z3.Implies(
                z3.And(states[t - 1].location != states[t - 2].location, states[t].location == states[t - 2].location),
                _z3_non_loc_state_changed(states[t - 2], states[t - 1]),
            )
        )

    for t in range(1, k):
        e_prev = events[t - 1]
        e_curr = events[t]
        s_prev = states[t - 1]
        s_mid = states[t]

        # 4. No consecutive WAIT_STAY
        cs.append(z3.Not(z3.And(e_prev.act == 0, e_curr.act == 0)))

        # 5. Passing CARRIER_PRE_BOARD_CHECK immediately precedes ENTER to same act_j
        cs.append(
            z3.Implies(
                z3.And(e_prev.act == 9, z3.Not(s_mid.carrier_blocked), z3.Not(s_mid.carrier_blocked_lawful)),
                z3.And(e_curr.act == 1, e_curr.act_j == e_prev.act_j),
            )
        )

        # 6. Refusal/carrier block before step k must be appealed on next step
        cs.append(
            z3.Implies(
                z3.And(
                    z3.Or(e_prev.act == 1, e_prev.act == 9),
                    z3.Or(s_mid.border_refused, s_mid.border_refused_lawful, s_mid.carrier_blocked, s_mid.carrier_blocked_lawful),
                ),
                e_curr.act == 6,
            )
        )

        # 7. No empty non-Schengen roundtrip or detour from EXTERNAL_THIRD_COUNTRY
        prev_aj_sch = _z3_lookup_bool(e_prev.act_j, profiles, "is_full_schengen")
        cs.append(
            z3.Not(
                z3.And(
                    e_prev.act == 1,
                    z3.Not(prev_aj_sch),
                    e_curr.act == 2,
                )
            )
        )
        cs.append(
            z3.Not(
                z3.And(
                    s_prev.location == EXTERNAL_THIRD_COUNTRY_IDX,
                    e_prev.act == 1,
                    e_curr.act == 2,
                    e_curr.act_j == EXTERNAL_THIRD_COUNTRY_IDX,
                )
            )
        )
        if cat_idx is not None and cat_idx > 0:
            cs.append(
                z3.Implies(
                    z3.And(e_prev.act == 1, z3.Not(_z3_non_loc_state_changed(s_prev, s_mid))),
                    e_curr.act != 2,
                )
            )
            # ATK-34B mirror: forbid ENTER(X) -> EXIT(Y) when direct ENTER(Y) or EXIT(Y) reaches identical state
            s_prev_p = _build_profile_vars(s_prev.location, profiles)
            curr_aj_p = _build_profile_vars(e_curr.act_j, profiles)
            cs.append(
                z3.Not(
                    z3.And(
                        e_prev.act == 1,
                        e_curr.act == 2,
                        z3.Not(_z3_non_loc_state_changed(s_prev, states[t + 1])),
                        _z3_neighbor_ok(s_prev.location, s_prev_p, e_curr.act_j, curr_aj_p),
                        z3.Not(s_prev_p.is_surrounded_exclave_requiring_non_home_transit),
                        z3.Not(curr_aj_p.is_surrounded_exclave_requiring_non_home_transit),
                    )
                )
            )

        # 9a. Intermediate WAIT_STAY must cross an exact statutory boundary (cat > 0)
        if cat_idx is not None and cat_idx > 0:
            wait_meaningful = z3.Or(
                z3.And(s_prev.actual_schengen_days <= 90, s_mid.actual_schengen_days > 90),
                z3.And(s_prev.ees_recorded_days <= 90, s_mid.ees_recorded_days > 90),
                z3.And(s_prev.other_schengen_ms_days <= 90, s_mid.other_schengen_ms_days > 90),
                z3.And(
                    s_prev.days_outside_schengen_continuous < 90,
                    s_mid.days_outside_schengen_continuous >= 90,
                    z3.Or(s_prev.actual_schengen_days > 0, s_prev.ees_recorded_days > 0),
                ),
                z3.And(
                    s_prev.t_issue != -1,
                    (s_prev.clock - s_prev.t_issue) <= 30,
                    (s_mid.clock - s_mid.t_issue) > 30,
                    (s_mid.clock - s_mid.t_issue) <= 90,
                    s_mid.rp_active,
                    has_revoke,
                ),
                z3.And(
                    s_prev.provisional_active,
                    s_prev.t_application != -1,
                    (s_prev.clock - s_prev.t_application) <= 90,
                    (s_mid.clock - s_mid.t_application) > 90,
                ),
                z3.And(
                    s_prev.rp_active,
                    s_prev.ees_pending_sync_deadline != -1,
                    s_prev.t_sync_visible < s_prev.t_issue,
                    z3.Not(s_prev.ees_exempt_in_db),
                    s_prev.clock <= (s_prev.t_issue + 5),
                    s_mid.clock > (s_prev.t_issue + 5),
                ),
                z3.And(s_prev.rp_active, (s_prev.rp_expiry - s_prev.clock) > 60, (s_mid.rp_expiry - s_mid.clock) <= 60),
                z3.And(s_prev.non_entry_fiction_active, z3.Not(s_mid.non_entry_fiction_active)),
                z3.And(s_prev.rp_active, z3.Not(s_mid.rp_active)),
                z3.And(s_prev.cisa_ext_active, z3.Not(s_mid.cisa_ext_active)),
                z3.And(
                    s_prev.clock < s_prev.t_cutover,
                    s_mid.clock == s_mid.t_cutover,
                    z3.Or(
                        e_curr.act == 1,
                        e_curr.act == 4,
                        e_curr.act == 11,
                        z3.And(e_curr.act == 2, _z3_lookup_bool(e_curr.act_j, profiles, "is_ees_active")),
                    ),
                ),
            )
            cs.append(z3.Implies(e_prev.act == 0, wait_meaningful))

            # Fix B: Pre-EES RENEW_PASSPORT at t < k must actually trigger ETIAS mismatch refusal/block in cat==1,
            # and (ATK-34A mirror) cannot occur after step 1 (t >= 2 in 1-based steps) because S[0] can renew directly at EXTERNAL
            cs.append(
                z3.Implies(
                    z3.And(e_prev.act == 8, z3.Not(s_prev.has_ees_record)),
                    z3.And(
                        z3.BoolVal(t == 1),
                        z3.BoolVal(cat_idx == 1),
                        states[-1].etias_valid,
                        states[-1].etias_passport_version != states[-1].passport_version,
                        z3.Not(states[-1].rp_active),
                        z3.Not(states[-1].provisional_active),
                        states[-1].visa_type == 0,
                        z3.Or(states[-1].border_refused, states[-1].carrier_blocked),
                    ),
                )
            )

    # 9b. Structural non-inert ENTER / EXIT rules for anomaly searches (cat > 0)
    if cat_idx is not None and cat_idx > 0 and k >= 1:
        for t in range(k):
            e_t = events[t]
            s_t = states[t]
            sn_t = states[t + 1]
            loc_t_p = _build_profile_vars(s_t.location, profiles)
            aj_t_p = _build_profile_vars(e_t.act_j, profiles)

            if t == k - 1:
                cs.append(
                    z3.Implies(
                        z3.Or(e_t.act == 1, e_t.act == 2),
                        z3.Or(
                            sn_t.border_refused,
                            sn_t.unlawful_activity != s_t.unlawful_activity,
                            sn_t.actual_overstay != s_t.actual_overstay,
                            sn_t.ees_overstay_flag != s_t.ees_overstay_flag,
                            sn_t.entry_ban_clock_started != s_t.entry_ban_clock_started,
                            sn_t.provisional_active != s_t.provisional_active,
                            sn_t.rp_active != s_t.rp_active,
                            sn_t.stranded_no_reentry != s_t.stranded_no_reentry,
                            sn_t.admin_friction_triggered != s_t.admin_friction_triggered,
                            sn_t.system_data_error_triggered != s_t.system_data_error_triggered,
                            sn_t.legal_conflict_triggered != s_t.legal_conflict_triggered,
                        ),
                    )
                )
            else:
                e_nxt = events[t + 1]
                # Intermediate intra-Schengen ENTER must serve a real legal/topological purpose
                cs.append(
                    z3.Implies(
                        z3.And(e_t.act == 1, loc_t_p.is_full_schengen, aj_t_p.is_full_schengen),
                        z3.Or(
                            sn_t.unlawful_activity != s_t.unlawful_activity,
                            sn_t.actual_overstay != s_t.actual_overstay,
                            sn_t.border_refused,
                            sn_t.border_refused_lawful,
                            sn_t.admin_friction_triggered != s_t.admin_friction_triggered,
                            sn_t.system_data_error_triggered != s_t.system_data_error_triggered,
                            sn_t.legal_conflict_triggered != s_t.legal_conflict_triggered,
                            z3.And(
                                s_t.rp_active,
                                (s_t.location == s_t.rp_ms) != (e_t.act_j == s_t.rp_ms),
                                z3.Or(
                                    states[-1].other_schengen_ms_days > 90,
                                    e_nxt.act == 3, e_nxt.act == 4, e_nxt.act == 5, e_nxt.act == 6, e_nxt.act == 10,
                                ),
                            ),
                            z3.And(s_t.cisa_ext_active, (s_t.location == s_t.cisa_ext_ms) != (e_t.act_j == s_t.cisa_ext_ms)),
                            z3.And(
                                z3.Or(
                                    loc_t_p.is_surrounded_exclave_requiring_non_home_transit,
                                    _z3_lookup_bool(e_nxt.act_j, profiles, "is_surrounded_exclave_requiring_non_home_transit"),
                                    aj_t_p.has_open_eu_to_oct_land_border,
                                ),
                                z3.Or(e_nxt.act == 1, e_nxt.act == 2),
                            ),
                            z3.And(
                                z3.Or(s_t.rp_active, s_t.provisional_active, s_t.cisa_ext_active, s_t.t_issue != -1),
                                z3.Or(e_nxt.act == 3, e_nxt.act == 4, e_nxt.act == 5, e_nxt.act == 6, e_nxt.act == 10),
                            ),
                        ),
                    )
                )
                # Fix C: Intermediate ENTER into non-Schengen territory must be used by next step (not inert pass-through)
                cs.append(
                    z3.Implies(
                        z3.And(e_t.act == 1, z3.Not(aj_t_p.is_full_schengen)),
                        z3.Or(
                            sn_t.border_refused,
                            sn_t.admin_friction_triggered != s_t.admin_friction_triggered,
                            sn_t.legal_conflict_triggered != s_t.legal_conflict_triggered,
                            sn_t.system_data_error_triggered != s_t.system_data_error_triggered,
                            e_nxt.act == 0,
                            e_nxt.act == 3,
                            e_nxt.act == 4,
                            e_nxt.act == 9,
                            e_nxt.act == 10,
                            e_nxt.act == 11,
                            z3.And(e_nxt.act == 1, z3.Or(aj_t_p.has_restricted_neighbors, z3.And(aj_t_p.gibraltar_2026_es_annex22_card, s_t.visa_type == 5))),
                        ),
                    )
                )
                # Intermediate EXIT must change legal state or reach a non-external territory used by next step
                cs.append(
                    z3.Implies(
                        e_t.act == 2,
                        z3.Or(
                            sn_t.ees_clock_running != s_t.ees_clock_running,
                            sn_t.entered_schengen_ms != s_t.entered_schengen_ms,
                            sn_t.non_entry_fiction_active != s_t.non_entry_fiction_active,
                            sn_t.provisional_active != s_t.provisional_active,
                            sn_t.rp_active != s_t.rp_active,
                            sn_t.ees_overstay_flag != s_t.ees_overstay_flag,
                            sn_t.entry_ban_clock_started != s_t.entry_ban_clock_started,
                            sn_t.admin_friction_triggered != s_t.admin_friction_triggered,
                            sn_t.legal_conflict_triggered != s_t.legal_conflict_triggered,
                            z3.And(
                                e_t.act_j != EXTERNAL_THIRD_COUNTRY_IDX,
                                z3.Or(e_nxt.act == 0, e_nxt.act == 1, e_nxt.act == 3, e_nxt.act == 4, e_nxt.act == 9, e_nxt.act == 11),
                            ),
                        ),
                    )
                )

    return cs


HYGIENE_DISCLOSURE: List[str] = [
    "Every non-WAIT_STAY action enforces dt == 0 (act != 0 => dt == 0) and WAIT_STAY enforces dt in [1..180], eliminating dt-splitting on GRANT/REVOKE/APPEAL",
    "No WAIT_STAY at EXTERNAL_THIRD_COUNTRY on step 1 when clock == 0 and no timers/days exist",
    "No S[0]-origin EXIT_JURISDICTION to EXTERNAL_THIRD_COUNTRY (S[0] can already start directly at EXTERNAL_THIRD_COUNTRY)",
    "No two consecutive WAIT_STAY actions (single WAIT_STAY covers dt in [1..180])",
    "Passing CARRIER_PRE_BOARD_CHECK must immediately precede ENTER_JURISDICTION to the same destination, and trajectory may not end on a passing no-op CARRIER_PRE_BOARD_CHECK",
    "Any refusal or carrier block prior to the final step k must be followed immediately by APPEAL_AND_JUDICIAL_SUSPENSION",
    "No empty non-Schengen detour or EXTERNAL_THIRD_COUNTRY roundtrip (ENTER non-Schengen -> EXIT, or EXTERNAL -> ENTER -> EXIT EXTERNAL), and no EXIT immediately following an inert ENTER (cat > 0)",
    "No A -> B -> A location ping-pong (loc[t] == loc[t-2] when loc[t-1] != loc[t-2]) unless step t-1 changed a non-location legal state",
    "For anomaly searches (cat > 0), intermediate WAIT_STAY (t < k) must cross an exact statutory transition boundary (>90d Schengen/EES/other-MS stay, 90d rolling reset, 31..90d Single Permit window with REVOKE, >90d provisional cap, 5d EES sync window, 60d renewal window, permit/CISA/Pact expiry, or exact clock == t_cutover immediately before EES/Pact-gated act)",
    "For anomaly searches (cat > 0), every ENTER_JURISDICTION and EXIT_JURISDICTION must leave a durable legal/topological state change or be immediately required by the next action (no inert intra-Schengen hops, no unnecessary LI/microstate detours, no inert non-Schengen pass-throughs, and no no-op exits)",
    "For anomaly searches (cat > 0), passing no-op CARRIER_PRE_BOARD_CHECK is forbidden (carrier check only fires on adverse/lawful block), GRANT_CISA20_2_BILATERAL_EXT requires >90d stay and cannot stack with APPLY_RENEWAL_OR_PERMIT, intermediate APPLY_RENEWAL_OR_PERMIT must be consumed by GRANT/stay/provisional conflict, and SYNC_EU_DATABASES cannot immediately precede REVOKE at the same MS",
    "For anomaly searches (cat > 0), RENEW_PASSPORT_TRANSLIT_DRIFT is disallowed in SYSTEM_DATA_ERROR and LEGAL_CONFLICT, and pre-EES RENEW_PASSPORT at t < k is allowed only in ADMIN_FRICTION at step 1 (directly from S[0]) when ETIAS mismatch refusal/block occurs without RP/provisional override (ATK-34A)",
    "For anomaly searches (cat > 0), intermediate border refusals and carrier blocks (lawful or adverse) at t < k are pruned, and intermediate APPEAL_AND_JUDICIAL_SUSPENSION (t < k) is allowed only when suspending an active SIS alert",
    "For anomaly searches (cat > 0), contiguous ENTER(X) -> EXIT(Y) detours are pruned whenever non-location legal state is unchanged across the pair and direct ENTER(Y) or EXIT(Y) from S[t-1] is topologically permitted (ATK-34B)",
]


def _extract_state(model: z3.ModelRef, s: SymbolicState) -> StateSnapshot:
    vals: Dict[str, Any] = {}
    for f in INT_STATE_FIELDS:
        vals[f] = model.eval(s.vars[f], model_completion=True).as_long()
    for f in BOOL_STATE_FIELDS:
        vals[f] = z3.is_true(model.eval(s.vars[f], model_completion=True))
    return StateSnapshot(**vals)


def _extract_event(model: z3.ModelRef, e: SymbolicEvent) -> EventStep:
    return EventStep(
        step_idx=e.step,
        act=model.eval(e.act, model_completion=True).as_long(),
        act_j=model.eval(e.act_j, model_completion=True).as_long(),
        dt=model.eval(e.dt, model_completion=True).as_long(),
        gainful_activity=z3.is_true(model.eval(e.gainful_activity, model_completion=True)),
        act_provenance=model.eval(e.act_provenance, model_completion=True).as_long(),
    )


def _dt_regime_expr(dt_var: z3.ArithRef, dt_val: int) -> z3.BoolRef:
    if dt_val == 0:
        return dt_var == 0
    if 1 <= dt_val <= 5:
        return z3.And(dt_var >= 1, dt_var <= 5)
    if 6 <= dt_val <= 7:
        return z3.And(dt_var >= 6, dt_var <= 7)
    if 8 <= dt_val <= 30:
        return z3.And(dt_var >= 8, dt_var <= 30)
    if 31 <= dt_val <= 90:
        return z3.And(dt_var >= 31, dt_var <= 90)
    return dt_var >= 91


def run_incremental_bmc(
    max_depth: int = 6,
    max_per_bucket: int = 10,
    timeout_ms: int = 15000,
    max_cegar_attempts_per_bucket: Optional[int] = None,
) -> Dict[str, Any]:
    """
    Executes incremental depth k = 1..max_depth All-SAT bounded model checking
    with generalized causal irreducibility verification across all 4 Charter §7 categories.
    """
    profiles = build_bmc_jurisdiction_profiles()
    t_global_start = time.perf_counter()

    per_depth_summary: Dict[str, Any] = {}
    all_traces: List[Dict[str, Any]] = []
    total_sat_accepted = 0
    total_raw_sat_candidates = 0
    total_rejected_reducible = 0
    total_unsat = 0
    total_unknown = 0
    replay_verified_traces = 0
    replay_verified_steps = 0
    replay_mismatches = 0
    irreducible_verified_anomalies = 0
    total_anomalies = 0

    for k in range(1, max_depth + 1):
        t_k_start = time.perf_counter()
        depth_cegar_cap = max_cegar_attempts_per_bucket if max_cegar_attempts_per_bucket is not None else (120 if k <= 3 else 200)
        states = [SymbolicState(t) for t in range(k + 1)]
        events = [SymbolicEvent(t) for t in range(1, k + 1)]
        equiv_exprs = [_z3_lookup_int(events[t].act_j, profiles, "equiv_class_id") for t in range(k)]

        base_solver = z3.Solver()
        base_solver.set("timeout", timeout_ms)
        base_solver.add(*_z3_initial_constraints(states[0], profiles))
        for t in range(1, k + 1):
            base_solver.add(*_z3_step_constraints(states[t - 1], events[t - 1], states[t], profiles))

        depth_categories: Dict[str, Any] = {}

        for cat_idx, cat_name in enumerate(CATEGORY_NAMES):
            t_cat_start = time.perf_counter()
            base_solver.push()
            base_solver.add(*_z3_hygiene_constraints(states, events, profiles, cat_idx=cat_idx))

            if cat_idx == 0:
                for t in range(k + 1):
                    base_solver.add(_z3_category_expr(states[t], 0))
            else:
                base_solver.add(_z3_category_expr(states[k], cat_idx))
                for t in range(k):
                    base_solver.add(z3.Not(_z3_category_expr(states[t], cat_idx)))
                if cat_idx == 1:
                    for t in range(k):
                        base_solver.add(_z3_category_expr(states[t], 0))

            cat_sat = 0
            cat_raw_sat = 0
            cat_rejected_red = 0
            cat_unsat = 0
            cat_unknown = 0
            termination_reason = "BUDGET_CAP_REACHED"
            witnesses_for_bucket: List[Dict[str, Any]] = []

            for _ in range(depth_cegar_cap):
                if cat_sat >= max_per_bucket:
                    termination_reason = "BUDGET_CAP_REACHED"
                    break

                res = base_solver.check()
                if res == z3.sat:
                    cat_raw_sat += 1
                    total_raw_sat_candidates += 1
                    model = base_solver.model()

                    s_seq = [_extract_state(model, s) for s in states]
                    e_seq = [_extract_event(model, e) for e in events]

                    # Independent Zero-Z3 Python Step-by-Step Verification
                    ok, py_states, py_errors = replay_trace_python(s_seq[0], e_seq, profiles)
                    if not ok:
                        replay_mismatches += 1
                        raise AssertionError(f"Python replay failed at k={k}, cat={cat_name}: {py_errors}")
                    for step_t in range(k + 1):
                        for field in STATE_FIELD_NAMES:
                            z3_val = getattr(s_seq[step_t], field)
                            py_val = getattr(py_states[step_t], field)
                            if z3_val != py_val:
                                replay_mismatches += 1
                                raise AssertionError(
                                    f"Field mismatch at k={k}, cat={cat_name}, t={step_t}, "
                                    f"field={field}: Z3={z3_val!r} != Python={py_val!r}"
                                )

                    py_cats = [classify_state_category_python(st) for st in py_states]
                    if cat_idx == 0:
                        assert all(c == 0 for c in py_cats), f"Python category mismatch for LAWFUL_NORMAL: {py_cats}"
                    else:
                        assert py_cats[-1] == cat_idx, f"Python final category mismatch: {py_cats[-1]} != {cat_idx}"
                        assert all(c != cat_idx for c in py_cats[:-1]), f"Not minimal-depth at k={k}: {py_cats}"

                    # Generalized Causal Irreducibility Filter (ATK-26 / ATK-30 / DSP-034)
                    if cat_idx > 0:
                        red_info = find_generalized_reducible_python(s_seq[0], e_seq, profiles, cat_idx)
                        if red_info is not None:
                            cat_rejected_red += 1
                            total_rejected_reducible += 1
                            # Sound CEGAR blocking clause over exact behavioral equivalence signature
                            s0 = s_seq[0]
                            base_solver.add(
                                z3.Not(
                                    z3.And(
                                        states[0].traveler_class == s0.traveler_class,
                                        states[0].visa_type == s0.visa_type,
                                        states[0].t_cutover == s0.t_cutover,
                                        states[0].mobile_eu_sponsor == s0.mobile_eu_sponsor,
                                        states[0].accompanying_eu_sponsor == s0.accompanying_eu_sponsor,
                                        states[0].providing_cross_border_service == s0.providing_cross_border_service,
                                        states[0].has_bilateral_cisa20_2_nationality == s0.has_bilateral_cisa20_2_nationality,
                                        *[
                                            z3.And(
                                                events[t].act == e_seq[t].act,
                                                equiv_exprs[t] == profiles[e_seq[t].act_j].equiv_class_id,
                                                events[t].gainful_activity == e_seq[t].gainful_activity,
                                                _dt_regime_expr(events[t].dt, e_seq[t].dt),
                                            )
                                            for t in range(k)
                                        ],
                                    )
                                )
                            )
                            continue

                    # Accepted witness!
                    cat_sat += 1
                    total_sat_accepted += 1
                    replay_verified_traces += 1
                    replay_verified_steps += (k + 1)

                    irred_ok = is_causally_irreducible(s_seq[0], e_seq, profiles, cat_idx)
                    assert irred_ok, f"Accepted trace failed is_causally_irreducible at k={k}, cat={cat_name}"
                    if cat_idx > 0:
                        total_anomalies += 1
                        if irred_ok:
                            irreducible_verified_anomalies += 1

                    trace_id = f"BMC_K{k}_{cat_name[:6]}_{cat_sat:02d}"
                    trace_record = {
                        "trace_id": trace_id,
                        "depth_k": k,
                        "category": cat_name,
                        "traveler_class": TRAVELER_CLASS_NAMES[s_seq[0].traveler_class],
                        "initial_visa_type": VISA_TYPE_NAMES[s_seq[0].visa_type],
                        "t_cutover": s_seq[0].t_cutover,
                        "action_sequence": [ACTION_NAMES[ev.act] for ev in e_seq],
                        "jurisdiction_sequence": [profiles[ev.act_j].code for ev in e_seq],
                        "dt_sequence": [ev.dt for ev in e_seq],
                        "total_days_elapsed": s_seq[-1].clock,
                        "python_replay_verified": True,
                        "causally_irreducible": irred_ok,
                        "python_step_categories": [CATEGORY_NAMES[c] for c in py_cats],
                        "states": [st.to_dict(profiles) for st in s_seq],
                        "events": [ev.to_dict(profiles) for ev in e_seq],
                    }
                    witnesses_for_bucket.append(trace_record)
                    all_traces.append(trace_record)

                    # Diversity blocking clause: block exact action-sequence tuple (act[1], ..., act[k])
                    base_solver.add(
                        z3.Not(z3.And([events[t].act == e_seq[t].act for t in range(k)]))
                    )
                elif res == z3.unsat:
                    cat_unsat += 1
                    total_unsat += 1
                    termination_reason = "EXHAUSTED_UNSAT"
                    break
                else:
                    cat_unknown += 1
                    total_unknown += 1
                    termination_reason = "UNKNOWN_TIMEOUT"
                    break
            else:
                if cat_sat < max_per_bucket:
                    termination_reason = "CEGAR_ATTEMPT_CAP_REACHED"

            base_solver.pop()
            acc_rate = round((cat_sat / cat_raw_sat) * 100.0, 2) if cat_raw_sat > 0 else 100.0
            depth_categories[cat_name] = {
                "sat_count": cat_sat,
                "raw_sat_candidates": cat_raw_sat,
                "rejected_reducible_count": cat_rejected_red,
                "irreducibility_acceptance_rate_pct": acc_rate,
                "unsat_checks": cat_unsat,
                "unknown_checks": cat_unknown,
                "cegar_attempt_cap": depth_cegar_cap,
                "termination_reason": termination_reason,
                "runtime_sec": round(time.perf_counter() - t_cat_start, 4),
                "sample_trace_ids": [w["trace_id"] for w in witnesses_for_bucket],
            }

        per_depth_summary[f"k={k}"] = {
            "depth": k,
            "cegar_attempt_cap": depth_cegar_cap,
            "runtime_sec": round(time.perf_counter() - t_k_start, 4),
            "categories": depth_categories,
        }

    total_runtime = round(time.perf_counter() - t_global_start, 4)
    total_checks = total_raw_sat_candidates + total_unsat + total_unknown
    overall_acc_rate = round((total_sat_accepted / total_raw_sat_candidates) * 100.0, 2) if total_raw_sat_candidates > 0 else 100.0
    cegar_cap_desc = (
        f"{max_cegar_attempts_per_bucket} uniform"
        if max_cegar_attempts_per_bucket is not None
        else "120 for k=1..3; 200 for k=4..6"
    )

    manifest = {
        "governance_disclaimer": EXPLORATORY_DISCLAIMER,
        "rule_status": EXPLORATORY_RULE_STATUS,
        "charter_compliance": "PROJECT_CHARTER.md v2.1.0 §7 (DEC-028)",
        "engine": "dynamic_bmc_v4_50_jurisdictions",
        "z3_version": z3.get_version_string(),
        "jurisdiction_count": len(profiles),
        "physical_european_jurisdictions": 49,
        "external_sentinel_code": "EXTERNAL_THIRD_COUNTRY",
        "jurisdiction_codes": [p.code for p in profiles],
        "state_vector_width": len(STATE_FIELD_NAMES),
        "state_fields": list(STATE_FIELD_NAMES),
        "variable_domains": {
            "act": f"Int in [0..{len(ACTION_NAMES) - 1}] ({list(ACTION_NAMES)})",
            "act_j": "Int in [0..49] (0..48 = AT..ES-LLIVIA physical European jurisdictions; 49 = EXTERNAL_THIRD_COUNTRY sentinel)",
            "dt": f"Int in [1..{MAX_DT_WAIT}] for WAIT_STAY (act == 0); 0 for ALL non-WAIT_STAY actions (act != 0)",
            "traveler_class": f"Int in [0..{len(TRAVELER_CLASS_NAMES) - 1}] ({list(TRAVELER_CLASS_NAMES)})",
            "visa_type": f"Int in [0..{len(VISA_TYPE_NAMES) - 1}] ({list(VISA_TYPE_NAMES)})",
            "t_cutover": f"Int in {list(T_CUTOVER_OPTIONS)} (Reg (EU) 2025/1534 EES progressive cutover & 2024 Pact anchor)",
            "act_provenance": list(ACT_PROVENANCE_NAMES),
            "separated_timelines": [
                "clock", "t_application", "t_decision", "t_service",
                "t_issue", "t_sync_visible", "t_pre_board_check", "t_cutover", "t_execution",
            ],
        },
        "pruning_and_blocking_clauses": {
            "minimal_depth_emergence": "Category c emerges strictly at step k (not at any t in 0..k-1)",
            "causal_irreducibility_filter": (
                "Every accepted anomaly trace (cat > 0) passes generalized causal minimality "
                "is_causally_irreducible(trace) == True (resists single-step deletion, wait-merging, "
                "contiguous 2/3-step detour collapse, and S[0]-origin collapse)"
            ),
            "anti_padding_hygiene": list(HYGIENE_DISCLOSURE),
            "accepted_witness_blocking_clause": "Not(And(e[1].act == m.act[1], ..., e[k].act == m.act[k])) per (depth, category)",
            "cegar_reducible_blocking_clause": "Not(And(s0_class_profile_match, e[t].act, equiv_class(e[t].act_j), e[t].gainful, dt_regime(e[t].dt))) on rejected reducible candidates",
            "max_per_bucket": max_per_bucket,
            "max_cegar_attempts_per_bucket": cegar_cap_desc,
            "per_check_timeout_ms": timeout_ms,
        },
        "search_bounds_and_open_horizon_disclosure": {
            "max_depth_searched": max_depth,
            "extensible_to_arbitrary_k": True,
            "completeness_caveat": (
                f"Bounded search over depths k=1..{max_depth}, max_per_bucket={max_per_bucket}, "
                f"max_cegar_attempts_per_bucket=({cegar_cap_desc}), and encoded {len(STATE_FIELD_NAMES)}-field "
                "state transitions across 49 physical European jurisdictions + 1 external sentinel. "
                "EXHAUSTED_UNSAT proves absence only within depth k and the encoded model; "
                "BUDGET_CAP_REACHED / CEGAR_ATTEMPT_CAP_REACHED means enumeration stopped at the cap, NOT exhaustion; "
                "chains at depth > max_depth or outside modeled statutes remain unexplored."
            ),
        },
        "aggregate_counts": {
            "total_solver_checks": total_checks,
            "total_sat_witnesses": total_sat_accepted,
            "total_raw_sat_candidates": total_raw_sat_candidates,
            "total_rejected_reducible": total_rejected_reducible,
            "overall_irreducibility_acceptance_rate_pct": overall_acc_rate,
            "total_unsat_checks": total_unsat,
            "total_unknown_checks": total_unknown,
            "total_runtime_sec": total_runtime,
        },
        "python_differential_replay": {
            "replay_verified_traces": replay_verified_traces,
            "replay_verified_state_snapshots": replay_verified_steps,
            "replay_mismatches": replay_mismatches,
            "replay_agreement_pct": 100.0 if replay_verified_traces == total_sat_accepted and replay_mismatches == 0 else 0.0,
            "anomaly_traces_count": total_anomalies,
            "causally_irreducible_anomalies": irreducible_verified_anomalies,
            "causal_irreducibility_pct": 100.0 if irreducible_verified_anomalies == total_anomalies else 0.0,
        },
        "per_depth_results": per_depth_summary,
    }

    return {
        "manifest": manifest,
        "traces": all_traces,
    }
