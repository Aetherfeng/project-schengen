"""
Dynamic Multi-Step Stateful 50-Jurisdiction Z3 Bounded Model Checker (Track 1 Exploratory).

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    Rule Status: HYPOTHETICAL_PENDING_REVIEW.
    Compliant with GOVERNANCE/PROJECT_CHARTER.md v2.1.0 §7 (DEC-028).

CORE DESIGN:
    1. True Forward State Inheritance: S[0] -> E[1] -> S[1] -> ... -> E[k] -> S[k].
       S[0] is strictly clean and lawful (zero pre-seeded anomalies). Every intermediate
       state S[t] is deterministically computed from S[t-1] and E[t].
    2. Zero hardcoded country codes in transition rules or queries: all 50 jurisdictions
       (AT..THIRD-BILAT) are symbolically looked up from `jurisdiction_profiles_50.py`.
    3. 12 Free Symbolic Actions x 50 Jurisdictions x Dynamic Time Deltas dt[t] in [0..110].
    4. Separated Multi-Timeline Clocks: clock, t_application, t_decision, t_service,
       t_issue, t_sync_visible, t_pre_board_check, t_execution.
    5. Incremental Depth Search k = 1..N with Genuine Minimal-Depth Emergence
       (`emerges_strictly_at_step_k`) and anti-padding structural hygiene.
    6. Independent zero-Z3 Python step-by-step replay oracle (`replay_trace_python`)
       verifying 100% exact field-by-field equality at every step t = 0..k.
"""

from __future__ import annotations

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
    "ANNEX_I_VISA_REQ",             # 0
    "ANNEX_II_VISA_EXEMPT",         # 1
    "TURKISH_SERVICE_PROVIDER",     # 2
    "DIR_2004_38_FAMILY_TCN",       # 3
    "WA_OR_AFMP_BENEFICIARY",       # 4
    "MICROSTATE_ART2_3_G_NATIONAL", # 5
    "ASYLUM_SCREENING_APPLICANT",   # 6
)

VISA_TYPE_NAMES: Tuple[str, ...] = (
    "NONE",                         # 0
    "UNIFORM_C_SINGLE_ENTRY",       # 1
    "UNIFORM_C_DOUBLE_ENTRY",       # 2
    "UNIFORM_C_MULTI_ENTRY",        # 3
    "DIR2004_38_RESIDENCE_CARD",    # 4
    "GIBRALTAR_ES_ANNEX22_CARD",    # 5
)

ACTION_NAMES: Tuple[str, ...] = (
    "WAIT_STAY",                    # 0
    "ENTER_JURISDICTION",           # 1
    "EXIT_JURISDICTION",            # 2
    "APPLY_RENEWAL_OR_PERMIT",      # 3
    "GRANT_RESIDENCE_PERMIT",       # 4
    "REVOKE_PERMIT_AND_SIS_ALERT",  # 5
    "APPEAL_AND_JUDICIAL_SUSPENSION",  # 6
    "SYNC_EU_DATABASES",            # 7
    "RENEW_PASSPORT_TRANSLIT_DRIFT",   # 8
    "CARRIER_PRE_BOARD_CHECK",      # 9
    "GRANT_CISA20_2_BILATERAL_EXT", # 10
    "SCREENING_OR_ASYLUM_2024_PACT",   # 11
)

ACT_PROVENANCE_NAMES: Tuple[str, ...] = (
    "LAWFUL_STATUTORY_ACT",         # 0
    "UNLAWFUL_ADMIN_ACT",           # 1
    "DATA_ERROR_OR_OMISSION",       # 2
    "INTERPRETIVE_DISPUTE_BRANCH",  # 3
)

CATEGORY_NAMES: Tuple[str, ...] = (
    "LAWFUL_NORMAL_TRAJECTORY",            # 0
    "ADMIN_FRICTION_TRAJECTORY",           # 1
    "SYSTEM_DATA_ERROR_TRAJECTORY",        # 2
    "LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY",  # 3
)

THIRD_BILAT_IDX = 49
MAX_DT_WAIT = 110
MAX_DT_ADMIN = 5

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
    "t_execution",
    "location",
    "prev_location",
    "actual_schengen_days",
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
    "non_entry_ms",
    "non_entry_expiry",
    "entry_ban_start_day",
)

BOOL_STATE_FIELDS: Tuple[str, ...] = (
    "gainful_activity_active",
    "etias_valid",
    "rp_active",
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
    "carrier_blocked",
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
    t_execution: int
    location: int
    prev_location: int
    actual_schengen_days: int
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
    non_entry_ms: int
    non_entry_expiry: int
    entry_ban_start_day: int
    gainful_activity_active: bool
    etias_valid: bool
    rp_active: bool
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
    carrier_blocked: bool
    stranded_no_reentry: bool
    removal_exposed: bool
    admin_friction_triggered: bool
    system_data_error_triggered: bool
    legal_conflict_triggered: bool

    def to_dict(self, profiles: List[JurisdictionProfile]) -> Dict[str, Any]:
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

    def to_dict(self, profiles: List[JurisdictionProfile]) -> Dict[str, Any]:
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
# Pure-Python Independent Transition Oracle (ZERO Z3 dependency)
# ---------------------------------------------------------------------------

def initial_state_valid_python(s: StateSnapshot, profiles: List[JurisdictionProfile]) -> bool:
    if not (0 <= s.traveler_class < len(TRAVELER_CLASS_NAMES)):
        return False
    if s.clock != 0 or s.t_execution != 0:
        return False
    if any(
        v != -1
        for v in (
            s.t_application, s.t_decision, s.t_service, s.t_issue,
            s.t_sync_visible, s.t_pre_board_check, s.prev_location,
            s.entered_schengen_ms, s.rp_ms, s.rp_expiry, s.provisional_ms,
            s.provisional_issued_day, s.cisa_ext_ms, s.cisa_ext_expiry,
            s.ees_pending_sync_deadline, s.sis_alert_ms, s.appeal_ms,
            s.non_entry_ms, s.non_entry_expiry, s.entry_ban_start_day,
        )
    ):
        return False
    if any(
        v != 0
        for v in (
            s.actual_schengen_days, s.cisa_bilat_days_in_ms, s.provisional_mode,
            s.ees_recorded_days, s.ees_passport_version,
        )
    ):
        return False
    if s.etias_passport_version != 1 or s.passport_version != 1:
        return False
    if any(
        v
        for v in (
            s.gainful_activity_active, s.rp_active, s.rp_is_uniform_art39,
            s.rp_is_local_non_schengen, s.provisional_active, s.cisa_ext_active,
            s.has_ees_record, s.ees_clock_running, s.ees_exempt_in_db,
            s.ees_overstay_flag, s.sis_alert_active, s.sis_suspended_not_deleted,
            s.sis_prior_consultation_needed, s.sis_prior_consultation_done,
            s.mid_yellow_link, s.eurodac_enrolled, s.appeal_pending,
            s.appeal_suspensive, s.non_entry_fiction_active, s.asylum_shield_active,
            s.entry_ban_active, s.entry_ban_clock_started, s.border_refused,
            s.carrier_blocked, s.stranded_no_reentry, s.removal_exposed,
            s.admin_friction_triggered, s.system_data_error_triggered,
            s.legal_conflict_triggered,
        )
    ):
        return False

    # Valid starting location & documents
    if s.traveler_class == 5:  # MICROSTATE_ART2_3_G_NATIONAL
        if not (0 <= s.microstate_home_j < 50 and profiles[s.microstate_home_j].art2_3_g_microstate_national_exempt):
            return False
        if s.location not in (THIRD_BILAT_IDX, s.microstate_home_j):
            return False
    else:
        if s.microstate_home_j != -1:
            return False
        if s.traveler_class == 4 and s.visa_type == 5:
            if not (s.location == THIRD_BILAT_IDX or profiles[s.location].gibraltar_2026_es_annex22_card):
                return False
        elif s.location != THIRD_BILAT_IDX:
            return False

    if s.traveler_class == 0:  # ANNEX_I_VISA_REQ
        if s.visa_type not in (1, 2, 3) or s.etias_valid:
            return False
    elif s.traveler_class in (1, 2):  # ANNEX_II or TURKISH_SERVICE_PROVIDER
        if s.visa_type != 0:
            return False
        if s.traveler_class == 1 and not s.etias_valid:
            return False
        if s.traveler_class == 2 and s.etias_valid:
            return False
    elif s.traveler_class == 3:  # DIR_2004_38_FAMILY_TCN
        if s.visa_type != 4 or s.etias_valid:
            return False
    elif s.traveler_class == 4:  # WA_OR_AFMP_BENEFICIARY
        if s.visa_type not in (0, 5) or s.etias_valid:
            return False
    elif s.traveler_class in (5, 6):  # MICROSTATE or ASYLUM_SCREENING
        if s.visa_type != 0 or s.etias_valid:
            return False

    expected_entries = {0: 0, 1: 1, 2: 2, 3: 99, 4: 99, 5: 99}[s.visa_type]
    if s.visa_entries_remaining != expected_entries:
        return False

    return True


def _advance_time_python(
    s: StateSnapshot,
    dt: int,
    profiles: List[JurisdictionProfile],
) -> Dict[str, Any]:
    loc_p = profiles[s.location]
    new_clock = s.clock + dt
    new_actual = (
        s.actual_schengen_days + dt
        if (loc_p.is_full_schengen and not s.non_entry_fiction_active)
        else s.actual_schengen_days
    )
    new_bilat = (
        s.cisa_bilat_days_in_ms + dt
        if (s.cisa_ext_active and s.location == s.cisa_ext_ms)
        else s.cisa_bilat_days_in_ms
    )
    new_ees_days = (
        s.ees_recorded_days + dt
        if (s.ees_clock_running and not s.ees_exempt_in_db)
        else s.ees_recorded_days
    )
    rp_still_active = s.rp_active and (new_clock <= s.rp_expiry)
    cisa_still_active = s.cisa_ext_active and (new_clock <= s.cisa_ext_expiry)
    ne_expired = s.non_entry_fiction_active and (new_clock > s.non_entry_expiry)
    ne_still_active = s.non_entry_fiction_active and not ne_expired

    ees_overstay = s.ees_overstay_flag or (
        s.ees_clock_running and not s.ees_exempt_in_db and new_ees_days > 90
    )
    substantive_lawful = (
        (not loc_p.is_full_schengen)
        or (new_actual <= 90)
        or (rp_still_active and (s.rp_is_uniform_art39 or s.rp_ms == s.location))
        or (cisa_still_active and s.cisa_ext_ms == s.location and new_bilat <= 180)
        or s.asylum_shield_active
        or (s.provisional_active and s.provisional_ms == s.location)
    )
    ees_false_overstay = (
        s.ees_clock_running
        and not s.ees_exempt_in_db
        and new_ees_days > 90
        and substantive_lawful
    )
    eurodac_split = ne_expired and s.eurodac_enrolled and not s.has_ees_record and loc_p.is_full_schengen
    missed_ees_window = (
        s.ees_pending_sync_deadline != -1
        and new_clock > s.ees_pending_sync_deadline
        and not s.ees_exempt_in_db
    )

    return {
        "clock": new_clock,
        "actual_schengen_days": new_actual,
        "cisa_bilat_days_in_ms": new_bilat,
        "ees_recorded_days": new_ees_days,
        "rp_active": rp_still_active,
        "cisa_ext_active": cisa_still_active,
        "non_entry_fiction_active": ne_still_active,
        "ees_overstay_flag": ees_overstay,
        "admin_friction_triggered": s.admin_friction_triggered or missed_ees_window,
        "system_data_error_triggered": s.system_data_error_triggered or ees_false_overstay or eurodac_split,
    }


def _has_lawful_stay_for_wait_python(s: StateSnapshot, dt: int, profiles: List[JurisdictionProfile]) -> bool:
    loc_p = profiles[s.location]
    if not loc_p.is_full_schengen or s.non_entry_fiction_active:
        return True
    new_actual = s.actual_schengen_days + dt
    if new_actual <= 90:
        return True
    if s.rp_active and (s.clock + dt <= s.rp_expiry) and (s.rp_is_uniform_art39 or s.rp_ms == s.location):
        return True
    if s.cisa_ext_active and (s.clock + dt <= s.cisa_ext_expiry) and s.cisa_ext_ms == s.location and (s.cisa_bilat_days_in_ms + dt <= 180):
        return True
    if s.asylum_shield_active:
        return True
    if s.provisional_active and s.provisional_ms == s.location:
        return True
    if s.traveler_class == 5 and loc_p.art2_3_g_microstate_national_exempt:
        return True
    return False


def step_python(
    s: StateSnapshot,
    e: EventStep,
    profiles: List[JurisdictionProfile],
) -> Tuple[bool, StateSnapshot]:
    """Pure-Python precondition check and deterministic transition S_{t-1}, E_t -> S_t."""
    if not (0 <= e.act <= 11 and 0 <= e.act_j < 50):
        return False, s

    loc_p = profiles[s.location]
    actj_p = profiles[e.act_j]
    updates: Dict[str, Any] = {}
    precond = False

    if e.act == 0:  # WAIT_STAY
        has_active_timer_or_schengen = (
            loc_p.is_full_schengen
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
            and has_active_timer_or_schengen
            and _has_lawful_stay_for_wait_python(s, e.dt, profiles)
        )
        if precond:
            updates = _advance_time_python(s, e.dt, profiles)
            updates["t_execution"] = updates["clock"]

    elif e.act == 1:  # ENTER_JURISDICTION
        ext_schengen_entry = actj_p.is_full_schengen and not loc_p.is_full_schengen
        leaving_schengen = loc_p.is_full_schengen and not actj_p.is_full_schengen
        exclave_precond = (
            (not actj_p.is_surrounded_exclave_requiring_non_home_transit)
            or (s.location == actj_p.surrounding_transit_idx)
        )
        exclave_exit_precond = (
            (not loc_p.is_surrounded_exclave_requiring_non_home_transit)
            or (e.act_j == loc_p.surrounding_transit_idx)
        )
        non_entry_ok = not (s.non_entry_fiction_active and actj_p.is_full_schengen and e.act_j != s.non_entry_ms)
        gainful_ok = (not e.gainful_activity) or (s.traveler_class in (1, 2))
        is_gib_es_target = (
            actj_p.is_eu_ms
            and actj_p.is_full_schengen
            and actj_p.provisional_reentry_mode == 2
            and not actj_p.soysal_standstill_bound
        )
        has_some_credential = (
            not ext_schengen_entry
            or (s.traveler_class == 5 and actj_p.art2_3_g_microstate_national_exempt)
            or (s.traveler_class == 3 and s.visa_type == 4)
            or (s.traveler_class == 2 and actj_p.soysal_standstill_bound and e.gainful_activity)
            or (s.traveler_class == 4 and s.visa_type == 5 and is_gib_es_target)
            or (s.traveler_class == 4 and actj_p.afmp_or_wa_applies)
            or s.rp_active
            or s.provisional_active
            or (s.visa_type in (1, 2, 3))
            or s.etias_valid
        )
        precond = (
            e.dt == 0
            and e.act_j != s.location
            and e.act_j != THIRD_BILAT_IDX
            and not leaving_schengen
            and exclave_precond
            and exclave_exit_precond
            and non_entry_ok
            and gainful_ok
            and has_some_credential
            and not s.stranded_no_reentry
        )
        if precond:
            # Evaluate statutory/database checks at act_j
            special_permit_missing = actj_p.special_entry_permit_derogation and not (s.rp_active and s.rp_ms == e.act_j)
            etias_mismatch = (
                s.etias_valid
                and s.etias_passport_version != s.passport_version
                and actj_p.is_full_schengen
                and not s.rp_active
                and s.visa_type == 0
            )
            gib_invalid_origin = (
                s.visa_type == 5
                and actj_p.is_full_schengen
                and not (loc_p.gibraltar_2026_es_annex22_card and is_gib_es_target)
                and not s.rp_active
            )

            # SIS checks on entry into full Schengen
            sis_dir2004_clash = (
                s.sis_alert_active
                and actj_p.is_full_schengen
                and s.traveler_class == 3
                and s.visa_type == 4
                and actj_p.dir_2004_38_applies
            )
            sis_stale_susp = s.sis_alert_active and actj_p.is_full_schengen and s.sis_suspended_not_deleted and not sis_dir2004_clash
            sis_consult_lag = (
                s.sis_alert_active
                and actj_p.is_full_schengen
                and not sis_dir2004_clash
                and not sis_stale_susp
                and s.rp_active
                and (s.sis_prior_consultation_needed and not s.sis_prior_consultation_done or s.sis_alert_ms != s.rp_ms)
            )
            sis_lawful_refusal = (
                s.sis_alert_active
                and actj_p.is_full_schengen
                and not sis_dir2004_clash
                and not sis_stale_susp
                and not sis_consult_lag
            )

            # Provisional doc & exclave corridor checks
            prov_check_scope = (
                s.provisional_active
                and not s.rp_active
                and actj_p.is_full_schengen
                and (
                    not loc_p.is_full_schengen
                    or loc_p.is_surrounded_exclave_requiring_non_home_transit
                    or s.actual_schengen_days > 90
                )
            )
            prov_none_block = prov_check_scope and s.provisional_mode == 0
            prov_hub_block = prov_check_scope and s.provisional_mode == 2 and (e.act_j != s.provisional_ms)
            prov_cap_block = prov_check_scope and s.provisional_mode == 2 and (e.act_j == s.provisional_ms) and (s.clock - s.provisional_issued_day > 90)
            prov_lapsed_block = prov_check_scope and s.provisional_mode == 3

            # Art. 6(3) gainful activity & Soysal standstill checks
            art6_3_clash = (
                e.gainful_activity
                and actj_p.is_full_schengen
                and s.traveler_class == 1
                and actj_p.art6_3_gainful_visa_derogation
                and s.visa_type == 0
                and not s.rp_active
            )
            soysal_clash = (
                e.gainful_activity
                and actj_p.is_full_schengen
                and s.traveler_class == 2
                and not actj_p.soysal_standstill_bound
                and actj_p.art6_3_gainful_visa_derogation
                and s.visa_type == 0
                and not s.rp_active
            )

            # Visa entry consumption / exhaustion
            uses_uniform_visa = (
                ext_schengen_entry
                and s.visa_type in (1, 2)
                and not s.rp_active
                and not (s.provisional_active and s.provisional_mode == 1)
                and not (s.traveler_class == 3 and s.visa_type == 4 and actj_p.dir_2004_38_applies)
                and not (s.traveler_class == 2 and actj_p.soysal_standstill_bound and e.gainful_activity)
                and not (s.traveler_class == 5 and actj_p.art2_3_g_microstate_national_exempt)
            )
            visa_exhausted = uses_uniform_visa and (s.visa_entries_remaining <= 0)

            # Non-uniform local RP crossing into another Schengen MS after day 90 or from exclave
            local_rp_exclave_block = (
                s.rp_active
                and not s.rp_is_uniform_art39
                and s.rp_ms != e.act_j
                and actj_p.is_full_schengen
                and (loc_p.is_surrounded_exclave_requiring_non_home_transit or not loc_p.is_full_schengen)
            )

            mid_hold = s.mid_yellow_link and actj_p.is_ees_active

            refused_now = (
                special_permit_missing
                or etias_mismatch
                or gib_invalid_origin
                or sis_dir2004_clash
                or sis_stale_susp
                or sis_consult_lag
                or sis_lawful_refusal
                or prov_none_block
                or prov_hub_block
                or prov_cap_block
                or prov_lapsed_block
                or art6_3_clash
                or soysal_clash
                or visa_exhausted
                or local_rp_exclave_block
            )

            stranded_now = prov_none_block or prov_hub_block or prov_cap_block or prov_lapsed_block or visa_exhausted or local_rp_exclave_block
            friction_now = special_permit_missing or etias_mismatch or mid_hold or gib_invalid_origin
            data_err_now = sis_stale_susp or sis_consult_lag
            conflict_now = (
                sis_dir2004_clash
                or prov_hub_block
                or prov_cap_block
                or prov_lapsed_block
                or art6_3_clash
                or soysal_clash
                or visa_exhausted
                or local_rp_exclave_block
            )

            if refused_now:
                updates = {
                    "t_execution": s.clock,
                    "border_refused": True,
                    "stranded_no_reentry": s.stranded_no_reentry or stranded_now,
                    "admin_friction_triggered": s.admin_friction_triggered or friction_now,
                    "system_data_error_triggered": s.system_data_error_triggered or data_err_now,
                    "legal_conflict_triggered": s.legal_conflict_triggered or conflict_now,
                }
            else:
                new_entries = s.visa_entries_remaining - 1 if uses_uniform_visa else s.visa_entries_remaining
                new_entered_ms = e.act_j if (ext_schengen_entry and s.entered_schengen_ms == -1) else s.entered_schengen_ms
                logs_ees = (
                    ext_schengen_entry
                    and actj_p.is_ees_active
                    and not (s.traveler_class == 5 and actj_p.art2_3_g_microstate_national_exempt)
                    and not s.non_entry_fiction_active
                )
                updates = {
                    "location": e.act_j,
                    "prev_location": s.location,
                    "t_execution": s.clock,
                    "gainful_activity_active": s.gainful_activity_active or e.gainful_activity,
                    "visa_entries_remaining": new_entries,
                    "entered_schengen_ms": new_entered_ms,
                    "has_ees_record": s.has_ees_record or logs_ees,
                    "ees_passport_version": s.passport_version if logs_ees else s.ees_passport_version,
                    "ees_clock_running": (not s.ees_exempt_in_db) if logs_ees else s.ees_clock_running,
                    "border_refused": False,
                    "admin_friction_triggered": s.admin_friction_triggered or friction_now,
                }

    elif e.act == 2:  # EXIT_JURISDICTION
        exclave_exit_ok = (not loc_p.is_surrounded_exclave_requiring_non_home_transit) or (e.act_j == loc_p.surrounding_transit_idx)
        valid_exit_route = (
            e.act_j == THIRD_BILAT_IDX
            or loc_p.is_full_schengen
            or (loc_p.has_open_eu_to_oct_land_border and actj_p.has_open_eu_to_oct_land_border)
        )
        precond = (
            e.dt == 0
            and s.location != THIRD_BILAT_IDX
            and e.act_j != s.location
            and not actj_p.is_full_schengen
            and valid_exit_route
            and exclave_exit_ok
            and not e.gainful_activity
            and not s.stranded_no_reentry
        )
        if precond:
            exiting_schengen = loc_p.is_full_schengen and not actj_p.is_full_schengen
            open_iface = loc_p.has_open_unchecked_schengen_interface or actj_p.has_open_unchecked_schengen_interface
            ees_still_running = s.ees_clock_running if (not exiting_schengen or open_iface) else False
            manual_remedy = exiting_schengen and actj_p.has_manual_ees_exit_remedy

            # HU ITJI / NL-OCT Art. 12(b) automatic departure surrender/lapse
            prov_surrender = s.provisional_active and s.provisional_mode == 3 and s.location == s.provisional_ms
            oct_local_lapse = (
                loc_p.has_open_eu_to_oct_land_border
                and loc_p.provisional_reentry_mode == 3
                and s.rp_active
                and s.rp_ms == s.location
                and s.rp_is_local_non_schengen
            )

            # CISA Art. 20(2c) wrong-exit-MS overstay trap
            cisa_wrong_exit = (
                exiting_schengen
                and not open_iface
                and s.cisa_ext_active
                and s.location != s.cisa_ext_ms
                and s.actual_schengen_days > 90
            )

            # Ouhrami C-225/16 entry-ban clock start on actual departure from EU/Schengen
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
                "provisional_active": False if (prov_surrender or oct_local_lapse) else s.provisional_active,
                "rp_active": False if oct_local_lapse else s.rp_active,
                "stranded_no_reentry": s.stranded_no_reentry or prov_surrender or oct_local_lapse,
                "ees_overstay_flag": s.ees_overstay_flag or cisa_wrong_exit,
                "entry_ban_clock_started": s.entry_ban_clock_started or ban_starts,
                "entry_ban_start_day": s.clock if ban_starts else s.entry_ban_start_day,
                "admin_friction_triggered": s.admin_friction_triggered or manual_remedy,
                "legal_conflict_triggered": s.legal_conflict_triggered or prov_surrender or oct_local_lapse or cisa_wrong_exit,
            }

    elif e.act == 3:  # APPLY_RENEWAL_OR_PERMIT
        precond = (
            e.dt == 0
            and e.act_j == s.location
            and e.act_j != THIRD_BILAT_IDX
            and (actj_p.is_eu_ms or actj_p.is_full_schengen or actj_p.has_open_eu_to_oct_land_border)
            and not e.gainful_activity
            and not s.border_refused
            and not s.stranded_no_reentry
            and not s.provisional_active
            and (not s.rp_active or (s.rp_expiry - s.clock) <= 60)
        )
        if precond:
            updates = {
                "t_application": s.clock,
                "t_issue": s.clock,
                "provisional_active": True,
                "provisional_mode": actj_p.provisional_reentry_mode,
                "provisional_ms": e.act_j,
                "provisional_issued_day": s.clock,
            }

    elif e.act == 4:  # GRANT_RESIDENCE_PERMIT
        precond = (
            0 <= e.dt <= MAX_DT_ADMIN
            and (e.act_j == s.location or e.act_j == s.provisional_ms)
            and e.act_j != THIRD_BILAT_IDX
            and (actj_p.is_eu_ms or actj_p.is_full_schengen or actj_p.has_open_eu_to_oct_land_border)
            and not (s.rp_active and s.rp_ms == e.act_j)
            and not s.non_entry_fiction_active
            and not e.gainful_activity
            and not s.border_refused
            and not s.stranded_no_reentry
            and s.actual_schengen_days <= 90
            and _has_lawful_stay_for_wait_python(s, e.dt, profiles)
        )
        if precond:
            updates = _advance_time_python(s, e.dt, profiles)
            new_clock = updates["clock"]
            needs_ees_sync = actj_p.is_full_schengen and s.has_ees_record and not s.ees_exempt_in_db
            consult_needed = s.sis_alert_active and (s.sis_alert_ms != e.act_j)
            updates.update({
                "t_decision": s.clock,
                "t_issue": new_clock,
                "rp_active": True,
                "rp_ms": e.act_j,
                "rp_expiry": new_clock + 365,
                "rp_is_uniform_art39": actj_p.is_full_schengen,
                "rp_is_local_non_schengen": not actj_p.is_full_schengen,
                "provisional_active": False,
                "ees_pending_sync_deadline": (new_clock + 5) if needs_ees_sync else s.ees_pending_sync_deadline,
                "sis_prior_consultation_needed": s.sis_prior_consultation_needed or consult_needed,
            })

    elif e.act == 5:  # REVOKE_PERMIT_AND_SIS_ALERT
        has_nexus = (s.rp_active and s.rp_ms == e.act_j) or (actj_p.is_full_schengen and s.has_ees_record)
        precond = (
            0 <= e.dt <= MAX_DT_ADMIN
            and e.act_j != THIRD_BILAT_IDX
            and has_nexus
            and not s.sis_alert_active
            and not e.gainful_activity
            and _has_lawful_stay_for_wait_python(s, e.dt, profiles)
        )
        if precond:
            updates = _advance_time_python(s, e.dt, profiles)
            new_clock = updates["clock"]
            revokes_rp = s.rp_active and s.rp_ms == e.act_j
            single_permit_clash = (
                revokes_rp
                and actj_p.single_permit_2024_1233_unemployment_clash
                and s.t_issue != -1
                and (new_clock - s.t_issue <= 90)
            )
            rp_remains_other_ms = updates["rp_active"] and not revokes_rp
            issues_sis = actj_p.is_full_schengen
            consult_needed = issues_sis and rp_remains_other_ms and (s.rp_ms != e.act_j)
            exposed = issues_sis and (not actj_p.appeal_auto_suspensive_return) and (s.location == e.act_j) and (not s.asylum_shield_active)
            updates.update({
                "t_decision": s.clock,
                "t_service": new_clock,
                "rp_active": False if revokes_rp else updates["rp_active"],
                "sis_alert_active": True if issues_sis else s.sis_alert_active,
                "sis_alert_ms": e.act_j if issues_sis else s.sis_alert_ms,
                "entry_ban_active": True if issues_sis else s.entry_ban_active,
                "sis_prior_consultation_needed": s.sis_prior_consultation_needed or consult_needed,
                "removal_exposed": s.removal_exposed or exposed,
                "legal_conflict_triggered": s.legal_conflict_triggered or single_permit_clash,
            })

    elif e.act == 6:  # APPEAL_AND_JUDICIAL_SUSPENSION
        appealable = (
            s.sis_alert_active
            or s.border_refused
            or s.removal_exposed
            or s.ees_overstay_flag
            or s.carrier_blocked
        )
        precond = (
            0 <= e.dt <= MAX_DT_ADMIN
            and e.act_j != THIRD_BILAT_IDX
            and appealable
            and not s.appeal_pending
            and not e.gainful_activity
            and _has_lawful_stay_for_wait_python(s, e.dt, profiles)
        )
        if precond:
            updates = _advance_time_python(s, e.dt, profiles)
            new_clock = updates["clock"]
            auto_susp = actj_p.appeal_auto_suspensive_return or s.asylum_shield_active
            sis_kept = auto_susp and s.sis_alert_active
            exposed = (not auto_susp) and (s.removal_exposed or s.sis_alert_active)
            updates.update({
                "t_decision": s.clock,
                "t_service": new_clock,
                "appeal_pending": True,
                "appeal_ms": e.act_j,
                "appeal_suspensive": auto_susp,
                "removal_exposed": False if auto_susp else exposed,
                "sis_suspended_not_deleted": s.sis_suspended_not_deleted or sis_kept,
                "admin_friction_triggered": True,
            })

    elif e.act == 7:  # SYNC_EU_DATABASES
        something_to_sync = (
            (s.ees_pending_sync_deadline != -1)
            or s.mid_yellow_link
            or s.sis_suspended_not_deleted
            or s.sis_prior_consultation_needed
        )
        precond = (
            e.dt == 0
            and e.act_j != THIRD_BILAT_IDX
            and something_to_sync
            and not e.gainful_activity
        )
        if precond:
            ees_sync = s.ees_pending_sync_deadline != -1 and s.rp_active
            ees_late = ees_sync and (s.clock > s.ees_pending_sync_deadline)
            mid_resolved = s.mid_yellow_link
            sis_remains_stale = s.sis_suspended_not_deleted and s.sis_alert_active
            consult_resolved = s.sis_prior_consultation_needed and not s.sis_prior_consultation_done
            updates = {
                "t_sync_visible": s.clock,
                "ees_exempt_in_db": True if ees_sync else s.ees_exempt_in_db,
                "ees_clock_running": False if ees_sync else s.ees_clock_running,
                "ees_pending_sync_deadline": -1 if ees_sync else s.ees_pending_sync_deadline,
                "mid_yellow_link": False if mid_resolved else s.mid_yellow_link,
                "ees_passport_version": s.passport_version if mid_resolved else s.ees_passport_version,
                "sis_prior_consultation_done": True if consult_resolved else s.sis_prior_consultation_done,
                "sis_prior_consultation_needed": False if consult_resolved else s.sis_prior_consultation_needed,
                "sis_alert_active": False if consult_resolved else s.sis_alert_active,
                "admin_friction_triggered": s.admin_friction_triggered or ees_late,
                "system_data_error_triggered": s.system_data_error_triggered or sis_remains_stale or (ees_late and s.ees_overstay_flag),
            }

    elif e.act == 8:  # RENEW_PASSPORT_TRANSLIT_DRIFT
        precond = (
            e.dt == 0
            and e.act_j == s.location
            and s.passport_version < 3
            and (s.has_ees_record or (s.etias_valid and s.passport_version == s.etias_passport_version))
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
            and actj_p.is_full_schengen
            and not loc_p.has_open_unchecked_schengen_interface
            and not (loc_p.has_open_eu_to_oct_land_border and actj_p.has_open_eu_to_oct_land_border)
            and not e.gainful_activity
            and not s.carrier_blocked
        )
        if precond:
            block_dir2004 = (
                s.traveler_class == 3
                and s.visa_type == 4
                and actj_p.dir_2004_38_applies
                and not s.rp_is_uniform_art39
            )
            block_soysal = (
                s.traveler_class == 2
                and actj_p.soysal_standstill_bound
                and s.visa_type == 0
                and not s.rp_active
            )
            block_etias = (
                s.etias_valid
                and s.etias_passport_version != s.passport_version
                and not s.rp_active
            )
            block_prov = (
                s.provisional_active
                and not s.rp_active
                and s.provisional_mode != 1
                and (s.provisional_mode in (0, 3) or e.act_j != s.provisional_ms)
            )
            blocked = block_dir2004 or block_soysal or block_etias or block_prov
            updates = {
                "t_pre_board_check": s.clock,
                "carrier_blocked": s.carrier_blocked or blocked,
                "stranded_no_reentry": s.stranded_no_reentry or block_prov,
                "admin_friction_triggered": s.admin_friction_triggered or block_etias,
                "legal_conflict_triggered": s.legal_conflict_triggered or block_dir2004 or block_soysal or block_prov,
            }

    elif e.act == 10:  # GRANT_CISA20_2_BILATERAL_EXT
        precond = (
            e.dt == 0
            and e.act_j == s.location
            and actj_p.has_cisa_art20_2_bilateral_ext
            and s.traveler_class == 1
            and not s.cisa_ext_active
            and s.actual_schengen_days <= 90
            and not e.gainful_activity
            and not s.border_refused
        )
        if precond:
            updates = {
                "t_decision": s.clock,
                "t_issue": s.clock,
                "cisa_ext_active": True,
                "cisa_ext_ms": e.act_j,
                "cisa_ext_expiry": s.clock + 180,
            }

    elif e.act == 11:  # SCREENING_OR_ASYLUM_2024_PACT
        precond = (
            e.dt == 0
            and actj_p.is_full_schengen
            and not actj_p.special_entry_permit_derogation
            and s.traveler_class == 6
            and not s.non_entry_fiction_active
            and not s.eurodac_enrolled
            and not e.gainful_activity
            and not s.border_refused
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
        return 3  # LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY
    if s.system_data_error_triggered:
        return 2  # SYSTEM_DATA_ERROR_TRAJECTORY
    if (
        s.admin_friction_triggered
        or s.border_refused
        or s.carrier_blocked
        or s.stranded_no_reentry
        or s.removal_exposed
        or s.mid_yellow_link
        or s.sis_alert_active
        or s.ees_overstay_flag
    ):
        return 1  # ADMIN_FRICTION_TRAJECTORY
    return 0  # LAWFUL_NORMAL_TRAJECTORY


def compute_provenance_python(prev_s: StateSnapshot, next_s: StateSnapshot) -> int:
    if next_s.system_data_error_triggered and not prev_s.system_data_error_triggered:
        return 2  # DATA_ERROR_OR_OMISSION
    if next_s.legal_conflict_triggered and not prev_s.legal_conflict_triggered:
        return 1  # UNLAWFUL_ADMIN_ACT
    if next_s.admin_friction_triggered and not prev_s.admin_friction_triggered:
        return 3  # INTERPRETIVE_DISPUTE_BRANCH
    return 0  # LAWFUL_STATUTORY_ACT


def replay_trace_python(
    s0: StateSnapshot,
    events: List[EventStep],
    profiles: List[JurisdictionProfile],
) -> Tuple[bool, List[StateSnapshot], List[str]]:
    """
    Completely independent zero-Z3 Python state-transition replay oracle.
    Verifies S[0] legality, step preconditions, provenance, and builds S[0..k].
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
        states.append(nxt)
        curr = nxt

    return True, states, errors


# ---------------------------------------------------------------------------
# Z3 Symbolic Lookup & Forward State-Transition Encoding
# ---------------------------------------------------------------------------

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
    gibraltar_2026_es_annex22_card: z3.BoolRef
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


def _build_profile_vars(j_var: z3.ArithRef, profiles: List[JurisdictionProfile]) -> ProfileVars:
    return ProfileVars(
        is_eu_ms=_z3_lookup_bool(j_var, profiles, "is_eu_ms"),
        is_full_schengen=_z3_lookup_bool(j_var, profiles, "is_full_schengen"),
        is_ees_active=_z3_lookup_bool(j_var, profiles, "is_ees_active"),
        dir_2004_38_applies=_z3_lookup_bool(j_var, profiles, "dir_2004_38_applies"),
        afmp_or_wa_applies=_z3_lookup_bool(j_var, profiles, "afmp_or_wa_applies"),
        has_open_unchecked_schengen_interface=_z3_lookup_bool(j_var, profiles, "has_open_unchecked_schengen_interface"),
        has_manual_ees_exit_remedy=_z3_lookup_bool(j_var, profiles, "has_manual_ees_exit_remedy"),
        art2_3_g_microstate_national_exempt=_z3_lookup_bool(j_var, profiles, "art2_3_g_microstate_national_exempt"),
        gibraltar_2026_es_annex22_card=_z3_lookup_bool(j_var, profiles, "gibraltar_2026_es_annex22_card"),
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
    )


def _z3_initial_constraints(s0: SymbolicState, profiles: List[JurisdictionProfile]) -> List[z3.BoolRef]:
    cs: List[z3.BoolRef] = [
        s0.traveler_class >= 0,
        s0.traveler_class < len(TRAVELER_CLASS_NAMES),
        s0.clock == 0,
        s0.t_execution == 0,
        s0.etias_passport_version == 1,
        s0.passport_version == 1,
    ]
    for f in (
        "t_application", "t_decision", "t_service", "t_issue",
        "t_sync_visible", "t_pre_board_check", "prev_location",
        "entered_schengen_ms", "rp_ms", "rp_expiry", "provisional_ms",
        "provisional_issued_day", "cisa_ext_ms", "cisa_ext_expiry",
        "ees_pending_sync_deadline", "sis_alert_ms", "appeal_ms",
        "non_entry_ms", "non_entry_expiry", "entry_ban_start_day",
    ):
        cs.append(s0.vars[f] == -1)

    for f in (
        "actual_schengen_days", "cisa_bilat_days_in_ms", "provisional_mode",
        "ees_recorded_days", "ees_passport_version",
    ):
        cs.append(s0.vars[f] == 0)

    for f in BOOL_STATE_FIELDS:
        if f != "etias_valid":
            cs.append(z3.Not(s0.vars[f]))

    micro_exempt_home = _z3_lookup_bool(s0.microstate_home_j, profiles, "art2_3_g_microstate_national_exempt")
    loc_gib = _z3_lookup_bool(s0.location, profiles, "gibraltar_2026_es_annex22_card")

    cs.append(
        z3.If(
            s0.traveler_class == 5,
            z3.And(
                s0.microstate_home_j >= 0,
                s0.microstate_home_j < 50,
                micro_exempt_home,
                z3.Or(s0.location == THIRD_BILAT_IDX, s0.location == s0.microstate_home_j),
            ),
            z3.And(
                s0.microstate_home_j == -1,
                z3.If(
                    z3.And(s0.traveler_class == 4, s0.visa_type == 5),
                    z3.Or(s0.location == THIRD_BILAT_IDX, loc_gib),
                    s0.location == THIRD_BILAT_IDX,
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


def _z3_advance_time(s: SymbolicState, dt: z3.ArithRef, loc_p: ProfileVars) -> Dict[str, Any]:
    new_clock = s.clock + dt
    new_actual = z3.If(
        z3.And(loc_p.is_full_schengen, z3.Not(s.non_entry_fiction_active)),
        s.actual_schengen_days + dt,
        s.actual_schengen_days,
    )
    new_bilat = z3.If(
        z3.And(s.cisa_ext_active, s.location == s.cisa_ext_ms),
        s.cisa_bilat_days_in_ms + dt,
        s.cisa_bilat_days_in_ms,
    )
    new_ees_days = z3.If(
        z3.And(s.ees_clock_running, z3.Not(s.ees_exempt_in_db)),
        s.ees_recorded_days + dt,
        s.ees_recorded_days,
    )
    rp_still = z3.And(s.rp_active, new_clock <= s.rp_expiry)
    cisa_still = z3.And(s.cisa_ext_active, new_clock <= s.cisa_ext_expiry)
    ne_expired = z3.And(s.non_entry_fiction_active, new_clock > s.non_entry_expiry)
    ne_still = z3.And(s.non_entry_fiction_active, z3.Not(ne_expired))

    ees_overstay = z3.Or(
        s.ees_overstay_flag,
        z3.And(s.ees_clock_running, z3.Not(s.ees_exempt_in_db), new_ees_days > 90),
    )
    substantive_lawful = z3.Or(
        z3.Not(loc_p.is_full_schengen),
        new_actual <= 90,
        z3.And(rp_still, z3.Or(s.rp_is_uniform_art39, s.rp_ms == s.location)),
        z3.And(cisa_still, s.cisa_ext_ms == s.location, new_bilat <= 180),
        s.asylum_shield_active,
        z3.And(s.provisional_active, s.provisional_ms == s.location),
    )
    ees_false_overstay = z3.And(
        s.ees_clock_running,
        z3.Not(s.ees_exempt_in_db),
        new_ees_days > 90,
        substantive_lawful,
    )
    eurodac_split = z3.And(ne_expired, s.eurodac_enrolled, z3.Not(s.has_ees_record), loc_p.is_full_schengen)
    missed_ees_window = z3.And(
        s.ees_pending_sync_deadline != -1,
        new_clock > s.ees_pending_sync_deadline,
        z3.Not(s.ees_exempt_in_db),
    )
    return {
        "clock": new_clock,
        "actual_schengen_days": new_actual,
        "cisa_bilat_days_in_ms": new_bilat,
        "ees_recorded_days": new_ees_days,
        "rp_active": rp_still,
        "cisa_ext_active": cisa_still,
        "non_entry_fiction_active": ne_still,
        "ees_overstay_flag": ees_overstay,
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, missed_ees_window),
        "system_data_error_triggered": z3.Or(s.system_data_error_triggered, ees_false_overstay, eurodac_split),
    }


def _z3_has_lawful_stay_for_wait(s: SymbolicState, dt: z3.ArithRef, loc_p: ProfileVars) -> z3.BoolRef:
    return z3.Or(
        z3.Not(loc_p.is_full_schengen),
        s.non_entry_fiction_active,
        (s.actual_schengen_days + dt) <= 90,
        z3.And(s.rp_active, (s.clock + dt) <= s.rp_expiry, z3.Or(s.rp_is_uniform_art39, s.rp_ms == s.location)),
        z3.And(s.cisa_ext_active, (s.clock + dt) <= s.cisa_ext_expiry, s.cisa_ext_ms == s.location, (s.cisa_bilat_days_in_ms + dt) <= 180),
        s.asylum_shield_active,
        z3.And(s.provisional_active, s.provisional_ms == s.location),
        z3.And(s.traveler_class == 5, loc_p.art2_3_g_microstate_national_exempt),
    )


def _z3_step_constraints(
    s: SymbolicState,
    e: SymbolicEvent,
    sn: SymbolicState,
    profiles: List[JurisdictionProfile],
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
    has_active_timer_or_schengen0 = z3.Or(
        loc_p.is_full_schengen,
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
        has_active_timer_or_schengen0,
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
    non_entry_ok = z3.Not(z3.And(s.non_entry_fiction_active, actj_p.is_full_schengen, e.act_j != s.non_entry_ms))
    gainful_ok = z3.Or(z3.Not(e.gainful_activity), s.traveler_class == 1, s.traveler_class == 2)
    is_gib_es_target = z3.And(
        actj_p.is_eu_ms,
        actj_p.is_full_schengen,
        actj_p.provisional_reentry_mode == 2,
        z3.Not(actj_p.soysal_standstill_bound),
    )
    has_cred = z3.Or(
        z3.Not(ext_schengen_entry),
        z3.And(s.traveler_class == 5, actj_p.art2_3_g_microstate_national_exempt),
        z3.And(s.traveler_class == 3, s.visa_type == 4),
        z3.And(s.traveler_class == 2, actj_p.soysal_standstill_bound, e.gainful_activity),
        z3.And(s.traveler_class == 4, s.visa_type == 5, is_gib_es_target),
        z3.And(s.traveler_class == 4, actj_p.afmp_or_wa_applies),
        s.rp_active,
        s.provisional_active,
        s.visa_type == 1,
        s.visa_type == 2,
        s.visa_type == 3,
        s.etias_valid,
    )
    pre1 = z3.And(
        e.dt == 0,
        e.act_j != s.location,
        e.act_j != THIRD_BILAT_IDX,
        z3.Not(leaving_schengen1),
        exclave_pre,
        exclave_exit_pre,
        non_entry_ok,
        gainful_ok,
        has_cred,
        z3.Not(s.stranded_no_reentry),
    )

    spec_missing = z3.And(actj_p.special_entry_permit_derogation, z3.Not(z3.And(s.rp_active, s.rp_ms == e.act_j)))
    etias_mismatch = z3.And(
        s.etias_valid,
        s.etias_passport_version != s.passport_version,
        actj_p.is_full_schengen,
        z3.Not(s.rp_active),
        s.visa_type == 0,
    )
    gib_invalid = z3.And(
        s.visa_type == 5,
        actj_p.is_full_schengen,
        z3.Not(z3.And(loc_p.gibraltar_2026_es_annex22_card, is_gib_es_target)),
        z3.Not(s.rp_active),
    )
    sis_dir2004 = z3.And(
        s.sis_alert_active,
        actj_p.is_full_schengen,
        s.traveler_class == 3,
        s.visa_type == 4,
        actj_p.dir_2004_38_applies,
    )
    sis_stale_susp = z3.And(s.sis_alert_active, actj_p.is_full_schengen, s.sis_suspended_not_deleted, z3.Not(sis_dir2004))
    sis_consult_lag = z3.And(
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
        s.sis_alert_active,
        actj_p.is_full_schengen,
        z3.Not(sis_dir2004),
        z3.Not(sis_stale_susp),
        z3.Not(sis_consult_lag),
    )
    prov_scope = z3.And(
        s.provisional_active,
        z3.Not(s.rp_active),
        actj_p.is_full_schengen,
        z3.Or(
            z3.Not(loc_p.is_full_schengen),
            loc_p.is_surrounded_exclave_requiring_non_home_transit,
            s.actual_schengen_days > 90,
        ),
    )
    prov_none = z3.And(prov_scope, s.provisional_mode == 0)
    prov_hub = z3.And(prov_scope, s.provisional_mode == 2, e.act_j != s.provisional_ms)
    prov_cap = z3.And(prov_scope, s.provisional_mode == 2, e.act_j == s.provisional_ms, (s.clock - s.provisional_issued_day) > 90)
    prov_lapsed = z3.And(prov_scope, s.provisional_mode == 3)

    art6_3 = z3.And(
        e.gainful_activity,
        actj_p.is_full_schengen,
        s.traveler_class == 1,
        actj_p.art6_3_gainful_visa_derogation,
        s.visa_type == 0,
        z3.Not(s.rp_active),
    )
    soysal_cl = z3.And(
        e.gainful_activity,
        actj_p.is_full_schengen,
        s.traveler_class == 2,
        z3.Not(actj_p.soysal_standstill_bound),
        actj_p.art6_3_gainful_visa_derogation,
        s.visa_type == 0,
        z3.Not(s.rp_active),
    )
    uses_uniform_visa = z3.And(
        ext_schengen_entry,
        z3.Or(s.visa_type == 1, s.visa_type == 2),
        z3.Not(s.rp_active),
        z3.Not(z3.And(s.provisional_active, s.provisional_mode == 1)),
        z3.Not(z3.And(s.traveler_class == 3, s.visa_type == 4, actj_p.dir_2004_38_applies)),
        z3.Not(z3.And(s.traveler_class == 2, actj_p.soysal_standstill_bound, e.gainful_activity)),
        z3.Not(z3.And(s.traveler_class == 5, actj_p.art2_3_g_microstate_national_exempt)),
    )
    visa_exh = z3.And(uses_uniform_visa, s.visa_entries_remaining <= 0)
    local_rp_block = z3.And(
        s.rp_active,
        z3.Not(s.rp_is_uniform_art39),
        s.rp_ms != e.act_j,
        actj_p.is_full_schengen,
        z3.Or(loc_p.is_surrounded_exclave_requiring_non_home_transit, z3.Not(loc_p.is_full_schengen)),
    )
    mid_hold = z3.And(s.mid_yellow_link, actj_p.is_ees_active)

    refused_now = z3.Or(
        spec_missing, etias_mismatch, gib_invalid,
        sis_dir2004, sis_stale_susp, sis_consult_lag, sis_lawful,
        prov_none, prov_hub, prov_cap, prov_lapsed,
        art6_3, soysal_cl, visa_exh, local_rp_block,
    )
    stranded_now = z3.Or(prov_none, prov_hub, prov_cap, prov_lapsed, visa_exh, local_rp_block)
    friction_now = z3.Or(spec_missing, etias_mismatch, mid_hold, gib_invalid)
    data_err_now = z3.Or(sis_stale_susp, sis_consult_lag)
    conflict_now = z3.Or(sis_dir2004, prov_hub, prov_cap, prov_lapsed, art6_3, soysal_cl, visa_exh, local_rp_block)

    logs_ees = z3.And(
        ext_schengen_entry,
        actj_p.is_ees_active,
        z3.Not(z3.And(s.traveler_class == 5, actj_p.art2_3_g_microstate_national_exempt)),
        z3.Not(s.non_entry_fiction_active),
    )

    upd1 = {
        "location": z3.If(refused_now, s.location, e.act_j),
        "prev_location": z3.If(refused_now, s.prev_location, s.location),
        "t_execution": s.clock,
        "gainful_activity_active": z3.If(refused_now, s.gainful_activity_active, z3.Or(s.gainful_activity_active, e.gainful_activity)),
        "visa_entries_remaining": z3.If(refused_now, s.visa_entries_remaining, z3.If(uses_uniform_visa, s.visa_entries_remaining - 1, s.visa_entries_remaining)),
        "entered_schengen_ms": z3.If(refused_now, s.entered_schengen_ms, z3.If(z3.And(ext_schengen_entry, s.entered_schengen_ms == -1), e.act_j, s.entered_schengen_ms)),
        "has_ees_record": z3.If(refused_now, s.has_ees_record, z3.Or(s.has_ees_record, logs_ees)),
        "ees_passport_version": z3.If(z3.And(z3.Not(refused_now), logs_ees), s.passport_version, s.ees_passport_version),
        "ees_clock_running": z3.If(z3.And(z3.Not(refused_now), logs_ees), z3.Not(s.ees_exempt_in_db), s.ees_clock_running),
        "border_refused": refused_now,
        "stranded_no_reentry": z3.If(refused_now, z3.Or(s.stranded_no_reentry, stranded_now), s.stranded_no_reentry),
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, friction_now),
        "system_data_error_triggered": z3.If(refused_now, z3.Or(s.system_data_error_triggered, data_err_now), s.system_data_error_triggered),
        "legal_conflict_triggered": z3.If(refused_now, z3.Or(s.legal_conflict_triggered, conflict_now), s.legal_conflict_triggered),
    }
    action_preconds.append(pre1)
    action_updates.append(upd1)

    # 2 = EXIT_JURISDICTION
    valid_exit_route2 = z3.Or(
        e.act_j == THIRD_BILAT_IDX,
        loc_p.is_full_schengen,
        z3.And(loc_p.has_open_eu_to_oct_land_border, actj_p.has_open_eu_to_oct_land_border),
    )
    pre2 = z3.And(
        e.dt == 0,
        s.location != THIRD_BILAT_IDX,
        e.act_j != s.location,
        z3.Not(actj_p.is_full_schengen),
        valid_exit_route2,
        z3.Or(z3.Not(loc_p.is_surrounded_exclave_requiring_non_home_transit), e.act_j == loc_p.surrounding_transit_idx),
        z3.Not(e.gainful_activity),
        z3.Not(s.stranded_no_reentry),
    )
    exiting_schengen = z3.And(loc_p.is_full_schengen, z3.Not(actj_p.is_full_schengen))
    open_iface = z3.Or(loc_p.has_open_unchecked_schengen_interface, actj_p.has_open_unchecked_schengen_interface)
    ees_still_running = z3.If(z3.Or(z3.Not(exiting_schengen), open_iface), s.ees_clock_running, z3.BoolVal(False))
    manual_remedy = z3.And(exiting_schengen, actj_p.has_manual_ees_exit_remedy)
    prov_surr = z3.And(s.provisional_active, s.provisional_mode == 3, s.location == s.provisional_ms)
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
        "provisional_active": z3.If(z3.Or(prov_surr, oct_lapse), z3.BoolVal(False), s.provisional_active),
        "rp_active": z3.If(oct_lapse, z3.BoolVal(False), s.rp_active),
        "stranded_no_reentry": z3.Or(s.stranded_no_reentry, prov_surr, oct_lapse),
        "ees_overstay_flag": z3.Or(s.ees_overstay_flag, cisa_wrong_exit),
        "entry_ban_clock_started": z3.Or(s.entry_ban_clock_started, ban_starts),
        "entry_ban_start_day": z3.If(ban_starts, s.clock, s.entry_ban_start_day),
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, manual_remedy),
        "legal_conflict_triggered": z3.Or(s.legal_conflict_triggered, prov_surr, oct_lapse, cisa_wrong_exit),
    }
    action_preconds.append(pre2)
    action_updates.append(upd2)

    # 3 = APPLY_RENEWAL_OR_PERMIT
    pre3 = z3.And(
        e.dt == 0,
        e.act_j == s.location,
        e.act_j != THIRD_BILAT_IDX,
        z3.Or(actj_p.is_eu_ms, actj_p.is_full_schengen, actj_p.has_open_eu_to_oct_land_border),
        z3.Not(e.gainful_activity),
        z3.Not(s.border_refused),
        z3.Not(s.stranded_no_reentry),
        z3.Not(s.provisional_active),
        z3.Or(z3.Not(s.rp_active), (s.rp_expiry - s.clock) <= 60),
    )
    upd3 = {
        "t_application": s.clock,
        "t_issue": s.clock,
        "provisional_active": z3.BoolVal(True),
        "provisional_mode": actj_p.provisional_reentry_mode,
        "provisional_ms": e.act_j,
        "provisional_issued_day": s.clock,
    }
    action_preconds.append(pre3)
    action_updates.append(upd3)

    # 4 = GRANT_RESIDENCE_PERMIT
    pre4 = z3.And(
        e.dt >= 0,
        e.dt <= MAX_DT_ADMIN,
        z3.Or(e.act_j == s.location, e.act_j == s.provisional_ms),
        e.act_j != THIRD_BILAT_IDX,
        z3.Or(actj_p.is_eu_ms, actj_p.is_full_schengen, actj_p.has_open_eu_to_oct_land_border),
        z3.Not(z3.And(s.rp_active, s.rp_ms == e.act_j)),
        z3.Not(s.non_entry_fiction_active),
        z3.Not(e.gainful_activity),
        z3.Not(s.border_refused),
        z3.Not(s.stranded_no_reentry),
        s.actual_schengen_days <= 90,
        _z3_has_lawful_stay_for_wait(s, e.dt, loc_p),
    )
    upd4 = _z3_advance_time(s, e.dt, loc_p)
    new_clock4 = upd4["clock"]
    needs_ees_sync4 = z3.And(actj_p.is_full_schengen, s.has_ees_record, z3.Not(s.ees_exempt_in_db))
    consult_need4 = z3.And(s.sis_alert_active, s.sis_alert_ms != e.act_j)
    upd4.update({
        "t_decision": s.clock,
        "t_issue": new_clock4,
        "rp_active": z3.BoolVal(True),
        "rp_ms": e.act_j,
        "rp_expiry": new_clock4 + 365,
        "rp_is_uniform_art39": actj_p.is_full_schengen,
        "rp_is_local_non_schengen": z3.Not(actj_p.is_full_schengen),
        "provisional_active": z3.BoolVal(False),
        "ees_pending_sync_deadline": z3.If(needs_ees_sync4, new_clock4 + 5, s.ees_pending_sync_deadline),
        "sis_prior_consultation_needed": z3.Or(s.sis_prior_consultation_needed, consult_need4),
    })
    action_preconds.append(pre4)
    action_updates.append(upd4)

    # 5 = REVOKE_PERMIT_AND_SIS_ALERT
    has_nexus5 = z3.Or(z3.And(s.rp_active, s.rp_ms == e.act_j), z3.And(actj_p.is_full_schengen, s.has_ees_record))
    pre5 = z3.And(
        e.dt >= 0,
        e.dt <= MAX_DT_ADMIN,
        e.act_j != THIRD_BILAT_IDX,
        has_nexus5,
        z3.Not(s.sis_alert_active),
        z3.Not(e.gainful_activity),
        _z3_has_lawful_stay_for_wait(s, e.dt, loc_p),
    )
    upd5 = _z3_advance_time(s, e.dt, loc_p)
    new_clock5 = upd5["clock"]
    revokes_rp5 = z3.And(s.rp_active, s.rp_ms == e.act_j)
    sp_clash5 = z3.And(
        revokes_rp5,
        actj_p.single_permit_2024_1233_unemployment_clash,
        s.t_issue != -1,
        (new_clock5 - s.t_issue) <= 90,
    )
    rp_rem_other5 = z3.And(upd5["rp_active"], z3.Not(revokes_rp5))
    issues_sis5 = actj_p.is_full_schengen
    consult_need5 = z3.And(issues_sis5, rp_rem_other5, s.rp_ms != e.act_j)
    exposed5 = z3.And(issues_sis5, z3.Not(actj_p.appeal_auto_suspensive_return), s.location == e.act_j, z3.Not(s.asylum_shield_active))
    upd5.update({
        "t_decision": s.clock,
        "t_service": new_clock5,
        "rp_active": z3.If(revokes_rp5, z3.BoolVal(False), upd5["rp_active"]),
        "sis_alert_active": z3.If(issues_sis5, z3.BoolVal(True), s.sis_alert_active),
        "sis_alert_ms": z3.If(issues_sis5, e.act_j, s.sis_alert_ms),
        "entry_ban_active": z3.If(issues_sis5, z3.BoolVal(True), s.entry_ban_active),
        "sis_prior_consultation_needed": z3.Or(s.sis_prior_consultation_needed, consult_need5),
        "removal_exposed": z3.Or(s.removal_exposed, exposed5),
        "legal_conflict_triggered": z3.Or(s.legal_conflict_triggered, sp_clash5),
    })
    action_preconds.append(pre5)
    action_updates.append(upd5)

    # 6 = APPEAL_AND_JUDICIAL_SUSPENSION
    appealable6 = z3.Or(s.sis_alert_active, s.border_refused, s.removal_exposed, s.ees_overstay_flag, s.carrier_blocked)
    pre6 = z3.And(
        e.dt >= 0,
        e.dt <= MAX_DT_ADMIN,
        e.act_j != THIRD_BILAT_IDX,
        appealable6,
        z3.Not(s.appeal_pending),
        z3.Not(e.gainful_activity),
        _z3_has_lawful_stay_for_wait(s, e.dt, loc_p),
    )
    upd6 = _z3_advance_time(s, e.dt, loc_p)
    new_clock6 = upd6["clock"]
    auto_susp6 = z3.Or(actj_p.appeal_auto_suspensive_return, s.asylum_shield_active)
    sis_kept6 = z3.And(auto_susp6, s.sis_alert_active)
    exposed6 = z3.And(z3.Not(auto_susp6), z3.Or(s.removal_exposed, s.sis_alert_active))
    upd6.update({
        "t_decision": s.clock,
        "t_service": new_clock6,
        "appeal_pending": z3.BoolVal(True),
        "appeal_ms": e.act_j,
        "appeal_suspensive": auto_susp6,
        "removal_exposed": z3.If(auto_susp6, z3.BoolVal(False), exposed6),
        "sis_suspended_not_deleted": z3.Or(s.sis_suspended_not_deleted, sis_kept6),
        "admin_friction_triggered": z3.BoolVal(True),
    })
    action_preconds.append(pre6)
    action_updates.append(upd6)

    # 7 = SYNC_EU_DATABASES
    something_sync7 = z3.Or(
        s.ees_pending_sync_deadline != -1,
        s.mid_yellow_link,
        s.sis_suspended_not_deleted,
        s.sis_prior_consultation_needed,
    )
    pre7 = z3.And(
        e.dt == 0,
        e.act_j != THIRD_BILAT_IDX,
        something_sync7,
        z3.Not(e.gainful_activity),
    )
    ees_sync7 = z3.And(s.ees_pending_sync_deadline != -1, s.rp_active)
    ees_late7 = z3.And(ees_sync7, s.clock > s.ees_pending_sync_deadline)
    mid_res7 = s.mid_yellow_link
    sis_stale7 = z3.And(s.sis_suspended_not_deleted, s.sis_alert_active)
    cons_res7 = z3.And(s.sis_prior_consultation_needed, z3.Not(s.sis_prior_consultation_done))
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
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, ees_late7),
        "system_data_error_triggered": z3.Or(s.system_data_error_triggered, sis_stale7, z3.And(ees_late7, s.ees_overstay_flag)),
    }
    action_preconds.append(pre7)
    action_updates.append(upd7)

    # 8 = RENEW_PASSPORT_TRANSLIT_DRIFT
    pre8 = z3.And(
        e.dt == 0,
        e.act_j == s.location,
        s.passport_version < 3,
        z3.Or(s.has_ees_record, z3.And(s.etias_valid, s.passport_version == s.etias_passport_version)),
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
        actj_p.is_full_schengen,
        z3.Not(loc_p.has_open_unchecked_schengen_interface),
        z3.Not(z3.And(loc_p.has_open_eu_to_oct_land_border, actj_p.has_open_eu_to_oct_land_border)),
        z3.Not(e.gainful_activity),
        z3.Not(s.carrier_blocked),
    )
    blk_dir = z3.And(s.traveler_class == 3, s.visa_type == 4, actj_p.dir_2004_38_applies, z3.Not(s.rp_is_uniform_art39))
    blk_soy = z3.And(s.traveler_class == 2, actj_p.soysal_standstill_bound, s.visa_type == 0, z3.Not(s.rp_active))
    blk_eti = z3.And(s.etias_valid, s.etias_passport_version != s.passport_version, z3.Not(s.rp_active))
    blk_prv = z3.And(
        s.provisional_active,
        z3.Not(s.rp_active),
        s.provisional_mode != 1,
        z3.Or(s.provisional_mode == 0, s.provisional_mode == 3, e.act_j != s.provisional_ms),
    )
    blocked9 = z3.Or(blk_dir, blk_soy, blk_eti, blk_prv)
    upd9 = {
        "t_pre_board_check": s.clock,
        "carrier_blocked": z3.Or(s.carrier_blocked, blocked9),
        "stranded_no_reentry": z3.Or(s.stranded_no_reentry, blk_prv),
        "admin_friction_triggered": z3.Or(s.admin_friction_triggered, blk_eti),
        "legal_conflict_triggered": z3.Or(s.legal_conflict_triggered, blk_dir, blk_soy, blk_prv),
    }
    action_preconds.append(pre9)
    action_updates.append(upd9)

    # 10 = GRANT_CISA20_2_BILATERAL_EXT
    pre10 = z3.And(
        e.dt == 0,
        e.act_j == s.location,
        actj_p.has_cisa_art20_2_bilateral_ext,
        s.traveler_class == 1,
        z3.Not(s.cisa_ext_active),
        s.actual_schengen_days <= 90,
        z3.Not(e.gainful_activity),
        z3.Not(s.border_refused),
    )
    upd10 = {
        "t_decision": s.clock,
        "t_issue": s.clock,
        "cisa_ext_active": z3.BoolVal(True),
        "cisa_ext_ms": e.act_j,
        "cisa_ext_expiry": s.clock + 180,
    }
    action_preconds.append(pre10)
    action_updates.append(upd10)

    # 11 = SCREENING_OR_ASYLUM_2024_PACT
    pre11 = z3.And(
        e.dt == 0,
        actj_p.is_full_schengen,
        z3.Not(actj_p.special_entry_permit_derogation),
        s.traveler_class == 6,
        z3.Not(s.non_entry_fiction_active),
        z3.Not(s.eurodac_enrolled),
        z3.Not(e.gainful_activity),
        z3.Not(s.border_refused),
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

    # Combine preconditions
    cs.append(z3.Or([z3.And(e.act == a, action_preconds[a]) for a in range(12)]))

    # Deterministic field-by-field state transition S_next == T(S_prev, E_t)
    for field in STATE_FIELD_NAMES:
        default_expr = s.vars[field]
        expr = action_updates[11].get(field, default_expr)
        for a in range(10, -1, -1):
            expr = z3.If(e.act == a, action_updates[a].get(field, default_expr), expr)
        cs.append(sn.vars[field] == expr)

    # Deterministic ActProvenance tag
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
    )
    if cat_idx == 3:
        return s.legal_conflict_triggered
    if cat_idx == 2:
        return z3.And(s.system_data_error_triggered, z3.Not(s.legal_conflict_triggered))
    if cat_idx == 1:
        return z3.And(any_friction, z3.Not(s.system_data_error_triggered), z3.Not(s.legal_conflict_triggered))
    return z3.And(z3.Not(any_friction), z3.Not(s.system_data_error_triggered), z3.Not(s.legal_conflict_triggered))


def _z3_hygiene_constraints(
    states: List[SymbolicState],
    events: List[SymbolicEvent],
    profiles: List[JurisdictionProfile],
) -> List[z3.BoolRef]:
    """
    Anti-padding structural hygiene constraints (explicitly disclosed in manifest):
      1. Do not WAIT_STAY at THIRD-BILAT on step 1 before any EU/Schengen event.
      2. No consecutive WAIT_STAY steps (since dt in [1..110] covers arbitrary single waits).
      3. No immediate A -> B -> A ping-pong on consecutive ENTER_JURISDICTION steps.
      4. No two consecutive internal-Schengen hops without an intervening act or regime change.
      5. A passing CARRIER_PRE_BOARD_CHECK must immediately precede ENTER_JURISDICTION to the same destination.
    """
    cs: List[z3.BoolRef] = []
    if len(events) >= 1:
        cs.append(z3.Implies(states[0].location == THIRD_BILAT_IDX, events[0].act != 0))
    for t in range(1, len(events)):
        e_prev = events[t - 1]
        e_curr = events[t]
        cs.append(z3.Not(z3.And(e_prev.act == 0, e_curr.act == 0)))
        cs.append(
            z3.Implies(
                z3.And(e_prev.act == 1, e_curr.act == 1),
                e_curr.act_j != states[t - 1].location,
            )
        )
        cs.append(
            z3.Implies(
                z3.And(e_prev.act == 9, z3.Not(states[t].carrier_blocked)),
                z3.And(e_curr.act == 1, e_curr.act_j == e_prev.act_j),
            )
        )
    # Also do not end a trajectory on a passing no-op CARRIER_PRE_BOARD_CHECK
    if len(events) >= 1:
        cs.append(
            z3.Implies(
                events[-1].act == 9,
                states[-1].carrier_blocked,
            )
        )
    for t in range(2, len(events)):
        s_m2 = states[t - 2]
        s_m1 = states[t - 1]
        e_m1 = events[t - 1]
        e_curr = events[t]
        m2_sch = _z3_lookup_bool(s_m2.location, profiles, "is_full_schengen")
        m1_sch = _z3_lookup_bool(s_m1.location, profiles, "is_full_schengen")
        c_sch = _z3_lookup_bool(e_curr.act_j, profiles, "is_full_schengen")
        cs.append(
            z3.Not(
                z3.And(
                    events[t - 2].act == 1,
                    e_m1.act == 1,
                    e_curr.act == 1,
                    m2_sch,
                    m1_sch,
                    c_sch,
                )
            )
        )
    return cs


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


def run_incremental_bmc(
    max_depth: int = 6,
    max_per_bucket: int = 10,
    timeout_ms: int = 15000,
) -> Dict[str, Any]:
    """
    Executes incremental depth k = 1..max_depth All-SAT bounded model checking
    across all 4 Charter §7 outcome categories over all 50 jurisdictions.
    """
    profiles = build_jurisdiction_profiles_50()
    t_global_start = time.perf_counter()

    per_depth_summary: Dict[str, Any] = {}
    all_traces: List[Dict[str, Any]] = []
    total_sat = 0
    total_unsat = 0
    total_unknown = 0
    replay_verified_traces = 0
    replay_verified_steps = 0
    replay_mismatches = 0

    for k in range(1, max_depth + 1):
        t_k_start = time.perf_counter()
        states = [SymbolicState(t) for t in range(k + 1)]
        events = [SymbolicEvent(t) for t in range(1, k + 1)]

        base_solver = z3.Solver()
        base_solver.set("timeout", timeout_ms)
        base_solver.add(*_z3_initial_constraints(states[0], profiles))
        for t in range(1, k + 1):
            base_solver.add(*_z3_step_constraints(states[t - 1], events[t - 1], states[t], profiles))
        base_solver.add(*_z3_hygiene_constraints(states, events, profiles))

        depth_categories: Dict[str, Any] = {}

        for cat_idx, cat_name in enumerate(CATEGORY_NAMES):
            t_cat_start = time.perf_counter()
            base_solver.push()

            if cat_idx == 0:
                # LAWFUL_NORMAL_TRAJECTORY: clean across ALL steps 0..k
                for t in range(k + 1):
                    base_solver.add(_z3_category_expr(states[t], 0))
            else:
                # Genuine minimal-depth emergence: emerges STRICTLY at step k!
                base_solver.add(_z3_category_expr(states[k], cat_idx))
                for t in range(k):
                    base_solver.add(z3.Not(_z3_category_expr(states[t], cat_idx)))
                if cat_idx == 1:
                    for t in range(k):
                        base_solver.add(_z3_category_expr(states[t], 0))

            cat_sat = 0
            cat_unsat = 0
            cat_unknown = 0
            termination_reason = "BUDGET_CAP_REACHED"
            witnesses_for_bucket: List[Dict[str, Any]] = []

            for _ in range(max_per_bucket):
                res = base_solver.check()
                if res == z3.sat:
                    cat_sat += 1
                    total_sat += 1
                    model = base_solver.model()

                    s_seq = [_extract_state(model, s) for s in states]
                    e_seq = [_extract_event(model, e) for e in events]

                    # 100% Independent Zero-Z3 Python Step-by-Step Verification
                    ok, py_states, py_errors = replay_trace_python(s_seq[0], e_seq, profiles)
                    if not ok:
                        replay_mismatches += 1
                        raise AssertionError(
                            f"Python replay failed at k={k}, cat={cat_name}: {py_errors}"
                        )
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
                        replay_verified_steps += 1

                    # Verify minimal-depth emergence in pure Python
                    py_cats = [classify_state_category_python(st) for st in py_states]
                    if cat_idx == 0:
                        assert all(c == 0 for c in py_cats), f"Python category mismatch for LAWFUL_NORMAL: {py_cats}"
                    else:
                        assert py_cats[-1] == cat_idx, f"Python final category mismatch: {py_cats[-1]} != {cat_idx}"
                        assert all(c != cat_idx for c in py_cats[:-1]), f"Not minimal-depth at k={k}: {py_cats}"

                    replay_verified_traces += 1

                    trace_id = f"BMC_K{k}_{cat_name[:6]}_{cat_sat:02d}"
                    trace_record = {
                        "trace_id": trace_id,
                        "depth_k": k,
                        "category": cat_name,
                        "traveler_class": TRAVELER_CLASS_NAMES[s_seq[0].traveler_class],
                        "initial_visa_type": VISA_TYPE_NAMES[s_seq[0].visa_type],
                        "action_sequence": [ACTION_NAMES[ev.act] for ev in e_seq],
                        "jurisdiction_sequence": [profiles[ev.act_j].code for ev in e_seq],
                        "dt_sequence": [ev.dt for ev in e_seq],
                        "total_days_elapsed": s_seq[-1].clock,
                        "python_replay_verified": True,
                        "python_step_categories": [CATEGORY_NAMES[c] for c in py_cats],
                        "states": [st.to_dict(profiles) for st in s_seq],
                        "events": [ev.to_dict(profiles) for ev in e_seq],
                    }
                    witnesses_for_bucket.append(trace_record)
                    all_traces.append(trace_record)

                    # Blocking clause on exact action-sequence tuple (act[1], ..., act[k])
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

            base_solver.pop()
            depth_categories[cat_name] = {
                "sat_count": cat_sat,
                "unsat_checks": cat_unsat,
                "unknown_checks": cat_unknown,
                "termination_reason": termination_reason,
                "runtime_sec": round(time.perf_counter() - t_cat_start, 4),
                "sample_trace_ids": [w["trace_id"] for w in witnesses_for_bucket],
            }

        per_depth_summary[f"k={k}"] = {
            "depth": k,
            "runtime_sec": round(time.perf_counter() - t_k_start, 4),
            "categories": depth_categories,
        }

    total_runtime = round(time.perf_counter() - t_global_start, 4)
    total_checks = total_sat + total_unsat + total_unknown

    manifest = {
        "governance_disclaimer": EXPLORATORY_DISCLAIMER,
        "rule_status": EXPLORATORY_RULE_STATUS,
        "charter_compliance": "PROJECT_CHARTER.md v2.1.0 §7 (DEC-028)",
        "engine": "dynamic_bmc_50_jurisdictions",
        "z3_version": z3.get_version_string(),
        "jurisdiction_count": len(profiles),
        "jurisdiction_codes": [p.code for p in profiles],
        "state_vector_width": len(STATE_FIELD_NAMES),
        "state_fields": list(STATE_FIELD_NAMES),
        "variable_domains": {
            "act": f"Int in [0..{len(ACTION_NAMES) - 1}] ({list(ACTION_NAMES)})",
            "act_j": "Int in [0..49] (AT..THIRD-BILAT)",
            "dt": f"Int in [1..{MAX_DT_WAIT}] for WAIT_STAY; [0..{MAX_DT_ADMIN}] for admin/service acts; 0 for border/sync/carrier acts",
            "traveler_class": f"Int in [0..{len(TRAVELER_CLASS_NAMES) - 1}] ({list(TRAVELER_CLASS_NAMES)})",
            "visa_type": f"Int in [0..{len(VISA_TYPE_NAMES) - 1}] ({list(VISA_TYPE_NAMES)})",
            "act_provenance": list(ACT_PROVENANCE_NAMES),
            "separated_timelines": [
                "clock", "t_application", "t_decision", "t_service",
                "t_issue", "t_sync_visible", "t_pre_board_check", "t_execution",
            ],
        },
        "pruning_and_blocking_clauses": {
            "minimal_depth_emergence": "Category c emerges strictly at step k (not at any t in 0..k-1)",
            "anti_padding_hygiene": [
                "No WAIT_STAY at THIRD-BILAT on step 1",
                "No idle WAIT_STAY outside Schengen without an active timer/permit/non-entry fiction",
                "No two consecutive WAIT_STAY actions",
                "No A -> B -> A ping-pong on consecutive ENTER_JURISDICTION actions",
                "No 3 consecutive internal-Schengen ENTER_JURISDICTION hops",
                "Passing CARRIER_PRE_BOARD_CHECK must immediately precede ENTER_JURISDICTION to the same destination",
            ],
            "all_sat_blocking_clause": "Not(And(e[1].act == m.act[1], ..., e[k].act == m.act[k])) per (depth, category)",
            "max_per_bucket": max_per_bucket,
            "per_check_timeout_ms": timeout_ms,
        },
        "search_bounds_and_open_horizon_disclosure": {
            "max_depth_searched": max_depth,
            "extensible_to_arbitrary_k": True,
            "completeness_caveat": (
                f"Bounded search over depths k=1..{max_depth}, max_per_bucket={max_per_bucket}, "
                "and encoded 64-field state transitions across 50 jurisdiction profiles. "
                "EXHAUSTED_UNSAT at depth k proves absence only within depth k and the encoded model; "
                "BUDGET_CAP_REACHED means enumeration stopped at the per-bucket cap, NOT exhaustion; "
                "chains at depth > max_depth or outside modeled statutes remain unexplored."
            ),
        },
        "aggregate_counts": {
            "total_solver_checks": total_checks,
            "total_sat_witnesses": total_sat,
            "total_unsat_checks": total_unsat,
            "total_unknown_checks": total_unknown,
            "total_runtime_sec": total_runtime,
        },
        "python_differential_replay": {
            "replay_verified_traces": replay_verified_traces,
            "replay_verified_state_snapshots": replay_verified_steps,
            "replay_mismatches": replay_mismatches,
            "replay_agreement_pct": 100.0 if replay_verified_traces == total_sat and replay_mismatches == 0 else 0.0,
        },
        "per_depth_results": per_depth_summary,
    }

    return {
        "manifest": manifest,
        "traces": all_traces,
    }
