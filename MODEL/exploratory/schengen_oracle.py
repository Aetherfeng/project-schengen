"""
Track 1 Exploratory Schengen Forward-Simulation Oracle (`schengen_oracle.py`).

Implements `SchengenOracle(LegalTransitionSystem)` reusing `core_kernel.py`.
Strictly separates:
  - Immutable `SpatialState.crossing_history` (ground-truth physical crossings)
  - Mutable `DatabaseState` shadow views (EES, VIS, SIS, ETIAS, CIR/MID, sync_queue)
  - 6-Plane `SchengenState` + 6-timestamp `EventTimestamps`
  - 14 core exploratory actions tagged with `ActProvenance` and `HYPOTHETICAL_PENDING_REVIEW`.

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    All rules encoded in this module carry status="HYPOTHETICAL_PENDING_REVIEW".
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core_kernel import (
    EXPLORATORY_DISCLAIMER,
    EXPLORATORY_RULE_STATUS,
    ActProvenance,
    EventTimestamps,
    LegalTransitionSystem,
    RuleCard,
    TransitionResult,
    TransitionStep,
)


class CountryCode(str, Enum):
    MS_A = "MS_A"
    MS_B = "MS_B"
    MS_C = "MS_C"
    THIRD_COUNTRY = "THIRD_COUNTRY"


class LegalCategory(str, Enum):
    TCN_SHORT_STAY = "TCN_SHORT_STAY"
    TCN_RESIDENT = "TCN_RESIDENT"
    EU_LTR = "EU_LTR"
    ASYLUM_APPLICANT = "ASYLUM_APPLICANT"


class DocType(str, Enum):
    PASSPORT = "PASSPORT"
    VISA_C_UNIFORM = "VISA_C_UNIFORM"
    RESIDENCE_PERMIT_1030 = "RESIDENCE_PERMIT_1030"
    ETIAS_AUTH = "ETIAS_AUTH"
    RENEWAL_RECEIPT = "RENEWAL_RECEIPT"


class DocLegalStatus(str, Enum):
    VALID = "VALID"
    EXPIRED = "EXPIRED"
    REVOKED_EX_NUNC = "REVOKED_EX_NUNC"
    ANNULLED_EX_TUNC = "ANNULLED_EX_TUNC"
    SUSPENDED = "SUSPENDED"
    SUPERSEDED = "SUPERSEDED"


class EntryRight(str, Enum):
    PERMITTED = "PERMITTED"
    REFUSED_MANDATORY = "REFUSED_MANDATORY"
    REFUSED_DISCRETIONARY = "REFUSED_DISCRETIONARY"
    INDETERMINATE_CONFLICT = "INDETERMINATE_CONFLICT"


class StayBasis(str, Enum):
    NONE = "NONE"
    SHORT_STAY_90_180 = "SHORT_STAY_90_180"
    NATIONAL_RESIDENCE = "NATIONAL_RESIDENCE"
    PENDING_RENEWAL_DOMESTIC = "PENDING_RENEWAL_DOMESTIC"


class ZoneType(str, Enum):
    OUTSIDE_SCHENGEN = "OUTSIDE_SCHENGEN"
    EXTERNAL_BORDER_CHECKPOINT = "EXTERNAL_BORDER_CHECKPOINT"
    INSIDE_TERRITORY = "INSIDE_TERRITORY"


class MIDLinkColor(str, Enum):
    WHITE = "WHITE"
    YELLOW = "YELLOW"
    GREEN = "GREEN"
    RED = "RED"


class ActionType(str, Enum):
    ENTER = "Enter"
    EXIT = "Exit"
    APPLY = "Apply"
    ISSUE = "Issue"
    REVOKE = "Revoke"
    ALERT = "Alert"
    WITHDRAW_ALERT = "WithdrawAlert"
    APPEAL = "Appeal"
    SUSPEND = "Suspend"
    CORRECT = "Correct"
    DELETE = "Delete"
    SYNCHRONIZE = "Synchronize"
    CHANGE_PASSPORT = "ChangePassport"
    CHANGE_RESIDENCE_STATUS = "ChangeResidenceStatus"


HYPOTHETICAL_RULES: Dict[str, RuleCard] = {
    "HYP_SBC_ART6_ENTER": RuleCard(
        rule_id="HYP_SBC_ART6_ENTER",
        instrument="Regulation (EU) 2016/399 (SBC) [EXPLORATORY]",
        article_pinpoint="Art. 6 & Art. 14",
        summary="External border entry check evaluates SIS alerts, ETIAS binding, MID YELLOW links, and substantive entitlement.",
        temporal_anchor="t_execution",
    ),
    "HYP_SBC_ART8_EXIT": RuleCard(
        rule_id="HYP_SBC_ART8_EXIT",
        instrument="Regulation (EU) 2016/399 / EES Reg [EXPLORATORY]",
        article_pinpoint="SBC Art. 8 / EES Art. 16",
        summary="Physical exit records immutable BorderEvent and closes open EES entry record.",
        temporal_anchor="t_execution",
    ),
    "HYP_EES_ART12_CALC": RuleCard(
        rule_id="HYP_EES_ART12_CALC",
        instrument="Regulation (EU) 2017/2226 (EES) [EXPLORATORY]",
        article_pinpoint="Art. 12",
        summary="Automated 90/180 calculator flags overstay when non-erased open EES entry exceeds 90 inclusive days.",
        temporal_anchor="t_execution",
    ),
    "HYP_EES_ART35_6_ERASURE": RuleCard(
        rule_id="HYP_EES_ART35_6_ERASURE",
        instrument="Regulation (EU) 2017/2226 (EES) [EXPLORATORY]",
        article_pinpoint="Art. 35(6)",
        summary="Acquiring residence permit or EES-exempt status triggers EES erasure queued until t_db_visible.",
        temporal_anchor="t_db_visible",
    ),
    "HYP_EES_ART35_CORRECT": RuleCard(
        rule_id="HYP_EES_ART35_CORRECT",
        instrument="Regulation (EU) 2017/2226 (EES) / Reg 2019/817 [EXPLORATORY]",
        article_pinpoint="EES Art. 35 / Reg 2019/817 Art. 32",
        summary="Database correction or MID verification updates DB views only and never alters crossing_history.",
        temporal_anchor="t_db_entry",
    ),
    "HYP_NAT_RESIDENCE_ISSUE": RuleCard(
        rule_id="HYP_NAT_RESIDENCE_ISSUE",
        instrument="National Law / Dir 2024/1233 [EXPLORATORY]",
        article_pinpoint="Permit / Renewal Issuance",
        summary="Granting residence permit confers NATIONAL_RESIDENCE stay basis at t_legal_effect.",
        temporal_anchor="t_legal_effect",
    ),
    "HYP_DOC_REVOKE": RuleCard(
        rule_id="HYP_DOC_REVOKE",
        instrument="National Law / Visa Code [EXPLORATORY]",
        article_pinpoint="Art. 34(2) ex nunc",
        summary="Revocation terminates document ex nunc at t_legal_effect and queues VIS/ETIAS sync.",
        temporal_anchor="t_legal_effect",
    ),
    "HYP_SIS_ART24_ALERT": RuleCard(
        rule_id="HYP_SIS_ART24_ALERT",
        instrument="Regulation (EU) 2018/1861 (SIS) [EXPLORATORY]",
        article_pinpoint="Art. 24 & Arts. 27-30",
        summary="Enters Art. 24 refusal alert and opens SIRENE consultation if another MS permit exists.",
        temporal_anchor="t_db_visible",
    ),
    "HYP_SIS_ART40_WITHDRAW": RuleCard(
        rule_id="HYP_SIS_ART40_WITHDRAW",
        instrument="Regulation (EU) 2018/1861 (SIS) [EXPLORATORY]",
        article_pinpoint="Art. 40",
        summary="Withdraws SIS alert upon judicial stay/annulment; central visibility lags until t_db_visible.",
        temporal_anchor="t_db_visible",
    ),
    "HYP_PROC_APPEAL_SUSPEND": RuleCard(
        rule_id="HYP_PROC_APPEAL_SUSPEND",
        instrument="Dir 2008/115 / National Admin Procedure [EXPLORATORY]",
        article_pinpoint="Art. 13(2)",
        summary="Appeal and judicial suspension take legal effect upon service (t_service).",
        temporal_anchor="t_service",
    ),
    "HYP_ETIAS_PASSPORT_BIND": RuleCard(
        rule_id="HYP_ETIAS_PASSPORT_BIND",
        instrument="Regulation (EU) 2018/1240 (ETIAS) [EXPLORATORY]",
        article_pinpoint="Art. 36",
        summary="Passport replacement supersedes old passport and invalidates passport-bound ETIAS.",
        temporal_anchor="t_legal_effect",
    ),
    "HYP_MID_BIO_MATCH": RuleCard(
        rule_id="HYP_MID_BIO_MATCH",
        instrument="Regulation (EU) 2019/817 (Interoperability) [EXPLORATORY]",
        article_pinpoint="MID Arts. 28-32",
        summary="Biographical/transliteration divergence across CIR triggers unverified MID YELLOW link.",
        temporal_anchor="t_db_visible",
    ),
    "HYP_IO_SYNC": RuleCard(
        rule_id="HYP_IO_SYNC",
        instrument="Regulation (EU) 2019/817 / EES Art. 8 [EXPLORATORY]",
        article_pinpoint="Synchronization",
        summary="Delivers pending sync messages with visible_at <= clock; never creates substantive entitlements.",
        temporal_anchor="t_db_visible",
    ),
    "HYP_STATUS_CHANGE": RuleCard(
        rule_id="HYP_STATUS_CHANGE",
        instrument="EU/National Status Rules [EXPLORATORY]",
        article_pinpoint="Status Transition",
        summary="Transitions identity categories and EES/ETIAS exemption status.",
        temporal_anchor="t_legal_effect",
    ),
}


@dataclass(frozen=True)
class SchengenAction:
    action_type: ActionType
    country: CountryCode = CountryCode.MS_A
    doc_id: Optional[str] = None
    doc_type: Optional[DocType] = None
    target_id: Optional[str] = None
    new_bio_profile: Optional[str] = None
    new_category: Optional[LegalCategory] = None
    valid_until: Optional[int] = None
    note: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_type": self.action_type.value,
            "country": self.country.value,
            "doc_id": self.doc_id,
            "doc_type": self.doc_type.value if self.doc_type else None,
            "target_id": self.target_id,
            "new_bio_profile": self.new_bio_profile,
            "new_category": self.new_category.value if self.new_category else None,
            "valid_until": self.valid_until,
            "note": self.note,
        }


# --- 6 State Planes ---


@dataclass(frozen=True)
class IdentityState:
    person_id: str
    nationalities: Tuple[str, ...]
    biographical_variants: Tuple[str, ...]
    active_bio_profile: str
    eu_citizen: bool = False
    identity_categories: Tuple[LegalCategory, ...] = (LegalCategory.TCN_SHORT_STAY,)


@dataclass(frozen=True)
class DocumentRecord:
    doc_id: str
    doc_type: DocType
    issuing_state: CountryCode
    linked_passport_id: Optional[str]
    territorial_scope: Tuple[CountryCode, ...]
    valid_from: int
    valid_until: int
    sbc_art39_notified: bool
    legal_status: DocLegalStatus
    physical_possession: bool
    bio_profile: str
    timestamps: EventTimestamps


@dataclass(frozen=True)
class DocumentState:
    documents: Tuple[DocumentRecord, ...] = ()


@dataclass(frozen=True)
class CountryEntitlement:
    country: CountryCode
    entry_right: EntryRight
    stay_basis: Tuple[StayBasis, ...]
    intra_schengen_move: bool = False
    ees_exempt: bool = False
    etias_exempt: bool = False
    non_refoulement_shield: bool = False


@dataclass(frozen=True)
class EntitlementState:
    by_country: Tuple[CountryEntitlement, ...] = ()

    def get(self, country: CountryCode) -> Optional[CountryEntitlement]:
        for c in self.by_country:
            if c.country == country:
                return c
        return None


@dataclass(frozen=True)
class BorderEvent:
    event_id: str
    kind: str  # "ENTER" or "EXIT"
    country: CountryCode
    day_tick: int
    timestamps: EventTimestamps


@dataclass(frozen=True)
class SpatialState:
    physical_country: CountryCode = CountryCode.THIRD_COUNTRY
    zone_type: ZoneType = ZoneType.OUTSIDE_SCHENGEN
    legal_fiction_non_entry: bool = False
    crossing_history: Tuple[BorderEvent, ...] = ()
    last_border_outcome: str = "NONE"


@dataclass(frozen=True)
class ApplicationRecord:
    app_id: str
    target_doc_type: DocType
    country: CountryCode
    filed_at: int
    status: str = "PENDING"  # PENDING | GRANTED | REFUSED


@dataclass(frozen=True)
class AdminDecision:
    decision_id: str
    decision_kind: str  # ALERT_BASIS | REFUSAL | REVOCATION
    country: CountryCode
    target_id: str
    active: bool = True
    suspended: bool = False
    suspended_at: Optional[int] = None


@dataclass(frozen=True)
class AppealRecord:
    appeal_id: str
    decision_id: str
    filed_at: int
    auto_suspensive: bool = False
    judicial_stay_granted: bool = False
    stay_service_time: Optional[int] = None


@dataclass(frozen=True)
class SireneConsultation:
    consult_id: str
    alert_ms: CountryCode
    permit_ms: CountryCode
    initiated_at: int
    status: str = "PENDING"


@dataclass(frozen=True)
class AdminProcState:
    pending_applications: Tuple[ApplicationRecord, ...] = ()
    active_decisions: Tuple[AdminDecision, ...] = ()
    active_appeals: Tuple[AppealRecord, ...] = ()
    sirene_consultations: Tuple[SireneConsultation, ...] = ()


@dataclass(frozen=True)
class EESFile:
    present: bool = False
    erased: bool = False
    entry_day: Optional[int] = None
    exit_day: Optional[int] = None
    overstayer_flag: bool = False
    calc_days: int = 0
    last_updated: Optional[int] = None


@dataclass(frozen=True)
class VISRecord:
    doc_id: str
    doc_type: DocType
    issuing_state: CountryCode
    status: DocLegalStatus
    visible_at: int


@dataclass(frozen=True)
class SISAlert24:
    alert_id: str
    issuing_ms: CountryCode
    decision_id: str
    active: bool
    db_entry_at: int
    db_visible_at: int
    withdrawn_at: Optional[int] = None
    withdraw_visible_at: Optional[int] = None


@dataclass(frozen=True)
class ETIASRecord:
    doc_id: str
    linked_passport_id: str
    status: DocLegalStatus
    bio_profile: str
    visible_at: int


@dataclass(frozen=True)
class CIRIdentity:
    cir_id: str
    bio_profile: str
    source_doc_id: str


@dataclass(frozen=True)
class MIDLink:
    link_id: str
    id_a: str
    id_b: str
    color: MIDLinkColor
    verified: bool


@dataclass(frozen=True)
class PendingSyncMessage:
    msg_id: str
    source_sys: str
    target_sys: str
    payload_kind: str  # EES_ERASE | SIS_WITHDRAW | VIS_STATUS | MID_CHECK
    target_id: str
    new_status: str
    visible_at: int


@dataclass(frozen=True)
class DatabaseState:
    ees_file: EESFile = EESFile()
    vis_records: Tuple[VISRecord, ...] = ()
    sis_border_alerts: Tuple[SISAlert24, ...] = ()
    etias_record: Optional[ETIASRecord] = None
    cir_identities: Tuple[CIRIdentity, ...] = ()
    mid_links: Tuple[MIDLink, ...] = ()
    sync_queue: Tuple[PendingSyncMessage, ...] = ()


@dataclass(frozen=True)
class SchengenState:
    identity: IdentityState
    documents: DocumentState
    entitlements: EntitlementState
    spatial: SpatialState
    admin_proc: AdminProcState
    databases: DatabaseState
    clock: int = 0
    epistemic_label: str = EXPLORATORY_DISCLAIMER
    rule_status: str = EXPLORATORY_RULE_STATUS

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _upsert_entitlement(
    ent_state: EntitlementState, updated: CountryEntitlement
) -> EntitlementState:
    items = [c for c in ent_state.by_country if c.country != updated.country]
    items.append(updated)
    items.sort(key=lambda c: c.country.value)
    return EntitlementState(by_country=tuple(items))


def _active_valid_passport(state: SchengenState) -> Optional[DocumentRecord]:
    for d in state.documents.documents:
        if d.doc_type == DocType.PASSPORT and d.legal_status == DocLegalStatus.VALID:
            return d
    return None


def _has_valid_residence_permit(state: SchengenState, country: Optional[CountryCode] = None) -> bool:
    for d in state.documents.documents:
        if d.doc_type == DocType.RESIDENCE_PERMIT_1030 and d.legal_status == DocLegalStatus.VALID:
            if country is None or d.issuing_state == country:
                return True
    return False


def _has_visible_active_sis_alert(state: SchengenState) -> bool:
    for a in state.databases.sis_border_alerts:
        if (
            a.active
            and a.db_visible_at <= state.clock
            and (a.withdraw_visible_at is None or state.clock < a.withdraw_visible_at)
        ):
            return True
    return False


def _has_unverified_yellow_mid(state: SchengenState) -> bool:
    for m in state.databases.mid_links:
        if m.color == MIDLinkColor.YELLOW and not m.verified:
            return True
    return False


def _etias_valid_for_active_passport(state: SchengenState) -> bool:
    pp = _active_valid_passport(state)
    etias = state.databases.etias_record
    if pp is None or etias is None:
        return False
    return (
        etias.status == DocLegalStatus.VALID
        and etias.linked_passport_id == pp.doc_id
        and etias.bio_profile == pp.bio_profile
    )


def actual_overstayer(state: SchengenState) -> bool:
    """Ground-truth substantive overstayer check (independent of EES DB view)."""
    if state.spatial.zone_type != ZoneType.INSIDE_TERRITORY:
        return False
    cur_country = state.spatial.physical_country
    ent = state.entitlements.get(cur_country)
    if ent is not None and (
        StayBasis.NATIONAL_RESIDENCE in ent.stay_basis
        or StayBasis.PENDING_RENEWAL_DOMESTIC in ent.stay_basis
    ):
        return False
    if _has_valid_residence_permit(state, cur_country):
        return False
    enters = [e for e in state.spatial.crossing_history if e.kind == "ENTER"]
    exits = [e for e in state.spatial.crossing_history if e.kind == "EXIT"]
    if len(enters) <= len(exits):
        return False
    last_entry_day = enters[-1].day_tick
    inclusive_days = state.clock - last_entry_day + 1
    return inclusive_days > 90


def ees_reports_overstayer(state: SchengenState) -> bool:
    """EES shadow database overstayer flag."""
    ees = state.databases.ees_file
    return ees.present and (not ees.erased) and ees.overstayer_flag


class SchengenOracle(
    LegalTransitionSystem[SchengenState, SchengenAction, Tuple[str, str, str], BorderEvent]
):
    """
    Independent Python forward-simulation state machine (Track 1 Exploratory).
    Implements all 14 core exploratory operations with P1, P3, and P4 checks.
    """

    def entitlements(self, state: SchengenState) -> Sequence[Tuple[str, str, str]]:
        out: List[Tuple[str, str, str]] = []
        for c in state.entitlements.by_country:
            for basis in c.stay_basis:
                out.append((c.country.value, c.entry_right.value, basis.value))
        return tuple(sorted(out))

    def historical_facts(self, state: SchengenState) -> Sequence[BorderEvent]:
        return state.spatial.crossing_history

    def is_db_correction(self, action: SchengenAction) -> bool:
        return action.action_type in (ActionType.CORRECT, ActionType.DELETE)

    def is_sync_action(self, action: SchengenAction) -> bool:
        return action.action_type == ActionType.SYNCHRONIZE

    def precondition(self, state: SchengenState, step: TransitionStep[SchengenAction]) -> Tuple[bool, str]:
        act = step.action
        ts = step.timestamps
        if not ts.validate_monotone_db_pipeline():
            return False, "Non-monotone DB pipeline: t_db_visible < t_db_entry"

        if step.provenance != ActProvenance.LAWFUL_STATUTORY_ACT:
            return False, f"Track-1 exploratory probe requires LAWFUL_STATUTORY_ACT, got {step.provenance.value}"

        at = act.action_type
        if at == ActionType.ENTER:
            if state.spatial.zone_type == ZoneType.INSIDE_TERRITORY:
                return False, "Cannot Enter while already INSIDE_TERRITORY"
            if _active_valid_passport(state) is None:
                return False, "No valid passport presented for external border entry"
            return True, "OK"

        if at == ActionType.EXIT:
            if state.spatial.zone_type != ZoneType.INSIDE_TERRITORY:
                return False, "Cannot Exit unless INSIDE_TERRITORY"
            return True, "OK"

        if at == ActionType.APPLY:
            if act.doc_type is None:
                return False, "Apply requires doc_type"
            return True, "OK"

        if at == ActionType.ISSUE:
            if act.doc_id is None or act.doc_type is None:
                return False, "Issue requires doc_id and doc_type"
            has_pending = any(
                a.target_doc_type == act.doc_type and a.country == act.country and a.status == "PENDING"
                for a in state.admin_proc.pending_applications
            )
            if not has_pending:
                return False, f"No pending application for {act.doc_type.value} in {act.country.value}"
            return True, "OK"

        if at == ActionType.REVOKE:
            if act.doc_id is None:
                return False, "Revoke requires doc_id"
            doc = next((d for d in state.documents.documents if d.doc_id == act.doc_id), None)
            if doc is None or doc.legal_status != DocLegalStatus.VALID:
                return False, f"Document {act.doc_id} not VALID for revocation"
            return True, "OK"

        if at == ActionType.ALERT:
            if act.target_id is None:
                return False, "Alert requires target_id (alert_id)"
            return True, "OK"

        if at == ActionType.WITHDRAW_ALERT:
            if act.target_id is None:
                return False, "WithdrawAlert requires target_id (alert_id)"
            alert = next((a for a in state.databases.sis_border_alerts if a.alert_id == act.target_id), None)
            if alert is None or not alert.active:
                return False, f"SIS alert {act.target_id} not active"
            dec = next((d for d in state.admin_proc.active_decisions if d.decision_id == alert.decision_id), None)
            if dec is None or not (dec.suspended or not dec.active):
                return False, "Lawful WithdrawAlert requires suspended or inactive underlying decision"
            return True, "OK"

        if at == ActionType.APPEAL:
            if act.target_id is None:
                return False, "Appeal requires target_id (decision_id)"
            dec = next((d for d in state.admin_proc.active_decisions if d.decision_id == act.target_id), None)
            if dec is None or not dec.active:
                return False, f"Decision {act.target_id} not active for appeal"
            return True, "OK"

        if at == ActionType.SUSPEND:
            if act.target_id is None:
                return False, "Suspend requires target_id (decision_id)"
            has_appeal = any(ap.decision_id == act.target_id for ap in state.admin_proc.active_appeals)
            if not has_appeal:
                return False, f"No active appeal for decision {act.target_id}"
            return True, "OK"

        if at == ActionType.CORRECT:
            return True, "OK"

        if at == ActionType.DELETE:
            if act.target_id == "EES":
                ent = state.entitlements.get(act.country)
                exempt = (ent is not None and ent.ees_exempt) or _has_valid_residence_permit(state)
                if not exempt:
                    return False, "Lawful EES Art. 35(6) Delete requires EES-exempt / residence status"
                if not state.databases.ees_file.present or state.databases.ees_file.erased:
                    return False, "No active EES file to delete"
                return True, "OK"
            return True, "OK"

        if at == ActionType.SYNCHRONIZE:
            return True, "OK"

        if at == ActionType.CHANGE_PASSPORT:
            if act.doc_id is None:
                return False, "ChangePassport requires new passport doc_id"
            if _active_valid_passport(state) is None:
                return False, "No existing passport to replace"
            return True, "OK"

        if at == ActionType.CHANGE_RESIDENCE_STATUS:
            if act.new_category is None:
                return False, "ChangeResidenceStatus requires new_category"
            return True, "OK"

        return False, f"Unsupported action type: {at}"

    def step(self, state: SchengenState, step: TransitionStep[SchengenAction]) -> TransitionResult[SchengenState]:
        pre_ok, pre_msg = self.precondition(state, step)
        if not pre_ok:
            return TransitionResult(ok=False, next_state=None, violation_reason=pre_msg)

        act = step.action
        ts = step.timestamps
        at = act.action_type
        new_clock = max(state.clock, ts.t_execution)

        if at == ActionType.ENTER:
            return TransitionResult(ok=True, next_state=self._step_enter(state, act, ts, new_clock))
        if at == ActionType.EXIT:
            return TransitionResult(ok=True, next_state=self._step_exit(state, act, ts, new_clock))
        if at == ActionType.APPLY:
            return TransitionResult(ok=True, next_state=self._step_apply(state, act, ts, new_clock))
        if at == ActionType.ISSUE:
            return TransitionResult(ok=True, next_state=self._step_issue(state, act, ts, new_clock))
        if at == ActionType.REVOKE:
            return TransitionResult(ok=True, next_state=self._step_revoke(state, act, ts, new_clock))
        if at == ActionType.ALERT:
            return TransitionResult(ok=True, next_state=self._step_alert(state, act, ts, new_clock))
        if at == ActionType.WITHDRAW_ALERT:
            return TransitionResult(ok=True, next_state=self._step_withdraw_alert(state, act, ts, new_clock))
        if at == ActionType.APPEAL:
            return TransitionResult(ok=True, next_state=self._step_appeal(state, act, ts, new_clock))
        if at == ActionType.SUSPEND:
            return TransitionResult(ok=True, next_state=self._step_suspend(state, act, ts, new_clock))
        if at == ActionType.CORRECT:
            return TransitionResult(ok=True, next_state=self._step_correct(state, act, ts, new_clock))
        if at == ActionType.DELETE:
            return TransitionResult(ok=True, next_state=self._step_delete(state, act, ts, new_clock))
        if at == ActionType.SYNCHRONIZE:
            return TransitionResult(ok=True, next_state=self._step_synchronize(state, ts, new_clock))
        if at == ActionType.CHANGE_PASSPORT:
            return TransitionResult(ok=True, next_state=self._step_change_passport(state, act, ts, new_clock))
        if at == ActionType.CHANGE_RESIDENCE_STATUS:
            return TransitionResult(ok=True, next_state=self._step_change_residence_status(state, act, ts, new_clock))

        return TransitionResult(ok=False, next_state=None, violation_reason=f"Unhandled action {at}")

    def _step_enter(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        tmp_state = replace(state, clock=new_clock)
        ent = tmp_state.entitlements.get(act.country)
        has_sis_hit = _has_visible_active_sis_alert(tmp_state)
        has_yellow_mid = _has_unverified_yellow_mid(tmp_state)
        etias_ok = (ent is not None and ent.etias_exempt) or _etias_valid_for_active_passport(tmp_state)
        substantive_ok = ent is not None and ent.entry_right == EntryRight.PERMITTED

        if has_sis_hit:
            refusal = AdminDecision(
                decision_id=f"REF_SIS_{new_clock}",
                decision_kind="REFUSAL",
                country=act.country,
                target_id=act.country.value,
                active=True,
            )
            new_admin = replace(
                state.admin_proc,
                active_decisions=state.admin_proc.active_decisions + (refusal,),
            )
            new_spatial = replace(
                state.spatial,
                last_border_outcome="REFUSED_SIS_ART24",
            )
            return replace(tmp_state, admin_proc=new_admin, spatial=new_spatial)

        if (not etias_ok) or has_yellow_mid or (not substantive_ok):
            outcome = "LOCKED_ETIAS_AND_MID_YELLOW" if (not etias_ok and has_yellow_mid) else "REFUSED_BORDER_CHECK"
            refusal = AdminDecision(
                decision_id=f"REF_BORDER_{new_clock}",
                decision_kind="REFUSAL",
                country=act.country,
                target_id=act.country.value,
                active=True,
            )
            new_admin = replace(
                state.admin_proc,
                active_decisions=state.admin_proc.active_decisions + (refusal,),
            )
            new_spatial = replace(state.spatial, last_border_outcome=outcome)
            return replace(tmp_state, admin_proc=new_admin, spatial=new_spatial)

        ev = BorderEvent(
            event_id=f"EV_ENTER_{len(state.spatial.crossing_history)}",
            kind="ENTER",
            country=act.country,
            day_tick=ts.t_execution,
            timestamps=ts,
        )
        new_spatial = replace(
            state.spatial,
            physical_country=act.country,
            zone_type=ZoneType.INSIDE_TERRITORY,
            crossing_history=state.spatial.crossing_history + (ev,),
            last_border_outcome="ADMITTED",
        )
        new_db = state.databases
        if ent is not None and not ent.ees_exempt:
            new_ees = EESFile(
                present=True,
                erased=False,
                entry_day=ts.t_execution,
                exit_day=None,
                overstayer_flag=False,
                calc_days=1,
                last_updated=ts.t_db_entry,
            )
            new_db = replace(new_db, ees_file=new_ees)

        return replace(tmp_state, spatial=new_spatial, databases=new_db)

    def _step_exit(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        ev = BorderEvent(
            event_id=f"EV_EXIT_{len(state.spatial.crossing_history)}",
            kind="EXIT",
            country=state.spatial.physical_country,
            day_tick=ts.t_execution,
            timestamps=ts,
        )
        new_spatial = replace(
            state.spatial,
            physical_country=CountryCode.THIRD_COUNTRY,
            zone_type=ZoneType.OUTSIDE_SCHENGEN,
            crossing_history=state.spatial.crossing_history + (ev,),
            last_border_outcome="EXITED",
        )
        ees = state.databases.ees_file
        if ees.present and not ees.erased and ees.entry_day is not None:
            days = ts.t_execution - ees.entry_day + 1
            ees = replace(
                ees,
                exit_day=ts.t_execution,
                calc_days=days,
                overstayer_flag=ees.overstayer_flag or (days > 90),
                last_updated=ts.t_db_entry,
            )
        new_db = replace(state.databases, ees_file=ees)
        return replace(state, clock=new_clock, spatial=new_spatial, databases=new_db)

    def _step_apply(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.doc_type is not None
        app = ApplicationRecord(
            app_id=act.target_id or f"APP_{len(state.admin_proc.pending_applications)}",
            target_doc_type=act.doc_type,
            country=act.country,
            filed_at=ts.t_decision,
            status="PENDING",
        )
        new_admin = replace(
            state.admin_proc,
            pending_applications=state.admin_proc.pending_applications + (app,),
        )
        return replace(state, clock=new_clock, admin_proc=new_admin)

    def _step_issue(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.doc_id is not None and act.doc_type is not None
        updated_apps: List[ApplicationRecord] = []
        marked = False
        for app in state.admin_proc.pending_applications:
            if not marked and app.target_doc_type == act.doc_type and app.country == act.country and app.status == "PENDING":
                updated_apps.append(replace(app, status="GRANTED"))
                marked = True
            else:
                updated_apps.append(app)

        new_doc = DocumentRecord(
            doc_id=act.doc_id,
            doc_type=act.doc_type,
            issuing_state=act.country,
            linked_passport_id=act.target_id,
            territorial_scope=(act.country,),
            valid_from=ts.t_legal_effect,
            valid_until=act.valid_until or (ts.t_legal_effect + 365),
            sbc_art39_notified=True,
            legal_status=DocLegalStatus.VALID,
            physical_possession=True,
            bio_profile=state.identity.active_bio_profile,
            timestamps=ts,
        )
        new_docs = DocumentState(documents=state.documents.documents + (new_doc,))

        new_ent = state.entitlements
        new_db = state.databases
        if act.doc_type == DocType.RESIDENCE_PERMIT_1030:
            cur_ent = new_ent.get(act.country) or CountryEntitlement(
                country=act.country,
                entry_right=EntryRight.PERMITTED,
                stay_basis=(StayBasis.NONE,),
            )
            bases = tuple(sorted(set(cur_ent.stay_basis) - {StayBasis.NONE} | {StayBasis.NATIONAL_RESIDENCE}, key=lambda b: b.value))
            new_ent = _upsert_entitlement(
                new_ent,
                replace(
                    cur_ent,
                    entry_right=EntryRight.PERMITTED,
                    stay_basis=bases,
                    intra_schengen_move=True,
                    ees_exempt=True,
                    etias_exempt=True,
                ),
            )
            vis = VISRecord(
                doc_id=act.doc_id,
                doc_type=act.doc_type,
                issuing_state=act.country,
                status=DocLegalStatus.VALID,
                visible_at=ts.t_db_visible,
            )
            sync_msgs = state.databases.sync_queue
            if state.databases.ees_file.present and not state.databases.ees_file.erased:
                sync_msgs = sync_msgs + (
                    PendingSyncMessage(
                        msg_id=f"SYNC_EES_ERASE_{act.doc_id}",
                        source_sys="IMMIGRATION",
                        target_sys="EES",
                        payload_kind="EES_ERASE",
                        target_id="EES",
                        new_status="ERASED",
                        visible_at=ts.t_db_visible,
                    ),
                )
            new_db = replace(
                new_db,
                vis_records=new_db.vis_records + (vis,),
                sync_queue=sync_msgs,
            )
        elif act.doc_type == DocType.ETIAS_AUTH:
            pp = _active_valid_passport(state)
            etias_rec = ETIASRecord(
                doc_id=act.doc_id,
                linked_passport_id=act.target_id or (pp.doc_id if pp else ""),
                status=DocLegalStatus.VALID,
                bio_profile=state.identity.active_bio_profile,
                visible_at=ts.t_db_visible,
            )
            new_db = replace(new_db, etias_record=etias_rec)

        return replace(
            state,
            clock=new_clock,
            documents=new_docs,
            entitlements=new_ent,
            admin_proc=replace(state.admin_proc, pending_applications=tuple(updated_apps)),
            databases=new_db,
        )

    def _step_revoke(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.doc_id is not None
        new_docs: List[DocumentRecord] = []
        revoked_doc: Optional[DocumentRecord] = None
        for d in state.documents.documents:
            if d.doc_id == act.doc_id:
                revoked_doc = replace(d, legal_status=DocLegalStatus.REVOKED_EX_NUNC, timestamps=ts)
                new_docs.append(revoked_doc)
            else:
                new_docs.append(d)

        new_ent = state.entitlements
        if revoked_doc and revoked_doc.doc_type == DocType.RESIDENCE_PERMIT_1030:
            cur = new_ent.get(revoked_doc.issuing_state)
            if cur is not None:
                bases = tuple(b for b in cur.stay_basis if b != StayBasis.NATIONAL_RESIDENCE) or (StayBasis.NONE,)
                new_ent = _upsert_entitlement(
                    new_ent,
                    replace(cur, stay_basis=bases, ees_exempt=False, etias_exempt=False),
                )

        sync_msg = PendingSyncMessage(
            msg_id=f"SYNC_REVOKE_{act.doc_id}_{ts.t_db_entry}",
            source_sys="IMMIGRATION",
            target_sys="VIS",
            payload_kind="VIS_STATUS",
            target_id=act.doc_id,
            new_status=DocLegalStatus.REVOKED_EX_NUNC.value,
            visible_at=ts.t_db_visible,
        )
        new_db = replace(state.databases, sync_queue=state.databases.sync_queue + (sync_msg,))
        return replace(
            state,
            clock=new_clock,
            documents=DocumentState(documents=tuple(new_docs)),
            entitlements=new_ent,
            databases=new_db,
        )

    def _step_alert(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.target_id is not None
        dec_id = f"DEC_{act.target_id}"
        dec = AdminDecision(
            decision_id=dec_id,
            decision_kind="ALERT_BASIS",
            country=act.country,
            target_id=act.target_id,
            active=True,
        )
        alert = SISAlert24(
            alert_id=act.target_id,
            issuing_ms=act.country,
            decision_id=dec_id,
            active=True,
            db_entry_at=ts.t_db_entry,
            db_visible_at=ts.t_db_visible,
        )
        sirene = list(state.admin_proc.sirene_consultations)
        for d in state.documents.documents:
            if d.doc_type == DocType.RESIDENCE_PERMIT_1030 and d.legal_status == DocLegalStatus.VALID and d.issuing_state != act.country:
                sirene.append(
                    SireneConsultation(
                        consult_id=f"SIRENE_{act.target_id}_{d.issuing_state.value}",
                        alert_ms=act.country,
                        permit_ms=d.issuing_state,
                        initiated_at=ts.t_db_entry,
                        status="PENDING",
                    )
                )
        new_admin = replace(
            state.admin_proc,
            active_decisions=state.admin_proc.active_decisions + (dec,),
            sirene_consultations=tuple(sirene),
        )
        new_db = replace(
            state.databases,
            sis_border_alerts=state.databases.sis_border_alerts + (alert,),
        )
        return replace(state, clock=new_clock, admin_proc=new_admin, databases=new_db)

    def _step_withdraw_alert(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.target_id is not None
        new_alerts: List[SISAlert24] = []
        for a in state.databases.sis_border_alerts:
            if a.alert_id == act.target_id:
                new_alerts.append(
                    replace(
                        a,
                        withdrawn_at=ts.t_db_entry,
                        withdraw_visible_at=ts.t_db_visible,
                    )
                )
            else:
                new_alerts.append(a)
        sync_msg = PendingSyncMessage(
            msg_id=f"SYNC_WITHDRAW_{act.target_id}_{ts.t_db_entry}",
            source_sys="N_SIS",
            target_sys="SIS_CENTRAL",
            payload_kind="SIS_WITHDRAW",
            target_id=act.target_id,
            new_status="INACTIVE",
            visible_at=ts.t_db_visible,
        )
        new_db = replace(
            state.databases,
            sis_border_alerts=tuple(new_alerts),
            sync_queue=state.databases.sync_queue + (sync_msg,),
        )
        return replace(state, clock=new_clock, databases=new_db)

    def _step_appeal(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.target_id is not None
        ap = AppealRecord(
            appeal_id=f"APP_{act.target_id}_{len(state.admin_proc.active_appeals)}",
            decision_id=act.target_id,
            filed_at=ts.t_decision,
            auto_suspensive=False,
        )
        new_admin = replace(
            state.admin_proc,
            active_appeals=state.admin_proc.active_appeals + (ap,),
        )
        return replace(state, clock=new_clock, admin_proc=new_admin)

    def _step_suspend(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.target_id is not None
        new_decs = tuple(
            replace(d, suspended=True, suspended_at=ts.t_service) if d.decision_id == act.target_id else d
            for d in state.admin_proc.active_decisions
        )
        new_apps = tuple(
            replace(ap, judicial_stay_granted=True, stay_service_time=ts.t_service)
            if ap.decision_id == act.target_id
            else ap
            for ap in state.admin_proc.active_appeals
        )
        new_admin = replace(state.admin_proc, active_decisions=new_decs, active_appeals=new_apps)
        return replace(state, clock=new_clock, admin_proc=new_admin)

    def _step_correct(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        new_db = state.databases
        if act.target_id == "MID":
            new_links = tuple(
                replace(m, color=MIDLinkColor.GREEN, verified=True) for m in new_db.mid_links
            )
            new_db = replace(new_db, mid_links=new_links)
        elif act.target_id == "EES":
            ees = replace(new_db.ees_file, overstayer_flag=False, last_updated=ts.t_db_entry)
            new_db = replace(new_db, ees_file=ees)
        return replace(state, clock=new_clock, databases=new_db)

    def _step_delete(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        new_db = state.databases
        if act.target_id == "EES":
            ees = replace(new_db.ees_file, erased=True, overstayer_flag=False, last_updated=ts.t_db_entry)
            new_db = replace(new_db, ees_file=ees)
        return replace(state, clock=new_clock, databases=new_db)

    def _step_synchronize(
        self, state: SchengenState, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        db = state.databases
        remaining: List[PendingSyncMessage] = []
        ees = db.ees_file
        vis_list = list(db.vis_records)
        sis_list = list(db.sis_border_alerts)
        mid_list = list(db.mid_links)

        for msg in db.sync_queue:
            if msg.visible_at <= new_clock:
                if msg.payload_kind == "EES_ERASE":
                    ees = replace(ees, erased=True, overstayer_flag=False, last_updated=new_clock)
                elif msg.payload_kind == "SIS_WITHDRAW":
                    sis_list = [
                        replace(a, active=False) if a.alert_id == msg.target_id else a
                        for a in sis_list
                    ]
                elif msg.payload_kind == "VIS_STATUS":
                    new_st = DocLegalStatus(msg.new_status)
                    vis_list = [
                        replace(v, status=new_st, visible_at=new_clock) if v.doc_id == msg.target_id else v
                        for v in vis_list
                    ]
                elif msg.payload_kind == "MID_CHECK":
                    active_bio = state.identity.active_bio_profile
                    pp = _active_valid_passport(state)
                    pp_id = pp.doc_id if pp else "PP_NEW"
                    for cir in db.cir_identities:
                        if cir.bio_profile != active_bio:
                            link_id = f"MID_{pp_id}_{cir.cir_id}"
                            if not any(m.link_id == link_id for m in mid_list):
                                mid_list.append(
                                    MIDLink(
                                        link_id=link_id,
                                        id_a=pp_id,
                                        id_b=cir.cir_id,
                                        color=MIDLinkColor.YELLOW,
                                        verified=False,
                                    )
                                )
            else:
                remaining.append(msg)

        # Automated EES 90/180 calculator runs on non-erased open EES entries
        if ees.present and (not ees.erased) and ees.entry_day is not None and ees.exit_day is None:
            calc_days = new_clock - ees.entry_day + 1
            overstay = ees.overstayer_flag or (calc_days > 90)
            ees = replace(ees, calc_days=calc_days, overstayer_flag=overstay, last_updated=new_clock)

        new_db = replace(
            db,
            ees_file=ees,
            vis_records=tuple(vis_list),
            sis_border_alerts=tuple(sis_list),
            mid_links=tuple(mid_list),
            sync_queue=tuple(remaining),
        )
        return replace(state, clock=new_clock, databases=new_db)

    def _step_change_passport(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.doc_id is not None
        new_bio = act.new_bio_profile or state.identity.active_bio_profile
        old_pp = _active_valid_passport(state)
        old_pp_id = old_pp.doc_id if old_pp else ""

        new_docs: List[DocumentRecord] = []
        for d in state.documents.documents:
            if d.doc_type == DocType.PASSPORT and d.legal_status == DocLegalStatus.VALID:
                new_docs.append(replace(d, legal_status=DocLegalStatus.SUPERSEDED, timestamps=ts))
            elif d.doc_type == DocType.ETIAS_AUTH and d.linked_passport_id == old_pp_id:
                new_docs.append(replace(d, legal_status=DocLegalStatus.REVOKED_EX_NUNC, timestamps=ts))
            else:
                new_docs.append(d)

        new_pp = DocumentRecord(
            doc_id=act.doc_id,
            doc_type=DocType.PASSPORT,
            issuing_state=CountryCode.THIRD_COUNTRY,
            linked_passport_id=None,
            territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
            valid_from=ts.t_legal_effect,
            valid_until=act.valid_until or (ts.t_legal_effect + 3650),
            sbc_art39_notified=False,
            legal_status=DocLegalStatus.VALID,
            physical_possession=True,
            bio_profile=new_bio,
            timestamps=ts,
        )
        new_docs.append(new_pp)

        variants = tuple(sorted(set(state.identity.biographical_variants) | {new_bio}))
        new_identity = replace(
            state.identity,
            biographical_variants=variants,
            active_bio_profile=new_bio,
        )

        etias = state.databases.etias_record
        if etias is not None and etias.linked_passport_id == old_pp_id:
            etias = replace(etias, status=DocLegalStatus.REVOKED_EX_NUNC, visible_at=ts.t_db_visible)

        mid_msg = PendingSyncMessage(
            msg_id=f"SYNC_MID_{act.doc_id}_{ts.t_db_entry}",
            source_sys="BORDER_PORTAL",
            target_sys="CIR_MID",
            payload_kind="MID_CHECK",
            target_id=act.doc_id,
            new_status=new_bio,
            visible_at=ts.t_db_visible,
        )
        new_db = replace(
            state.databases,
            etias_record=etias,
            sync_queue=state.databases.sync_queue + (mid_msg,),
        )
        return replace(
            state,
            clock=new_clock,
            identity=new_identity,
            documents=DocumentState(documents=tuple(new_docs)),
            databases=new_db,
        )

    def _step_change_residence_status(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.new_category is not None
        cats = tuple(sorted({act.new_category}, key=lambda c: c.value))
        new_identity = replace(state.identity, identity_categories=cats)
        cur_ent = state.entitlements.get(act.country) or CountryEntitlement(
            country=act.country,
            entry_right=EntryRight.PERMITTED,
            stay_basis=(StayBasis.NONE,),
        )
        if act.new_category in (LegalCategory.TCN_RESIDENT, LegalCategory.EU_LTR):
            bases = tuple(sorted(set(cur_ent.stay_basis) - {StayBasis.NONE} | {StayBasis.NATIONAL_RESIDENCE}, key=lambda b: b.value))
            updated_ent = replace(cur_ent, entry_right=EntryRight.PERMITTED, stay_basis=bases, ees_exempt=True, etias_exempt=True)
        else:
            updated_ent = replace(cur_ent, ees_exempt=False)

        return replace(
            state,
            clock=new_clock,
            identity=new_identity,
            entitlements=_upsert_entitlement(state.entitlements, updated_ent),
        )
