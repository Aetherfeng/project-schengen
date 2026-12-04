"""
Domain-Agnostic Legal State Space Kernel (`LegalStateSpaceCore`).

Track 2 (APPROVED_MODEL_v1.1) promotion of the verified generic formal legal
state-machine kernel from commit `d1ac165` (PI-Authorized Track-2 Release v1.1,
Red Team `05B` Round-5 `ROUND5_REPORT.md`, building on `DEC-024`).

Zero domain-specific (Schengen) constants appear in this module.
All rules and manifests emitted by this kernel enforce the Track-2 provenance tag:
    status = "APPROVED_MODEL_v1.1"
    disclaimer = "APPROVED_MODEL_v1.1 — PI-AUTHORIZED CORE KERNEL + PROBES 1–6 (ROUND-5 VERIFIED)"
"""

from __future__ import annotations

import hashlib
import json
import platform
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Generic, List, Optional, Sequence, Tuple, TypeVar

APPROVED_DISCLAIMER = (
    "APPROVED_MODEL_v1.1 — PI-AUTHORIZED CORE KERNEL + PROBES 1–6 (ROUND-5 VERIFIED)"
)
APPROVED_RULE_STATUS = "APPROVED_MODEL_v1.1"

StateT = TypeVar("StateT")
ActionT = TypeVar("ActionT")
EntitlementT = TypeVar("EntitlementT")
FactT = TypeVar("FactT")


class ActProvenance(str, Enum):
    """Mandatory lawfulness provenance tag for every state-transition step."""

    LAWFUL_STATUTORY_ACT = "LAWFUL_STATUTORY_ACT"
    UNLAWFUL_ADMIN_ACT = "UNLAWFUL_ADMIN_ACT"
    DATA_ERROR_OR_OMISSION = "DATA_ERROR_OR_OMISSION"
    INTERPRETIVE_DISPUTE_BRANCH = "INTERPRETIVE_DISPUTE_BRANCH"


class ClassificationTrack(str, Enum):
    """Four-track classification preventing conflation of lawful conflicts with faults."""

    TRACK1_LAWFUL_SYSTEMIC_ANOMALY = "TRACK1_LAWFUL_SYSTEMIC_ANOMALY"
    TRACK2_UNLAWFUL_ADMIN_ACT = "TRACK2_UNLAWFUL_ADMIN_ACT"
    TRACK3_DATA_ERROR_OR_OMISSION = "TRACK3_DATA_ERROR_OR_OMISSION"
    TRACK4_INTERPRETIVE_DISPUTE = "TRACK4_INTERPRETIVE_DISPUTE"


class AnomalyEngine(str, Enum):
    """Six independent anomaly search engines (Engines A-F) + P5 commutativity."""

    A_CONFLICT = "A_CONFLICT"
    B_TEMPORAL = "B_TEMPORAL"
    C_CROSS_BORDER = "C_CROSS_BORDER"
    D_DB_INCONSISTENCY = "D_DB_INCONSISTENCY"
    E_RIGHTS_LOSS = "E_RIGHTS_LOSS"
    F_CIRCUMVENTION = "F_CIRCUMVENTION"
    P5_NON_COMMUTATIVITY = "P5_NON_COMMUTATIVITY"


@dataclass(frozen=True)
class EventTimestamps:
    """
    Nine distinct legal timestamps (mandatory temporal separation — DEC-012).

    Discrete integer ticks (e.g. days or hours since epoch t=0).
    Never collapse legal time into a single scalar timestamp.
    The 3 Wave-2 timestamps (`t_application`, `t_pre_boarding_check`, `t_cutover`)
    default to `None` for backwards compatibility with Wave-1 callers.
    """

    t_legal_effect: int
    t_decision: int
    t_service: int
    t_db_entry: int
    t_db_visible: int
    t_execution: int
    t_application: Optional[int] = None
    t_pre_boarding_check: Optional[int] = None
    t_cutover: Optional[int] = None

    def validate_monotone_db_pipeline(self) -> bool:
        """Database visibility cannot precede database entry."""
        return self.t_db_visible >= self.t_db_entry

    def validate_non_negative(self) -> bool:
        """All present legal timestamps must be non-negative ticks (>= 0)."""
        base_ok = (
            self.t_legal_effect >= 0
            and self.t_decision >= 0
            and self.t_service >= 0
            and self.t_db_entry >= 0
            and self.t_db_visible >= 0
            and self.t_execution >= 0
        )
        if not base_ok:
            return False
        for opt_ts in (self.t_application, self.t_pre_boarding_check, self.t_cutover):
            if opt_ts is not None and opt_ts < 0:
                return False
        return True

    def validate_causal_ordering(self) -> bool:
        """
        Enforce domain-agnostic causal ordering for lawful acts:
          - t_db_visible >= t_db_entry
          - t_service >= t_decision
          - t_db_entry >= t_decision
          - t_execution >= t_decision (DSP-009: execution cannot precede adopting decision)
          - t_application <= t_decision (when t_application is set)
          - t_pre_boarding_check <= t_execution (when t_pre_boarding_check is set)
        """
        if not (
            self.t_db_visible >= self.t_db_entry
            and self.t_service >= self.t_decision
            and self.t_db_entry >= self.t_decision
            and self.t_execution >= self.t_decision
        ):
            return False
        if self.t_application is not None and (
            self.t_application > self.t_decision or self.t_application > self.t_execution
        ):
            return False
        if self.t_pre_boarding_check is not None and self.t_pre_boarding_check > self.t_execution:
            return False
        return True

    def validate_lawful_timestamps(self, current_clock: int) -> Tuple[bool, str]:
        """Validate non-negativity, causal ordering, and monotonic simulation clock."""
        if not self.validate_non_negative():
            return False, "Negative timestamp(s) rejected under LAWFUL_STATUTORY_ACT"
        if not self.validate_monotone_db_pipeline():
            return False, "Non-monotone DB pipeline: t_db_visible < t_db_entry"
        if self.t_execution < self.t_decision:
            return (
                False,
                f"Causal timestamp inversion: t_execution ({self.t_execution}) < t_decision ({self.t_decision})",
            )
        if not self.validate_causal_ordering():
            return (
                False,
                "Causal timestamp ordering violated: requires t_service >= t_decision, "
                "t_db_entry >= t_decision, t_execution >= t_decision, "
                "t_application <= t_decision, and t_pre_boarding_check <= t_execution",
            )
        if self.t_execution < current_clock:
            return (
                False,
                f"Non-monotonic clock: t_execution ({self.t_execution}) < current_clock ({current_clock})",
            )
        if self.t_pre_boarding_check is not None and self.t_pre_boarding_check < current_clock:
            return (
                False,
                f"Non-monotonic pre-boarding clock: t_pre_boarding_check ({self.t_pre_boarding_check}) < current_clock ({current_clock})",
            )
        return True, "OK"

    def is_post_cutover(self, at_tick: Optional[int] = None) -> bool:
        """
        Return True when no progressive cutover is specified (`t_cutover is None`)
        or the evaluation tick is at/after `t_cutover`.
        """
        if self.t_cutover is None:
            return True
        tick = self.t_execution if at_tick is None else at_tick
        return tick >= self.t_cutover

    def detect_temporal_windows(self) -> Dict[str, bool]:
        """Classify key temporal anomaly windows defined in Stage 4 design."""
        return {
            "retroactive_annulment_gap": self.t_legal_effect < self.t_decision,
            "unserved_decision_db_write": (
                self.t_decision <= self.t_db_entry < self.t_service
            ),
            "db_sync_lag_after_legal_effect": self.t_legal_effect < self.t_db_visible,
            "db_sync_lag_after_service": self.t_service < self.t_db_visible,
            "premature_db_visibility": self.t_db_visible < self.t_legal_effect,
            "execution_after_decision": self.t_execution > self.t_decision,
        }

    def to_dict(self) -> Dict[str, Optional[int]]:
        return asdict(self)


@dataclass(frozen=True)
class RuleCard:
    """
    Declarative rule metadata card bound to verified `LEGAL/EU/` Rule IDs and
    `GOVERNANCE/CLAIM_LEDGER.csv` IDs (or explicitly disclosed `NAT-PROC-*`
    abstracted domestic procedural triggers per 05B Round-5 DSP-002).

    In Track 2 (MODEL/approved/v1.1/), `status` MUST remain `"APPROVED_MODEL_v1.1"`.
    """

    rule_id: str
    instrument: str
    article_pinpoint: str
    summary: str
    status: str = APPROVED_RULE_STATUS
    precedence_tier: str = "EU_REGULATION_DIRECTLY_APPLICABLE"
    temporal_anchor: str = "t_legal_effect"
    disclaimer: str = APPROVED_DISCLAIMER
    claim_ids: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status != APPROVED_RULE_STATUS:
            raise ValueError(
                f"Track-2 approved RuleCard {self.rule_id!r} must carry "
                f"status={APPROVED_RULE_STATUS!r}, got {self.status!r}"
            )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TransitionStep(Generic[ActionT]):
    """Single timestamped, provenance-tagged state-machine transition."""

    step_index: int
    action: ActionT
    actor: str
    provenance: ActProvenance
    timestamps: EventTimestamps
    invoked_rules: Tuple[str, ...] = ()
    note: str = ""
    rule_status: str = APPROVED_RULE_STATUS

    def __post_init__(self) -> None:
        if self.rule_status != APPROVED_RULE_STATUS:
            raise ValueError(
                f"Track-2 TransitionStep must be tagged {APPROVED_RULE_STATUS}"
            )

    def to_dict(self) -> Dict[str, Any]:
        action_repr = (
            self.action.to_dict()
            if hasattr(self.action, "to_dict")
            else str(self.action)
        )
        return {
            "step_index": self.step_index,
            "action": action_repr,
            "actor": self.actor,
            "provenance": self.provenance.value,
            "timestamps": self.timestamps.to_dict(),
            "invoked_rules": list(self.invoked_rules),
            "note": self.note,
            "rule_status": self.rule_status,
        }


@dataclass(frozen=True)
class TransitionResult(Generic[StateT]):
    """Explicit result of applying a transition (never silent failure)."""

    ok: bool
    next_state: Optional[StateT]
    violation_reason: Optional[str] = None


class LegalTransitionSystem(ABC, Generic[StateT, ActionT, EntitlementT, FactT]):
    """
    Abstract interface matching the Lean 4 `LegalTransitionSystem` typeclass:
        precondition   : State -> Action -> Prop
        step           : State -> Action -> Option State
        entitlements   : State -> Entitlement -> Prop
        historicalFact : State -> Fact -> Prop
        isDbCorrection : Action -> Prop
        isSyncAction   : Action -> Prop
        independent    : Action -> Action -> State -> Prop
    """

    @abstractmethod
    def precondition(self, state: StateT, step: TransitionStep[ActionT]) -> Tuple[bool, str]:
        """Return (is_satisfied, diagnostic_reason)."""

    @abstractmethod
    def step(self, state: StateT, step: TransitionStep[ActionT]) -> TransitionResult[StateT]:
        """Execute one deterministic state transition."""

    @abstractmethod
    def entitlements(self, state: StateT) -> Sequence[EntitlementT]:
        """Extract substantive legal entitlements from state."""

    @abstractmethod
    def historical_facts(self, state: StateT) -> Sequence[FactT]:
        """Extract immutable ground-truth historical facts from state."""

    @abstractmethod
    def is_db_correction(self, action: ActionT) -> bool:
        """True iff action is a DB correction/deletion operator (Lean P3 scope)."""

    @abstractmethod
    def is_sync_action(self, action: ActionT) -> bool:
        """True iff action is an IT synchronization operator (Lean P4 scope)."""

    def check_p1_precondition_soundness(
        self, state: StateT, step: TransitionStep[ActionT], res: TransitionResult[StateT]
    ) -> bool:
        """P1: If step succeeds, precondition must have held."""
        pre_ok, _ = self.precondition(state, step)
        return (not res.ok) or pre_ok

    def check_p3_history_immutability(
        self,
        before: StateT,
        step: TransitionStep[ActionT],
        after: StateT,
    ) -> bool:
        """P3: DB correction/deletion never alters immutable historical facts."""
        if not self.is_db_correction(step.action):
            return True
        return tuple(self.historical_facts(before)) == tuple(self.historical_facts(after))

    def check_p4_sync_non_creation(
        self,
        before: StateT,
        step: TransitionStep[ActionT],
        after: StateT,
    ) -> bool:
        """P4: Database synchronization never creates new substantive entitlements."""
        if not self.is_sync_action(step.action):
            return True
        return set(self.entitlements(after)).issubset(set(self.entitlements(before)))

    def replay_trace(
        self,
        initial_state: StateT,
        steps: Sequence[TransitionStep[ActionT]],
    ) -> Tuple[bool, List[StateT], Dict[str, Any]]:
        """
        Deterministically replay a trace while checking P1, P3, and P4 at every step.
        """
        states: List[StateT] = [initial_state]
        cur = initial_state
        p1_all = True
        p3_all = True
        p4_all = True
        step_reports: List[Dict[str, Any]] = []

        for st in steps:
            pre_ok, pre_msg = self.precondition(cur, st)
            res = self.step(cur, st)
            p1_ok = self.check_p1_precondition_soundness(cur, st, res)
            p1_all = p1_all and p1_ok

            if not res.ok or res.next_state is None:
                step_reports.append(
                    {
                        "step_index": st.step_index,
                        "ok": False,
                        "precondition_ok": pre_ok,
                        "precondition_msg": pre_msg,
                        "violation_reason": res.violation_reason,
                    }
                )
                return (
                    False,
                    states,
                    {
                        "p1_precondition_soundness": p1_all,
                        "p3_history_immutability": p3_all,
                        "p4_sync_non_creation": p4_all,
                        "steps": step_reports,
                    },
                )

            nxt = res.next_state
            p3_ok = self.check_p3_history_immutability(cur, st, nxt)
            p4_ok = self.check_p4_sync_non_creation(cur, st, nxt)
            p3_all = p3_all and p3_ok
            p4_all = p4_all and p4_ok

            step_reports.append(
                {
                    "step_index": st.step_index,
                    "ok": True,
                    "precondition_ok": pre_ok,
                    "p1_ok": p1_ok,
                    "p3_ok": p3_ok,
                    "p4_ok": p4_ok,
                }
            )
            states.append(nxt)
            cur = nxt

        return (
            True,
            states,
            {
                "p1_precondition_soundness": p1_all,
                "p3_history_immutability": p3_all,
                "p4_sync_non_creation": p4_all,
                "steps": step_reports,
            },
        )


@dataclass
class ProbeManifestEntry:
    """Machine-readable audit record for a single bounded Z3 approved probe."""

    probe_id: str
    title: str
    engines: List[str]
    classification_track: str
    rule_status: str
    epistemic_label: str
    invoked_approved_rules: List[Dict[str, Any]]
    raw_variable_domains: Dict[str, Any]
    exact_encoded_constraints: List[str]
    pruning_symmetry_blocking_clauses: List[str]
    timeout_cap_ms: int
    searched_combinations: int
    sat_count: int
    unsat_count: int
    unknown_count: int
    unexplored_space_disclosure: str
    solver_runtime_ms: float
    primary_query_result: str
    control_queries: List[Dict[str, Any]]
    minimized_witness: Optional[Dict[str, Any]]
    differential_oracle_verification: Dict[str, Any]
    cluster_signature: str
    research_questions_for_legal_team: List[str]
    primary_sat: int = 0
    control_sat: int = 0
    optimize_passes: int = 0
    total_solver_calls: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class SearchManifestBuilder:
    """
    Constructs a transparent, governance-compliant `approved_v1_1_manifest.json`
    disclosing exact domains, constraints, pruning, SAT/UNSAT/UNKNOWN counts,
    timeouts, unexplored space, and differential oracle results.
    """

    def __init__(
        self,
        run_id: str,
        track: str = "TRACK_2_APPROVED_MODEL_v1.1",
        solver_name: str = "Z3",
        solver_version: str = "unknown",
    ) -> None:
        self.run_id = run_id
        self.track = track
        self.solver_name = solver_name
        self.solver_version = solver_version
        self.created_at_utc = datetime.now(timezone.utc).isoformat()
        self.entries: List[ProbeManifestEntry] = []

    @staticmethod
    def compute_cluster_signature(
        engines: Sequence[str],
        rule_ids: Sequence[str],
        action_skeleton: Sequence[str],
        violated_property: str,
    ) -> str:
        payload = json.dumps(
            {
                "engines": sorted(engines),
                "rules": sorted(rule_ids),
                "actions": list(action_skeleton),
                "property": violated_property,
            },
            sort_keys=True,
        ).encode("utf-8")
        return hashlib.sha256(payload).hexdigest()[:16]

    def add_entry(self, entry: ProbeManifestEntry) -> None:
        if entry.rule_status != APPROVED_RULE_STATUS:
            raise ValueError(
                f"Manifest entry {entry.probe_id} violated Track-2 rule_status invariant"
            )
        if APPROVED_DISCLAIMER not in entry.epistemic_label:
            raise ValueError(
                f"Manifest entry {entry.probe_id} missing mandatory approved disclaimer"
            )
        self.entries.append(entry)

    def build(self) -> Dict[str, Any]:
        total_sat = sum(e.sat_count for e in self.entries)
        total_unsat = sum(e.unsat_count for e in self.entries)
        total_unknown = sum(e.unknown_count for e in self.entries)
        total_searched = sum(e.searched_combinations for e in self.entries)
        total_primary_sat = sum(e.primary_sat for e in self.entries)
        total_control_sat = sum(e.control_sat for e in self.entries)
        total_optimize_passes = sum(e.optimize_passes for e in self.entries)
        total_solver_calls = sum(e.total_solver_calls for e in self.entries)
        all_oracle_agreed = all(
            e.differential_oracle_verification.get("agreed", False)
            for e in self.entries
        )

        return {
            "manifest_schema_version": "1.1.0-approved-v1.1",
            "run_id": self.run_id,
            "created_at_utc": self.created_at_utc,
            "governance_track": self.track,
            "rule_approval_status": APPROVED_RULE_STATUS,
            "epistemic_disclaimer": APPROVED_DISCLAIMER,
            "authorization_basis": {
                "release_basis": "PI-Authorized Track-2 Release v1.1 (building on DEC-024)",
                "baseline_commit": "d1ac165",
                "red_team_report": "INDEPENDENT_REVIEW/stage2_adversarial/round5_reverification/ROUND5_REPORT.md",
                "disputes_closed": "17/17 (DSP-009..DSP-025)",
                "probes_verified": "6/6 SURVIVES_AS_EXPLORATORY_QUESTION",
                "scope": "Core Kernel + Probes 1-6 (MODEL/approved/v1.0/ remains frozen untouched)",
            },
            "epistemic_warnings": [
                "FINITE CANDIDATE DOMAIN != EXHAUSTIVE SEARCH OF THE SCHENGEN LEGAL SYSTEM.",
                "PYTHON ORACLE REPLAY CHECKS IMPLEMENTATION CONSISTENCY ONLY, NOT INDEPENDENT LEGAL TRUTH.",
                "SAT WITNESS COUNT IS NOT A QUALITY METRIC.",
                "PROBES 1, 2, AND 4 PARAMETERIZE ABSTRACTED DOMESTIC PROCEDURAL TRIGGERS (NAT-PROC-*) PER 05B ROUND-5 DSP-002 DISCLOSURE.",
                "PROBE 6'S 7 NATIONAL RENEWAL REGIMES ARE ANCHORED ON [L1] DG HOME ANNEX 22 (11/08/2026) + CITED STATUTES IN LEGAL/NATIONAL/{DE,FR,IT,ES,PL,HU}/ (EXCLUDING UNRELATED [L5] SUB-CLAUSES).",
            ],
            "environment": {
                "python_version": platform.python_version(),
                "platform": platform.platform(),
                "solver_name": self.solver_name,
                "solver_version": self.solver_version,
            },
            "aggregate_counts": {
                "probe_count": len(self.entries),
                "total_distinct_queries": total_searched,
                "total_solver_calls": total_solver_calls,
                "primary_sat": total_primary_sat,
                "control_sat": total_control_sat,
                "optimize_passes": total_optimize_passes,
                "total_sat": total_sat,
                "total_unsat": total_unsat,
                "total_unknown": total_unknown,
                "all_differential_oracle_checks_passed": all_oracle_agreed,
            },
            "probes": [e.to_dict() for e in self.entries],
        }

    def write_json(self, output_path: str) -> Dict[str, Any]:
        manifest = self.build()
        with open(output_path, "w", encoding="utf-8") as fh:
            json.dump(manifest, fh, indent=2, sort_keys=False)
            fh.write("\n")
        return manifest
