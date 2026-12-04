"""
Dynamic Multi-Step Stateful 50-Jurisdiction Z3 Bounded Model Checker (Track 1 Exploratory).

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    Rule Status: HYPOTHETICAL_PENDING_REVIEW.
    Compliant with GOVERNANCE/PROJECT_CHARTER.md v2.1.0 §7 (DEC-028).
"""

from .dynamic_bmc_engine import (
    ACTION_NAMES,
    CATEGORY_NAMES,
    STATE_FIELD_NAMES,
    TRAVELER_CLASS_NAMES,
    VISA_TYPE_NAMES,
    EventStep,
    StateSnapshot,
    replay_trace_python,
    run_incremental_bmc,
)

__all__ = [
    "ACTION_NAMES",
    "CATEGORY_NAMES",
    "STATE_FIELD_NAMES",
    "TRAVELER_CLASS_NAMES",
    "VISA_TYPE_NAMES",
    "EventStep",
    "StateSnapshot",
    "replay_trace_python",
    "run_incremental_bmc",
]
