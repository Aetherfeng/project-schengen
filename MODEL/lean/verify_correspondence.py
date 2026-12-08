"""Compare Lean with the frozen Python oracle and live Z3 probes."""

import argparse
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "approved" / "v1.1"))

from approved_probes_v1_1 import (  # noqa: E402
    _base_ts,
    _build_reachable_probe4_sync_delete_state,
    run_probe_1,
    run_probe_4,
)
from core_kernel import ActProvenance, TransitionStep  # noqa: E402
from schengen_oracle import (  # noqa: E402
    ActionType,
    CountryCode,
    LegalCategory,
    SchengenAction,
    SchengenOracle,
    StayBasis,
    _has_valid_residence_permit,
    actual_overstayer,
    ees_reports_overstayer,
)


def oracle_projection(state):
    history = state.spatial.crossing_history
    ees = state.databases.ees_file
    entitlement = state.entitlements.get(CountryCode.MS_A)
    erasures = [msg for msg in state.databases.sync_queue if msg.payload_kind == "EES_ERASE"]
    assert len(history) <= 1 and len(erasures) <= 1
    return {
        "clock": state.clock,
        "history_entry": history[0].day_tick if history else None,
        "pending": any(app.status == "PENDING" for app in state.admin_proc.pending_applications),
        "national_residence": entitlement is not None and StayBasis.NATIONAL_RESIDENCE in entitlement.stay_basis,
        "permit_valid": _has_valid_residence_permit(state, CountryCode.MS_A),
        "resident_category": LegalCategory.TCN_RESIDENT in state.identity.identity_categories,
        "ees_entry": ees.entry_day,
        "ees_erased": ees.erased,
        "ees_last_updated": ees.last_updated,
        "ees_calc_days": ees.calc_days,
        "erase_visible": erasures[0].visible_at if erasures else None,
        "ees_reports_overstayer": ees_reports_overstayer(state),
        "actual_overstayer": actual_overstayer(state),
    }


def lean_arg(step):
    assert step.provenance == ActProvenance.LAWFUL_STATUTORY_ACT
    assert step.action.country == CountryCode.MS_A
    ts = step.timestamps
    assert ts.t_application is None and ts.t_pre_boarding_check is None and ts.t_cutover is None
    ticks = (ts.t_legal_effect, ts.t_decision, ts.t_service, ts.t_db_entry, ts.t_db_visible, ts.t_execution)
    return ":".join((step.action.action_type.name, *(str(tick) for tick in ticks)))


def compare(lake, label, oracle, initial_state, steps):
    ok, states, report = oracle.replay_trace(initial_state, steps)
    assert ok, (label, report)
    python_states = [oracle_projection(state) for state in states]
    lean = subprocess.run(
        [lake, "env", "lean", "--run", "Replay.lean", *map(lean_arg, steps)],
        cwd=HERE, text=True, capture_output=True, check=False,
    )
    if lean.returncode != 0:
        raise RuntimeError(lean.stdout + lean.stderr)
    lean_states = json.loads(lean.stdout)
    assert lean_states == python_states, (label, lean_states, python_states)
    return lean_states


def pair_events(first, second):
    return [
        TransitionStep(
            step_index=index,
            action=SchengenAction(action_type, country=CountryCode.MS_A, target_id=target),
            actor="EES_AUTHORITY",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(10),
            invoked_rules=("EU-EES-02",),
        )
        for index, (action_type, target) in enumerate((first, second))
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lake", default="lake", help="Path to Lake, with Lean 4.19.0")
    lake = parser.parse_args().lake
    subprocess.run([lake, "build"], cwd=HERE, check=True)
    oracle = SchengenOracle()

    probe = run_probe_1()
    assert probe.primary_query_result == "SAT" and probe.unknown_count == 0
    witness = compare(lake, "Probe 1 SAT", oracle, probe.initial_state, probe.witness_steps)
    assert {key: witness[-1][key] for key in probe.z3_expected_outcome} == probe.z3_expected_outcome

    names = {query["query_name"]: query["actual"] for query in probe.control_queries}
    assert names["instant_art35_6_erasure_before_eval"] == "UNSAT"
    visible = probe.minimized_witness["t_erase_db_visible"]
    control_steps = [*probe.witness_steps[:-1], replace(probe.witness_steps[-1], timestamps=_base_ts(visible))]
    control = compare(lake, "Probe 1 erasure control", oracle, probe.initial_state, control_steps)
    assert control[-1]["ees_erased"] and not control[-1]["ees_reports_overstayer"]

    pair = "(Synchronize, Delete)"
    probe4 = run_probe_4()
    assert probe4.unknown_count == 0
    scan = next(row for row in probe4.minimized_witness["pair_matrix_scan"] if row["pair"] == pair)
    expected = next(row for row in probe4.additional_pair_verifications if row["pair"] == pair)
    assert scan["result"] == "SAT" and expected["both_ok"] and expected["non_commutative_confirmed"]

    # Recreate the original two-step setup using the frozen probe's initial inputs.
    status = TransitionStep(
        step_index=1,
        action=SchengenAction(ActionType.CHANGE_RESIDENCE_STATUS, country=CountryCode.MS_A,
                              new_category=LegalCategory.TCN_RESIDENT),
        actor="STATUTORY_STATUS",
        provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
        timestamps=_base_ts(5),
        invoked_rules=("EU-EES-01",),
    )
    setup = [replace(probe.witness_steps[0], timestamps=_base_ts(0)), status]
    ok, setup_states, _ = oracle.replay_trace(probe.initial_state, setup)
    assert ok and oracle_projection(setup_states[-1]) == oracle_projection(
        _build_reachable_probe4_sync_delete_state(oracle)
    )
    sync, delete = (ActionType.SYNCHRONIZE, None), (ActionType.DELETE, "EES")
    ab_steps = [*setup, *(replace(step, step_index=index) for index, step in enumerate(pair_events(sync, delete), 2))]
    ba_steps = [*setup, *(replace(step, step_index=index) for index, step in enumerate(pair_events(delete, sync), 2))]
    ab = compare(lake, "Probe 4 Sync then Delete", oracle, probe.initial_state, ab_steps)
    ba = compare(lake, "Probe 4 Delete then Sync", oracle, probe.initial_state, ba_steps)
    assert ab[-1]["ees_calc_days"] == expected["branch_ab_ees_calc_days"]
    assert ba[-1]["ees_calc_days"] == expected["branch_ba_ees_calc_days"]
    assert ab[-1] != ba[-1]
    print(json.dumps({
        "z3_probe_1": "SAT", "z3_erasure_control": "UNSAT",
        "probe_1_witness": probe.minimized_witness,
        "probe_1_final_flags": probe.z3_expected_outcome,
        "z3_sync_delete": "SAT", "sync_delete_ees_days": [ab[-1]["ees_calc_days"], ba[-1]["ees_calc_days"]],
        "projected_states_checked": sum(map(len, (witness, control, ab, ba))),
    }, indent=2))


if __name__ == "__main__":
    main()
