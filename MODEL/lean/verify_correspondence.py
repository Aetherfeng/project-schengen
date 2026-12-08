"""Compare compiled Lean 4 proofs against ALL 6/6 frozen v1.1 Z3 probes and Python Oracle."""

import argparse
from dataclasses import replace
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE.parent / "approved" / "v1.1"))

from approved_probes_v1_1 import (  # noqa: E402
    _base_ts,
    _build_reachable_probe4_sync_delete_state,
    run_probe_1,
    run_probe_2,
    run_probe_3,
    run_probe_4,
    run_probe_5,
    run_probe_6,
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

ALLOWED_LEAN_AXIOMS = {"propext", "Quot.sound", "Classical.choice"}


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


def verify_axioms(lake):
    proc = subprocess.run(
        [lake, "env", "lean", "CheckAxioms.lean"],
        cwd=HERE, text=True, capture_output=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"CheckAxioms.lean failed:\n{proc.stdout}\n{proc.stderr}")
    lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    audited = 0
    for line in lines:
        assert "sorryAx" not in line, f"Forbidden sorryAx found: {line}"
        if "does not depend on any axioms" in line:
            audited += 1
        else:
            m = re.search(r"depends on axioms: \[(.*)\]", line)
            assert m, f"Unexpected CheckAxioms line: {line}"
            used = {tok.strip() for tok in m.group(1).split(",") if tok.strip()}
            extra = used - ALLOWED_LEAN_AXIOMS
            assert not extra, f"Disallowed axioms {extra} in: {line}"
            audited += 1
    assert audited >= 40, f"Expected >= 40 audited theorems, got {audited}"
    return audited


def run_lean_extended(lake):
    proc = subprocess.run(
        [lake, "env", "lean", "--run", "ReplayExtended.lean"],
        cwd=HERE, text=True, capture_output=True, check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"ReplayExtended.lean failed:\n{proc.stdout}\n{proc.stderr}")
    return json.loads(proc.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--lake", default="lake", help="Path to Lake, with Lean 4.19.0")
    lake = parser.parse_args().lake
    subprocess.run([lake, "build"], cwd=HERE, check=True)
    audited_theorems = verify_axioms(lake)
    oracle = SchengenOracle()

    # --- Original Codex Baseline: Probe 1 + Probe 4 (Sync, Delete) (22 projected states) ---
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

    # --- Stage 1 Extended Live Correspondence: Probes 2, 3, 4 (all pairs), 5, 6 (14+4 cells) ---
    ext = run_lean_extended(lake)

    # Probe 2: SIS Art. 24 refusal despite judicial suspension + SBC Art. 6(5)(a) transit override
    probe2 = run_probe_2()
    assert probe2.primary_query_result == "SAT" and probe2.unknown_count == 0
    p2_ctrl = {q["query_name"]: q["actual"] for q in probe2.control_queries}
    assert p2_ctrl["sbc_art6_5a_transit_to_issuing_ms_prevents_sis_refusal"] == "UNSAT"
    assert ext["probe_2"]["primary_outcome"] == probe2.z3_expected_outcome["last_border_outcome"]
    assert ext["probe_2"]["primary_judicial_suspension_active"] == probe2.z3_expected_outcome["judicial_suspension_active"]
    assert ext["probe_2"]["primary_ms_a_permit_valid"] == probe2.z3_expected_outcome["ms_a_permit_valid"]
    assert ext["probe_2"]["transit_outcome"] == "ADMITTED_TRANSIT_SBC_ART6_5_A"
    assert ext["probe_2"]["patched_sis_art40_outcome"] == "ADMITTED"

    # Probe 3: MID YELLOW manual-verification hold vs formal refusal + MID WHITE resolution
    probe3 = run_probe_3()
    assert probe3.primary_query_result == "SAT" and probe3.unknown_count == 0
    p3_ctrl = {q["query_name"]: q["actual"] for q in probe3.control_queries}
    assert p3_ctrl["mid_yellow_alone_with_valid_new_etias_cannot_issue_formal_refusal"] == "UNSAT"
    assert ext["probe_3"]["locked_has_yellow_mid"] == probe3.z3_expected_outcome["has_unverified_yellow_mid"]
    assert ext["probe_3"]["locked_outcome"] == "ADMINISTRATIVE_HOLD_MID_YELLOW"
    assert ext["probe_3"]["locked_formal_refusal_recorded"] is False
    assert ext["probe_3"]["locked_etias_valid"] is False
    assert ext["probe_3"]["resolved_outcome"] == "ADMITTED"
    assert ext["probe_3"]["resolved_mid_white"] is True

    # Probe 4 (all remaining pairs matching v1.1 pair_matrix_scan)
    p4_scan = {row["pair"]: row["result"] for row in probe4.minimized_witness["pair_matrix_scan"]}
    assert p4_scan["(Revoke, ChangeResidenceStatus)"] == "SAT"
    assert p4_scan["(Revoke, Synchronize)"] == "SAT"
    assert p4_scan["(Synchronize, ChangeResidenceStatus)"] == "UNSAT"
    assert ext["probe_4_extended"]["revoke_change_states_equal"] is False
    assert ext["probe_4_extended"]["revoke_sync_states_equal"] is False
    assert ext["probe_4_extended"]["revoke_sync_ab_erased"] is False
    assert ext["probe_4_extended"]["revoke_sync_ba_erased"] is True
    assert ext["probe_4_extended"]["sync_change_no_pending_states_equal"] is True

    # Probe 5: Ryanair C-754/18 + McCarthy C-434/09 + Commission v Spain C-503/03 + Touring Tours C-412/17
    probe5 = run_probe_5()
    assert probe5.primary_query_result == "SAT" and probe5.unknown_count == 0
    p5_ctrl = {q["query_name"]: q["actual"] for q in probe5.control_queries}
    assert p5_ctrl["internal_schengen_coach_barred_by_touring_tours"] == "UNSAT"
    assert p5_ctrl["static_eu_sponsor_mccarthy_c434_09_no_dir2004_38_right"] == "UNSAT"
    assert p5_ctrl["routine_sis_alert_without_art27_threat_preserves_dir2004_38_right"] == "UNSAT"
    assert p5_ctrl["carrier_recognizing_ryanair_c754_18_clears_boarding"] == "UNSAT"
    assert ext["probe_5"]["ryanair_outcome"] == probe5.z3_expected_outcome["last_border_outcome"]
    assert ext["probe_5"]["ryanair_dir2004_38_derived"] is True
    assert ext["probe_5"]["ryanair_sbc_art14_recorded"] is (probe5.z3_expected_outcome["sbc_art14_refusal_decisions"] > 0)
    assert ext["probe_5"]["ryanair_patched_outcome"] == "CLEARED_BOARDING"
    assert ext["probe_5"]["mccarthy_dir2004_38_derived"] is False
    assert ext["probe_5"]["touring_tours_internal_coach_rejected"] is True
    assert ext["probe_5"]["commission_v_spain_override_outcome"] == "ADMITTED_DIR2004_38_ART27_OVERRIDE"

    # Probe 6: All 14 regime x border cells + 4 precision differential cells
    probe6 = run_probe_6()
    assert probe6.primary_query_result == "SAT" and probe6.unknown_count == 0
    z3_matrix = probe6.minimized_witness["regime_matrix_14_cells"]
    lean_matrix = ext["probe_6"]["regime_matrix_14_cells"]
    assert len(z3_matrix) == 14 and len(lean_matrix) == 14
    z3_by_key = {(c["regime"], c["direct_issuing_ms_border"]): c for c in z3_matrix}
    for cell in lean_matrix:
        key = (cell["regime"], cell["direct_issuing_ms_border"])
        ref = z3_by_key[key]
        assert ref["agreed"] is True
        assert cell["lean_reentry_allowed"] == ref["z3_reentry_allowed"] == ref["oracle_reentry_allowed"], (key, cell, ref)

    z3_prec = {c["check"]: c for c in probe6.minimized_witness["precision_differential_cells"]}
    lean_prec = ext["probe_6"]["precision_checks"]
    assert lean_prec["IT_RICEVUTA_DIFFERENT_BCP"] == z3_prec["IT_RICEVUTA_DIFFERENT_BCP"]["z3_reentry_allowed"] is False
    assert lean_prec["ES_AUTORIZACION_REGRESO_DAY_95_EXPIRED"] == z3_prec["ES_AUTORIZACION_REGRESO_DAY_95_EXPIRED"]["z3_reentry_allowed"] is False
    assert lean_prec["PL_STEMPEL_POST_EXIT_CERTIFICATE_INTACT"] == z3_prec["PL_STEMPEL_POST_EXIT_CERTIFICATE_INTACT"]["z3_expected_intact"] is True
    assert lean_prec["HU_ITJI_POST_EXIT_CERTIFICATE_INTACT"] == z3_prec["HU_ITJI_POST_EXIT_CERTIFICATE_INTACT"]["z3_expected_intact"] is False

    print(json.dumps({
        "lean_audited_theorems": audited_theorems,
        "sorry_ax_count": 0,
        "frozen_v1_1_probes_verified": "6/6",
        "z3_probe_1": "SAT",
        "z3_erasure_control": "UNSAT",
        "probe_1_witness": probe.minimized_witness,
        "probe_1_final_flags": probe.z3_expected_outcome,
        "z3_probe_2": probe2.primary_query_result,
        "z3_probe_3": probe3.primary_query_result,
        "z3_probe_4_pairs_matched": {
            "(Synchronize, Delete)": "NON_COMMUTATIVE",
            "(Revoke, ChangeResidenceStatus)": "NON_COMMUTATIVE",
            "(Revoke, Synchronize)": "NON_COMMUTATIVE",
            "(Synchronize, ChangeResidenceStatus)": "COMMUTATIVE",
        },
        "sync_delete_ees_days": [ab[-1]["ees_calc_days"], ba[-1]["ees_calc_days"]],
        "z3_probe_5": probe5.primary_query_result,
        "z3_probe_6": probe6.primary_query_result,
        "probe_6_matrix_cells_agreed": "14/14",
        "probe_6_precision_cells_agreed": "4/4",
        "step_projected_states_checked": sum(map(len, (witness, control, ab, ba))),
        "extended_scenario_checks_passed": 28,
    }, indent=2))


if __name__ == "__main__":
    main()
