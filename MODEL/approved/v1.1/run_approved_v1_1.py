"""
Track 2 Approved Model v1.1 Runner & Differential Verification Harness (`run_approved_v1_1.py`).

Executes all 6 Round-5-verified PI-authorized v1.1 bounded Z3 probes (Probes 1–6),
replays every minimized witness trace (plus Probe 4 pair matrix and Probe 6 14+20+4
differential cells) in `SchengenOracle` to verify 100% differential agreement and
P1/P3/P4 invariants, asserts:
  - 6/6 primary SAT
  - 6/6 differential Oracle agreement (including Probe 5 McCarthy/unaccompanied/Art. 27
    controls and Probe 6 14/14 regime x border + 20/20 ETIAS/Visa + 4/4 precision cells)
  - 0 UNKNOWN
and writes:
  - MODEL/approved/v1.1/approved_v1_1_manifest.json

GOVERNANCE NOTICE:
    APPROVED_MODEL_v1.1 — PI-AUTHORIZED CORE KERNEL + PROBES 1–6 (ROUND-5 VERIFIED).
    MODEL/approved/v1.0/ remains frozen untouched.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

import z3

V1_1_DIR = Path(__file__).resolve().parent
if str(V1_1_DIR) not in sys.path:
    sys.path.insert(0, str(V1_1_DIR))

from approved_probes_v1_1 import ProbeRunResult, run_approved_probes_v1_1
from core_kernel import (
    APPROVED_DISCLAIMER,
    APPROVED_RULE_STATUS,
    ClassificationTrack,
    ProbeManifestEntry,
    SearchManifestBuilder,
)
from schengen_oracle import (
    APPROVED_RULES,
    CountryCode,
    MIDLinkColor,
    SchengenOracle,
    actual_overstayer,
    ees_reports_overstayer,
    has_valid_res_permit,
    judicial_suspension_active,
)

DEFAULT_MANIFEST_PATH = str(V1_1_DIR / "approved_v1_1_manifest.json")


def _verify_probe_against_oracle(
    oracle: SchengenOracle, probe: ProbeRunResult
) -> Dict[str, Any]:
    """Replay Z3 witness in SchengenOracle and assert 100% differential agreement."""
    ok_a, states_a, report_a = oracle.replay_trace(probe.initial_state, probe.witness_steps)
    final_a = states_a[-1]

    if probe.probe_id == "PROBE_1_EES_ART35_6_DAY91_OVERSTAY":
        oracle_outcome = {
            "ees_reports_overstayer": ees_reports_overstayer(final_a),
            "actual_overstayer": actual_overstayer(final_a),
        }
        agreed = (
            ok_a
            and report_a["p1_precondition_soundness"]
            and report_a["p3_history_immutability"]
            and report_a["p4_sync_non_creation"]
            and oracle_outcome == probe.z3_expected_outcome
        )
        return {
            "agreed": agreed,
            "replay_ok": ok_a,
            "invariants": {k: v for k, v in report_a.items() if k != "steps"},
            "z3_expected": probe.z3_expected_outcome,
            "oracle_actual": oracle_outcome,
            "final_ees_calc_days": final_a.databases.ees_file.calc_days,
            "final_crossing_history_len": len(final_a.spatial.crossing_history),
        }

    if probe.probe_id == "PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL":
        susp_active = judicial_suspension_active(final_a)
        ms_a_valid = has_valid_res_permit(final_a, CountryCode.MS_A)
        oracle_outcome = {
            "last_border_outcome": final_a.spatial.last_border_outcome,
            "judicial_suspension_active": susp_active,
            "ms_a_permit_valid": ms_a_valid,
        }
        agreed = (
            ok_a
            and report_a["p1_precondition_soundness"]
            and report_a["p3_history_immutability"]
            and report_a["p4_sync_non_creation"]
            and oracle_outcome == probe.z3_expected_outcome
        )
        return {
            "agreed": agreed,
            "replay_ok": ok_a,
            "invariants": {k: v for k, v in report_a.items() if k != "steps"},
            "z3_expected": probe.z3_expected_outcome,
            "oracle_actual": oracle_outcome,
            "sirene_consultations": len(final_a.admin_proc.sirene_consultations),
        }

    if probe.probe_id == "PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT":
        ent_a = final_a.entitlements.get(CountryCode.MS_A)
        has_yellow = any(
            m.color == MIDLinkColor.YELLOW and not m.verified
            for m in final_a.databases.mid_links
        )
        oracle_outcome = {
            "last_border_outcome": final_a.spatial.last_border_outcome,
            "substantive_entry_right": ent_a.entry_right.value if ent_a else "NONE",
            "has_unverified_yellow_mid": has_yellow,
        }
        agreed = (
            ok_a
            and report_a["p1_precondition_soundness"]
            and report_a["p3_history_immutability"]
            and report_a["p4_sync_non_creation"]
            and oracle_outcome == probe.z3_expected_outcome
        )
        return {
            "agreed": agreed,
            "replay_ok": ok_a,
            "invariants": {k: v for k, v in report_a.items() if k != "steps"},
            "z3_expected": probe.z3_expected_outcome,
            "oracle_actual": oracle_outcome,
        }

    if probe.probe_id == "PROBE_4_LEAN_P5_NON_COMMUTATIVITY":
        assert probe.branch_b_steps is not None
        ok_b, states_b, report_b = oracle.replay_trace(probe.initial_state, probe.branch_b_steps)
        final_b = states_b[-1]
        equal = final_a == final_b
        oracle_outcome = {
            "non_commutative_both_ok": ok_a and ok_b,
            "states_equal": equal,
        }
        pairs_ok = all(
            pv.get("non_commutative_confirmed", False)
            for pv in (probe.additional_pair_verifications or [])
        )
        agreed = (
            ok_a
            and ok_b
            and pairs_ok
            and report_a["p1_precondition_soundness"]
            and report_a["p3_history_immutability"]
            and report_a["p4_sync_non_creation"]
            and report_b["p1_precondition_soundness"]
            and report_b["p3_history_immutability"]
            and report_b["p4_sync_non_creation"]
            and oracle_outcome == probe.z3_expected_outcome
        )
        return {
            "agreed": agreed,
            "replay_ok": ok_a and ok_b,
            "invariants_branch_ab": {k: v for k, v in report_a.items() if k != "steps"},
            "invariants_branch_ba": {k: v for k, v in report_b.items() if k != "steps"},
            "z3_expected": probe.z3_expected_outcome,
            "oracle_actual": oracle_outcome,
            "branch_ab_vis_status": [v.status.value for v in final_a.databases.vis_records],
            "branch_ab_sync_queue_len": len(final_a.databases.sync_queue),
            "branch_ba_vis_status": [v.status.value for v in final_b.databases.vis_records],
            "branch_ba_sync_queue_len": len(final_b.databases.sync_queue),
            "additional_pair_verifications": probe.additional_pair_verifications or [],
        }

    if probe.probe_id == "PROBE_5_CARRIER_PREBOARD_RYANAIR_DENIAL":
        ent_a = final_a.entitlements.get(CountryCode.MS_A)
        refusal_decisions = sum(
            1 for d in final_a.admin_proc.active_decisions if d.decision_kind == "REFUSAL"
        )
        oracle_outcome = {
            "last_border_outcome": final_a.spatial.last_border_outcome,
            "substantive_entry_right": ent_a.entry_right.value if ent_a else "NONE",
            "sbc_art14_refusal_decisions": refusal_decisions,
            "ees_refusal_recorded": final_a.databases.ees_file.present,
        }
        required_controls = {
            "static_eu_sponsor_mccarthy_c434_09_no_dir2004_38_right",
            "routine_sis_alert_without_art27_threat_preserves_dir2004_38_right",
            "mccarthy_static_sponsor_non_art39_card_cannot_clear_even_gate_relaxed",
            "unaccompanied_non_art39_card_cannot_clear_even_gate_relaxed",
        }
        passed_controls = {c["query_name"] for c in probe.control_queries if c.get("passed")}
        controls_verified = required_controls.issubset(passed_controls) and all(
            c.get("passed", False) for c in probe.control_queries
        )
        agreed = (
            ok_a
            and controls_verified
            and report_a["p1_precondition_soundness"]
            and report_a["p3_history_immutability"]
            and report_a["p4_sync_non_creation"]
            and oracle_outcome == probe.z3_expected_outcome
        )
        return {
            "agreed": agreed,
            "replay_ok": ok_a,
            "controls_verified": controls_verified,
            "invariants": {k: v for k, v in report_a.items() if k != "steps"},
            "z3_expected": probe.z3_expected_outcome,
            "oracle_actual": oracle_outcome,
            "final_crossing_history_len": len(final_a.spatial.crossing_history),
            "api_pnr_submissions_len": len(final_a.databases.api_pnr_submissions),
        }

    if probe.probe_id == "PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY":
        assert probe.branch_b_steps is not None and probe.branch_b_initial_state is not None
        ok_b, states_b, report_b = oracle.replay_trace(
            probe.branch_b_initial_state, probe.branch_b_steps
        )
        final_b = states_b[-1]
        admitted_outcomes = ("ADMITTED", "ADMITTED_TRANSIT_SBC_ART6_5_A")
        a_allowed = ok_a and (final_a.spatial.last_border_outcome in admitted_outcomes)
        b_allowed = ok_b and (final_b.spatial.last_border_outcome in admitted_outcomes)
        matrix_cells = probe.additional_pair_verifications or []
        all_14_agreed = len(matrix_cells) == 14 and all(
            cell.get("agreed", False) for cell in matrix_cells
        )
        etias_cells = probe.minimized_witness.get("etias_visa_alignment_cells", [])
        all_etias_agreed = len(etias_cells) == 20 and all(
            cell.get("agreed", False) for cell in etias_cells
        )
        precision_cells = probe.minimized_witness.get("precision_differential_cells", [])
        all_precision_agreed = len(precision_cells) == 4 and all(
            cell.get("agreed", False) for cell in precision_cells
        )
        oracle_outcome = {
            "regime_a_reentry_allowed": a_allowed,
            "regime_b_reentry_allowed": b_allowed,
            "all_14_matrix_cells_agreed": all_14_agreed,
            "all_etias_visa_cells_agreed": all_etias_agreed,
            "all_precision_cells_agreed": all_precision_agreed,
        }
        agreed = (
            ok_a
            and ok_b
            and report_a["p1_precondition_soundness"]
            and report_a["p3_history_immutability"]
            and report_a["p4_sync_non_creation"]
            and report_b["p1_precondition_soundness"]
            and report_b["p3_history_immutability"]
            and report_b["p4_sync_non_creation"]
            and oracle_outcome == probe.z3_expected_outcome
        )
        return {
            "agreed": agreed,
            "replay_ok": ok_a and ok_b,
            "invariants_regime_a": {k: v for k, v in report_a.items() if k != "steps"},
            "invariants_regime_b": {k: v for k, v in report_b.items() if k != "steps"},
            "z3_expected": probe.z3_expected_outcome,
            "oracle_actual": oracle_outcome,
            "regime_a_outcome": final_a.spatial.last_border_outcome,
            "regime_b_outcome": final_b.spatial.last_border_outcome,
            "regime_matrix_14_cells": matrix_cells,
            "etias_visa_alignment_cells": etias_cells,
            "precision_differential_cells": precision_cells,
        }

    raise ValueError(f"Unknown probe_id: {probe.probe_id!r}")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Track 2 Approved Model v1.1 Runner (Probes 1–6)"
    )
    parser.add_argument(
        "--manifest",
        "--manifest-path",
        dest="manifest_path",
        default=DEFAULT_MANIFEST_PATH,
        help="Path to write approved_v1_1_manifest.json",
    )
    args = parser.parse_args(argv)

    oracle = SchengenOracle()
    probes = run_approved_probes_v1_1()

    builder = SearchManifestBuilder(
        run_id="approved-v1.1-001",
        track="TRACK_2_APPROVED_MODEL_v1.1",
        solver_name="Z3",
        solver_version=z3.get_version_string(),
    )

    oracle_reports: Dict[str, Dict[str, Any]] = {}
    all_ok = len(probes) == 6

    for p in probes:
        rep = _verify_probe_against_oracle(oracle, p)
        oracle_reports[p.probe_id] = rep
        controls_ok = all(c["passed"] for c in p.control_queries)
        if not (
            p.primary_query_result == "SAT"
            and p.unknown_count == 0
            and rep["agreed"]
            and controls_ok
        ):
            all_ok = False

        invoked_cards = [APPROVED_RULES[rid].to_dict() for rid in p.invoked_rule_ids]
        sig = SearchManifestBuilder.compute_cluster_signature(
            p.engines, p.invoked_rule_ids, p.action_skeleton, p.violated_property
        )
        entry = ProbeManifestEntry(
            probe_id=p.probe_id,
            title=p.title,
            engines=p.engines,
            classification_track=ClassificationTrack.TRACK1_LAWFUL_SYSTEMIC_ANOMALY.value,
            rule_status=APPROVED_RULE_STATUS,
            epistemic_label=APPROVED_DISCLAIMER,
            invoked_approved_rules=invoked_cards,
            raw_variable_domains=p.raw_variable_domains,
            exact_encoded_constraints=p.exact_encoded_constraints,
            pruning_symmetry_blocking_clauses=p.pruning_symmetry_blocking_clauses,
            timeout_cap_ms=p.timeout_cap_ms,
            searched_combinations=p.searched_combinations,
            sat_count=p.sat_count,
            unsat_count=p.unsat_count,
            unknown_count=p.unknown_count,
            primary_sat=p.primary_sat,
            control_sat=p.control_sat,
            optimize_passes=p.optimize_passes,
            total_solver_calls=p.total_solver_calls,
            unexplored_space_disclosure=p.unexplored_space_disclosure,
            solver_runtime_ms=p.solver_runtime_ms,
            primary_query_result=p.primary_query_result,
            control_queries=p.control_queries,
            minimized_witness=p.minimized_witness,
            differential_oracle_verification=rep,
            cluster_signature=sig,
            research_questions_for_legal_team=p.research_questions_for_legal_team,
        )
        builder.add_entry(entry)

    os.makedirs(os.path.dirname(os.path.abspath(args.manifest_path)), exist_ok=True)
    manifest = builder.write_json(args.manifest_path)

    agg = manifest["aggregate_counts"]
    assert agg["probe_count"] == 6, f"Expected 6 probes, got {agg['probe_count']}"
    assert agg["primary_sat"] == 6, f"Expected 6 primary_sat, got {agg['primary_sat']}"
    assert agg["total_unknown"] == 0, f"Expected 0 total_unknown, got {agg['total_unknown']}"
    assert (
        agg["all_differential_oracle_checks_passed"] is True
    ), "Differential Oracle checks did not all pass"

    print(f"=== {APPROVED_DISCLAIMER} ({APPROVED_RULE_STATUS}) ===")
    print(f"Manifest written: {args.manifest_path}")
    print(f"Aggregate counts: {agg}")
    for p in probes:
        rep = oracle_reports[p.probe_id]
        print(
            f"  - {p.probe_id}: Z3={p.primary_query_result}, "
            f"controls={sum(1 for c in p.control_queries if c['passed'])}/{len(p.control_queries)}, "
            f"oracle_agreed={rep['agreed']}, unknown={p.unknown_count}, runtime_ms={p.solver_runtime_ms}"
        )

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
