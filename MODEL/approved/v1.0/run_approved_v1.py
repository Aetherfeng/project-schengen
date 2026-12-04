"""
Track 2 Approved Model v1.0 Runner & Differential Verification Harness (`run_approved_v1.py`).

Executes ONLY the 4 PI-authorized v1.0 bounded Z3 probes (Probes 1–4), replays
every minimized witness trace in `SchengenOracle` to verify 100% differential
agreement and P1/P3/P4 invariants, verifies `4/4` primary SAT, `4/4` Oracle
agreement, and `0` UNKNOWN, and writes:
  - MODEL/approved/v1.0/approved_v1_manifest.json

GOVERNANCE NOTICE:
    APPROVED_MODEL_v1.0 — PI-AUTHORIZED CORE KERNEL + PROBES 1–4 (DEC-024).
    Probes 5 and 6 remain strictly in `MODEL/exploratory/`.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

import z3

from approved_probes_v1 import ProbeRunResult, run_approved_probes_v1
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

V1_DIR = Path(__file__).resolve().parent
DEFAULT_MANIFEST_PATH = str(V1_DIR / "approved_v1_manifest.json")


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

    raise ValueError(f"Probe {probe.probe_id!r} is outside APPROVED_MODEL_v1.0 scope (Probes 1-4 only)")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Track 2 Approved Model v1.0 Runner (Probes 1-4)")
    parser.add_argument("--manifest-path", default=DEFAULT_MANIFEST_PATH)
    args = parser.parse_args(argv)

    oracle = SchengenOracle()
    probes = run_approved_probes_v1()

    builder = SearchManifestBuilder(
        run_id="approved-v1.0-001",
        track="TRACK_2_APPROVED_MODEL_v1.0",
        solver_name="Z3",
        solver_version=z3.get_version_string(),
    )

    oracle_reports: Dict[str, Dict[str, Any]] = {}
    all_ok = len(probes) == 4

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
    if not (
        agg["probe_count"] == 4
        and agg["primary_sat"] == 4
        and agg["total_unknown"] == 0
        and agg["all_differential_oracle_checks_passed"] is True
    ):
        all_ok = False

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
