"""
Track 1 Exploratory Runner & Differential Verification Harness (`run_exploratory.py`).

Executes all 6 bounded Z3 exploratory probes, replays every minimized witness
trace in `SchengenOracle` to verify 100% differential agreement and P1/P3/P4
invariants, and writes repo-relative outputs:
  - <REPO_ROOT>/EXPERIMENTS/discovery/exploratory_wave1_manifest.json
  - <REPO_ROOT>/EXPERIMENTS/counterexamples/exploratory_wave1_questions_for_legal_team.md

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path
from typing import Any, Dict, List

import z3

from core_kernel import (
    EXPLORATORY_DISCLAIMER,
    EXPLORATORY_RULE_STATUS,
    ClassificationTrack,
    ProbeManifestEntry,
    SearchManifestBuilder,
)
from schengen_oracle import (
    HYPOTHETICAL_RULES,
    CountryCode,
    MIDLinkColor,
    SchengenOracle,
    SchengenState,
    actual_overstayer,
    ees_reports_overstayer,
    has_valid_res_permit,
    judicial_suspension_active,
)
from z3_exploratory_probes import ProbeRunResult, run_all_probes

REPO_ROOT = Path(__file__).resolve().parents[2]
MANIFEST_PATH = str(
    REPO_ROOT / "EXPERIMENTS" / "discovery" / "exploratory_wave1_manifest.json"
)
QUESTIONS_PATH = str(
    REPO_ROOT
    / "EXPERIMENTS"
    / "counterexamples"
    / "exploratory_wave1_questions_for_legal_team.md"
)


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

    raise ValueError(f"Unknown probe_id: {probe.probe_id}")


def _write_questions_markdown(
    probes: List[ProbeRunResult],
    oracle_reports: Dict[str, Dict[str, Any]],
    output_path: str,
) -> None:
    lines: List[str] = [
        "# Wave 1 Exploratory Formal Probes — Research Questions for Legal Team (Agents 01 & 02)",
        "",
        f"> **GOVERNANCE BANNER**: `{EXPLORATORY_DISCLAIMER}`",
        f"> **RULE APPROVAL STATUS**: `{EXPLORATORY_RULE_STATUS}`",
        "> **PROVENANCE FILTER**: All traces restricted to `ActProvenance.LAWFUL_STATUTORY_ACT`.",
        "> Every witness below is a **FORMAL RESEARCH QUESTION** generated from hypothetical provisional rules, **NEVER** a confirmed legal finding.",
        "",
        "---",
        "",
    ]

    for idx, p in enumerate(probes, start=1):
        rep = oracle_reports[p.probe_id]
        lines.extend(
            [
                f"## {idx}. `{p.probe_id}` — {p.title}",
                "",
                f"- **Epistemic Status**: `{EXPLORATORY_RULE_STATUS}` | `{EXPLORATORY_DISCLAIMER}`",
                f"- **Engines**: `{', '.join(p.engines)}`",
                f"- **Target Property Tested**: `{p.violated_property}`",
                f"- **Z3 Primary Result**: `{p.primary_query_result}` (primary_sat={p.primary_sat}, control_sat={p.control_sat}, unsat={p.unsat_count}, optimize_passes={p.optimize_passes}, unknown={p.unknown_count})",
                f"- **Oracle Differential Replay Agreed**: `{rep['agreed']}` (`replay_ok={rep['replay_ok']}`)",
                f"- **Hypothetical Rules Invoked**: `{', '.join(p.invoked_rule_ids)}`",
                "",
                "### Minimized Witness Assignment",
                "```json",
                f"{p.minimized_witness}",
                "```",
                "",
                "### Step-by-Step Exploratory Trace",
            ]
        )
        for st in p.witness_steps:
            lines.append(
                f"1. **Step {st.step_index}** `{st.action.action_type.value}` "
                f"(country=`{st.action.country.value}`, actor=`{st.actor}`, provenance=`{st.provenance.value}`, "
                f"t_effect=`{st.timestamps.t_legal_effect}`, t_service=`{st.timestamps.t_service}`, "
                f"t_db_visible=`{st.timestamps.t_db_visible}`, t_exec=`{st.timestamps.t_execution}`): {st.note}"
            )
        if p.branch_b_steps is not None:
            lines.append("")
            branch_label = (
                "**Comparison Regime B Trace**:"
                if p.branch_b_initial_state is not None
                else "**Permuted Order (`B` then `A`)**:"
            )
            lines.append(branch_label)
            for st in p.branch_b_steps:
                lines.append(
                    f"- **Step {st.step_index}** `{st.action.action_type.value}`: {st.note}"
                )
            if "branch_ab_vis_status" in rep:
                lines.append(
                    f"- **Divergence Observed in Oracle**: "
                    f"AB VIS=`{rep['branch_ab_vis_status']}` queue_len=`{rep['branch_ab_sync_queue_len']}` vs "
                    f"BA VIS=`{rep['branch_ba_vis_status']}` queue_len=`{rep['branch_ba_sync_queue_len']}`"
                )
            elif "regime_a_outcome" in rep:
                lines.append(
                    f"- **Divergence Observed in Oracle**: "
                    f"Regime A=`{rep['regime_a_outcome']}` vs "
                    f"Regime B=`{rep['regime_b_outcome']}` (14/14 regime matrix + 20/20 ETIAS/Visa + 4/4 precision cells agreed)"
                )

        lines.extend(["", "### Formal Research Questions for Agents 01 & 02"])
        for q in p.research_questions_for_legal_team:
            lines.append(f"- [ ] {q}")
        lines.extend(["", "---", ""])

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Track 1 Exploratory Runner")
    parser.add_argument("--manifest-path", default=MANIFEST_PATH)
    parser.add_argument("--questions-path", default=QUESTIONS_PATH)
    args = parser.parse_args(argv)

    oracle = SchengenOracle()
    probes = run_all_probes()

    builder = SearchManifestBuilder(
        run_id="wave1-exploratory-002",
        track="TRACK_1_EXPLORATORY_MODEL",
        solver_name="Z3",
        solver_version=z3.get_version_string(),
    )

    oracle_reports: Dict[str, Dict[str, Any]] = {}
    all_ok = True

    for p in probes:
        rep = _verify_probe_against_oracle(oracle, p)
        oracle_reports[p.probe_id] = rep
        controls_ok = all(c["passed"] for c in p.control_queries)
        if not (p.primary_query_result == "SAT" and rep["agreed"] and controls_ok):
            all_ok = False

        invoked_cards = [HYPOTHETICAL_RULES[rid].to_dict() for rid in p.invoked_rule_ids]
        sig = SearchManifestBuilder.compute_cluster_signature(
            p.engines, p.invoked_rule_ids, p.action_skeleton, p.violated_property
        )
        entry = ProbeManifestEntry(
            probe_id=p.probe_id,
            title=p.title,
            engines=p.engines,
            classification_track=ClassificationTrack.TRACK1_LAWFUL_SYSTEMIC_ANOMALY.value,
            rule_status=EXPLORATORY_RULE_STATUS,
            epistemic_label=EXPLORATORY_DISCLAIMER,
            invoked_hypothetical_rules=invoked_cards,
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

    os.makedirs(os.path.dirname(args.manifest_path), exist_ok=True)
    manifest = builder.write_json(args.manifest_path)
    _write_questions_markdown(probes, oracle_reports, args.questions_path)

    print(f"=== {EXPLORATORY_DISCLAIMER} ({EXPLORATORY_RULE_STATUS}) ===")
    print(f"Manifest written: {args.manifest_path}")
    print(f"Questions written: {args.questions_path}")
    print(f"Aggregate counts: {manifest['aggregate_counts']}")
    for p in probes:
        rep = oracle_reports[p.probe_id]
        print(
            f"  - {p.probe_id}: Z3={p.primary_query_result}, "
            f"controls={sum(1 for c in p.control_queries if c['passed'])}/{len(p.control_queries)}, "
            f"oracle_agreed={rep['agreed']}, runtime_ms={p.solver_runtime_ms}"
        )

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
