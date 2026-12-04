#!/usr/bin/env python3
"""
Track 1 Wave-2 Exploratory Runner & Differential Verification Harness
(`run_wave2_exploratory.py`).

Executes Probes 7-10 (`wave2_edge_probes.py`), replays every minimized witness
and comparison trace in `Wave2EdgeOracle(LegalTransitionSystem)` while verifying
P1/P3/P4 invariants and 100% Z3-vs-Python-Oracle differential agreement across
every primary witness, control query, and exhaustive parameter-matrix cell
(0 UNKNOWN), and writes:
  - <REPO_ROOT>/EXPERIMENTS/discovery/exploratory_wave2_manifest.json
  - <REPO_ROOT>/EXPERIMENTS/counterexamples/exploratory_wave2_questions_for_legal_team.md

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

EXPLORATORY_DIR = Path(__file__).resolve().parent
REPO_ROOT = EXPLORATORY_DIR.parents[1]
if str(EXPLORATORY_DIR) not in sys.path:
    sys.path.insert(0, str(EXPLORATORY_DIR))

from core_kernel import (  # noqa: E402
    EXPLORATORY_DISCLAIMER,
    EXPLORATORY_RULE_STATUS,
    ClassificationTrack,
    ProbeManifestEntry,
    SearchManifestBuilder,
)
from wave2_edge_probes import (  # noqa: E402
    WAVE2_HYPOTHETICAL_RULES,
    ProbeRunResult,
    Wave2EdgeOracle,
    run_wave2_probes,
)

MANIFEST_PATH = str(
    REPO_ROOT / "EXPERIMENTS" / "discovery" / "exploratory_wave2_manifest.json"
)
QUESTIONS_PATH = str(
    REPO_ROOT
    / "EXPERIMENTS"
    / "counterexamples"
    / "exploratory_wave2_questions_for_legal_team.md"
)


def _verify_wave2_probe_against_oracle(
    oracle: Wave2EdgeOracle, probe: ProbeRunResult
) -> Dict[str, Any]:
    """Replay primary & comparison traces in Wave2EdgeOracle and assert 100% agreement."""
    ok_a, states_a, report_a = oracle.replay_trace(probe.initial_state, probe.witness_steps)
    fin_a = states_a[-1]

    ok_b = True
    report_b: Dict[str, Any] = {}
    fin_b = None
    if probe.branch_b_initial_state is not None and probe.branch_b_steps is not None:
        ok_b, states_b, report_b = oracle.replay_trace(
            probe.branch_b_initial_state, probe.branch_b_steps
        )
        fin_b = states_b[-1]

    sub_reports: Dict[str, Dict[str, Any]] = {}
    sub_final_states: Dict[str, Any] = {}
    all_sub_ok = True
    all_sub_inv_ok = True
    if probe.subprobe_traces:
        for sub_name, (sub_init, sub_steps) in probe.subprobe_traces.items():
            ok_s, states_s, rep_s = oracle.replay_trace(sub_init, sub_steps)
            sub_final_states[sub_name] = states_s[-1]
            sub_reports[sub_name] = {k: v for k, v in rep_s.items() if k != "steps"}
            if not ok_s:
                all_sub_ok = False
            if not (
                rep_s["p1_precondition_soundness"]
                and rep_s["p3_history_immutability"]
                and rep_s["p4_sync_non_creation"]
            ):
                all_sub_inv_ok = False

    matrix_cells = probe.oracle_matrix_verifications
    all_matrix_agreed = len(matrix_cells) > 0 and all(
        c.get("agreed", False) for c in matrix_cells
    )

    if probe.probe_id == "PROBE_7_CYPRUS_DEC565_VISA_EXHAUSTION":
        assert fin_b is not None
        oracle_outcome = {
            "cy_admitted": bool(fin_a.cy_admitted),
            "entries_used_final": fin_a.entries_used,
            "schengen_reentry_allowed": bool(fin_a.schengen_reentry_allowed),
            "refused_visa_entries_exhausted": (
                fin_a.last_outcome == "REFUSED_VISA_ENTRIES_EXHAUSTED"
            ),
            "last_outcome": fin_a.last_outcome,
            "comparison_gr_reentry_allowed": bool(fin_b.schengen_reentry_allowed),
            "all_96_matrix_cells_agreed": (len(matrix_cells) == 96 and all_matrix_agreed),
        }
    elif probe.probe_id == "PROBE_8_MICROSTATE_AND_FAROE_MISSING_EES_EXIT_OVERSTAY":
        assert fin_b is not None
        oracle_outcome = {
            "pre_rebuttal_ees_automated_flag": fin_a.pre_rebuttal_ees_automated_flag,
            "actual_schengen_overstay": fin_a.actual_schengen_overstay,
            "greenland_manual_control_flag": fin_b.pre_rebuttal_ees_automated_flag,
            "all_256_matrix_cells_agreed": (len(matrix_cells) == 256 and all_matrix_agreed),
        }
    elif probe.probe_id == "PROBE_9_SCREENING_NON_ENTRY_FICTION_EURODAC_EES_SPLIT":
        oracle_outcome = {
            "lawful_screening_held": fin_a.lawful_screening_held,
            "physically_present_eu": fin_a.physically_present_eu,
            "legally_entered_schengen": fin_a.legally_entered_schengen,
            "ees_entry_record_present": fin_a.ees_entry_record_present,
            "eurodac_biometric_enrolled": fin_a.eurodac_biometric_enrolled,
            "cir_mid_indexed": fin_a.cir_mid_indexed,
            "removal_barred_gnandi": fin_a.removal_barred_gnandi,
            "ouhrami_entry_ban_clock_started": fin_a.ouhrami_entry_ban_clock_started,
            "all_48_matrix_cells_agreed": (len(matrix_cells) == 48 and all_matrix_agreed),
        }
    elif probe.probe_id == "PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2":
        fin_10a = sub_final_states["10A_primary"]
        fin_10b = sub_final_states["10B_primary"]
        fin_10c = sub_final_states["10C_primary"]
        oracle_outcome = {
            "external_entry_ms_a_lawful": fin_10a.external_entry_ms_a_lawful,
            "lawful_activity_in_ms_b": fin_10a.lawful_activity_in_ms_b,
            "substantive_visa_exemption_soysal": fin_10b.substantive_visa_exemption_soysal,
            "carrier_boarding_allowed": fin_10b.carrier_boarding_allowed,
            "bilateral_shield_valid": fin_10c.bilateral_shield_valid,
            "exit_lawful_no_overstay": fin_10c.exit_lawful_no_overstay,
            "ees_overstay_flag": fin_10c.ees_overstay_flag,
            "all_40_matrix_cells_agreed": (len(matrix_cells) == 40 and all_matrix_agreed),
        }
    else:
        raise ValueError(f"Unknown Wave-2 probe_id: {probe.probe_id}")

    inv_a_ok = (
        report_a["p1_precondition_soundness"]
        and report_a["p3_history_immutability"]
        and report_a["p4_sync_non_creation"]
    )
    inv_b_ok = (
        True
        if not report_b
        else (
            report_b["p1_precondition_soundness"]
            and report_b["p3_history_immutability"]
            and report_b["p4_sync_non_creation"]
        )
    )
    agreed = (
        ok_a
        and ok_b
        and all_sub_ok
        and inv_a_ok
        and inv_b_ok
        and all_sub_inv_ok
        and oracle_outcome == probe.z3_expected_outcome
    )

    return {
        "agreed": agreed,
        "replay_ok": ok_a and ok_b and all_sub_ok,
        "invariants_primary": {k: v for k, v in report_a.items() if k != "steps"},
        "invariants_comparison": (
            {k: v for k, v in report_b.items() if k != "steps"} if report_b else None
        ),
        "invariants_subprobes": sub_reports if sub_reports else None,
        "z3_expected": probe.z3_expected_outcome,
        "oracle_actual": oracle_outcome,
        "matrix_cell_count": len(matrix_cells),
        "matrix_cells_agreed": sum(1 for c in matrix_cells if c.get("agreed", False)),
        "matrix_cells": matrix_cells,
    }


def _write_wave2_questions_markdown(
    probes: List[ProbeRunResult],
    oracle_reports: Dict[str, Dict[str, Any]],
    output_path: str,
) -> None:
    lines: List[str] = [
        "# Wave 2 Exploratory Edge-Regime Probes (`PROBE_7`..`PROBE_10`) — Research Questions for Legal Team (Agents 01 & 02)",
        "",
        f"> **GOVERNANCE BANNER**: `{EXPLORATORY_DISCLAIMER}`",
        f"> **RULE APPROVAL STATUS**: `{EXPLORATORY_RULE_STATUS}`",
        "> **PROVENANCE FILTER**: All traces restricted to `ActProvenance.LAWFUL_STATUTORY_ACT`.",
        "> Every witness below is a **FORMAL RESEARCH QUESTION** generated from hypothetical provisional rules, **NEVER** a confirmed legal finding.",
        "",
        "---",
        "",
    ]

    for idx, p in enumerate(probes, start=7):
        rep = oracle_reports[p.probe_id]
        controls_passed = sum(1 for c in p.control_queries if c["passed"])
        lines.extend(
            [
                f"## {idx}. `{p.probe_id}` — {p.title}",
                "",
                f"- **Epistemic Status**: `{EXPLORATORY_RULE_STATUS}` | `{EXPLORATORY_DISCLAIMER}`",
                f"- **Engines**: `{', '.join(p.engines)}`",
                f"- **Target Property Tested**: `{p.violated_property}`",
                (
                    f"- **Z3 Primary Result**: `{p.primary_query_result}` "
                    f"(primary_sat={p.primary_sat}, control_sat={p.control_sat}, "
                    f"unsat={p.unsat_count}, optimize_passes={p.optimize_passes}, "
                    f"unknown={p.unknown_count}, controls={controls_passed}/{len(p.control_queries)})"
                ),
                (
                    f"- **Oracle Differential Replay Agreed**: `{rep['agreed']}` "
                    f"(`replay_ok={rep['replay_ok']}`, "
                    f"`matrix={rep['matrix_cells_agreed']}/{rep['matrix_cell_count']}` cells 100% agreed)"
                ),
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
                f"1. **Step {st.step_index}** `{st.action.kind.value}` "
                f"(jurisdiction=`{st.action.jurisdiction}`, actor=`{st.actor}`, "
                f"provenance=`{st.provenance.value}`, t_effect=`{st.timestamps.t_legal_effect}`, "
                f"t_exec=`{st.timestamps.t_execution}`): {st.note}"
            )
        if p.branch_b_steps is not None:
            lines.append("")
            lines.append("**Comparison Control Trace**:")
            for st in p.branch_b_steps:
                lines.append(
                    f"- **Step {st.step_index}** `{st.action.kind.value}` "
                    f"(`{st.action.jurisdiction}`): {st.note}"
                )
        if p.subprobe_traces:
            lines.append("")
            lines.append("**Separated Non-Multiplexed Sub-Probe Traces**:")
            for sub_name, (_, sub_steps) in p.subprobe_traces.items():
                lines.append(f"- `{sub_name}`:")
                for st in sub_steps:
                    lines.append(
                        f"  - Step {st.step_index} `{st.action.kind.value}` (`{st.action.jurisdiction}`): {st.note}"
                    )

        lines.extend(["", "### Formal Research Questions for Agents 01 & 02"])
        for q in p.research_questions_for_legal_team:
            lines.append(f"- [ ] {q}")
        lines.extend(["", "---", ""])

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Track 1 Wave-2 Exploratory Edge-Regime Runner")
    parser.add_argument("--manifest-path", default=MANIFEST_PATH)
    parser.add_argument("--questions-path", default=QUESTIONS_PATH)
    args = parser.parse_args(argv)

    for rid, card in WAVE2_HYPOTHETICAL_RULES.items():
        assert card.status == EXPLORATORY_RULE_STATUS, f"{rid} missing {EXPLORATORY_RULE_STATUS}"
        assert EXPLORATORY_DISCLAIMER in card.disclaimer, f"{rid} missing exploratory disclaimer"

    oracle = Wave2EdgeOracle()
    probes = run_wave2_probes()

    builder = SearchManifestBuilder(
        run_id="wave2-exploratory-edge-001",
        track="TRACK_1_EXPLORATORY_MODEL",
        solver_name="Z3",
        solver_version=z3.get_version_string(),
    )

    oracle_reports: Dict[str, Dict[str, Any]] = {}
    all_ok = True

    for p in probes:
        rep = _verify_wave2_probe_against_oracle(oracle, p)
        oracle_reports[p.probe_id] = rep
        controls_ok = all(c["passed"] for c in p.control_queries)
        if not (
            p.primary_query_result == "SAT"
            and p.unknown_count == 0
            and rep["agreed"]
            and controls_ok
        ):
            all_ok = False

        invoked_cards = [WAVE2_HYPOTHETICAL_RULES[rid].to_dict() for rid in p.invoked_rule_ids]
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
    _write_wave2_questions_markdown(probes, oracle_reports, args.questions_path)

    print(f"=== {EXPLORATORY_DISCLAIMER} ({EXPLORATORY_RULE_STATUS}) ===")
    print(f"Manifest written: {args.manifest_path}")
    print(f"Questions written: {args.questions_path}")
    print(f"Aggregate counts: {manifest['aggregate_counts']}")
    for p in probes:
        rep = oracle_reports[p.probe_id]
        print(
            f"  - {p.probe_id}: Z3={p.primary_query_result}, "
            f"controls={sum(1 for c in p.control_queries if c['passed'])}/{len(p.control_queries)}, "
            f"matrix={rep['matrix_cells_agreed']}/{rep['matrix_cell_count']}, "
            f"oracle_agreed={rep['agreed']}, unknown={p.unknown_count}, runtime_ms={p.solver_runtime_ms}"
        )

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
