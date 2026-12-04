"""
CLI Runner for Dynamic Multi-Step Stateful 50-Jurisdiction Z3 Bounded Model Checker (v4).

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    Rule Status: HYPOTHETICAL_PENDING_REVIEW.
    Compliant with GOVERNANCE/PROJECT_CHARTER.md v2.1.0 §7 (DEC-028).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from dynamic_bmc_engine import CATEGORY_NAMES, MAX_DT_WAIT, run_incremental_bmc  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[3]
DEFAULT_OUT_DIR = REPO_ROOT / "EXPERIMENTS" / "dynamic_bmc"


def _format_trace_summary(tr: Dict[str, Any]) -> str:
    steps_md: List[str] = []
    s0 = tr["states"][0]
    steps_md.append(
        f"  - `S[0]` (Clean Init): class=`{tr['traveler_class']}`, visa=`{tr['initial_visa_type']}`, "
        f"loc=`{s0['location_code']}`, clock=`{s0['clock']}`, t_cutover=`{s0['t_cutover']}`, "
        f"schengen_days=`{s0['actual_schengen_days']}`"
    )
    for ev, st in zip(tr["events"], tr["states"][1:]):
        flags: List[str] = []
        if st["ees_clock_running"]:
            flags.append(f"ees_days={st['ees_recorded_days']}")
        if st["ees_overstay_flag"]:
            flags.append("EES_OVERSTAY_FLAG")
        if st["actual_overstay"]:
            flags.append("ACTUAL_OVERSTAY")
        if st["rp_active"]:
            flags.append(f"RP({st['rp_ms_code']}, uniform={st['rp_is_uniform_art39']})")
        if st["provisional_active"]:
            flags.append(f"PROV({st['provisional_ms_code']}, mode={st['provisional_mode']})")
        if st["cisa_ext_active"]:
            flags.append(f"CISA_EXT({st['cisa_ext_ms_code']})")
        if st["sis_alert_active"]:
            flags.append(f"SIS({st['sis_alert_ms_code']}, susp_not_del={st['sis_suspended_not_deleted']})")
        if st["mid_yellow_link"]:
            flags.append("MID_YELLOW")
        if st["eurodac_enrolled"]:
            flags.append("EURODAC")
        if st["non_entry_fiction_active"]:
            flags.append(f"NON_ENTRY({st['non_entry_ms_code']})")
        if st["border_refused"]:
            flags.append("BORDER_REFUSED")
        if st["border_refused_lawful"]:
            flags.append("BORDER_REFUSED_LAWFUL")
        if st["carrier_blocked"]:
            flags.append("CARRIER_BLOCKED")
        if st["carrier_blocked_lawful"]:
            flags.append("CARRIER_BLOCKED_LAWFUL")
        if st["stranded_no_reentry"]:
            flags.append("STRANDED")
        if st["removal_exposed"]:
            flags.append("REMOVAL_EXPOSED")
        if st["system_data_error_triggered"]:
            flags.append("SYS_DATA_ERR")
        if st["legal_conflict_triggered"]:
            flags.append("LEGAL_CONFLICT")
        if st["admin_friction_triggered"]:
            flags.append("ADMIN_FRICTION")

        flag_str = ", ".join(flags) if flags else "clean"
        gainful_str = ", gainful=True" if ev["gainful_activity"] else ""
        steps_md.append(
            f"  - `E[{ev['step_idx']}]` **{ev['act_name']}**(`{ev['act_j_code']}`, dt={ev['dt']}d{gainful_str}) "
            f"[{ev['act_provenance']}] -> `S[{ev['step_idx']}]`: loc=`{st['location_code']}`, "
            f"clock={st['clock']}d, actual_days={st['actual_schengen_days']}d | {flag_str}"
        )
    return "\n".join(steps_md)


def _render_report(manifest: Dict[str, Any], traces: List[Dict[str, Any]]) -> str:
    agg = manifest["aggregate_counts"]
    rep = manifest["python_differential_replay"]
    bounds = manifest["search_bounds_and_open_horizon_disclosure"]

    lines: List[str] = [
        "# Dynamic Multi-Step Stateful 50-Jurisdiction Z3 Bounded Model Checker Report (v4)",
        "",
        f"> **Governance Status**: `{manifest['governance_disclaimer']}` (`{manifest['rule_status']}`)",
        f"> **Charter Standard**: `{manifest['charter_compliance']}`",
        "> **Scope & Open-Horizon Disclosure**: " + bounds["completeness_caveat"],
        "",
        "> **Publication boundary**: This is raw bounded search output. Apply the frozen-corpus disposition in EXPERIMENTS/dynamic_bmc/V4_TRACE_DISPOSITION.csv only to the reviewed snapshot. A new run requires its own review.",
        "",
        "## 1. Search Architecture & Differential Verification Summary",
        "",
        f"- **Jurisdictions Modeled**: `{manifest['physical_european_jurisdictions']}` physical European territories (`AT..ES-LLIVIA`) + `1` `EXTERNAL_THIRD_COUNTRY` sentinel (`{manifest['jurisdiction_count']}` total slots; `THIRD-BILAT` eliminated as physical location)",
        f"- **State Vector Width**: `{manifest['state_vector_width']}` explicit symbolic fields carried forward across `S[0] -> ... -> S[k]`",
        f"- **Timelines Modeled**: `9` distinct active timestamps (`{', '.join(manifest['variable_domains']['separated_timelines'])}`)",
        f"- **Action Alphabet**: `12` free symbolic actions (`0..11`) × `50` slots × `dt ∈ [1..{MAX_DT_WAIT}]` for `WAIT_STAY` (`dt == 0` for all other actions)",
        f"- **Z3 Version**: `{manifest['z3_version']}`",
        f"- **Depths Searched**: `k = 1..{bounds['max_depth_searched']}` (extensible to arbitrary `k > {bounds['max_depth_searched']}`)",
        f"- **Total Solver Checks**: `{agg['total_solver_checks']}` (`Accepted SAT={agg['total_sat_witnesses']}`, `Raw SAT Candidates={agg['total_raw_sat_candidates']}`, `Rejected Reducible={agg['total_rejected_reducible']}`, `UNSAT={agg['total_unsat_checks']}`, `UNKNOWN={agg['total_unknown_checks']}`)",
        f"- **Total Wall-Clock Runtime**: `{agg['total_runtime_sec']}s`",
        f"- **Zero-Z3 Python Differential Replay**: `{rep['replay_verified_traces']}/{agg['total_sat_witnesses']}` traces verified across `{rep['replay_verified_state_snapshots']}` state snapshots (`{rep['replay_mismatches']}` mismatches, **{rep['replay_agreement_pct']}%** exact field-by-field agreement)",
        f"- **Generalized Causal Irreducibility (`is_causally_irreducible`)**: `{rep['causally_irreducible_anomalies']}/{rep['anomaly_traces_count']}` anomaly traces verified (**{rep['causal_irreducibility_pct']}%**)",
        "",
        "## 2. Per-Depth (`k = 1..N`) × 4-Category Discovery Matrix",
        "",
        "| Depth | Outcome Category | Accepted SAT | Raw SAT | Rejected Reducible | UNSAT Checks | UNKNOWN | Termination Reason | Runtime (s) |",
        "|---|---|---:|---:|---:|---:|---:|---|---:|",
    ]

    for depth_key, depth_info in manifest["per_depth_results"].items():
        for cat_name in CATEGORY_NAMES:
            c = depth_info["categories"][cat_name]
            lines.append(
                f"| `{depth_key}` | `{cat_name}` | {c['sat_count']} | {c['raw_sat_candidates']} | "
                f"{c['rejected_reducible_count']} | {c['unsat_checks']} | {c['unknown_checks']} | "
                f"`{c['termination_reason']}` | {c['runtime_sec']} |"
            )

    lines.extend([
        "",
        "## 3. Genuinely Causally Irreducible Multi-Step Emergent Chains (`k = 3, 4, 5, 6`)",
        "",
        "Every non-lawful trace listed below satisfies BOTH `emerges_strictly_at_step_k` AND generalized causal irreducibility (`is_causally_irreducible == True`: resists single-step deletion, wait-merging, 2/3-step detour collapse, and S[0]-origin collapse).",
        "",
    ])

    for k in range(3, bounds["max_depth_searched"] + 1):
        lines.append(f"### Depth `k = {k}` Irreducible Chains")
        lines.append("")
        for cat_name in (
            "LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY",
            "SYSTEM_DATA_ERROR_TRAJECTORY",
            "ADMIN_FRICTION_TRAJECTORY",
        ):
            matching = [t for t in traces if t["depth_k"] == k and t["category"] == cat_name]
            if not matching:
                term = manifest["per_depth_results"][f"k={k}"]["categories"][cat_name]["termination_reason"]
                lines.append(f"- **`{cat_name}`**: `0` irreducible witnesses (`{term}` at `k={k}`).")
                lines.append("")
                continue
            for tr in matching[:2]:
                act_chain = " -> ".join(tr["action_sequence"])
                jur_chain = " -> ".join(tr["jurisdiction_sequence"])
                lines.append(f"#### `{tr['trace_id']}` — `{cat_name}`")
                lines.append(f"- **Action Chain**: `{act_chain}`")
                lines.append(f"- **Jurisdiction Chain**: `{jur_chain}` (total elapsed `{tr['total_days_elapsed']}d`, `causally_irreducible={tr['causally_irreducible']}`)")
                lines.append(_format_trace_summary(tr))
                lines.append("")

    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Dynamic Multi-Step Stateful 50-Jurisdiction Z3 BMC v4")
    parser.add_argument("--max-depth", type=int, default=6, help="Maximum trajectory depth k >= 1 (default: 6)")
    parser.add_argument("--max-per-bucket", type=int, default=10, help="Max distinct irreducible witnesses per (k, category)")
    parser.add_argument("--max-cegar-attempts", type=int, default=None, help="Max CEGAR solver checks per (k, category); default 120 (k<=3) / 200 (k>=4)")
    parser.add_argument("--timeout-ms", type=int, default=15000, help="Z3 per-check timeout in milliseconds")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR, help="Output directory inside EXPERIMENTS/dynamic_bmc")
    args = parser.parse_args()

    if args.max_depth < 1:
        raise ValueError("--max-depth must be >= 1")

    result = run_incremental_bmc(
        max_depth=args.max_depth,
        max_per_bucket=args.max_per_bucket,
        timeout_ms=args.timeout_ms,
        max_cegar_attempts_per_bucket=args.max_cegar_attempts,
    )
    manifest = result["manifest"]
    traces = result["traces"]

    out_dir: Path = args.out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    manifest_path = out_dir / "dynamic_bmc_manifest.json"
    traces_name = f"dynamic_bmc_traces_k1_to_k{args.max_depth}.json"
    traces_path = out_dir / traces_name
    report_path = out_dir / "DYNAMIC_BMC_REPORT.md"

    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    traces_path.write_text(
        json.dumps(
            {
                "governance_disclaimer": manifest["governance_disclaimer"],
                "rule_status": manifest["rule_status"],
                "total_traces": len(traces),
                "traces": traces,
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    report_path.write_text(_render_report(manifest, traces), encoding="utf-8")

    agg = manifest["aggregate_counts"]
    rep = manifest["python_differential_replay"]
    print(
        f"Dynamic BMC v4 k=1..{args.max_depth} complete in {agg['total_runtime_sec']}s | "
        f"Accepted SAT={agg['total_sat_witnesses']} (Raw={agg['total_raw_sat_candidates']}, "
        f"RejectedReducible={agg['total_rejected_reducible']}), "
        f"UNSAT={agg['total_unsat_checks']}, UNKNOWN={agg['total_unknown_checks']} | "
        f"Replay={rep['replay_verified_traces']}/{agg['total_sat_witnesses']} ({rep['replay_agreement_pct']}%) | "
        f"Irreducible={rep['causally_irreducible_anomalies']}/{rep['anomaly_traces_count']} ({rep['causal_irreducibility_pct']}%)"
    )
    print(f"Manifest: {manifest_path}")
    print(f"Traces:   {traces_path}")
    print(f"Report:   {report_path}")

    assert agg["total_unknown_checks"] == 0, f"Unexpected UNKNOWN checks: {agg['total_unknown_checks']}"
    assert rep["replay_mismatches"] == 0, f"Replay mismatches detected: {rep['replay_mismatches']}"
    assert rep["causal_irreducibility_pct"] == 100.0, "Non-irreducible anomaly trace accepted"
    for k in range(1, args.max_depth + 1):
        lawful_cnt = manifest["per_depth_results"][f"k={k}"]["categories"]["LAWFUL_NORMAL_TRAJECTORY"]["sat_count"]
        assert lawful_cnt >= 1, f"Sanity control failed: 0 LAWFUL_NORMAL_TRAJECTORY at k={k}"

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
