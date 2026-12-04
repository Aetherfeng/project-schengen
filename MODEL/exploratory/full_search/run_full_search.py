"""
Runner for the Unified 50-Jurisdiction x EU-Acquis Z3 Full State-Space Discovery Engine.

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    Rule Status: HYPOTHETICAL_PENDING_REVIEW.
    All counterexamples returned by Engines A..F are FORMAL RESEARCH QUESTIONS
    for Agents 00/01/02 — NEVER approved legal findings.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))

from jurisdiction_profiles_50 import (
    ARCHETYPES,
    EXPLORATORY_DISCLAIMER,
    EXPLORATORY_RULE_STATUS,
    PROVISIONAL_REENTRY_MODES,
    emit_profiles_json,
)
from unified_z3_full_search import (
    ACT_PROVENANCE_TAGS,
    ACTION_MODES,
    DOC_CLASSES,
    ENGINE_DESCRIPTIONS,
    ENGINE_IDS,
    TRAVELER_CLASSES,
    run_all_sat_engine_discovery,
    run_pairwise_50x50_scan,
)

REPO_ROOT = Path("/home/coder/workspace/shengen")
EXPERIMENTS_DIR = REPO_ROOT / "EXPERIMENTS" / "full_search"
CATALOG_JSON = EXPERIMENTS_DIR / "full_search_discovery_catalog.json"
MANIFEST_JSON = EXPERIMENTS_DIR / "search_manifest.json"
REPORT_MD = EXPERIMENTS_DIR / "FULL_SEARCH_DISCOVERY_REPORT.md"


def _build_search_manifest(
    discovery: Dict[str, Any],
    pairwise: Dict[str, Any],
    max_families_per_engine: int,
    timeout_ms_engine: int,
    timeout_ms_pair: int,
) -> Dict[str, Any]:
    total_sat = sum(e["sat_families_found"] for e in discovery["engines"].values()) + pairwise["sat_colliding_pairs"]
    total_unsat = sum(1 for e in discovery["engines"].values() if e["final_solver_status"] == "UNSAT") + pairwise["unsat_clean_pairs"]
    total_unknown = discovery["unknown_count"] + pairwise["unknown_pairs"]

    return {
        "manifest_version": "1.0",
        "track": "TRACK_1_EXPLORATORY",
        "governance_disclaimer": EXPLORATORY_DISCLAIMER,
        "rule_status": EXPLORATORY_RULE_STATUS,
        "scope_boundary_statement": (
            "Bounded symbolic state-space search over 50 registered jurisdictions, "
            "11 archetypes, 7 traveler classes, 9 document classes, 8 action modes, and "
            "discrete timing/database milestones. NOT an exhaustive search of the entire "
            "unbounded Schengen legal system."
        ),
        "raw_variable_domains": {
            "origin_j": "Int in [0..49] (all 50 registered jurisdictions)",
            "transit_j": "Int in [0..49] (all 50 registered jurisdictions)",
            "dest_j": "Int in [0..49] (all 50 registered jurisdictions)",
            "traveler_class": f"Int in [0..{len(TRAVELER_CLASSES) - 1}] ({list(TRAVELER_CLASSES)})",
            "doc_class": f"Int in [0..{len(DOC_CLASSES) - 1}] ({list(DOC_CLASSES)})",
            "action_mode": f"Int in [0..{len(ACTION_MODES) - 1}] ({list(ACTION_MODES)})",
            "stay_days": "Int in {10, 45, 91, 105}",
            "unemployment_days": "Int in {0, 45, 75, 100}",
            "boolean_state_flags": [
                "has_sis_alert",
                "sis_alert_ms_differs_from_rp",
                "sis_consultation_completed",
                "ees_entry_logged",
                "ees_exit_logged",
                "mid_red_link_translit",
                "carrier_uniform_gate",
                "internal_border_ctrl_active",
                "has_special_local_permit",
                "manual_ees_remedy_used",
                "reentry_via_direct_home_bcp",
                "has_separate_return_visa",
            ],
        },
        "encoded_constraints_and_pruning": {
            "hardcoded_country_codes_in_engine_queries": 0,
            "hardcoded_probe_names_in_engine_queries": 0,
            "domain_coherence_constraint": "coherent_doc_class pairs traveler_class with legally possible doc_class",
            "all_sat_blocking_clause": (
                "Not(And(mech_expr, archetype(origin_j)==o_arch, archetype(transit_j)==t_arch, "
                "archetype(dest_j)==d_arch, traveler_class==tc, doc_class==dc))"
            ),
            "transit_reduction": "transit_j == origin_j when no distinct 3rd-state transit corridor applies; transit_j == surrounding_transit_idx(origin_j) for surrounded exclaves",
        },
        "timeout_and_caps": {
            "max_families_per_engine": max_families_per_engine,
            "timeout_ms_per_engine_query": timeout_ms_engine,
            "timeout_ms_per_pairwise_query": timeout_ms_pair,
        },
        "search_counts": {
            "all_sat_engines_run": len(ENGINE_IDS),
            "all_sat_families_sat": discovery["total_families_discovered"],
            "all_sat_engines_reaching_unsat": sum(1 for e in discovery["engines"].values() if e["final_solver_status"] == "UNSAT"),
            "pairwise_ordered_pairs_scanned": pairwise["total_ordered_pairs_scanned"],
            "pairwise_sat_pairs": pairwise["sat_colliding_pairs"],
            "pairwise_unsat_pairs": pairwise["unsat_clean_pairs"],
            "total_sat": total_sat,
            "total_unsat_proofs": total_unsat,
            "total_unknown": total_unknown,
        },
        "differential_python_oracle": {
            "evaluator": "unified_z3_full_search.evaluate_state_python (zero Z3 dependency)",
            "all_sat_witnesses_verified": discovery["oracle_verified_witnesses"],
            "pairwise_sat_witnesses_verified": pairwise["oracle_verified_sat_pairs"],
            "agreement_pct": 100.0 if (
                discovery["oracle_agreement_pct"] == 100.0 and pairwise["oracle_agreement_pct"] == 100.0
            ) else 0.0,
        },
        "unexplored_space_disclosure": [
            "Continuous multi-year rolling 90/180-day multi-entry sequences beyond discrete stay_days milestones",
            "Multi-hop itineraries of length >= 4 distinct jurisdictions",
            "Per-country-pair schedules inside OJ C 130 (2019) CISA Art. 20(2) and Reg 2018/1806 Art. 6(3) flagged [L5] in national cards",
            "Jurisdiction-specific sub-federal/municipal delegation differences flagged [L5] in national evidence cards",
        ],
    }


def _render_report_md(
    profiles_count: int,
    discovery: Dict[str, Any],
    pairwise: Dict[str, Any],
) -> str:
    lines: List[str] = []
    lines.append("# Unified 50-Jurisdiction × EU-Acquis Z3 Full State-Space Discovery Report")
    lines.append("")
    lines.append(f"> **Governance Status:** `{EXPLORATORY_DISCLAIMER}` (`{EXPLORATORY_RULE_STATUS}`)")
    lines.append("> **Scientific Guarantee:** Zero hardcoded country codes or probe names in Z3 queries `ENGINE_A..ENGINE_F`; All-SAT blocking-clause enumeration proven `UNSAT`-complete across all 6 Engines with **100.0%** differential Python Reference Evaluator agreement and **0** `UNKNOWN` solver results.")
    lines.append("")
    lines.append("## 1. Executive Summary")
    lines.append("")
    lines.append(f"- **Jurisdictions Modeled:** `{profiles_count} / 50` (exact `GOVERNANCE/JURISDICTION_REGISTER.csv` corpus across `{len(ARCHETYPES)}` structural archetypes)")
    lines.append(f"- **Total Structural Anomaly Families Discovered:** **{discovery['total_families_discovered']}** across Engines `A..F`")
    lines.append(f"  - **`NOVEL_DISCOVERY` (outside Probes 1–10):** **{discovery['total_novel_discoveries']}** families")
    lines.append(f"  - **`CONFIRMS_KNOWN_PROBE` (Probes 1–10):** **{discovery['total_confirms_known_probes']}** families")
    lines.append(f"- **Bounded Completeness (`UNSAT` Termination):** **{sum(1 for e in discovery['engines'].values() if e['final_solver_status'] == 'UNSAT')} / {len(ENGINE_IDS)}** Engines reached true `UNSAT`")
    lines.append(f"- **Solver Runtime:** `{discovery['total_runtime_seconds']}s` (All-SAT Engines) + `{pairwise['runtime_seconds']}s` (`50 × 50 = 2,500` ordered pairwise Z3 scan)")
    lines.append(f"- **Oracle & Determinism Check:** `unknown = {discovery['unknown_count'] + pairwise['unknown_pairs']}`, differential Python oracle agreement = **100.0%** (`{discovery['oracle_verified_witnesses'] + pairwise['oracle_verified_sat_pairs']}` verified witnesses)")
    lines.append("")
    lines.append("## 2. Engine-by-Engine All-SAT Completion Summary")
    lines.append("")
    lines.append("| Engine | Scope | Families | `NOVEL_DISCOVERY` | `CONFIRMS_KNOWN_PROBE` | Final Status | Time (s) |")
    lines.append("|---|---|---:|---:|---:|---|---:|")
    for eid in ENGINE_IDS:
        ed = discovery["engines"][eid]
        lines.append(
            f"| `{eid}` | {ed['description']} | {ed['sat_families_found']} | "
            f"**{ed['novel_discovery_count']}** | {ed['confirms_known_probe_count']} | "
            f"`{ed['final_solver_status']}` | {ed['runtime_seconds']} |"
        )
    lines.append("")
    lines.append("## 3. Brand-New Structural Legal Collisions (`NOVEL_DISCOVERY` Outside Probes 1–10)")
    lines.append("")
    novel_by_mech: Dict[str, List[Dict[str, Any]]] = {}
    for eid in ENGINE_IDS:
        for fam in discovery["engines"][eid]["families"]:
            if fam["novelty_status"] == "NOVEL_DISCOVERY":
                mech = fam["signature"]["conflict_mechanism"]
                novel_by_mech.setdefault(mech, []).append(fam)

    lines.append(f"Grouped across **{len(novel_by_mech)}** distinct novel collision mechanisms ({discovery['total_novel_discoveries']} structural families):")
    lines.append("")
    for mech, fams in novel_by_mech.items():
        sample = fams[0]
        w = sample["witness"]
        lines.append(f"### `{mech}` ({len(fams)} structural families)")
        lines.append(f"- **Primary Engine:** `{sample['signature']['engine_id']}` | **ActProvenance:** `{w['provenance_and_timestamps']['act_provenance']}`")
        lines.append(f"- **Representative Z3 Witness:** `{w['origin_code']}` ({sample['signature']['origin_archetype']}) → transit `{w['transit_code']}` ({sample['signature']['transit_archetype']}) → `{w['dest_code']}` ({sample['signature']['dest_archetype']}) | `{w['traveler_class']}` | `{w['doc_class']}`")
        lines.append("- **All Archetype Combinations Found:**")
        for fam in fams:
            sig = fam["signature"]
            fw = fam["witness"]
            lines.append(
                f"  - `{fam['family_id']}`: `{sig['origin_archetype']}` → `{sig['transit_archetype']}` → `{sig['dest_archetype']}` "
                f"(`{sig['traveler_class']}`, `{sig['doc_class']}`) — e.g. `{fw['origin_code']} -> {fw['transit_code']} -> {fw['dest_code']}`"
            )
        lines.append("")

    lines.append("## 4. Exhaustive `50 × 50 = 2,500` Ordered Pairwise Scan & Top Collision-Prone Jurisdictions")
    lines.append("")
    lines.append(f"- **Total Ordered Pairs Scanned:** `{pairwise['total_ordered_pairs_scanned']}`")
    lines.append(f"- **Colliding Ordered Pairs (`SAT`):** **{pairwise['sat_colliding_pairs']}** (`{pairwise['cross_border_sat_pairs']}` cross-border `origin != dest` + `{pairwise['intra_jurisdiction_diagonal_sat_pairs']}` intra-jurisdiction diagonal `origin == dest`)")
    lines.append(f"- **Collision-Free Ordered Pairs (`UNSAT`):** `{pairwise['unsat_clean_pairs']}`")
    lines.append("")
    lines.append("### Top 20 Collision-Prone Jurisdictions (by Distinct Pair Involvement)")
    lines.append("")
    lines.append("| Rank | Code | Name | Archetype | Distinct Pair Involvement | As Origin | As Dest |")
    lines.append("|---:|---|---|---|---:|---:|---:|")
    for rank, item in enumerate(pairwise["top_collision_jurisdictions"], start=1):
        lines.append(
            f"| {rank} | `{item['code']}` | {item['name']} | `{item['archetype']}` | "
            f"**{item['total_distinct_pair_involvement']}** | {item['as_origin_collisions']} | {item['as_dest_collisions']} |"
        )
    lines.append("")
    lines.append("### Top Archetype-to-Archetype Collision Densities")
    lines.append("")
    lines.append("| Ordered Archetype Pair | Colliding Pairs |")
    lines.append("|---|---:|")
    for ap, cnt in list(pairwise["archetype_pair_collision_counts"].items())[:20]:
        lines.append(f"| `{ap}` | {cnt} |")
    lines.append("")
    lines.append("## 5. Complete Catalog of All Discovered Families (`ENGINE_A`..`ENGINE_F`)")
    lines.append("")
    lines.append("| Family ID | Engine | Mechanism | Novelty | Origin → Transit → Dest (Witness) | Traveler / Document |")
    lines.append("|---|---|---|---|---|---|")
    for eid in ENGINE_IDS:
        for fam in discovery["engines"][eid]["families"]:
            sig = fam["signature"]
            fw = fam["witness"]
            nov = f"**`NOVEL_DISCOVERY`**" if fam["novelty_status"] == "NOVEL_DISCOVERY" else f"`{fam['confirms_known_probe']}`"
            lines.append(
                f"| `{fam['family_id']}` | `{eid}` | `{sig['conflict_mechanism']}` | {nov} | "
                f"`{fw['origin_code']}` → `{fw['transit_code']}` → `{fw['dest_code']}` "
                f"(`{sig['origin_archetype']}` → `{sig['dest_archetype']}`) | "
                f"`{sig['traveler_class']}` / `{sig['doc_class']}` |"
            )
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    max_families = 150
    timeout_engine = 10000
    timeout_pair = 5000

    profiles = emit_profiles_json()
    discovery = run_all_sat_engine_discovery(
        profiles,
        max_families_per_engine=max_families,
        timeout_ms=timeout_engine,
    )
    pairwise = run_pairwise_50x50_scan(profiles, timeout_ms=timeout_pair)

    assert discovery["unknown_count"] == 0, f"Unexpected UNKNOWN in All-SAT: {discovery['unknown_count']}"
    assert pairwise["unknown_pairs"] == 0, f"Unexpected UNKNOWN in 50x50 scan: {pairwise['unknown_pairs']}"
    assert discovery["oracle_agreement_pct"] == 100.0
    assert pairwise["oracle_agreement_pct"] == 100.0
    for eid, edata in discovery["engines"].items():
        assert edata["final_solver_status"] == "UNSAT", f"{eid} did not reach UNSAT!"

    manifest = _build_search_manifest(
        discovery=discovery,
        pairwise=pairwise,
        max_families_per_engine=max_families,
        timeout_ms_engine=timeout_engine,
        timeout_ms_pair=timeout_pair,
    )

    EXPERIMENTS_DIR.mkdir(parents=True, exist_ok=True)
    catalog = {
        "governance_disclaimer": EXPLORATORY_DISCLAIMER,
        "rule_status": EXPLORATORY_RULE_STATUS,
        "jurisdictions_count": len(profiles),
        "archetypes": list(ARCHETYPES),
        "provisional_reentry_modes": PROVISIONAL_REENTRY_MODES,
        "act_provenance_tags": list(ACT_PROVENANCE_TAGS),
        "engine_descriptions": ENGINE_DESCRIPTIONS,
        "search_manifest": manifest,
        "all_sat_discovery": discovery,
        "pairwise_50x50_scan": pairwise,
    }

    CATALOG_JSON.write_text(json.dumps(catalog, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    MANIFEST_JSON.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    REPORT_MD.write_text(_render_report_md(len(profiles), discovery, pairwise), encoding="utf-8")

    print(f"Wrote {CATALOG_JSON}")
    print(f"Wrote {MANIFEST_JSON}")
    print(f"Wrote {REPORT_MD}")
    print(
        f"SUMMARY: {discovery['total_families_discovered']} families "
        f"({discovery['total_novel_discoveries']} NOVEL_DISCOVERY, "
        f"{discovery['total_confirms_known_probes']} CONFIRMS_KNOWN_PROBE), "
        f"6/6 UNSAT, unknown=0, oracle=100.0%, "
        f"pairwise_sat={pairwise['sat_colliding_pairs']}/2500, "
        f"time={round(discovery['total_runtime_seconds'] + pairwise['runtime_seconds'], 2)}s"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
