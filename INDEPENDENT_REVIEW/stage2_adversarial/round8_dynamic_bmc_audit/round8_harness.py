#!/usr/bin/env python3
"""
Stage 2 Adversarial Red-Team Round-8 Audit Harness
Target: MODEL/exploratory/dynamic_bmc/ (Charter v2.1.0 §7 / DEC-028)

Tests all 6 Charter v2.1.0 §7 attack surfaces:
  1. Cross-jurisdiction legal competence & precondition leaks
  2. State inheritance, circular validation, & padded-depth integrity (k=1..6)
  3. Multi-timeline dead fields, t_cutover omission, & 90/180 rolling clock soundness
  4. 4-way outcome classification accuracy & tautological rules
  5. Honest search disclosure audit (dynamic_bmc_manifest.json)
  6. Approved-model SHA-256 integrity & zero exploratory leakage

WRITE BOUNDARY: Strictly read-only on MODEL/, EXPERIMENTS/, GOVERNANCE/, LEGAL/.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

import z3

REPO_ROOT = Path("/home/coder/workspace/shengen")
DYN_BMC_DIR = REPO_ROOT / "MODEL" / "exploratory" / "dynamic_bmc"
FULL_SEARCH_DIR = REPO_ROOT / "MODEL" / "exploratory" / "full_search"
EXPERIMENTS_DIR = REPO_ROOT / "EXPERIMENTS" / "dynamic_bmc"

sys.path.insert(0, str(DYN_BMC_DIR))
sys.path.insert(0, str(FULL_SEARCH_DIR))

from jurisdiction_profiles_50 import JurisdictionProfile, build_jurisdiction_profiles_50  # noqa: E402
from dynamic_bmc_engine import (  # noqa: E402
    ACTION_NAMES,
    ACT_PROVENANCE_NAMES,
    CATEGORY_NAMES,
    STATE_FIELD_NAMES,
    THIRD_BILAT_IDX,
    TRAVELER_CLASS_NAMES,
    EventStep,
    StateSnapshot,
    SymbolicEvent,
    SymbolicState,
    _extract_event,
    _extract_state,
    _z3_category_expr,
    _z3_hygiene_constraints,
    _z3_initial_constraints,
    _z3_step_constraints,
    classify_state_category_python,
    replay_trace_python,
    step_python,
)


def _code_map(profiles: List[JurisdictionProfile]) -> Dict[str, int]:
    return {p.code: p.idx for p in profiles}


def _dict_to_s0(tr: Dict[str, Any]) -> StateSnapshot:
    s0d = tr["states"][0]
    return StateSnapshot(**{fn: s0d[fn] for fn in STATE_FIELD_NAMES})


def _dict_to_events(tr: Dict[str, Any]) -> List[EventStep]:
    return [
        EventStep(
            step_idx=ev["step_idx"],
            act=ev["act"],
            act_j=ev["act_j"],
            dt=ev["dt"],
            gainful_activity=ev["gainful_activity"],
            act_provenance=ACT_PROVENANCE_NAMES.index(ev["act_provenance"]),
        )
        for ev in tr["events"]
    ]


def _build_bmc_solver(
    k: int,
    profiles: List[JurisdictionProfile],
    use_hygiene: bool = True,
) -> Tuple[z3.Solver, List[SymbolicState], List[SymbolicEvent]]:
    states = [SymbolicState(t) for t in range(k + 1)]
    events = [SymbolicEvent(t) for t in range(1, k + 1)]
    solver = z3.Solver()
    solver.set("timeout", 15000)
    solver.add(*_z3_initial_constraints(states[0], profiles))
    for t in range(1, k + 1):
        solver.add(*_z3_step_constraints(states[t - 1], events[t - 1], states[t], profiles))
    if use_hygiene:
        solver.add(*_z3_hygiene_constraints(states, events, profiles))
    return solver, states, events


def _run_z3_probe(
    name: str,
    k: int,
    profiles: List[JurisdictionProfile],
    extra_constraints_fn,
    use_hygiene: bool = True,
) -> Dict[str, Any]:
    solver, states, events = _build_bmc_solver(k, profiles, use_hygiene=use_hygiene)
    solver.add(*extra_constraints_fn(states, events))
    res = solver.check()
    out: Dict[str, Any] = {"probe": name, "k": k, "result": str(res)}
    if res == z3.sat:
        m = solver.model()
        s_seq = [_extract_state(m, s) for s in states]
        e_seq = [_extract_event(m, e) for e in events]
        ok, _, errs = replay_trace_python(s_seq[0], e_seq, profiles)
        out["replay_ok"] = ok
        out["replay_errors"] = errs
        out["traveler_class"] = TRAVELER_CLASS_NAMES[s_seq[0].traveler_class]
        out["init_loc"] = profiles[s_seq[0].location].code
        out["steps"] = [
            f"{ACTION_NAMES[ev.act]}({profiles[ev.act_j].code}, dt={ev.dt}, gainful={ev.gainful_activity})"
            for ev in e_seq
        ]
        out["final_category"] = CATEGORY_NAMES[classify_state_category_python(s_seq[-1])]
        out["final_flags"] = {
            "clock": s_seq[-1].clock,
            "actual_schengen_days": s_seq[-1].actual_schengen_days,
            "ees_recorded_days": s_seq[-1].ees_recorded_days,
            "t_decision": s_seq[-1].t_decision,
            "t_service": s_seq[-1].t_service,
            "t_issue": s_seq[-1].t_issue,
            "t_execution": s_seq[-1].t_execution,
            "sis_alert_active": s_seq[-1].sis_alert_active,
            "sis_alert_ms": profiles[s_seq[-1].sis_alert_ms].code if s_seq[-1].sis_alert_ms >= 0 else None,
            "sis_suspended_not_deleted": s_seq[-1].sis_suspended_not_deleted,
            "entry_ban_active": s_seq[-1].entry_ban_active,
            "appeal_ms": profiles[s_seq[-1].appeal_ms].code if s_seq[-1].appeal_ms >= 0 else None,
            "has_ees_record": s_seq[-1].has_ees_record,
            "ees_clock_running": s_seq[-1].ees_clock_running,
            "legal_conflict": s_seq[-1].legal_conflict_triggered,
            "sys_data_err": s_seq[-1].system_data_error_triggered,
            "admin_friction": s_seq[-1].admin_friction_triggered,
        }
    return out


def audit_approved_integrity() -> Dict[str, Any]:
    """Verify MODEL/approved/v1.0 and v1.1 SHA256SUMS and absence of exploratory leaks."""
    results: Dict[str, Any] = {}
    for ver in ("v1.0", "v1.1"):
        base = REPO_ROOT / "MODEL" / "approved" / ver
        manifest_sha = base / "SHA256SUMS.txt"
        lines = [ln.strip() for ln in manifest_sha.read_text(encoding="utf-8").splitlines() if ln.strip()]
        ok_count = 0
        mismatches = []
        for ln in lines:
            expected_hex, fname = ln.split(None, 1)
            actual_hex = hashlib.sha256((base / fname.strip()).read_bytes()).hexdigest()
            if actual_hex == expected_hex:
                ok_count += 1
            else:
                mismatches.append(fname)
        results[ver] = {"total": len(lines), "ok": ok_count, "mismatches": mismatches}

    leaks = []
    for py_or_md in (REPO_ROOT / "MODEL" / "approved").rglob("*"):
        if py_or_md.is_file() and py_or_md.suffix in (".py", ".md", ".json"):
            txt = py_or_md.read_text(encoding="utf-8", errors="ignore")
            if "HYPOTHETICAL_PENDING_REVIEW" in txt or "dynamic_bmc" in txt:
                leaks.append(str(py_or_md))
    results["exploratory_leaks_in_approved"] = leaks
    return results


def audit_traces(traces: List[Dict[str, Any]], profiles: List[JurisdictionProfile]) -> Dict[str, Any]:
    """Audit all 192 exported traces in dynamic_bmc_traces_k1_to_k6.json."""
    c2i = _code_map(profiles)
    replay_failures = 0
    for tr in traces:
        ok, _, _ = replay_trace_python(_dict_to_s0(tr), _dict_to_events(tr), profiles)
        if not ok:
            replay_failures += 1

    cross_j_appeal = []
    extraterritorial_sis = []
    third_bilat_abuse = []
    non_competent_sync = []
    mc_or_exclave_pact = []
    exclave_teleport_pact = []
    remote_rp_grant = []
    landlocked_li_ext_entry = []
    athos_direct_ext = []
    carrier_no_airport_target = []
    apply_in_non_entry = []
    day0_ungrounded_sis = []

    art6_3_misclassified = []
    local_rp_misclassified = []
    blk_dir2004_tautology = []
    non_schengen_revoke_as_lawful = []
    cisa_with_sis_alert = []
    rp_holder_logged_in_ees = []

    reducible_by_depth: Dict[int, List[str]] = {2: [], 3: [], 4: [], 5: [], 6: []}
    non_lawful_counts_by_depth: Dict[int, int] = {1: 0, 2: 0, 3: 0, 4: 0, 5: 0, 6: 0}
    non_reducible_non_lawful: List[str] = []

    for tr in traces:
        tid = tr["trace_id"]
        k = tr["depth_k"]
        cat = tr["category"]
        cat_idx = CATEGORY_NAMES.index(cat)
        evs = tr["events"]
        sts = tr["states"]

        if cat_idx > 0:
            non_lawful_counts_by_depth[k] += 1

        for i, ev in enumerate(evs):
            sp = sts[i]
            sn = sts[i + 1]
            act = ev["act_name"]
            aj = ev["act_j_code"]
            aj_p = profiles[c2i[aj]]

            if act == "APPEAL_AND_JUDICIAL_SUSPENSION":
                valid_courts = {sp["sis_alert_ms_code"], sp["rp_ms_code"], sp["location_code"]} - {None}
                if aj not in valid_courts or aj in ("GR-ATHOS", "DK-FO", "NL-BQ", "NL-OCT", "DK-GL"):
                    cross_j_appeal.append((tid, aj, sp["sis_alert_ms_code"], sp["location_code"]))

            if act == "REVOKE_PERMIT_AND_SIS_ALERT":
                if aj != sp["rp_ms_code"] and aj != sp["location_code"]:
                    extraterritorial_sis.append((tid, aj, sp["location_code"], sp["actual_schengen_days"]))
                if not aj_p.is_full_schengen and sn["legal_conflict_triggered"] is False and cat == "LAWFUL_NORMAL_TRAJECTORY":
                    non_schengen_revoke_as_lawful.append((tid, aj))
                if not sp["rp_active"] and sp["actual_schengen_days"] == 0 and not sp["border_refused"] and aj_p.is_full_schengen:
                    day0_ungrounded_sis.append((tid, aj, sp["location_code"]))

            if act == "APPLY_RENEWAL_OR_PERMIT" and sp["non_entry_fiction_active"]:
                apply_in_non_entry.append((tid, aj))

            if act == "CARRIER_PRE_BOARD_CHECK" and aj in ("DE-BUSINGEN", "IT-CAMPIONE", "ES-LLIVIA", "GR-ATHOS", "LI"):
                carrier_no_airport_target.append((tid, sp["location_code"], aj))

            if act in ("EXIT_JURISDICTION", "WAIT_STAY", "RENEW_PASSPORT_TRANSLIT_DRIFT") and aj == "THIRD-BILAT":
                third_bilat_abuse.append((tid, act))

            if act == "SYNC_EU_DATABASES" and (not aj_p.is_ees_active or aj in ("ES-LLIVIA", "DE-BUSINGEN", "IT-CAMPIONE")):
                non_competent_sync.append((tid, aj))

            if act == "SCREENING_OR_ASYLUM_2024_PACT":
                if aj in ("MC", "DE-BUSINGEN", "IT-CAMPIONE", "ES-LLIVIA"):
                    mc_or_exclave_pact.append((tid, aj, sp["location_code"]))
                if aj_p.is_surrounded_exclave_requiring_non_home_transit and sp["location_code"] != aj_p.surrounding_transit_state:
                    exclave_teleport_pact.append((tid, sp["location_code"], aj))

            if act == "GRANT_RESIDENCE_PERMIT" and aj != sp["location_code"]:
                remote_rp_grant.append((tid, aj, sp["location_code"]))

            if act == "GRANT_CISA20_2_BILATERAL_EXT" and sp["sis_alert_active"]:
                cisa_with_sis_alert.append((tid, aj, sp["sis_alert_ms_code"]))

            if act == "ENTER_JURISDICTION":
                sp_p = profiles[c2i[sp["location_code"]]]
                if aj == "LI" and not sp_p.is_full_schengen:
                    landlocked_li_ext_entry.append((tid, sp["location_code"]))
                if aj == "GR-ATHOS" and sp["location_code"] != "GR":
                    athos_direct_ext.append((tid, sp["location_code"]))
                if sp["rp_active"] and sp["rp_is_uniform_art39"] and not sp["has_ees_record"] and sn["has_ees_record"]:
                    rp_holder_logged_in_ees.append((tid, sp["rp_ms_code"], sp["location_code"], aj))

        if cat == "LEGAL_CONFLICT_OR_UNLAWFUL_TRAJECTORY":
            last_ev = evs[-1]
            sp = sts[-2]
            if (
                last_ev["act_name"] == "ENTER_JURISDICTION"
                and last_ev["gainful_activity"]
                and tr["traveler_class"] == "ANNEX_II_VISA_EXEMPT"
                and not sp["sis_alert_active"]
            ):
                art6_3_misclassified.append(tid)
            if (
                last_ev["act_name"] == "ENTER_JURISDICTION"
                and sp["rp_active"]
                and not sp["rp_is_uniform_art39"]
                and sp["rp_ms_code"] != last_ev["act_j_code"]
                and not sp["provisional_active"]
                and not sp["sis_alert_active"]
            ):
                local_rp_misclassified.append((tid, sp["rp_ms_code"], last_ev["act_j_code"]))
            if (
                last_ev["act_name"] == "CARRIER_PRE_BOARD_CHECK"
                and tr["traveler_class"] == "DIR_2004_38_FAMILY_TCN"
                and not sp["rp_is_uniform_art39"]
            ):
                blk_dir2004_tautology.append(tid)

        if cat_idx > 0:
            s0 = _dict_to_s0(tr)
            e_objs = _dict_to_events(tr)
            reducible = False
            if k >= 2:
                for drop_i in range(k):
                    sub = e_objs[:drop_i] + e_objs[drop_i + 1 :]
                    curr = s0
                    ok = True
                    for ev in sub:
                        ok, nxt = step_python(curr, ev, profiles)
                        if not ok:
                            break
                        curr = nxt
                    if ok and classify_state_category_python(curr) == cat_idx:
                        reducible = True
                        break
            if reducible:
                reducible_by_depth[k].append(tid)
            else:
                non_reducible_non_lawful.append(tid)

    src = (DYN_BMC_DIR / "dynamic_bmc_engine.py").read_text(encoding="utf-8")
    logic_lines = "\n".join(src.splitlines()[370:1905])
    dead_timestamps = []
    for ts_name in (
        "t_application", "t_decision", "t_service", "t_issue",
        "t_sync_visible", "t_pre_board_check", "t_execution",
    ):
        dead_timestamps.append({
            "field": ts_name,
            "reads_in_rules": logic_lines.count(f"s.{ts_name}"),
            "writes_in_rules": logic_lines.count(f'"{ts_name}":'),
        })

    return {
        "total_traces": len(traces),
        "replay_failures": replay_failures,
        "cross_j_appeal": {"count": len(cross_j_appeal), "samples": cross_j_appeal[:6]},
        "extraterritorial_sis": {"count": len(extraterritorial_sis), "samples": extraterritorial_sis[:6]},
        "third_bilat_abuse": {"count": len(third_bilat_abuse), "samples": third_bilat_abuse[:6]},
        "non_competent_sync": {"count": len(non_competent_sync), "samples": non_competent_sync},
        "mc_or_exclave_pact": {"count": len(mc_or_exclave_pact), "samples": mc_or_exclave_pact[:6]},
        "exclave_teleport_pact": {"count": len(exclave_teleport_pact), "samples": exclave_teleport_pact[:6]},
        "remote_rp_grant": {"count": len(remote_rp_grant), "samples": remote_rp_grant},
        "cisa_with_sis_alert": {"count": len(cisa_with_sis_alert), "samples": cisa_with_sis_alert},
        "landlocked_li_ext_entry": {"count": len(landlocked_li_ext_entry), "samples": landlocked_li_ext_entry},
        "athos_direct_ext": {"count": len(athos_direct_ext), "samples": athos_direct_ext[:6]},
        "carrier_no_airport_target": {"count": len(carrier_no_airport_target), "samples": carrier_no_airport_target[:6]},
        "apply_in_non_entry": {"count": len(apply_in_non_entry), "samples": apply_in_non_entry[:6]},
        "day0_ungrounded_sis": {"count": len(day0_ungrounded_sis), "samples": day0_ungrounded_sis[:6]},
        "rp_holder_logged_in_ees": {"count": len(rp_holder_logged_in_ees), "samples": rp_holder_logged_in_ees},
        "art6_3_misclassified": {"count": len(art6_3_misclassified), "samples": art6_3_misclassified},
        "local_rp_misclassified": {"count": len(local_rp_misclassified), "samples": local_rp_misclassified},
        "blk_dir2004_tautology": {"count": len(blk_dir2004_tautology), "samples": blk_dir2004_tautology},
        "non_schengen_revoke_as_lawful": {"count": len(non_schengen_revoke_as_lawful), "samples": non_schengen_revoke_as_lawful},
        "reducible_non_lawful_by_depth": {
            f"k={k}": {
                "reducible": len(reducible_by_depth[k]),
                "total_non_lawful": non_lawful_counts_by_depth[k],
                "sample_ids": reducible_by_depth[k][:4],
            }
            for k in (2, 3, 4, 5, 6)
        },
        "non_reducible_non_lawful_count": len(non_reducible_non_lawful),
        "non_reducible_non_lawful_ids": non_reducible_non_lawful,
        "timestamp_read_write_audit": dead_timestamps,
    }


def run_z3_adversarial_probes(profiles: List[JurisdictionProfile]) -> List[Dict[str, Any]]:
    """Execute direct Z3 counterexample probes exposing defects in dynamic_bmc_engine.py."""
    c2i = _code_map(profiles)
    probes: List[Dict[str, Any]] = []

    probes.append(_run_z3_probe(
        "ATK22_cross_jurisdiction_judicial_suspension_DK_FO_on_ES_LLIVIA",
        k=3,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 5, e[1].act_j == c2i["ES-LLIVIA"],
            e[2].act == 6, e[2].act_j == c2i["DK-FO"],
            s[3].sis_alert_active,
        ],
    ))

    probes.append(_run_z3_probe(
        "ATK23_extraterritorial_SIS_by_ES_LLIVIA_while_traveler_in_IE",
        k=3,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 2, e[1].act_j == c2i["IE"],
            e[2].act == 5, e[2].act_j == c2i["ES-LLIVIA"],
            s[3].location == c2i["IE"],
            s[3].actual_schengen_days == 0,
            s[3].sis_alert_active,
            s[3].entry_ban_active,
        ],
    ))

    probes.append(_run_z3_probe(
        "ATK25_CISA20_2_rejected_for_ANNEX_I_control",
        k=2,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            s[0].traveler_class == 0,
            e[0].act == 1, e[0].act_j == c2i["AT"],
            e[1].act == 10, e[1].act_j == c2i["AT"],
        ],
    ))
    probes.append(_run_z3_probe(
        "ATK25_CISA20_2_granted_despite_active_SIS_alert_and_entry_ban",
        k=3,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["LT"],
            e[1].act == 5, e[1].act_j == c2i["LT"],
            e[2].act == 10, e[2].act_j == c2i["LT"],
            s[3].cisa_ext_active,
            s[3].sis_alert_active,
        ],
    ))

    probes.append(_run_z3_probe(
        "ATK25_2024_Pact_teleport_NL_OCT_to_DE_BUSINGEN_bypass_CH",
        k=2,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["NL-OCT"],
            e[1].act == 11, e[1].act_j == c2i["DE-BUSINGEN"],
            s[2].non_entry_fiction_active,
            s[2].eurodac_enrolled,
        ],
    ))
    probes.append(_run_z3_probe(
        "ATK25_2024_Pact_executed_by_non_EU_MC",
        k=1,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            e[0].act == 11, e[0].act_j == c2i["MC"],
        ],
    ))

    probes.append(_run_z3_probe(
        "ATK25_SYNC_by_NO_SJ_deletes_SIS_leaving_dangling_suspended_and_entry_ban",
        k=5,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["PT"],
            e[1].act == 4, e[1].act_j == c2i["PT"],
            e[2].act == 5, e[2].act_j == c2i["BG"],
            e[3].act == 6, e[3].act_j == c2i["SE"],
            e[4].act == 7, e[4].act_j == c2i["NO-SJ"],
            z3.Not(s[5].sis_alert_active),
            s[5].sis_suspended_not_deleted,
            s[5].entry_ban_active,
        ],
    ))

    # APPLY_RENEWAL overwrites t_issue at day 310 -> REVOKE at day 315 triggers false Dir 2024/1233 <=90d clash
    probes.append(_run_z3_probe(
        "ATK27_APPLY_RENEWAL_overwrites_t_issue_causing_false_SinglePermit_clash_at_315d",
        k=8,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["MT"],
            e[1].act == 4, e[1].act_j == c2i["MT"], e[1].dt == 0,
            e[2].act == 0, e[2].dt == 110,
            e[3].act == 1, e[3].act_j == c2i["IT"],
            e[4].act == 0, e[4].dt == 110,
            e[5].act == 1, e[5].act_j == c2i["MT"],
            e[6].act == 0, e[6].dt == 90,
            e[7].act == 3, e[7].act_j == c2i["MT"],
            s[8].t_issue == 310,
        ],
    ))
    probes.append(_run_z3_probe(
        "ATK27_non_monotonic_timestamps_t_service_lt_t_decision_and_t_exec_lt_t_decision",
        k=4,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["DK"],
            e[1].act == 5, e[1].act_j == c2i["DK"], e[1].dt == 0,
            e[2].act == 0, e[2].dt == 5,
            e[3].act == 4, e[3].act_j == c2i["DK"], e[3].dt == 5,
            s[4].t_service < s[4].t_decision,
            s[4].t_execution < s[4].t_issue,
        ],
    ))

    # Short-stay traveler who exits to THIRD-BILAT cannot WAIT_STAY outside Schengen at all
    probes.append(_run_z3_probe(
        "ATK27_short_stay_traveler_cannot_WAIT_STAY_outside_Schengen_to_roll_180d_window",
        k=4,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            s[0].traveler_class == 0, s[0].visa_type == 3,
            e[0].act == 1, e[0].act_j == c2i["FR"],
            e[1].act == 0, e[1].dt == 90,
            e[2].act == 2, e[2].act_j == c2i["THIRD-BILAT"],
            e[3].act == 0, e[3].act_j == c2i["THIRD-BILAT"], e[3].dt >= 90,
        ],
    ))
    # Even with RP allowing 100d wait outside Schengen, actual_schengen_days NEVER rolls off
    probes.append(_run_z3_probe(
        "ATK27_actual_schengen_days_never_rolls_off_after_100d_wait_outside_Schengen",
        k=6,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            s[0].traveler_class == 5, s[0].location == c2i["MC"],
            e[0].act == 4, e[0].act_j == c2i["MC"], e[0].dt == 0,
            e[1].act == 1, e[1].act_j == c2i["FR"],
            e[2].act == 0, e[2].dt == 80,
            e[3].act == 2, e[3].act_j == c2i["NL-OCT"],
            e[4].act == 0, e[4].dt == 100,
            e[5].act == 1, e[5].act_j == c2i["FR"],
            s[6].clock == 180,
            s[6].actual_schengen_days == 80,
        ],
    ))

    probes.append(_run_z3_probe(
        "ATK28_Art39_RP_holder_falsely_enrolled_in_EES_on_Schengen_entry",
        k=3,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            s[0].traveler_class == 5, s[0].location == c2i["MC"],
            e[0].act == 4, e[0].act_j == c2i["MC"],
            e[1].act == 2, e[1].act_j == c2i["NL-OCT"],
            e[2].act == 1, e[2].act_j == c2i["SK"],
            s[3].rp_active, s[3].rp_is_uniform_art39,
            s[3].has_ees_record, s[3].ees_clock_running,
        ],
    ))

    probes.append(_run_z3_probe(
        "ATK27_MC_RP_holder_stays_110d_in_CH_violating_CISA_Art21_90d_limit",
        k=3,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [
            s[0].traveler_class == 5, s[0].location == c2i["MC"],
            e[0].act == 4, e[0].act_j == c2i["MC"], e[0].dt == 0,
            e[1].act == 1, e[1].act_j == c2i["CH"],
            e[2].act == 0, e[2].act_j == c2i["CH"], e[2].dt == 110,
            _z3_category_expr(s[3], 0),
        ],
    ))

    probes.append(_run_z3_probe(
        "ATK29_k1_SYSTEM_DATA_ERROR_without_hygiene_check",
        k=1,
        profiles=profiles,
        extra_constraints_fn=lambda s, e: [_z3_category_expr(s[1], 2)],
        use_hygiene=False,
    ))

    return probes


def audit_manifest() -> Dict[str, Any]:
    """Compare dynamic_bmc_manifest.json claims against actual dynamic_bmc_engine.py code."""
    manifest = json.loads((EXPERIMENTS_DIR / "dynamic_bmc_manifest.json").read_text(encoding="utf-8"))
    agg = manifest["aggregate_counts"]
    per_depth = manifest["per_depth_results"]
    sum_sat = sum(c["sat_count"] for d in per_depth.values() for c in d["categories"].values())
    sum_unsat = sum(c["unsat_checks"] for d in per_depth.values() for c in d["categories"].values())
    sum_unk = sum(c["unknown_checks"] for d in per_depth.values() for c in d["categories"].values())
    return {
        "manifest_sat_matches_per_depth": agg["total_sat_witnesses"] == sum_sat,
        "manifest_unsat_matches_per_depth": agg["total_unsat_checks"] == sum_unsat,
        "manifest_unknown_matches_per_depth": agg["total_unknown_checks"] == sum_unk,
        "total_checks_exact": agg["total_solver_checks"] == sum_sat + sum_unsat + sum_unk,
        "sums": {"sat": sum_sat, "unsat": sum_unsat, "unknown": sum_unk},
        "t_cutover_present_in_state_fields": "t_cutover" in manifest["state_fields"],
        "t_cutover_present_in_timelines": "t_cutover" in manifest["variable_domains"]["separated_timelines"],
        "undisclosed_trailing_carrier_hygiene": "Implies(events[-1].act == 9, states[-1].carrier_blocked)"
        not in str(manifest["pruning_and_blocking_clauses"]["anti_padding_hygiene"]),
    }


def main() -> int:
    profiles = build_jurisdiction_profiles_50()
    traces = json.loads((EXPERIMENTS_DIR / "dynamic_bmc_traces_k1_to_k6.json").read_text(encoding="utf-8"))["traces"]

    approved = audit_approved_integrity()
    manifest_chk = audit_manifest()
    trace_chk = audit_traces(traces, profiles)
    z3_probes = run_z3_adversarial_probes(profiles)

    print("=== 1. APPROVED INTEGRITY & MANIFEST AUDIT ===")
    print(json.dumps({"approved_integrity": approved, "manifest_audit": manifest_chk}, indent=2))
    print("\n=== 2. TRACE AUDIT (192 TRACES) ===")
    for k_name, v_val in trace_chk.items():
        print(f"  {k_name}: {json.dumps(v_val)}")
    print("\n=== 3. Z3 ADVERSARIAL PROBES ===")
    for pr in z3_probes:
        print(f"  {pr['probe']} [k={pr['k']}] -> {pr['result'].upper()}")
        if pr["result"] == "sat":
            print(f"    replay_ok={pr['replay_ok']} class={pr['traveler_class']} init={pr['init_loc']} cat={pr['final_category']}")
            print(f"    steps={pr['steps']}")
            print(f"    flags={json.dumps(pr['final_flags'])}")

    assert approved["v1.0"]["ok"] == 7
    assert approved["v1.1"]["ok"] == 7
    assert approved["exploratory_leaks_in_approved"] == []
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
