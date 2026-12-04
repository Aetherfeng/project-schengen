#!/usr/bin/env python3
"""
Stage 2 Adversarial Red-Team Round-9 Re-Verification Harness
Target: MODEL/exploratory/dynamic_bmc/ v2 (commit b3a35df)
Re-verifies ALL 8 Round-8 disputes (DSP-030..DSP-037 / ATK-22..ATK-29)
and probes for new defects (ATK-30+).

WRITE BOUNDARY: Writes nothing outside round9_dynamic_bmc_reverification/.
"""

from __future__ import annotations

import ast
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import z3

REPO_ROOT = Path(__file__).resolve().parents[3]
DYN_BMC_DIR = REPO_ROOT / "MODEL" / "exploratory" / "dynamic_bmc"
FULL_SEARCH_DIR = REPO_ROOT / "MODEL" / "exploratory" / "full_search"
EXPERIMENTS_DIR = REPO_ROOT / "EXPERIMENTS" / "dynamic_bmc"

sys.path.insert(0, str(DYN_BMC_DIR))
sys.path.insert(0, str(FULL_SEARCH_DIR))

from dynamic_bmc_engine import (  # noqa: E402
    ACTION_NAMES,
    ACT_PROVENANCE_NAMES,
    CATEGORY_NAMES,
    EXTERNAL_THIRD_COUNTRY_IDX,
    HYGIENE_DISCLOSURE,
    INT_STATE_FIELDS,
    BOOL_STATE_FIELDS,
    STATE_FIELD_NAMES,
    TRAVELER_CLASS_NAMES,
    VISA_TYPE_NAMES,
    BMCJurisdictionProfile,
    EventStep,
    StateSnapshot,
    SymbolicEvent,
    SymbolicState,
    build_bmc_jurisdiction_profiles,
    classify_state_category_python,
    find_redundant_step_python,
    initial_state_valid_python,
    is_causally_irreducible,
    replay_trace_python,
    step_python,
    _extract_event,
    _extract_state,
    _z3_category_expr,
    _z3_hygiene_constraints,
    _z3_initial_constraints,
    _z3_step_constraints,
)


def _c2i(profiles: List[BMCJurisdictionProfile]) -> Dict[str, int]:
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


def _build_solver(
    k: int,
    profiles: List[BMCJurisdictionProfile],
    use_hygiene: bool = False,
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


def _probe(
    name: str,
    k: int,
    profiles: List[BMCJurisdictionProfile],
    constraints_fn,
    expected: str,
    use_hygiene: bool = False,
) -> Dict[str, Any]:
    solver, states, events = _build_solver(k, profiles, use_hygiene=use_hygiene)
    solver.add(*constraints_fn(states, events))
    res = solver.check()
    res_str = str(res)
    out: Dict[str, Any] = {
        "probe": name,
        "k": k,
        "expected": expected,
        "observed": res_str,
        "passed_expectation": (res_str == expected),
    }
    if res == z3.sat:
        m = solver.model()
        s_seq = [_extract_state(m, s) for s in states]
        e_seq = [_extract_event(m, e) for e in events]
        ok, _, errs = replay_trace_python(s_seq[0], e_seq, profiles)
        out["replay_ok"] = ok
        out["replay_errors"] = errs
        out["traveler_class"] = TRAVELER_CLASS_NAMES[s_seq[0].traveler_class]
        out["visa_type"] = VISA_TYPE_NAMES[s_seq[0].visa_type]
        out["init_loc"] = profiles[s_seq[0].location].code
        out["t_cutover"] = s_seq[0].t_cutover
        out["steps"] = [
            f"{ACTION_NAMES[ev.act]}({profiles[ev.act_j].code}, dt={ev.dt}, gainful={ev.gainful_activity})"
            for ev in e_seq
        ]
        out["final_category"] = CATEGORY_NAMES[classify_state_category_python(s_seq[-1])]
        out["final_state_excerpt"] = {
            "clock": s_seq[-1].clock,
            "location": profiles[s_seq[-1].location].code,
            "actual_schengen_days": s_seq[-1].actual_schengen_days,
            "other_schengen_ms_days": s_seq[-1].other_schengen_ms_days,
            "days_outside_schengen_continuous": s_seq[-1].days_outside_schengen_continuous,
            "ees_recorded_days": s_seq[-1].ees_recorded_days,
            "has_ees_record": s_seq[-1].has_ees_record,
            "ees_clock_running": s_seq[-1].ees_clock_running,
            "ees_exempt_in_db": s_seq[-1].ees_exempt_in_db,
            "rp_active": s_seq[-1].rp_active,
            "rp_ms": profiles[s_seq[-1].rp_ms].code if s_seq[-1].rp_ms >= 0 else None,
            "sis_alert_active": s_seq[-1].sis_alert_active,
            "sis_alert_ms": profiles[s_seq[-1].sis_alert_ms].code if s_seq[-1].sis_alert_ms >= 0 else None,
            "sis_suspended_not_deleted": s_seq[-1].sis_suspended_not_deleted,
            "judicial_suspension_served": s_seq[-1].judicial_suspension_served,
            "appeal_pending": s_seq[-1].appeal_pending,
            "entry_ban_active": s_seq[-1].entry_ban_active,
            "cisa_ext_active": s_seq[-1].cisa_ext_active,
            "unlawful_activity": s_seq[-1].unlawful_activity,
            "actual_overstay": s_seq[-1].actual_overstay,
            "ees_overstay_flag": s_seq[-1].ees_overstay_flag,
            "stranded_no_reentry": s_seq[-1].stranded_no_reentry,
            "admin_friction_triggered": s_seq[-1].admin_friction_triggered,
            "system_data_error_triggered": s_seq[-1].system_data_error_triggered,
            "legal_conflict_triggered": s_seq[-1].legal_conflict_triggered,
        }
    return out


# ---------------------------------------------------------------------------
# Generalized Causal Minimality Analyzer (ATK-26 / ATK-30)
# ---------------------------------------------------------------------------

def _replay_without_provenance_check(
    s0: StateSnapshot,
    events: List[EventStep],
    profiles: List[BMCJurisdictionProfile],
) -> Optional[StateSnapshot]:
    if not initial_state_valid_python(s0, profiles):
        return None
    curr = s0
    for idx, ev in enumerate(events, start=1):
        ev_step = EventStep(idx, ev.act, ev.act_j, ev.dt, ev.gainful_activity, 0)
        ok, nxt = step_python(curr, ev_step, profiles)
        if not ok:
            return None
        curr = nxt
    return curr


def analyze_generalized_reducibility(
    tr: Dict[str, Any],
    profiles: List[BMCJurisdictionProfile],
) -> Optional[Dict[str, Any]]:
    """
    Independent adversarial minimality test going BEYOND frozen-parameter single-step deletion.
    Checks whether a strictly shorter valid trajectory (< k steps) from a valid S[0]
    (preserving traveler_class, visa_type, t_cutover, and initial boolean flags) achieves
    the exact same final outcome category via:
      1. Exact single-step deletion (same as v2 find_redundant_step_python)
      2. Single-step deletion + shifting subsequent steps' location-locked act_j to prior loc
         (catches location-detour / ping-pong / exclave-detour padding)
      3. Dropping 2-step ping-pong or detour pairs (e.g. ENTER(BG)->EXIT(CY) or ENTER(MC)->ENTER(FR))
      4. Consolidating split dt (adding dropped dt onto remaining WAIT_STAY or setting WAIT_STAY dt=91)
      5. Dropping initial EXIT(EXTERNAL_THIRD_COUNTRY) when starting directly at EXTERNAL_THIRD_COUNTRY is valid S[0]
    """
    k = tr["depth_k"]
    cat_idx = CATEGORY_NAMES.index(tr["category"])
    if cat_idx == 0 or k <= 1:
        return None

    s0 = _dict_to_s0(tr)
    events = _dict_to_events(tr)
    c2i = _c2i(profiles)

    # 1. Exact single-step deletion (should be None in v2)
    v2_red = find_redundant_step_python(s0, events, profiles, cat_idx)
    if v2_red is not None:
        return {"method": "exact_single_step_delete", "dropped_step": v2_red + 1, "reduced_k": k - 1}

    # 2. Delete step i and adapt location-locked act_j on subsequent steps (plus optional dt merge)
    for drop_i in range(k):
        # Compute state right before drop_i
        pre_s = _replay_without_provenance_check(s0, events[:drop_i], profiles)
        if pre_s is None:
            continue
        dropped = events[drop_i]
        # Candidate variants of suffix events[drop_i+1:]:
        # (a) replace act_j == dropped.act_j with pre_s.location
        # (b) also try merging dropped.dt onto any remaining WAIT_STAY or last dt-step
        suffix_raw = events[drop_i + 1 :]
        adapted_suffixes: List[Tuple[str, List[EventStep]]] = []

        # Variant A: shift act_j from dropped.act_j -> pre_s.location
        s_shift = [
            EventStep(
                ev.step_idx,
                ev.act,
                pre_s.location if ev.act_j == dropped.act_j else ev.act_j,
                ev.dt,
                ev.gainful_activity,
                ev.act_provenance,
            )
            for ev in suffix_raw
        ]
        adapted_suffixes.append(("delete_step_shift_loc", s_shift))

        # Variant B: if dropped had dt > 0 or remaining has WAIT_STAY, try dt consolidation (sum or 91)
        for base_label, base_suf in [("delete_step_keep_loc", suffix_raw), ("delete_step_shift_loc", s_shift)]:
            for idx_w, ev_w in enumerate(base_suf):
                if ev_w.act == 0:  # WAIT_STAY
                    for new_dt in sorted({ev_w.dt + dropped.dt, 91, 92, 95}):
                        if 1 <= new_dt <= 180 and new_dt != ev_w.dt:
                            mod = list(base_suf)
                            mod[idx_w] = EventStep(
                                ev_w.step_idx, ev_w.act, ev_w.act_j, new_dt, ev_w.gainful_activity, ev_w.act_provenance
                            )
                            adapted_suffixes.append((f"{base_label}_merge_dt({ev_w.dt}->{new_dt})", mod))

        # Variant C: if dropped was after a WAIT_STAY in prefix, try merging dropped.dt onto prefix WAIT_STAY
        prefix = events[:drop_i]
        for idx_pw, ev_pw in enumerate(prefix):
            if ev_pw.act == 0:
                for new_dt in sorted({ev_pw.dt + dropped.dt, 91, 92}):
                    if 1 <= new_dt <= 180 and new_dt != ev_pw.dt:
                        mod_pre = list(prefix)
                        mod_pre[idx_pw] = EventStep(
                            ev_pw.step_idx, ev_pw.act, ev_pw.act_j, new_dt, ev_pw.gainful_activity, ev_pw.act_provenance
                        )
                        for base_label, base_suf in [("delete_step_keep_loc", suffix_raw), ("delete_step_shift_loc", s_shift)]:
                            cand = mod_pre + base_suf
                            fin = _replay_without_provenance_check(s0, cand, profiles)
                            if fin is not None and classify_state_category_python(fin) == cat_idx:
                                return {
                                    "method": f"{base_label}_merge_prefix_dt({ev_pw.dt}->{new_dt})",
                                    "dropped_step": drop_i + 1,
                                    "dropped_action": f"{ACTION_NAMES[dropped.act]}({profiles[dropped.act_j].code}, dt={dropped.dt})",
                                    "reduced_k": len(cand),
                                    "reduced_chain": [f"{ACTION_NAMES[e.act]}({profiles[e.act_j].code}, dt={e.dt})" for e in cand],
                                }

        # Variant C: if dropped was WAIT_STAY(dt) and a prior step had dt=0 (like GRANT_RP), try shifting dt
        for label, suf in adapted_suffixes:
            cand = events[:drop_i] + suf
            fin = _replay_without_provenance_check(s0, cand, profiles)
            if fin is not None and classify_state_category_python(fin) == cat_idx:
                return {
                    "method": label,
                    "dropped_step": drop_i + 1,
                    "dropped_action": f"{ACTION_NAMES[dropped.act]}({profiles[dropped.act_j].code}, dt={dropped.dt})",
                    "reduced_k": len(cand),
                    "reduced_chain": [f"{ACTION_NAMES[e.act]}({profiles[e.act_j].code}, dt={e.dt})" for e in cand],
                }

    # 3. Drop S[0]-origin detour: S[0] at UK-GI followed by E[1]=EXIT(EXTERNAL_THIRD_COUNTRY) -> start at EXTERNAL
    if (
        s0.location != EXTERNAL_THIRD_COUNTRY_IDX
        and events[0].act == 2
        and events[0].act_j == EXTERNAL_THIRD_COUNTRY_IDX
    ):
        alt_s0_dict = {fn: getattr(s0, fn) for fn in STATE_FIELD_NAMES}
        alt_s0_dict["location"] = EXTERNAL_THIRD_COUNTRY_IDX
        alt_s0 = StateSnapshot(**alt_s0_dict)
        fin = _replay_without_provenance_check(alt_s0, events[1:], profiles)
        if fin is not None and classify_state_category_python(fin) == cat_idx:
            return {
                "method": "drop_s0_exit_detour_start_at_external",
                "dropped_step": 1,
                "dropped_action": f"{ACTION_NAMES[events[0].act]}({profiles[events[0].act_j].code})",
                "reduced_k": k - 1,
                "reduced_chain": [f"{ACTION_NAMES[e.act]}({profiles[e.act_j].code}, dt={e.dt})" for e in events[1:]],
            }

    # 4. Drop 2-step inert detour / ping-pong pairs (i, i+1)
    if k >= 3:
        for i in range(k - 1):
            pre_s = _replay_without_provenance_check(s0, events[:i], profiles)
            if pre_s is None:
                continue
            rem = events[:i] + events[i + 2 :]
            # Try both raw remaining and shifting act_j back to pre_s.location if needed, plus dt=91 on WAIT_STAY
            variants = [
                ("drop_2step_detour", rem),
                (
                    "drop_2step_detour_shift_loc",
                    events[:i] + [
                        EventStep(ev.step_idx, ev.act, pre_s.location if ev.act_j == events[i + 1].act_j else ev.act_j, ev.dt, ev.gainful_activity, ev.act_provenance)
                        for ev in events[i + 2 :]
                    ],
                ),
            ]
            for label, cand in list(variants):
                for idx_w, ev_w in enumerate(cand):
                    if ev_w.act == 0:
                        for new_dt in (91, 92):
                            if ev_w.dt != new_dt:
                                mod = list(cand)
                                mod[idx_w] = EventStep(ev_w.step_idx, ev_w.act, ev_w.act_j, new_dt, ev_w.gainful_activity, ev_w.act_provenance)
                                variants.append((f"{label}_dt({ev_w.dt}->{new_dt})", mod))
            for label, cand in variants:
                fin = _replay_without_provenance_check(s0, cand, profiles)
                if fin is not None and classify_state_category_python(fin) == cat_idx:
                    return {
                        "method": label,
                        "dropped_steps": [i + 1, i + 2],
                        "dropped_actions": [
                            f"{ACTION_NAMES[events[i].act]}({profiles[events[i].act_j].code}, dt={events[i].dt})",
                            f"{ACTION_NAMES[events[i + 1].act]}({profiles[events[i + 1].act_j].code}, dt={events[i + 1].dt})",
                        ],
                        "reduced_k": len(cand),
                        "reduced_chain": [f"{ACTION_NAMES[e.act]}({profiles[e.act_j].code}, dt={e.dt})" for e in cand],
                    }

    # 5. Drop 3-step detour (e.g., FR -> ES-LLIVIA -> FR -> REVOKE(FR,4) -> EXIT(AD) -> WAIT(AD,89) -> ENTER(FR)->EXIT(AD)->WAIT(AD,91))
    if k >= 4:
        for i in range(1, k - 3):
            rem = events[:i] + events[i + 3 :]
            for idx_w, ev_w in enumerate(rem):
                if ev_w.act == 0:
                    for new_dt in (91,):
                        mod = list(rem)
                        mod[idx_w] = EventStep(ev_w.step_idx, ev_w.act, ev_w.act_j, new_dt, ev_w.gainful_activity, ev_w.act_provenance)
                        fin = _replay_without_provenance_check(s0, mod, profiles)
                        if fin is not None and classify_state_category_python(fin) == cat_idx:
                            return {
                                "method": "drop_3step_detour_and_consolidate_wait",
                                "dropped_steps": [i + 1, i + 2, i + 3],
                                "reduced_k": len(mod),
                                "reduced_chain": [f"{ACTION_NAMES[e.act]}({profiles[e.act_j].code}, dt={e.dt})" for e in mod],
                            }

    return None


# ---------------------------------------------------------------------------
# Trace Corpus & Timestamp & Manifest & Approved SHA-256 Audits
# ---------------------------------------------------------------------------

def audit_trace_corpus(traces: List[Dict[str, Any]], profiles: List[BMCJurisdictionProfile]) -> Dict[str, Any]:
    c2i = _c2i(profiles)
    replay_failures: List[str] = []
    v2_reducible_anomalies: List[str] = []
    generalized_reducible_anomalies: List[Dict[str, Any]] = []
    third_bilat_hits: List[str] = []
    cross_j_appeals: List[Tuple[str, str, Any]] = []
    extraterritorial_sis: List[Tuple[str, str, str]] = []
    cross_ms_syncs: List[Tuple[str, str, Any, Any]] = []
    pact_incompetent: List[Tuple[str, str]] = []
    carrier_incompetent: List[Tuple[str, str]] = []
    rp_holder_ees_enrolled: List[Tuple[str, str, str]] = []
    other_ms_overstay_lawful: List[str] = []
    unlawful_cisa_grants: List[Tuple[str, str]] = []
    revoked_rp_missed_ees_window: List[Tuple[str, int]] = []
    cy_multi_visa_false_stranded: List[str] = []

    for tr in traces:
        tid = tr["trace_id"]
        s0 = _dict_to_s0(tr)
        evs = _dict_to_events(tr)
        ok, py_states, errs = replay_trace_python(s0, evs, profiles)
        if not ok:
            replay_failures.append(f"{tid}: {errs}")

        cat_idx = CATEGORY_NAMES.index(tr["category"])
        if cat_idx > 0:
            if not is_causally_irreducible(s0, evs, profiles, cat_idx):
                v2_reducible_anomalies.append(tid)
            gen_red = analyze_generalized_reducibility(tr, profiles)
            if gen_red is not None:
                generalized_reducible_anomalies.append({"trace_id": tid, "depth_k": tr["depth_k"], "category": tr["category"], **gen_red})

        raw_txt = json.dumps(tr)
        if "THIRD-BILAT" in raw_txt:
            third_bilat_hits.append(tid)

        for i, ev in enumerate(tr["events"]):
            sp = tr["states"][i]
            sn = tr["states"][i + 1]
            act = ev["act_name"]
            aj = ev["act_j_code"]
            aj_p = profiles[c2i[aj]]

            if act == "APPEAL_AND_JUDICIAL_SUSPENSION":
                if sp["sis_alert_active"] and aj != sp["sis_alert_ms_code"]:
                    cross_j_appeals.append((tid, aj, sp["sis_alert_ms_code"]))
                if aj in ("GR-ATHOS", "DK-FO", "NL-BQ", "DE-BUSINGEN", "IT-CAMPIONE", "ES-LLIVIA", "EXTERNAL_THIRD_COUNTRY"):
                    cross_j_appeals.append((tid, aj, "NON_COMPETENT"))

            if act == "REVOKE_PERMIT_AND_SIS_ALERT":
                if not aj_p.is_sis_sovereign_state:
                    extraterritorial_sis.append((tid, aj, "NON_SOVEREIGN"))
                has_rp = sp["rp_active"] and sp["rp_is_uniform_art39"] and sp["rp_ms_code"] == aj
                has_terr = sp["location_code"] == aj and (sp["actual_overstay"] or sp["unlawful_activity"])
                if not (has_rp or has_terr):
                    extraterritorial_sis.append((tid, aj, sp["location_code"]))

            if act == "SYNC_EU_DATABASES":
                if sp["rp_active"] and sp["rp_ms_code"] and aj != sp["rp_ms_code"]:
                    cross_ms_syncs.append((tid, aj, sp["rp_ms_code"], sp["sis_alert_ms_code"]))
                if sp["sis_prior_consultation_needed"] and aj not in (sp["sis_alert_ms_code"], sp["rp_ms_code"]):
                    cross_ms_syncs.append((tid, aj, sp["rp_ms_code"], sp["sis_alert_ms_code"]))

            if act == "SCREENING_OR_ASYLUM_2024_PACT" and not aj_p.is_pact_competent_ms:
                pact_incompetent.append((tid, aj))

            if act == "CARRIER_PRE_BOARD_CHECK" and not aj_p.has_external_air_sea_border:
                carrier_incompetent.append((tid, aj))

            if act == "ENTER_JURISDICTION" and not sn["border_refused"] and not sn["border_refused_lawful"]:
                if sp["rp_active"] and sp["rp_is_uniform_art39"] and not sp["has_ees_record"] and sn["has_ees_record"]:
                    rp_holder_ees_enrolled.append((tid, sp["rp_ms_code"], aj))

            if act == "GRANT_CISA20_2_BILATERAL_EXT" and sp["unlawful_activity"]:
                unlawful_cisa_grants.append((tid, aj))

            if act == "WAIT_STAY" and not sp["rp_active"] and sp["rp_revoked"] and not sp["admin_friction_triggered"] and sn["admin_friction_triggered"]:
                if sp["ees_pending_sync_deadline"] != -1 and not sp["ees_exempt_in_db"]:
                    revoked_rp_missed_ees_window.append((tid, sn["clock"]))

            if (
                act == "CARRIER_PRE_BOARD_CHECK"
                and tr["initial_visa_type"] == "UNIFORM_C_MULTI_ENTRY"
                and sp["visa_entries_remaining"] > 0
                and sn["stranded_no_reentry"]
                and sn["legal_conflict_triggered"]
            ):
                cy_multi_visa_false_stranded.append(tid)

        if tr["states"][-1]["other_schengen_ms_days"] > 90 and tr["category"] == "LAWFUL_NORMAL_TRAJECTORY":
            other_ms_overstay_lawful.append(tid)

    return {
        "total_traces": len(traces),
        "anomaly_traces": sum(1 for t in traces if t["category"] != "LAWFUL_NORMAL_TRAJECTORY"),
        "replay_failures": replay_failures,
        "v2_reducible_anomalies": v2_reducible_anomalies,
        "generalized_reducible_count": len(generalized_reducible_anomalies),
        "generalized_reducible_samples": generalized_reducible_anomalies,
        "third_bilat_hits": third_bilat_hits,
        "cross_j_appeals": cross_j_appeals,
        "extraterritorial_sis": extraterritorial_sis,
        "cross_ms_syncs": cross_ms_syncs,
        "pact_incompetent": pact_incompetent,
        "carrier_incompetent": carrier_incompetent,
        "rp_holder_ees_enrolled": rp_holder_ees_enrolled,
        "other_ms_overstay_lawful": other_ms_overstay_lawful,
        "unlawful_cisa_grants": unlawful_cisa_grants,
        "revoked_rp_missed_ees_window": revoked_rp_missed_ees_window,
        "cy_multi_visa_false_stranded": cy_multi_visa_false_stranded,
    }


def audit_9_timestamps_and_paths() -> Dict[str, Any]:
    engine_path = DYN_BMC_DIR / "dynamic_bmc_engine.py"
    runner_path = DYN_BMC_DIR / "run_dynamic_bmc.py"
    prof_path = FULL_SEARCH_DIR / "jurisdiction_profiles_50.py"

    engine_src = engine_path.read_text(encoding="utf-8")
    runner_src = runner_path.read_text(encoding="utf-8")
    prof_src = prof_path.read_text(encoding="utf-8")

    # Slice strictly inside _z3_step_constraints and _z3_advance_time / _z3_has_lawful_stay_for_wait
    lines = engine_src.splitlines()
    z3_rules_src = "\n".join(lines[1898:2725])
    py_rules_src = "\n".join(lines[638:1524])

    timestamps = [
        "clock", "t_application", "t_decision", "t_service", "t_issue",
        "t_sync_visible", "t_pre_board_check", "t_cutover", "t_execution",
    ]
    ts_audit = {}
    for ts in timestamps:
        ts_audit[ts] = {
            "z3_reads": z3_rules_src.count(f"s.{ts}") + (z3_rules_src.count("new_clock") if ts == "clock" else 0),
            "z3_writes": z3_rules_src.count(f'"{ts}":'),
            "py_reads": py_rules_src.count(f"s.{ts}") + (py_rules_src.count("new_clock") if ts == "clock" else 0),
            "py_writes": py_rules_src.count(f'"{ts}":'),
        }

    # Check whether APPLY_RENEWAL_OR_PERMIT (act 3) writes t_issue
    apply_block = "\n".join(lines[2370:2400])
    apply_writes_t_issue = '"t_issue"' in apply_block

    return {
        "timestamps": ts_audit,
        "apply_renewal_writes_t_issue": apply_writes_t_issue,
        "hardcoded_abs_path_in_dynamic_bmc_engine": "/home/coder/workspace" in engine_src,
        "hardcoded_abs_path_in_run_dynamic_bmc": "/home/coder/workspace" in runner_src,
        "hardcoded_abs_path_in_jurisdiction_profiles_50": "/home/coder/workspace" in prof_src,
    }


def audit_manifest_and_approved(traces: List[Dict[str, Any]]) -> Dict[str, Any]:
    manifest = json.loads((EXPERIMENTS_DIR / "dynamic_bmc_manifest.json").read_text(encoding="utf-8"))
    agg = manifest["aggregate_counts"]
    per_depth = manifest["per_depth_results"]
    sum_sat = sum(c["sat_count"] for d in per_depth.values() for c in d["categories"].values())
    sum_raw = sum(c["raw_sat_candidates"] for d in per_depth.values() for c in d["categories"].values())
    sum_rej = sum(c["rejected_reducible_count"] for d in per_depth.values() for c in d["categories"].values())
    sum_unsat = sum(c["unsat_checks"] for d in per_depth.values() for c in d["categories"].values())
    sum_unk = sum(c["unknown_checks"] for d in per_depth.values() for c in d["categories"].values())

    approved: Dict[str, Any] = {}
    for ver in ("v1.0", "v1.1"):
        base = REPO_ROOT / "MODEL" / "approved" / ver
        lines = [ln.strip() for ln in (base / "SHA256SUMS.txt").read_text(encoding="utf-8").splitlines() if ln.strip()]
        ok_cnt = 0
        bad: List[str] = []
        for ln in lines:
            exp_hex, fname = ln.split(None, 1)
            act_hex = hashlib.sha256((base / fname.strip()).read_bytes()).hexdigest()
            if act_hex == exp_hex:
                ok_cnt += 1
            else:
                bad.append(fname)
        approved[ver] = {"ok": ok_cnt, "total": len(lines), "mismatches": bad}

    leaks = []
    for p in (REPO_ROOT / "MODEL" / "approved").rglob("*"):
        if p.is_file() and p.suffix in (".py", ".md", ".json"):
            txt = p.read_text(encoding="utf-8", errors="ignore")
            if "HYPOTHETICAL_PENDING_REVIEW" in txt or "dynamic_bmc" in txt:
                leaks.append(str(p.relative_to(REPO_ROOT)))

    return {
        "manifest_counts_exact": (
            agg["total_sat_witnesses"] == sum_sat == len(traces)
            and agg["total_raw_sat_candidates"] == sum_raw
            and agg["total_rejected_reducible"] == sum_rej
            and agg["total_unsat_checks"] == sum_unsat
            and agg["total_unknown_checks"] == sum_unk
            and agg["total_solver_checks"] == sum_raw + sum_unsat + sum_unk
            and sum_raw - sum_rej == sum_sat
        ),
        "sums": {
            "sat": sum_sat,
            "raw": sum_raw,
            "rejected": sum_rej,
            "unsat": sum_unsat,
            "unknown": sum_unk,
            "total_checks": agg["total_solver_checks"],
        },
        "third_bilat_in_manifest": "THIRD-BILAT" in json.dumps(manifest),
        "hygiene_disclosure_count": len(manifest["pruning_and_blocking_clauses"]["anti_padding_hygiene"]),
        "hygiene_disclosure_matches_engine": manifest["pruning_and_blocking_clauses"]["anti_padding_hygiene"] == list(HYGIENE_DISCLOSURE),
        "termination_reasons_present": sorted({c["termination_reason"] for d in per_depth.values() for c in d["categories"].values()}),
        "approved_sha256": approved,
        "exploratory_leaks_in_approved": leaks,
    }


# ---------------------------------------------------------------------------
# Z3 Adversarial Probes (ATK-22..ATK-29 re-runs + ATK-30..ATK-33 new)
# ---------------------------------------------------------------------------

def run_z3_probes(profiles: List[BMCJurisdictionProfile]) -> List[Dict[str, Any]]:
    c2i = _c2i(profiles)
    probes: List[Dict[str, Any]] = []

    # ATK-22 (DSP-030): Unrelated MS (SE), non-EU OCT (DK-FO, NL-BQ), or GR-ATHOS suspending another state's SIS alert -> UNSAT
    probes.append(_probe(
        "ATK22_SE_suspends_BG_SIS_alert",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["BG"],
            e[1].act == 5, e[1].act_j == c2i["BG"],
            e[2].act == 6, e[2].act_j == c2i["SE"],
            s[2].sis_alert_active,
        ],
    ))
    probes.append(_probe(
        "ATK22_DK_FO_or_NL_BQ_or_GR_ATHOS_suspends_any_SIS_alert",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[1].act == 5,
            e[2].act == 6,
            z3.Or(e[2].act_j == c2i["DK-FO"], e[2].act_j == c2i["NL-BQ"], e[2].act_j == c2i["GR-ATHOS"]),
            s[2].sis_alert_active,
        ],
    ))
    probes.append(_probe(
        "ATK22_any_actj_ne_sis_alert_ms_appeals_active_SIS",
        k=4, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[2].sis_alert_active,
            e[2].act == 6,
            e[2].act_j != s[2].sis_alert_ms,
        ],
    ))

    # ATK-23 (DSP-031): Extraterritorial unilateral Day-0 SIS alert with 0 days in act_j and no permit in act_j -> UNSAT
    probes.append(_probe(
        "ATK23_extraterritorial_day0_SIS_alert_no_permit_0days",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[2].act == 5,
            s[2].location != e[2].act_j,
            z3.Not(z3.And(s[2].rp_active, s[2].rp_ms == e[2].act_j)),
            s[2].actual_schengen_days == 0,
        ],
    ))
    probes.append(_probe(
        "ATK23_extraterritorial_SIS_even_after_entry_to_other_MS",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["FR"],
            e[1].act == 2, e[1].act_j == c2i["IE"],
            e[2].act == 5, e[2].act_j == c2i["DE"],
            s[2].location == c2i["IE"],
            z3.Not(z3.And(s[2].rp_active, s[2].rp_ms == c2i["DE"])),
        ],
    ))

    # ATK-24 (DSP-032): Slot 49 (EXTERNAL_THIRD_COUNTRY) cannot execute sovereign/physical-entry acts
    probes.append(_probe(
        "ATK24_slot49_cannot_be_target_of_non_EXIT_sovereign_or_entry_acts",
        k=2, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[1].act_j == EXTERNAL_THIRD_COUNTRY_IDX,
            z3.Or(e[1].act == 1, e[1].act == 3, e[1].act == 4, e[1].act == 5, e[1].act == 6, e[1].act == 7, e[1].act == 9, e[1].act == 10, e[1].act == 11),
        ],
    ))

    # ATK-25 (DSP-033): Competence & topology checks
    probes.append(_probe(
        "ATK25_Pact_in_MC_or_exclaves_or_GR_ATHOS",
        k=2, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 11,
            z3.Or(
                e[0].act_j == c2i["MC"],
                e[0].act_j == c2i["DE-BUSINGEN"],
                e[0].act_j == c2i["IT-CAMPIONE"],
                e[0].act_j == c2i["ES-LLIVIA"],
                e[0].act_j == c2i["GR-ATHOS"],
            ),
        ],
    ))
    probes.append(_probe(
        "ATK25_exclave_teleport_bypassing_CH_or_FR",
        k=2, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[1].act == 1,
            z3.Or(
                z3.And(e[1].act_j == c2i["DE-BUSINGEN"], s[1].location != c2i["CH"]),
                z3.And(e[1].act_j == c2i["IT-CAMPIONE"], s[1].location != c2i["CH"]),
                z3.And(e[1].act_j == c2i["ES-LLIVIA"], s[1].location != c2i["FR"]),
            ),
        ],
    ))
    probes.append(_probe(
        "ATK25_GRANT_RP_remote_or_while_SIS_active",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[2].act == 4,
            z3.Or(e[2].act_j != s[2].location, s[2].sis_alert_active),
        ],
    ))
    probes.append(_probe(
        "ATK25_SYNC_in_NO_SJ_or_IE_or_leaves_stale_SIS_flags",
        k=4, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[3].act == 7,
            z3.Or(
                e[3].act_j == c2i["NO-SJ"],
                e[3].act_j == c2i["IE"],
                z3.And(z3.Not(s[4].sis_alert_active), z3.Or(s[4].sis_suspended_not_deleted, s[4].entry_ban_active, s[4].sis_alert_ms != -1)),
            ),
        ],
    ))
    probes.append(_probe(
        "ATK25_CISA20_2_AnnexI_or_active_SIS_or_over180d",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            z3.Or(
                z3.And(s[0].traveler_class == 0, e[1].act == 10),
                z3.And(e[2].act == 10, z3.Or(s[2].sis_alert_active, s[2].entry_ban_active)),
                z3.And(s[2].cisa_ext_active, e[2].act == 0, s[3].actual_schengen_days > 180, _z3_category_expr(s[3], 0)),
            )
        ],
    ))
    probes.append(_probe(
        "ATK25_CARRIER_to_LI_MC_ATHOS_or_exclaves",
        k=1, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 9,
            z3.Or(
                e[0].act_j == c2i["LI"],
                e[0].act_j == c2i["MC"],
                e[0].act_j == c2i["GR-ATHOS"],
                e[0].act_j == c2i["DE-BUSINGEN"],
                e[0].act_j == c2i["IT-CAMPIONE"],
                e[0].act_j == c2i["ES-LLIVIA"],
            ),
        ],
    ))

    # ATK-27 (DSP-035): Timestamps, 90/180 reset, CISA Art. 21(1)
    probes.append(_probe(
        "ATK27_APPLY_RENEWAL_mutates_t_issue_or_t_service_lt_t_decision",
        k=4, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            z3.Or(
                z3.And(e[3].act == 3, s[4].t_issue != s[3].t_issue),
                z3.And(s[4].t_service != -1, s[4].t_decision != -1, s[4].t_service < s[4].t_decision),
            )
        ],
    ))
    probes.append(_probe(
        "ATK27_rolling_90_180_reset_after_90d_outside_Schengen",
        k=5, profiles=profiles, expected="sat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 0, s[0].visa_type == 3,
            e[0].act == 1, e[0].act_j == c2i["FR"],
            e[1].act == 0, e[1].dt == 80,
            e[2].act == 2, e[2].act_j == EXTERNAL_THIRD_COUNTRY_IDX,
            e[3].act == 0, e[3].dt == 90,
            e[4].act == 1, e[4].act_j == c2i["FR"],
            s[5].actual_schengen_days == 0,
            s[5].ees_recorded_days == 0,
            _z3_category_expr(s[5], 0),
        ],
    ))
    probes.append(_probe(
        "ATK27_CISA_Art21_1_gt90d_in_other_Schengen_MS_cannot_be_LAWFUL",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["MT"],
            e[1].act == 3, e[1].act_j == c2i["MT"],
            e[2].act == 4, e[2].act_j == c2i["MT"],
            e[3].act == 1, e[3].act_j == c2i["CH"],
            e[4].act == 0, e[4].dt == 95,
            s[5].other_schengen_ms_days > 90,
            _z3_category_expr(s[5], 0),
        ],
    ))

    # ATK-28 (DSP-036): EES Art. 2(3)(a) exemption for Art. 39 uniform RP holders
    probes.append(_probe(
        "ATK28_Art39_RP_holder_enrolled_in_EES_on_Schengen_entry",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["FR"],
            e[1].act == 3, e[1].act_j == c2i["FR"],
            e[2].act == 4, e[2].act_j == c2i["FR"],
            e[3].act == 2, e[3].act_j == EXTERNAL_THIRD_COUNTRY_IDX,
            e[4].act == 1, e[4].act_j == c2i["SK"],
            s[5].rp_active, s[5].rp_is_uniform_art39,
            s[5].ees_clock_running,
        ],
    ))

    # --- NEW ADVERSARIAL ATTACKS (ATK-31..ATK-33) ---

    # ATK-31A: Unrelated MS (SE) deletes BG's SIS alert & entry ban during PT prior consultation AND leaves stale appeal/judicial_suspension_served!
    probes.append(_probe(
        "ATK31A_SE_unilaterally_deletes_BG_SIS_alert_leaving_stale_judicial_suspension",
        k=8, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["PT"],
            e[1].act == 3, e[1].act_j == c2i["PT"],
            e[2].act == 4, e[2].act_j == c2i["PT"],
            e[3].act == 1, e[3].act_j == c2i["BG"],
            e[4].act == 0, e[4].dt == 91,  # triggers other_schengen_ms_days > 90 -> actual_overstay in BG!
            e[5].act == 5, e[5].act_j == c2i["BG"],
            e[6].act == 6, e[6].act_j == c2i["BG"],
            e[7].act == 7, e[7].act_j == c2i["SE"],  # unrelated SE deletes BG's SIS alert!
            z3.Not(s[8].sis_alert_active),
            s[8].judicial_suspension_served,
            s[8].appeal_pending,
        ],
    ))

    # ATK-31B: Unrelated MS (BE) syncs CH's residence permit into EES (as seen in BMC_K5_LAWFUL_01)
    probes.append(_probe(
        "ATK31B_BE_syncs_CH_residence_permit_EES_exemption",
        k=4, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 3, e[1].act_j == c2i["CH"],
            e[2].act == 4, e[2].act_j == c2i["CH"],
            e[3].act == 7, e[3].act_j == c2i["BE"],
            s[4].ees_exempt_in_db,
        ],
    ))

    # ATK-31C: Revoked RP still triggers missed_ees_window ADMIN_FRICTION after revocation
    probes.append(_probe(
        "ATK31C_revoked_RP_still_triggers_missed_ees_sync_window_friction",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 3, e[1].act_j == c2i["ES"],
            e[2].act == 4, e[2].act_j == c2i["ES"], e[2].dt == 0,
            e[3].act == 5, e[3].act_j == c2i["ES"], e[3].dt == 1,  # revoked before 5-day deadline!
            e[4].act == 0, e[4].dt == 10,
            s[4].rp_revoked, z3.Not(s[4].rp_active),
            s[5].admin_friction_triggered,
        ],
    ))

    # ATK-32A: GRANT_CISA20_2_BILATERAL_EXT granted despite active unlawful_activity!
    probes.append(_probe(
        "ATK32A_CISA20_2_granted_despite_active_unlawful_activity",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 1, e[1].act_j == c2i["SI"], e[1].gainful_activity == True,
            e[2].act == 10, e[2].act_j == c2i["SI"],
            s[3].unlawful_activity,
            s[3].cisa_ext_active,
        ],
    ))

    # ATK-32B: REVOKE_PERMIT_AND_SIS_ALERT triggers ees_false_overstay (SYS_DATA_ERR) at moment of revocation!
    probes.append(_probe(
        "ATK32B_REVOKE_triggers_ees_false_overstay_simultaneous_with_SIS_alert",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 3, e[1].act_j == c2i["CH"],
            e[2].act == 4, e[2].act_j == c2i["CH"], e[2].dt == 0,
            e[3].act == 0, e[3].dt == 88,
            e[4].act == 5, e[4].act_j == c2i["CH"], e[4].dt == 3,
            s[5].sis_alert_active,
            z3.Not(s[5].rp_active),
            s[5].system_data_error_triggered,
        ],
    ))

    # ATK-33A: Valid UNIFORM_C_MULTI_ENTRY holder in CY with CY provisional receipt blocked as STRANDED + LEGAL_CONFLICT
    probes.append(_probe(
        "ATK33A_CY_provisional_blocks_valid_multi_entry_Schengen_visa_as_LEGAL_CONFLICT",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 0, s[0].visa_type == 3,
            e[0].act == 1, e[0].act_j == c2i["CY"],
            e[1].act == 3, e[1].act_j == c2i["CY"],
            e[2].act == 9, e[2].act_j == c2i["CH"],
            s[3].visa_entries_remaining == 99,
            s[3].legal_conflict_triggered,
            s[3].stranded_no_reentry,
        ],
    ))

    # ATK-33B: t_sync_visible == t_issue bypasses missed_ees_window when prior SYNC occurred on same day
    probes.append(_probe(
        "ATK33B_same_day_prior_SYNC_masks_subsequent_RP_missed_ees_window",
        k=6, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["FR"],
            e[1].act == 8, e[1].act_j == c2i["FR"],  # mid_yellow_link = True
            e[2].act == 7, e[2].act_j == c2i["FR"],  # t_sync_visible = 0
            e[3].act == 3, e[3].act_j == c2i["FR"],
            e[4].act == 4, e[4].act_j == c2i["FR"], e[4].dt == 0,  # t_issue = 0 == t_sync_visible!
            e[5].act == 0, e[5].dt == 80,  # clock = 80 > t_issue + 5, never synced RP!
            s[6].rp_active,
            z3.Not(s[6].ees_exempt_in_db),
            z3.Not(s[6].admin_friction_triggered),
        ],
    ))

    return probes


def main() -> int:
    profiles = build_bmc_jurisdiction_profiles()
    traces = json.loads((EXPERIMENTS_DIR / "dynamic_bmc_traces_k1_to_k6.json").read_text(encoding="utf-8"))["traces"]

    corpus_audit = audit_trace_corpus(traces, profiles)
    ts_path_audit = audit_9_timestamps_and_paths()
    manifest_approved_audit = audit_manifest_and_approved(traces)
    z3_probes = run_z3_probes(profiles)

    report = {
        "corpus_audit": corpus_audit,
        "timestamps_and_paths_audit": ts_path_audit,
        "manifest_and_approved_audit": manifest_approved_audit,
        "z3_probes": z3_probes,
    }

    print("=== 1. MANIFEST & APPROVED SHA-256 AUDIT ===")
    print(json.dumps(manifest_approved_audit, indent=2))
    print("\n=== 2. TIMESTAMPS & PATHS AUDIT ===")
    print(json.dumps(ts_path_audit, indent=2))
    print("\n=== 3. TRACE CORPUS AUDIT (102 TRACES / 45 ANOMALIES) ===")
    print(json.dumps(corpus_audit, indent=2))
    print("\n=== 4. Z3 ADVERSARIAL PROBES ===")
    for pr in z3_probes:
        status = "OK_AS_EXPECTED" if pr["passed_expectation"] else "BREACH_DETECTED"
        print(f"  [{status}] {pr['probe']} (k={pr['k']}): expected={pr['expected']}, observed={pr['observed']}")
        if pr["observed"] == "sat":
            print(f"    class={pr['traveler_class']} visa={pr['visa_type']} init={pr['init_loc']} cat={pr['final_category']}")
            print(f"    steps={pr['steps']}")
            print(f"    state={json.dumps(pr['final_state_excerpt'])}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
