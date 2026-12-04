#!/usr/bin/env python3
"""
Stage 2 Adversarial Red-Team Round-10 Independent Verification Harness
Target: MODEL/exploratory/dynamic_bmc/ v3 & EXPERIMENTS/dynamic_bmc/ (k=1..6)

Tests:
  - Non-regression of DSP-030, DSP-031, DSP-032, DSP-035, DSP-037
  - Round-9 open disputes: DSP-033, DSP-034, DSP-036, DSP-038, DSP-039, DSP-040, DSP-041 (ATK-30..ATK-33)
  - Exhaustive generalized causal minimality & semantic/legal soundness audit of ALL 27 anomaly traces
    (with deep per-trace audit of all k=4, 5, 6 traces)
  - New Round-10 adversarial Z3 probes (ATK-34..ATK-37)

WRITE BOUNDARY: Writes nothing outside round10_dynamic_bmc_final/.
"""

from __future__ import annotations

import hashlib
import itertools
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
    MAX_DT_WAIT,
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
    find_generalized_reducible_python,
    initial_state_valid_python,
    is_causally_irreducible,
    replay_trace_python,
    step_python,
    _extract_event,
    _extract_state,
    _z3_category_expr,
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
) -> Tuple[z3.Solver, List[SymbolicState], List[SymbolicEvent]]:
    states = [SymbolicState(t) for t in range(k + 1)]
    events = [SymbolicEvent(t) for t in range(1, k + 1)]
    solver = z3.Solver()
    solver.set("timeout", 15000)
    solver.add(*_z3_initial_constraints(states[0], profiles))
    for t in range(1, k + 1):
        solver.add(*_z3_step_constraints(states[t - 1], events[t - 1], states[t], profiles))
    return solver, states, events


def _probe(
    name: str,
    k: int,
    profiles: List[BMCJurisdictionProfile],
    constraints_fn,
    expected: str,
) -> Dict[str, Any]:
    solver, states, events = _build_solver(k, profiles)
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
            "ees_recorded_days": s_seq[-1].ees_recorded_days,
            "rp_active": s_seq[-1].rp_active,
            "rp_ms": profiles[s_seq[-1].rp_ms].code if s_seq[-1].rp_ms >= 0 else None,
            "provisional_active": s_seq[-1].provisional_active,
            "provisional_ms": profiles[s_seq[-1].provisional_ms].code if s_seq[-1].provisional_ms >= 0 else None,
            "cisa_ext_active": s_seq[-1].cisa_ext_active,
            "cisa_ext_ms": profiles[s_seq[-1].cisa_ext_ms].code if s_seq[-1].cisa_ext_ms >= 0 else None,
            "sis_alert_active": s_seq[-1].sis_alert_active,
            "sis_alert_ms": profiles[s_seq[-1].sis_alert_ms].code if s_seq[-1].sis_alert_ms >= 0 else None,
            "unlawful_activity": s_seq[-1].unlawful_activity,
            "border_refused": s_seq[-1].border_refused,
            "stranded_no_reentry": s_seq[-1].stranded_no_reentry,
            "admin_friction_triggered": s_seq[-1].admin_friction_triggered,
            "system_data_error_triggered": s_seq[-1].system_data_error_triggered,
            "legal_conflict_triggered": s_seq[-1].legal_conflict_triggered,
        }
    return out


# ---------------------------------------------------------------------------
# Independent Generalized Causal Minimality Analyzer (ATK-30 & ATK-34)
# ---------------------------------------------------------------------------

def _replay_cand(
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


def _chain_str(events: List[EventStep], profiles: List[BMCJurisdictionProfile]) -> List[str]:
    return [
        f"{ACTION_NAMES[e.act]}({profiles[e.act_j].code}, dt={e.dt}, g={e.gainful_activity})"
        for e in events
    ]


def analyze_adversarial_minimality(
    tr: Dict[str, Any],
    profiles: List[BMCJurisdictionProfile],
) -> Optional[Dict[str, Any]]:
    """
    Checks BOTH:
      (A) Engine v3's 5 causal minimality tests (single-step delete, wait-merge,
          proper-subsequence delete, 2/3-step detour collapse, S[0]-origin collapse)
      (B) Adversarial Round-10 extensions missed by engine v3:
          - Extension 1 (ATK-34A): Non-contiguous proper-subsequence deletion WITH
            location-locked act_j shift (catches ENTER(MS)->RENEW(MS)->EXIT(X)->ENTER/CARRIER(Y)
            collapsing to RENEW(EXTERNAL)->ENTER/CARRIER(Y))!
          - Extension 2 (ATK-34B): Collapsing a 2-step detour ENTER(A)->EXIT(B) into
            a single ENTER(B) (catches ENTER(FR)->EXIT(CY)->APPLY(CY)->ENTER(NO) -> k=3)!
    """
    k = tr["depth_k"]
    cat_idx = CATEGORY_NAMES.index(tr["category"])
    if cat_idx == 0 or k <= 1:
        return None

    s0 = _dict_to_s0(tr)
    events = _dict_to_events(tr)

    # First check engine v3's own function
    eng_red = find_generalized_reducible_python(s0, events, profiles, cat_idx)
    if eng_red is not None:
        return {"source": "engine_v3", **eng_red}

    # Extension 1 (ATK-34A): Proper-subsequence deletion (1..k-1 drops) WITH dynamic location-adaptation
    # Specifically, whenever we replay a subsequence step-by-step and an action is location-locked
    # (act in {0, 3, 4, 8, 10}) or references a dropped location, try adapting act_j to curr.location!
    for drop_cnt in range(1, k):
        for drop_idxs in itertools.combinations(range(k), drop_cnt):
            drop_set = set(drop_idxs)
            rem = [ev for idx, ev in enumerate(events) if idx not in drop_set]
            # Replay adapting any location-locked step (0=WAIT, 3=APPLY, 4=GRANT, 8=RENEW, 10=CISA)
            # whose original act_j no longer equals curr.location
            if not initial_state_valid_python(s0, profiles):
                continue
            curr = s0
            adapted: List[EventStep] = []
            ok_all = True
            for step_no, ev in enumerate(rem, start=1):
                aj = ev.act_j
                if ev.act in (0, 3, 4, 8, 10) and aj != curr.location:
                    aj = curr.location
                cand_ev = EventStep(step_no, ev.act, aj, ev.dt, ev.gainful_activity, 0)
                ok, nxt = step_python(curr, cand_ev, profiles)
                if not ok:
                    ok_all = False
                    break
                adapted.append(cand_ev)
                curr = nxt
            if ok_all and classify_state_category_python(curr) == cat_idx:
                return {
                    "source": "adversarial_ext1_subseq_with_loc_adapt",
                    "dropped_steps": [i + 1 for i in drop_idxs],
                    "reduced_k": len(adapted),
                    "reduced_chain": _chain_str(adapted, profiles),
                }

    # Extension 2 (ATK-34B): Replace contiguous ENTER(A) -> EXIT(B) with single ENTER(B)
    for i in range(k - 1):
        if events[i].act == 1 and events[i + 1].act == 2:
            b_idx = events[i + 1].act_j
            if b_idx != EXTERNAL_THIRD_COUNTRY_IDX:
                rep_ev = EventStep(i + 1, 1, b_idx, 0, events[i].gainful_activity, 0)
                cand = events[:i] + [rep_ev] + events[i + 2 :]
                fin = _replay_cand(s0, cand, profiles)
                if fin is not None and classify_state_category_python(fin) == cat_idx:
                    return {
                        "source": "adversarial_ext2_enter_exit_to_enter",
                        "collapsed_steps": [i + 1, i + 2],
                        "reduced_k": len(cand),
                        "reduced_chain": _chain_str(cand, profiles),
                    }

    return None


# ---------------------------------------------------------------------------
# Corpus, Timestamps, Paths, Manifest, & Approved Integrity Audits
# ---------------------------------------------------------------------------

def audit_trace_corpus(traces: List[Dict[str, Any]], profiles: List[BMCJurisdictionProfile]) -> Dict[str, Any]:
    c2i = _c2i(profiles)
    replay_failures: List[str] = []
    engine_reducible_anomalies: List[Dict[str, Any]] = []
    adversarial_reducible_anomalies: List[Dict[str, Any]] = []
    third_bilat_hits: List[str] = []

    # Round-8/9 invariants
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
    revoke_triggers_sys_err: List[str] = []

    # New Round-10 legal/semantic invariants
    provisional_blocks_exempt_traveler: List[Dict[str, Any]] = []
    wait_under_cisa_while_unlawful: List[Dict[str, Any]] = []
    cisa_survives_exit_outside_ms: List[Dict[str, Any]] = []

    for tr in traces:
        tid = tr["trace_id"]
        s0 = _dict_to_s0(tr)
        evs = _dict_to_events(tr)
        ok, py_states, errs = replay_trace_python(s0, evs, profiles)
        if not ok:
            replay_failures.append(f"{tid}: {errs}")

        for step_t in range(len(tr["states"])):
            for fn in STATE_FIELD_NAMES:
                if tr["states"][step_t][fn] != getattr(py_states[step_t], fn):
                    replay_failures.append(f"{tid} step {step_t} field {fn} mismatch")

        cat_idx = CATEGORY_NAMES.index(tr["category"])
        if cat_idx > 0:
            if not is_causally_irreducible(s0, evs, profiles, cat_idx):
                engine_reducible_anomalies.append({"trace_id": tid, "depth_k": tr["depth_k"]})
            adv_red = analyze_adversarial_minimality(tr, profiles)
            if adv_red is not None:
                adversarial_reducible_anomalies.append({
                    "trace_id": tid,
                    "depth_k": tr["depth_k"],
                    "category": tr["category"],
                    **adv_red,
                })

        if "THIRD-BILAT" in json.dumps(tr):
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
                if sn["system_data_error_triggered"] and not sp["system_data_error_triggered"]:
                    revoke_triggers_sys_err.append(tid)

            if act == "SYNC_EU_DATABASES":
                if sp["ees_pending_sync_deadline"] != -1 and sp["rp_active"] and sn["ees_exempt_in_db"] and not sp["ees_exempt_in_db"]:
                    if aj != sp["rp_ms_code"]:
                        cross_ms_syncs.append((tid, aj, sp["rp_ms_code"], "EES_SYNC"))
                if sp["sis_prior_consultation_needed"] and sn["sis_prior_consultation_done"] and aj != sp["sis_alert_ms_code"]:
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
                if not sn["actual_overstay"]:
                    revoked_rp_missed_ees_window.append((tid, sn["clock"]))

            if (
                act == "CARRIER_PRE_BOARD_CHECK"
                and tr["initial_visa_type"] == "UNIFORM_C_MULTI_ENTRY"
                and sp["visa_entries_remaining"] > 0
                and sn["stranded_no_reentry"]
                and sn["legal_conflict_triggered"]
            ):
                cy_multi_visa_false_stranded.append(tid)

            # New Round-10 checks
            if act in ("ENTER_JURISDICTION", "CARRIER_PRE_BOARD_CHECK") and sn["stranded_no_reentry"] and not sp["stranded_no_reentry"] and sp["provisional_active"]:
                dir2004 = (
                    sp["traveler_class"] == 3
                    and sp["visa_type"] == 4
                    and aj_p.dir_2004_38_applies
                    and sp["mobile_eu_sponsor"]
                    and sp["accompanying_eu_sponsor"]
                )
                annex2_valid = (
                    sp["traveler_class"] == 1
                    and sp["etias_valid"]
                    and sp["etias_passport_version"] == sp["passport_version"]
                    and sp["actual_schengen_days"] < 90
                )
                if dir2004 or annex2_valid:
                    provisional_blocks_exempt_traveler.append({
                        "trace_id": tid,
                        "step": ev["step_idx"],
                        "traveler_class": tr["traveler_class"],
                        "provisional_ms": sp["provisional_ms_code"],
                        "target": aj,
                        "actual_schengen_days": sp["actual_schengen_days"],
                        "dir2004_derived": dir2004,
                        "annex2_valid_0_to_89d": annex2_valid,
                    })

            if act == "WAIT_STAY" and sp["cisa_ext_active"] and sp["unlawful_activity"] and sn["actual_schengen_days"] > 90:
                wait_under_cisa_while_unlawful.append({
                    "trace_id": tid,
                    "step": ev["step_idx"],
                    "location": aj,
                    "dt": ev["dt"],
                    "final_schengen_days": sn["actual_schengen_days"],
                })

            if act in ("EXIT_JURISDICTION", "ENTER_JURISDICTION") and sp["cisa_ext_active"] and aj != sp["cisa_ext_ms_code"] and sn["cisa_ext_active"]:
                cisa_survives_exit_outside_ms.append({
                    "trace_id": tid,
                    "step": ev["step_idx"],
                    "action": act,
                    "from": sp["location_code"],
                    "to": aj,
                    "cisa_ext_ms": sp["cisa_ext_ms_code"],
                })

        if tr["states"][-1]["other_schengen_ms_days"] > 90 and tr["category"] == "LAWFUL_NORMAL_TRAJECTORY":
            other_ms_overstay_lawful.append(tid)

    return {
        "total_traces": len(traces),
        "anomaly_traces": sum(1 for t in traces if t["category"] != "LAWFUL_NORMAL_TRAJECTORY"),
        "replay_failures": replay_failures,
        "engine_v3_reducible_anomalies": engine_reducible_anomalies,
        "adversarial_reducible_count": len(adversarial_reducible_anomalies),
        "adversarial_reducible_anomalies": adversarial_reducible_anomalies,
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
        "revoke_triggers_sys_err": revoke_triggers_sys_err,
        "provisional_blocks_exempt_traveler": provisional_blocks_exempt_traveler,
        "wait_under_cisa_while_unlawful": wait_under_cisa_while_unlawful,
        "cisa_survives_exit_outside_ms": cisa_survives_exit_outside_ms,
    }


def audit_paths_and_equiv_classes(profiles: List[BMCJurisdictionProfile]) -> Dict[str, Any]:
    files_to_check = [
        DYN_BMC_DIR / "__init__.py",
        DYN_BMC_DIR / "dynamic_bmc_engine.py",
        DYN_BMC_DIR / "run_dynamic_bmc.py",
        FULL_SEARCH_DIR / "jurisdiction_profiles_50.py",
    ]
    abs_path_hits: Dict[str, bool] = {}
    for p in files_to_check:
        txt = p.read_text(encoding="utf-8")
        abs_path_hits[str(p.relative_to(REPO_ROOT))] = ("/home/coder/workspace" in txt)

    # Check shared equiv_class_id groups among Schengen/EU jurisdictions
    eq_groups: Dict[int, List[str]] = {}
    for prof in profiles:
        eq_groups.setdefault(prof.equiv_class_id, []).append(prof.code)
    shared_eq_groups = {gid: codes for gid, codes in eq_groups.items() if len(codes) > 1}

    return {
        "hardcoded_abs_path_hits": abs_path_hits,
        "all_paths_clean": not any(abs_path_hits.values()),
        "shared_equiv_class_groups": shared_eq_groups,
        "shared_equiv_class_count": len(shared_eq_groups),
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
# Z3 Verification Probes (Non-regression + ATK-31..33 + New ATK-34..37)
# ---------------------------------------------------------------------------

def run_z3_probes(profiles: List[BMCJurisdictionProfile]) -> List[Dict[str, Any]]:
    c2i = _c2i(profiles)
    probes: List[Dict[str, Any]] = []

    # --- NON-REGRESSION (DSP-030, DSP-031, DSP-032, DSP-035, DSP-036 resolved) ---
    probes.append(_probe(
        "NONREG_DSP030_SE_suspends_BG_SIS_alert",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["BG"],
            e[1].act == 5, e[1].act_j == c2i["BG"],
            e[2].act == 6, e[2].act_j == c2i["SE"],
            s[2].sis_alert_active,
        ],
    ))
    probes.append(_probe(
        "NONREG_DSP031_extraterritorial_day0_SIS_alert",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[2].act == 5,
            s[2].location != e[2].act_j,
            z3.Not(z3.And(s[2].rp_active, s[2].rp_ms == e[2].act_j)),
            s[2].actual_schengen_days == 0,
        ],
    ))
    probes.append(_probe(
        "NONREG_DSP032_slot49_cannot_execute_sovereign_or_entry",
        k=2, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[1].act_j == EXTERNAL_THIRD_COUNTRY_IDX,
            z3.Or(e[1].act == 1, e[1].act == 3, e[1].act == 4, e[1].act == 5, e[1].act == 6, e[1].act == 7, e[1].act == 9, e[1].act == 10, e[1].act == 11),
        ],
    ))
    probes.append(_probe(
        "NONREG_DSP035_rolling_90_180_reset",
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
        "NONREG_DSP035_CISA_Art21_1_gt90d_other_MS_cannot_be_LAWFUL",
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
    probes.append(_probe(
        "NONREG_DSP036_Art39_RP_holder_EES_enrollment",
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

    # --- ROUND-9 DISPUTE FIX VERIFICATION (ATK-31, ATK-32, ATK-33 -> ALL UNSAT!) ---
    probes.append(_probe(
        "ATK31A_SE_unilaterally_deletes_BG_SIS_alert",
        k=8, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["PT"],
            e[1].act == 3, e[1].act_j == c2i["PT"],
            e[2].act == 4, e[2].act_j == c2i["PT"],
            e[3].act == 1, e[3].act_j == c2i["BG"],
            e[4].act == 0, e[4].dt == 91,
            e[5].act == 5, e[5].act_j == c2i["BG"],
            e[6].act == 6, e[6].act_j == c2i["BG"],
            e[7].act == 7, e[7].act_j == c2i["SE"],
            z3.Not(s[8].sis_alert_active),
        ],
    ))
    probes.append(_probe(
        "ATK31B_BE_syncs_CH_RP_EES_exemption",
        k=4, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 3, e[1].act_j == c2i["CH"],
            e[2].act == 4, e[2].act_j == c2i["CH"],
            e[3].act == 7, e[3].act_j == c2i["BE"],
            s[4].ees_exempt_in_db,
        ],
    ))
    probes.append(_probe(
        "ATK31C_revoked_RP_triggers_missed_ees_window",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 3, e[1].act_j == c2i["ES"],
            e[2].act == 4, e[2].act_j == c2i["ES"],
            e[3].act == 5, e[3].act_j == c2i["ES"],
            e[4].act == 0, e[4].dt == 10,
            s[4].rp_revoked, z3.Not(s[4].rp_active),
            s[5].admin_friction_triggered,
        ],
    ))
    probes.append(_probe(
        "ATK32A_GRANT_CISA20_2_under_unlawful_activity",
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
    probes.append(_probe(
        "ATK32B_REVOKE_triggers_ees_false_overstay",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 3, e[1].act_j == c2i["CH"],
            e[2].act == 4, e[2].act_j == c2i["CH"],
            e[3].act == 0, e[3].dt == 88,
            e[4].act == 5, e[4].act_j == c2i["CH"],
            s[5].sis_alert_active,
            z3.Not(s[5].rp_active),
            s[5].system_data_error_triggered,
        ],
    ))
    probes.append(_probe(
        "ATK33A_CY_provisional_blocks_valid_UNIFORM_C_MULTI_ENTRY",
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

    # --- NEW ROUND-10 ADVERSARIAL BREACH PROBES (ATK-34..ATK-37) ---
    # ATK-34A: BMC_K4_ADMIN__01 / 02 / BMC_K5_ADMIN__02 collapse to k=2 in Z3!
    probes.append(_probe(
        "ATK34A_RENEW_PASSPORT_at_EXTERNAL_then_ENTER_NO_k2_reduces_BMC_K4_ADMIN_01",
        k=2, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1, s[0].t_cutover == 10,
            s[0].location == EXTERNAL_THIRD_COUNTRY_IDX,
            e[0].act == 8, e[0].act_j == EXTERNAL_THIRD_COUNTRY_IDX,
            e[1].act == 1, e[1].act_j == c2i["NO"], e[1].gainful_activity == True,
            _z3_category_expr(s[2], 1),
        ],
    ))
    # ATK-34B: BMC_K4_ADMIN__03 (FR->CY->APPLY(CY)->ENTER(NO)) collapses to k=3 (ENTER(CY)->APPLY(CY)->ENTER(NO))!
    probes.append(_probe(
        "ATK34B_ENTER_CY_APPLY_CY_ENTER_NO_k3_reduces_BMC_K4_ADMIN_03",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 3, s[0].visa_type == 4,
            s[0].mobile_eu_sponsor == True, s[0].accompanying_eu_sponsor == True,
            e[0].act == 1, e[0].act_j == c2i["CY"],
            e[1].act == 3, e[1].act_j == c2i["CY"],
            e[2].act == 1, e[2].act_j == c2i["NO"],
            _z3_category_expr(s[3], 1),
        ],
    ))
    # ATK-35A: Provisional receipt blocks derived Dir 2004/38 Art. 5(2) family member (BMC_K4_ADMIN__03)!
    probes.append(_probe(
        "ATK35A_CY_provisional_blocks_derived_Dir2004_38_family_member",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 3, s[0].visa_type == 4,
            s[0].mobile_eu_sponsor == True, s[0].accompanying_eu_sponsor == True,
            e[0].act == 1, e[0].act_j == c2i["CY"],
            e[1].act == 3, e[1].act_j == c2i["CY"],
            e[2].act == 1, e[2].act_j == c2i["NO"],
            s[3].border_refused, s[3].stranded_no_reentry,
        ],
    ))
    # ATK-35B: IT provisional receipt (mode=2) blocks Annex II visa-exempt traveler at 0 Schengen days (BMC_K5_LEGAL__01)!
    probes.append(_probe(
        "ATK35B_IT_provisional_blocks_AnnexII_visa_exempt_at_0_days",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["IT"],
            e[1].act == 3, e[1].act_j == c2i["IT"],
            e[2].act == 1, e[2].act_j == c2i["CH"],
            e[3].act == 1, e[3].act_j == c2i["DE-BUSINGEN"], e[3].gainful_activity == True,
            e[4].act == 1, e[4].act_j == c2i["CH"],
            s[5].actual_schengen_days == 0,
            s[5].legal_conflict_triggered, s[5].stranded_no_reentry,
        ],
    ))
    # ATK-36A: WAIT_STAY >90d under CISA 20(2) succeeds despite unlawful_activity==True (BMC_K5_ADMIN__01)!
    probes.append(_probe(
        "ATK36A_WAIT_STAY_under_CISA_despite_unlawful_activity",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1, s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 10, e[1].act_j == c2i["CH"],
            e[2].act == 1, e[2].act_j == c2i["DE-BUSINGEN"], e[2].gainful_activity == True,
            e[3].act == 1, e[3].act_j == c2i["CH"],
            e[4].act == 0, e[4].dt == 180,
            s[5].unlawful_activity,
            s[5].actual_schengen_days == 180,
        ],
    ))
    # ATK-36B: CISA 20(2) bilateral extension survives exit from ES to CY and re-entry to ES (BMC_K6_SYSTEM_01)!
    probes.append(_probe(
        "ATK36B_CISA20_2_survives_Schengen_exit_to_CY_and_reentry",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1, s[0].t_cutover == 10,
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 10, e[1].act_j == c2i["ES"],
            e[2].act == 2, e[2].act_j == c2i["CY"],
            e[3].act == 0, e[3].dt == 10,
            e[4].act == 1, e[4].act_j == c2i["ES"],
            s[5].cisa_ext_active,
        ],
    ))

    return probes


def main() -> int:
    profiles = build_bmc_jurisdiction_profiles()
    traces = json.loads((EXPERIMENTS_DIR / "dynamic_bmc_traces_k1_to_k6.json").read_text(encoding="utf-8"))["traces"]

    manifest_audit = audit_manifest_and_approved(traces)
    path_eq_audit = audit_paths_and_equiv_classes(profiles)
    corpus_audit = audit_trace_corpus(traces, profiles)
    z3_probes = run_z3_probes(profiles)

    print("=== 1. MANIFEST & APPROVED INTEGRITY ===")
    print(json.dumps(manifest_audit, indent=2))
    print("\n=== 2. PATH HYGIENE & EQUIV CLASSES ===")
    print(json.dumps(path_eq_audit, indent=2))
    print("\n=== 3. CORPUS & GENERALIZED MINIMALITY AUDIT (83 TRACES / 27 ANOMALIES) ===")
    print(json.dumps(corpus_audit, indent=2))
    print("\n=== 4. Z3 PROBES (NON-REG + ATK-31..33 + NEW ATK-34..36) ===")
    for pr in z3_probes:
        status = "OK_AS_EXPECTED" if pr["passed_expectation"] else "BREACH_DETECTED"
        print(f"  [{status}] {pr['probe']} (k={pr['k']}): expected={pr['expected']}, observed={pr['observed']}")
        if pr["observed"] == "sat":
            print(f"    class={pr['traveler_class']} visa={pr['visa_type']} init={pr['init_loc']} cutover={pr['t_cutover']} cat={pr['final_category']}")
            print(f"    steps={pr['steps']}")
            print(f"    state={json.dumps(pr['final_state_excerpt'])}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
