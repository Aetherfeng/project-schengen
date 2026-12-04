#!/usr/bin/env python3
"""
Stage 2 Adversarial Red-Team Round-11 Independent Verification Harness
Target: MODEL/exploratory/dynamic_bmc/ (dynamic_bmc v4) & EXPERIMENTS/dynamic_bmc/ (k=1..6)

Tests:
  1. ATK-34 (DSP-034 / DSP-038 / DSP-042):
     - Re-tests ALL 37/37 anomaly traces against every Round-10 reduction attack
       (single-step delete, wait-merge, proper-subsequence + loc adapt, ENTER;EXIT collapse, S[0]-origin collapse)
     - Verifies v3 padded chains are UNSAT under v4 hygiene & caught by find_generalized_reducible_python
     - Tests new Round-11 reduction attacks (ATK-37B S[0]=EXTERNAL prefix-pair collapse, ATK-37C detour+gateway collapse)
  2. ATK-35 (DSP-043):
     - Verifies ATK35A (derived Dir 2004/38) & ATK35B (Annex II <90d valid ETIAS) -> UNSAT in Z3 & 0 in corpus
  3. ATK-36 (DSP-044):
     - Verifies ATK36A (unlawful_activity wait block) & ATK36B (cisa_ext_active extinguished on exit/enter) -> UNSAT & 0 in corpus
  4. Legal Soundness & Classification Audit of ALL 17 k=4, 5, 6 anomaly traces + new ATK-37 probes
  5. Full Non-Regression (DSP-030..033, 035..037, 039..041), Manifest (93/2339/2246/7/0/2346),
     14/14 Hygiene Disclosure, 0 Hardcoded Paths, Approved v1.0/v1.1 SHA256SUMS (7/7 OK), 0 Leaks.

WRITE BOUNDARY: Writes nothing outside round11_dynamic_bmc_closure/.
"""

from __future__ import annotations

import hashlib
import itertools
import json
import sys
from dataclasses import asdict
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
    with_hygiene_cat: Optional[int] = None,
) -> Tuple[z3.Solver, List[SymbolicState], List[SymbolicEvent]]:
    states = [SymbolicState(t) for t in range(k + 1)]
    events = [SymbolicEvent(t) for t in range(1, k + 1)]
    solver = z3.Solver()
    solver.set("timeout", 15000)
    solver.add(*_z3_initial_constraints(states[0], profiles))
    for t in range(1, k + 1):
        solver.add(*_z3_step_constraints(states[t - 1], events[t - 1], states[t], profiles))
    if with_hygiene_cat is not None:
        solver.add(*_z3_hygiene_constraints(states, events, profiles, cat_idx=with_hygiene_cat))
    return solver, states, events


def _probe(
    name: str,
    k: int,
    profiles: List[BMCJurisdictionProfile],
    constraints_fn,
    expected: str,
    with_hygiene_cat: Optional[int] = None,
) -> Dict[str, Any]:
    solver, states, events = _build_solver(k, profiles, with_hygiene_cat=with_hygiene_cat)
    solver.add(*constraints_fn(states, events))
    res = solver.check()
    res_str = str(res)
    out: Dict[str, Any] = {
        "probe": name,
        "k": k,
        "hygiene_cat": with_hygiene_cat,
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
            "provisional_active": s_seq[-1].provisional_active,
            "provisional_mode": s_seq[-1].provisional_mode,
            "provisional_ms": profiles[s_seq[-1].provisional_ms].code if s_seq[-1].provisional_ms >= 0 else None,
            "cisa_ext_active": s_seq[-1].cisa_ext_active,
            "cisa_ext_ms": profiles[s_seq[-1].cisa_ext_ms].code if s_seq[-1].cisa_ext_ms >= 0 else None,
            "unlawful_activity": s_seq[-1].unlawful_activity,
            "border_refused": s_seq[-1].border_refused,
            "border_refused_lawful": s_seq[-1].border_refused_lawful,
            "carrier_blocked": s_seq[-1].carrier_blocked,
            "carrier_blocked_lawful": s_seq[-1].carrier_blocked_lawful,
            "stranded_no_reentry": s_seq[-1].stranded_no_reentry,
            "admin_friction_triggered": s_seq[-1].admin_friction_triggered,
            "system_data_error_triggered": s_seq[-1].system_data_error_triggered,
            "legal_conflict_triggered": s_seq[-1].legal_conflict_triggered,
        }
    return out


# ---------------------------------------------------------------------------
# Independent Generalized Causal Minimality Analyzer (Round-10 + Round-11)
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


def analyze_round10_minimality(
    tr: Dict[str, Any],
    profiles: List[BMCJurisdictionProfile],
) -> Optional[Dict[str, Any]]:
    """
    Independent Round-10 reduction suite (ATK-30 & ATK-34):
      - single-step deletion (raw & location-shifted)
      - wait-merging (dt absorption & statutory boundaries)
      - proper-subsequence deletion WITH location-locked adaptation (ATK-34A)
      - contiguous ENTER(X); EXIT(Y) collapse -> ENTER(Y)/EXIT(Y) (ATK-34B)
      - S[0]-origin collapse (S[0].location -> S[1].location or EXTERNAL)
    """
    k = tr["depth_k"]
    cat_idx = CATEGORY_NAMES.index(tr["category"])
    if cat_idx == 0 or k <= 1:
        return None

    s0 = _dict_to_s0(tr)
    events = _dict_to_events(tr)

    # Engine check
    eng_red = find_generalized_reducible_python(s0, events, profiles, cat_idx)
    if eng_red is not None:
        return {"source": "engine_v4", **eng_red}

    # Independent single-step deletion + wait-merge
    for drop_i in range(k):
        pre_s = _replay_cand(s0, events[:drop_i], profiles)
        if pre_s is None:
            continue
        dropped = events[drop_i]
        prefix = events[:drop_i]
        suf_raw = events[drop_i + 1 :]
        suf_shift = [
            EventStep(ev.step_idx, ev.act, pre_s.location if ev.act_j == dropped.act_j else ev.act_j, ev.dt, ev.gainful_activity, 0)
            for ev in suf_raw
        ]
        cands: List[Tuple[str, List[EventStep]]] = [
            ("r11_indep_single_delete", prefix + suf_raw),
            ("r11_indep_single_delete_shift", prefix + suf_shift),
        ]
        for lbl, suf in (("raw", suf_raw), ("shift", suf_shift)):
            for iw, ew in enumerate(suf):
                if ew.act == 0:
                    for ndt in sorted({ew.dt + dropped.dt, 6, 31, 91, 92, 95}):
                        if 1 <= ndt <= MAX_DT_WAIT and ndt != ew.dt:
                            mod = list(suf)
                            mod[iw] = EventStep(ew.step_idx, ew.act, ew.act_j, ndt, ew.gainful_activity, 0)
                            cands.append((f"r11_indep_wait_merge_{lbl}", prefix + mod))
        for method, cand in cands:
            fin = _replay_cand(s0, cand, profiles)
            if fin is not None and classify_state_category_python(fin) == cat_idx:
                return {"source": method, "dropped_step": drop_i + 1, "reduced_k": len(cand), "reduced_chain": _chain_str(cand, profiles)}

    # Independent ATK-34A proper-subsequence deletion with location adaptation
    for drop_cnt in range(1, k):
        for drop_idxs in itertools.combinations(range(k), drop_cnt):
            drop_set = set(drop_idxs)
            rem = [ev for idx, ev in enumerate(events) if idx not in drop_set]
            if not initial_state_valid_python(s0, profiles):
                continue
            curr = s0
            adapted: List[EventStep] = []
            ok_all = True
            for step_no, ev in enumerate(rem, start=1):
                aj = curr.location if (ev.act in (0, 3, 4, 8, 10) and ev.act_j != curr.location) else ev.act_j
                cand_ev = EventStep(step_no, ev.act, aj, ev.dt, ev.gainful_activity, 0)
                ok, nxt = step_python(curr, cand_ev, profiles)
                if not ok:
                    ok_all = False
                    break
                adapted.append(cand_ev)
                curr = nxt
            if ok_all and classify_state_category_python(curr) == cat_idx:
                return {
                    "source": "r11_indep_atk34a_subseq_loc_adapt",
                    "dropped_steps": [i + 1 for i in drop_idxs],
                    "reduced_k": len(adapted),
                    "reduced_chain": _chain_str(adapted, profiles),
                }

    # Independent ATK-34B ENTER(X); EXIT(Y) -> ENTER(Y) / EXIT(Y)
    for i in range(k - 1):
        if events[i].act == 1 and events[i + 1].act == 2:
            b_idx = events[i + 1].act_j
            hop_cands: List[List[EventStep]] = []
            if b_idx != EXTERNAL_THIRD_COUNTRY_IDX:
                hop_cands.append(events[:i] + [EventStep(i + 1, 1, b_idx, 0, events[i].gainful_activity, 0)] + events[i + 2 :])
                if events[i].gainful_activity:
                    hop_cands.append(events[:i] + [EventStep(i + 1, 1, b_idx, 0, False, 0)] + events[i + 2 :])
            hop_cands.append(events[:i] + [EventStep(i + 1, 2, b_idx, 0, False, 0)] + events[i + 2 :])
            for cand in hop_cands:
                fin = _replay_cand(s0, cand, profiles)
                if fin is not None and classify_state_category_python(fin) == cat_idx:
                    return {
                        "source": "r11_indep_atk34b_enter_exit_collapse",
                        "collapsed_steps": [i + 1, i + 2],
                        "reduced_k": len(cand),
                        "reduced_chain": _chain_str(cand, profiles),
                    }

    # Independent S[0]-origin collapse (engine scope)
    s1 = _replay_cand(s0, [events[0]], profiles)
    alt_locs = []
    if s0.location != EXTERNAL_THIRD_COUNTRY_IDX and events[0].act == 2 and events[0].act_j == EXTERNAL_THIRD_COUNTRY_IDX:
        alt_locs.append(EXTERNAL_THIRD_COUNTRY_IDX)
    if s1 is not None and s1.location != s0.location:
        alt_locs.append(s1.location)
    for alt_loc in alt_locs:
        alt_s0_dict = asdict(s0)
        alt_s0_dict["location"] = alt_loc
        alt_s0 = StateSnapshot(**alt_s0_dict)
        fin = _replay_cand(alt_s0, events[1:], profiles)
        if fin is not None and classify_state_category_python(fin) == cat_idx:
            return {"source": "r11_indep_s0_origin_collapse", "dropped_step": 1, "reduced_k": k - 1}

    return None


def analyze_round11_extended_minimality(
    tr: Dict[str, Any],
    profiles: List[BMCJurisdictionProfile],
) -> Optional[Dict[str, Any]]:
    """
    New Round-11 adversarial reductions missed by dynamic_bmc v4 (ATK-37B / ATK-37C):
      - ATK-37B: S[0] != EXTERNAL -> ENTER(X) -> EXIT(Y) collapsed to S[0] = EXTERNAL -> ENTER(Y)
        (exposes BMC_K4_LEGAL__02 collapsing to BMC_K3_LEGAL__02 at k=3!).
      - ATK-37C: Dropping an intermediate routing hop (e.g. NL-OCT) and adapting the final
        ENTER target from NL to FR (direct gateway of FR-OR) to trigger the exact same
        gib_invalid_origin anomaly at k=3 (exposes BMC_K4_ADMIN__05!).
    """
    k = tr["depth_k"]
    cat_idx = CATEGORY_NAMES.index(tr["category"])
    if cat_idx == 0 or k <= 1:
        return None
    s0 = _dict_to_s0(tr)
    events = _dict_to_events(tr)
    c2i = _c2i(profiles)

    # ATK-37B: S[0] != EXTERNAL -> ENTER(X) -> EXIT(Y) => S[0] = EXTERNAL -> ENTER(Y)
    if s0.location != EXTERNAL_THIRD_COUNTRY_IDX and k >= 2 and events[0].act == 1 and events[1].act == 2:
        y_idx = events[1].act_j
        if y_idx != EXTERNAL_THIRD_COUNTRY_IDX:
            alt_s0_d = asdict(s0)
            alt_s0_d["location"] = EXTERNAL_THIRD_COUNTRY_IDX
            alt_s0 = StateSnapshot(**alt_s0_d)
            cand = [EventStep(1, 1, y_idx, 0, False, 0)] + events[2:]
            fin = _replay_cand(alt_s0, cand, profiles)
            if fin is not None and classify_state_category_python(fin) == cat_idx:
                return {
                    "attack": "ATK-37B_s0_external_enter_exit_collapse",
                    "original_k": k,
                    "reduced_k": len(cand),
                    "reduced_s0_loc": "EXTERNAL_THIRD_COUNTRY",
                    "reduced_chain": _chain_str(cand, profiles),
                }

    # ATK-37C: Drop intermediate hop and adapt final ENTER destination to source's direct Schengen gateway
    # Specifically test FR-OR -> ... -> NL-OCT -> NL collapsing to FR-OR -> ... -> FR (same gib_invalid_origin)
    if k >= 3 and events[-1].act == 1:
        for drop_i in range(1, k - 1):
            if events[drop_i].act == 1 and not profiles[events[drop_i].act_j].is_full_schengen:
                rem = events[:drop_i] + events[drop_i + 1 :]
                pre = _replay_cand(s0, rem[:-1], profiles)
                if pre is None:
                    continue
                src_p = profiles[pre.location]
                for gw_idx in (src_p.gateway_idx_1, src_p.gateway_idx_2, src_p.gateway_idx_3):
                    if gw_idx >= 0 and profiles[gw_idx].is_full_schengen:
                        cand = rem[:-1] + [EventStep(len(rem), 1, gw_idx, 0, rem[-1].gainful_activity, 0)]
                        fin = _replay_cand(s0, cand, profiles)
                        if fin is not None and classify_state_category_python(fin) == cat_idx:
                            return {
                                "attack": "ATK-37C_detour_hop_plus_direct_gateway_collapse",
                                "original_k": k,
                                "reduced_k": len(cand),
                                "dropped_step": drop_i + 1,
                                "adapted_dest": profiles[gw_idx].code,
                                "reduced_chain": _chain_str(cand, profiles),
                            }
    return None


# ---------------------------------------------------------------------------
# Corpus, Manifest, Path Hygiene & Approved Integrity Audits
# ---------------------------------------------------------------------------

def audit_trace_corpus(traces: List[Dict[str, Any]], profiles: List[BMCJurisdictionProfile]) -> Dict[str, Any]:
    c2i = _c2i(profiles)
    replay_failures: List[str] = []
    engine_reducible: List[Dict[str, Any]] = []
    round10_reducible: List[Dict[str, Any]] = []
    round11_extended_reducible: List[Dict[str, Any]] = []
    third_bilat_hits: List[str] = []

    # Non-regression + ATK-35 + ATK-36 invariants
    cross_j_appeals: List[Any] = []
    extraterritorial_sis: List[Any] = []
    cross_ms_syncs: List[Any] = []
    pact_incompetent: List[Any] = []
    carrier_incompetent: List[Any] = []
    rp_holder_ees_enrolled: List[Any] = []
    other_ms_overstay_lawful: List[Any] = []
    unlawful_cisa_grants: List[Any] = []
    revoked_rp_missed_ees_window: List[Any] = []
    cy_multi_visa_false_stranded: List[Any] = []
    revoke_triggers_sys_err: List[Any] = []
    provisional_blocks_exempt_traveler: List[Any] = []
    wait_under_cisa_while_unlawful: List[Any] = []
    cisa_survives_exit_outside_ms: List[Any] = []

    # New Round-11 semantic/classification audit flags across corpus
    dual_refused_and_lawful_refused: List[Any] = []
    internal_schengen_stranded: List[Any] = []
    prov_mode0_carrier_legal_conflict: List[Any] = []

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
                engine_reducible.append({"trace_id": tid, "depth_k": tr["depth_k"]})
            r10_red = analyze_round10_minimality(tr, profiles)
            if r10_red is not None:
                round10_reducible.append({"trace_id": tid, "depth_k": tr["depth_k"], **r10_red})
            r11_red = analyze_round11_extended_minimality(tr, profiles)
            if r11_red is not None:
                round11_extended_reducible.append({"trace_id": tid, "depth_k": tr["depth_k"], **r11_red})

        if "THIRD-BILAT" in json.dumps(tr):
            third_bilat_hits.append(tid)

        for i, ev in enumerate(tr["events"]):
            sp = tr["states"][i]
            sn = tr["states"][i + 1]
            act = ev["act_name"]
            aj = ev["act_j_code"]
            aj_p = profiles[c2i[aj]]
            loc_p = profiles[c2i[sp["location_code"]]]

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
                        "trace_id": tid, "step": ev["step_idx"], "target": aj,
                        "dir2004": dir2004, "annex2_valid": annex2_valid,
                    })

            if act == "WAIT_STAY" and sp["cisa_ext_active"] and sp["unlawful_activity"] and sn["actual_schengen_days"] > 90:
                wait_under_cisa_while_unlawful.append({"trace_id": tid, "step": ev["step_idx"], "loc": aj})

            if act in ("EXIT_JURISDICTION", "ENTER_JURISDICTION") and sp["cisa_ext_active"] and aj != sp["cisa_ext_ms_code"] and sn["cisa_ext_active"]:
                cisa_survives_exit_outside_ms.append({"trace_id": tid, "step": ev["step_idx"], "to": aj})

            # New Round-11 semantic anomaly checks
            if sn["border_refused"] and sn["border_refused_lawful"]:
                dual_refused_and_lawful_refused.append({
                    "trace_id": tid, "step": ev["step_idx"], "from": sp["location_code"], "to": aj,
                    "visa_entries": sp["visa_entries_remaining"], "prov_ms": sp["provisional_ms_code"], "prov_mode": sp["provisional_mode"],
                })
            if act == "ENTER_JURISDICTION" and loc_p.is_full_schengen and aj_p.is_full_schengen and sn["stranded_no_reentry"] and not sp["stranded_no_reentry"]:
                internal_schengen_stranded.append({
                    "trace_id": tid, "step": ev["step_idx"], "from": sp["location_code"], "to": aj,
                    "actual_days": sp["actual_schengen_days"], "prov_ms": sp["provisional_ms_code"], "prov_mode": sp["provisional_mode"],
                })
            if act == "CARRIER_PRE_BOARD_CHECK" and sp["provisional_active"] and sp["provisional_mode"] == 0 and sn["legal_conflict_triggered"] and not sp["legal_conflict_triggered"]:
                prov_mode0_carrier_legal_conflict.append({
                    "trace_id": tid, "step": ev["step_idx"], "from": sp["location_code"], "to": aj,
                    "prov_ms": sp["provisional_ms_code"], "actual_days": sp["actual_schengen_days"],
                })

        if tr["states"][-1]["other_schengen_ms_days"] > 90 and tr["category"] == "LAWFUL_NORMAL_TRAJECTORY":
            other_ms_overstay_lawful.append(tid)

    return {
        "total_traces": len(traces),
        "anomaly_traces": sum(1 for t in traces if t["category"] != "LAWFUL_NORMAL_TRAJECTORY"),
        "replay_failures": replay_failures,
        "engine_v4_reducible": engine_reducible,
        "round10_reducible_count": len(round10_reducible),
        "round10_reducible": round10_reducible,
        "round11_extended_reducible_count": len(round11_extended_reducible),
        "round11_extended_reducible": round11_extended_reducible,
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
        "dual_refused_and_lawful_refused": dual_refused_and_lawful_refused,
        "internal_schengen_stranded": internal_schengen_stranded,
        "prov_mode0_carrier_legal_conflict": prov_mode0_carrier_legal_conflict,
    }


def audit_paths_manifest_approved(traces: List[Dict[str, Any]]) -> Dict[str, Any]:
    files_to_check = [
        DYN_BMC_DIR / "__init__.py",
        DYN_BMC_DIR / "dynamic_bmc_engine.py",
        DYN_BMC_DIR / "run_dynamic_bmc.py",
        FULL_SEARCH_DIR / "jurisdiction_profiles_50.py",
    ]
    abs_path_hits = {str(p.relative_to(REPO_ROOT)): ("/home/coder/workspace" in p.read_text(encoding="utf-8")) for p in files_to_check}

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
            if hashlib.sha256((base / fname.strip()).read_bytes()).hexdigest() == exp_hex:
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
            agg["total_sat_witnesses"] == sum_sat == len(traces) == 93
            and agg["total_raw_sat_candidates"] == sum_raw == 2339
            and agg["total_rejected_reducible"] == sum_rej == 2246
            and agg["total_unsat_checks"] == sum_unsat == 7
            and agg["total_unknown_checks"] == sum_unk == 0
            and agg["total_solver_checks"] == sum_raw + sum_unsat + sum_unk == 2346
            and sum_raw - sum_rej == sum_sat
        ),
        "sums": {
            "sat": sum_sat, "raw": sum_raw, "rejected": sum_rej,
            "unsat": sum_unsat, "unknown": sum_unk, "total_checks": agg["total_solver_checks"],
        },
        "hygiene_disclosure_count": len(manifest["pruning_and_blocking_clauses"]["anti_padding_hygiene"]),
        "hygiene_disclosure_matches_engine": manifest["pruning_and_blocking_clauses"]["anti_padding_hygiene"] == list(HYGIENE_DISCLOSURE),
        "hardcoded_abs_path_hits": abs_path_hits,
        "all_paths_clean": not any(abs_path_hits.values()),
        "approved_sha256": approved,
        "exploratory_leaks_in_approved": leaks,
    }


# ---------------------------------------------------------------------------
# Z3 Verification Probes (Non-regression + ATK-34..36 + New ATK-37)
# ---------------------------------------------------------------------------

def run_z3_probes(profiles: List[BMCJurisdictionProfile]) -> List[Dict[str, Any]]:
    c2i = _c2i(profiles)
    probes: List[Dict[str, Any]] = []

    # 1. Non-regression probes (DSP-030..033, 035..036, 039..041)
    probes.append(_probe(
        "NONREG_DSP030_SE_suspends_BG_SIS_alert", k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["BG"],
            e[1].act == 5, e[1].act_j == c2i["BG"],
            e[2].act == 6, e[2].act_j == c2i["SE"],
            s[2].sis_alert_active,
        ],
    ))
    probes.append(_probe(
        "NONREG_DSP031_extraterritorial_day0_SIS_alert", k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[2].act == 5, s[2].location != e[2].act_j,
            z3.Not(z3.And(s[2].rp_active, s[2].rp_ms == e[2].act_j)),
            s[2].actual_schengen_days == 0,
        ],
    ))
    probes.append(_probe(
        "NONREG_DSP032_slot49_blocked_from_sovereign_or_entry", k=2, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[1].act_j == EXTERNAL_THIRD_COUNTRY_IDX,
            z3.Or(e[1].act == 1, e[1].act == 3, e[1].act == 4, e[1].act == 5, e[1].act == 6, e[1].act == 7, e[1].act == 9, e[1].act == 10, e[1].act == 11),
        ],
    ))
    probes.append(_probe(
        "NONREG_DSP035_rolling_90_180_reset", k=5, profiles=profiles, expected="sat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 0, s[0].visa_type == 3,
            e[0].act == 1, e[0].act_j == c2i["FR"],
            e[1].act == 0, e[1].dt == 80,
            e[2].act == 2, e[2].act_j == EXTERNAL_THIRD_COUNTRY_IDX,
            e[3].act == 0, e[3].dt == 90,
            e[4].act == 1, e[4].act_j == c2i["FR"],
            s[5].actual_schengen_days == 0, s[5].ees_recorded_days == 0, _z3_category_expr(s[5], 0),
        ],
    ))
    probes.append(_probe(
        "NONREG_DSP035_CISA_Art21_1_gt90d_other_MS_cannot_be_LAWFUL", k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["MT"],
            e[1].act == 3, e[1].act_j == c2i["MT"],
            e[2].act == 4, e[2].act_j == c2i["MT"],
            e[3].act == 1, e[3].act_j == c2i["CH"],
            e[4].act == 0, e[4].dt == 95,
            s[5].other_schengen_ms_days > 90, _z3_category_expr(s[5], 0),
        ],
    ))
    probes.append(_probe(
        "NONREG_DSP036_Art39_RP_holder_EES_enrollment", k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["FR"],
            e[1].act == 3, e[1].act_j == c2i["FR"],
            e[2].act == 4, e[2].act_j == c2i["FR"],
            e[3].act == 2, e[3].act_j == EXTERNAL_THIRD_COUNTRY_IDX,
            e[4].act == 1, e[4].act_j == c2i["SK"],
            s[5].rp_active, s[5].rp_is_uniform_art39, s[5].ees_clock_running,
        ],
    ))
    probes.append(_probe(
        "NONREG_ATK31A_SE_unilaterally_deletes_BG_SIS_alert", k=8, profiles=profiles, expected="unsat",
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
        "NONREG_ATK31B_BE_syncs_CH_RP_EES_exemption", k=4, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 3, e[1].act_j == c2i["CH"],
            e[2].act == 4, e[2].act_j == c2i["CH"],
            e[3].act == 7, e[3].act_j == c2i["BE"],
            s[4].ees_exempt_in_db,
        ],
    ))
    probes.append(_probe(
        "NONREG_ATK31C_revoked_RP_triggers_missed_ees_window", k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 3, e[1].act_j == c2i["ES"],
            e[2].act == 4, e[2].act_j == c2i["ES"],
            e[3].act == 5, e[3].act_j == c2i["ES"],
            e[4].act == 0, e[4].dt == 10,
            s[4].rp_revoked, z3.Not(s[4].rp_active), s[5].admin_friction_triggered,
        ],
    ))
    probes.append(_probe(
        "NONREG_ATK32A_GRANT_CISA20_2_under_unlawful_activity", k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 1, e[1].act_j == c2i["SI"], e[1].gainful_activity == True,
            e[2].act == 10, e[2].act_j == c2i["SI"],
            s[3].unlawful_activity, s[3].cisa_ext_active,
        ],
    ))
    probes.append(_probe(
        "NONREG_ATK32B_REVOKE_triggers_ees_false_overstay", k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 3, e[1].act_j == c2i["CH"],
            e[2].act == 4, e[2].act_j == c2i["CH"],
            e[3].act == 0, e[3].dt == 88,
            e[4].act == 5, e[4].act_j == c2i["CH"],
            s[5].sis_alert_active, z3.Not(s[5].rp_active), s[5].system_data_error_triggered,
        ],
    ))
    probes.append(_probe(
        "NONREG_ATK33A_CY_provisional_blocks_valid_UNIFORM_C_MULTI_ENTRY", k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 0, s[0].visa_type == 3,
            e[0].act == 1, e[0].act_j == c2i["CY"],
            e[1].act == 3, e[1].act_j == c2i["CY"],
            e[2].act == 9, e[2].act_j == c2i["CH"],
            s[3].visa_entries_remaining == 99, s[3].legal_conflict_triggered, s[3].stranded_no_reentry,
        ],
    ))

    # 2. ATK-34 (DSP-034 / DSP-038 / DSP-042): Verify v3 padded chains are blocked in v4 Z3 hygiene!
    probes.append(_probe(
        "ATK34A_v3_padded_k4_preEES_RENEW_after_step1_blocked_by_v4_hygiene",
        k=4, profiles=profiles, expected="unsat", with_hygiene_cat=1,
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1, s[0].t_cutover == 10,
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 8, e[1].act_j == c2i["ES"],
            e[2].act == 2, e[2].act_j == EXTERNAL_THIRD_COUNTRY_IDX,
            e[3].act == 1, e[3].act_j == c2i["NO"], e[3].gainful_activity == True,
            _z3_category_expr(s[4], 1),
        ],
    ))
    probes.append(_probe(
        "ATK34B_v3_padded_k4_ENTER_FR_EXIT_CY_blocked_by_v4_hygiene",
        k=4, profiles=profiles, expected="unsat", with_hygiene_cat=1,
        constraints_fn=lambda s, e: [
            s[0].t_cutover == 10,
            e[0].act == 1, e[0].act_j == c2i["FR"], e[0].gainful_activity == False,
            e[1].act == 2, e[1].act_j == c2i["CY"],
            e[2].act == 3, e[2].act_j == c2i["CY"],
            e[3].act == 1, e[3].act_j == c2i["NO"],
            _z3_category_expr(s[4], 1),
        ],
    ))

    # 3. ATK-35 (DSP-043): Derived Dir 2004/38 & Annex II <90d valid ETIAS NOT stranded by provisional receipt -> UNSAT!
    probes.append(_probe(
        "ATK35A_ENTER_provisional_blocks_derived_Dir2004_38_family_member",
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
    probes.append(_probe(
        "ATK35A_CARRIER_provisional_blocks_derived_Dir2004_38_family_member",
        k=3, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 3, s[0].visa_type == 4,
            s[0].mobile_eu_sponsor == True, s[0].accompanying_eu_sponsor == True,
            e[0].act == 1, e[0].act_j == c2i["CY"],
            e[1].act == 3, e[1].act_j == c2i["CY"],
            e[2].act == 9, e[2].act_j == c2i["NO"],
            s[3].stranded_no_reentry,
        ],
    ))
    probes.append(_probe(
        "ATK35B_ENTER_IT_provisional_blocks_AnnexII_visa_exempt_at_0_days",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["IT"],
            e[1].act == 3, e[1].act_j == c2i["IT"],
            e[2].act == 1, e[2].act_j == c2i["CH"],
            e[3].act == 1, e[3].act_j == c2i["DE-BUSINGEN"], e[3].gainful_activity == True,
            e[4].act == 1, e[4].act_j == c2i["CH"],
            s[5].actual_schengen_days < 90,
            s[5].legal_conflict_triggered, s[5].stranded_no_reentry,
        ],
    ))
    probes.append(_probe(
        "ATK35B_CARRIER_provisional_blocks_AnnexII_visa_exempt_within_90d",
        k=4, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 3, e[1].act_j == c2i["ES"],
            e[2].act == 2, e[2].act_j == c2i["CY"],
            e[3].act == 9, e[3].act_j == c2i["CH"],
            s[4].actual_schengen_days < 90, s[4].ees_recorded_days < 90,
            s[4].stranded_no_reentry,
        ],
    ))

    # 4. ATK-36 (DSP-044): Unlawful-activity wait & CISA exit extinction -> UNSAT!
    probes.append(_probe(
        "ATK36A_WAIT_STAY_in_Schengen_despite_unlawful_activity",
        k=5, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1, s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 10, e[1].act_j == c2i["CH"],
            e[2].act == 1, e[2].act_j == c2i["DE-BUSINGEN"], e[2].gainful_activity == True,
            e[3].act == 1, e[3].act_j == c2i["CH"],
            e[4].act == 0, e[4].dt == 180,
            s[5].unlawful_activity, s[5].actual_schengen_days == 180,
        ],
    ))
    probes.append(_probe(
        "ATK36B_EXIT_CISA20_2_survives_departing_ES_to_CY",
        k=4, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 10, e[1].act_j == c2i["ES"],
            e[2].act == 2, e[2].act_j == c2i["CY"],
            e[3].act == 0, e[3].dt == 10,
            s[4].cisa_ext_active,
        ],
    ))
    probes.append(_probe(
        "ATK36B_ENTER_CISA20_2_survives_entering_EE_from_ES",
        k=4, profiles=profiles, expected="unsat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1,
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 10, e[1].act_j == c2i["ES"],
            e[2].act == 1, e[2].act_j == c2i["EE"],
            s[3].cisa_ext_active,
        ],
    ))

    # 5. NEW ROUND-11 ADVERSARIAL PROBES (ATK-37A..F -> SAT exposures of residual bugs!)
    # ATK-37A: Mode-0 provisional receipt triggers LEGAL_CONFLICT at CARRIER_PRE_BOARD_CHECK (unlike ADMIN_FRICTION at ENTER),
    # and BMC_K6_LEGAL__03 classifies lawful carrier denial at 91 Schengen days (ex-CISA) as LEGAL_CONFLICT!
    probes.append(_probe(
        "ATK37A_CARRIER_mode0_provisional_triggers_LEGAL_CONFLICT_at_91d_ex_CISA",
        k=6, profiles=profiles, expected="sat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1, s[0].has_bilateral_cisa20_2_nationality == True,
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 10, e[1].act_j == c2i["CH"],
            e[2].act == 0, e[2].dt == 91,
            e[3].act == 2, e[3].act_j == c2i["CY"],
            e[4].act == 3, e[4].act_j == c2i["CY"],
            e[5].act == 9, e[5].act_j == c2i["CH"],
            z3.Not(s[6].cisa_ext_active),
            s[6].actual_schengen_days == 91,
            s[6].carrier_blocked, s[6].stranded_no_reentry, s[6].legal_conflict_triggered,
        ],
    ))
    # ATK-37B: S[0]=UK-GI -> ES -> ES-CM -> APPLY(ES-CM) -> CARRIER(DE) passes v4 Z3 hygiene yet collapses to k=3!
    probes.append(_probe(
        "ATK37B_v4_hygiene_allows_BMC_K4_LEGAL_02_reducible_to_k3",
        k=4, profiles=profiles, expected="sat", with_hygiene_cat=3,
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 4, s[0].visa_type == 5, s[0].location == c2i["UK-GI"],
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 2, e[1].act_j == c2i["ES-CM"],
            e[2].act == 3, e[2].act_j == c2i["ES-CM"],
            e[3].act == 9, e[3].act_j == c2i["DE"],
            _z3_category_expr(s[4], 3),
        ],
    ))
    # ATK-37C: FR-OR -> APPLY(FR-OR) -> NL-OCT -> ENTER(NL) passes v4 Z3 hygiene yet collapses to k=3/k=1!
    probes.append(_probe(
        "ATK37C_v4_hygiene_allows_BMC_K4_ADMIN_05_reducible_to_k3_and_k1",
        k=4, profiles=profiles, expected="sat", with_hygiene_cat=1,
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 4, s[0].visa_type == 5, s[0].location == EXTERNAL_THIRD_COUNTRY_IDX,
            e[0].act == 1, e[0].act_j == c2i["FR-OR"],
            e[1].act == 3, e[1].act_j == c2i["FR-OR"],
            e[2].act == 1, e[2].act_j == c2i["NL-OCT"],
            e[3].act == 1, e[3].act_j == c2i["NL"],
            _z3_category_expr(s[4], 1),
        ],
    ))
    # ATK-37D: Internal Schengen crossing (DK->CH / ES->CH) sets border_refused=True & stranded_no_reentry=True!
    probes.append(_probe(
        "ATK37D_internal_Schengen_ES_to_CH_at_91d_sets_stranded_and_LEGAL_CONFLICT",
        k=4, profiles=profiles, expected="sat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 4, s[0].visa_type == 5, s[0].location == c2i["UK-GI"],
            e[0].act == 1, e[0].act_j == c2i["ES"],
            e[1].act == 3, e[1].act_j == c2i["ES"],
            e[2].act == 0, e[2].dt == 91,
            e[3].act == 1, e[3].act_j == c2i["CH"],
            s[4].border_refused, s[4].stranded_no_reentry, s[4].legal_conflict_triggered,
        ],
    ))
    # ATK-37E: Dual simultaneous border_refused=True AND border_refused_lawful=True on exhausted single-entry C-visa!
    probes.append(_probe(
        "ATK37E_exhausted_C_visa_sets_both_border_refused_and_border_refused_lawful",
        k=4, profiles=profiles, expected="sat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 0, s[0].visa_type == 1,
            e[0].act == 1, e[0].act_j == c2i["DK"],
            e[1].act == 3, e[1].act_j == c2i["DK"],
            e[2].act == 2, e[2].act_j == c2i["UK-GI"],
            e[3].act == 1, e[3].act_j == c2i["NO"],
            s[4].visa_entries_remaining == 0,
            s[4].border_refused, s[4].border_refused_lawful, s[4].stranded_no_reentry,
        ],
    ))
    # ATK-37F: Unlawful gainful work in DK masks ees_false_overstay (SYSTEM_DATA_ERROR -> ADMIN_FRICTION) in DK-FO!
    probes.append(_probe(
        "ATK37F_unlawful_activity_masks_ees_false_overstay_in_DK_FO",
        k=4, profiles=profiles, expected="sat",
        constraints_fn=lambda s, e: [
            s[0].traveler_class == 1, s[0].t_cutover == 0,
            e[0].act == 1, e[0].act_j == c2i["CH"],
            e[1].act == 1, e[1].act_j == c2i["DK"], e[1].gainful_activity == True,
            e[2].act == 2, e[2].act_j == c2i["DK-FO"],
            e[3].act == 0, e[3].dt == 91,
            s[4].ees_overstay_flag, z3.Not(s[4].system_data_error_triggered), s[4].actual_schengen_days == 0,
        ],
    ))

    return probes


def main() -> int:
    profiles = build_bmc_jurisdiction_profiles()
    traces = json.loads((EXPERIMENTS_DIR / "dynamic_bmc_traces_k1_to_k6.json").read_text(encoding="utf-8"))["traces"]

    integrity = audit_paths_manifest_approved(traces)
    corpus = audit_trace_corpus(traces, profiles)
    z3_probes = run_z3_probes(profiles)

    # Check v3 padded traces explicitly against v4 find_generalized_reducible_python
    c2i = _c2i(profiles)
    def _clean_s0(**overrides):
        d = {fn: -1 for fn in STATE_FIELD_NAMES}
        for fn in (
            "clock", "t_execution", "actual_schengen_days", "other_schengen_ms_days",
            "days_outside_schengen_continuous", "cisa_bilat_days_in_ms", "visa_type",
            "visa_entries_remaining", "provisional_mode", "ees_recorded_days", "ees_passport_version",
        ):
            d[fn] = 0
        for fn in STATE_FIELD_NAMES:
            if fn in (
                "has_bilateral_cisa20_2_nationality", "mobile_eu_sponsor", "accompanying_eu_sponsor",
                "providing_cross_border_service", "gainful_activity_active", "unlawful_activity",
                "actual_overstay", "etias_valid", "rp_active", "rp_revoked", "rp_is_uniform_art39",
                "rp_is_local_non_schengen", "provisional_active", "cisa_ext_active", "has_ees_record",
                "ees_clock_running", "ees_exempt_in_db", "ees_overstay_flag", "sis_alert_active",
                "sis_suspended_not_deleted", "judicial_suspension_served", "sis_prior_consultation_needed",
                "sis_prior_consultation_done", "mid_yellow_link", "eurodac_enrolled", "appeal_pending",
                "appeal_suspensive", "non_entry_fiction_active", "asylum_shield_active", "entry_ban_active",
                "entry_ban_clock_started", "border_refused", "border_refused_lawful", "carrier_blocked",
                "carrier_blocked_lawful", "stranded_no_reentry", "removal_exposed",
                "admin_friction_triggered", "system_data_error_triggered", "legal_conflict_triggered",
            ):
                d[fn] = False
        d["etias_passport_version"] = 1
        d["passport_version"] = 1
        d["location"] = EXTERNAL_THIRD_COUNTRY_IDX
        d["t_cutover"] = 10
        d.update(overrides)
        return StateSnapshot(**d)

    v3_padded_tests = {
        "v3_BMC_K4_ADMIN_01": (
            _clean_s0(traveler_class=1, etias_valid=True),
            [
                EventStep(1, 1, c2i["ES"], 0, False, 0),
                EventStep(2, 8, c2i["ES"], 0, False, 0),
                EventStep(3, 2, EXTERNAL_THIRD_COUNTRY_IDX, 0, False, 0),
                EventStep(4, 1, c2i["NO"], 0, True, 3),
            ],
            1,
        ),
        "v3_BMC_K4_ADMIN_03": (
            _clean_s0(traveler_class=3, visa_type=4, visa_entries_remaining=99, mobile_eu_sponsor=True, accompanying_eu_sponsor=True),
            [
                EventStep(1, 1, c2i["FR"], 0, False, 0),
                EventStep(2, 2, c2i["CY"], 0, False, 0),
                EventStep(3, 3, c2i["CY"], 0, False, 0),
                EventStep(4, 1, c2i["NO"], 0, False, 0),
            ],
            1,
        ),
    }
    v3_padded_results = {
        name: {
            "replay_ok": replay_trace_python(s0, evs, profiles)[0],
            "v4_reducible": find_generalized_reducible_python(s0, evs, profiles, cat),
        }
        for name, (s0, evs, cat) in v3_padded_tests.items()
    }

    print("=== 1. MANIFEST, PATHS, HYGIENE & APPROVED INTEGRITY ===")
    print(json.dumps(integrity, indent=2))
    print("\n=== 2. CORPUS AUDIT (93 TRACES, 37 ANOMALIES) ===")
    print(json.dumps(corpus, indent=2))
    print("\n=== 3. V3 PADDED CHAINS TESTED ON V4 MINIMALITY ===")
    print(json.dumps(v3_padded_results, indent=2))
    print("\n=== 4. Z3 PROBES ===")
    print(json.dumps(z3_probes, indent=2))

    # Assertions for core Round-11 closure checks
    assert integrity["manifest_counts_exact"], "Manifest counts mismatch!"
    assert integrity["hygiene_disclosure_count"] == 14 and integrity["hygiene_disclosure_matches_engine"], "Hygiene disclosure mismatch!"
    assert integrity["all_paths_clean"], "Hardcoded paths found!"
    assert integrity["approved_sha256"]["v1.0"]["ok"] == 7 and integrity["approved_sha256"]["v1.1"]["ok"] == 7, "Approved SHA256 mismatch!"
    assert not integrity["exploratory_leaks_in_approved"], "Exploratory leak in approved!"
    assert not corpus["replay_failures"], f"Replay failures: {corpus['replay_failures']}"
    assert corpus["round10_reducible_count"] == 0, f"Round-10 reductions still fail: {corpus['round10_reducible']}"
    assert not corpus["provisional_blocks_exempt_traveler"], "ATK-35 corpus breach!"
    assert not corpus["wait_under_cisa_while_unlawful"], "ATK-36A corpus breach!"
    assert not corpus["cisa_survives_exit_outside_ms"], "ATK-36B corpus breach!"
    for pr in z3_probes:
        assert pr["passed_expectation"], f"Probe {pr['probe']} failed expectation: {pr['observed']} != {pr['expected']}"

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
