"""
Track 2 Approved Z3 4.15.4 SMT/BMC Probes (`approved_probes_v1_1.py` — Probes 1–6).

Promoted identically from `MODEL/exploratory/z3_exploratory_probes.py` (commit `d1ac165`)
under PI-Authorized Track-2 Release v1.1 (building on `DEC-024`) and Independent
Red Team `05B` Round-5 clearance (`ROUND5_REPORT.md`, 6/6 probes verified
`SURVIVES_AS_EXPLORATORY_QUESTION` & 17/17 disputes CLOSED).

Implements Probes 1–6 strictly under `ActProvenance.LAWFUL_STATUTORY_ACT`:
  - Probe 1 (Engine B/D/E): Short-stay EES entry -> residence permit -> lawful
    EES Art. 35(6) 5-working-day erasure window -> Day-91 automated EES overstayer
    flag contradicting lawful domestic stay.
  - Probe 2 (Engine B/C/D/E): MS-A residence permit + MS-B SIS Art. 24 alert ->
    judicial suspension at t_service -> delayed t_db_visible deletion ->
    MS-C ordinary non-transit external border refusal despite active suspension
    (with explicit SBC Art. 6(5)(a) transit-to-issuing-MS override modeling).
  - Probe 3 (Engine D/E/F): Passport replacement + transliteration change ->
    ETIAS invalidation + MID YELLOW link -> border lockout despite derived
    substantive entitlement (distinguishing formal refusal from Reg 2019/817
    manual-verification hold).
  - Probe 4 (Lean P5 Non-Commutativity): Symbolic search across all pairs in the
    4-action subset starting from verified reachable states, discovering all 3
    non-commuting pairs `(Revoke, Synchronize)`, `(Revoke, ChangeResidenceStatus)`,
    and `(Synchronize, Delete)`.
  - Probe 5 (Engine A/C/E): Private-carrier pre-boarding gatekeeping (Dir 2001/51/EC /
    CISA Art. 26) vs. derived Dir 2004/38/EC Art. 3(1) / Ryanair C-754/18 EU family
    card entitlement, McCarthy C-434/09 static-sponsor & unaccompanied exclusions,
    Art. 27 SIS proportionality, and Touring Tours C-412/17 internal-route controls.
  - Probe 6 (Engine C/E): 7-regime multi-country provisional renewal asymmetry
    (DE §81(4)/§81(3), FR récépissé, IT ricevuta, ES autorización de regreso,
    PL Art. 108 stempel, HU Btátv. 20. § (5) ITJI) anchored on DG HOME Annex 22
    (11/08/2026) and audited national statutes across 14 regime×border + 20 ETIAS/Visa
    + 4 precision differential cells.

GOVERNANCE NOTICE:
    APPROVED_MODEL_v1.1 — PI-AUTHORIZED CORE KERNEL + PROBES 1–6 (ROUND-5 VERIFIED).
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

import z3

from core_kernel import (
    APPROVED_DISCLAIMER,
    APPROVED_RULE_STATUS,
    ActProvenance,
    AnomalyEngine,
    EventTimestamps,
    TransitionStep,
)
from schengen_oracle import (
    ActionType,
    AdminProcState,
    BorderEvent,
    CIRIdentity,
    CountryCode,
    CountryEntitlement,
    DatabaseState,
    DocLegalStatus,
    DocType,
    DocumentRecord,
    DocumentState,
    ETIASRecord,
    EntitlementState,
    EntryRight,
    IdentityState,
    LegalCategory,
    SchengenAction,
    SchengenOracle,
    SchengenState,
    SpatialState,
    StayBasis,
    VISRecord,
    ZoneType,
)

DEFAULT_TIMEOUT_MS = 5000


@dataclass
class ProbeRunResult:
    probe_id: str
    title: str
    engines: List[str]
    invoked_rule_ids: List[str]
    action_skeleton: List[str]
    violated_property: str
    raw_variable_domains: Dict[str, Any]
    exact_encoded_constraints: List[str]
    pruning_symmetry_blocking_clauses: List[str]
    timeout_cap_ms: int
    searched_combinations: int
    sat_count: int
    unsat_count: int
    unknown_count: int
    unexplored_space_disclosure: str
    solver_runtime_ms: float
    primary_query_result: str
    control_queries: List[Dict[str, Any]]
    minimized_witness: Dict[str, Any]
    research_questions_for_legal_team: List[str]
    initial_state: SchengenState
    witness_steps: List[TransitionStep[SchengenAction]]
    z3_expected_outcome: Dict[str, Any]
    branch_b_steps: Optional[List[TransitionStep[SchengenAction]]] = None
    branch_b_initial_state: Optional[SchengenState] = None
    primary_sat: int = 0
    control_sat: int = 0
    optimize_passes: int = 0
    total_solver_calls: int = 0
    additional_pair_verifications: Optional[List[Dict[str, Any]]] = None


def _base_ts(t: int) -> EventTimestamps:
    return EventTimestamps(
        t_legal_effect=t,
        t_decision=t,
        t_service=t,
        t_db_entry=t,
        t_db_visible=t,
        t_execution=t,
    )


def _run_control_query(
    name: str,
    build_solver_fn: Callable[[], z3.Solver],
    expected: str,
    timeout_ms: int,
) -> Tuple[Dict[str, Any], str]:
    s = build_solver_fn()
    s.set("timeout", timeout_ms)
    t0 = time.perf_counter()
    res = s.check()
    dt = (time.perf_counter() - t0) * 1000.0
    res_str = str(res).upper()
    return (
        {
            "query_name": name,
            "expected": expected,
            "actual": res_str,
            "passed": res_str == expected,
            "runtime_ms": round(dt, 3),
        },
        res_str,
    )


def _safe_optimize_model(
    opt: z3.Optimize, primary_solver: z3.Solver, primary_res: str
) -> Tuple[str, Optional[z3.ModelRef]]:
    """
    Run `opt.check()` and guard `opt.model()` strictly on `z3.sat`.
    Falls back to `primary_solver.model()` only if Optimize timed out and primary was SAT.
    """
    opt_check = opt.check()
    opt_res = str(opt_check).upper()
    if opt_check == z3.sat:
        return opt_res, opt.model()
    if primary_res == "SAT":
        return opt_res, primary_solver.model()
    return opt_res, None


def _tally_counts(
    primary_res: str,
    opt_res: str,
    control_res_list: List[str],
    extra_sat: int = 0,
    extra_unsat: int = 0,
    extra_unk: int = 0,
) -> Dict[str, int]:
    """
    Accurately count distinct SAT/UNSAT/UNKNOWN queries WITHOUT double-counting
    the Optimize re-solve inside `sat_count` or `primary_sat`.
    """
    p_sat = 1 if primary_res == "SAT" else 0
    p_unsat = 1 if primary_res == "UNSAT" else 0
    p_unk = 1 if primary_res == "UNKNOWN" else 0
    c_sat = sum(1 for r in control_res_list if r == "SAT")
    c_unsat = sum(1 for r in control_res_list if r == "UNSAT")
    c_unk = sum(1 for r in control_res_list if r == "UNKNOWN")
    opt_unk = 1 if opt_res == "UNKNOWN" else 0

    distinct_queries = 1 + len(control_res_list) + extra_sat + extra_unsat + extra_unk
    total_calls = distinct_queries + 1  # +1 for Optimize minimization pass
    return {
        "primary_sat": p_sat,
        "control_sat": c_sat,
        "sat_count": p_sat + c_sat + extra_sat,
        "unsat_count": p_unsat + c_unsat + extra_unsat,
        "unknown_count": p_unk + c_unk + opt_unk + extra_unk,
        "optimize_passes": 1,
        "distinct_queries": distinct_queries,
        "total_solver_calls": total_calls,
    }


def run_probe_1(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 1 (Engine B/D/E): Short-stay EES entry -> in-country residence permit ->
    lawful Art. 35(6) 5-working-day erasure window -> Day-91 automated EES overstayer flag.
    """
    t_start = time.perf_counter()

    def build_base(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "t_enter": z3.Int("t_enter"),
            "t_apply": z3.Int("t_apply"),
            "t_permit_effect": z3.Int("t_permit_effect"),
            "t_permit_decision": z3.Int("t_permit_decision"),
            "t_permit_service": z3.Int("t_permit_service"),
            "t_erase_db_entry": z3.Int("t_erase_db_entry"),
            "t_erase_db_visible": z3.Int("t_erase_db_visible"),
            "t_eval": z3.Int("t_eval"),
        }
        # Finite domains
        s.add(v["t_enter"] >= 0, v["t_enter"] <= 30)
        s.add(v["t_apply"] >= 1, v["t_apply"] <= 120)
        s.add(v["t_permit_effect"] >= 1, v["t_permit_effect"] <= 120)
        s.add(v["t_permit_decision"] >= 1, v["t_permit_decision"] <= 120)
        s.add(v["t_permit_service"] >= 1, v["t_permit_service"] <= 120)
        s.add(v["t_erase_db_entry"] >= 1, v["t_erase_db_entry"] <= 150)
        s.add(v["t_erase_db_visible"] >= 1, v["t_erase_db_visible"] <= 150)
        s.add(v["t_eval"] >= 1, v["t_eval"] <= 120)

        # Lawful statutory progression
        s.add(v["t_enter"] <= v["t_apply"])
        s.add(v["t_apply"] <= v["t_permit_decision"])
        s.add(v["t_apply"] <= v["t_permit_effect"])
        s.add(v["t_permit_decision"] <= v["t_permit_service"])
        # EES Reg Art. 35(6): lawful erasure pipeline bounded by 5 working days (<= 7 calendar days)
        s.add(v["t_erase_db_entry"] >= v["t_permit_decision"])
        s.add(v["t_erase_db_visible"] >= v["t_erase_db_entry"])
        s.add((v["t_erase_db_visible"] - v["t_permit_decision"]) <= 7)
        # Evaluation occurs on or after entry
        s.add(v["t_eval"] >= v["t_enter"])

        # Derived predicates
        ees_not_erased = v["t_eval"] < v["t_erase_db_visible"]
        ees_days = v["t_eval"] - v["t_enter"] + 1
        ees_overstay_flag = z3.And(ees_not_erased, ees_days > 90)
        actual_overstay = z3.And(v["t_eval"] < v["t_permit_effect"], ees_days > 90)
        v["ees_overstay_flag"] = ees_overstay_flag
        v["actual_overstay"] = actual_overstay

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            # Primary anomaly target: permit granted & served within 90-day stay,
            # evaluated on/after service, yet EES still flags overstay inside the
            # lawful 5-working-day Art. 35(6) erasure window.
            s.add(
                v["t_permit_effect"] <= v["t_permit_decision"],
                v["t_permit_effect"] <= v["t_enter"] + 89,
                v["t_eval"] >= v["t_permit_service"],
                ees_overstay_flag == True,
                actual_overstay == False,
            )
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()

    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["t_eval"] - vars_map["t_enter"])
    opt.minimize(vars_map["t_erase_db_visible"] - vars_map["t_permit_decision"])
    opt.minimize(vars_map["t_enter"])
    opt_res, m = _safe_optimize_model(opt, solver, primary_res)
    assert m is not None, "Probe 1 primary query unexpectedly failed"

    witness = {k: m[v].as_long() for k, v in vars_map.items() if isinstance(v, z3.ArithRef)}
    witness["inclusive_ees_days_at_eval"] = witness["t_eval"] - witness["t_enter"] + 1
    witness["art35_6_erasure_lag_days"] = (
        witness["t_erase_db_visible"] - witness["t_permit_decision"]
    )

    controls: List[Dict[str, Any]] = []
    control_res_list: List[str] = []

    for name, fn, expected in [
        (
            "instant_art35_6_erasure_before_eval",
            lambda s, v: s.add(
                v["t_erase_db_visible"] <= v["t_eval"],
                v["ees_overstay_flag"] == True,
            ),
            "UNSAT",
        ),
        (
            "within_90_day_window_no_overstayer_flag",
            lambda s, v: s.add(
                (v["t_eval"] - v["t_enter"] + 1) <= 90,
                v["ees_overstay_flag"] == True,
            ),
            "UNSAT",
        ),
        (
            "art35_6_erasure_lag_gt_7_days_unlawful",
            lambda s, v: s.add(
                (v["t_erase_db_visible"] - v["t_permit_decision"]) > 7,
            ),
            "UNSAT",
        ),
        (
            "actual_overstay_satisfiable_without_valid_stay_basis",
            lambda s, v: s.add(
                v["actual_overstay"] == True,
            ),
            "SAT",
        ),
    ]:
        ctrl, ctrl_res = _run_control_query(
            name,
            lambda f=fn: build_base(f)[0],
            expected,
            timeout_ms,
        )
        controls.append(ctrl)
        control_res_list.append(ctrl_res)

    counts = _tally_counts(primary_res, opt_res, control_res_list)

    init_state = SchengenState(
        identity=IdentityState(
            person_id="PERSON_P1",
            nationalities=("ANNEX_II_TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
            identity_categories=(LegalCategory.TCN_SHORT_STAY,),
        ),
        documents=DocumentState(
            documents=(
                DocumentRecord(
                    doc_id="PP_1",
                    doc_type=DocType.PASSPORT,
                    issuing_state=CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                    valid_from=0,
                    valid_until=3650,
                    sbc_art39_notified=False,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                ),
            )
        ),
        entitlements=EntitlementState(
            by_country=(
                CountryEntitlement(
                    country=CountryCode.MS_A,
                    entry_right=EntryRight.PERMITTED,
                    stay_basis=(StayBasis.SHORT_STAY_90_180,),
                    ees_exempt=False,
                    etias_exempt=True,
                ),
            )
        ),
        spatial=SpatialState(),
        admin_proc=AdminProcState(),
        databases=DatabaseState(),
        clock=0,
    )

    te = witness["t_enter"]
    ta = witness["t_apply"]
    tpe = witness["t_permit_effect"]
    tpd = witness["t_permit_decision"]
    tps = witness["t_permit_service"]
    tedb = witness["t_erase_db_entry"]
    tedv = witness["t_erase_db_visible"]
    tev = witness["t_eval"]

    steps = [
        TransitionStep(
            step_index=0,
            action=SchengenAction(ActionType.ENTER, country=CountryCode.MS_A),
            actor="BORDER_MS_A",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(te),
            invoked_rules=("EU-SBC-01",),
            note="Lawful short-stay entry recorded in crossing_history and EES.",
        ),
        TransitionStep(
            step_index=1,
            action=SchengenAction(
                ActionType.APPLY,
                country=CountryCode.MS_A,
                doc_type=DocType.RESIDENCE_PERMIT_1030,
                target_id="APP_RES_1",
            ),
            actor="APPLICANT",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(ta),
            invoked_rules=("NAT-PROC-RESIDENCE-ISSUE",),
            note="Timely in-country residence permit application.",
        ),
        TransitionStep(
            step_index=2,
            action=SchengenAction(
                ActionType.ISSUE,
                country=CountryCode.MS_A,
                doc_id="RES_1",
                doc_type=DocType.RESIDENCE_PERMIT_1030,
                valid_until=tpe + 365,
            ),
            actor="IMMIGRATION_MS_A",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(
                t_legal_effect=tpe,
                t_decision=tpd,
                t_service=tps,
                t_db_entry=tedb,
                t_db_visible=tedv,
                t_execution=tps,
            ),
            invoked_rules=("NAT-PROC-RESIDENCE-ISSUE", "EU-EES-02"),
            note="Permit issued; EES Art. 35(6) erasure queued within <=5 working days (<=7 calendar days).",
        ),
        TransitionStep(
            step_index=3,
            action=SchengenAction(
                ActionType.CHANGE_RESIDENCE_STATUS,
                country=CountryCode.MS_A,
                new_category=LegalCategory.TCN_RESIDENT,
            ),
            actor="STATUTORY_STATUS",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(
                t_legal_effect=tpe,
                t_decision=tpd,
                t_service=tps,
                t_db_entry=tps,
                t_db_visible=tps,
                t_execution=tps,
            ),
            invoked_rules=("EU-EES-01",),
            note="Status shifts from TCN_SHORT_STAY to TCN_RESIDENT (EES-exempt).",
        ),
        TransitionStep(
            step_index=4,
            action=SchengenAction(ActionType.SYNCHRONIZE, country=CountryCode.MS_A),
            actor="EU_LISA_EES",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tev),
            invoked_rules=("EU-IO-01", "EU-EES-02"),
            note="Day-91 automated EES calculator runs within lawful 5-working-day Art. 35(6) erasure lag.",
        ),
    ]

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_1_EES_ART35_6_DAY91_OVERSTAY",
        title="Short-Stay EES Entry -> In-Country Residence Permit -> Lawful 5-Working-Day Art. 35(6) Window -> Day-91 Overstayer Flag",
        engines=[AnomalyEngine.B_TEMPORAL.value, AnomalyEngine.D_DB_INCONSISTENCY.value, AnomalyEngine.E_RIGHTS_LOSS.value],
        invoked_rule_ids=["EU-SBC-01", "EU-SBC-03", "EU-EES-01", "EU-EES-02", "EU-IO-01", "NAT-PROC-RESIDENCE-ISSUE"],
        action_skeleton=["Enter", "Apply", "Issue", "ChangeResidenceStatus", "Synchronize"],
        violated_property="ees_reports_overstayer(S) AND NOT actual_overstayer(S)",
        raw_variable_domains={
            "t_enter": "[0, 30]",
            "t_apply": "[1, 120]",
            "t_permit_effect": "[1, 120]",
            "t_permit_decision": "[1, 120]",
            "t_permit_service": "[1, 120]",
            "t_erase_db_entry": "[1, 150]",
            "t_erase_db_visible": "[1, 150]",
            "t_eval": "[1, 120]",
        },
        exact_encoded_constraints=[
            "t_enter <= t_apply <= t_permit_decision <= t_permit_service",
            "t_apply <= t_permit_effect AND t_eval >= t_enter",
            "t_erase_db_entry >= t_permit_decision AND t_erase_db_visible >= t_erase_db_entry",
            "t_erase_db_visible - t_permit_decision <= 7 (EES Art. 35(6) 5-working-day lawful ceiling)",
            "ees_overstay_flag == (t_eval < t_erase_db_visible AND (t_eval - t_enter + 1) > 90)",
            "actual_overstay == (t_eval < t_permit_effect AND (t_eval - t_enter + 1) > 90)",
            "PRIMARY TARGET: t_permit_effect <= t_permit_decision AND t_permit_effect <= t_enter + 89 AND t_eval >= t_permit_service AND ees_overstay_flag AND NOT actual_overstay",
        ],
        pruning_symmetry_blocking_clauses=[
            "Single-jurisdiction symmetry reduction to MS_A",
            "Track-2 restriction: ActProvenance == LAWFUL_STATUTORY_ACT only",
            "Optimization minimizes (t_eval - t_enter), (t_erase_db_visible - t_permit_decision), and t_enter",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=counts["distinct_queries"],
        sat_count=counts["sat_count"],
        unsat_count=counts["unsat_count"],
        unknown_count=counts["unknown_count"],
        primary_sat=counts["primary_sat"],
        control_sat=counts["control_sat"],
        optimize_passes=counts["optimize_passes"],
        total_solver_calls=counts["total_solver_calls"],
        unexplored_space_disclosure=(
            "Bounded to single short-stay entry, integer day ticks in [0, 150], and 1 Member State (MS_A). "
            "Rolling 90/180 multi-entry calculation is implemented in SchengenOracle; Z3 Probe 1 models single-entry timing."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "Even within the lawful 5-working-day ceiling of EES Reg Art. 35(6) (<=7 calendar days), when a residence permit is granted near Day 84-89, an automated Day-91 EES overstayer flag can fire before erasure completes: does Art. 35(5)/SBC Art. 12(2) automatically suppress adverse consequences without border-guard rebuttal?",
            "When an automated EES Art. 12 overstayer flag is generated solely during the lawful 5-working-day Art. 35(6) erasure window while domestic residence is already in effect, what carrier/border safeguards prevent wrongful Art. 14 refusal or SIS return-alert escalation?",
            "Does an in-country RENEWAL_RECEIPT (not notified under SBC Art. 39) also trigger EES Art. 35(6) erasure, or is EES erasure restricted to issued residence permits / D-visas?",
        ],
        initial_state=init_state,
        witness_steps=steps,
        z3_expected_outcome={"ees_reports_overstayer": True, "actual_overstayer": False},
    )


def run_probe_2(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 2 (Engine B/C/D/E): MS-A residence permit + MS-B SIS Art. 24 alert ->
    judicial suspension at t_service -> delayed t_db_visible deletion ->
    MS-C ordinary non-transit external border refusal despite active suspension.
    """
    t_start = time.perf_counter()

    def build_base(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "t_alert_effect": z3.Int("t_alert_effect"),
            "t_alert_visible": z3.Int("t_alert_visible"),
            "t_appeal": z3.Int("t_appeal"),
            "t_suspend_decision": z3.Int("t_suspend_decision"),
            "t_suspend_service": z3.Int("t_suspend_service"),
            "t_withdraw_db_entry": z3.Int("t_withdraw_db_entry"),
            "t_withdraw_db_visible": z3.Int("t_withdraw_db_visible"),
            "t_approach_ms_c": z3.Int("t_approach_ms_c"),
            "transit_to_issuing_ms": z3.Bool("transit_to_issuing_ms"),
            "on_ms_c_national_alert": z3.Bool("on_ms_c_national_alert"),
        }
        s.add(v["t_alert_effect"] >= 1, v["t_alert_effect"] <= 20)
        s.add(v["t_alert_visible"] >= 1, v["t_alert_visible"] <= 20)
        s.add(v["t_appeal"] >= 2, v["t_appeal"] <= 30)
        s.add(v["t_suspend_decision"] >= 3, v["t_suspend_decision"] <= 40)
        s.add(v["t_suspend_service"] >= 3, v["t_suspend_service"] <= 40)
        s.add(v["t_withdraw_db_entry"] >= 3, v["t_withdraw_db_entry"] <= 60)
        s.add(v["t_withdraw_db_visible"] >= 3, v["t_withdraw_db_visible"] <= 60)
        s.add(v["t_approach_ms_c"] >= 1, v["t_approach_ms_c"] <= 50)

        s.add(v["t_alert_effect"] <= v["t_alert_visible"])
        s.add(v["t_alert_visible"] < v["t_appeal"])
        s.add(v["t_appeal"] <= v["t_suspend_decision"])
        s.add(v["t_suspend_decision"] <= v["t_suspend_service"])
        s.add(v["t_withdraw_db_entry"] >= v["t_suspend_decision"])
        s.add(v["t_withdraw_db_visible"] >= v["t_withdraw_db_entry"])
        s.add(v["t_approach_ms_c"] >= v["t_withdraw_db_entry"])

        judicial_suspension_active = v["t_approach_ms_c"] >= v["t_suspend_service"]
        ms_c_sees_active_sis = z3.And(
            v["t_approach_ms_c"] >= v["t_alert_visible"],
            v["t_approach_ms_c"] < v["t_withdraw_db_visible"],
        )
        sbc_art6_5a_transit_override = z3.And(
            v["transit_to_issuing_ms"], z3.Not(v["on_ms_c_national_alert"])
        )
        ms_c_refusal_sis = z3.And(
            ms_c_sees_active_sis, z3.Not(sbc_art6_5a_transit_override)
        )

        v["judicial_suspension_active"] = judicial_suspension_active
        v["ms_c_sees_active_sis"] = ms_c_sees_active_sis
        v["sbc_art6_5a_transit_override"] = sbc_art6_5a_transit_override
        v["ms_c_refusal_sis"] = ms_c_refusal_sis

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            # Explicit non-transit ordinary entry branch into MS-C (transit_to_issuing_ms=False)
            # without national alert at MS-C: SBC Art. 6(5)(a) transit exception does not apply.
            s.add(
                v["transit_to_issuing_ms"] == False,
                v["on_ms_c_national_alert"] == False,
                judicial_suspension_active == True,
                ms_c_refusal_sis == True,
            )
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()

    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["t_approach_ms_c"])
    opt.minimize(vars_map["t_withdraw_db_visible"] - vars_map["t_suspend_service"])
    opt_res, m = _safe_optimize_model(opt, solver, primary_res)
    assert m is not None, "Probe 2 primary query unexpectedly failed"

    witness: Dict[str, Any] = {
        k: m[v].as_long() for k, v in vars_map.items() if isinstance(v, z3.ArithRef)
    }
    witness["transit_to_issuing_ms"] = z3.is_true(m[vars_map["transit_to_issuing_ms"]])
    witness["on_ms_c_national_alert"] = z3.is_true(m[vars_map["on_ms_c_national_alert"]])

    controls: List[Dict[str, Any]] = []
    control_res_list: List[str] = []
    for name, fn, expected in [
        (
            "zero_sync_lag_withdraw_visible_before_approach",
            lambda s, v: s.add(
                v["t_withdraw_db_visible"] <= v["t_approach_ms_c"],
                v["ms_c_sees_active_sis"] == True,
            ),
            "UNSAT",
        ),
        (
            "approach_before_service_no_active_suspension",
            lambda s, v: s.add(
                v["t_approach_ms_c"] < v["t_suspend_service"],
                v["judicial_suspension_active"] == True,
            ),
            "UNSAT",
        ),
        (
            "sbc_art6_5a_transit_to_issuing_ms_prevents_sis_refusal",
            lambda s, v: s.add(
                v["transit_to_issuing_ms"] == True,
                v["on_ms_c_national_alert"] == False,
                v["ms_c_refusal_sis"] == True,
            ),
            "UNSAT",
        ),
    ]:
        ctrl, ctrl_res = _run_control_query(
            name,
            lambda f=fn: build_base(f)[0],
            expected,
            timeout_ms,
        )
        controls.append(ctrl)
        control_res_list.append(ctrl_res)

    counts = _tally_counts(primary_res, opt_res, control_res_list)

    init_state = SchengenState(
        identity=IdentityState(
            person_id="PERSON_P2",
            nationalities=("TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
            identity_categories=(LegalCategory.TCN_RESIDENT,),
        ),
        documents=DocumentState(
            documents=(
                DocumentRecord(
                    doc_id="PP_2",
                    doc_type=DocType.PASSPORT,
                    issuing_state=CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                    valid_from=0,
                    valid_until=3650,
                    sbc_art39_notified=False,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                ),
                DocumentRecord(
                    doc_id="RES_A",
                    doc_type=DocType.RESIDENCE_PERMIT_1030,
                    issuing_state=CountryCode.MS_A,
                    linked_passport_id="PP_2",
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                    valid_from=0,
                    valid_until=365,
                    sbc_art39_notified=True,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                ),
            )
        ),
        entitlements=EntitlementState(
            by_country=(
                CountryEntitlement(
                    country=CountryCode.MS_A,
                    entry_right=EntryRight.PERMITTED,
                    stay_basis=(StayBasis.NATIONAL_RESIDENCE,),
                    intra_schengen_move=True,
                    ees_exempt=True,
                    etias_exempt=True,
                ),
                CountryEntitlement(
                    country=CountryCode.MS_C,
                    entry_right=EntryRight.PERMITTED,
                    stay_basis=(StayBasis.SHORT_STAY_90_180,),
                    intra_schengen_move=True,
                    ees_exempt=True,
                    etias_exempt=True,
                ),
            )
        ),
        spatial=SpatialState(),
        admin_proc=AdminProcState(),
        databases=DatabaseState(
            vis_records=(
                VISRecord("RES_A", DocType.RESIDENCE_PERMIT_1030, CountryCode.MS_A, DocLegalStatus.VALID, 0),
            )
        ),
        clock=0,
    )

    tae = witness["t_alert_effect"]
    tav = witness["t_alert_visible"]
    tap = witness["t_appeal"]
    tsd = witness["t_suspend_decision"]
    tss = witness["t_suspend_service"]
    twde = witness["t_withdraw_db_entry"]
    twdv = witness["t_withdraw_db_visible"]
    tamc = witness["t_approach_ms_c"]

    steps = [
        TransitionStep(
            step_index=0,
            action=SchengenAction(
                ActionType.ALERT,
                country=CountryCode.MS_B,
                target_id="SIS_24_1",
                consultation_resolved=True,
            ),
            actor="N_SIS_MS_B",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(tae, tae, tae, tae, tav, tav),
            invoked_rules=("EU-SIS-02",),
            note="MS-B enters SIS Art. 24 refusal alert after Reg 2018/1861 Art. 28 SIRENE consultation concludes.",
        ),
        TransitionStep(
            step_index=1,
            action=SchengenAction(ActionType.APPEAL, country=CountryCode.MS_B, target_id="DEC_SIS_24_1"),
            actor="TRAVELER",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tap),
            invoked_rules=("NAT-PROC-APPEAL-SUSPEND",),
            note="Traveler appeals MS-B decision underlying SIS Art. 24 alert.",
        ),
        TransitionStep(
            step_index=2,
            action=SchengenAction(ActionType.SUSPEND, country=CountryCode.MS_B, target_id="DEC_SIS_24_1"),
            actor="COURT_MS_B",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(tss, tsd, tss, tsd, tss, tsd),
            invoked_rules=("NAT-PROC-APPEAL-SUSPEND",),
            note="Court issues suspension decision at t_decision, taking legal effect upon service at t_service.",
        ),
        TransitionStep(
            step_index=3,
            action=SchengenAction(ActionType.WITHDRAW_ALERT, country=CountryCode.MS_B, target_id="SIS_24_1"),
            actor="N_SIS_MS_B",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(tss, tsd, tss, twde, twdv, twde),
            invoked_rules=("EU-SIS-03",),
            note="MS-B initiates Art. 40 withdrawal; central SIS visibility lags until t_withdraw_db_visible.",
        ),
        TransitionStep(
            step_index=4,
            action=SchengenAction(ActionType.SYNCHRONIZE, country=CountryCode.MS_C),
            actor="EU_LISA_SIS",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tamc),
            invoked_rules=("EU-IO-01",),
            note="Sync tick at approach time before SIS withdrawal becomes centrally visible.",
        ),
        TransitionStep(
            step_index=5,
            action=SchengenAction(
                ActionType.ENTER,
                country=CountryCode.MS_C,
                transit_to_issuing_ms=witness["transit_to_issuing_ms"],
            ),
            actor="BORDER_MS_C",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tamc),
            invoked_rules=("EU-SBC-01",),
            note="Ordinary non-transit external border entry into MS-C sees stale SIS alert and refuses entry.",
        ),
    ]

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL",
        title="MS-A Residence Permit + MS-B SIS Art. 24 Alert -> Judicial Suspension at t_service -> Delayed t_db_visible Deletion -> MS-C Non-Transit Refusal",
        engines=[AnomalyEngine.B_TEMPORAL.value, AnomalyEngine.C_CROSS_BORDER.value, AnomalyEngine.D_DB_INCONSISTENCY.value, AnomalyEngine.E_RIGHTS_LOSS.value],
        invoked_rule_ids=["EU-SIS-01", "EU-SIS-02", "EU-SIS-03", "EU-SBC-01", "EU-SBC-02", "EU-IO-01", "NAT-PROC-APPEAL-SUSPEND"],
        action_skeleton=["Alert", "Appeal", "Suspend", "WithdrawAlert", "Synchronize", "Enter"],
        violated_property="judicial_suspension_active(S) AND valid_MS_A_permit(S) AND non_transit_border_refusal_at_MS_C(S)",
        raw_variable_domains={
            "t_alert_effect": "[1, 20]",
            "t_alert_visible": "[1, 20]",
            "t_appeal": "[2, 30]",
            "t_suspend_decision": "[3, 40]",
            "t_suspend_service": "[3, 40]",
            "t_withdraw_db_entry": "[3, 60]",
            "t_withdraw_db_visible": "[3, 60]",
            "t_approach_ms_c": "[1, 50]",
            "transit_to_issuing_ms": "Bool",
            "on_ms_c_national_alert": "Bool",
        },
        exact_encoded_constraints=[
            "t_alert_effect <= t_alert_visible < t_appeal <= t_suspend_decision <= t_suspend_service",
            "t_withdraw_db_entry >= t_suspend_decision AND t_withdraw_db_visible >= t_withdraw_db_entry",
            "t_approach_ms_c >= t_withdraw_db_entry",
            "judicial_suspension_active == (t_approach_ms_c >= t_suspend_service)",
            "ms_c_sees_active_sis == (t_approach_ms_c >= t_alert_visible AND t_approach_ms_c < t_withdraw_db_visible)",
            "sbc_art6_5a_transit_override == (transit_to_issuing_ms AND Not(on_ms_c_national_alert))",
            "ms_c_refusal_sis == (ms_c_sees_active_sis AND Not(sbc_art6_5a_transit_override))",
            "PRIMARY TARGET (ordinary non-transit entry): transit_to_issuing_ms == False AND on_ms_c_national_alert == False AND judicial_suspension_active AND ms_c_refusal_sis",
        ],
        pruning_symmetry_blocking_clauses=[
            "3-state symmetry reduction (MS_A=permit, MS_B=alert, MS_C=border)",
            "Track-2 restriction: ActProvenance == LAWFUL_STATUTORY_ACT only",
            "Explicit non-transit entry branch (transit_to_issuing_ms=False) separated from SBC Art. 6(5)(a) transit override",
            "Optimization minimizes t_approach_ms_c and sync lag window",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=counts["distinct_queries"],
        sat_count=counts["sat_count"],
        unsat_count=counts["unsat_count"],
        unknown_count=counts["unknown_count"],
        primary_sat=counts["primary_sat"],
        control_sat=counts["control_sat"],
        optimize_passes=counts["optimize_passes"],
        total_solver_calls=counts["total_solver_calls"],
        unexplored_space_disclosure=(
            "Bounded to 3 Member States (MS_A, MS_B, MS_C) and 1 SIS Art. 24 alert cycle. "
            "Models ordinary non-transit MS-C entry vs SBC Art. 6(5)(a) transit override; "
            "does not exhaustively model Art. 25/27-30 SIRENE deadline expiry outcomes."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "Under Reg 2018/1861 Art. 40(1)(a) and Art. 24, when MS-B's court grants judicial suspension effective at t_service while central SIS still shows the alert due to sync lag, must MS-C refuse an ordinary non-transit short-stay entry or recognize the served suspension order?",
            "Under Reg 2018/1861 Art. 28, can MS-B even enter or maintain an active SIS Art. 24 alert while a SIRENE consultation with permit-issuing MS-A is still PENDING, or must entry of the alert await prior consultation?",
            "Where the traveler instead transits via MS-C to permit-issuing MS-A (`transit_to_issuing_ms=True`) and is not on MS-C's national alert list, SBC Art. 6(5)(a) overrides SIS refusal: does an un-notified national renewal receipt trigger the same Art. 6(5)(a) transit right?",
        ],
        initial_state=init_state,
        witness_steps=steps,
        z3_expected_outcome={
            "last_border_outcome": "REFUSED_SIS_ART24",
            "judicial_suspension_active": True,
            "ms_a_permit_valid": True,
        },
    )


def run_probe_3(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 3 (Engine D/E/F): Passport replacement + transliteration change ->
    ETIAS invalidation + MID YELLOW link -> border lockout despite derived
    substantive entitlement (with Reg 2019/817 manual-hold vs refusal split).
    """
    t_start = time.perf_counter()

    def build_base(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "t_change_pp": z3.Int("t_change_pp"),
            "t_sync": z3.Int("t_sync"),
            "t_border": z3.Int("t_border"),
            "has_valid_passport": z3.Bool("has_valid_passport"),
            "has_valid_stay_basis": z3.Bool("has_valid_stay_basis"),
            "has_sis_refusal_alert": z3.Bool("has_sis_refusal_alert"),
            "bio_changed": z3.Bool("bio_changed"),
            "new_etias_issued": z3.Bool("new_etias_issued"),
            "mid_verified": z3.Bool("mid_verified"),
        }
        s.add(v["t_change_pp"] >= 1, v["t_change_pp"] <= 20)
        s.add(v["t_sync"] >= 2, v["t_sync"] <= 30)
        s.add(v["t_border"] >= 3, v["t_border"] <= 40)
        s.add(v["t_change_pp"] <= v["t_sync"], v["t_sync"] <= v["t_border"])

        # Derived substantive entitlement (never hardcoded unconditionally)
        substantive_entitlement = z3.And(
            v["has_valid_passport"],
            v["has_valid_stay_basis"],
            z3.Not(v["has_sis_refusal_alert"]),
        )
        etias_invalidated = z3.Not(v["new_etias_issued"])
        mid_yellow_unverified = z3.And(v["bio_changed"], z3.Not(v["mid_verified"]))
        # Reg 2019/817 Arts. 1(2) & 29: MID YELLOW alone triggers manual verification hold,
        # NOT formal SBC Art. 14 border refusal.
        formal_border_refusal = z3.Or(z3.Not(substantive_entitlement), etias_invalidated)
        manual_verification_hold = z3.And(
            substantive_entitlement, z3.Not(etias_invalidated), mid_yellow_unverified
        )
        border_lockout_or_hold = z3.Or(formal_border_refusal, manual_verification_hold)

        v["substantive_entitlement"] = substantive_entitlement
        v["etias_invalidated"] = etias_invalidated
        v["mid_yellow_unverified"] = mid_yellow_unverified
        v["formal_border_refusal"] = formal_border_refusal
        v["manual_verification_hold"] = manual_verification_hold
        v["border_lockout_or_hold"] = border_lockout_or_hold

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            s.add(
                substantive_entitlement == True,
                etias_invalidated == True,
                mid_yellow_unverified == True,
                formal_border_refusal == True,
            )
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()

    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["t_border"])
    opt.minimize(vars_map["t_change_pp"])
    opt_res, m = _safe_optimize_model(opt, solver, primary_res)
    assert m is not None, "Probe 3 primary query unexpectedly failed"

    witness = {
        "t_change_pp": m[vars_map["t_change_pp"]].as_long(),
        "t_sync": m[vars_map["t_sync"]].as_long(),
        "t_border": m[vars_map["t_border"]].as_long(),
        "has_valid_passport": z3.is_true(m[vars_map["has_valid_passport"]]),
        "has_valid_stay_basis": z3.is_true(m[vars_map["has_valid_stay_basis"]]),
        "has_sis_refusal_alert": z3.is_true(m[vars_map["has_sis_refusal_alert"]]),
        "bio_changed": z3.is_true(m[vars_map["bio_changed"]]),
        "new_etias_issued": z3.is_true(m[vars_map["new_etias_issued"]]),
        "mid_verified": z3.is_true(m[vars_map["mid_verified"]]),
        "substantive_entitlement": z3.is_true(m.eval(vars_map["substantive_entitlement"], model_completion=True)),
    }

    controls: List[Dict[str, Any]] = []
    control_res_list: List[str] = []
    for name, fn, expected in [
        (
            "no_bio_change_cannot_trigger_mid_yellow",
            lambda s, v: s.add(v["bio_changed"] == False, v["mid_yellow_unverified"] == True),
            "UNSAT",
        ),
        (
            "new_etias_and_no_bio_change_with_entitlement_no_lockout",
            lambda s, v: s.add(
                v["substantive_entitlement"] == True,
                v["new_etias_issued"] == True,
                v["bio_changed"] == False,
                v["border_lockout_or_hold"] == True,
            ),
            "UNSAT",
        ),
        (
            "invalid_passport_cannot_confer_substantive_entitlement",
            lambda s, v: s.add(
                v["has_valid_passport"] == False,
                v["substantive_entitlement"] == True,
            ),
            "UNSAT",
        ),
        (
            "mid_yellow_alone_with_valid_new_etias_cannot_issue_formal_refusal",
            lambda s, v: s.add(
                v["substantive_entitlement"] == True,
                v["new_etias_issued"] == True,
                v["mid_yellow_unverified"] == True,
                v["formal_border_refusal"] == True,
            ),
            "UNSAT",
        ),
    ]:
        ctrl, ctrl_res = _run_control_query(
            name,
            lambda f=fn: build_base(f)[0],
            expected,
            timeout_ms,
        )
        controls.append(ctrl)
        control_res_list.append(ctrl_res)

    counts = _tally_counts(primary_res, opt_res, control_res_list)

    init_state = SchengenState(
        identity=IdentityState(
            person_id="PERSON_P3",
            nationalities=("ANNEX_II_TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
            identity_categories=(LegalCategory.TCN_SHORT_STAY,),
        ),
        documents=DocumentState(
            documents=(
                DocumentRecord(
                    doc_id="PP_OLD",
                    doc_type=DocType.PASSPORT,
                    issuing_state=CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(CountryCode.MS_A,),
                    valid_from=0,
                    valid_until=365,
                    sbc_art39_notified=False,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                ),
                DocumentRecord(
                    doc_id="ETIAS_1",
                    doc_type=DocType.ETIAS_AUTH,
                    issuing_state=CountryCode.MS_A,
                    linked_passport_id="PP_OLD",
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                    valid_from=0,
                    valid_until=1095,
                    sbc_art39_notified=False,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                ),
            )
        ),
        entitlements=EntitlementState(
            by_country=(
                CountryEntitlement(
                    country=CountryCode.MS_A,
                    entry_right=EntryRight.PERMITTED,
                    stay_basis=(StayBasis.SHORT_STAY_90_180,),
                    ees_exempt=False,
                    etias_exempt=False,
                ),
            )
        ),
        spatial=SpatialState(),
        admin_proc=AdminProcState(),
        databases=DatabaseState(
            etias_record=ETIASRecord("ETIAS_1", "PP_OLD", DocLegalStatus.VALID, "BIO_V1", 0),
            cir_identities=(CIRIdentity("CIR_1", "BIO_V1", "ETIAS_1"),),
        ),
        clock=0,
    )

    tcp = witness["t_change_pp"]
    tsy = witness["t_sync"]
    tbd = witness["t_border"]

    steps = [
        TransitionStep(
            step_index=0,
            action=SchengenAction(
                ActionType.CHANGE_PASSPORT,
                country=CountryCode.MS_A,
                doc_id="PP_NEW",
                new_bio_profile="BIO_V2",
            ),
            actor="TRAVELER",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tcp),
            invoked_rules=("EU-ETIAS-03",),
            note="Lawful passport renewal with transliteration change BIO_V1 -> BIO_V2 invalidates PP_OLD-bound ETIAS.",
        ),
        TransitionStep(
            step_index=1,
            action=SchengenAction(ActionType.SYNCHRONIZE, country=CountryCode.MS_A),
            actor="EU_LISA_MID",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tsy),
            invoked_rules=("EU-IO-01",),
            note="CIR/MID matching detects BIO_V2 vs CIR BIO_V1 divergence and emits YELLOW link.",
        ),
        TransitionStep(
            step_index=2,
            action=SchengenAction(ActionType.ENTER, country=CountryCode.MS_A),
            actor="BORDER_MS_A",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tbd),
            invoked_rules=("EU-SBC-01",),
            note="Border check refuses entry due to invalidated ETIAS while unverified YELLOW MID link requires manual Art. 33 verification (WHITE).",
        ),
    ]

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT",
        title="Passport Replacement + Transliteration Change -> ETIAS Invalidation + MID YELLOW Link -> Border Lockout Despite Derived Entitlement",
        engines=[AnomalyEngine.D_DB_INCONSISTENCY.value, AnomalyEngine.E_RIGHTS_LOSS.value, AnomalyEngine.F_CIRCUMVENTION.value],
        invoked_rule_ids=["EU-ETIAS-01", "EU-ETIAS-02", "EU-ETIAS-03", "EU-IO-01", "EU-SBC-01"],
        action_skeleton=["ChangePassport", "Synchronize", "Enter"],
        violated_property="substantive_entitlement(S) AND formal_border_refusal(S) AND mid_yellow_unverified(S)",
        raw_variable_domains={
            "t_change_pp": "[1, 20]",
            "t_sync": "[2, 30]",
            "t_border": "[3, 40]",
            "has_valid_passport": "Bool",
            "has_valid_stay_basis": "Bool",
            "has_sis_refusal_alert": "Bool",
            "bio_changed": "Bool",
            "new_etias_issued": "Bool",
            "mid_verified": "Bool",
        },
        exact_encoded_constraints=[
            "t_change_pp <= t_sync <= t_border",
            "substantive_entitlement == (has_valid_passport AND has_valid_stay_basis AND Not(has_sis_refusal_alert))",
            "etias_invalidated == Not(new_etias_issued)",
            "mid_yellow_unverified == (bio_changed AND Not(mid_verified))",
            "formal_border_refusal == (Not(substantive_entitlement) OR etias_invalidated)",
            "manual_verification_hold == (substantive_entitlement AND Not(etias_invalidated) AND mid_yellow_unverified)",
            "TARGET: substantive_entitlement AND etias_invalidated AND mid_yellow_unverified AND formal_border_refusal",
        ],
        pruning_symmetry_blocking_clauses=[
            "Binary transliteration profile abstraction (BIO_V1 vs BIO_V2)",
            "Track-2 restriction: ActProvenance == LAWFUL_STATUTORY_ACT only",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=counts["distinct_queries"],
        sat_count=counts["sat_count"],
        unsat_count=counts["unsat_count"],
        unknown_count=counts["unknown_count"],
        primary_sat=counts["primary_sat"],
        control_sat=counts["control_sat"],
        optimize_passes=counts["optimize_passes"],
        total_solver_calls=counts["total_solver_calls"],
        unexplored_space_disclosure=(
            "Bounded to 2 biographical profiles (BIO_V1, BIO_V2) and Annex II short-stay ETIAS context. "
            "Separates Reg 2019/817 Arts. 1(2) & 29 manual-verification hold from formal SBC Art. 14 refusal."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "Under Reg 2018/1240 (ETIAS) Art. 36, does passport replacement with a transliteration change require an entirely new ETIAS application, and can an automated MID YELLOW link under Reg 2019/817 Arts. 28-33 stall a newly applied ETIAS or residence-permit holder in second-line manual verification?",
            "Under Reg 2019/817 Art. 33, which authority bears statutory competence to manually verify and resolve a MID YELLOW link to WHITE (same person) before physical arrival at the external border?",
            "Confirmed in model: per Reg 2019/817 Arts. 1(2) & 29, an unverified MID YELLOW link alone triggers manual verification hold, not formal SBC Art. 14 refusal — does carrier liability under Art. 26 CISA still create de facto boarding denial prior to border arrival?",
        ],
        initial_state=init_state,
        witness_steps=steps,
        z3_expected_outcome={
            "last_border_outcome": "LOCKED_ETIAS_AND_MID_YELLOW",
            "substantive_entry_right": "PERMITTED",
            "has_unverified_yellow_mid": True,
        },
    )


def _build_reachable_probe4_state(oracle: SchengenOracle) -> SchengenState:
    """
    Construct a verified reachable initial state for Probe 4 by replaying valid
    transitions from a clean empty state via `oracle.replay_trace`.
    """
    clean_state = SchengenState(
        identity=IdentityState(
            person_id="PERSON_P4",
            nationalities=("TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
            identity_categories=(LegalCategory.TCN_SHORT_STAY,),
        ),
        documents=DocumentState(
            documents=(
                DocumentRecord(
                    doc_id="PP_4",
                    doc_type=DocType.PASSPORT,
                    issuing_state=CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                    valid_from=0,
                    valid_until=3650,
                    sbc_art39_notified=False,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                ),
            )
        ),
        entitlements=EntitlementState(
            by_country=(
                CountryEntitlement(
                    country=CountryCode.MS_A,
                    entry_right=EntryRight.PERMITTED,
                    stay_basis=(StayBasis.SHORT_STAY_90_180,),
                    ees_exempt=False,
                    etias_exempt=True,
                ),
            )
        ),
        spatial=SpatialState(),
        admin_proc=AdminProcState(),
        databases=DatabaseState(),
        clock=0,
    )
    setup_steps = [
        TransitionStep(
            step_index=0,
            action=SchengenAction(ActionType.ENTER, country=CountryCode.MS_A),
            actor="BORDER_MS_A",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(0),
            invoked_rules=("EU-SBC-01",),
            note="Initial lawful entry creates active EES file.",
        ),
        TransitionStep(
            step_index=1,
            action=SchengenAction(
                ActionType.APPLY,
                country=CountryCode.MS_A,
                doc_type=DocType.RESIDENCE_PERMIT_1030,
                target_id="APP_RES_P4",
            ),
            actor="APPLICANT",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(5),
            invoked_rules=("NAT-PROC-RESIDENCE-ISSUE",),
            note="In-country residence permit application.",
        ),
        TransitionStep(
            step_index=2,
            action=SchengenAction(
                ActionType.ISSUE,
                country=CountryCode.MS_A,
                doc_id="RES_1",
                doc_type=DocType.RESIDENCE_PERMIT_1030,
                valid_until=370,
            ),
            actor="IMMIGRATION_MS_A",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(
                t_legal_effect=5,
                t_decision=5,
                t_service=5,
                t_db_entry=5,
                t_db_visible=10,
                t_execution=5,
            ),
            invoked_rules=("NAT-PROC-RESIDENCE-ISSUE", "EU-EES-02"),
            note="Issues RES_1; queues EES_ERASE visible at t=10 (5d <= 7d Art. 35(6) ceiling).",
        ),
    ]
    ok, states, _ = oracle.replay_trace(clean_state, setup_steps)
    if not ok:
        raise RuntimeError("Failed to construct verified reachable initial state for Probe 4")
    return states[-1]


def _build_reachable_probe4_sync_delete_state(oracle: SchengenOracle) -> SchengenState:
    """
    Construct a verified reachable initial state for Probe 4's (Synchronize, Delete)
    pair via Enter(0) -> ChangeResidenceStatus(TCN_RESIDENT, 5) with no pending
    EES_ERASE sync message (`sync_queue=()`).
    """
    clean_state = SchengenState(
        identity=IdentityState(
            person_id="PERSON_P4_SD",
            nationalities=("ANNEX_II_TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
            identity_categories=(LegalCategory.TCN_SHORT_STAY,),
        ),
        documents=DocumentState(
            documents=(
                DocumentRecord(
                    doc_id="PP_4_SD",
                    doc_type=DocType.PASSPORT,
                    issuing_state=CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                    valid_from=0,
                    valid_until=3650,
                    sbc_art39_notified=False,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                ),
            )
        ),
        entitlements=EntitlementState(
            by_country=(
                CountryEntitlement(
                    country=CountryCode.MS_A,
                    entry_right=EntryRight.PERMITTED,
                    stay_basis=(StayBasis.SHORT_STAY_90_180,),
                    ees_exempt=False,
                    etias_exempt=True,
                ),
            )
        ),
        spatial=SpatialState(),
        admin_proc=AdminProcState(),
        databases=DatabaseState(),
        clock=0,
    )
    setup_steps = [
        TransitionStep(
            step_index=0,
            action=SchengenAction(ActionType.ENTER, country=CountryCode.MS_A),
            actor="BORDER_MS_A",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(0),
            invoked_rules=("EU-SBC-01",),
            note="Initial lawful entry creates open EES file with calc_days=1.",
        ),
        TransitionStep(
            step_index=1,
            action=SchengenAction(
                ActionType.CHANGE_RESIDENCE_STATUS,
                country=CountryCode.MS_A,
                new_category=LegalCategory.TCN_RESIDENT,
            ),
            actor="STATUTORY_STATUS",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(5),
            invoked_rules=("EU-EES-01",),
            note="Transitions status to TCN_RESIDENT (ees_exempt=True) without queuing EES_ERASE.",
        ),
    ]
    ok, states, _ = oracle.replay_trace(clean_state, setup_steps)
    if not ok:
        raise RuntimeError("Failed to construct reachable (Synchronize, Delete) initial state for Probe 4")
    return states[-1]


def run_probe_4(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 4 (Lean P5 Non-Commutativity Probe):
    Symbolic Z3 search over ALL pairs in the 4-action subset
    {0: Revoke(RES_1), 1: Synchronize, 2: ChangeResidenceStatus, 3: Delete(EES)}
    with exact FIFO queue, Delete(EES), and ees_calc_days alignment, discovering
    all 3 non-commuting pairs: (Revoke, Synchronize), (Revoke, ChangeResidenceStatus),
    and (Synchronize, Delete).
    """
    t_start = time.perf_counter()
    op_names = {0: "Revoke", 1: "Synchronize", 2: "ChangeResidenceStatus", 3: "Delete"}

    # Queue slot encoding: -1=EMPTY, 0=VIS_VALID, 1=VIS_REVOKED
    def encode_p5(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None,
        require_reachable: bool = True,
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "op_a": z3.Int("op_a"),
            "op_b": z3.Int("op_b"),
            "init_res_valid": z3.Bool("init_res_valid"),
            "init_ees_present": z3.Bool("init_ees_present"),
            "init_ees_erased": z3.Bool("init_ees_erased"),
            "init_ees_exempt": z3.Bool("init_ees_exempt"),
            "init_ees_open": z3.Bool("init_ees_open"),
            "init_ees_calc_days": z3.Int("init_ees_calc_days"),
            "init_vis_status": z3.Int("init_vis_status"),
            "init_q_ees_erase": z3.Bool("init_q_ees_erase"),
            "init_q0_vis": z3.Int("init_q0_vis"),
            "init_q1_vis": z3.Int("init_q1_vis"),
        }
        s.add(v["op_a"] >= 0, v["op_a"] <= 3)
        s.add(v["op_b"] >= 0, v["op_b"] <= 3)
        s.add(v["op_a"] < v["op_b"])
        s.add(v["init_vis_status"] >= 0, v["init_vis_status"] <= 1)
        s.add(v["init_q0_vis"] >= -1, v["init_q0_vis"] <= 1)
        s.add(v["init_q1_vis"] >= -1, v["init_q1_vis"] <= 1)
        s.add(v["init_ees_calc_days"] >= 0, v["init_ees_calc_days"] <= 11)

        if require_reachable:
            # Reachable state invariants from clean state transitions
            s.add(z3.Implies(v["init_ees_erased"], v["init_ees_present"]))
            s.add(z3.Implies(v["init_ees_open"], v["init_ees_present"]))
            s.add(z3.Implies(z3.Not(v["init_ees_present"]), v["init_ees_calc_days"] == 0))
            s.add(z3.Implies(v["init_ees_present"], v["init_ees_calc_days"] >= 1))
            s.add(z3.Implies(v["init_ees_open"], v["init_ees_calc_days"] == 1))
            s.add(
                z3.Implies(
                    v["init_q_ees_erase"],
                    z3.And(
                        v["init_ees_present"],
                        z3.Not(v["init_ees_erased"]),
                        v["init_res_valid"],
                    ),
                )
            )
            s.add(z3.Implies(v["init_res_valid"], v["init_ees_exempt"]))
            s.add(z3.Implies(v["init_q0_vis"] == -1, v["init_q1_vis"] == -1))

        def step_sym(
            op: z3.ArithRef,
            res_v: z3.BoolRef,
            ees_p: z3.BoolRef,
            ees_ex: z3.BoolRef,
            ees_er: z3.BoolRef,
            ees_op: z3.BoolRef,
            ees_cd: z3.ArithRef,
            vis_st: z3.ArithRef,
            q_ees: z3.BoolRef,
            q0: z3.ArithRef,
            q1: z3.ArithRef,
        ) -> Tuple[
            z3.BoolRef,
            z3.BoolRef,
            z3.BoolRef,
            z3.BoolRef,
            z3.BoolRef,
            z3.BoolRef,
            z3.ArithRef,
            z3.ArithRef,
            z3.BoolRef,
            z3.ArithRef,
            z3.ArithRef,
        ]:
            # Exact alignment with SchengenOracle.precondition():
            # Delete("EES") permits (ees_exempt OR has_valid_residence_permit) AND ees_present AND Not(ees_erased)
            ok = z3.If(
                op == 0,
                res_v,
                z3.If(
                    op == 1,
                    z3.BoolVal(True),
                    z3.If(
                        op == 2,
                        z3.BoolVal(True),
                        z3.And(z3.Or(ees_ex, res_v), ees_p, z3.Not(ees_er)),
                    ),
                ),
            )
            n_res = z3.If(op == 0, z3.BoolVal(False), res_v)
            n_ees_p = ees_p
            n_ees_op = ees_op
            n_ees_ex = z3.If(
                op == 0, z3.BoolVal(False), z3.If(op == 2, z3.BoolVal(True), ees_ex)
            )
            n_ees_er = z3.If(
                op == 3,
                z3.BoolVal(True),
                z3.If(z3.And(op == 1, q_ees), z3.BoolVal(True), ees_er),
            )
            n_q_ees = z3.If(op == 1, z3.BoolVal(False), q_ees)
            # Automated EES 90/180 rolling calculator on non-erased open EES entries at clock=10 (calc_days -> 11)
            n_ees_cd = z3.If(
                z3.And(op == 1, ees_p, z3.Not(n_ees_er), ees_op),
                z3.IntVal(11),
                ees_cd,
            )
            # Exact FIFO VIS queue semantics matching SchengenOracle._step_synchronize()
            n_vis = z3.If(
                op == 1,
                z3.If(
                    q1 != -1,
                    q1,
                    z3.If(q0 != -1, q0, vis_st),
                ),
                vis_st,
            )
            n_q0 = z3.If(
                op == 1,
                z3.IntVal(-1),
                z3.If(
                    op == 0,
                    z3.If(q0 == -1, z3.IntVal(1), q0),
                    q0,
                ),
            )
            n_q1 = z3.If(
                op == 1,
                z3.IntVal(-1),
                z3.If(
                    op == 0,
                    z3.If(q0 == -1, q1, z3.IntVal(1)),
                    q1,
                ),
            )
            return ok, n_res, n_ees_p, n_ees_ex, n_ees_er, n_ees_op, n_ees_cd, n_vis, n_q_ees, n_q0, n_q1

        # Path AB: op_a then op_b
        ok1_ab, r1, ep1, ex1, er1, eo1, cd1, v1, qe1, q0_1, q1_1 = step_sym(
            v["op_a"],
            v["init_res_valid"],
            v["init_ees_present"],
            v["init_ees_exempt"],
            v["init_ees_erased"],
            v["init_ees_open"],
            v["init_ees_calc_days"],
            v["init_vis_status"],
            v["init_q_ees_erase"],
            v["init_q0_vis"],
            v["init_q1_vis"],
        )
        ok2_ab, r_ab, ep_ab, ex_ab, er_ab, eo_ab, cd_ab, vis_ab, qe_ab, q0_ab, q1_ab = step_sym(
            v["op_b"], r1, ep1, ex1, er1, eo1, cd1, v1, qe1, q0_1, q1_1
        )
        both_ok_ab = z3.And(ok1_ab, ok2_ab)

        # Path BA: op_b then op_a
        ok1_ba, r2, ep2, ex2, er2, eo2, cd2, v2, qe2, q0_2, q1_2 = step_sym(
            v["op_b"],
            v["init_res_valid"],
            v["init_ees_present"],
            v["init_ees_exempt"],
            v["init_ees_erased"],
            v["init_ees_open"],
            v["init_ees_calc_days"],
            v["init_vis_status"],
            v["init_q_ees_erase"],
            v["init_q0_vis"],
            v["init_q1_vis"],
        )
        ok2_ba, r_ba, ep_ba, ex_ba, er_ba, eo_ba, cd_ba, vis_ba, qe_ba, q0_ba, q1_ba = step_sym(
            v["op_a"], r2, ep2, ex2, er2, eo2, cd2, v2, qe2, q0_2, q1_2
        )
        both_ok_ba = z3.And(ok1_ba, ok2_ba)

        state_diverges = z3.Or(
            r_ab != r_ba,
            ex_ab != ex_ba,
            er_ab != er_ba,
            cd_ab != cd_ba,
            vis_ab != vis_ba,
            qe_ab != qe_ba,
            q0_ab != q0_ba,
            q1_ab != q1_ba,
        )
        v["both_ok_ab"] = both_ok_ab
        v["both_ok_ba"] = both_ok_ba
        v["state_diverges"] = state_diverges

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            s.add(both_ok_ab == True, both_ok_ba == True, state_diverges == True)
        return s, v

    # Construct verified reachable initial states in SchengenOracle
    oracle = SchengenOracle()
    init_state = _build_reachable_probe4_state(oracle)
    sync_del_init_state = _build_reachable_probe4_sync_delete_state(oracle)

    def _pin_to_oracle_init(s: z3.Solver, v: Dict[str, z3.ExprRef]) -> None:
        s.add(
            v["init_res_valid"] == True,
            v["init_ees_present"] == init_state.databases.ees_file.present,
            v["init_ees_erased"] == init_state.databases.ees_file.erased,
            v["init_ees_exempt"] == True,
            v["init_ees_open"] == (
                init_state.databases.ees_file.entry_day is not None
                and init_state.databases.ees_file.exit_day is None
            ),
            v["init_ees_calc_days"] == init_state.databases.ees_file.calc_days,
            v["init_vis_status"] == 0,
            v["init_q_ees_erase"] == any(
                msg.payload_kind == "EES_ERASE" for msg in init_state.databases.sync_queue
            ),
            v["init_q0_vis"] == -1,
            v["init_q1_vis"] == -1,
        )

    # Primary query over all reachable initial states; witness optimization pinned 1-to-1 to init_state
    solver, vars_map = encode_p5()
    primary_res = str(solver.check()).upper()

    witness_solver, witness_vars = encode_p5(
        lambda s, v: (
            s.add(v["both_ok_ab"] == True, v["both_ok_ba"] == True, v["state_diverges"] == True),
            _pin_to_oracle_init(s, v),
        )
    )
    assert witness_solver.check() == z3.sat, "Pinned Probe 4 witness solver unexpectedly failed"

    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in witness_solver.assertions():
        opt.add(c)
    opt.minimize(witness_vars["op_a"])
    opt.minimize(witness_vars["op_b"])
    opt_res, m = _safe_optimize_model(opt, witness_solver, "SAT")
    assert m is not None, "Probe 4 primary witness optimization unexpectedly failed"

    op_a_val = m[witness_vars["op_a"]].as_long()
    op_b_val = m[witness_vars["op_b"]].as_long()

    # Exhaustive Z3 pair-matrix scan over all 6 distinct unordered pairs (covering all 12 ordered off-diagonal pairs)
    pair_matrix_results: List[Dict[str, Any]] = []
    pair_sat_cnt = 0
    pair_unsat_cnt = 0
    pair_unk_cnt = 0
    non_commuting_pairs: List[str] = []
    for a in range(4):
        for b in range(a + 1, 4):
            ps, _ = encode_p5(
                lambda s, v, aa=a, bb=b: s.add(
                    v["op_a"] == aa,
                    v["op_b"] == bb,
                    v["both_ok_ab"] == True,
                    v["both_ok_ba"] == True,
                    v["state_diverges"] == True,
                )
            )
            pres = str(ps.check()).upper()
            pair_name = f"({op_names[a]}, {op_names[b]})"
            pair_matrix_results.append({"pair": pair_name, "result": pres})
            if pres == "SAT":
                pair_sat_cnt += 1
                non_commuting_pairs.append(pair_name)
            elif pres == "UNSAT":
                pair_unsat_cnt += 1
            else:
                pair_unk_cnt += 1

    def make_step(op_code: int, idx: int) -> TransitionStep[SchengenAction]:
        if op_code == 0:
            return TransitionStep(
                step_index=idx,
                action=SchengenAction(ActionType.REVOKE, country=CountryCode.MS_A, doc_id="RES_1"),
                actor="IMMIGRATION_MS_A",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(10),
                invoked_rules=("NAT-PROC-DOC-REVOKE",),
                note="Revokes RES_1 and enqueues VIS revocation visible at t=10.",
            )
        if op_code == 1:
            return TransitionStep(
                step_index=idx,
                action=SchengenAction(ActionType.SYNCHRONIZE, country=CountryCode.MS_A),
                actor="EU_LISA_VIS",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(10),
                invoked_rules=("EU-IO-01",),
                note="Flushes pending sync_queue messages with visible_at <= 10 and updates open non-erased EES calc_days.",
            )
        if op_code == 2:
            return TransitionStep(
                step_index=idx,
                action=SchengenAction(
                    ActionType.CHANGE_RESIDENCE_STATUS,
                    country=CountryCode.MS_A,
                    new_category=LegalCategory.TCN_RESIDENT,
                ),
                actor="STATUTORY_STATUS",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(10),
                invoked_rules=("EU-EES-01",),
                note="Sets TCN_RESIDENT and ees_exempt=True.",
            )
        return TransitionStep(
            step_index=idx,
            action=SchengenAction(ActionType.DELETE, country=CountryCode.MS_A, target_id="EES"),
            actor="EES_AUTHORITY",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(10),
            invoked_rules=("EU-EES-02",),
            note="Erases EES file.",
        )

    # Verify ALL 3 discovered non-commuting pairs in SchengenOracle on verified reachable initial states
    additional_pair_verifications: List[Dict[str, Any]] = []
    for a, b, pair_init in [
        (0, 1, init_state),
        (0, 2, init_state),
        (1, 3, sync_del_init_state),
    ]:
        ok_ab, st_ab, _ = oracle.replay_trace(pair_init, [make_step(a, 0), make_step(b, 1)])
        ok_ba, st_ba, _ = oracle.replay_trace(pair_init, [make_step(b, 0), make_step(a, 1)])
        additional_pair_verifications.append(
            {
                "pair": f"({op_names[a]}, {op_names[b]})",
                "both_ok": ok_ab and ok_ba,
                "states_equal": st_ab[-1] == st_ba[-1],
                "non_commutative_confirmed": (ok_ab and ok_ba and (st_ab[-1] != st_ba[-1])),
                "branch_ab_ees_calc_days": st_ab[-1].databases.ees_file.calc_days,
                "branch_ba_ees_calc_days": st_ba[-1].databases.ees_file.calc_days,
            }
        )

    witness = {
        "op_a_code": op_a_val,
        "op_a_name": op_names[op_a_val],
        "op_b_code": op_b_val,
        "op_b_name": op_names[op_b_val],
        "init_res_valid": z3.is_true(m[witness_vars["init_res_valid"]]),
        "init_ees_present": z3.is_true(m[witness_vars["init_ees_present"]]),
        "init_ees_erased": z3.is_true(m[witness_vars["init_ees_erased"]]),
        "init_ees_exempt": z3.is_true(m[witness_vars["init_ees_exempt"]]),
        "init_ees_open": z3.is_true(m[witness_vars["init_ees_open"]]),
        "init_ees_calc_days": m[witness_vars["init_ees_calc_days"]].as_long(),
        "init_vis_status": "VALID" if m[witness_vars["init_vis_status"]].as_long() == 0 else "REVOKED_EX_NUNC",
        "init_q_ees_erase": z3.is_true(m[witness_vars["init_q_ees_erase"]]),
        "non_commuting_pairs_discovered": non_commuting_pairs,
        "pair_matrix_scan": pair_matrix_results,
    }

    controls: List[Dict[str, Any]] = []
    control_res_list: List[str] = []
    for name, fn, expected in [
        (
            "change_residence_status_vs_delete_fails_when_not_exempt_and_no_permit",
            lambda s, v: s.add(
                v["op_a"] == 2,
                v["op_b"] == 3,
                v["init_res_valid"] == False,
                v["init_ees_exempt"] == False,
                v["both_ok_ab"] == True,
                v["both_ok_ba"] == True,
            ),
            "UNSAT",
        ),
        (
            "sync_and_change_residence_status_never_diverge",
            lambda s, v: s.add(
                v["op_a"] == 1,
                v["op_b"] == 2,
                v["both_ok_ab"] == True,
                v["both_ok_ba"] == True,
                v["state_diverges"] == True,
            ),
            "UNSAT",
        ),
        (
            "revoke_and_delete_never_both_ok_in_both_orders",
            lambda s, v: s.add(
                v["op_a"] == 0,
                v["op_b"] == 3,
                v["both_ok_ab"] == True,
                v["both_ok_ba"] == True,
            ),
            "UNSAT",
        ),
    ]:
        ctrl, ctrl_res = _run_control_query(
            name,
            lambda f=fn: encode_p5(f)[0],
            expected,
            timeout_ms,
        )
        controls.append(ctrl)
        control_res_list.append(ctrl_res)

    counts = _tally_counts(
        primary_res,
        opt_res,
        control_res_list,
        extra_sat=pair_sat_cnt,
        extra_unsat=pair_unsat_cnt,
        extra_unk=pair_unk_cnt,
    )

    steps_ab = [make_step(op_a_val, 0), make_step(op_b_val, 1)]
    steps_ba = [make_step(op_b_val, 0), make_step(op_a_val, 1)]

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_4_LEAN_P5_NON_COMMUTATIVITY",
        title="Lean P5 Non-Commutativity: Full 4-Action Pair Matrix From Verified Reachable States",
        engines=[AnomalyEngine.P5_NON_COMMUTATIVITY.value, AnomalyEngine.B_TEMPORAL.value, AnomalyEngine.D_DB_INCONSISTENCY.value],
        invoked_rule_ids=["NAT-PROC-DOC-REVOKE", "EU-IO-01", "EU-EES-01", "EU-EES-02"],
        action_skeleton=[
            f"({op_names[op_a_val]}, {op_names[op_b_val]})",
            "(Revoke, ChangeResidenceStatus)",
            "(Synchronize, Delete)",
        ],
        violated_property="T_A(T_B(S)) == T_B(T_A(S)) (P5 commutativity fails)",
        raw_variable_domains={
            "op_a": "{0: Revoke, 1: Synchronize, 2: ChangeResidenceStatus, 3: Delete}",
            "op_b": "{0: Revoke, 1: Synchronize, 2: ChangeResidenceStatus, 3: Delete}",
            "init_res_valid": "Bool",
            "init_ees_present": "Bool",
            "init_ees_erased": "Bool",
            "init_ees_exempt": "Bool",
            "init_ees_open": "Bool",
            "init_ees_calc_days": "[0, 11]",
            "init_vis_status": "{0: VALID, 1: REVOKED_EX_NUNC}",
            "init_q_ees_erase": "Bool",
            "init_q0_vis": "{-1: EMPTY, 0: VALID, 1: REVOKED_EX_NUNC}",
            "init_q1_vis": "{-1: EMPTY, 0: VALID, 1: REVOKED_EX_NUNC}",
        },
        exact_encoded_constraints=[
            "op_a < op_b over all 6 distinct unordered pairs (representing all 12 off-diagonal ordered pairs in 4x4 matrix)",
            "Reachability constraints linking init_res_valid, init_ees_exempt, init_ees_erased, init_ees_open, init_ees_calc_days, init_q_ees_erase, init_q0_vis, init_q1_vis",
            "Delete(EES) precondition aligned with SchengenOracle: (ees_exempt OR res_valid) AND ees_present AND Not(ees_erased)",
            "Synchronize models exact 2-slot FIFO queue flushing AND rolling EES calc_days update (1 -> 11) on non-erased open EES entries",
            "both_ok_ab == True AND both_ok_ba == True AND state_diverges == True",
        ],
        pruning_symmetry_blocking_clauses=[
            "op_a < op_b removes duplicate swapped action pairs",
            "4-action candidate set at fixed clock=10 from reachable initial states",
            "Primary witness optimization pinned 1-to-1 to _build_reachable_probe4_state while pair_matrix_scan explores all reachable initial states",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=counts["distinct_queries"],
        sat_count=counts["sat_count"],
        unsat_count=counts["unsat_count"],
        unknown_count=counts["unknown_count"],
        primary_sat=counts["primary_sat"],
        control_sat=counts["control_sat"],
        optimize_passes=counts["optimize_passes"],
        total_solver_calls=counts["total_solver_calls"],
        unexplored_space_disclosure=(
            "Exhaustively checks all 6 unordered pairs (12 ordered pairs) in the 4-action subset at clock=10 "
            "and discovers all 3 non-commuting pairs: (Revoke, Synchronize), (Revoke, ChangeResidenceStatus), and (Synchronize, Delete). "
            "Does not check the remaining 11 of 15 actions (15x14/2 = 105 pairs) or multi-step POR diamonds."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "When an administrative revocation (Revoke) and an eu-LISA central synchronization batch (Synchronize) occur at the same legal instant, does EU law specify deterministic serialization so stale VALID status does not persist in VIS?",
            "When Revoke(RES_1) and ChangeResidenceStatus(TCN_RESIDENT) occur in the same tick, which legal rule establishes serialization priority between document revocation and statutory residence-status transition?",
            "When Synchronize (EES rolling 90/180 calculator) and Delete(EES) under Art. 35(6) execute in the same tick without clearing prior calc_days, should EES erasure legally zero out historical calc_days alongside setting erased=True?",
            "In Lean 4 P5 partial-order reduction (POR), which pairs of legal transitions can be proved genuinely independent (commuting) vs. requiring explicit serialization barriers?",
        ],
        initial_state=init_state,
        witness_steps=steps_ab,
        branch_b_steps=steps_ba,
        z3_expected_outcome={"non_commutative_both_ok": True, "states_equal": False},
        additional_pair_verifications=additional_pair_verifications,
    )


def run_probe_5(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 5 (Engine A/C/E — Wave 2 Carrier Pre-Boarding Gatekeeping, DSP-019/DSP-020 Remediated):
    Derives Dir 2004/38 Art. 3(1) free-movement entitlement from primary facts
    (mobile EU citizen sponsor host_ms != nationality_ms + accompanying/joining +
    bound unexpired Art. 10/20 card or proven family link) and models Art. 27
    Commission v Spain (C-503/03) SIS proportionality, full document/passport/bio/scope
    binding, independent sbc_art39_notified regime parameterization, and a genuinely
    non-tautological Touring Tours (C-412/17) control across internal Schengen transport modes.
    """
    t_start = time.perf_counter()

    def build_base(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None,
        enforce_touring_tours: bool = True,
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "t_card_valid_from": z3.Int("t_card_valid_from"),
            "t_pre_boarding_check": z3.Int("t_pre_boarding_check"),
            "t_card_valid_until": z3.Int("t_card_valid_until"),
            "t_execution": z3.Int("t_execution"),
            "has_valid_passport": z3.Bool("has_valid_passport"),
            "is_eu_citizen": z3.Bool("is_eu_citizen"),
            "eu_sponsor_nationality_ms": z3.Int("eu_sponsor_nationality_ms"),  # 0=IE, 1=CY, 2=MS_A, 3=MS_B
            "host_ms": z3.Int("host_ms"),  # 0=IE, 1=CY, 2=MS_A, 3=MS_B
            "accompanying_or_joining": z3.Bool("accompanying_or_joining"),
            "family_link_proven": z3.Bool("family_link_proven"),
            "has_eu_family_card": z3.Bool("has_eu_family_card"),
            "card_linked_to_active_passport": z3.Bool("card_linked_to_active_passport"),
            "card_bio_matches_passport": z3.Bool("card_bio_matches_passport"),
            "card_scope_covers_dest": z3.Bool("card_scope_covers_dest"),
            "card_issuing_ms": z3.Int("card_issuing_ms"),  # 0=IE, 1=CY, 2=MS_A
            "sbc_art39_notified": z3.Bool("sbc_art39_notified"),
            "has_valid_etias_or_visa": z3.Bool("has_valid_etias_or_visa"),
            "has_sis_art24_alert": z3.Bool("has_sis_art24_alert"),
            "art27_public_policy_genuine_present_threat": z3.Bool(
                "art27_public_policy_genuine_present_threat"
            ),
            "carrier_strict_art39_gate": z3.Bool("carrier_strict_art39_gate"),
            # 0=EXTERNAL_AIR, 1=INTERNAL_SCHENGEN_COACH, 2=INTERNAL_SCHENGEN_AIR, 3=INTERNAL_SCHENGEN_FERRY
            "route_mode": z3.Int("route_mode"),
            "reintroduced_sbc_art25_controls": z3.Bool("reintroduced_sbc_art25_controls"),
        }
        s.add(v["t_card_valid_from"] >= 0, v["t_card_valid_from"] <= 10)
        s.add(v["t_pre_boarding_check"] >= 1, v["t_pre_boarding_check"] <= 100)
        s.add(v["t_card_valid_until"] >= 0, v["t_card_valid_until"] <= 365)
        s.add(v["t_execution"] >= 1, v["t_execution"] <= 100)
        s.add(v["card_issuing_ms"] >= 0, v["card_issuing_ms"] <= 2)
        s.add(v["eu_sponsor_nationality_ms"] >= 0, v["eu_sponsor_nationality_ms"] <= 3)
        s.add(v["host_ms"] >= 0, v["host_ms"] <= 3)
        s.add(v["route_mode"] >= 0, v["route_mode"] <= 3)

        # Causal timestamp ordering (DSP-021 aligned)
        s.add(v["t_card_valid_from"] <= v["t_card_valid_until"])
        s.add(v["t_pre_boarding_check"] <= v["t_execution"])

        # Non-Schengen MS (IE=0, CY=1) do not notify under SBC Art. 39; MS_A (2) may or may not notify
        # (independent sbc_art39_notified regime variable — never hardcoded to card_issuing_ms == 2).
        s.add(
            z3.Implies(
                z3.Or(v["card_issuing_ms"] == 0, v["card_issuing_ms"] == 1),
                z3.Not(v["sbc_art39_notified"]),
            )
        )

        # Touring Tours (C-412/17) / SBC Art. 23: systematic carrier checks on internal Schengen routes
        # (coach, air, ferry) are unlawful absent reintroduced SBC Art. 25 internal border controls.
        is_internal_schengen_route = v["route_mode"] != 0
        if enforce_touring_tours:
            s.add(z3.Or(z3.Not(is_internal_schengen_route), v["reintroduced_sbc_art25_controls"]))

        card_valid_at_check = z3.And(
            v["t_card_valid_from"] <= v["t_pre_boarding_check"],
            v["t_pre_boarding_check"] <= v["t_card_valid_until"],
        )
        card_legally_valid_and_bound = z3.And(
            v["has_eu_family_card"],
            card_valid_at_check,
            v["card_linked_to_active_passport"],
            v["card_bio_matches_passport"],
            v["card_scope_covers_dest"],
        )
        # Dir 2004/38 Art. 3(1) + McCarthy (C-434/09): mobile EU sponsor + accompanying/joining + proof
        eu_sponsor_mobile = v["host_ms"] != v["eu_sponsor_nationality_ms"]
        dir_2004_38_derived = z3.And(
            v["has_valid_passport"],
            eu_sponsor_mobile,
            v["accompanying_or_joining"],
            z3.Or(card_legally_valid_and_bound, v["family_link_proven"]),
        )
        # Dir 2004/38 Art. 27 & Commission v Spain (C-503/03): routine SIS alert does not extinguish entry right
        sis_art27_bars_entry = z3.And(
            v["has_sis_art24_alert"],
            z3.Not(v["art27_public_policy_genuine_present_threat"]),
        )
        substantive_eu_right = z3.And(
            z3.Or(v["is_eu_citizen"], dir_2004_38_derived),
            z3.Implies(v["has_sis_art24_alert"], z3.Not(v["art27_public_policy_genuine_present_threat"])),
        )

        carrier_clears_boarding = z3.And(
            v["has_valid_passport"],
            z3.Or(
                v["is_eu_citizen"],
                v["has_valid_etias_or_visa"],
                z3.And(card_legally_valid_and_bound, v["sbc_art39_notified"]),
                z3.And(dir_2004_38_derived, z3.Not(v["carrier_strict_art39_gate"])),
            ),
        )
        # Non-tautological carrier denial outcome (does NOT embed Not(is_internal_schengen_route))
        denied_boarding_carrier_liability = z3.And(
            v["has_valid_passport"],
            z3.Not(carrier_clears_boarding),
        )
        sbc_art14_decision_issued = z3.BoolVal(False)
        ees_refusal_recorded = z3.BoolVal(False)

        v["is_internal_schengen_route"] = is_internal_schengen_route
        v["card_valid_at_check"] = card_valid_at_check
        v["card_legally_valid_and_bound"] = card_legally_valid_and_bound
        v["eu_sponsor_mobile"] = eu_sponsor_mobile
        v["dir_2004_38_derived"] = dir_2004_38_derived
        v["sis_art27_bars_entry"] = sis_art27_bars_entry
        v["substantive_eu_right"] = substantive_eu_right
        v["carrier_clears_boarding"] = carrier_clears_boarding
        v["denied_boarding_carrier_liability"] = denied_boarding_carrier_liability
        v["sbc_art14_decision_issued"] = sbc_art14_decision_issued
        v["ees_refusal_recorded"] = ees_refusal_recorded

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            s.add(
                v["is_eu_citizen"] == False,
                v["host_ms"] == 2,  # MS_A destination
                v["family_link_proven"] == False,
                card_legally_valid_and_bound == True,
                substantive_eu_right == True,
                v["has_valid_etias_or_visa"] == False,
                v["has_sis_art24_alert"] == False,
                v["carrier_strict_art39_gate"] == True,
                denied_boarding_carrier_liability == True,
                sbc_art14_decision_issued == False,
                ees_refusal_recorded == False,
            )
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()

    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["t_pre_boarding_check"])
    opt.minimize(vars_map["card_issuing_ms"])
    opt.minimize(vars_map["eu_sponsor_nationality_ms"])
    opt_res, m = _safe_optimize_model(opt, solver, primary_res)
    assert m is not None, "Probe 5 primary query unexpectedly failed"

    ms_map = {0: "IE", 1: "CY", 2: "MS_A", 3: "MS_B"}
    route_map = {
        0: "EXTERNAL_AIR",
        1: "INTERNAL_SCHENGEN_COACH",
        2: "INTERNAL_SCHENGEN_AIR",
        3: "INTERNAL_SCHENGEN_FERRY",
    }
    issuing_code = m[vars_map["card_issuing_ms"]].as_long()
    sponsor_nat_code = m[vars_map["eu_sponsor_nationality_ms"]].as_long()
    host_code = m[vars_map["host_ms"]].as_long()
    route_code = m[vars_map["route_mode"]].as_long()
    tpbc = m[vars_map["t_pre_boarding_check"]].as_long()
    texec = m[vars_map["t_execution"]].as_long()
    tvalid_from = m[vars_map["t_card_valid_from"]].as_long()
    tvalid_until = m[vars_map["t_card_valid_until"]].as_long()

    witness: Dict[str, Any] = {
        "t_card_valid_from": tvalid_from,
        "t_pre_boarding_check": tpbc,
        "t_card_valid_until": tvalid_until,
        "t_execution": texec,
        "card_issuing_ms": ms_map[issuing_code],
        "eu_sponsor_nationality_ms": ms_map[sponsor_nat_code],
        "host_ms": ms_map[host_code],
        "accompanying_or_joining": z3.is_true(m[vars_map["accompanying_or_joining"]]),
        "sbc_art39_notified": z3.is_true(m[vars_map["sbc_art39_notified"]]),
        "has_valid_passport": z3.is_true(m[vars_map["has_valid_passport"]]),
        "has_eu_family_card": z3.is_true(m[vars_map["has_eu_family_card"]]),
        "card_linked_to_active_passport": z3.is_true(m[vars_map["card_linked_to_active_passport"]]),
        "card_bio_matches_passport": z3.is_true(m[vars_map["card_bio_matches_passport"]]),
        "card_scope_covers_dest": z3.is_true(m[vars_map["card_scope_covers_dest"]]),
        "carrier_strict_art39_gate": z3.is_true(m[vars_map["carrier_strict_art39_gate"]]),
        "route_mode": route_map[route_code],
    }

    controls: List[Dict[str, Any]] = []
    control_res_list: List[str] = []
    for name, fn, expected, enforce_tt in [
        (
            "sbc_art39_notified_bound_permit_clears_boarding",
            lambda s, v: s.add(
                v["sbc_art39_notified"] == True,
                v["has_valid_passport"] == True,
                v["card_legally_valid_and_bound"] == True,
                v["denied_boarding_carrier_liability"] == True,
            ),
            "UNSAT",
            True,
        ),
        (
            "unnotified_ms_a_card_still_denied_under_strict_art39_gate",
            lambda s, v: s.add(
                v["card_issuing_ms"] == 2,
                v["sbc_art39_notified"] == False,
                v["has_valid_etias_or_visa"] == False,
                v["is_eu_citizen"] == False,
                v["carrier_strict_art39_gate"] == True,
                v["card_legally_valid_and_bound"] == True,
                v["has_valid_passport"] == True,
                v["denied_boarding_carrier_liability"] == True,
            ),
            "SAT",
            True,
        ),
        (
            "internal_schengen_coach_barred_by_touring_tours",
            lambda s, v: s.add(
                v["route_mode"] == 1,
                v["reintroduced_sbc_art25_controls"] == False,
                v["has_valid_passport"] == True,
                v["denied_boarding_carrier_liability"] == True,
            ),
            "UNSAT",
            True,
        ),
        (
            "internal_schengen_air_and_ferry_barred_by_touring_tours",
            lambda s, v: s.add(
                z3.Or(v["route_mode"] == 2, v["route_mode"] == 3),
                v["reintroduced_sbc_art25_controls"] == False,
                v["has_valid_passport"] == True,
                v["denied_boarding_carrier_liability"] == True,
            ),
            "UNSAT",
            True,
        ),
        (
            "touring_tours_control_non_tautological_without_statutory_ban",
            lambda s, v: s.add(
                v["is_internal_schengen_route"] == True,
                v["reintroduced_sbc_art25_controls"] == False,
                v["has_valid_passport"] == True,
                v["denied_boarding_carrier_liability"] == True,
            ),
            "SAT",
            False,
        ),
        (
            "static_eu_sponsor_mccarthy_c434_09_no_dir2004_38_right",
            lambda s, v: s.add(
                v["is_eu_citizen"] == False,
                v["host_ms"] == v["eu_sponsor_nationality_ms"],
                v["substantive_eu_right"] == True,
            ),
            "UNSAT",
            True,
        ),
        (
            "routine_sis_alert_without_art27_threat_preserves_dir2004_38_right",
            lambda s, v: s.add(
                v["dir_2004_38_derived"] == True,
                v["has_sis_art24_alert"] == True,
                v["art27_public_policy_genuine_present_threat"] == False,
                v["substantive_eu_right"] == False,
            ),
            "UNSAT",
            True,
        ),
        (
            "carrier_recognizing_ryanair_c754_18_clears_boarding",
            lambda s, v: s.add(
                v["carrier_strict_art39_gate"] == False,
                v["has_valid_passport"] == True,
                v["dir_2004_38_derived"] == True,
                v["card_legally_valid_and_bound"] == True,
                v["denied_boarding_carrier_liability"] == True,
            ),
            "UNSAT",
            True,
        ),
        (
            "mccarthy_static_sponsor_non_art39_card_cannot_clear_even_gate_relaxed",
            lambda s, v: s.add(
                v["is_eu_citizen"] == False,
                v["host_ms"] == v["eu_sponsor_nationality_ms"],
                v["sbc_art39_notified"] == False,
                v["has_valid_etias_or_visa"] == False,
                v["carrier_strict_art39_gate"] == False,
                v["card_legally_valid_and_bound"] == True,
                v["carrier_clears_boarding"] == True,
            ),
            "UNSAT",
            True,
        ),
        (
            "unaccompanied_non_art39_card_cannot_clear_even_gate_relaxed",
            lambda s, v: s.add(
                v["is_eu_citizen"] == False,
                v["accompanying_or_joining"] == False,
                v["sbc_art39_notified"] == False,
                v["has_valid_etias_or_visa"] == False,
                v["carrier_strict_art39_gate"] == False,
                v["card_legally_valid_and_bound"] == True,
                v["carrier_clears_boarding"] == True,
            ),
            "UNSAT",
            True,
        ),
    ]:
        ctrl, ctrl_res = _run_control_query(
            name,
            lambda f=fn, tt=enforce_tt: build_base(f, enforce_touring_tours=tt)[0],
            expected,
            timeout_ms,
        )
        controls.append(ctrl)
        control_res_list.append(ctrl_res)

    counts = _tally_counts(primary_res, opt_res, control_res_list)

    enum_map = {
        0: CountryCode.IE,
        1: CountryCode.CY,
        2: CountryCode.MS_A,
        3: CountryCode.MS_B,
    }
    card_ms_enum = enum_map[issuing_code]
    sponsor_nat_enum = enum_map[sponsor_nat_code]
    host_enum = enum_map[host_code]

    # NEVER pre-seed CountryEntitlement(MS_A, OVERRIDDEN_EU_FREE_MOVEMENT):
    # SchengenOracle dynamically derives Dir 2004/38 Art. 3(1) entitlement from primary facts!
    init_state = SchengenState(
        identity=IdentityState(
            person_id="PERSON_P5",
            nationalities=("ANNEX_I_TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
            eu_citizen=False,
            identity_categories=(LegalCategory.EU_FAMILY_MEMBER,),
            eu_sponsor_nationality_ms=sponsor_nat_enum,
            eu_sponsor_host_ms=host_enum,
            accompanying_or_joining_eu_sponsor=witness["accompanying_or_joining"],
            family_link_proven=False,
        ),
        documents=DocumentState(
            documents=(
                DocumentRecord(
                    doc_id="PP_5",
                    doc_type=DocType.PASSPORT,
                    issuing_state=CountryCode.THIRD_COUNTRY,
                    linked_passport_id=None,
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                    valid_from=0,
                    valid_until=3650,
                    sbc_art39_notified=False,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                ),
                DocumentRecord(
                    doc_id="EFC_IE_1",
                    doc_type=DocType.EU_FAMILY_CARD_10_20,
                    issuing_state=card_ms_enum,
                    linked_passport_id="PP_5",
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C, card_ms_enum),
                    valid_from=tvalid_from,
                    valid_until=tvalid_until,
                    sbc_art39_notified=witness["sbc_art39_notified"],
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                ),
            )
        ),
        entitlements=EntitlementState(),
        spatial=SpatialState(),
        admin_proc=AdminProcState(),
        databases=DatabaseState(),
        clock=0,
    )

    steps = [
        TransitionStep(
            step_index=0,
            action=SchengenAction(
                ActionType.PRE_BOARD_CHECK,
                country=host_enum,
                carrier_strict_art39_gate=True,
                route_kind=route_map[route_code],
            ),
            actor="PRIVATE_CARRIER_AIRLINE",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(
                t_legal_effect=tpbc,
                t_decision=tpbc,
                t_service=tpbc,
                t_db_entry=tpbc,
                t_db_visible=tpbc,
                t_execution=texec,
                t_pre_boarding_check=tpbc,
            ),
            invoked_rules=("EU-CAR-02", "EU-FM-01", "EU-FM-02"),
            note=(
                f"Air carrier strict SBC Art. 39 gate denies boarding to {ms_map[issuing_code]} "
                "Art. 10/20 cardholder at t_pre_boarding_check without SBC Art. 14 written decision or EES refusal, "
                "while SchengenOracle derives Dir 2004/38 Art. 3(1) entitlement from mobile EU sponsor primary facts."
            ),
        ),
    ]

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_5_CARRIER_PREBOARD_RYANAIR_DENIAL",
        title="Carrier Pre-Boarding Gatekeeping (Dir 2001/51 / CISA Art. 26) vs. Derived Dir 2004/38 Ryanair C-754/18 EU Family Card",
        engines=[AnomalyEngine.A_CONFLICT.value, AnomalyEngine.C_CROSS_BORDER.value, AnomalyEngine.E_RIGHTS_LOSS.value],
        invoked_rule_ids=["EU-CAR-02", "EU-API-01", "EU-PNR-01", "EU-CHR-01", "EU-FM-01", "EU-FM-02", "EU-SBC-04"],
        action_skeleton=["PreBoardCheck"],
        violated_property=(
            "derived_substantive_entry_right(S) == OVERRIDDEN_EU_FREE_MOVEMENT AND "
            "denied_boarding_carrier_liability(S) AND no_sbc_art14_decision(S) AND no_ees_refusal(S)"
        ),
        raw_variable_domains={
            "t_card_valid_from": "[0, 10]",
            "t_pre_boarding_check": "[1, 100]",
            "t_card_valid_until": "[0, 365]",
            "t_execution": "[1, 100]",
            "has_valid_passport": "Bool",
            "is_eu_citizen": "Bool",
            "eu_sponsor_nationality_ms": "{0: IE, 1: CY, 2: MS_A, 3: MS_B}",
            "host_ms": "{0: IE, 1: CY, 2: MS_A, 3: MS_B}",
            "accompanying_or_joining": "Bool",
            "family_link_proven": "Bool",
            "has_eu_family_card": "Bool",
            "card_linked_to_active_passport": "Bool",
            "card_bio_matches_passport": "Bool",
            "card_scope_covers_dest": "Bool",
            "card_issuing_ms": "{0: IE, 1: CY, 2: MS_A}",
            "sbc_art39_notified": "Bool (independent; False for non-Schengen IE/CY)",
            "has_valid_etias_or_visa": "Bool",
            "has_sis_art24_alert": "Bool",
            "art27_public_policy_genuine_present_threat": "Bool",
            "carrier_strict_art39_gate": "Bool",
            "route_mode": "{0: EXTERNAL_AIR, 1: INTERNAL_SCHENGEN_COACH, 2: INTERNAL_SCHENGEN_AIR, 3: INTERNAL_SCHENGEN_FERRY}",
            "reintroduced_sbc_art25_controls": "Bool",
        },
        exact_encoded_constraints=[
            "t_card_valid_from <= t_card_valid_until AND t_pre_boarding_check <= t_execution",
            "Implies(Or(card_issuing_ms == 0, card_issuing_ms == 1), Not(sbc_art39_notified)) (MS_A sbc_art39_notified free)",
            "Or(Not(is_internal_schengen_route), reintroduced_sbc_art25_controls) (Touring Tours C-412/17 / SBC Art. 23)",
            "card_legally_valid_and_bound == (has_eu_family_card AND t_card_valid_from <= t_pre_boarding_check <= t_card_valid_until AND card_linked_to_active_passport AND card_bio_matches_passport AND card_scope_covers_dest)",
            "dir_2004_38_derived == (has_valid_passport AND host_ms != eu_sponsor_nationality_ms AND accompanying_or_joining AND Or(card_legally_valid_and_bound, family_link_proven))",
            "substantive_eu_right == ((is_eu_citizen OR dir_2004_38_derived) AND Implies(has_sis_art24_alert, Not(art27_public_policy_genuine_present_threat)))",
            "carrier_clears_boarding == (has_valid_passport AND (is_eu_citizen OR has_valid_etias_or_visa OR (card_legally_valid_and_bound AND sbc_art39_notified) OR (dir_2004_38_derived AND Not(carrier_strict_art39_gate))))",
            "denied_boarding_carrier_liability == (has_valid_passport AND Not(carrier_clears_boarding))",
            "sbc_art14_decision_issued == False AND ees_refusal_recorded == False",
        ],
        pruning_symmetry_blocking_clauses=[
            "4-state sponsor/host MS encoding (IE, CY, MS_A, MS_B) and 4-mode route encoding",
            "Track-2 restriction: ActProvenance == LAWFUL_STATUTORY_ACT only",
            "Optimization minimizes t_pre_boarding_check, card_issuing_ms, and eu_sponsor_nationality_ms",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=counts["distinct_queries"],
        sat_count=counts["sat_count"],
        unsat_count=counts["unsat_count"],
        unknown_count=counts["unknown_count"],
        primary_sat=counts["primary_sat"],
        control_sat=counts["control_sat"],
        optimize_passes=counts["optimize_passes"],
        total_solver_calls=counts["total_solver_calls"],
        unexplored_space_disclosure=(
            "Bounded to single pre-boarding check against 3 card-issuing MS classes (IE, CY, MS_A) and 4 route modes; "
            "derives Dir 2004/38 Art. 3(1) entitlement and Art. 27 proportionality without modeling multi-leg itineraries."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "When an air carrier facing Dir 2001/51/EC / CISA Art. 26 penalties enforces a strict SBC Art. 39 list check and denies boarding to an IE/CY Dir 2004/38 Art. 10/20 cardholder (Ryanair C-754/18), does the absence of an SBC Art. 14 written refusal or EES refusal record violate Charter Art. 47 effective-remedy guarantees (El Hassani C-403/16)?",
            "Does API transmission (Dir 2004/82/EC) or PNR transfer (Dir 2016/681) provide any carrier safe harbor from CISA Art. 26 return/penalty liability for non-uniform Dir 2004/38, EU-WA-01, or EU-TPD-01 proofs?",
            "Under Dir 2004/38 Art. 27 and Commission v Spain (C-503/03), what operational SIRENE/carrier-gate mechanism prevents a routine SIS Art. 24 overstay alert from blocking a mobile EU citizen's family member before border arrival?",
        ],
        initial_state=init_state,
        witness_steps=steps,
        z3_expected_outcome={
            "last_border_outcome": "DENIED_BOARDING_CARRIER_LIABILITY",
            "substantive_entry_right": "OVERRIDDEN_EU_FREE_MOVEMENT",
            "sbc_art14_refusal_decisions": 0,
            "ees_refusal_recorded": False,
        },
    )


def run_probe_6(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 6 (Engine C/E — Multi-Country Provisional Renewal & Territorial Asymmetry):
    Parameterizes 7 audited EU/Schengen renewal regimes grounded in LEGAL/NATIONAL/
    and DG HOME Annex 22 (11/08/2026) using explicit statutory booleans:
      0: DE_81_4 (Germany § 81(4) AufenthG Fiktionsbescheinigung — timely renewal + expired card)
      1: DE_81_3 (Germany § 81(3) AufenthG initial / late application — no prior expired permit)
      2: FR_RECEPISSE_RENEWAL (France récépissé de renouvellement + expired card)
      3: IT_RICEVUTA (Italy TUI Art. 5(9-bis) + Nota Min. Interno 400/C/2006 — direct same Italian BCP only)
      4: ES_AUTORIZACION_REGRESO (Spain RD 1155/2024 Art. 5 — direct ES border only, max 90-day validity)
      5: PL_STEMPEL (Poland Ustawa o cudzoziemcach Art. 108 — domestic stay preserved on exit, no re-entry right)
      6: HU_ITJI (Hungary Btátv. 20. § (5) ITJI — border surrender extinguishes certificate on exit)
    Proves identically situated renewing TCN diverges across regimes and route topologies,
    verified 100% against SchengenOracle across all 14 regime x route combinations plus
    ETIAS/Uniform-Visa alignment and national-law precision differential cells.
    """
    t_start = time.perf_counter()

    regime_specs: List[Dict[str, Any]] = [
        {
            "code": 0,
            "name": "DE_81_4",
            "lawful_domestic_stay": True,
            "annex22_notified": True,
            "direct_national_reentry_exception": False,
            "exit_extinguishes_return_right": False,
            "requires_expired_card_pairing": True,
            "has_prior_expired_permit": True,
            "requires_same_bcp": False,
            "max_validity_days": 180,
            "ees_overstay_exempt": True,
        },
        {
            "code": 1,
            "name": "DE_81_3",
            "lawful_domestic_stay": True,
            "annex22_notified": False,
            "direct_national_reentry_exception": False,
            "exit_extinguishes_return_right": False,
            "requires_expired_card_pairing": False,
            "has_prior_expired_permit": False,
            "requires_same_bcp": False,
            "max_validity_days": 180,
            "ees_overstay_exempt": True,
        },
        {
            "code": 2,
            "name": "FR_RECEPISSE_RENEWAL",
            "lawful_domestic_stay": True,
            "annex22_notified": True,
            "direct_national_reentry_exception": False,
            "exit_extinguishes_return_right": False,
            "requires_expired_card_pairing": True,
            "has_prior_expired_permit": True,
            "requires_same_bcp": False,
            "max_validity_days": 180,
            "ees_overstay_exempt": True,
        },
        {
            "code": 3,
            "name": "IT_RICEVUTA",
            "lawful_domestic_stay": True,
            "annex22_notified": False,
            "direct_national_reentry_exception": True,
            "exit_extinguishes_return_right": False,
            "requires_expired_card_pairing": True,
            "has_prior_expired_permit": True,
            "requires_same_bcp": True,
            "max_validity_days": 180,
            "ees_overstay_exempt": True,
        },
        {
            "code": 4,
            "name": "ES_AUTORIZACION_REGRESO",
            "lawful_domestic_stay": True,
            "annex22_notified": False,
            "direct_national_reentry_exception": True,
            "exit_extinguishes_return_right": False,
            "requires_expired_card_pairing": False,
            "has_prior_expired_permit": True,
            "requires_same_bcp": False,
            "max_validity_days": 90,
            "ees_overstay_exempt": True,
        },
        {
            "code": 5,
            "name": "PL_STEMPEL",
            "lawful_domestic_stay": True,
            "annex22_notified": False,
            "direct_national_reentry_exception": False,
            "exit_extinguishes_return_right": False,
            "requires_expired_card_pairing": False,
            "has_prior_expired_permit": True,
            "requires_same_bcp": False,
            "max_validity_days": 180,
            "ees_overstay_exempt": True,
        },
        {
            "code": 6,
            "name": "HU_ITJI",
            "lawful_domestic_stay": True,
            "annex22_notified": False,
            "direct_national_reentry_exception": False,
            "exit_extinguishes_return_right": True,
            "requires_expired_card_pairing": False,
            "has_prior_expired_permit": True,
            "requires_same_bcp": False,
            "max_validity_days": 180,
            "ees_overstay_exempt": True,
        },
    ]

    def _regime_flag(regime_var: z3.ArithRef, key: str) -> z3.BoolRef:
        expr: z3.BoolRef = z3.BoolVal(bool(regime_specs[-1][key]))
        for spec in reversed(regime_specs[:-1]):
            expr = z3.If(regime_var == spec["code"], z3.BoolVal(bool(spec[key])), expr)
        return expr

    def _regime_int(regime_var: z3.ArithRef, key: str) -> z3.ArithRef:
        expr: z3.ArithRef = z3.IntVal(int(regime_specs[-1][key]))
        for spec in reversed(regime_specs[:-1]):
            expr = z3.If(regime_var == spec["code"], z3.IntVal(int(spec[key])), expr)
        return expr

    def build_base(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None,
        uniform_annex22_counterfactual: bool = False,
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "regime_a": z3.Int("regime_a"),
            "regime_b": z3.Int("regime_b"),
            "timely_renewal_filed": z3.Bool("timely_renewal_filed"),
            "has_valid_passport": z3.Bool("has_valid_passport"),
            "has_expired_card_in_hand": z3.Bool("has_expired_card_in_hand"),
            "no_sis_alert": z3.Bool("no_sis_alert"),
            "is_annex_ii_visa_exempt": z3.Bool("is_annex_ii_visa_exempt"),
            "has_separate_uniform_visa": z3.Bool("has_separate_uniform_visa"),
            "has_valid_etias": z3.Bool("has_valid_etias"),
            "within_90_180_budget": z3.Bool("within_90_180_budget"),
            "direct_issuing_ms_border": z3.Bool("direct_issuing_ms_border"),
            "same_italian_bcp_reentry": z3.Bool("same_italian_bcp_reentry"),
            "traveled_outside_issuing_ms": z3.Bool("traveled_outside_issuing_ms"),
            "days_since_receipt_issued": z3.Int("days_since_receipt_issued"),
        }
        s.add(v["regime_a"] >= 0, v["regime_a"] <= 6)
        s.add(v["regime_b"] >= 0, v["regime_b"] <= 6)
        s.add(v["days_since_receipt_issued"] >= 0, v["days_since_receipt_issued"] <= 180)

        has_valid_etias_annex_ii = z3.And(
            v["has_valid_etias"],
            v["is_annex_ii_visa_exempt"],
            v["within_90_180_budget"],
        )
        has_separate_short_stay_basis = z3.Or(
            v["has_separate_uniform_visa"],
            has_valid_etias_annex_ii,
        )
        v["has_valid_etias_annex_ii"] = has_valid_etias_annex_ii
        v["has_separate_short_stay_basis"] = has_separate_short_stay_basis

        def _derive_reentry(reg_var: z3.ArithRef) -> Tuple[z3.BoolRef, z3.BoolRef, z3.BoolRef]:
            law_dom = _regime_flag(reg_var, "lawful_domestic_stay")
            annex22 = (
                z3.BoolVal(True)
                if uniform_annex22_counterfactual
                else _regime_flag(reg_var, "annex22_notified")
            )
            direct_exc = _regime_flag(reg_var, "direct_national_reentry_exception")
            exit_ext = (
                z3.BoolVal(False)
                if uniform_annex22_counterfactual
                else _regime_flag(reg_var, "exit_extinguishes_return_right")
            )
            req_pair = _regime_flag(reg_var, "requires_expired_card_pairing")
            has_prior_exp = _regime_flag(reg_var, "has_prior_expired_permit")
            req_same_bcp = _regime_flag(reg_var, "requires_same_bcp")
            max_validity = _regime_int(reg_var, "max_validity_days")

            lawful_dom_stay = z3.And(v["timely_renewal_filed"], law_dom)
            post_exit_cert_intact = z3.And(
                lawful_dom_stay,
                z3.Not(z3.And(v["traveled_outside_issuing_ms"], exit_ext)),
            )
            doc_valid_after_exit = z3.Implies(
                v["traveled_outside_issuing_ms"], z3.Not(exit_ext)
            )
            receipt_within_validity = v["days_since_receipt_issued"] <= max_validity
            effective_expired_card = z3.And(v["has_expired_card_in_hand"], has_prior_exp)
            pairing_ok = z3.Implies(req_pair, effective_expired_card)
            same_bcp_ok = z3.Implies(req_same_bcp, v["same_italian_bcp_reentry"])
            schengen_annex22_ok = z3.And(
                annex22,
                pairing_ok,
                receipt_within_validity,
                doc_valid_after_exit,
            )
            direct_only_ok = z3.And(
                v["direct_issuing_ms_border"],
                direct_exc,
                same_bcp_ok,
                pairing_ok,
                receipt_within_validity,
                doc_valid_after_exit,
            )
            reentry_ok = z3.And(
                v["has_valid_passport"],
                v["no_sis_alert"],
                lawful_dom_stay,
                z3.Or(
                    has_separate_short_stay_basis,
                    schengen_annex22_ok,
                    direct_only_ok,
                ),
            )
            return lawful_dom_stay, post_exit_cert_intact, reentry_ok

        dom_a, intact_a, reentry_a = _derive_reentry(v["regime_a"])
        dom_b, intact_b, reentry_b = _derive_reentry(v["regime_b"])
        v["lawful_domestic_stay_a"] = dom_a
        v["lawful_domestic_stay_b"] = dom_b
        v["post_exit_domestic_certificate_intact_a"] = intact_a
        v["post_exit_domestic_certificate_intact_b"] = intact_b
        v["external_schengen_reentry_allowed_a"] = reentry_a
        v["external_schengen_reentry_allowed_b"] = reentry_b

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            # Query 6A (Primary): identically situated renewing TCN diverges across Regime A vs Regime B
            s.add(
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["has_expired_card_in_hand"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == False,
                v["same_italian_bcp_reentry"] == True,
                v["days_since_receipt_issued"] == 20,
                v["traveled_outside_issuing_ms"] == True,
                dom_a == True,
                dom_b == True,
                reentry_a == True,
                reentry_b == False,
            )
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()

    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    # Prefer hub-airport transit (direct_issuing_ms_border=False) with DE_81_4 vs IT_RICEVUTA
    opt.minimize(vars_map["regime_a"])
    opt.minimize(z3.If(vars_map["direct_issuing_ms_border"], 1, 0))
    opt.minimize(z3.If(vars_map["regime_b"] >= 3, vars_map["regime_b"] - 3, vars_map["regime_b"] + 10))
    opt_res, m = _safe_optimize_model(opt, solver, primary_res)
    assert m is not None, "Probe 6 primary query unexpectedly failed"

    reg_a_code = m[vars_map["regime_a"]].as_long()
    reg_b_code = m[vars_map["regime_b"]].as_long()
    direct_border = z3.is_true(m[vars_map["direct_issuing_ms_border"]])

    witness: Dict[str, Any] = {
        "regime_a_code": reg_a_code,
        "regime_a_name": regime_specs[reg_a_code]["name"],
        "regime_b_code": reg_b_code,
        "regime_b_name": regime_specs[reg_b_code]["name"],
        "timely_renewal_filed": z3.is_true(m[vars_map["timely_renewal_filed"]]),
        "has_valid_passport": z3.is_true(m[vars_map["has_valid_passport"]]),
        "has_expired_card_in_hand": z3.is_true(m[vars_map["has_expired_card_in_hand"]]),
        "no_sis_alert": z3.is_true(m[vars_map["no_sis_alert"]]),
        "has_separate_uniform_visa": z3.is_true(m[vars_map["has_separate_uniform_visa"]]),
        "has_valid_etias": z3.is_true(m[vars_map["has_valid_etias"]]),
        "is_annex_ii_visa_exempt": z3.is_true(m.eval(vars_map["is_annex_ii_visa_exempt"], model_completion=True)),
        "within_90_180_budget": z3.is_true(m.eval(vars_map["within_90_180_budget"], model_completion=True)),
        "direct_issuing_ms_border": direct_border,
        "same_italian_bcp_reentry": z3.is_true(m[vars_map["same_italian_bcp_reentry"]]),
        "days_since_receipt_issued": m[vars_map["days_since_receipt_issued"]].as_long(),
        "traveled_outside_issuing_ms": z3.is_true(m[vars_map["traveled_outside_issuing_ms"]]),
        "external_schengen_reentry_allowed_a": z3.is_true(
            m.eval(vars_map["external_schengen_reentry_allowed_a"], model_completion=True)
        ),
        "external_schengen_reentry_allowed_b": z3.is_true(
            m.eval(vars_map["external_schengen_reentry_allowed_b"], model_completion=True)
        ),
    }

    controls: List[Dict[str, Any]] = []
    control_res_list: List[str] = []
    for name, fn, expected, uniform_cf in [
        (
            "query_6b_it_es_allow_direct_national_reentry",
            lambda s, v: s.add(
                z3.Or(v["regime_b"] == 3, v["regime_b"] == 4),
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["has_expired_card_in_hand"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == False,
                v["same_italian_bcp_reentry"] == True,
                v["days_since_receipt_issued"] == 20,
                v["traveled_outside_issuing_ms"] == True,
                v["direct_issuing_ms_border"] == True,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "SAT",
            False,
        ),
        (
            "query_6b_it_es_fail_third_ms_hub_transit",
            lambda s, v: s.add(
                z3.Or(v["regime_b"] == 3, v["regime_b"] == 4),
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["has_expired_card_in_hand"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == False,
                v["days_since_receipt_issued"] == 20,
                v["traveled_outside_issuing_ms"] == True,
                v["direct_issuing_ms_border"] == False,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6b_de81_4_fr_recepisse_succeed_both_direct_and_hub",
            lambda s, v: s.add(
                z3.Or(v["regime_a"] == 0, v["regime_a"] == 2),
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["has_expired_card_in_hand"] == True,
                v["no_sis_alert"] == True,
                v["days_since_receipt_issued"] == 20,
                v["traveled_outside_issuing_ms"] == True,
                v["external_schengen_reentry_allowed_a"] == False,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6b_de81_3_initial_no_expired_card_fails",
            lambda s, v: s.add(
                v["regime_b"] == 1,
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["has_expired_card_in_hand"] == False,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == False,
                v["days_since_receipt_issued"] == 20,
                v["traveled_outside_issuing_ms"] == True,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6b_pl_stempel_fails_reentry_without_visa_or_etias",
            lambda s, v: s.add(
                v["regime_b"] == 5,
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["has_expired_card_in_hand"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == False,
                v["days_since_receipt_issued"] == 20,
                v["traveled_outside_issuing_ms"] == True,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6b_hu_itji_fails_reentry_without_visa_or_etias",
            lambda s, v: s.add(
                v["regime_b"] == 6,
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["has_expired_card_in_hand"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == False,
                v["days_since_receipt_issued"] == 20,
                v["traveled_outside_issuing_ms"] == True,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6c_uniform_annex22_counterfactual_eliminates_asymmetry",
            lambda s, v: s.add(
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["has_expired_card_in_hand"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == False,
                v["days_since_receipt_issued"] == 20,
                v["traveled_outside_issuing_ms"] == True,
                v["external_schengen_reentry_allowed_a"] != v["external_schengen_reentry_allowed_b"],
            ),
            "UNSAT",
            True,
        ),
        (
            "query_6d_pl_stempel_preserves_certificate_post_exit",
            lambda s, v: s.add(
                v["regime_a"] == 5,
                v["timely_renewal_filed"] == True,
                v["traveled_outside_issuing_ms"] == True,
                v["post_exit_domestic_certificate_intact_a"] == False,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6d_hu_itji_extinguishes_certificate_on_exit",
            lambda s, v: s.add(
                v["regime_b"] == 6,
                v["timely_renewal_filed"] == True,
                v["traveled_outside_issuing_ms"] == True,
                v["post_exit_domestic_certificate_intact_b"] == True,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6e_it_ricevuta_different_bcp_fails",
            lambda s, v: s.add(
                v["regime_b"] == 3,
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["has_expired_card_in_hand"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == False,
                v["days_since_receipt_issued"] == 20,
                v["traveled_outside_issuing_ms"] == True,
                v["direct_issuing_ms_border"] == True,
                v["same_italian_bcp_reentry"] == False,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6f_es_regreso_exceeding_90_day_cap_fails",
            lambda s, v: s.add(
                v["regime_b"] == 4,
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == False,
                v["days_since_receipt_issued"] > 90,
                v["traveled_outside_issuing_ms"] == True,
                v["direct_issuing_ms_border"] == True,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6g_etias_alone_annex_i_cannot_reenter",
            lambda s, v: s.add(
                z3.Or(v["regime_b"] == 1, v["regime_b"] == 5, v["regime_b"] == 6),
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == True,
                v["is_annex_ii_visa_exempt"] == False,
                v["within_90_180_budget"] == True,
                v["traveled_outside_issuing_ms"] == True,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "UNSAT",
            False,
        ),
        (
            "query_6h_etias_alone_annex_ii_within_budget_admits",
            lambda s, v: s.add(
                v["regime_b"] == 6,
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == False,
                v["has_valid_etias"] == True,
                v["is_annex_ii_visa_exempt"] == True,
                v["within_90_180_budget"] == True,
                v["traveled_outside_issuing_ms"] == True,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "SAT",
            False,
        ),
        (
            "query_6i_uniform_visa_c_alone_annex_i_admits",
            lambda s, v: s.add(
                v["regime_b"] == 6,
                v["timely_renewal_filed"] == True,
                v["has_valid_passport"] == True,
                v["no_sis_alert"] == True,
                v["has_separate_uniform_visa"] == True,
                v["has_valid_etias"] == False,
                v["is_annex_ii_visa_exempt"] == False,
                v["traveled_outside_issuing_ms"] == True,
                v["external_schengen_reentry_allowed_b"] == True,
            ),
            "SAT",
            False,
        ),
    ]:
        ctrl, ctrl_res = _run_control_query(
            name,
            lambda f=fn, cf=uniform_cf: build_base(f, uniform_annex22_counterfactual=cf)[0],
            expected,
            timeout_ms,
        )
        controls.append(ctrl)
        control_res_list.append(ctrl_res)

    def _build_regime_oracle_state(
        spec: Dict[str, Any],
        *,
        is_annex_ii: bool = False,
        add_uniform_visa: bool = False,
        add_etias: bool = False,
        exhausted_90_180: bool = False,
    ) -> SchengenState:
        docs: List[DocumentRecord] = [
            DocumentRecord(
                doc_id="PP_6",
                doc_type=DocType.PASSPORT,
                issuing_state=CountryCode.THIRD_COUNTRY,
                linked_passport_id=None,
                territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                valid_from=0,
                valid_until=3650,
                sbc_art39_notified=False,
                legal_status=DocLegalStatus.VALID,
                physical_possession=True,
                bio_profile="BIO_V1",
                timestamps=_base_ts(0),
            ),
            DocumentRecord(
                doc_id=f"PROV_{spec['name']}",
                doc_type=DocType.RENEWAL_RECEIPT,
                issuing_state=CountryCode.MS_A,
                linked_passport_id="PP_6",
                territorial_scope=(
                    (CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C)
                    if spec["annex22_notified"]
                    else (CountryCode.MS_A,)
                ),
                valid_from=0,
                valid_until=spec["max_validity_days"],
                sbc_art39_notified=spec["annex22_notified"],
                legal_status=DocLegalStatus.VALID,
                physical_possession=True,
                bio_profile="BIO_V1",
                timestamps=_base_ts(0),
                direct_issuing_ms_reentry_only=spec["direct_national_reentry_exception"],
                exit_extinguishes_validity=spec["exit_extinguishes_return_right"],
                requires_expired_card_pairing=spec["requires_expired_card_pairing"],
                paired_expired_card_present=spec["has_prior_expired_permit"],
                requires_same_bcp_reentry=spec["requires_same_bcp"],
            ),
        ]
        if add_uniform_visa:
            docs.append(
                DocumentRecord(
                    doc_id="VISA_C_6",
                    doc_type=DocType.VISA_C_UNIFORM,
                    issuing_state=CountryCode.MS_A,
                    linked_passport_id="PP_6",
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                    valid_from=0,
                    valid_until=365,
                    sbc_art39_notified=False,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                )
            )
        etias_rec: Optional[ETIASRecord] = None
        if add_etias:
            docs.append(
                DocumentRecord(
                    doc_id="ETIAS_6",
                    doc_type=DocType.ETIAS_AUTH,
                    issuing_state=CountryCode.MS_A,
                    linked_passport_id="PP_6",
                    territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
                    valid_from=0,
                    valid_until=1095,
                    sbc_art39_notified=False,
                    legal_status=DocLegalStatus.VALID,
                    physical_possession=True,
                    bio_profile="BIO_V1",
                    timestamps=_base_ts(0),
                )
            )
            etias_rec = ETIASRecord(
                doc_id="ETIAS_6",
                linked_passport_id="PP_6",
                status=DocLegalStatus.VALID,
                bio_profile="BIO_V1",
                visible_at=0,
            )

        prior_history: Tuple[BorderEvent, ...] = ()
        if exhausted_90_180:
            prior_history = (
                BorderEvent("EV_PRIOR_IN", "ENTER", CountryCode.MS_A, 0, _base_ts(0)),
                BorderEvent("EV_PRIOR_OUT", "EXIT", CountryCode.MS_A, 89, _base_ts(89)),
            )

        return SchengenState(
            identity=IdentityState(
                person_id=f"PERSON_P6_{spec['name']}",
                nationalities=("ANNEX_II_TCN",) if is_annex_ii else ("ANNEX_I_TCN",),
                biographical_variants=("BIO_V1",),
                active_bio_profile="BIO_V1",
                identity_categories=(LegalCategory.TCN_RESIDENT,),
            ),
            documents=DocumentState(documents=tuple(docs)),
            entitlements=EntitlementState(
                by_country=(
                    CountryEntitlement(
                        country=CountryCode.MS_A,
                        entry_right=EntryRight.PERMITTED,
                        stay_basis=(StayBasis.PENDING_RENEWAL_DOMESTIC,),
                        intra_schengen_move=spec["annex22_notified"],
                        ees_exempt=spec["ees_overstay_exempt"],
                        etias_exempt=spec["annex22_notified"],
                    ),
                )
            ),
            spatial=SpatialState(
                physical_country=CountryCode.MS_A,
                zone_type=ZoneType.INSIDE_TERRITORY,
                crossing_history=prior_history,
            ),
            admin_proc=AdminProcState(),
            databases=DatabaseState(etias_record=etias_rec),
            clock=89 if exhausted_90_180 else 0,
        )

    def _build_regime_trace(
        direct_entry: bool,
        reg_name: str,
        *,
        exit_day: int = 10,
        enter_day: int = 20,
        same_italian_bcp: bool = True,
    ) -> List[TransitionStep[SchengenAction]]:
        entry_ms = CountryCode.MS_A if direct_entry else CountryCode.MS_B
        return [
            TransitionStep(
                step_index=0,
                action=SchengenAction(ActionType.EXIT, country=CountryCode.MS_A),
                actor="BORDER_MS_A",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(exit_day),
                invoked_rules=("EU-SBC-03", "NAT-RENEWAL-ANNEX22"),
                note=f"[{reg_name}] Renewing TCN exits issuing MS_A outside Schengen.",
            ),
            TransitionStep(
                step_index=1,
                action=SchengenAction(
                    ActionType.ENTER,
                    country=entry_ms,
                    transit_to_issuing_ms=(not direct_entry),
                    same_italian_bcp_reentry=same_italian_bcp,
                ),
                actor=f"BORDER_{entry_ms.value}",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(enter_day),
                invoked_rules=("EU-SBC-01", "NAT-RENEWAL-ANNEX22"),
                note=f"[{reg_name}] Attempts re-entry at {entry_ms.value} ({'direct issuing MS' if direct_entry else 'third-MS hub transit'}).",
            ),
        ]

    # 1. Verify all 14 (7 regimes x 2 route topologies) cells between Z3 and SchengenOracle
    oracle = SchengenOracle()
    admitted_outcomes = ("ADMITTED", "ADMITTED_TRANSIT_SBC_ART6_5_A")
    regime_matrix_verifications: List[Dict[str, Any]] = []
    matrix_sat_cnt = 0
    matrix_unsat_cnt = 0
    matrix_unk_cnt = 0
    for spec in regime_specs:
        for direct_opt in (True, False):
            qs, _ = build_base(
                lambda s, v, rc=spec["code"], d_opt=direct_opt, has_exp=spec["has_prior_expired_permit"]: s.add(
                    v["regime_b"] == rc,
                    v["timely_renewal_filed"] == True,
                    v["has_valid_passport"] == True,
                    v["has_expired_card_in_hand"] == has_exp,
                    v["no_sis_alert"] == True,
                    v["has_separate_uniform_visa"] == False,
                    v["has_valid_etias"] == False,
                    v["same_italian_bcp_reentry"] == True,
                    v["days_since_receipt_issued"] == 20,
                    v["traveled_outside_issuing_ms"] == True,
                    v["direct_issuing_ms_border"] == d_opt,
                    v["external_schengen_reentry_allowed_b"] == True,
                )
            )
            qres = str(qs.check()).upper()
            if qres == "SAT":
                matrix_sat_cnt += 1
            elif qres == "UNSAT":
                matrix_unsat_cnt += 1
            else:
                matrix_unk_cnt += 1
            z3_allows = qres == "SAT"

            st_init = _build_regime_oracle_state(spec)
            ok_r, st_r, _ = oracle.replay_trace(st_init, _build_regime_trace(direct_opt, spec["name"]))
            oracle_outcome = st_r[-1].spatial.last_border_outcome
            oracle_allows = ok_r and oracle_outcome in admitted_outcomes
            regime_matrix_verifications.append(
                {
                    "regime": spec["name"],
                    "direct_issuing_ms_border": direct_opt,
                    "has_prior_expired_permit": spec["has_prior_expired_permit"],
                    "z3_reentry_allowed": z3_allows,
                    "oracle_reentry_allowed": oracle_allows,
                    "oracle_outcome": oracle_outcome,
                    "agreed": (z3_allows == oracle_allows),
                }
            )

    # 2. Verify ETIAS / Uniform-Visa alignment cells across non-reentry regimes/topologies (ATK-16)
    etias_visa_alignment_cells: List[Dict[str, Any]] = []
    etias_cases = [
        ("VISA_C_UNIFORM_ANNEX_I", False, True, False, True),
        ("ETIAS_AUTH_ANNEX_II_WITHIN_90_180", True, False, True, True),
        ("ETIAS_AUTH_ANNEX_I_FORBIDDEN", False, False, True, True),
        ("ETIAS_AUTH_ANNEX_II_OVER_90_180", True, False, True, False),
        ("NEITHER_VISA_NOR_ETIAS", True, False, False, True),
    ]
    for reg_code, direct_opt in ((1, True), (3, False), (5, True), (6, True)):
        spec = regime_specs[reg_code]
        for label, is_annex_ii, has_visa, has_etias, within_90 in etias_cases:
            qs, _ = build_base(
                lambda s, v, rc=reg_code, d_opt=direct_opt, has_exp=spec["has_prior_expired_permit"], a2=is_annex_ii, hv=has_visa, he=has_etias, w90=within_90: s.add(
                    v["regime_b"] == rc,
                    v["timely_renewal_filed"] == True,
                    v["has_valid_passport"] == True,
                    v["has_expired_card_in_hand"] == has_exp,
                    v["no_sis_alert"] == True,
                    v["is_annex_ii_visa_exempt"] == a2,
                    v["has_separate_uniform_visa"] == hv,
                    v["has_valid_etias"] == he,
                    v["within_90_180_budget"] == w90,
                    v["same_italian_bcp_reentry"] == True,
                    v["days_since_receipt_issued"] == 20,
                    v["traveled_outside_issuing_ms"] == True,
                    v["direct_issuing_ms_border"] == d_opt,
                    v["external_schengen_reentry_allowed_b"] == True,
                )
            )
            qres = str(qs.check()).upper()
            if qres == "SAT":
                matrix_sat_cnt += 1
            elif qres == "UNSAT":
                matrix_unsat_cnt += 1
            else:
                matrix_unk_cnt += 1
            z3_allows = qres == "SAT"

            st_init = _build_regime_oracle_state(
                spec,
                is_annex_ii=is_annex_ii,
                add_uniform_visa=has_visa,
                add_etias=has_etias,
                exhausted_90_180=(not within_90),
            )
            exit_d = 95 if not within_90 else 10
            enter_d = 100 if not within_90 else 20
            ok_r, st_r, _ = oracle.replay_trace(
                st_init,
                _build_regime_trace(direct_opt, spec["name"], exit_day=exit_d, enter_day=enter_d),
            )
            oracle_outcome = st_r[-1].spatial.last_border_outcome
            oracle_allows = ok_r and oracle_outcome in admitted_outcomes
            etias_visa_alignment_cells.append(
                {
                    "regime": spec["name"],
                    "direct_issuing_ms_border": direct_opt,
                    "case": label,
                    "z3_reentry_allowed": z3_allows,
                    "oracle_reentry_allowed": oracle_allows,
                    "oracle_outcome": oracle_outcome,
                    "agreed": (z3_allows == oracle_allows),
                }
            )

    # 3. Verify national-law precision differential cells (ATK-17)
    precision_differential_cells: List[Dict[str, Any]] = []

    # 3a. IT_RICEVUTA crossing a DIFFERENT Italian BCP (same_italian_bcp_reentry=False)
    qs_it_bcp, _ = build_base(
        lambda s, v: s.add(
            v["regime_b"] == 3,
            v["timely_renewal_filed"] == True,
            v["has_valid_passport"] == True,
            v["has_expired_card_in_hand"] == True,
            v["no_sis_alert"] == True,
            v["has_separate_uniform_visa"] == False,
            v["has_valid_etias"] == False,
            v["same_italian_bcp_reentry"] == False,
            v["days_since_receipt_issued"] == 20,
            v["traveled_outside_issuing_ms"] == True,
            v["direct_issuing_ms_border"] == True,
            v["external_schengen_reentry_allowed_b"] == True,
        )
    )
    qres_it_bcp = str(qs_it_bcp.check()).upper()
    matrix_sat_cnt += 1 if qres_it_bcp == "SAT" else 0
    matrix_unsat_cnt += 1 if qres_it_bcp == "UNSAT" else 0
    matrix_unk_cnt += 1 if qres_it_bcp == "UNKNOWN" else 0
    ok_it_bcp, st_it_bcp, _ = oracle.replay_trace(
        _build_regime_oracle_state(regime_specs[3]),
        _build_regime_trace(True, "IT_RICEVUTA", same_italian_bcp=False),
    )
    it_bcp_allows = ok_it_bcp and st_it_bcp[-1].spatial.last_border_outcome in admitted_outcomes
    precision_differential_cells.append(
        {
            "check": "IT_RICEVUTA_DIFFERENT_BCP",
            "z3_reentry_allowed": (qres_it_bcp == "SAT"),
            "oracle_reentry_allowed": it_bcp_allows,
            "oracle_outcome": st_it_bcp[-1].spatial.last_border_outcome,
            "agreed": ((qres_it_bcp == "SAT") == it_bcp_allows and not it_bcp_allows),
        }
    )

    # 3b. ES_AUTORIZACION_REGRESO exceeding 90-day RD 1155/2024 Art. 5 validity cap (day 95)
    qs_es_95, _ = build_base(
        lambda s, v: s.add(
            v["regime_b"] == 4,
            v["timely_renewal_filed"] == True,
            v["has_valid_passport"] == True,
            v["has_expired_card_in_hand"] == True,
            v["no_sis_alert"] == True,
            v["has_separate_uniform_visa"] == False,
            v["has_valid_etias"] == False,
            v["days_since_receipt_issued"] == 95,
            v["traveled_outside_issuing_ms"] == True,
            v["direct_issuing_ms_border"] == True,
            v["external_schengen_reentry_allowed_b"] == True,
        )
    )
    qres_es_95 = str(qs_es_95.check()).upper()
    matrix_sat_cnt += 1 if qres_es_95 == "SAT" else 0
    matrix_unsat_cnt += 1 if qres_es_95 == "UNSAT" else 0
    matrix_unk_cnt += 1 if qres_es_95 == "UNKNOWN" else 0
    ok_es_95, st_es_95, _ = oracle.replay_trace(
        _build_regime_oracle_state(regime_specs[4]),
        _build_regime_trace(True, "ES_AUTORIZACION_REGRESO", exit_day=10, enter_day=95),
    )
    es_95_allows = ok_es_95 and st_es_95[-1].spatial.last_border_outcome in admitted_outcomes
    precision_differential_cells.append(
        {
            "check": "ES_AUTORIZACION_REGRESO_DAY_95_EXPIRED",
            "z3_reentry_allowed": (qres_es_95 == "SAT"),
            "oracle_reentry_allowed": es_95_allows,
            "oracle_outcome": st_es_95[-1].spatial.last_border_outcome,
            "agreed": ((qres_es_95 == "SAT") == es_95_allows and not es_95_allows),
        }
    )

    # 3c. PL_STEMPEL preserves post-exit domestic certificate vs HU_ITJI extinguishes on exit
    for rc_code, rc_name, expected_intact in ((5, "PL_STEMPEL", True), (6, "HU_ITJI", False)):
        qs_ext, _ = build_base(
            lambda s, v, rc=rc_code, exp_i=expected_intact: s.add(
                v["regime_b"] == rc,
                v["timely_renewal_filed"] == True,
                v["traveled_outside_issuing_ms"] == True,
                v["post_exit_domestic_certificate_intact_b"] == exp_i,
            )
        )
        qres_ext = str(qs_ext.check()).upper()
        matrix_sat_cnt += 1 if qres_ext == "SAT" else 0
        matrix_unsat_cnt += 1 if qres_ext == "UNSAT" else 0
        matrix_unk_cnt += 1 if qres_ext == "UNKNOWN" else 0

        ok_ext, st_ext, _ = oracle.replay_trace(
            _build_regime_oracle_state(regime_specs[rc_code]),
            [_build_regime_trace(True, rc_name)[0]],
        )
        post_exit_state = st_ext[-1]
        prov_doc = next(d for d in post_exit_state.documents.documents if d.doc_type == DocType.RENEWAL_RECEIPT)
        ent_msa = post_exit_state.entitlements.get(CountryCode.MS_A)
        oracle_intact = (
            ok_ext
            and prov_doc.legal_status == DocLegalStatus.VALID
            and ent_msa is not None
            and StayBasis.PENDING_RENEWAL_DOMESTIC in ent_msa.stay_basis
        )
        precision_differential_cells.append(
            {
                "check": f"{rc_name}_POST_EXIT_CERTIFICATE_INTACT",
                "z3_expected_intact": expected_intact,
                "z3_query_sat": (qres_ext == "SAT"),
                "oracle_certificate_intact": oracle_intact,
                "oracle_doc_status": prov_doc.legal_status.value,
                "agreed": (qres_ext == "SAT") and (oracle_intact == expected_intact),
            }
        )

    witness["regime_matrix_14_cells"] = regime_matrix_verifications
    witness["etias_visa_alignment_cells"] = etias_visa_alignment_cells
    witness["precision_differential_cells"] = precision_differential_cells
    counts = _tally_counts(
        primary_res,
        opt_res,
        control_res_list,
        extra_sat=matrix_sat_cnt,
        extra_unsat=matrix_unsat_cnt,
        extra_unk=matrix_unk_cnt,
    )

    spec_a = regime_specs[reg_a_code]
    spec_b = regime_specs[reg_b_code]
    init_state_a = _build_regime_oracle_state(spec_a)
    init_state_b = _build_regime_oracle_state(spec_b)
    steps_a = _build_regime_trace(direct_border, spec_a["name"])
    steps_b = _build_regime_trace(direct_border, spec_b["name"])

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY",
        title="Multi-Country Provisional Renewal & Territorial Asymmetry (DE §81(4)/§81(3), FR Récépissé, IT Ricevuta, ES Regreso, PL Stempel, HU ITJI)",
        engines=[AnomalyEngine.C_CROSS_BORDER.value, AnomalyEngine.E_RIGHTS_LOSS.value],
        invoked_rule_ids=[
            "EU-SBC-01",
            "EU-SBC-03",
            "EU-SBC-04",
            "EU-CISA-01",
            "EU-ETIAS-01",
            "NAT-RENEWAL-ANNEX22",
            "NAT-DE-AUFENTHG-81",
            "NAT-FR-CESEDA-RENEWAL",
            "NAT-IT-TUI-RICEVUTA",
            "NAT-ES-RD1155-REGRESO",
            "NAT-PL-CUDZ-108",
            "NAT-HU-BTATV-20",
        ],
        action_skeleton=["Exit(MS_A)", "Enter(MS_B_hub_or_MS_A_direct)"],
        violated_property=(
            "timely_renewal_filed AND lawful_domestic_stay AND no_sis_alert AND "
            "external_schengen_reentry_allowed(RegimeA) AND NOT external_schengen_reentry_allowed(RegimeB)"
        ),
        raw_variable_domains={
            "regime_a": "{0: DE_81_4, 1: DE_81_3, 2: FR_RECEPISSE_RENEWAL, 3: IT_RICEVUTA, 4: ES_AUTORIZACION_REGRESO, 5: PL_STEMPEL, 6: HU_ITJI}",
            "regime_b": "{0: DE_81_4, 1: DE_81_3, 2: FR_RECEPISSE_RENEWAL, 3: IT_RICEVUTA, 4: ES_AUTORIZACION_REGRESO, 5: PL_STEMPEL, 6: HU_ITJI}",
            "timely_renewal_filed": "Bool",
            "has_valid_passport": "Bool",
            "has_expired_card_in_hand": "Bool",
            "no_sis_alert": "Bool",
            "is_annex_ii_visa_exempt": "Bool",
            "has_separate_uniform_visa": "Bool",
            "has_valid_etias": "Bool",
            "within_90_180_budget": "Bool",
            "direct_issuing_ms_border": "Bool",
            "same_italian_bcp_reentry": "Bool",
            "traveled_outside_issuing_ms": "Bool",
            "days_since_receipt_issued": "[0, 180]",
        },
        exact_encoded_constraints=[
            "Each regime is parameterized by statutory flags: (lawful_domestic_stay, annex22_notified, direct_national_reentry_exception, exit_extinguishes_return_right, requires_expired_card_pairing, has_prior_expired_permit, requires_same_bcp, max_validity_days)",
            "has_valid_etias_annex_ii == (has_valid_etias AND is_annex_ii_visa_exempt AND within_90_180_budget)",
            "has_separate_short_stay_basis == (has_separate_uniform_visa OR has_valid_etias_annex_ii)",
            "post_exit_domestic_certificate_intact == (lawful_domestic_stay AND Not(traveled_outside_issuing_ms AND exit_extinguishes_return_right))",
            "receipt_within_validity == (days_since_receipt_issued <= max_validity_days) (ES_AUTORIZACION_REGRESO capped at 90d per RD 1155/2024 Art. 5)",
            "pairing_ok == Implies(requires_expired_card_pairing, (has_expired_card_in_hand AND has_prior_expired_permit))",
            "same_bcp_ok == Implies(requires_same_bcp, same_italian_bcp_reentry) (IT Nota Min. Interno 400/C/2006)",
            "schengen_annex22_ok == (annex22_notified AND pairing_ok AND receipt_within_validity AND doc_valid_after_exit)",
            "direct_only_ok == (direct_issuing_ms_border AND direct_national_reentry_exception AND same_bcp_ok AND pairing_ok AND receipt_within_validity AND doc_valid_after_exit)",
            "external_schengen_reentry_allowed == (has_valid_passport AND no_sis_alert AND lawful_domestic_stay AND (has_separate_short_stay_basis OR schengen_annex22_ok OR direct_only_ok))",
            "PRIMARY 6A: timely_renewal_filed AND has_valid_passport AND has_expired_card_in_hand AND no_sis_alert AND Not(has_separate_uniform_visa) AND Not(has_valid_etias) AND same_italian_bcp_reentry AND days_since_receipt_issued == 20 AND traveled_outside_issuing_ms AND reentry_allowed_a AND Not(reentry_allowed_b)",
        ],
        pruning_symmetry_blocking_clauses=[
            "7 audited national renewal regimes grounded in LEGAL/NATIONAL/ and DG HOME Annex 22 (11/08/2026)",
            "Track-2 restriction: ActProvenance == LAWFUL_STATUTORY_ACT only",
            "Exhaustive 14-cell regime x route_topology scan + 20 ETIAS/Visa alignment cells + 4 precision cells verified 100% against SchengenOracle",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=counts["distinct_queries"],
        sat_count=counts["sat_count"],
        unsat_count=counts["unsat_count"],
        unknown_count=counts["unknown_count"],
        primary_sat=counts["primary_sat"],
        control_sat=counts["control_sat"],
        optimize_passes=counts["optimize_passes"],
        total_solver_calls=counts["total_solver_calls"],
        unexplored_space_disclosure=(
            "Bounded to 7 audited European provisional-renewal regimes (DE §81(4), DE §81(3), FR récépissé, "
            "IT ricevuta, ES autorización de regreso, PL Art. 108 stamp, HU Btátv. 20. § (5) ITJI) across 2 external "
            "border topologies (direct national entry vs third-MS Schengen hub transit); does not exhaustively "
            "encode all 30 Annex 22 states or bilateral local border traffic / enclave exceptions."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "Under SBC Art. 2(16)(b) and Art. 39 Annex 22, when an identically situated timely-renewing TCN holds a domestically lawful provisional document (e.g., IT ricevuta under TUI Art. 5(9-bis) / Nota 400/C/2006 same-BCP rule or ES autorización de regreso under RD 1155/2024 Art. 5 90-day cap), does lack of Annex 22 notification lawfully expose the traveler to hub-airport transit refusal in MS-B (and enclave containment traps in Campione d'Italia / Llívia)?",
            "Under PL Art. 108 (domestic stay preserved post-exit, no re-entry right) vs HU Btátv. 20. § (5) (exit extinguishes validity / border surrender of ITJI), how does EES exit registration interact with domestic renewal continuity if the TCN inadvertently exits Schengen or transits a juxtaposed border?",
            "Would uniform EU-wide Annex 22 notification of timely-renewal receipts (without exit-surrender rules) eliminate cross-border renewal asymmetry under CISA Art. 21 and SBC Art. 6(5)(a)?",
        ],
        initial_state=init_state_a,
        witness_steps=steps_a,
        branch_b_steps=steps_b,
        branch_b_initial_state=init_state_b,
        z3_expected_outcome={
            "regime_a_reentry_allowed": True,
            "regime_b_reentry_allowed": False,
            "all_14_matrix_cells_agreed": True,
            "all_etias_visa_cells_agreed": True,
            "all_precision_cells_agreed": True,
        },
        additional_pair_verifications=regime_matrix_verifications,
    )


def run_approved_probes_v1_1(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> List[ProbeRunResult]:
    """Execute all 6 Round-5-verified PI-authorized v1.1 probes (Probes 1–6)."""
    return [
        run_probe_1(timeout_ms),
        run_probe_2(timeout_ms),
        run_probe_3(timeout_ms),
        run_probe_4(timeout_ms),
        run_probe_5(timeout_ms),
        run_probe_6(timeout_ms),
    ]


if __name__ == "__main__":
    print(f"=== {APPROVED_DISCLAIMER} ({APPROVED_RULE_STATUS}) ===")
    for p in run_approved_probes_v1_1():
        print(f"[{p.probe_id}] primary={p.primary_query_result} witness={p.minimized_witness}")
