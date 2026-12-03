"""
Track 1 Exploratory Z3 4.15.4 SMT/BMC Probes (`z3_exploratory_probes.py`).

Implements 4 bounded SMT/BMC exploratory probes strictly under
`ActProvenance.LAWFUL_STATUTORY_ACT`:
  - Probe 1 (Engine B/D/E): Short-stay EES entry -> residence permit -> delayed
    EES Art. 35(6) erasure -> Day-91 automated EES overstayer flag contradicting
    lawful domestic stay.
  - Probe 2 (Engine B/C/D/E): MS-A residence permit + MS-B SIS Art. 24 alert ->
    judicial suspension at t_service -> delayed t_db_visible deletion ->
    MS-C external border refusal despite active suspension.
  - Probe 3 (Engine D/E/F): Passport replacement + transliteration change ->
    ETIAS invalidation + MID YELLOW link -> border lockout despite substantive
    lawful entitlement.
  - Probe 4 (Lean P5 Non-Commutativity): Symbolic search for state S and action
    pair (A, B) such that T_A(T_B(S)) != T_B(T_A(S)) under lawful transitions.

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    Every counterexample is strictly a FORMAL RESEARCH QUESTION for Agents 00/01/02.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

import z3

from core_kernel import (
    EXPLORATORY_DISCLAIMER,
    EXPLORATORY_RULE_STATUS,
    ActProvenance,
    AnomalyEngine,
    ClassificationTrack,
    EventTimestamps,
    TransitionStep,
)
from schengen_oracle import (
    HYPOTHETICAL_RULES,
    ActionType,
    AdminProcState,
    CIRIdentity,
    CountryCode,
    CountryEntitlement,
    DatabaseState,
    DocLegalStatus,
    DocType,
    DocumentRecord,
    DocumentState,
    EESFile,
    ETIASRecord,
    EntitlementState,
    EntryRight,
    IdentityState,
    LegalCategory,
    PendingSyncMessage,
    SchengenAction,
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


def run_probe_1(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 1 (Engine B/D/E): Short-stay EES entry -> in-country residence permit ->
    delayed EES Art. 35(6) erasure -> Day-91 automated EES overstayer flag.
    """
    t_start = time.perf_counter()

    def build_base(extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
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
        s.add(v["t_apply"] >= 1, v["t_apply"] <= 89)
        s.add(v["t_permit_effect"] >= 1, v["t_permit_effect"] <= 89)
        s.add(v["t_permit_decision"] >= 1, v["t_permit_decision"] <= 89)
        s.add(v["t_permit_service"] >= 1, v["t_permit_service"] <= 89)
        s.add(v["t_erase_db_entry"] >= 1, v["t_erase_db_entry"] <= 150)
        s.add(v["t_erase_db_visible"] >= 1, v["t_erase_db_visible"] <= 150)
        s.add(v["t_eval"] >= 1, v["t_eval"] <= 120)

        # Lawful statutory progression
        s.add(v["t_enter"] <= v["t_apply"])
        s.add(v["t_apply"] <= v["t_permit_decision"])
        s.add(v["t_permit_effect"] <= v["t_permit_decision"])
        s.add(v["t_permit_decision"] <= v["t_permit_service"])
        # Permit takes lawful effect within 90-day short-stay window
        s.add(v["t_permit_effect"] <= v["t_enter"] + 89)
        # Art. 35(6) erasure pipeline (monotone DB)
        s.add(v["t_erase_db_entry"] >= v["t_permit_decision"])
        s.add(v["t_erase_db_visible"] >= v["t_erase_db_entry"])
        # Evaluation after permit service
        s.add(v["t_eval"] >= v["t_permit_service"])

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
            s.add(ees_overstay_flag == True, actual_overstay == False)
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()

    # Minimization pass using Optimize
    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["t_eval"] - vars_map["t_enter"])
    opt.minimize(vars_map["t_erase_db_visible"] - vars_map["t_permit_effect"])
    opt.minimize(vars_map["t_enter"])
    opt_res = str(opt.check()).upper()
    m = opt.model()
    witness = {k: m[v].as_long() for k, v in vars_map.items() if isinstance(v, z3.ArithRef)}
    witness["inclusive_ees_days_at_eval"] = witness["t_eval"] - witness["t_enter"] + 1

    # Control queries (UNSAT checks)
    controls: List[Dict[str, Any]] = []
    c1, c1_res = _run_control_query(
        "instant_art35_6_erasure_before_eval",
        lambda: build_base(
            lambda s, v: s.add(
                v["t_erase_db_visible"] <= v["t_eval"],
                v["ees_overstay_flag"] == True,
            )
        )[0],
        "UNSAT",
        timeout_ms,
    )
    controls.append(c1)

    c2, c2_res = _run_control_query(
        "within_90_day_window_no_overstayer_flag",
        lambda: build_base(
            lambda s, v: s.add(
                (v["t_eval"] - v["t_enter"] + 1) <= 90,
                v["ees_overstay_flag"] == True,
            )
        )[0],
        "UNSAT",
        timeout_ms,
    )
    controls.append(c2)

    all_res = [primary_res, opt_res, c1_res, c2_res]
    sat_cnt = sum(1 for r in all_res if r == "SAT")
    unsat_cnt = sum(1 for r in all_res if r == "UNSAT")
    unk_cnt = sum(1 for r in all_res if r == "UNKNOWN")

    # Build initial state and TransitionStep trace from minimized Z3 witness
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
                    etias_exempt=True,  # simplified Annex II pre-ETIAS or ETIAS held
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
            invoked_rules=("HYP_SBC_ART6_ENTER",),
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
            invoked_rules=("HYP_NAT_RESIDENCE_ISSUE",),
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
            invoked_rules=("HYP_NAT_RESIDENCE_ISSUE", "HYP_EES_ART35_6_ERASURE"),
            note="Permit issued; EES Art. 35(6) erasure queued with delayed t_db_visible.",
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
            timestamps=_base_ts(tpe),
            invoked_rules=("HYP_STATUS_CHANGE",),
            note="Status shifts from TCN_SHORT_STAY to TCN_RESIDENT (EES-exempt).",
        ),
        TransitionStep(
            step_index=4,
            action=SchengenAction(ActionType.SYNCHRONIZE, country=CountryCode.MS_A),
            actor="EU_LISA_EES",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(
                t_legal_effect=tev,
                t_decision=tev,
                t_service=tev,
                t_db_entry=tev,
                t_db_visible=tev,
                t_execution=tev,
            ),
            invoked_rules=("HYP_IO_SYNC", "HYP_EES_ART12_CALC"),
            note="Day-91 automated EES calculator runs before Art. 35(6) erasure becomes visible.",
        ),
    ]

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_1_EES_ART35_6_DAY91_OVERSTAY",
        title="Short-Stay EES Entry -> In-Country Residence Permit -> Delayed Art. 35(6) Erasure -> Day-91 Overstayer Flag",
        engines=[AnomalyEngine.B_TEMPORAL.value, AnomalyEngine.D_DB_INCONSISTENCY.value, AnomalyEngine.E_RIGHTS_LOSS.value],
        invoked_rule_ids=["HYP_SBC_ART6_ENTER", "HYP_NAT_RESIDENCE_ISSUE", "HYP_EES_ART35_6_ERASURE", "HYP_STATUS_CHANGE", "HYP_EES_ART12_CALC", "HYP_IO_SYNC"],
        action_skeleton=["Enter", "Apply", "Issue", "ChangeResidenceStatus", "Synchronize"],
        violated_property="ees_reports_overstayer(S) AND NOT actual_overstayer(S)",
        raw_variable_domains={
            "t_enter": "[0, 30]",
            "t_apply": "[1, 89]",
            "t_permit_effect": "[1, 89]",
            "t_permit_decision": "[1, 89]",
            "t_permit_service": "[1, 89]",
            "t_erase_db_entry": "[1, 150]",
            "t_erase_db_visible": "[1, 150]",
            "t_eval": "[1, 120]",
        },
        exact_encoded_constraints=[
            "t_enter <= t_apply <= t_permit_decision <= t_permit_service",
            "t_permit_effect <= t_permit_decision AND t_permit_effect <= t_enter + 89",
            "t_erase_db_entry >= t_permit_decision AND t_erase_db_visible >= t_erase_db_entry",
            "t_eval >= t_permit_service",
            "ees_overstay_flag == (t_eval < t_erase_db_visible AND (t_eval - t_enter + 1) > 90)",
            "actual_overstay == (t_eval < t_permit_effect AND (t_eval - t_enter + 1) > 90)",
            "TARGET: ees_overstay_flag == True AND actual_overstay == False",
        ],
        pruning_symmetry_blocking_clauses=[
            "Single-jurisdiction symmetry reduction to MS_A",
            "Track-1 restriction: ActProvenance == LAWFUL_STATUTORY_ACT only",
            "Optimization minimizes (t_eval - t_enter) and (t_erase_db_visible - t_permit_effect)",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=4,
        sat_count=sat_cnt,
        unsat_count=unsat_cnt,
        unknown_count=unk_cnt,
        unexplored_space_disclosure=(
            "Bounded to single short-stay entry, integer day ticks in [0, 150], and 1 Member State (MS_A). "
            "Does not explore multi-entry 90/180 rolling windows, RENEWAL_RECEIPT vs SBC Art. 39 notification splits, or all 29 MS."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "Does EES Reg Art. 35(6) impose a strict statutory deadline (e.g. immediate / 24h) on erasing the EES individual file upon residence permit grant, or can lawful administrative/technical batching span across Day 90?",
            "When an automated EES Art. 12 overstayer flag is generated solely because Art. 35(6) erasure lagged past Day 90 while lawful domestic residence was already in effect, what legal remedies or carrier/border safeguards prevent wrongful Art. 14 refusal or SIS return-alert escalation?",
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
    MS-C external border refusal despite active suspension.
    """
    t_start = time.perf_counter()

    def build_base(extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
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
        v["judicial_suspension_active"] = judicial_suspension_active
        v["ms_c_sees_active_sis"] = ms_c_sees_active_sis

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            s.add(judicial_suspension_active == True, ms_c_sees_active_sis == True)
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()

    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["t_approach_ms_c"])
    opt.minimize(vars_map["t_withdraw_db_visible"] - vars_map["t_suspend_service"])
    opt_res = str(opt.check()).upper()
    m = opt.model()
    witness = {k: m[v].as_long() for k, v in vars_map.items() if isinstance(v, z3.ArithRef)}

    controls: List[Dict[str, Any]] = []
    c1, c1_res = _run_control_query(
        "zero_sync_lag_withdraw_visible_before_approach",
        lambda: build_base(
            lambda s, v: s.add(
                v["t_withdraw_db_visible"] <= v["t_approach_ms_c"],
                v["ms_c_sees_active_sis"] == True,
            )
        )[0],
        "UNSAT",
        timeout_ms,
    )
    controls.append(c1)

    c2, c2_res = _run_control_query(
        "approach_before_service_no_active_suspension",
        lambda: build_base(
            lambda s, v: s.add(
                v["t_approach_ms_c"] < v["t_suspend_service"],
                v["judicial_suspension_active"] == True,
            )
        )[0],
        "UNSAT",
        timeout_ms,
    )
    controls.append(c2)

    all_res = [primary_res, opt_res, c1_res, c2_res]
    sat_cnt = sum(1 for r in all_res if r == "SAT")
    unsat_cnt = sum(1 for r in all_res if r == "UNSAT")
    unk_cnt = sum(1 for r in all_res if r == "UNKNOWN")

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
            action=SchengenAction(ActionType.ALERT, country=CountryCode.MS_B, target_id="SIS_24_1"),
            actor="N_SIS_MS_B",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(tae, tae, tae, tae, tav, tav),
            invoked_rules=("HYP_SIS_ART24_ALERT",),
            note="MS-B enters SIS Art. 24 refusal alert; triggers SIRENE consultation with MS-A.",
        ),
        TransitionStep(
            step_index=1,
            action=SchengenAction(ActionType.APPEAL, country=CountryCode.MS_B, target_id="DEC_SIS_24_1"),
            actor="TRAVELER",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tap),
            invoked_rules=("HYP_PROC_APPEAL_SUSPEND",),
            note="Traveler appeals MS-B decision underlying SIS Art. 24 alert.",
        ),
        TransitionStep(
            step_index=2,
            action=SchengenAction(ActionType.SUSPEND, country=CountryCode.MS_B, target_id="DEC_SIS_24_1"),
            actor="COURT_MS_B",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(tss, tsd, tss, tsd, tss, tss),
            invoked_rules=("HYP_PROC_APPEAL_SUSPEND",),
            note="Court grants judicial suspension effective upon service at t_service.",
        ),
        TransitionStep(
            step_index=3,
            action=SchengenAction(ActionType.WITHDRAW_ALERT, country=CountryCode.MS_B, target_id="SIS_24_1"),
            actor="N_SIS_MS_B",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=EventTimestamps(tss, tsd, tss, twde, twdv, twde),
            invoked_rules=("HYP_SIS_ART40_WITHDRAW",),
            note="MS-B initiates Art. 40 withdrawal; central SIS visibility lags until t_withdraw_db_visible.",
        ),
        TransitionStep(
            step_index=4,
            action=SchengenAction(ActionType.SYNCHRONIZE, country=CountryCode.MS_C),
            actor="EU_LISA_SIS",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tamc),
            invoked_rules=("HYP_IO_SYNC",),
            note="Sync tick at approach time before SIS withdrawal becomes centrally visible.",
        ),
        TransitionStep(
            step_index=5,
            action=SchengenAction(ActionType.ENTER, country=CountryCode.MS_C),
            actor="BORDER_MS_C",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tamc),
            invoked_rules=("HYP_SBC_ART6_ENTER",),
            note="MS-C external border check sees stale active SIS alert and refuses entry.",
        ),
    ]

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL",
        title="MS-A Residence Permit + MS-B SIS Art. 24 Alert -> Judicial Suspension at t_service -> Delayed t_db_visible Deletion -> MS-C Refusal",
        engines=[AnomalyEngine.B_TEMPORAL.value, AnomalyEngine.C_CROSS_BORDER.value, AnomalyEngine.D_DB_INCONSISTENCY.value, AnomalyEngine.E_RIGHTS_LOSS.value],
        invoked_rule_ids=["HYP_SIS_ART24_ALERT", "HYP_PROC_APPEAL_SUSPEND", "HYP_SIS_ART40_WITHDRAW", "HYP_IO_SYNC", "HYP_SBC_ART6_ENTER"],
        action_skeleton=["Alert", "Appeal", "Suspend", "WithdrawAlert", "Synchronize", "Enter"],
        violated_property="judicial_suspension_active(S) AND valid_MS_A_permit(S) AND border_refusal_at_MS_C(S)",
        raw_variable_domains={
            "t_alert_effect": "[1, 20]",
            "t_alert_visible": "[1, 20]",
            "t_appeal": "[2, 30]",
            "t_suspend_decision": "[3, 40]",
            "t_suspend_service": "[3, 40]",
            "t_withdraw_db_entry": "[3, 60]",
            "t_withdraw_db_visible": "[3, 60]",
            "t_approach_ms_c": "[1, 50]",
        },
        exact_encoded_constraints=[
            "t_alert_effect <= t_alert_visible < t_appeal <= t_suspend_decision <= t_suspend_service",
            "t_withdraw_db_entry >= t_suspend_decision AND t_withdraw_db_visible >= t_withdraw_db_entry",
            "t_approach_ms_c >= t_withdraw_db_entry",
            "judicial_suspension_active == (t_approach_ms_c >= t_suspend_service)",
            "ms_c_sees_active_sis == (t_approach_ms_c >= t_alert_visible AND t_approach_ms_c < t_withdraw_db_visible)",
            "TARGET: judicial_suspension_active AND ms_c_sees_active_sis",
        ],
        pruning_symmetry_blocking_clauses=[
            "3-state symmetry reduction (MS_A=permit, MS_B=alert, MS_C=border)",
            "Track-1 restriction: ActProvenance == LAWFUL_STATUTORY_ACT only",
            "Optimization minimizes t_approach_ms_c and sync lag window",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=4,
        sat_count=sat_cnt,
        unsat_count=unsat_cnt,
        unknown_count=unk_cnt,
        unexplored_space_disclosure=(
            "Bounded to 3 Member States (MS_A, MS_B, MS_C) and 1 SIS Art. 24 alert cycle. "
            "Does not explore Art. 25/27-30 SIRENE deadline expiry outcomes or Art. 6(5)(a) transit-to-permit-state overrides."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "Under Reg 2018/1861 Art. 40 and SBC Art. 6(5)(a), if a traveler holds a valid MS-A residence permit and presents a served judicial suspension order from MS-B while central SIS still shows the Art. 24 alert due to sync lag, must MS-C refuse entry, admit for transit to MS-A under Art. 6(5)(a), or contact SIRENE MS-B before refusing?",
            "Under Reg 2018/1861 Art. 27, can MS-B even maintain an active SIS Art. 24 alert in central SIS while a SIRENE consultation with permit-issuing MS-A is still PENDING, or must entry of the alert await consultation?",
            "Does judicial suspension at t_service retroactively or immediately disable the legal basis for border refusal at MS-C even prior to t_db_visible?",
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
    ETIAS invalidation + MID YELLOW link -> border lockout despite substantive lawful entitlement.
    """
    t_start = time.perf_counter()

    def build_base(extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "t_change_pp": z3.Int("t_change_pp"),
            "t_sync": z3.Int("t_sync"),
            "t_border": z3.Int("t_border"),
            "bio_changed": z3.Bool("bio_changed"),
            "new_etias_issued": z3.Bool("new_etias_issued"),
            "mid_verified": z3.Bool("mid_verified"),
            "substantive_entitlement": z3.Bool("substantive_entitlement"),
        }
        s.add(v["t_change_pp"] >= 1, v["t_change_pp"] <= 20)
        s.add(v["t_sync"] >= 2, v["t_sync"] <= 30)
        s.add(v["t_border"] >= 3, v["t_border"] <= 40)
        s.add(v["t_change_pp"] <= v["t_sync"], v["t_sync"] <= v["t_border"])
        s.add(v["substantive_entitlement"] == True)

        etias_invalidated = z3.Not(v["new_etias_issued"])
        mid_yellow_unverified = z3.And(v["bio_changed"], z3.Not(v["mid_verified"]))
        border_lockout = z3.Or(etias_invalidated, mid_yellow_unverified)
        v["etias_invalidated"] = etias_invalidated
        v["mid_yellow_unverified"] = mid_yellow_unverified
        v["border_lockout"] = border_lockout

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            s.add(
                v["substantive_entitlement"] == True,
                etias_invalidated == True,
                mid_yellow_unverified == True,
                border_lockout == True,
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
    opt_res = str(opt.check()).upper()
    m = opt.model()
    witness = {
        "t_change_pp": m[vars_map["t_change_pp"]].as_long(),
        "t_sync": m[vars_map["t_sync"]].as_long(),
        "t_border": m[vars_map["t_border"]].as_long(),
        "bio_changed": z3.is_true(m[vars_map["bio_changed"]]),
        "new_etias_issued": z3.is_true(m[vars_map["new_etias_issued"]]),
        "mid_verified": z3.is_true(m[vars_map["mid_verified"]]),
        "substantive_entitlement": z3.is_true(m[vars_map["substantive_entitlement"]]),
    }

    controls: List[Dict[str, Any]] = []
    c1, c1_res = _run_control_query(
        "no_bio_change_cannot_trigger_mid_yellow",
        lambda: build_base(
            lambda s, v: s.add(v["bio_changed"] == False, v["mid_yellow_unverified"] == True)
        )[0],
        "UNSAT",
        timeout_ms,
    )
    controls.append(c1)

    c2, c2_res = _run_control_query(
        "new_etias_and_no_bio_change_no_lockout",
        lambda: build_base(
            lambda s, v: s.add(
                v["new_etias_issued"] == True,
                v["bio_changed"] == False,
                v["border_lockout"] == True,
            )
        )[0],
        "UNSAT",
        timeout_ms,
    )
    controls.append(c2)

    all_res = [primary_res, opt_res, c1_res, c2_res]
    sat_cnt = sum(1 for r in all_res if r == "SAT")
    unsat_cnt = sum(1 for r in all_res if r == "UNSAT")
    unk_cnt = sum(1 for r in all_res if r == "UNKNOWN")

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
            invoked_rules=("HYP_ETIAS_PASSPORT_BIND",),
            note="Lawful passport renewal with transliteration change BIO_V1 -> BIO_V2 invalidates PP_OLD-bound ETIAS.",
        ),
        TransitionStep(
            step_index=1,
            action=SchengenAction(ActionType.SYNCHRONIZE, country=CountryCode.MS_A),
            actor="EU_LISA_MID",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tsy),
            invoked_rules=("HYP_IO_SYNC", "HYP_MID_BIO_MATCH"),
            note="CIR/MID matching detects BIO_V2 vs CIR BIO_V1 divergence and emits YELLOW link.",
        ),
        TransitionStep(
            step_index=2,
            action=SchengenAction(ActionType.ENTER, country=CountryCode.MS_A),
            actor="BORDER_MS_A",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(tbd),
            invoked_rules=("HYP_SBC_ART6_ENTER",),
            note="Automated border gate blocks traveler due to invalidated ETIAS + unverified YELLOW MID link.",
        ),
    ]

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT",
        title="Passport Replacement + Transliteration Change -> ETIAS Invalidation + MID YELLOW Link -> Border Lockout Despite Lawful Entitlement",
        engines=[AnomalyEngine.D_DB_INCONSISTENCY.value, AnomalyEngine.E_RIGHTS_LOSS.value, AnomalyEngine.F_CIRCUMVENTION.value],
        invoked_rule_ids=["HYP_ETIAS_PASSPORT_BIND", "HYP_MID_BIO_MATCH", "HYP_IO_SYNC", "HYP_SBC_ART6_ENTER"],
        action_skeleton=["ChangePassport", "Synchronize", "Enter"],
        violated_property="substantive_entitlement(S) AND border_lockout(S)",
        raw_variable_domains={
            "t_change_pp": "[1, 20]",
            "t_sync": "[2, 30]",
            "t_border": "[3, 40]",
            "bio_changed": "Bool",
            "new_etias_issued": "Bool",
            "mid_verified": "Bool",
            "substantive_entitlement": "Bool",
        },
        exact_encoded_constraints=[
            "t_change_pp <= t_sync <= t_border AND substantive_entitlement == True",
            "etias_invalidated == Not(new_etias_issued)",
            "mid_yellow_unverified == (bio_changed AND Not(mid_verified))",
            "border_lockout == (etias_invalidated OR mid_yellow_unverified)",
            "TARGET: substantive_entitlement AND etias_invalidated AND mid_yellow_unverified AND border_lockout",
        ],
        pruning_symmetry_blocking_clauses=[
            "Binary transliteration profile abstraction (BIO_V1 vs BIO_V2)",
            "Track-1 restriction: ActProvenance == LAWFUL_STATUTORY_ACT only",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=4,
        sat_count=sat_cnt,
        unsat_count=unsat_cnt,
        unknown_count=unk_cnt,
        unexplored_space_disclosure=(
            "Bounded to 2 biographical profiles (BIO_V1, BIO_V2) and Annex II short-stay ETIAS context. "
            "Does not model multi-visa-in-old-passport C-visa travel or carrier-API vs first-line border distinction."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "Under Reg 2018/1240 (ETIAS) Art. 36, does passport replacement with a transliteration change require an entirely new ETIAS application, and can an automated MID YELLOW link under Reg 2019/817 Arts. 28-32 stall even a newly applied ETIAS or residence-permit holder at carrier boarding / border entry?",
            "Under Reg 2019/817 Art. 32, which authority bears statutory competence to manually verify and resolve a MID YELLOW link created by lawful passport transliteration change before physical arrival at the external border?",
            "Does an unverified MID YELLOW link alone constitute a lawful ground for entry refusal under SBC Art. 14, or only referral to second-line verification?",
        ],
        initial_state=init_state,
        witness_steps=steps,
        z3_expected_outcome={
            "last_border_outcome": "LOCKED_ETIAS_AND_MID_YELLOW",
            "substantive_entry_right": "PERMITTED",
            "has_unverified_yellow_mid": True,
        },
    )


def run_probe_4(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 4 (Lean P5 Non-Commutativity Probe):
    Symbolic Z3 search over candidate action pairs (op_a, op_b) from
    {0: REVOKE(RES_1), 1: SYNCHRONIZE, 2: CHANGE_RESIDENCE_STATUS, 3: DELETE(EES)}
    and initial state flags to find S, A, B where both T_A(T_B(S)) and T_B(T_A(S))
    succeed lawfully yet T_A(T_B(S)) != T_B(T_A(S)).
    """
    t_start = time.perf_counter()

    # Action codes: 0=REVOKE, 1=SYNCHRONIZE, 2=CHANGE_RES_STATUS, 3=DELETE_EES
    # VIS status codes: 0=VALID, 1=REVOKED
    def encode_p5(extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "op_a": z3.Int("op_a"),
            "op_b": z3.Int("op_b"),
            "init_res_valid": z3.Bool("init_res_valid"),
            "init_ees_present": z3.Bool("init_ees_present"),
            "init_ees_exempt": z3.Bool("init_ees_exempt"),
            "init_sync_vis_valid_pending": z3.Bool("init_sync_vis_valid_pending"),
            "init_vis_status": z3.Int("init_vis_status"),
        }
        s.add(v["op_a"] >= 0, v["op_a"] <= 3)
        s.add(v["op_b"] >= 0, v["op_b"] <= 3)
        s.add(v["op_a"] < v["op_b"])  # symmetry breaking on unordered pairs
        s.add(v["init_vis_status"] >= 0, v["init_vis_status"] <= 1)

        def step_sym(
            op: z3.ArithRef,
            res_v: z3.BoolRef,
            ees_p: z3.BoolRef,
            ees_ex: z3.BoolRef,
            ees_er: z3.BoolRef,
            vis_st: z3.ArithRef,
            q_valid: z3.BoolRef,
            q_rev: z3.BoolRef,
        ) -> Tuple[z3.BoolRef, z3.BoolRef, z3.BoolRef, z3.BoolRef, z3.BoolRef, z3.ArithRef, z3.BoolRef, z3.BoolRef]:
            ok = z3.If(
                op == 0, res_v,
                z3.If(op == 1, z3.BoolVal(True),
                z3.If(op == 2, z3.BoolVal(True),
                z3.And(ees_ex, ees_p, z3.Not(ees_er))))
            )
            n_res = z3.If(op == 0, z3.BoolVal(False), res_v)
            n_ees_p = ees_p
            n_ees_ex = z3.If(op == 0, z3.BoolVal(False), z3.If(op == 2, z3.BoolVal(True), ees_ex))
            n_ees_er = z3.If(op == 3, z3.BoolVal(True), ees_er)
            # On Synchronize (op==1), pending VIS_VALID and/or VIS_REVOCATION flush in queue order:
            # if q_rev is queued after q_valid, final vis becomes 1; else if q_valid, becomes 0.
            n_vis = z3.If(
                op == 1,
                z3.If(q_rev, z3.IntVal(1), z3.If(q_valid, z3.IntVal(0), vis_st)),
                vis_st,
            )
            n_q_valid = z3.If(op == 1, z3.BoolVal(False), q_valid)
            n_q_rev = z3.If(op == 1, z3.BoolVal(False), z3.If(op == 0, z3.BoolVal(True), q_rev))
            return ok, n_res, n_ees_p, n_ees_ex, n_ees_er, n_vis, n_q_valid, n_q_rev

        init_er = z3.BoolVal(False)
        init_q_rev = z3.BoolVal(False)

        # Path AB: op_a then op_b
        ok1_ab, r1, ep1, ex1, er1, v1, qv1, qr1 = step_sym(
            v["op_a"], v["init_res_valid"], v["init_ees_present"], v["init_ees_exempt"], init_er, v["init_vis_status"], v["init_sync_vis_valid_pending"], init_q_rev
        )
        ok2_ab, r_ab, ep_ab, ex_ab, er_ab, vis_ab, qv_ab, qr_ab = step_sym(
            v["op_b"], r1, ep1, ex1, er1, v1, qv1, qr1
        )
        both_ok_ab = z3.And(ok1_ab, ok2_ab)

        # Path BA: op_b then op_a
        ok1_ba, r2, ep2, ex2, er2, v2, qv2, qr2 = step_sym(
            v["op_b"], v["init_res_valid"], v["init_ees_present"], v["init_ees_exempt"], init_er, v["init_vis_status"], v["init_sync_vis_valid_pending"], init_q_rev
        )
        ok2_ba, r_ba, ep_ba, ex_ba, er_ba, vis_ba, qv_ba, qr_ba = step_sym(
            v["op_a"], r2, ep2, ex2, er2, v2, qv2, qr2
        )
        both_ok_ba = z3.And(ok1_ba, ok2_ba)

        state_diverges = z3.Or(
            r_ab != r_ba,
            ex_ab != ex_ba,
            er_ab != er_ba,
            vis_ab != vis_ba,
            qv_ab != qv_ba,
            qr_ab != qr_ba,
        )
        v["both_ok_ab"] = both_ok_ab
        v["both_ok_ba"] = both_ok_ba
        v["state_diverges"] = state_diverges

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            s.add(both_ok_ab == True, both_ok_ba == True, state_diverges == True)
        return s, v

    solver, vars_map = encode_p5()
    primary_res = str(solver.check()).upper()

    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["op_a"])
    opt.minimize(vars_map["op_b"])
    opt_res = str(opt.check()).upper()
    m = opt.model()

    op_names = {0: "Revoke", 1: "Synchronize", 2: "ChangeResidenceStatus", 3: "Delete"}
    op_a_val = m[vars_map["op_a"]].as_long()
    op_b_val = m[vars_map["op_b"]].as_long()
    witness = {
        "op_a_code": op_a_val,
        "op_a_name": op_names[op_a_val],
        "op_b_code": op_b_val,
        "op_b_name": op_names[op_b_val],
        "init_res_valid": z3.is_true(m[vars_map["init_res_valid"]]),
        "init_ees_present": z3.is_true(m[vars_map["init_ees_present"]]),
        "init_ees_exempt": z3.is_true(m[vars_map["init_ees_exempt"]]),
        "init_sync_vis_valid_pending": z3.is_true(m[vars_map["init_sync_vis_valid_pending"]]),
        "init_vis_status": "VALID" if m[vars_map["init_vis_status"]].as_long() == 0 else "REVOKED_EX_NUNC",
    }

    controls: List[Dict[str, Any]] = []
    c1, c1_res = _run_control_query(
        "revoke_vs_sync_with_empty_queue_and_vis_already_valid_still_diverges_on_pending_queue",
        lambda: encode_p5(
            lambda s, v: s.add(
                v["op_a"] == 2,  # ChangeResidenceStatus
                v["op_b"] == 3,  # Delete(EES)
                v["init_ees_exempt"] == False,
                v["both_ok_ab"] == True,
                v["both_ok_ba"] == True,
            )
        )[0],
        "UNSAT",  # Delete(EES) before ChangeResidenceStatus fails precondition!
        timeout_ms,
    )
    controls.append(c1)

    c2, c2_res = _run_control_query(
        "sync_and_change_residence_status_commute_when_queue_empty",
        lambda: encode_p5(
            lambda s, v: s.add(
                v["op_a"] == 1,
                v["op_b"] == 2,
                v["init_sync_vis_valid_pending"] == False,
                v["state_diverges"] == True,
            )
        )[0],
        "UNSAT",
        timeout_ms,
    )
    controls.append(c2)

    all_res = [primary_res, opt_res, c1_res, c2_res]
    sat_cnt = sum(1 for r in all_res if r == "SAT")
    unsat_cnt = sum(1 for r in all_res if r == "UNSAT")
    unk_cnt = sum(1 for r in all_res if r == "UNKNOWN")

    # Build initial state S for oracle differential check of T_A(T_B(S)) != T_B(T_A(S))
    pending_msgs = ()
    if witness["init_sync_vis_valid_pending"]:
        pending_msgs = (
            PendingSyncMessage(
                msg_id="SYNC_ISSUE_RES_1",
                source_sys="IMMIGRATION",
                target_sys="VIS",
                payload_kind="VIS_STATUS",
                target_id="RES_1",
                new_status=DocLegalStatus.VALID.value,
                visible_at=10,
            ),
        )

    init_state = SchengenState(
        identity=IdentityState(
            person_id="PERSON_P4",
            nationalities=("TCN",),
            biographical_variants=("BIO_V1",),
            active_bio_profile="BIO_V1",
            identity_categories=(LegalCategory.TCN_RESIDENT,),
        ),
        documents=DocumentState(
            documents=(
                DocumentRecord(
                    doc_id="RES_1",
                    doc_type=DocType.RESIDENCE_PERMIT_1030,
                    issuing_state=CountryCode.MS_A,
                    linked_passport_id=None,
                    territorial_scope=(CountryCode.MS_A,),
                    valid_from=0,
                    valid_until=365,
                    sbc_art39_notified=True,
                    legal_status=DocLegalStatus.VALID if witness["init_res_valid"] else DocLegalStatus.REVOKED_EX_NUNC,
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
                    ees_exempt=witness["init_ees_exempt"],
                    etias_exempt=True,
                ),
            )
        ),
        spatial=SpatialState(),
        admin_proc=AdminProcState(),
        databases=DatabaseState(
            ees_file=EESFile(present=witness["init_ees_present"], erased=False, entry_day=0 if witness["init_ees_present"] else None),
            vis_records=(
                VISRecord(
                    doc_id="RES_1",
                    doc_type=DocType.RESIDENCE_PERMIT_1030,
                    issuing_state=CountryCode.MS_A,
                    status=DocLegalStatus.VALID if witness["init_vis_status"] == "VALID" else DocLegalStatus.REVOKED_EX_NUNC,
                    visible_at=0,
                ),
            ),
            sync_queue=pending_msgs,
        ),
        clock=10,
    )

    def make_step(op_code: int, idx: int) -> TransitionStep[SchengenAction]:
        if op_code == 0:
            return TransitionStep(
                step_index=idx,
                action=SchengenAction(ActionType.REVOKE, country=CountryCode.MS_A, doc_id="RES_1"),
                actor="IMMIGRATION_MS_A",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(10),
                invoked_rules=("HYP_DOC_REVOKE",),
                note="Revokes RES_1 and enqueues VIS revocation visible at t=10.",
            )
        if op_code == 1:
            return TransitionStep(
                step_index=idx,
                action=SchengenAction(ActionType.SYNCHRONIZE, country=CountryCode.MS_A),
                actor="EU_LISA_VIS",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(10),
                invoked_rules=("HYP_IO_SYNC",),
                note="Flushes pending sync_queue messages with visible_at <= 10.",
            )
        if op_code == 2:
            return TransitionStep(
                step_index=idx,
                action=SchengenAction(ActionType.CHANGE_RESIDENCE_STATUS, country=CountryCode.MS_A, new_category=LegalCategory.TCN_RESIDENT),
                actor="STATUTORY_STATUS",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(10),
                invoked_rules=("HYP_STATUS_CHANGE",),
                note="Sets TCN_RESIDENT and ees_exempt=True.",
            )
        return TransitionStep(
            step_index=idx,
            action=SchengenAction(ActionType.DELETE, country=CountryCode.MS_A, target_id="EES"),
            actor="EES_AUTHORITY",
            provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
            timestamps=_base_ts(10),
            invoked_rules=("HYP_EES_ART35_6_ERASURE",),
            note="Erases EES file.",
        )

    steps_ab = [make_step(op_a_val, 0), make_step(op_b_val, 1)]
    steps_ba = [make_step(op_b_val, 0), make_step(op_a_val, 1)]

    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)
    return ProbeRunResult(
        probe_id="PROBE_4_LEAN_P5_NON_COMMUTATIVITY",
        title="Lean P5 Non-Commutativity: T_A(T_B(S)) != T_B(T_A(S)) Under Lawful Transitions",
        engines=[AnomalyEngine.P5_NON_COMMUTATIVITY.value, AnomalyEngine.B_TEMPORAL.value, AnomalyEngine.D_DB_INCONSISTENCY.value],
        invoked_rule_ids=["HYP_DOC_REVOKE", "HYP_IO_SYNC"],
        action_skeleton=[f"({op_names[op_a_val]}, {op_names[op_b_val]}) vs ({op_names[op_b_val]}, {op_names[op_a_val]})"],
        violated_property="T_A(T_B(S)) == T_B(T_A(S)) (P5 commutativity fails)",
        raw_variable_domains={
            "op_a": "{0: Revoke, 1: Synchronize, 2: ChangeResidenceStatus, 3: Delete}",
            "op_b": "{0: Revoke, 1: Synchronize, 2: ChangeResidenceStatus, 3: Delete}",
            "init_res_valid": "Bool",
            "init_ees_present": "Bool",
            "init_ees_exempt": "Bool",
            "init_sync_vis_valid_pending": "Bool",
            "init_vis_status": "{0: VALID, 1: REVOKED_EX_NUNC}",
        },
        exact_encoded_constraints=[
            "op_a < op_b (unordered pair symmetry breaking)",
            "both_ok_ab == True AND both_ok_ba == True (both permutations lawfully admissible)",
            "state_diverges == (S_AB != S_BA across res_valid, ees_exempt, ees_erased, vis_status, sync_queue)",
        ],
        pruning_symmetry_blocking_clauses=[
            "op_a < op_b removes duplicate swapped action pairs",
            "4-action candidate set at fixed clock=10",
            "Optimization minimizes (op_a, op_b)",
        ],
        timeout_cap_ms=timeout_ms,
        searched_combinations=4,
        sat_count=sat_cnt,
        unsat_count=unsat_cnt,
        unknown_count=unk_cnt,
        unexplored_space_disclosure=(
            "Bounded to 2-step permutations over 4 core actions at fixed clock=10. "
            "Does not exhaustively check all 14x14 action pairs or multi-step POR independence diamonds."
        ),
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "When an administrative revocation (Revoke) and an eu-LISA central synchronization batch (Synchronize) occur at the same legal instant, does EU law (VIS/SIS/EES Regulations) specify deterministic ordering or idempotent timestamp precedence to prevent stale VALID status persisting in VIS?",
            "In Lean 4 P5 partial-order reduction (POR), which pairs of legal transitions can be proved genuinely independent (commuting) vs. requiring explicit serialization barriers?",
        ],
        initial_state=init_state,
        witness_steps=steps_ab,
        branch_b_steps=steps_ba,
        z3_expected_outcome={"non_commutative_both_ok": True, "states_equal": False},
    )


def run_all_probes(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> List[ProbeRunResult]:
    return [
        run_probe_1(timeout_ms),
        run_probe_2(timeout_ms),
        run_probe_3(timeout_ms),
        run_probe_4(timeout_ms),
    ]


if __name__ == "__main__":
    print(f"=== {EXPLORATORY_DISCLAIMER} ({EXPLORATORY_RULE_STATUS}) ===")
    for p in run_all_probes():
        print(f"[{p.probe_id}] primary={p.primary_query_result} witness={p.minimized_witness}")
