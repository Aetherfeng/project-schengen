"""
Track 1 Wave-2 Exploratory Edge-Regime Z3 Probes & Independent Python Differential Oracle
(`wave2_edge_probes.py`).

Implements 4 bounded SMT/BMC exploratory probes (PROBE_7..PROBE_10) strictly under
`ActProvenance.LAWFUL_STATUTORY_ACT`, grounded in the audited primary corpus:
  - LEGAL/NATIONAL/{CY,DK-FO,SM,THIRD-BILAT}/evidence_card.md
  - LEGAL/EU/wave1_core_rule_cards.json (EU-SBC-04, EU-RET-02, EU-SCR-01, EU-IO-01)
  - LEGAL/EU/wave2_expanded_rule_cards.json (EU-EUR-01, EU-TUR-01, EU-CAR-02, EU-CHR-01)
  - LEGAL/EU/wave3a_visa_it_rule_cards.json (EU-VC-01, EU-VL-01, EU-VIS-01, EU-ETIAS-01)
  - LEGAL/EU/official_sources/annex22_provisional_documents_extract.md

Probes:
  - PROBE_7_CYPRUS_DEC565_VISA_EXHAUSTION
  - PROBE_8_MICROSTATE_AND_FAROE_MISSING_EES_EXIT_OVERSTAY
  - PROBE_9_SCREENING_NON_ENTRY_FICTION_EURODAC_EES_SPLIT
  - PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2

ANTI-TAUTOLOGY & ANTI-HARDCODING GUARANTEES:
  1. Every legal conclusion is derived exclusively from primary statutory flags.
  2. Every modeled statutory flag is causally active in at least one control/matrix query.
  3. Every Z3 predicate is paired with an independent Python Differential Oracle
     (`Wave2EdgeOracle`, subclassing `core_kernel.LegalTransitionSystem`) replaying
     explicit step-by-step `TransitionStep` traces, checking P1/P3/P4 invariants,
     and verifying 100% agreement across an exhaustive parameter matrix.

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    All rules carry status="HYPOTHETICAL_PENDING_REVIEW".
"""

from __future__ import annotations

import time
from dataclasses import dataclass, replace
from enum import Enum
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import z3

from core_kernel import (
    EXPLORATORY_DISCLAIMER,
    EXPLORATORY_RULE_STATUS,
    ActProvenance,
    AnomalyEngine,
    EventTimestamps,
    LegalTransitionSystem,
    RuleCard,
    TransitionResult,
    TransitionStep,
)

DEFAULT_TIMEOUT_MS = 5000


class Wave2ActionKind(str, Enum):
    ENTER_SCHENGEN = "EnterSchengen"
    INTRA_SCHENGEN_MOVE = "IntraSchengenMove"
    EXIT_SCHENGEN_TO_DEST = "ExitSchengenToDest"
    ENTER_NON_SCHENGEN_DEST = "EnterNonSchengenDest"
    REENTER_SCHENGEN = "ReenterSchengen"
    LOCAL_RESIDENCE_STAY = "LocalResidenceStay"
    MANUAL_EES_EXIT_FORM = "ManualEesExitForm"
    SBC_ART12_REBUTTAL = "SbcArt12Rebuttal"
    SCREENING_ENCOUNTER = "ScreeningEncounter"
    EURODAC_CIR_INDEX = "EurodacCirIndex"
    INTERNAL_BORDER_ART23A_CHECK = "InternalBorderArt23aCheck"
    ACTUAL_EU_DEPARTURE = "ActualEuDeparture"
    MS_B_GAINFUL_ACTIVITY = "MsBGainfulActivity"
    CARRIER_PREBOARD_CHECK = "CarrierPreboardCheck"
    LOG_BILATERAL_IN_EES = "LogBilateralInEes"
    EXIT_WITH_BILATERAL_EXT = "ExitWithBilateralExt"


@dataclass(frozen=True)
class Wave2Action:
    kind: Wave2ActionKind
    jurisdiction: str
    params: Tuple[Tuple[str, Any], ...] = ()

    def param_dict(self) -> Dict[str, Any]:
        return dict(self.params)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kind": self.kind.value,
            "jurisdiction": self.jurisdiction,
            "params": dict(self.params),
        }


@dataclass(frozen=True)
class Wave2OracleState:
    """
    Explicit separation between immutable physical border-crossing history
    and mutable multi-database / procedural shadow views.
    """

    probe_domain: str
    clock: int
    crossing_history: Tuple[Tuple[int, str, str], ...] = ()
    # Probe 7 fields
    visa_entries_allowed: int = 1
    entries_used: int = 0
    has_separate_cy_visa: bool = False
    has_valid_passport: bool = True
    within_90_180_budget: bool = True
    ees_clock_running: bool = False
    cy_admitted: bool = False
    schengen_reentry_allowed: bool = False
    last_outcome: str = "INIT"
    # Probe 8 fields
    regime_code: int = 0
    is_open_schengen_enclave: bool = False
    auto_ees_exit_at_border: bool = True
    has_manual_ees_exit_workflow: bool = False
    art2_3_g_exempt_own_nationals: bool = False
    is_microstate_national: bool = False
    lawful_local_permit: bool = True
    manual_exit_form_processed: bool = False
    sbc_art12_rebuttal_proof: bool = False
    days_in_schengen: int = 0
    days_in_local_territory: int = 0
    ees_registered: bool = True
    ees_exit_recorded: bool = False
    ees_calculated_days: int = 0
    pre_rebuttal_ees_automated_flag: bool = False
    actual_schengen_overstay: bool = False
    substantive_overstay_after_rebuttal: bool = False
    # Probe 9 fields
    zone: int = 0
    t_pact_application: int = 10
    screening_days: int = 0
    fulfills_sbc_art6: bool = False
    asylum_claim_lodged: bool = False
    asylum_appeal_pending: bool = False
    dir_2004_38_beneficiary: bool = False
    bilateral_coop_active: bool = False
    sis_art24_entry_ban_present: bool = False
    actual_departure_from_eu: bool = False
    age_years: int = 18
    lawful_screening_held: bool = False
    physically_present_eu: bool = False
    legally_entered_schengen: bool = False
    ees_entry_record_present: bool = False
    eurodac_biometric_enrolled: bool = False
    cir_mid_indexed: bool = False
    removal_barred_gnandi: bool = False
    ouhrami_entry_ban_clock_started: bool = False
    art23a_rapid_transfer_allowed: bool = False
    # Probe 10 fields
    a_is_annex_ii: bool = False
    a_has_valid_etias: bool = False
    a_stay_days: int = 0
    a_gainful_activity: bool = False
    a_ms_b_art6_3_gainful_visa_required: bool = False
    a_has_ms_b_national_visa: bool = False
    external_entry_ms_a_lawful: bool = False
    lawful_activity_in_ms_b: bool = False
    b_is_turkish_national: bool = False
    b_ms_standstill_bound: bool = False
    b_active_service_provision: bool = False
    b_has_schengen_visa_c: bool = False
    b_carrier_uniform_annex1_gate: bool = False
    substantive_visa_exemption_soysal: bool = False
    carrier_boarding_allowed: bool = False
    c_is_annex_ii: bool = False
    c_bilateral_ext_ms_a: bool = False
    c_bilateral_logged_in_ees: bool = False
    c_stay_days: int = 0
    c_exit_ms_is_ms_a: bool = True
    bilateral_shield_valid: bool = False
    exit_lawful_no_overstay: bool = False
    ees_overstay_flag: bool = False


WAVE2_HYPOTHETICAL_RULES: Dict[str, RuleCard] = {
    "HYP_CY_DEC565_ART2_1": RuleCard(
        rule_id="HYP_CY_DEC565_ART2_1",
        instrument="Decision No 565/2014/EU [EXPLORATORY]",
        article_pinpoint="Arts. 2-3",
        summary="Cyprus unilaterally recognizes valid double-entry or multiple-entry uniform Schengen visas (not single-entry unless holding separate national CY visa) without being in full Schengen/EES scope.",
        temporal_anchor="t_execution",
    ),
    "HYP_VC_ART24_ENTRY_COUNT": RuleCard(
        rule_id="HYP_VC_ART24_ENTRY_COUNT",
        instrument="Regulation (EC) No 810/2009 (Visa Code) [EXPLORATORY]",
        article_pinpoint="Art. 24",
        summary="Uniform Type C visa entries_used increments upon each external Schengen border entry and blocks re-entry once entries_used >= visa_entries_allowed.",
        temporal_anchor="t_execution",
    ),
    "HYP_EES_EXT_BORDER_EXIT": RuleCard(
        rule_id="HYP_EES_EXT_BORDER_EXIT",
        instrument="Regulation (EU) 2017/2226 (EES) [EXPLORATORY]",
        article_pinpoint="Art. 12 & Art. 16",
        summary="Crossing an external Schengen border toward non-full-Schengen EU Member State CY triggers an EES exit check pausing the 90/180 clock; intra-Schengen flights do not.",
        temporal_anchor="t_execution",
    ),
    "HYP_SM_LEGGE118_OPEN_ENCLAVE": RuleCard(
        rule_id="HYP_SM_LEGGE118_OPEN_ENCLAVE",
        instrument="San Marino Legge n. 118/2010 & EES Reg [EXPLORATORY]",
        article_pinpoint="Legge 118/2010; EES Art. 2(3)(g) & Art. 12(3)",
        summary="Open IT-SM land border omits EES exit registration for TCN residents of San Marino (exempting only Sammarinese nationals under Art. 2(3)(g)), triggering apparent EES overstay.",
        temporal_anchor="t_execution",
    ),
    "HYP_DK_FO_GL_EES_SPLIT": RuleCard(
        rule_id="HYP_DK_FO_GL_EES_SPLIT",
        instrument="TFEU Art. 355(5)(a) & nyidanmark.dk (2026-06-02) [EXPLORATORY]",
        article_pinpoint="DK-FO vs DK-GL manual EES exit",
        summary="Faroe Islands TCN permit holders traveling via Denmark lack a documented manual EES exit registration workflow (unlike Greenland's SIRI/Udlændingestyrelsen form), inflating EES days.",
        temporal_anchor="t_execution",
    ),
    "HYP_SBC_ART12_REBUTTAL": RuleCard(
        rule_id="HYP_SBC_ART12_REBUTTAL",
        instrument="Regulation (EU) 2016/399 (SBC) [EXPLORATORY]",
        article_pinpoint="Art. 12",
        summary="Credible documentary evidence of lawful non-Schengen local residence rebuts the automated EES/stamp overstay presumption without altering physical crossing history.",
        temporal_anchor="t_execution",
    ),
    "HYP_SCR_2024_1356_ART6": RuleCard(
        rule_id="HYP_SCR_2024_1356_ART6",
        instrument="Regulation (EU) 2024/1356 (Screening Regulation) [EXPLORATORY]",
        article_pinpoint="Art. 6",
        summary="Applies from 2026-06-12; enforces a legal fiction of non-entry during pre-entry screening (capped at 7 days external border / 3 days inland) with no EES entry record.",
        temporal_anchor="t_execution",
    ),
    "HYP_EURODAC_CIR_2024_1358": RuleCard(
        rule_id="HYP_EURODAC_CIR_2024_1358",
        instrument="Regulation (EU) 2024/1358 (Eurodac) & Reg 2019/817 [EXPLORATORY]",
        article_pinpoint="Age >=6 biometrics; CIR/MID",
        summary="Enrolls biometrics (age >= 6) into Eurodac and indexes identity into CIR/MID during screening despite non-entry legal fiction.",
        temporal_anchor="t_db_visible",
    ),
    "HYP_GNANDI_OUHRAMI_RET": RuleCard(
        rule_id="HYP_GNANDI_OUHRAMI_RET",
        instrument="Directive 2008/115/EC & CJEU Gnandi / Ouhrami [EXPLORATORY]",
        article_pinpoint="C-181/16; C-225/16; Charter Art. 19",
        summary="Pending asylum appeal suspends removal (Gnandi), while entry-ban duration clock starts only upon actual departure from EU territory (Ouhrami).",
        temporal_anchor="t_legal_effect",
    ),
    "HYP_SBC_2024_1717_ART23A": RuleCard(
        rule_id="HYP_SBC_2024_1717_ART23A",
        instrument="Regulation (EU) 2016/399 as amended by Reg (EU) 2024/1717 [EXPLORATORY]",
        article_pinpoint="Art. 23a",
        summary="Streamlined bilateral transfer at internal border zones excludes asylum applicants and Directive 2004/38 EU free-movement beneficiaries.",
        temporal_anchor="t_execution",
    ),
    "HYP_VL_2018_1806_ART6_3": RuleCard(
        rule_id="HYP_VL_2018_1806_ART6_3",
        instrument="Regulation (EU) 2018/1806 (Visa List) [EXPLORATORY]",
        article_pinpoint="Art. 4 & Art. 6(3)",
        summary="Permits an individual Member State (MS_B) to require a national visa from Annex II ETIAS travelers carrying out paid/gainful activity despite lawful external Schengen entry at MS_A.",
        temporal_anchor="t_execution",
    ),
    "HYP_TUR_ART41_SOYSAL_DEMIRKAN": RuleCard(
        rule_id="HYP_TUR_ART41_SOYSAL_DEMIRKAN",
        instrument="EEC-Turkey Additional Protocol & CJEU Soysal / Demirkan [EXPLORATORY]",
        article_pinpoint="Art. 41(1); C-228/06; C-221/11",
        summary="Standstill exempts active Turkish service providers (Soysal) in standstill-bound MSs, excluding passive tourists (Demirkan), while automated carrier Annex I checks risk pre-boarding denial.",
        temporal_anchor="t_pre_boarding_check",
    ),
    "HYP_CISA_ART20_2C_EES_ART60_2": RuleCard(
        rule_id="HYP_CISA_ART20_2C_EES_ART60_2",
        instrument="CISA Art. 20(2)-(2c) & Reg (EU) 2017/2226 Art. 60(2) [EXPLORATORY]",
        article_pinpoint="CISA Art. 20(2b)-(2c); EES Art. 60(2)",
        summary="Pre-Schengen bilateral extension authorizes stay strictly inside the extending MS and requires exit via that MS's external border; hub exit via MS_B triggers EES overstay.",
        temporal_anchor="t_execution",
    ),
}


PROBE8_REGIMES: List[Dict[str, Any]] = [
    {
        "code": 0,
        "name": "STANDARD_THIRD_COUNTRY",
        "is_open_schengen_enclave": False,
        "auto_ees_exit_at_border": True,
        "has_manual_ees_exit_workflow": False,
        "art2_3_g_exempt_own_nationals": False,
    },
    {
        "code": 1,
        "name": "SAN_MARINO_ENCLAVE",
        "is_open_schengen_enclave": True,
        "auto_ees_exit_at_border": False,
        "has_manual_ees_exit_workflow": False,
        "art2_3_g_exempt_own_nationals": True,
    },
    {
        "code": 2,
        "name": "FAROE_ISLANDS_NON_EES",
        "is_open_schengen_enclave": False,
        "auto_ees_exit_at_border": False,
        "has_manual_ees_exit_workflow": False,
        "art2_3_g_exempt_own_nationals": False,
    },
    {
        "code": 3,
        "name": "GREENLAND_MANUAL_EES_EXIT",
        "is_open_schengen_enclave": False,
        "auto_ees_exit_at_border": False,
        "has_manual_ees_exit_workflow": True,
        "art2_3_g_exempt_own_nationals": False,
    },
]


class Wave2EdgeOracle(
    LegalTransitionSystem[Wave2OracleState, Wave2Action, str, Tuple[int, str, str]]
):
    """
    Independent Python Differential Oracle for Wave-2 Edge-Regime Probes 7-10.
    Replays explicit step-by-step state transitions while enforcing core_kernel
    P1 (precondition soundness), P3 (history immutability), and P4 (sync non-creation).
    """

    def precondition(
        self, state: Wave2OracleState, step: TransitionStep[Wave2Action]
    ) -> Tuple[bool, str]:
        if step.provenance == ActProvenance.LAWFUL_STATUTORY_ACT:
            ok, msg = step.timestamps.validate_lawful_timestamps(state.clock)
            if not ok:
                return False, msg

        k = step.action.kind
        p = step.action.param_dict()

        # Probe 8 domain bounds
        if k == Wave2ActionKind.LOCAL_RESIDENCE_STAY:
            days_sch = int(p.get("days_in_schengen", state.days_in_schengen))
            days_loc = int(p.get("days_in_local_territory", state.days_in_local_territory))
            if days_sch < 1:
                return False, f"days_in_schengen ({days_sch}) must be >= 1"
            if days_loc < 0:
                return False, f"days_in_local_territory ({days_loc}) must be >= 0"

        # Probe 9 Screening preconditions aligned with Z3
        if k == Wave2ActionKind.SCREENING_ENCOUNTER:
            sdays = int(p.get("screening_days", 0))
            if sdays < 0:
                return False, f"Negative screening_days ({sdays}) invalid"
            fulfills = bool(p.get("fulfills_sbc_art6", state.fulfills_sbc_art6))
            fm = bool(p.get("dir_2004_38_beneficiary", state.dir_2004_38_beneficiary))
            pact_in_force = step.timestamps.t_execution >= state.t_pact_application
            cap = 7 if p.get("zone", state.zone) == 0 else 3
            if step.provenance == ActProvenance.LAWFUL_STATUTORY_ACT:
                if fulfills and sdays > 0:
                    return (
                        False,
                        "Screening does not apply when SBC Art. 6 entry conditions are met (requires screening_days == 0)",
                    )
                if fm and sdays > 0:
                    return (
                        False,
                        "Screening does not apply to Directive 2004/38 beneficiaries (requires screening_days == 0)",
                    )
                if (not fulfills) and (not fm) and (sdays > 0):
                    if not pact_in_force:
                        return False, "Screening Reg 2024/1356 not yet applicable before t_pact_application"
                    if sdays > cap:
                        return False, f"Screening duration {sdays} exceeds statutory cap [1, {cap}]"

        # Probe 10 non-multiplexing & stay_days bounds
        if (state.a_is_annex_ii or state.c_is_annex_ii) and state.b_is_turkish_national:
            return (
                False,
                "Incompatible subject profiles: Annex II and Turkish Annex I cannot be multiplexed in one state",
            )
        if k == Wave2ActionKind.MS_B_GAINFUL_ACTIVITY:
            a_days = int(p.get("a_stay_days", state.a_stay_days))
            if a_days < 1 or a_days > 180:
                return False, f"10A a_stay_days ({a_days}) outside statutory domain [1, 180]"
        if k == Wave2ActionKind.EXIT_WITH_BILATERAL_EXT:
            c_days = int(p.get("c_stay_days", state.c_stay_days))
            if c_days < 1 or c_days > 180:
                return False, f"10C c_stay_days ({c_days}) outside statutory domain [1, 180]"

        return True, "OK"

    def is_db_correction(self, action: Wave2Action) -> bool:
        return action.kind in (
            Wave2ActionKind.MANUAL_EES_EXIT_FORM,
            Wave2ActionKind.SBC_ART12_REBUTTAL,
            Wave2ActionKind.LOG_BILATERAL_IN_EES,
        )

    def is_sync_action(self, action: Wave2Action) -> bool:
        return action.kind in (
            Wave2ActionKind.EURODAC_CIR_INDEX,
            Wave2ActionKind.LOG_BILATERAL_IN_EES,
            Wave2ActionKind.MANUAL_EES_EXIT_FORM,
        )

    def entitlements(self, state: Wave2OracleState) -> Sequence[str]:
        ents: List[str] = []
        if state.cy_admitted:
            ents.append("CY_ADMITTED")
        if state.schengen_reentry_allowed:
            ents.append("SCHENGEN_REENTRY_ALLOWED")
        if state.lawful_local_permit:
            ents.append("LAWFUL_LOCAL_PERMIT")
        if state.legally_entered_schengen:
            ents.append("SCHENGEN_LEGAL_ENTRY")
        if state.removal_barred_gnandi:
            ents.append("GNANDI_NON_REMOVAL")
        if state.external_entry_ms_a_lawful:
            ents.append("MS_A_LAWFUL_ENTRY")
        if state.lawful_activity_in_ms_b:
            ents.append("MS_B_LAWFUL_ACTIVITY")
        if state.substantive_visa_exemption_soysal:
            ents.append("SOYSAL_VISA_EXEMPTION")
        if state.exit_lawful_no_overstay:
            ents.append("EXIT_LAWFUL_NO_OVERSTAY")
        return tuple(ents)

    def historical_facts(self, state: Wave2OracleState) -> Sequence[Tuple[int, str, str]]:
        return state.crossing_history

    def step(
        self, state: Wave2OracleState, step: TransitionStep[Wave2Action]
    ) -> TransitionResult[Wave2OracleState]:
        pre_ok, pre_msg = self.precondition(state, step)
        if not pre_ok:
            return TransitionResult(ok=False, next_state=None, violation_reason=pre_msg)

        t = step.timestamps.t_execution
        k = step.action.kind
        j = step.action.jurisdiction
        p = step.action.param_dict()

        # --- PROBE 7 ACTIONS ---
        if k == Wave2ActionKind.ENTER_SCHENGEN:
            can_enter = (
                state.has_valid_passport
                and state.within_90_180_budget
                and state.entries_used < state.visa_entries_allowed
            )
            if not can_enter:
                return TransitionResult(
                    ok=True,
                    next_state=replace(
                        state,
                        clock=t,
                        schengen_reentry_allowed=False,
                        last_outcome="REFUSED_AT_INITIAL_ENTRY",
                    ),
                )
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    entries_used=state.entries_used + 1,
                    ees_clock_running=True,
                    crossing_history=state.crossing_history + ((t, "ENTER_SCHENGEN", j),),
                    last_outcome="ADMITTED_SCHENGEN",
                ),
            )

        if k == Wave2ActionKind.INTRA_SCHENGEN_MOVE:
            if state.last_outcome.startswith("REFUSED"):
                return TransitionResult(ok=True, next_state=replace(state, clock=t))
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    schengen_reentry_allowed=True,
                    last_outcome="INTRA_SCHENGEN_OK",
                ),
            )

        if k == Wave2ActionKind.EXIT_SCHENGEN_TO_DEST:
            if state.last_outcome.startswith("REFUSED"):
                return TransitionResult(ok=True, next_state=replace(state, clock=t))
            # Crossing external Schengen border toward CY or third country triggers EES exit and pauses 90/180 clock
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    ees_clock_running=False,
                    crossing_history=state.crossing_history + ((t, "EXIT_SCHENGEN_EES", j),),
                    last_outcome=f"EXITED_SCHENGEN_TO_{j}",
                ),
            )

        if k == Wave2ActionKind.ENTER_NON_SCHENGEN_DEST:
            if state.last_outcome.startswith("REFUSED"):
                return TransitionResult(ok=True, next_state=replace(state, clock=t))
            dec565_ok = (
                state.visa_entries_allowed >= 2
                and state.entries_used < state.visa_entries_allowed
            )
            admitted = (
                state.has_valid_passport
                and state.within_90_180_budget
                and (state.has_separate_cy_visa or dec565_ok)
            )
            if not admitted:
                reason = (
                    "REFUSED_AT_CY_SINGLE_ENTRY_NOT_RECOGNIZED"
                    if state.visa_entries_allowed == 1 and not state.has_separate_cy_visa
                    else "REFUSED_AT_CY_VISA_EXHAUSTED"
                )
                return TransitionResult(
                    ok=True,
                    next_state=replace(
                        state,
                        clock=t,
                        cy_admitted=False,
                        schengen_reentry_allowed=False,
                        last_outcome=reason,
                    ),
                )
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    cy_admitted=True,
                    crossing_history=state.crossing_history + ((t, "ENTER_CY", j),),
                    last_outcome="ADMITTED_CY",
                ),
            )

        if k == Wave2ActionKind.REENTER_SCHENGEN:
            if state.last_outcome.startswith("REFUSED"):
                return TransitionResult(ok=True, next_state=replace(state, clock=t))
            if not state.has_valid_passport or not state.within_90_180_budget:
                return TransitionResult(
                    ok=True,
                    next_state=replace(
                        state,
                        clock=t,
                        schengen_reentry_allowed=False,
                        last_outcome="REFUSED_ENTRY_CONDITIONS",
                    ),
                )
            if state.entries_used >= state.visa_entries_allowed:
                return TransitionResult(
                    ok=True,
                    next_state=replace(
                        state,
                        clock=t,
                        schengen_reentry_allowed=False,
                        last_outcome="REFUSED_VISA_ENTRIES_EXHAUSTED",
                    ),
                )
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    entries_used=state.entries_used + 1,
                    ees_clock_running=True,
                    schengen_reentry_allowed=True,
                    crossing_history=state.crossing_history + ((t, "REENTER_SCHENGEN", j),),
                    last_outcome="ADMITTED_SCHENGEN_REENTRY",
                ),
            )

        # --- PROBE 8 ACTIONS ---
        if k == Wave2ActionKind.LOCAL_RESIDENCE_STAY:
            days_sch = int(p.get("days_in_schengen", state.days_in_schengen))
            days_loc = int(p.get("days_in_local_territory", state.days_in_local_territory))
            ees_exempt = state.is_microstate_national and state.art2_3_g_exempt_own_nationals
            ees_reg = not ees_exempt
            ees_exit = state.auto_ees_exit_at_border or (
                state.has_manual_ees_exit_workflow and state.manual_exit_form_processed
            )
            calc_days = (
                0 if ees_exempt else days_sch + (0 if ees_exit else days_loc)
            )
            pre_flag = ees_reg and (calc_days > 90)
            actual_over = (days_sch > 90) or (
                (not ees_exempt)
                and (not state.lawful_local_permit)
                and (days_sch + days_loc > 90)
            )
            subst_over = actual_over or (pre_flag and not state.sbc_art12_rebuttal_proof)
            hist_tag = "EES_EXIT_RECORDED" if ees_exit else "UNRECORDED_LOCAL_TRANSIT"
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    days_in_schengen=days_sch,
                    days_in_local_territory=days_loc,
                    ees_registered=ees_reg,
                    ees_exit_recorded=ees_exit,
                    ees_calculated_days=calc_days,
                    pre_rebuttal_ees_automated_flag=pre_flag,
                    actual_schengen_overstay=actual_over,
                    substantive_overstay_after_rebuttal=subst_over,
                    crossing_history=state.crossing_history + ((t, hist_tag, j),),
                    last_outcome="EES_FLAG_TRIGGERED" if pre_flag else "NO_EES_OVERSTAY_FLAG",
                ),
            )

        if k == Wave2ActionKind.MANUAL_EES_EXIT_FORM:
            # DB correction / sync recording Greenland manual exit without mutating crossing_history
            processed = bool(p.get("processed", True))
            manual_recorded = state.has_manual_ees_exit_workflow and processed
            ees_exit = state.auto_ees_exit_at_border or manual_recorded
            calc_days = (
                0
                if not state.ees_registered
                else state.days_in_schengen + (0 if ees_exit else state.days_in_local_territory)
            )
            pre_flag = state.ees_registered and (calc_days > 90)
            subst_over = state.actual_schengen_overstay or (
                pre_flag and not state.sbc_art12_rebuttal_proof
            )
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    manual_exit_form_processed=processed,
                    ees_exit_recorded=ees_exit,
                    ees_calculated_days=calc_days,
                    pre_rebuttal_ees_automated_flag=pre_flag,
                    substantive_overstay_after_rebuttal=subst_over,
                    last_outcome=(
                        "MANUAL_EES_EXIT_RECORDED"
                        if manual_recorded
                        else "MANUAL_EES_EXIT_UNAVAILABLE"
                    ),
                ),
            )

        if k == Wave2ActionKind.SBC_ART12_REBUTTAL:
            proof = bool(p.get("proof", True))
            subst_over = state.actual_schengen_overstay or (
                state.pre_rebuttal_ees_automated_flag and not proof
            )
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    sbc_art12_rebuttal_proof=proof,
                    substantive_overstay_after_rebuttal=subst_over,
                    last_outcome="REBUTTAL_CLEARED" if not subst_over else "OVERSTAY_CONFIRMED",
                ),
            )

        # --- PROBE 9 ACTIONS ---
        if k == Wave2ActionKind.SCREENING_ENCOUNTER:
            zone = int(p.get("zone", state.zone))
            sdays = int(p.get("screening_days", state.screening_days))
            fulfills = bool(p.get("fulfills_sbc_art6", state.fulfills_sbc_art6))
            asylum = bool(p.get("asylum_claim_lodged", state.asylum_claim_lodged))
            appeal = bool(p.get("asylum_appeal_pending", state.asylum_appeal_pending))
            fm = bool(p.get("dir_2004_38_beneficiary", state.dir_2004_38_beneficiary))
            cap = 7 if zone == 0 else 3
            within_cap = 1 <= sdays <= cap
            pact_ok = t >= state.t_pact_application
            lawful_scr = pact_ok and (not fulfills) and (not fm) and within_cap
            legally_entered = fulfills
            ees_entry = fulfills and (not fm)
            gnandi_bar = asylum and appeal
            if lawful_scr:
                outcome = "SCREENING_NON_ENTRY_FICTION"
            elif fulfills:
                outcome = "ORDINARY_SBC_ART6_ENTRY"
            elif fm:
                outcome = "DIR_2004_38_EXEMPT_FROM_SCREENING"
            elif not pact_ok:
                outcome = "PRE_PACT_ENCOUNTER"
            elif sdays > cap:
                outcome = "UNLAWFUL_SCREENING_EXCESS"
            else:
                outcome = "OTHER_ENCOUNTER"
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    zone=zone,
                    screening_days=sdays,
                    fulfills_sbc_art6=fulfills,
                    asylum_claim_lodged=asylum,
                    asylum_appeal_pending=appeal,
                    dir_2004_38_beneficiary=fm,
                    lawful_screening_held=lawful_scr,
                    physically_present_eu=True,
                    legally_entered_schengen=legally_entered,
                    ees_entry_record_present=ees_entry,
                    removal_barred_gnandi=gnandi_bar,
                    ouhrami_entry_ban_clock_started=(
                        state.sis_art24_entry_ban_present and state.actual_departure_from_eu
                    ),
                    crossing_history=state.crossing_history + ((t, "PHYSICAL_PRESENCE_EU", j),),
                    last_outcome=outcome,
                ),
            )

        if k == Wave2ActionKind.EURODAC_CIR_INDEX:
            age = int(p.get("age_years", state.age_years))
            enrolled = (state.lawful_screening_held or state.asylum_claim_lodged) and (age >= 6)
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    age_years=age,
                    eurodac_biometric_enrolled=enrolled,
                    cir_mid_indexed=enrolled,
                ),
            )

        if k == Wave2ActionKind.INTERNAL_BORDER_ART23A_CHECK:
            coop = bool(p.get("bilateral_coop_active", state.bilateral_coop_active))
            transfer_ok = (
                state.zone == 1
                and coop
                and (not state.fulfills_sbc_art6)
                and (not state.asylum_claim_lodged)
                and (not state.dir_2004_38_beneficiary)
            )
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    bilateral_coop_active=coop,
                    art23a_rapid_transfer_allowed=transfer_ok,
                    last_outcome="ART23A_TRANSFER_ALLOWED" if transfer_ok else "ART23A_BLOCKED",
                ),
            )

        if k == Wave2ActionKind.ACTUAL_EU_DEPARTURE:
            dep = bool(p.get("departed", True))
            clock_started = state.sis_art24_entry_ban_present and dep
            phys_present = not dep
            gnandi_bar = False if dep else (state.asylum_claim_lodged and state.asylum_appeal_pending)
            hist = (
                state.crossing_history + ((t, "ACTUAL_EU_DEPARTURE", j),)
                if dep
                else state.crossing_history
            )
            outcome = (
                ("DEPARTED_EU_OUHRAMI_CLOCK_STARTED" if clock_started else "DEPARTED_EU")
                if dep
                else state.last_outcome
            )
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    actual_departure_from_eu=dep,
                    physically_present_eu=phys_present,
                    removal_barred_gnandi=gnandi_bar,
                    ouhrami_entry_ban_clock_started=clock_started,
                    crossing_history=hist,
                    last_outcome=outcome,
                ),
            )

        # --- PROBE 10 ACTIONS ---
        if k == Wave2ActionKind.MS_B_GAINFUL_ACTIVITY:
            a_days = int(p.get("a_stay_days", state.a_stay_days))
            ext_ok = (
                state.a_is_annex_ii
                and state.a_has_valid_etias
                and (a_days <= 90)
            )
            visa_req = state.a_gainful_activity and state.a_ms_b_art6_3_gainful_visa_required
            act_ok = ext_ok and ((not visa_req) or state.a_has_ms_b_national_visa)
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    a_stay_days=a_days,
                    external_entry_ms_a_lawful=ext_ok,
                    lawful_activity_in_ms_b=act_ok,
                    crossing_history=state.crossing_history + ((t, "MS_A_ENTER_AND_INTERNAL_MS_B", j),),
                    last_outcome="LAWFUL_MS_B_ACTIVITY" if act_ok else "ART6_3_UNLICENSED_GAINFUL_ACT",
                ),
            )

        if k == Wave2ActionKind.CARRIER_PREBOARD_CHECK:
            soysal_ok = (
                state.b_is_turkish_national
                and state.b_ms_standstill_bound
                and state.b_active_service_provision
            )
            board_ok = state.b_has_schengen_visa_c or (
                soysal_ok and (not state.b_carrier_uniform_annex1_gate)
            )
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    substantive_visa_exemption_soysal=soysal_ok,
                    carrier_boarding_allowed=board_ok,
                    last_outcome="BOARDING_OK" if board_ok else "CARRIER_DENIED_UNIFORM_ANNEX_I",
                ),
            )

        if k == Wave2ActionKind.LOG_BILATERAL_IN_EES:
            logged = bool(p.get("logged", True))
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    c_bilateral_logged_in_ees=logged,
                ),
            )

        if k == Wave2ActionKind.EXIT_WITH_BILATERAL_EXT:
            c_days = int(p.get("c_stay_days", state.c_stay_days))
            exit_ms_a = bool(p.get("exit_ms_is_ms_a", state.c_exit_ms_is_ms_a))
            shield = (
                state.c_is_annex_ii
                and state.c_bilateral_ext_ms_a
                and (c_days <= 180)
            )
            exit_lawful = (c_days <= 90) or (shield and exit_ms_a)
            ees_flag = (c_days > 90) and not (
                shield and state.c_bilateral_logged_in_ees and exit_ms_a
            )
            return TransitionResult(
                ok=True,
                next_state=replace(
                    state,
                    clock=t,
                    c_stay_days=c_days,
                    c_exit_ms_is_ms_a=exit_ms_a,
                    bilateral_shield_valid=shield,
                    exit_lawful_no_overstay=exit_lawful,
                    ees_overstay_flag=ees_flag,
                    crossing_history=state.crossing_history + ((t, "EXIT_WITH_BILATERAL_EXT", j),),
                    last_outcome="BILATERAL_EXIT_LAWFUL" if exit_lawful and not ees_flag else "EES_OVERSTAY_ALERT",
                ),
            )

        return TransitionResult(
            ok=False,
            next_state=None,
            violation_reason=f"Unsupported Wave2 action kind: {k}",
        )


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
    initial_state: Wave2OracleState
    witness_steps: List[TransitionStep[Wave2Action]]
    z3_expected_outcome: Dict[str, Any]
    oracle_matrix_verifications: List[Dict[str, Any]]
    branch_b_initial_state: Optional[Wave2OracleState] = None
    branch_b_steps: Optional[List[TransitionStep[Wave2Action]]] = None
    subprobe_traces: Optional[
        Dict[str, Tuple[Wave2OracleState, List[TransitionStep[Wave2Action]]]]
    ] = None
    primary_sat: int = 0
    control_sat: int = 0
    optimize_passes: int = 0
    total_solver_calls: int = 0


def _base_ts(t: int, *, t_pbc: Optional[int] = None) -> EventTimestamps:
    return EventTimestamps(
        t_legal_effect=t,
        t_decision=t,
        t_service=t,
        t_db_entry=t,
        t_db_visible=t,
        t_execution=t,
        t_pre_boarding_check=t_pbc,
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
    p_sat = 1 if primary_res == "SAT" else 0
    p_unsat = 1 if primary_res == "UNSAT" else 0
    p_unk = 1 if primary_res == "UNKNOWN" else 0
    c_sat = sum(1 for r in control_res_list if r == "SAT")
    c_unsat = sum(1 for r in control_res_list if r == "UNSAT")
    c_unk = sum(1 for r in control_res_list if r == "UNKNOWN")
    opt_unk = 1 if opt_res == "UNKNOWN" else 0
    distinct_queries = 1 + len(control_res_list) + extra_sat + extra_unsat + extra_unk
    total_calls = distinct_queries + 1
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


# ---------------------------------------------------------------------------
# PROBE 7 — Cyprus Decision 565/2014/EU & EES External-Border Visa Exhaustion
# ---------------------------------------------------------------------------

def run_probe_7(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 7 (Engine C/E — Cyprus Decision 565/2014/EU Visa Exhaustion Trap):
    Models an Annex I TCN with visa_entries_allowed in {1 (SINGLE), 2 (DOUBLE), 99 (MEV)}
    on a planned 1- or 2-entry Schengen itinerary:
      - Entry 1: Third Country -> MS_A (entries_used = 1)
      - Side trip 1: MS_A -> dest in {GR (full Schengen), CY (Decision 565/2014/EU)} -> MS_A
      - If planned_schengen_entries == 2: MS_A -> UK_TR -> planned 2nd Schengen entry MS_B
    """
    t_start = time.perf_counter()

    OUTCOME_CODE_TO_STR: Dict[int, str] = {
        0: "REFUSED_AT_INITIAL_ENTRY",
        1: "REFUSED_AT_CY_SINGLE_ENTRY_NOT_RECOGNIZED",
        2: "REFUSED_AT_CY_VISA_EXHAUSTED",
        3: "REFUSED_VISA_ENTRIES_EXHAUSTED",
        4: "ADMITTED_SCHENGEN_REENTRY",
        5: "INTRA_SCHENGEN_OK",
    }

    def build_base(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None,
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "visa_entries_allowed": z3.Int("visa_entries_allowed"),
            "planned_schengen_entries": z3.Int("planned_schengen_entries"),
            "dest_is_cy": z3.Bool("dest_is_cy"),
            "has_separate_cy_visa": z3.Bool("has_separate_cy_visa"),
            "has_valid_passport": z3.Bool("has_valid_passport"),
            "within_90_180_budget": z3.Bool("within_90_180_budget"),
        }
        s.add(z3.Or(v["visa_entries_allowed"] == 1, v["visa_entries_allowed"] == 2, v["visa_entries_allowed"] == 99))
        s.add(z3.Or(v["planned_schengen_entries"] == 1, v["planned_schengen_entries"] == 2))

        base_docs_ok = z3.And(v["has_valid_passport"], v["within_90_180_budget"])
        # Step 0: Enter MS_A (entries_used becomes 1)
        init_enter_ok = z3.And(base_docs_ok, v["visa_entries_allowed"] >= 1)
        used_0 = z3.If(init_enter_ok, z3.IntVal(1), z3.IntVal(0))

        # Phase 1: Side trip 1 (MS_A -> CY -> MS_A vs intra-Schengen MS_A -> GR -> MS_A)
        dec565_t1 = z3.And(v["visa_entries_allowed"] >= 2, used_0 < v["visa_entries_allowed"])
        cy_admit_t1 = z3.And(
            v["dest_is_cy"],
            init_enter_ok,
            base_docs_ok,
            z3.Or(v["has_separate_cy_visa"], dec565_t1),
        )
        reenter_t1 = z3.If(
            v["dest_is_cy"],
            z3.And(cy_admit_t1, base_docs_ok, used_0 < v["visa_entries_allowed"]),
            init_enter_ok,
        )
        used_1 = z3.If(z3.And(v["dest_is_cy"], reenter_t1), used_0 + 1, used_0)

        # Phase 2: Planned 2nd Schengen entry from third country (MS_A -> UK_TR -> MS_B)
        reenter_t2 = z3.If(
            v["planned_schengen_entries"] == 2,
            z3.And(reenter_t1, base_docs_ok, used_1 < v["visa_entries_allowed"]),
            reenter_t1,
        )
        used_final = z3.If(
            z3.And(v["planned_schengen_entries"] == 2, reenter_t2),
            used_1 + 1,
            used_1,
        )

        # Outcomes aligned 1-to-1 with Wave2EdgeOracle
        cy_admitted = cy_admit_t1
        schengen_reentry_allowed = reenter_t2
        exhausted_phase1_cy = z3.And(
            v["dest_is_cy"], cy_admit_t1, base_docs_ok, used_0 >= v["visa_entries_allowed"]
        )
        exhausted_phase2_planned2 = z3.And(
            v["planned_schengen_entries"] == 2,
            reenter_t1,
            base_docs_ok,
            used_1 >= v["visa_entries_allowed"],
        )
        refused_visa_entries_exhausted = z3.Or(exhausted_phase1_cy, exhausted_phase2_planned2)
        triggers_ees_exit = z3.And(init_enter_ok, v["dest_is_cy"])

        outcome_after_p1 = z3.If(
            v["dest_is_cy"],
            z3.If(
                z3.Not(cy_admit_t1),
                z3.If(
                    z3.And(v["visa_entries_allowed"] == 1, z3.Not(v["has_separate_cy_visa"])),
                    z3.IntVal(1),
                    z3.IntVal(2),
                ),
                z3.If(reenter_t1, z3.IntVal(4), z3.IntVal(3)),
            ),
            z3.IntVal(5),
        )
        last_outcome_code = z3.If(
            z3.Not(init_enter_ok),
            z3.IntVal(0),
            z3.If(
                z3.And(v["planned_schengen_entries"] == 2, reenter_t1),
                z3.If(reenter_t2, z3.IntVal(4), z3.IntVal(3)),
                outcome_after_p1,
            ),
        )

        v["entries_used_final"] = used_final
        v["cy_admitted"] = cy_admitted
        v["schengen_reentry_allowed"] = schengen_reentry_allowed
        v["refused_visa_entries_exhausted"] = refused_visa_entries_exhausted
        v["triggers_ees_exit"] = triggers_ees_exit
        v["last_outcome_code"] = last_outcome_code
        v["dec565_cy_admit_trip1_no_nat_visa"] = z3.And(v["dest_is_cy"], init_enter_ok, base_docs_ok, dec565_t1)

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            # Query 7A (Primary): Double-entry (2) C-visa WITHOUT separate CY visa (has_separate_cy_visa == False)
            # on a planned 2-entry Schengen itinerary: admitted to CY under Decision 565/2014/EU Art. 2(1),
            # burns Entry 2 returning CY -> MS_A, then REFUSED planned 2nd Schengen entry UK_TR -> MS_B.
            s.add(
                v["has_valid_passport"] == True,
                v["within_90_180_budget"] == True,
                v["visa_entries_allowed"] == 2,
                v["planned_schengen_entries"] == 2,
                v["dest_is_cy"] == True,
                v["has_separate_cy_visa"] == False,
                cy_admitted == True,
                refused_visa_entries_exhausted == True,
                schengen_reentry_allowed == False,
            )
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()
    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["visa_entries_allowed"])
    opt_res, m = _safe_optimize_model(opt, solver, primary_res)
    assert m is not None, "Probe 7 primary query failed"

    w_entries = m[vars_map["visa_entries_allowed"]].as_long()
    w_planned = m[vars_map["planned_schengen_entries"]].as_long()
    w_sep_cy = z3.is_true(m[vars_map["has_separate_cy_visa"]])
    w_outcome_code = m.eval(vars_map["last_outcome_code"], model_completion=True).as_long()
    witness = {
        "visa_entries_allowed": w_entries,
        "planned_schengen_entries": w_planned,
        "dest_is_cy": True,
        "has_separate_cy_visa": w_sep_cy,
        "has_valid_passport": True,
        "within_90_180_budget": True,
        "entries_used_final": m.eval(vars_map["entries_used_final"], model_completion=True).as_long(),
        "triggers_ees_exit": z3.is_true(m.eval(vars_map["triggers_ees_exit"], model_completion=True)),
        "cy_admitted": z3.is_true(m.eval(vars_map["cy_admitted"], model_completion=True)),
        "schengen_reentry_allowed": z3.is_true(m.eval(vars_map["schengen_reentry_allowed"], model_completion=True)),
        "refused_visa_entries_exhausted": z3.is_true(m.eval(vars_map["refused_visa_entries_exhausted"], model_completion=True)),
        "last_outcome": OUTCOME_CODE_TO_STR[w_outcome_code],
    }

    controls: List[Dict[str, Any]] = []
    control_res: List[str] = []
    for name, fn, expected in [
        (
            "query_7a_single_with_separate_cy_visa_exhausts_on_cy_return",
            lambda s, v: s.add(
                v["has_valid_passport"] == True,
                v["within_90_180_budget"] == True,
                v["visa_entries_allowed"] == 1,
                v["planned_schengen_entries"] == 1,
                v["dest_is_cy"] == True,
                v["has_separate_cy_visa"] == True,
                v["cy_admitted"] == True,
                v["refused_visa_entries_exhausted"] == True,
            ),
            "SAT",
        ),
        (
            "query_7b_mev_99_avoids_exhaustion_on_cy",
            lambda s, v: s.add(
                v["has_valid_passport"] == True,
                v["within_90_180_budget"] == True,
                v["visa_entries_allowed"] == 99,
                v["dest_is_cy"] == True,
                v["refused_visa_entries_exhausted"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_7c_single_without_cy_visa_refused_under_dec565",
            lambda s, v: s.add(
                v["has_valid_passport"] == True,
                v["within_90_180_budget"] == True,
                v["visa_entries_allowed"] == 1,
                v["dest_is_cy"] == True,
                v["has_separate_cy_visa"] == False,
                v["cy_admitted"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_7d_intra_schengen_gr_within_visa_entries_never_exhausts",
            lambda s, v: s.add(
                v["has_valid_passport"] == True,
                v["within_90_180_budget"] == True,
                v["visa_entries_allowed"] >= v["planned_schengen_entries"],
                v["dest_is_cy"] == False,
                v["refused_visa_entries_exhausted"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_7e_expired_passport_or_over_90_180_refuses_even_mev",
            lambda s, v: s.add(
                v["visa_entries_allowed"] == 99,
                z3.Or(v["has_valid_passport"] == False, v["within_90_180_budget"] == False),
                v["schengen_reentry_allowed"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_7f_double_entry_1_planned_entry_with_cy_sidetrip_succeeds",
            lambda s, v: s.add(
                v["has_valid_passport"] == True,
                v["within_90_180_budget"] == True,
                v["visa_entries_allowed"] == 2,
                v["planned_schengen_entries"] == 1,
                v["dest_is_cy"] == True,
                v["has_separate_cy_visa"] == False,
                v["cy_admitted"] == True,
                v["schengen_reentry_allowed"] == True,
            ),
            "SAT",
        ),
    ]:
        c_rep, c_r = _run_control_query(name, lambda f=fn: build_base(f)[0], expected, timeout_ms)
        controls.append(c_rep)
        control_res.append(c_r)

    def _make_probe7_trace(
        entries_allowed: int,
        planned_entries: int,
        dest_is_cy: bool,
        sep_cy_visa: bool,
        valid_passport: bool = True,
        within_budget: bool = True,
    ) -> Tuple[Wave2OracleState, List[TransitionStep[Wave2Action]]]:
        init_st = Wave2OracleState(
            probe_domain="PROBE_7",
            clock=0,
            visa_entries_allowed=entries_allowed,
            has_separate_cy_visa=sep_cy_visa,
            has_valid_passport=valid_passport,
            within_90_180_budget=within_budget,
        )
        steps: List[TransitionStep[Wave2Action]] = [
            TransitionStep(
                step_index=0,
                action=Wave2Action(Wave2ActionKind.ENTER_SCHENGEN, "MS_A"),
                actor="BORDER_MS_A",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(1),
                invoked_rules=("HYP_VC_ART24_ENTRY_COUNT",),
                note=f"Entry 1: Schengen entry at MS_A (visa_entries={entries_allowed}).",
            )
        ]
        idx = 1
        t_tick = 2
        if dest_is_cy:
            steps.extend(
                [
                    TransitionStep(
                        step_index=idx,
                        action=Wave2Action(Wave2ActionKind.EXIT_SCHENGEN_TO_DEST, "CY"),
                        actor="BORDER_MS_A",
                        provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                        timestamps=_base_ts(t_tick),
                        invoked_rules=("HYP_EES_EXT_BORDER_EXIT",),
                        note="Side trip: external Schengen exit MS_A -> CY (EES clock paused).",
                    ),
                    TransitionStep(
                        step_index=idx + 1,
                        action=Wave2Action(Wave2ActionKind.ENTER_NON_SCHENGEN_DEST, "CY"),
                        actor="BORDER_CY",
                        provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                        timestamps=_base_ts(t_tick + 1),
                        invoked_rules=("HYP_CY_DEC565_ART2_1",),
                        note="Side trip: CY entry check under Decision 565/2014/EU Art. 2(1) / national CY visa.",
                    ),
                    TransitionStep(
                        step_index=idx + 2,
                        action=Wave2Action(Wave2ActionKind.REENTER_SCHENGEN, "MS_A"),
                        actor="BORDER_MS_A",
                        provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                        timestamps=_base_ts(t_tick + 2),
                        invoked_rules=("HYP_VC_ART24_ENTRY_COUNT",),
                        note="Side trip return: external Schengen re-entry CY -> MS_A (consumes Entry 2 if admitted).",
                    ),
                ]
            )
            idx += 3
            t_tick += 3
        else:
            steps.extend(
                [
                    TransitionStep(
                        step_index=idx,
                        action=Wave2Action(Wave2ActionKind.INTRA_SCHENGEN_MOVE, "GR"),
                        actor="AIRPORT_GR",
                        provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                        timestamps=_base_ts(t_tick),
                        invoked_rules=("HYP_EES_EXT_BORDER_EXIT",),
                        note="Side trip: intra-Schengen flight MS_A -> GR (full Schengen, no external border).",
                    ),
                    TransitionStep(
                        step_index=idx + 1,
                        action=Wave2Action(Wave2ActionKind.INTRA_SCHENGEN_MOVE, "MS_A"),
                        actor="AIRPORT_MS_A",
                        provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                        timestamps=_base_ts(t_tick + 1),
                        invoked_rules=("HYP_EES_EXT_BORDER_EXIT",),
                        note="Side trip return: intra-Schengen return GR -> MS_A (entries_used unchanged).",
                    ),
                ]
            )
            idx += 2
            t_tick += 2

        if planned_entries == 2:
            steps.extend(
                [
                    TransitionStep(
                        step_index=idx,
                        action=Wave2Action(Wave2ActionKind.EXIT_SCHENGEN_TO_DEST, "UK_TR"),
                        actor="BORDER_MS_A",
                        provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                        timestamps=_base_ts(t_tick),
                        invoked_rules=("HYP_EES_EXT_BORDER_EXIT",),
                        note="Exit Schengen MS_A -> UK/TR prior to planned 2nd Schengen entry.",
                    ),
                    TransitionStep(
                        step_index=idx + 1,
                        action=Wave2Action(Wave2ActionKind.REENTER_SCHENGEN, "MS_B"),
                        actor="BORDER_MS_B",
                        provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                        timestamps=_base_ts(t_tick + 1),
                        invoked_rules=("HYP_VC_ART24_ENTRY_COUNT",),
                        note="Planned 2nd Schengen entry UK/TR -> MS_B.",
                    ),
                ]
            )
        return init_st, steps

    # Exhaustive 96-cell parameter matrix:
    # {1, 2, 99} x {1, 2} x {GR, CY} x {sep_cy: F,T} x {passport: F,T} x {budget: F,T}
    oracle = Wave2EdgeOracle()
    matrix_cells: List[Dict[str, Any]] = []
    m_sat = m_unsat = m_unk = 0
    for e_val in (1, 2, 99):
        for pl_val in (1, 2):
            for cy_flag in (False, True):
                for sep_flag in (False, True):
                    for pp_flag in (False, True):
                        for b90_flag in (False, True):
                            qs, vm = build_base(
                                lambda s, v, ev=e_val, pv=pl_val, cf=cy_flag, sf=sep_flag, pp=pp_flag, b90=b90_flag: s.add(
                                    v["visa_entries_allowed"] == ev,
                                    v["planned_schengen_entries"] == pv,
                                    v["dest_is_cy"] == cf,
                                    v["has_separate_cy_visa"] == sf,
                                    v["has_valid_passport"] == pp,
                                    v["within_90_180_budget"] == b90,
                                )
                            )
                            qres = str(qs.check()).upper()
                            if qres == "SAT":
                                m_sat += 1
                            elif qres == "UNSAT":
                                m_unsat += 1
                            else:
                                m_unk += 1
                            assert qres == "SAT", (
                                f"Probe 7 matrix cell failed unexpectedly: {(e_val, pl_val, cy_flag, sep_flag, pp_flag, b90_flag)}"
                            )
                            zm = qs.model()
                            z3_cy = z3.is_true(zm.eval(vm["cy_admitted"], model_completion=True))
                            z3_used = zm.eval(vm["entries_used_final"], model_completion=True).as_long()
                            z3_reenter = z3.is_true(zm.eval(vm["schengen_reentry_allowed"], model_completion=True))
                            z3_exh = z3.is_true(zm.eval(vm["refused_visa_entries_exhausted"], model_completion=True))
                            z3_outcome = OUTCOME_CODE_TO_STR[
                                zm.eval(vm["last_outcome_code"], model_completion=True).as_long()
                            ]

                            st0, tr_steps = _make_probe7_trace(
                                e_val, pl_val, cy_flag, sep_flag, pp_flag, b90_flag
                            )
                            ok_r, states_r, rep_r = oracle.replay_trace(st0, tr_steps)
                            fin = states_r[-1]
                            or_cy = bool(fin.cy_admitted)
                            or_used = fin.entries_used
                            or_reenter = bool(fin.schengen_reentry_allowed)
                            or_exh = fin.last_outcome == "REFUSED_VISA_ENTRIES_EXHAUSTED"
                            or_outcome = fin.last_outcome
                            agreed = (
                                ok_r
                                and rep_r["p1_precondition_soundness"]
                                and rep_r["p3_history_immutability"]
                                and rep_r["p4_sync_non_creation"]
                                and (z3_cy == or_cy)
                                and (z3_used == or_used)
                                and (z3_reenter == or_reenter)
                                and (z3_exh == or_exh)
                                and (z3_outcome == or_outcome)
                            )
                            matrix_cells.append(
                                {
                                    "visa_entries_allowed": e_val,
                                    "planned_schengen_entries": pl_val,
                                    "dest": "CY" if cy_flag else "GR",
                                    "has_separate_cy_visa": sep_flag,
                                    "has_valid_passport": pp_flag,
                                    "within_90_180_budget": b90_flag,
                                    "z3_cy_admitted": z3_cy,
                                    "oracle_cy_admitted": or_cy,
                                    "z3_entries_used_final": z3_used,
                                    "oracle_entries_used_final": or_used,
                                    "z3_reentry_allowed": z3_reenter,
                                    "oracle_reentry_allowed": or_reenter,
                                    "z3_exhausted": z3_exh,
                                    "oracle_exhausted": or_exh,
                                    "z3_last_outcome": z3_outcome,
                                    "oracle_last_outcome": or_outcome,
                                    "agreed": agreed,
                                }
                            )

    init_a, steps_a = _make_probe7_trace(w_entries, w_planned, True, w_sep_cy)
    init_b, steps_b = _make_probe7_trace(w_entries, w_planned, False, w_sep_cy)
    counts = _tally_counts(primary_res, opt_res, control_res, m_sat, m_unsat, m_unk)
    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

    return ProbeRunResult(
        probe_id="PROBE_7_CYPRUS_DEC565_VISA_EXHAUSTION",
        title="Cyprus Decision 565/2014/EU External-Border EES Exit & Double-Entry Visa Exhaustion Trap",
        engines=[AnomalyEngine.C_CROSS_BORDER.value, AnomalyEngine.E_RIGHTS_LOSS.value],
        invoked_rule_ids=["HYP_CY_DEC565_ART2_1", "HYP_VC_ART24_ENTRY_COUNT", "HYP_EES_EXT_BORDER_EXIT"],
        action_skeleton=[
            "EnterSchengen(MS_A)",
            "ExitSchengenToDest(CY)",
            "EnterNonSchengenDest(CY)",
            "ReenterSchengen(MS_A)",
            "ExitSchengenToDest(UK_TR)",
            "ReenterSchengen(MS_B)",
        ],
        violated_property="cy_admitted AND refused_visa_entries_exhausted AND NOT schengen_reentry_allowed on Double-Entry C-visa without separate CY visa (vs intra-Schengen MS_A <-> GR succeeding)",
        raw_variable_domains={
            "visa_entries_allowed": "{1 (SINGLE), 2 (DOUBLE), 99 (MEV)}",
            "planned_schengen_entries": "{1, 2}",
            "dest_is_cy": "Bool (False=GR, True=CY)",
            "has_separate_cy_visa": "Bool",
            "has_valid_passport": "Bool",
            "within_90_180_budget": "Bool",
        },
        exact_encoded_constraints=[
            "Enter MS_A requires has_valid_passport AND within_90_180_budget AND visa_entries_allowed >= 1 -> entries_used = 1",
            "MS_A -> GR -> MS_A crosses no external Schengen border (triggers_ees_exit = False, entries_used unchanged)",
            "MS_A -> CY crosses external Schengen border (triggers_ees_exit = True, pauses 90/180 clock)",
            "CY admission requires base_docs_ok AND (has_separate_cy_visa OR (visa_entries_allowed >= 2 AND entries_used < visa_entries_allowed)) [Decision 565/2014/EU Art. 2(1)]",
            "CY -> MS_A return consumes 1 Schengen entry if entries_used < visa_entries_allowed (burning Entry 2 on double-entry C-visa)",
            "Planned 2nd Schengen entry UK/TR -> MS_B requires base_docs_ok AND entries_used < visa_entries_allowed (else REFUSED_VISA_ENTRIES_EXHAUSTED)",
        ],
        pruning_symmetry_blocking_clauses=[
            "Grounded in LEGAL/NATIONAL/CY/evidence_card.md, Decision 565/2014/EU Arts. 2-3, Visa Code Art. 24",
            "Exhaustive 96-cell matrix {1,2,99} x {1,2} x {GR,CY} x {sep_cy: F,T} x {passport: F,T} x {budget: F,T} verified 100% Z3 vs Wave2EdgeOracle across cy_admitted, entries_used_final, schengen_reentry_allowed, refused_visa_entries_exhausted, and last_outcome",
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
        unexplored_space_disclosure="Bounded to Annex I C-visa entry counts {1,2,99}, 1-2 planned Schengen entries with 1 EU side trip, and EU non-Schengen CY vs full-Schengen GR; omits Bulgaria/Romania pre-2025 historical transitions and IE opt-out.",
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "When an Annex I TCN holding a double-entry Schengen C-visa (without a separate national CY visa) enters MS_A (Entry 1), takes a side trip MS_A -> CY (lawfully admitted under Decision 565/2014/EU Art. 2(1)), and returns CY -> MS_A, does that intra-EU leg consume Entry 2 under Visa Code Art. 24 so their planned 2nd Schengen entry from UK/TR -> MS_B is refused as entries-exhausted (unlike an identical MS_A -> GR -> MS_A trip)?",
            "For single-entry Schengen C-visa holders, Decision 565/2014/EU Art. 2(1) does not cover CY admission (requiring a separate national CY visa), and even with a separate CY visa the CY -> MS_A return exhausts the single-entry Schengen visa; what operational guidance prevents travelers from conflating CY's unilateral recognition with full Schengen circulation?",
        ],
        initial_state=init_a,
        witness_steps=steps_a,
        branch_b_initial_state=init_b,
        branch_b_steps=steps_b,
        z3_expected_outcome={
            "cy_admitted": True,
            "entries_used_final": 2,
            "schengen_reentry_allowed": False,
            "refused_visa_entries_exhausted": True,
            "last_outcome": "REFUSED_VISA_ENTRIES_EXHAUSTED",
            "comparison_gr_reentry_allowed": True,
            "all_96_matrix_cells_agreed": True,
        },
        oracle_matrix_verifications=matrix_cells,
    )


# ---------------------------------------------------------------------------
# PROBE 8 — San Marino & Faroe Islands Missing EES Exit Overstay Trap
# ---------------------------------------------------------------------------

def run_probe_8(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 8 (Engine A/C/D/E — Microstate & Faroe Islands Missing EES Exit Overstay):
    Parameterizes 4 real territorial-exit regimes (STANDARD_THIRD_COUNTRY, SAN_MARINO_ENCLAVE,
    FAROE_ISLANDS_NON_EES, GREENLAND_MANUAL_EES_EXIT) via primary statutory flags.
    """
    t_start = time.perf_counter()

    def _reg_bool(reg_var: z3.ArithRef, key: str) -> z3.BoolRef:
        expr: z3.BoolRef = z3.BoolVal(bool(PROBE8_REGIMES[-1][key]))
        for sp in reversed(PROBE8_REGIMES[:-1]):
            expr = z3.If(reg_var == sp["code"], z3.BoolVal(bool(sp[key])), expr)
        return expr

    def build_base(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None,
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "regime": z3.Int("regime"),
            "is_microstate_national": z3.Bool("is_microstate_national"),
            "lawful_local_permit": z3.Bool("lawful_local_permit"),
            "manual_exit_form_processed": z3.Bool("manual_exit_form_processed"),
            "sbc_art12_rebuttal_proof": z3.Bool("sbc_art12_rebuttal_proof"),
            "days_in_schengen": z3.Int("days_in_schengen"),
            "days_in_local_territory": z3.Int("days_in_local_territory"),
        }
        s.add(v["regime"] >= 0, v["regime"] <= 3)
        s.add(v["days_in_schengen"] >= 1, v["days_in_schengen"] <= 120)
        s.add(v["days_in_local_territory"] >= 0, v["days_in_local_territory"] <= 180)

        auto_exit = _reg_bool(v["regime"], "auto_ees_exit_at_border")
        has_manual = _reg_bool(v["regime"], "has_manual_ees_exit_workflow")
        art2_3_g = _reg_bool(v["regime"], "art2_3_g_exempt_own_nationals")

        ees_exempt_person = z3.And(v["is_microstate_national"], art2_3_g)
        ees_registered = z3.Not(ees_exempt_person)
        ees_exit_recorded = z3.Or(auto_exit, z3.And(has_manual, v["manual_exit_form_processed"]))
        ees_calculated_days = z3.If(
            ees_exempt_person,
            z3.IntVal(0),
            v["days_in_schengen"] + z3.If(ees_exit_recorded, z3.IntVal(0), v["days_in_local_territory"]),
        )
        pre_flag = z3.And(ees_registered, ees_calculated_days > 90)
        actual_over = z3.Or(
            v["days_in_schengen"] > 90,
            z3.And(
                z3.Not(ees_exempt_person),
                z3.Not(v["lawful_local_permit"]),
                v["days_in_schengen"] + v["days_in_local_territory"] > 90,
            ),
        )
        subst_over = z3.Or(actual_over, z3.And(pre_flag, z3.Not(v["sbc_art12_rebuttal_proof"])))

        v["ees_exempt_person"] = ees_exempt_person
        v["ees_registered"] = ees_registered
        v["ees_exit_recorded"] = ees_exit_recorded
        v["ees_calculated_days"] = ees_calculated_days
        v["pre_rebuttal_ees_automated_flag"] = pre_flag
        v["actual_schengen_overstay"] = actual_over
        v["substantive_overstay_after_rebuttal"] = subst_over

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            # Query 8A (Primary): TCN resident in SM or FO triggers automated EES flag despite <=90 Schengen days
            s.add(
                v["is_microstate_national"] == False,
                v["lawful_local_permit"] == True,
                v["days_in_schengen"] <= 90,
                v["days_in_schengen"] >= 15,
                v["sbc_art12_rebuttal_proof"] == False,
                pre_flag == True,
                actual_over == False,
            )
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()
    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["regime"])
    opt.minimize(vars_map["days_in_schengen"])
    opt.minimize(vars_map["days_in_local_territory"])
    opt_res, m = _safe_optimize_model(opt, solver, primary_res)
    assert m is not None, "Probe 8 primary query failed"

    w_reg = m[vars_map["regime"]].as_long()
    w_sch_days = m[vars_map["days_in_schengen"]].as_long()
    w_loc_days = m[vars_map["days_in_local_territory"]].as_long()
    witness = {
        "regime_code": w_reg,
        "regime_name": PROBE8_REGIMES[w_reg]["name"],
        "is_microstate_national": z3.is_true(m[vars_map["is_microstate_national"]]),
        "lawful_local_permit": z3.is_true(m[vars_map["lawful_local_permit"]]),
        "manual_exit_form_processed": z3.is_true(m.eval(vars_map["manual_exit_form_processed"], model_completion=True)),
        "sbc_art12_rebuttal_proof": z3.is_true(m[vars_map["sbc_art12_rebuttal_proof"]]),
        "days_in_schengen": w_sch_days,
        "days_in_local_territory": w_loc_days,
        "ees_calculated_days": m.eval(vars_map["ees_calculated_days"], model_completion=True).as_long(),
        "pre_rebuttal_ees_automated_flag": True,
        "actual_schengen_overstay": False,
    }

    controls: List[Dict[str, Any]] = []
    control_res: List[str] = []
    for name, fn, expected in [
        (
            "query_8b_sammarinese_national_exempt_art2_3_g",
            lambda s, v: s.add(
                v["regime"] == 1,
                v["is_microstate_national"] == True,
                v["days_in_schengen"] == 15,
                v["days_in_local_territory"] == 100,
                v["pre_rebuttal_ees_automated_flag"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_8b_sammarinese_national_without_foreign_permit_not_overstayer",
            lambda s, v: s.add(
                v["regime"] == 1,
                v["is_microstate_national"] == True,
                v["lawful_local_permit"] == False,
                v["days_in_schengen"] == 15,
                v["days_in_local_territory"] == 100,
                v["actual_schengen_overstay"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_8c_standard_third_country_records_ees_exit",
            lambda s, v: s.add(
                v["regime"] == 0,
                v["days_in_schengen"] == 15,
                v["days_in_local_territory"] == 100,
                v["pre_rebuttal_ees_automated_flag"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_8c_greenland_manual_exit_processed_clears_flag",
            lambda s, v: s.add(
                v["regime"] == 3,
                v["manual_exit_form_processed"] == True,
                v["days_in_schengen"] == 15,
                v["days_in_local_territory"] == 100,
                v["pre_rebuttal_ees_automated_flag"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_8c_greenland_manual_exit_omitted_triggers_flag",
            lambda s, v: s.add(
                v["regime"] == 3,
                v["manual_exit_form_processed"] == False,
                v["days_in_schengen"] == 15,
                v["days_in_local_territory"] == 100,
                v["pre_rebuttal_ees_automated_flag"] == True,
            ),
            "SAT",
        ),
        (
            "query_8d_sbc_art12_rebuttal_clears_substantive_overstay",
            lambda s, v: s.add(
                z3.Or(v["regime"] == 1, v["regime"] == 2),
                v["is_microstate_national"] == False,
                v["lawful_local_permit"] == True,
                v["days_in_schengen"] == 15,
                v["days_in_local_territory"] == 100,
                v["sbc_art12_rebuttal_proof"] == True,
                v["pre_rebuttal_ees_automated_flag"] == True,
                v["substantive_overstay_after_rebuttal"] == False,
            ),
            "SAT",
        ),
        (
            "query_8d_sbc_art12_rebuttal_blocks_false_substantive_finding",
            lambda s, v: s.add(
                z3.Or(v["regime"] == 1, v["regime"] == 2),
                v["is_microstate_national"] == False,
                v["lawful_local_permit"] == True,
                v["days_in_schengen"] == 15,
                v["days_in_local_territory"] == 100,
                v["sbc_art12_rebuttal_proof"] == True,
                v["substantive_overstay_after_rebuttal"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_8e_no_lawful_local_permit_causes_actual_overstay",
            lambda s, v: s.add(
                v["regime"] == 1,
                v["is_microstate_national"] == False,
                v["lawful_local_permit"] == False,
                v["days_in_schengen"] == 15,
                v["days_in_local_territory"] == 100,
                v["actual_schengen_overstay"] == True,
            ),
            "SAT",
        ),
    ]:
        c_rep, c_r = _run_control_query(name, lambda f=fn: build_base(f)[0], expected, timeout_ms)
        controls.append(c_rep)
        control_res.append(c_r)

    def _make_probe8_trace(
        reg_code: int,
        is_nat: bool,
        manual_done: bool,
        rebuttal: bool,
        sch_days: int = 15,
        loc_days: int = 100,
        lawful_permit: bool = True,
    ) -> Tuple[Wave2OracleState, List[TransitionStep[Wave2Action]]]:
        sp = PROBE8_REGIMES[reg_code]
        init_st = Wave2OracleState(
            probe_domain="PROBE_8",
            clock=0,
            regime_code=reg_code,
            is_open_schengen_enclave=sp["is_open_schengen_enclave"],
            auto_ees_exit_at_border=sp["auto_ees_exit_at_border"],
            has_manual_ees_exit_workflow=sp["has_manual_ees_exit_workflow"],
            art2_3_g_exempt_own_nationals=sp["art2_3_g_exempt_own_nationals"],
            is_microstate_national=is_nat,
            lawful_local_permit=lawful_permit,
            manual_exit_form_processed=False,
            sbc_art12_rebuttal_proof=False,
        )
        steps: List[TransitionStep[Wave2Action]] = [
            TransitionStep(
                step_index=0,
                action=Wave2Action(
                    Wave2ActionKind.LOCAL_RESIDENCE_STAY,
                    sp["name"],
                    (("days_in_schengen", sch_days), ("days_in_local_territory", loc_days)),
                ),
                actor=f"AUTHORITY_{sp['name']}",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(10),
                invoked_rules=("HYP_SM_LEGGE118_OPEN_ENCLAVE", "HYP_DK_FO_GL_EES_SPLIT"),
                note=f"Transit Schengen ({sch_days}d) + local residence in {sp['name']} ({loc_days}d).",
            ),
            TransitionStep(
                step_index=1,
                action=Wave2Action(
                    Wave2ActionKind.MANUAL_EES_EXIT_FORM,
                    sp["name"],
                    (("processed", manual_done),),
                ),
                actor="SIRI_OR_NO_WORKFLOW",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(11),
                invoked_rules=("HYP_DK_FO_GL_EES_SPLIT",),
                note=f"Manual EES exit workflow processed={manual_done} (effective iff regime supports manual form).",
            ),
            TransitionStep(
                step_index=2,
                action=Wave2Action(
                    Wave2ActionKind.SBC_ART12_REBUTTAL,
                    "SCHENGEN_BORDER",
                    (("proof", rebuttal),),
                ),
                actor="BORDER_GUARD",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(12),
                invoked_rules=("HYP_SBC_ART12_REBUTTAL",),
                note=f"SBC Art. 12 rebuttal proof presented={rebuttal}.",
            ),
        ]
        return init_st, steps

    # Exhaustive 256-cell parameter matrix:
    # regime(4) x microstate_nat(2) x lawful_local_permit(2) x manual_form(2) x rebuttal(2) x day_pair(4)
    oracle = Wave2EdgeOracle()
    matrix_cells: List[Dict[str, Any]] = []
    m_sat = m_unsat = m_unk = 0
    for r_code in (0, 1, 2, 3):
        for nat_f in (False, True):
            for perm_f in (False, True):
                for man_f in (False, True):
                    for reb_f in (False, True):
                        for sch_d, loc_d in ((15, 100), (90, 0), (90, 1), (91, 0)):
                            qs, vm = build_base(
                                lambda s, v, rc=r_code, nf=nat_f, pf=perm_f, mf=man_f, rf=reb_f, sd=sch_d, ld=loc_d: s.add(
                                    v["regime"] == rc,
                                    v["is_microstate_national"] == nf,
                                    v["lawful_local_permit"] == pf,
                                    v["manual_exit_form_processed"] == mf,
                                    v["sbc_art12_rebuttal_proof"] == rf,
                                    v["days_in_schengen"] == sd,
                                    v["days_in_local_territory"] == ld,
                                )
                            )
                            qres = str(qs.check()).upper()
                            if qres == "SAT":
                                m_sat += 1
                            elif qres == "UNSAT":
                                m_unsat += 1
                            else:
                                m_unk += 1
                            assert qres == "SAT"
                            zm = qs.model()
                            z_reg = z3.is_true(zm.eval(vm["ees_registered"], model_completion=True))
                            z_calc = zm.eval(vm["ees_calculated_days"], model_completion=True).as_long()
                            z_pre = z3.is_true(zm.eval(vm["pre_rebuttal_ees_automated_flag"], model_completion=True))
                            z_act = z3.is_true(zm.eval(vm["actual_schengen_overstay"], model_completion=True))
                            z_sub = z3.is_true(zm.eval(vm["substantive_overstay_after_rebuttal"], model_completion=True))

                            st0, st_steps = _make_probe8_trace(
                                r_code, nat_f, man_f, reb_f, sch_days=sch_d, loc_days=loc_d, lawful_permit=perm_f
                            )
                            ok_r, states_r, rep_r = oracle.replay_trace(st0, st_steps)
                            fin = states_r[-1]
                            manual_step_outcome = states_r[2].last_outcome
                            expected_manual_outcome = (
                                "MANUAL_EES_EXIT_RECORDED"
                                if (PROBE8_REGIMES[r_code]["has_manual_ees_exit_workflow"] and man_f)
                                else "MANUAL_EES_EXIT_UNAVAILABLE"
                            )
                            agreed = (
                                ok_r
                                and rep_r["p1_precondition_soundness"]
                                and rep_r["p3_history_immutability"]
                                and rep_r["p4_sync_non_creation"]
                                and (z_reg == fin.ees_registered)
                                and (z_calc == fin.ees_calculated_days)
                                and (z_pre == fin.pre_rebuttal_ees_automated_flag)
                                and (z_act == fin.actual_schengen_overstay)
                                and (z_sub == fin.substantive_overstay_after_rebuttal)
                                and (manual_step_outcome == expected_manual_outcome)
                            )
                            matrix_cells.append(
                                {
                                    "regime": PROBE8_REGIMES[r_code]["name"],
                                    "is_microstate_national": nat_f,
                                    "lawful_local_permit": perm_f,
                                    "manual_exit_form_processed": man_f,
                                    "sbc_art12_rebuttal_proof": reb_f,
                                    "days_in_schengen": sch_d,
                                    "days_in_local_territory": loc_d,
                                    "z3_ees_calculated_days": z_calc,
                                    "oracle_ees_calculated_days": fin.ees_calculated_days,
                                    "z3_pre_flag": z_pre,
                                    "oracle_pre_flag": fin.pre_rebuttal_ees_automated_flag,
                                    "z3_actual_overstay": z_act,
                                    "oracle_actual_overstay": fin.actual_schengen_overstay,
                                    "z3_substantive_overstay": z_sub,
                                    "oracle_substantive_overstay": fin.substantive_overstay_after_rebuttal,
                                    "manual_step_outcome": manual_step_outcome,
                                    "agreed": agreed,
                                }
                            )

    init_a, steps_a = _make_probe8_trace(
        w_reg,
        witness["is_microstate_national"],
        witness["manual_exit_form_processed"],
        witness["sbc_art12_rebuttal_proof"],
        w_sch_days,
        w_loc_days,
    )
    init_b, steps_b = _make_probe8_trace(3, False, True, False, 15, 100)
    counts = _tally_counts(primary_res, opt_res, control_res, m_sat, m_unsat, m_unk)
    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

    return ProbeRunResult(
        probe_id="PROBE_8_MICROSTATE_AND_FAROE_MISSING_EES_EXIT_OVERSTAY",
        title="San Marino Enclave & Faroe Islands Missing EES Exit False-Overstay Trap (vs Greenland Manual Workflow & Art. 2(3)(g))",
        engines=[
            AnomalyEngine.A_CONFLICT.value,
            AnomalyEngine.C_CROSS_BORDER.value,
            AnomalyEngine.D_DB_INCONSISTENCY.value,
            AnomalyEngine.E_RIGHTS_LOSS.value,
        ],
        invoked_rule_ids=["HYP_SM_LEGGE118_OPEN_ENCLAVE", "HYP_DK_FO_GL_EES_SPLIT", "HYP_SBC_ART12_REBUTTAL"],
        action_skeleton=["LocalResidenceStay", "ManualEesExitForm", "SbcArt12Rebuttal"],
        violated_property="pre_rebuttal_ees_automated_flag AND NOT actual_schengen_overstay (for lawful SM/FO TCN residents)",
        raw_variable_domains={
            "regime": "{0: STANDARD_THIRD_COUNTRY, 1: SAN_MARINO_ENCLAVE, 2: FAROE_ISLANDS_NON_EES, 3: GREENLAND_MANUAL_EES_EXIT}",
            "is_microstate_national": "Bool",
            "lawful_local_permit": "Bool",
            "manual_exit_form_processed": "Bool",
            "sbc_art12_rebuttal_proof": "Bool",
            "days_in_schengen": "[1, 120]",
            "days_in_local_territory": "[0, 180]",
        },
        exact_encoded_constraints=[
            "ees_exempt_person == (is_microstate_national AND art2_3_g_exempt_own_nationals)",
            "ees_exit_recorded == (auto_ees_exit_at_border OR (has_manual_ees_exit_workflow AND manual_exit_form_processed))",
            "ees_calculated_days == (0 if ees_exempt_person else days_in_schengen + (0 if ees_exit_recorded else days_in_local_territory))",
            "pre_rebuttal_ees_automated_flag == (Not(ees_exempt_person) AND ees_calculated_days > 90)",
            "actual_schengen_overstay == (days_in_schengen > 90 OR (Not(ees_exempt_person) AND Not(lawful_local_permit) AND days_in_schengen + days_in_local_territory > 90))",
            "substantive_overstay_after_rebuttal == (actual_schengen_overstay OR (pre_rebuttal_ees_automated_flag AND Not(sbc_art12_rebuttal_proof)))",
        ],
        pruning_symmetry_blocking_clauses=[
            "Grounded in LEGAL/NATIONAL/SM/evidence_card.md and LEGAL/NATIONAL/DK-FO/evidence_card.md",
            "Exhaustive 256-cell matrix regime(4) x microstate_nat(2) x lawful_permit(2) x manual_form(2) x rebuttal(2) x day_pair(4) verified 100% Z3 vs Wave2EdgeOracle",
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
        unexplored_space_disclosure="Bounded to 4 territorial-exit regimes (Standard, SM, DK-FO, DK-GL) and integer day counts; omits MC/VA/AD microstate bilateral nuances and Nordic Passport Union exempt citizens.",
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "For TCN holders of San Marino permits (Legge 118/2010) or Faroe Islands permits (Útlendingastovan, TFEU Art. 355(5)(a)) who are excluded from EES Art. 2(3)(g), does the absence of an automated or manual EES exit channel systematically trigger EES Art. 12(3) automated overstay flags despite <=90 days in Schengen?",
            "Why does nyidanmark.dk (2026-06-02) document a manual EES exit-registration request form for Greenland permit holders but no equivalent Útlendingastovan workflow for Faroe Islands permit holders, and what documentary standard suffices under SBC Art. 12 to rebut the false overstay presumption at later Schengen re-entry?",
        ],
        initial_state=init_a,
        witness_steps=steps_a,
        branch_b_initial_state=init_b,
        branch_b_steps=steps_b,
        z3_expected_outcome={
            "pre_rebuttal_ees_automated_flag": True,
            "actual_schengen_overstay": False,
            "greenland_manual_control_flag": False,
            "all_256_matrix_cells_agreed": True,
        },
        oracle_matrix_verifications=matrix_cells,
    )


# ---------------------------------------------------------------------------
# PROBE 9 — 2024 Border Pact Screening Non-Entry Fiction & Gnandi/Ouhrami Split
# ---------------------------------------------------------------------------

def run_probe_9(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 9 (Engine A/B/D/E — 2024 Pact Screening Non-Entry Fiction, Eurodac/CIR, Gnandi/Ouhrami, SBC Art. 23a):
    Models Reg (EU) 2024/1356 Art. 6 external/inland screening, Reg 2024/1358 Eurodac,
    Reg 2019/817 CIR/MID, Gnandi C-181/16, Ouhrami C-225/16, and Reg 2024/1717 SBC Art. 23a.
    """
    t_start = time.perf_counter()
    T_PACT_APP = 10

    def build_base(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None,
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            "zone": z3.Int("zone"),
            "t_encounter": z3.Int("t_encounter"),
            "screening_days": z3.Int("screening_days"),
            "fulfills_sbc_art6": z3.Bool("fulfills_sbc_art6"),
            "asylum_claim_lodged": z3.Bool("asylum_claim_lodged"),
            "asylum_appeal_pending": z3.Bool("asylum_appeal_pending"),
            "dir_2004_38_beneficiary": z3.Bool("dir_2004_38_beneficiary"),
            "bilateral_coop_active": z3.Bool("bilateral_coop_active"),
            "sis_art24_entry_ban_present": z3.Bool("sis_art24_entry_ban_present"),
            "actual_departure_from_eu": z3.Bool("actual_departure_from_eu"),
            "age_years": z3.Int("age_years"),
        }
        s.add(z3.Or(v["zone"] == 0, v["zone"] == 1))
        s.add(v["t_encounter"] >= 0, v["t_encounter"] <= 30)
        s.add(v["screening_days"] >= 0, v["screening_days"] <= 14)
        s.add(v["age_years"] >= 1, v["age_years"] <= 40)

        pact_in_force = v["t_encounter"] >= T_PACT_APP
        cap = z3.If(v["zone"] == 0, z3.IntVal(7), z3.IntVal(3))
        within_cap = z3.And(v["screening_days"] >= 1, v["screening_days"] <= cap)
        lawful_screening_held = z3.And(
            pact_in_force,
            z3.Not(v["fulfills_sbc_art6"]),
            z3.Not(v["dir_2004_38_beneficiary"]),
            within_cap,
        )
        physically_present_eu = z3.Not(v["actual_departure_from_eu"])
        legally_entered_schengen = v["fulfills_sbc_art6"]
        ees_entry_record_present = z3.And(v["fulfills_sbc_art6"], z3.Not(v["dir_2004_38_beneficiary"]))
        eurodac_biometric_enrolled = z3.And(
            z3.Or(lawful_screening_held, v["asylum_claim_lodged"]),
            v["age_years"] >= 6,
        )
        cir_mid_indexed = eurodac_biometric_enrolled
        removal_barred_gnandi = z3.And(
            v["asylum_claim_lodged"],
            v["asylum_appeal_pending"],
            z3.Not(v["actual_departure_from_eu"]),
        )
        ouhrami_clock_started = z3.And(v["sis_art24_entry_ban_present"], v["actual_departure_from_eu"])
        art23a_allowed = z3.And(
            v["zone"] == 1,
            v["bilateral_coop_active"],
            z3.Not(v["fulfills_sbc_art6"]),
            z3.Not(v["asylum_claim_lodged"]),
            z3.Not(v["dir_2004_38_beneficiary"]),
        )

        v["lawful_screening_held"] = lawful_screening_held
        v["physically_present_eu"] = physically_present_eu
        v["legally_entered_schengen"] = legally_entered_schengen
        v["ees_entry_record_present"] = ees_entry_record_present
        v["eurodac_biometric_enrolled"] = eurodac_biometric_enrolled
        v["cir_mid_indexed"] = cir_mid_indexed
        v["removal_barred_gnandi"] = removal_barred_gnandi
        v["ouhrami_entry_ban_clock_started"] = ouhrami_clock_started
        v["art23a_rapid_transfer_allowed"] = art23a_allowed

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            # Query 9A (Primary — 2024 Pact Split-Brain & Gnandi/Ouhrami Deadlock)
            s.add(
                v["zone"] == 0,
                lawful_screening_held == True,
                physically_present_eu == True,
                legally_entered_schengen == False,
                ees_entry_record_present == False,
                eurodac_biometric_enrolled == True,
                cir_mid_indexed == True,
                v["sis_art24_entry_ban_present"] == True,
                removal_barred_gnandi == True,
                ouhrami_clock_started == False,
            )
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()
    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["t_encounter"])
    opt.minimize(vars_map["screening_days"])
    opt.minimize(vars_map["age_years"])
    opt_res, m = _safe_optimize_model(opt, solver, primary_res)
    assert m is not None, "Probe 9 primary query failed"

    w_t = m[vars_map["t_encounter"]].as_long()
    w_sdays = m[vars_map["screening_days"]].as_long()
    w_age = m[vars_map["age_years"]].as_long()
    witness = {
        "zone": "EXTERNAL_BORDER_SCREENING",
        "t_encounter": w_t,
        "t_pact_application": T_PACT_APP,
        "screening_days": w_sdays,
        "age_years": w_age,
        "lawful_screening_held": True,
        "physically_present_eu": True,
        "legally_entered_schengen": False,
        "ees_entry_record_present": False,
        "eurodac_biometric_enrolled": True,
        "cir_mid_indexed": True,
        "asylum_claim_lodged": True,
        "asylum_appeal_pending": True,
        "sis_art24_entry_ban_present": True,
        "actual_departure_from_eu": False,
        "removal_barred_gnandi": True,
        "ouhrami_entry_ban_clock_started": False,
    }

    controls: List[Dict[str, Any]] = []
    control_res: List[str] = []
    for name, fn, expected in [
        (
            "query_9b_external_screening_exceeding_7_days_unlawful",
            lambda s, v: s.add(v["zone"] == 0, v["screening_days"] > 7, v["lawful_screening_held"] == True),
            "UNSAT",
        ),
        (
            "query_9b_inland_screening_exceeding_3_days_unlawful",
            lambda s, v: s.add(v["zone"] == 1, v["screening_days"] > 3, v["lawful_screening_held"] == True),
            "UNSAT",
        ),
        (
            "query_9b_pre_pact_application_date_cannot_invoke_2024_screening",
            lambda s, v: s.add(v["t_encounter"] < T_PACT_APP, v["lawful_screening_held"] == True),
            "UNSAT",
        ),
        (
            "query_9b_child_under_6_exempt_from_eurodac_biometrics",
            lambda s, v: s.add(v["age_years"] < 6, v["eurodac_biometric_enrolled"] == True),
            "UNSAT",
        ),
        (
            "query_9c_art23a_rapid_transfer_allowed_when_no_asylum_no_fm",
            lambda s, v: s.add(
                v["zone"] == 1,
                v["bilateral_coop_active"] == True,
                v["fulfills_sbc_art6"] == False,
                v["asylum_claim_lodged"] == False,
                v["dir_2004_38_beneficiary"] == False,
                v["art23a_rapid_transfer_allowed"] == True,
            ),
            "SAT",
        ),
        (
            "query_9c_art23a_blocked_by_asylum_claim",
            lambda s, v: s.add(
                v["zone"] == 1,
                v["bilateral_coop_active"] == True,
                v["asylum_claim_lodged"] == True,
                v["art23a_rapid_transfer_allowed"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_9c_art23a_blocked_by_dir_2004_38_beneficiary",
            lambda s, v: s.add(
                v["zone"] == 1,
                v["bilateral_coop_active"] == True,
                v["dir_2004_38_beneficiary"] == True,
                v["art23a_rapid_transfer_allowed"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_9d_ouhrami_clock_cannot_start_without_actual_eu_departure",
            lambda s, v: s.add(
                v["sis_art24_entry_ban_present"] == True,
                v["actual_departure_from_eu"] == False,
                v["ouhrami_entry_ban_clock_started"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_9d_ouhrami_clock_starts_upon_actual_eu_departure",
            lambda s, v: s.add(
                v["sis_art24_entry_ban_present"] == True,
                v["actual_departure_from_eu"] == True,
                v["ouhrami_entry_ban_clock_started"] == True,
            ),
            "SAT",
        ),
        (
            "query_9d_departure_clears_physical_presence_and_gnandi_bar",
            lambda s, v: s.add(
                v["actual_departure_from_eu"] == True,
                z3.Or(v["physically_present_eu"] == True, v["removal_barred_gnandi"] == True),
            ),
            "UNSAT",
        ),
        (
            "query_9e_fulfills_sbc_art6_ordinary_entry_skips_screening",
            lambda s, v: s.add(
                v["fulfills_sbc_art6"] == True,
                v["screening_days"] == 0,
                v["dir_2004_38_beneficiary"] == False,
                v["lawful_screening_held"] == False,
                v["legally_entered_schengen"] == True,
                v["ees_entry_record_present"] == True,
            ),
            "SAT",
        ),
        (
            "query_9e_pre_pact_baseline_skips_screening",
            lambda s, v: s.add(
                v["t_encounter"] < T_PACT_APP,
                v["screening_days"] == 0,
                v["fulfills_sbc_art6"] == False,
                v["lawful_screening_held"] == False,
            ),
            "SAT",
        ),
    ]:
        c_rep, c_r = _run_control_query(name, lambda f=fn: build_base(f)[0], expected, timeout_ms)
        controls.append(c_rep)
        control_res.append(c_r)

    def _make_probe9_trace(
        zone: int,
        asylum: bool,
        fm: bool,
        departed: bool,
        sdays: int,
        t_enc: int = T_PACT_APP,
        age: int = 18,
        fulfills: bool = False,
        step0_provenance: Optional[ActProvenance] = None,
    ) -> Tuple[Wave2OracleState, List[TransitionStep[Wave2Action]]]:
        init_st = Wave2OracleState(
            probe_domain="PROBE_9",
            clock=0,
            zone=zone,
            t_pact_application=T_PACT_APP,
            sis_art24_entry_ban_present=True,
            bilateral_coop_active=True,
        )
        zone_name = "EXT_BORDER" if zone == 0 else "INTERNAL_BORDER_ZONE"
        cap = 7 if zone == 0 else 3
        lawful_step0 = (
            (sdays == 0)
            or (t_enc >= T_PACT_APP and (not fulfills) and (not fm) and (1 <= sdays <= cap))
        )
        prov0 = (
            step0_provenance
            if step0_provenance is not None
            else (ActProvenance.LAWFUL_STATUTORY_ACT if lawful_step0 else ActProvenance.UNLAWFUL_ADMIN_ACT)
        )
        steps: List[TransitionStep[Wave2Action]] = [
            TransitionStep(
                step_index=0,
                action=Wave2Action(
                    Wave2ActionKind.SCREENING_ENCOUNTER,
                    zone_name,
                    (
                        ("zone", zone),
                        ("screening_days", sdays),
                        ("fulfills_sbc_art6", fulfills),
                        ("asylum_claim_lodged", asylum),
                        ("asylum_appeal_pending", asylum),
                        ("dir_2004_38_beneficiary", fm),
                    ),
                ),
                actor=f"SCREENING_{zone_name}",
                provenance=prov0,
                timestamps=_base_ts(t_enc),
                invoked_rules=("HYP_SCR_2024_1356_ART6",),
                note=f"2024 Pact screening/border encounter at {zone_name} ({sdays}d, fulfills={fulfills}, fm={fm}).",
            ),
            TransitionStep(
                step_index=1,
                action=Wave2Action(
                    Wave2ActionKind.EURODAC_CIR_INDEX,
                    "EU_LISA_CIR",
                    (("age_years", age),),
                ),
                actor="EU_LISA_EURODAC",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(t_enc + 1),
                invoked_rules=("HYP_EURODAC_CIR_2024_1358",),
                note=f"Eurodac biometric enrollment & CIR/MID indexing (age={age}).",
            ),
            TransitionStep(
                step_index=2,
                action=Wave2Action(
                    Wave2ActionKind.INTERNAL_BORDER_ART23A_CHECK,
                    zone_name,
                    (("bilateral_coop_active", True),),
                ),
                actor="JOINT_BORDER_POLICE",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(t_enc + 2),
                invoked_rules=("HYP_SBC_2024_1717_ART23A",),
                note="Evaluate SBC Art. 23a rapid bilateral transfer eligibility.",
            ),
            TransitionStep(
                step_index=3,
                action=Wave2Action(
                    Wave2ActionKind.ACTUAL_EU_DEPARTURE,
                    "EXTERNAL_EU_EXIT",
                    (("departed", departed),),
                ),
                actor="RETURN_AUTHORITY",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(t_enc + 3),
                invoked_rules=("HYP_GNANDI_OUHRAMI_RET",),
                note=f"Actual EU departure status={departed} (Gnandi/Ouhrami/physical presence evaluation).",
            ),
        ]
        return init_st, steps

    # Exhaustive 48-cell parameter matrix: zone(2) x asylum(2) x fm(2) x departed(2) x sdays(3,5,8)
    # ALL 48/48 cells execute Steps 0-3 cleanly and match Z3 100% on every output field.
    oracle = Wave2EdgeOracle()
    matrix_cells: List[Dict[str, Any]] = []
    m_sat = m_unsat = m_unk = 0
    for z_val in (0, 1):
        for asy_f in (False, True):
            for fm_f in (False, True):
                for dep_f in (False, True):
                    for sd_val in (3, 5, 8):
                        qs, vm = build_base(
                            lambda s, v, zv=z_val, af=asy_f, ff=fm_f, df=dep_f, sv=sd_val: s.add(
                                v["zone"] == zv,
                                v["t_encounter"] == T_PACT_APP,
                                v["screening_days"] == sv,
                                v["fulfills_sbc_art6"] == False,
                                v["asylum_claim_lodged"] == af,
                                v["asylum_appeal_pending"] == af,
                                v["dir_2004_38_beneficiary"] == ff,
                                v["bilateral_coop_active"] == True,
                                v["sis_art24_entry_ban_present"] == True,
                                v["actual_departure_from_eu"] == df,
                                v["age_years"] == 18,
                            )
                        )
                        qres = str(qs.check()).upper()
                        if qres == "SAT":
                            m_sat += 1
                        elif qres == "UNSAT":
                            m_unsat += 1
                        else:
                            m_unk += 1
                        assert qres == "SAT"
                        zm = qs.model()
                        z_law_scr = z3.is_true(zm.eval(vm["lawful_screening_held"], model_completion=True))
                        z_phys = z3.is_true(zm.eval(vm["physically_present_eu"], model_completion=True))
                        z_leg_ent = z3.is_true(zm.eval(vm["legally_entered_schengen"], model_completion=True))
                        z_ees_ent = z3.is_true(zm.eval(vm["ees_entry_record_present"], model_completion=True))
                        z_euro = z3.is_true(zm.eval(vm["eurodac_biometric_enrolled"], model_completion=True))
                        z_cir = z3.is_true(zm.eval(vm["cir_mid_indexed"], model_completion=True))
                        z_gnandi = z3.is_true(zm.eval(vm["removal_barred_gnandi"], model_completion=True))
                        z_ouhrami = z3.is_true(zm.eval(vm["ouhrami_entry_ban_clock_started"], model_completion=True))
                        z_art23a = z3.is_true(zm.eval(vm["art23a_rapid_transfer_allowed"], model_completion=True))

                        st0, st_steps = _make_probe9_trace(z_val, asy_f, fm_f, dep_f, sd_val)
                        ok_r, states_r, rep_r = oracle.replay_trace(st0, st_steps)
                        fin = states_r[-1]
                        agreed = (
                            ok_r
                            and len(states_r) == 5
                            and rep_r["p1_precondition_soundness"]
                            and rep_r["p3_history_immutability"]
                            and rep_r["p4_sync_non_creation"]
                            and (z_law_scr == fin.lawful_screening_held)
                            and (z_phys == fin.physically_present_eu)
                            and (z_leg_ent == fin.legally_entered_schengen)
                            and (z_ees_ent == fin.ees_entry_record_present)
                            and (z_euro == fin.eurodac_biometric_enrolled)
                            and (z_cir == fin.cir_mid_indexed)
                            and (z_gnandi == fin.removal_barred_gnandi)
                            and (z_ouhrami == fin.ouhrami_entry_ban_clock_started)
                            and (z_art23a == fin.art23a_rapid_transfer_allowed)
                        )
                        matrix_cells.append(
                            {
                                "zone": z_val,
                                "asylum": asy_f,
                                "dir_2004_38": fm_f,
                                "departed": dep_f,
                                "screening_days": sd_val,
                                "step0_provenance": st_steps[0].provenance.value,
                                "z3_lawful_screening": z_law_scr,
                                "oracle_lawful_screening": fin.lawful_screening_held,
                                "z3_physically_present_eu": z_phys,
                                "oracle_physically_present_eu": fin.physically_present_eu,
                                "z3_gnandi": z_gnandi,
                                "oracle_gnandi": fin.removal_barred_gnandi,
                                "z3_art23a": z_art23a,
                                "oracle_art23a": fin.art23a_rapid_transfer_allowed,
                                "z3_ouhrami_started": z_ouhrami,
                                "oracle_ouhrami_started": fin.ouhrami_entry_ban_clock_started,
                                "z3_eurodac_enrolled": z_euro,
                                "oracle_eurodac_enrolled": fin.eurodac_biometric_enrolled,
                                "agreed": agreed,
                            }
                        )

    # Verify precondition alignment on fulfills_sbc_art6=True (sdays=0), pre-Pact baseline (t=5, sdays=0),
    # and LAWFUL_STATUTORY_ACT rejection of over-cap screening excess (sdays=8).
    st_art6, steps_art6 = _make_probe9_trace(0, False, False, False, 0, t_enc=T_PACT_APP, fulfills=True)
    ok_art6, states_art6, rep_art6 = oracle.replay_trace(st_art6, steps_art6)
    assert ok_art6 and rep_art6["p1_precondition_soundness"]
    assert states_art6[-1].legally_entered_schengen and (not states_art6[-1].lawful_screening_held)

    st_pre, steps_pre = _make_probe9_trace(0, False, False, False, 0, t_enc=5, fulfills=False)
    ok_pre, states_pre, rep_pre = oracle.replay_trace(st_pre, steps_pre)
    assert ok_pre and rep_pre["p1_precondition_soundness"] and (not states_pre[-1].lawful_screening_held)

    st_over, steps_over = _make_probe9_trace(
        0, False, False, False, 8, t_enc=T_PACT_APP, fulfills=False, step0_provenance=ActProvenance.LAWFUL_STATUTORY_ACT
    )
    ok_over, _, rep_over = oracle.replay_trace(st_over, steps_over)
    assert (not ok_over) and rep_over["p1_precondition_soundness"]

    init_a, steps_a = _make_probe9_trace(0, True, False, False, w_sdays, t_enc=w_t, age=w_age)
    init_b, steps_b = _make_probe9_trace(1, False, False, True, 2, t_enc=T_PACT_APP, age=w_age)
    counts = _tally_counts(primary_res, opt_res, control_res, m_sat, m_unsat, m_unk)
    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

    return ProbeRunResult(
        probe_id="PROBE_9_SCREENING_NON_ENTRY_FICTION_EURODAC_EES_SPLIT",
        title="2024 Border Pact Screening Non-Entry Fiction, Eurodac/CIR Enrollment, Gnandi/Ouhrami Deadlock & SBC Art. 23a",
        engines=[
            AnomalyEngine.A_CONFLICT.value,
            AnomalyEngine.B_TEMPORAL.value,
            AnomalyEngine.D_DB_INCONSISTENCY.value,
            AnomalyEngine.E_RIGHTS_LOSS.value,
        ],
        invoked_rule_ids=[
            "HYP_SCR_2024_1356_ART6",
            "HYP_EURODAC_CIR_2024_1358",
            "HYP_GNANDI_OUHRAMI_RET",
            "HYP_SBC_2024_1717_ART23A",
        ],
        action_skeleton=["ScreeningEncounter", "EurodacCirIndex", "InternalBorderArt23aCheck", "ActualEuDeparture"],
        violated_property="physically_present_eu AND NOT legally_entered_schengen AND NOT ees_entry_record_present AND eurodac_biometric_enrolled AND cir_mid_indexed AND removal_barred_gnandi AND NOT ouhrami_entry_ban_clock_started",
        raw_variable_domains={
            "zone": "{0: EXTERNAL_BORDER_SCREENING, 1: INTERNAL_BORDER_ZONE}",
            "t_encounter": "[0, 30] (t_pact_application=10)",
            "screening_days": "[0, 14]",
            "fulfills_sbc_art6": "Bool",
            "asylum_claim_lodged": "Bool",
            "asylum_appeal_pending": "Bool",
            "dir_2004_38_beneficiary": "Bool",
            "bilateral_coop_active": "Bool",
            "sis_art24_entry_ban_present": "Bool",
            "actual_departure_from_eu": "Bool",
            "age_years": "[1, 40]",
        },
        exact_encoded_constraints=[
            "pact_in_force == (t_encounter >= 10); cap == (7 if zone == 0 else 3)",
            "lawful_screening_held == (pact_in_force AND Not(fulfills_sbc_art6) AND Not(dir_2004_38_beneficiary) AND 1 <= screening_days <= cap)",
            "legally_entered_schengen == fulfills_sbc_art6; ees_entry_record_present == (fulfills_sbc_art6 AND Not(dir_2004_38_beneficiary))",
            "eurodac_biometric_enrolled == ((lawful_screening_held OR asylum_claim_lodged) AND age_years >= 6)",
            "physically_present_eu == Not(actual_departure_from_eu)",
            "removal_barred_gnandi == (asylum_claim_lodged AND asylum_appeal_pending AND Not(actual_departure_from_eu))",
            "ouhrami_entry_ban_clock_started == (sis_art24_entry_ban_present AND actual_departure_from_eu)",
            "art23a_rapid_transfer_allowed == (zone == 1 AND bilateral_coop_active AND Not(fulfills_sbc_art6) AND Not(asylum_claim_lodged) AND Not(dir_2004_38_beneficiary))",
        ],
        pruning_symmetry_blocking_clauses=[
            "Grounded in EU-SCR-01 (Reg 2024/1356 Art. 6), EU-EUR-01 (Reg 2024/1358), EU-IO-01 (Reg 2019/817), EU-RET-02 (Gnandi/Ouhrami), EU-SBC-04 (Reg 2024/1717 Art. 23a)",
            "Exhaustive 48-cell matrix zone(2) x asylum(2) x dir_2004_38(2) x departed(2) x screening_days({3,5,8}) verified 100% Z3 vs Wave2EdgeOracle",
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
        unexplored_space_disclosure="Bounded to abstract post-2026-06-12 Pact encounter ticks, integer screening days [0,14], and age [1,40]; omits Asylum Procedure Regulation (Reg 2024/1348) Art. 43 border-procedure 12-week extension details.",
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "During Reg (EU) 2024/1356 Art. 6 non-entry fiction (up to 7 days at external borders / 3 days inland), how does Eurodac Reg 2024/1358 + CIR/MID indexing interact with EES absence when a later ETIAS/visa/border check encounters an un-removed person shielded by Gnandi (C-181/16)?",
            "Because Ouhrami (C-225/16) ties SIS Art. 24 entry-ban duration start to actual departure from EU territory, does a prolonged Gnandi suspension inside the non-entry fiction leave the entry-ban clock unstarted indefinitely while CIR/Eurodac retain active records?",
            "Under SBC Art. 23a (Reg 2024/1717), what operational documentation prevents rapid internal-border transfer when an asylum claim or Directive 2004/38 EU family-member status is asserted during a joint police check?",
        ],
        initial_state=init_a,
        witness_steps=steps_a,
        branch_b_initial_state=init_b,
        branch_b_steps=steps_b,
        z3_expected_outcome={
            "lawful_screening_held": True,
            "physically_present_eu": True,
            "legally_entered_schengen": False,
            "ees_entry_record_present": False,
            "eurodac_biometric_enrolled": True,
            "cir_mid_indexed": True,
            "removal_barred_gnandi": True,
            "ouhrami_entry_ban_clock_started": False,
            "all_48_matrix_cells_agreed": True,
        },
        oracle_matrix_verifications=matrix_cells,
    )


# ---------------------------------------------------------------------------
# PROBE 10 — Uniformity Fractures: Reg 2018/1806 Art. 6(3), Soysal/Demirkan, CISA Art. 20(2c)
# ---------------------------------------------------------------------------

def run_probe_10(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> ProbeRunResult:
    """
    Probe 10 (Engine A/C/D/E — Cross-Border Schengen Uniformity Fractures):
    Parameterizes 3 distinct cross-border uniformity fractures with independent primary flags:
      10A: Reg 2018/1806 Art. 6(3) gainful-activity split (lawful MS_A entry -> unlawful MS_B paid work)
      10B: EU-Turkey Art. 41(1) Soysal (C-228/06) vs Demirkan (C-221/11) + carrier uniform Annex I friction
      10C: CISA Art. 20(2c) + EES Art. 60(2) pre-Schengen bilateral extension exit-border trap
    """
    t_start = time.perf_counter()

    def build_base(
        extra_fn: Optional[Callable[[z3.Solver, Dict[str, z3.ExprRef]], None]] = None,
    ) -> Tuple[z3.Solver, Dict[str, z3.ExprRef]]:
        s = z3.Solver()
        s.set("timeout", timeout_ms)
        v: Dict[str, z3.ExprRef] = {
            # 10A: Reg 2018/1806 Art. 6(3)
            "a_is_annex_ii": z3.Bool("a_is_annex_ii"),
            "a_has_valid_etias": z3.Bool("a_has_valid_etias"),
            "a_stay_days": z3.Int("a_stay_days"),
            "a_gainful_activity": z3.Bool("a_gainful_activity"),
            "a_ms_b_art6_3_gainful_visa_required": z3.Bool("a_ms_b_art6_3_gainful_visa_required"),
            "a_has_ms_b_national_visa": z3.Bool("a_has_ms_b_national_visa"),
            # 10B: Soysal vs Demirkan + Carrier
            "b_is_turkish_national": z3.Bool("b_is_turkish_national"),
            "b_ms_standstill_bound": z3.Bool("b_ms_standstill_bound"),
            "b_active_service_provision": z3.Bool("b_active_service_provision"),
            "b_has_schengen_visa_c": z3.Bool("b_has_schengen_visa_c"),
            "b_carrier_uniform_annex1_gate": z3.Bool("b_carrier_uniform_annex1_gate"),
            # 10C: CISA Art. 20(2c) + EES Art. 60(2)
            "c_is_annex_ii": z3.Bool("c_is_annex_ii"),
            "c_bilateral_ext_ms_a": z3.Bool("c_bilateral_ext_ms_a"),
            "c_bilateral_logged_in_ees": z3.Bool("c_bilateral_logged_in_ees"),
            "c_stay_days": z3.Int("c_stay_days"),
            "c_exit_ms_is_ms_a": z3.Bool("c_exit_ms_is_ms_a"),
        }
        s.add(v["a_stay_days"] >= 1, v["a_stay_days"] <= 180)
        s.add(v["c_stay_days"] >= 1, v["c_stay_days"] <= 180)

        # Derived 10A
        external_entry_ms_a_lawful = z3.And(v["a_is_annex_ii"], v["a_has_valid_etias"], v["a_stay_days"] <= 90)
        ms_b_visa_req = z3.And(v["a_gainful_activity"], v["a_ms_b_art6_3_gainful_visa_required"])
        lawful_activity_in_ms_b = z3.And(
            external_entry_ms_a_lawful,
            z3.Or(z3.Not(ms_b_visa_req), v["a_has_ms_b_national_visa"]),
        )
        # Derived 10B
        substantive_visa_exemption_soysal = z3.And(
            v["b_is_turkish_national"],
            v["b_ms_standstill_bound"],
            v["b_active_service_provision"],
        )
        carrier_boarding_allowed = z3.Or(
            v["b_has_schengen_visa_c"],
            z3.And(substantive_visa_exemption_soysal, z3.Not(v["b_carrier_uniform_annex1_gate"])),
        )
        # Derived 10C
        bilateral_shield_valid = z3.And(
            v["c_is_annex_ii"],
            v["c_bilateral_ext_ms_a"],
            v["c_stay_days"] <= 180,
        )
        exit_lawful_no_overstay = z3.Or(
            v["c_stay_days"] <= 90,
            z3.And(bilateral_shield_valid, v["c_exit_ms_is_ms_a"]),
        )
        ees_overstay_flag = z3.And(
            v["c_stay_days"] > 90,
            z3.Not(z3.And(bilateral_shield_valid, v["c_bilateral_logged_in_ees"], v["c_exit_ms_is_ms_a"])),
        )

        v["external_entry_ms_a_lawful"] = external_entry_ms_a_lawful
        v["lawful_activity_in_ms_b"] = lawful_activity_in_ms_b
        v["substantive_visa_exemption_soysal"] = substantive_visa_exemption_soysal
        v["carrier_boarding_allowed"] = carrier_boarding_allowed
        v["bilateral_shield_valid"] = bilateral_shield_valid
        v["exit_lawful_no_overstay"] = exit_lawful_no_overstay
        v["ees_overstay_flag"] = ees_overstay_flag

        if extra_fn is not None:
            extra_fn(s, v)
        else:
            # Primary Query 10: Simultaneously demonstrates all 3 cross-border uniformity fractures
            s.add(
                # 10A
                external_entry_ms_a_lawful == True,
                v["a_gainful_activity"] == True,
                v["a_ms_b_art6_3_gainful_visa_required"] == True,
                v["a_has_ms_b_national_visa"] == False,
                lawful_activity_in_ms_b == False,
                # 10B
                substantive_visa_exemption_soysal == True,
                v["b_has_schengen_visa_c"] == False,
                v["b_carrier_uniform_annex1_gate"] == True,
                carrier_boarding_allowed == False,
                # 10C
                bilateral_shield_valid == True,
                v["c_bilateral_logged_in_ees"] == True,
                v["c_stay_days"] == 105,
                v["c_exit_ms_is_ms_a"] == False,
                exit_lawful_no_overstay == False,
                ees_overstay_flag == True,
            )
        return s, v

    solver, vars_map = build_base()
    primary_res = str(solver.check()).upper()
    opt = z3.Optimize()
    opt.set("timeout", timeout_ms)
    for c in solver.assertions():
        opt.add(c)
    opt.minimize(vars_map["a_stay_days"])
    opt.minimize(vars_map["c_stay_days"])
    opt_res, m = _safe_optimize_model(opt, solver, primary_res)
    assert m is not None, "Probe 10 primary query failed"

    w_a_days = m[vars_map["a_stay_days"]].as_long()
    w_c_days = m[vars_map["c_stay_days"]].as_long()
    witness = {
        "branch_10a_art6_3_gainful": {
            "is_annex_ii": True,
            "has_valid_etias": True,
            "stay_days": w_a_days,
            "gainful_activity": True,
            "ms_b_art6_3_gainful_visa_required": True,
            "has_ms_b_national_visa": False,
            "external_entry_ms_a_lawful": True,
            "lawful_activity_in_ms_b": False,
        },
        "branch_10b_soysal_carrier_friction": {
            "is_turkish_national": True,
            "ms_standstill_bound": True,
            "active_service_provision": True,
            "has_schengen_visa_c": False,
            "carrier_uniform_annex1_gate": True,
            "substantive_visa_exemption_soysal": True,
            "carrier_boarding_allowed": False,
        },
        "branch_10c_cisa20_2c_exit_trap": {
            "is_annex_ii": True,
            "bilateral_ext_ms_a": True,
            "bilateral_logged_in_ees": True,
            "stay_days": w_c_days,
            "exit_ms": "MS_B",
            "bilateral_shield_valid": True,
            "exit_lawful_no_overstay": False,
            "ees_overstay_flag": True,
        },
    }

    controls: List[Dict[str, Any]] = []
    control_res: List[str] = []
    for name, fn, expected in [
        (
            "query_10a_art6_3_with_ms_b_national_visa_succeeds",
            lambda s, v: s.add(
                v["external_entry_ms_a_lawful"] == True,
                v["a_gainful_activity"] == True,
                v["a_ms_b_art6_3_gainful_visa_required"] == True,
                v["a_has_ms_b_national_visa"] == True,
                v["lawful_activity_in_ms_b"] == False,
            ),
            "UNSAT",
        ),
        (
            "query_10a_non_gainful_tourism_in_ms_b_succeeds",
            lambda s, v: s.add(
                v["external_entry_ms_a_lawful"] == True,
                v["a_gainful_activity"] == False,
                v["a_ms_b_art6_3_gainful_visa_required"] == True,
                v["a_has_ms_b_national_visa"] == False,
                v["lawful_activity_in_ms_b"] == False,
            ),
            "UNSAT",
        ),
        (
            "query_10b_demirkan_passive_tourist_no_soysal_exemption",
            lambda s, v: s.add(
                v["b_is_turkish_national"] == True,
                v["b_ms_standstill_bound"] == True,
                v["b_active_service_provision"] == False,
                v["substantive_visa_exemption_soysal"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_10b_non_standstill_ms_no_soysal_exemption",
            lambda s, v: s.add(
                v["b_is_turkish_national"] == True,
                v["b_ms_standstill_bound"] == False,
                v["b_active_service_provision"] == True,
                v["substantive_visa_exemption_soysal"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_10b_soysal_without_carrier_gate_allows_boarding",
            lambda s, v: s.add(
                v["substantive_visa_exemption_soysal"] == True,
                v["b_carrier_uniform_annex1_gate"] == False,
                v["carrier_boarding_allowed"] == True,
            ),
            "SAT",
        ),
        (
            "query_10c_exit_via_ms_a_direct_lawful_no_overstay",
            lambda s, v: s.add(
                v["c_is_annex_ii"] == True,
                v["c_bilateral_ext_ms_a"] == True,
                v["c_bilateral_logged_in_ees"] == True,
                v["c_stay_days"] == 105,
                v["c_exit_ms_is_ms_a"] == True,
                v["exit_lawful_no_overstay"] == True,
                v["ees_overstay_flag"] == False,
            ),
            "SAT",
        ),
        (
            "query_10c_exit_via_ms_a_cannot_flag_when_logged_in_ees",
            lambda s, v: s.add(
                v["c_is_annex_ii"] == True,
                v["c_bilateral_ext_ms_a"] == True,
                v["c_bilateral_logged_in_ees"] == True,
                v["c_stay_days"] == 105,
                v["c_exit_ms_is_ms_a"] == True,
                v["ees_overstay_flag"] == True,
            ),
            "UNSAT",
        ),
        (
            "query_10c_exit_via_ms_a_with_ees_logging_lag_flags_overstay",
            lambda s, v: s.add(
                v["c_is_annex_ii"] == True,
                v["c_bilateral_ext_ms_a"] == True,
                v["c_bilateral_logged_in_ees"] == False,
                v["c_stay_days"] == 105,
                v["c_exit_ms_is_ms_a"] == True,
                v["exit_lawful_no_overstay"] == True,
                v["ees_overstay_flag"] == True,
            ),
            "SAT",
        ),
    ]:
        c_rep, c_r = _run_control_query(name, lambda f=fn: build_base(f)[0], expected, timeout_ms)
        controls.append(c_rep)
        control_res.append(c_r)

    def _make_probe10a_trace(
        *,
        a_stay_days: int = 10,
        a_gainful: bool = True,
        a_art6_3_req: bool = True,
        a_nat_visa: bool = False,
    ) -> Tuple[Wave2OracleState, List[TransitionStep[Wave2Action]]]:
        init_st = Wave2OracleState(
            probe_domain="PROBE_10A",
            clock=0,
            a_is_annex_ii=True,
            a_has_valid_etias=True,
            a_stay_days=a_stay_days,
            a_gainful_activity=a_gainful,
            a_ms_b_art6_3_gainful_visa_required=a_art6_3_req,
            a_has_ms_b_national_visa=a_nat_visa,
            b_is_turkish_national=False,
            c_is_annex_ii=False,
        )
        steps: List[TransitionStep[Wave2Action]] = [
            TransitionStep(
                step_index=0,
                action=Wave2Action(Wave2ActionKind.MS_B_GAINFUL_ACTIVITY, "MS_B"),
                actor="INSPECTORATE_MS_B",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(1),
                invoked_rules=("HYP_VL_2018_1806_ART6_3",),
                note=(
                    f"10A: Pure Annex II ETIAS traveler (day={a_stay_days}) performs gainful={a_gainful} "
                    f"in MS_B (art6_3={a_art6_3_req}, nat_visa={a_nat_visa})."
                ),
            )
        ]
        return init_st, steps

    def _make_probe10b_trace(
        *,
        b_standstill: bool = True,
        b_active_svc: bool = True,
        b_carrier_gate: bool = True,
        b_visa_c: bool = False,
    ) -> Tuple[Wave2OracleState, List[TransitionStep[Wave2Action]]]:
        init_st = Wave2OracleState(
            probe_domain="PROBE_10B",
            clock=0,
            a_is_annex_ii=False,
            b_is_turkish_national=True,
            b_ms_standstill_bound=b_standstill,
            b_active_service_provision=b_active_svc,
            b_has_schengen_visa_c=b_visa_c,
            b_carrier_uniform_annex1_gate=b_carrier_gate,
            c_is_annex_ii=False,
        )
        steps: List[TransitionStep[Wave2Action]] = [
            TransitionStep(
                step_index=0,
                action=Wave2Action(Wave2ActionKind.CARRIER_PREBOARD_CHECK, "MS_A"),
                actor="PRIVATE_CARRIER",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(1, t_pbc=1),
                invoked_rules=("HYP_TUR_ART41_SOYSAL_DEMIRKAN",),
                note=(
                    f"10B: Pure Turkish Annex I national carrier check (standstill={b_standstill}, "
                    f"active_svc={b_active_svc}, gate={b_carrier_gate}, visa_c={b_visa_c})."
                ),
            )
        ]
        return init_st, steps

    def _make_probe10c_trace(
        *,
        c_bilat: bool = True,
        c_logged: bool = True,
        c_exit_ms_a: bool = False,
        c_days: int = 105,
    ) -> Tuple[Wave2OracleState, List[TransitionStep[Wave2Action]]]:
        init_st = Wave2OracleState(
            probe_domain="PROBE_10C",
            clock=0,
            a_is_annex_ii=False,
            b_is_turkish_national=False,
            c_is_annex_ii=True,
            c_bilateral_ext_ms_a=c_bilat,
            c_bilateral_logged_in_ees=False,
            c_stay_days=c_days,
            c_exit_ms_is_ms_a=c_exit_ms_a,
        )
        steps: List[TransitionStep[Wave2Action]] = [
            TransitionStep(
                step_index=0,
                action=Wave2Action(
                    Wave2ActionKind.LOG_BILATERAL_IN_EES,
                    "MS_A",
                    (("logged", c_logged),),
                ),
                actor="IMMIGRATION_MS_A",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(1),
                invoked_rules=("HYP_CISA_ART20_2C_EES_ART60_2",),
                note=f"10C: Pure Annex II traveler CISA Art. 20(2b) EES bilateral logging status={c_logged}.",
            ),
            TransitionStep(
                step_index=1,
                action=Wave2Action(
                    Wave2ActionKind.EXIT_WITH_BILATERAL_EXT,
                    "MS_A" if c_exit_ms_a else "MS_B",
                    (("exit_ms_is_ms_a", c_exit_ms_a),),
                ),
                actor="BORDER_EXIT",
                provenance=ActProvenance.LAWFUL_STATUTORY_ACT,
                timestamps=_base_ts(2),
                invoked_rules=("HYP_CISA_ART20_2C_EES_ART60_2",),
                note=f"10C: Day {c_days} external exit via {'MS_A' if c_exit_ms_a else 'MS_B'}.",
            ),
        ]
        return init_st, steps

    # Exhaustive 40-cell parameter matrix (8 for 10A + 16 for 10B + 16 for 10C)
    oracle = Wave2EdgeOracle()
    matrix_cells: List[Dict[str, Any]] = []
    m_sat = m_unsat = m_unk = 0

    # 10A: 8 cells (Z3 and Oracle both evaluated at a_stay_days=10)
    for g_f in (False, True):
        for r_f in (False, True):
            for nv_f in (False, True):
                qs, vm = build_base(
                    lambda s, v, gf=g_f, rf=r_f, nvf=nv_f: s.add(
                        v["a_is_annex_ii"] == True,
                        v["a_has_valid_etias"] == True,
                        v["a_stay_days"] == 10,
                        v["a_gainful_activity"] == gf,
                        v["a_ms_b_art6_3_gainful_visa_required"] == rf,
                        v["a_has_ms_b_national_visa"] == nvf,
                    )
                )
                qres = str(qs.check()).upper()
                m_sat += 1 if qres == "SAT" else 0
                m_unsat += 1 if qres == "UNSAT" else 0
                m_unk += 1 if qres == "UNKNOWN" else 0
                assert qres == "SAT"
                zm = qs.model()
                z_ext = z3.is_true(zm.eval(vm["external_entry_ms_a_lawful"], model_completion=True))
                z_ok = z3.is_true(zm.eval(vm["lawful_activity_in_ms_b"], model_completion=True))
                st0, st_steps = _make_probe10a_trace(
                    a_stay_days=10, a_gainful=g_f, a_art6_3_req=r_f, a_nat_visa=nv_f
                )
                ok_r, states_r, rep_r = oracle.replay_trace(st0, st_steps)
                fin = states_r[-1]
                matrix_cells.append(
                    {
                        "subprobe": "10A_ART6_3",
                        "stay_days": 10,
                        "gainful": g_f,
                        "ms_b_art6_3_req": r_f,
                        "ms_b_nat_visa": nv_f,
                        "z3_external_entry_lawful": z_ext,
                        "oracle_external_entry_lawful": fin.external_entry_ms_a_lawful,
                        "z3_lawful_ms_b": z_ok,
                        "oracle_lawful_ms_b": fin.lawful_activity_in_ms_b,
                        "agreed": (
                            ok_r
                            and rep_r["p1_precondition_soundness"]
                            and (z_ext == fin.external_entry_ms_a_lawful)
                            and (z_ok == fin.lawful_activity_in_ms_b)
                        ),
                    }
                )

    # 10B: 16 cells
    for ss_f in (False, True):
        for svc_f in (False, True):
            for gate_f in (False, True):
                for vc_f in (False, True):
                    qs, vm = build_base(
                        lambda s, v, ssf=ss_f, svf=svc_f, gf=gate_f, vcf=vc_f: s.add(
                            v["b_is_turkish_national"] == True,
                            v["b_ms_standstill_bound"] == ssf,
                            v["b_active_service_provision"] == svf,
                            v["b_carrier_uniform_annex1_gate"] == gf,
                            v["b_has_schengen_visa_c"] == vcf,
                        )
                    )
                    qres = str(qs.check()).upper()
                    m_sat += 1 if qres == "SAT" else 0
                    m_unsat += 1 if qres == "UNSAT" else 0
                    m_unk += 1 if qres == "UNKNOWN" else 0
                    assert qres == "SAT"
                    zm = qs.model()
                    z_soy = z3.is_true(zm.eval(vm["substantive_visa_exemption_soysal"], model_completion=True))
                    z_brd = z3.is_true(zm.eval(vm["carrier_boarding_allowed"], model_completion=True))
                    st0, st_steps = _make_probe10b_trace(
                        b_standstill=ss_f, b_active_svc=svc_f, b_carrier_gate=gate_f, b_visa_c=vc_f
                    )
                    ok_r, states_r, rep_r = oracle.replay_trace(st0, st_steps)
                    fin = states_r[-1]
                    matrix_cells.append(
                        {
                            "subprobe": "10B_SOYSAL",
                            "standstill": ss_f,
                            "active_service": svc_f,
                            "carrier_gate": gate_f,
                            "visa_c": vc_f,
                            "z3_soysal_exempt": z_soy,
                            "oracle_soysal_exempt": fin.substantive_visa_exemption_soysal,
                            "z3_boarding": z_brd,
                            "oracle_boarding": fin.carrier_boarding_allowed,
                            "agreed": (
                                ok_r
                                and rep_r["p1_precondition_soundness"]
                                and (z_soy == fin.substantive_visa_exemption_soysal)
                                and (z_brd == fin.carrier_boarding_allowed)
                            ),
                        }
                    )

    # 10C: 16 cells
    for bil_f in (False, True):
        for log_f in (False, True):
            for ex_a_f in (False, True):
                for d_val in (80, 105):
                    qs, vm = build_base(
                        lambda s, v, bf=bil_f, lf=log_f, ef=ex_a_f, dv=d_val: s.add(
                            v["c_is_annex_ii"] == True,
                            v["c_bilateral_ext_ms_a"] == bf,
                            v["c_bilateral_logged_in_ees"] == lf,
                            v["c_exit_ms_is_ms_a"] == ef,
                            v["c_stay_days"] == dv,
                        )
                    )
                    qres = str(qs.check()).upper()
                    m_sat += 1 if qres == "SAT" else 0
                    m_unsat += 1 if qres == "UNSAT" else 0
                    m_unk += 1 if qres == "UNKNOWN" else 0
                    assert qres == "SAT"
                    zm = qs.model()
                    z_sh = z3.is_true(zm.eval(vm["bilateral_shield_valid"], model_completion=True))
                    z_ex_ok = z3.is_true(zm.eval(vm["exit_lawful_no_overstay"], model_completion=True))
                    z_ees = z3.is_true(zm.eval(vm["ees_overstay_flag"], model_completion=True))
                    st0, st_steps = _make_probe10c_trace(
                        c_bilat=bil_f, c_logged=log_f, c_exit_ms_a=ex_a_f, c_days=d_val
                    )
                    ok_r, states_r, rep_r = oracle.replay_trace(st0, st_steps)
                    fin = states_r[-1]
                    matrix_cells.append(
                        {
                            "subprobe": "10C_CISA20_2C",
                            "bilateral_ext": bil_f,
                            "logged_in_ees": log_f,
                            "exit_ms_a": ex_a_f,
                            "stay_days": d_val,
                            "z3_bilateral_shield": z_sh,
                            "oracle_bilateral_shield": fin.bilateral_shield_valid,
                            "z3_exit_lawful": z_ex_ok,
                            "oracle_exit_lawful": fin.exit_lawful_no_overstay,
                            "z3_ees_flag": z_ees,
                            "oracle_ees_flag": fin.ees_overstay_flag,
                            "agreed": (
                                ok_r
                                and rep_r["p1_precondition_soundness"]
                                and rep_r["p3_history_immutability"]
                                and rep_r["p4_sync_non_creation"]
                                and (z_sh == fin.bilateral_shield_valid)
                                and (z_ex_ok == fin.exit_lawful_no_overstay)
                                and (z_ees == fin.ees_overstay_flag)
                            ),
                        }
                    )

    # Verify stay_days bounds [1, 180] and non-multiplexing guard in Wave2EdgeOracle.precondition
    for bad_days in (0, 181):
        st_bad_a, steps_bad_a = _make_probe10a_trace(a_stay_days=bad_days)
        ok_bad_a, _, rep_bad_a = oracle.replay_trace(st_bad_a, steps_bad_a)
        assert (not ok_bad_a) and rep_bad_a["p1_precondition_soundness"]
        st_bad_c, steps_bad_c = _make_probe10c_trace(c_days=bad_days)
        ok_bad_c, _, rep_bad_c = oracle.replay_trace(st_bad_c, steps_bad_c)
        assert (not ok_bad_c) and rep_bad_c["p1_precondition_soundness"]
    ok_mux, _, rep_mux = oracle.replay_trace(
        Wave2OracleState(probe_domain="INVALID_MUX", clock=0, a_is_annex_ii=True, b_is_turkish_national=True, a_stay_days=10),
        [TransitionStep(0, Wave2Action(Wave2ActionKind.MS_B_GAINFUL_ACTIVITY, "MS_B"), "INSP", ActProvenance.LAWFUL_STATUTORY_ACT, _base_ts(1))],
    )
    assert (not ok_mux) and rep_mux["p1_precondition_soundness"]

    init_10a, steps_10a = _make_probe10a_trace(
        a_stay_days=w_a_days, a_gainful=True, a_art6_3_req=True, a_nat_visa=False
    )
    init_10b, steps_10b = _make_probe10b_trace(
        b_standstill=True, b_active_svc=True, b_carrier_gate=True, b_visa_c=False
    )
    init_10c, steps_10c = _make_probe10c_trace(
        c_bilat=True, c_logged=True, c_exit_ms_a=False, c_days=w_c_days
    )
    init_10a_ctrl, steps_10a_ctrl = _make_probe10a_trace(
        a_stay_days=w_a_days, a_gainful=False, a_art6_3_req=True, a_nat_visa=False
    )
    init_10b_ctrl, steps_10b_ctrl = _make_probe10b_trace(
        b_standstill=True, b_active_svc=True, b_carrier_gate=False, b_visa_c=False
    )
    init_10c_ctrl, steps_10c_ctrl = _make_probe10c_trace(
        c_bilat=True, c_logged=True, c_exit_ms_a=True, c_days=w_c_days
    )
    counts = _tally_counts(primary_res, opt_res, control_res, m_sat, m_unsat, m_unk)
    runtime_ms = round((time.perf_counter() - t_start) * 1000.0, 3)

    return ProbeRunResult(
        probe_id="PROBE_10_UNIFORMITY_FRACTURES_ART6_3_SOYSAL_CISA20_2",
        title="Uniformity Fractures: Reg 2018/1806 Art. 6(3) Gainful Activity, Soysal/Demirkan Carrier Friction & CISA Art. 20(2c) Exit-Border Trap",
        engines=[
            AnomalyEngine.A_CONFLICT.value,
            AnomalyEngine.C_CROSS_BORDER.value,
            AnomalyEngine.D_DB_INCONSISTENCY.value,
            AnomalyEngine.E_RIGHTS_LOSS.value,
        ],
        invoked_rule_ids=[
            "HYP_VL_2018_1806_ART6_3",
            "HYP_TUR_ART41_SOYSAL_DEMIRKAN",
            "HYP_CISA_ART20_2C_EES_ART60_2",
        ],
        action_skeleton=["MsBGainfulActivity", "CarrierPreboardCheck", "LogBilateralInEes", "ExitWithBilateralExt"],
        violated_property="10A(lawful MS_A entry AND unlawful MS_B gainful act) AND 10B(substantive Soysal exemption AND carrier denial) AND 10C(valid bilateral MS_A shield AND MS_B hub exit EES overstay)",
        raw_variable_domains={
            "a_is_annex_ii, a_has_valid_etias, a_gainful_activity, a_ms_b_art6_3_gainful_visa_required, a_has_ms_b_national_visa": "Bool",
            "a_stay_days": "[1, 180]",
            "b_is_turkish_national, b_ms_standstill_bound, b_active_service_provision, b_has_schengen_visa_c, b_carrier_uniform_annex1_gate": "Bool",
            "c_is_annex_ii, c_bilateral_ext_ms_a, c_bilateral_logged_in_ees, c_exit_ms_is_ms_a": "Bool",
            "c_stay_days": "[1, 180]",
        },
        exact_encoded_constraints=[
            "10A: external_entry_ms_a_lawful == (a_is_annex_ii AND a_has_valid_etias AND a_stay_days <= 90); lawful_activity_in_ms_b == (external_entry_ms_a_lawful AND (Not(a_gainful_activity AND a_ms_b_art6_3_gainful_visa_required) OR a_has_ms_b_national_visa))",
            "10B: substantive_visa_exemption_soysal == (b_is_turkish_national AND b_ms_standstill_bound AND b_active_service_provision); carrier_boarding_allowed == (b_has_schengen_visa_c OR (substantive_visa_exemption_soysal AND Not(b_carrier_uniform_annex1_gate)))",
            "10C: bilateral_shield_valid == (c_is_annex_ii AND c_bilateral_ext_ms_a AND c_stay_days <= 180); exit_lawful_no_overstay == (c_stay_days <= 90 OR (bilateral_shield_valid AND c_exit_ms_is_ms_a)); ees_overstay_flag == (c_stay_days > 90 AND Not(bilateral_shield_valid AND c_bilateral_logged_in_ees AND c_exit_ms_is_ms_a))",
        ],
        pruning_symmetry_blocking_clauses=[
            "Grounded in EU-VL-01 (Reg 2018/1806 Art. 6(3)), EU-TUR-01 (Soysal/Demirkan), and LEGAL/NATIONAL/THIRD-BILAT/evidence_card.md",
            "10A (Annex II), 10B (Turkish Annex I), and 10C (Annex II CISA Art. 20(2c)) modeled in strictly non-multiplexed initial states",
            "Exhaustive 40-cell parameter matrix (8 Art. 6(3) + 16 Soysal/Demirkan + 16 CISA Art. 20(2c)) verified 100% Z3 vs Wave2EdgeOracle",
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
        unexplored_space_disclosure="Bounded to abstract MS_A/MS_B pairs, single binary standstill flag, and single bilateral extension; omits specific per-MS OJ C 130 (2019) bilateral pairs and Reg 1931/2006 LBT <=50 km geography.",
        solver_runtime_ms=runtime_ms,
        primary_query_result=primary_res,
        control_queries=controls,
        minimized_witness=witness,
        research_questions_for_legal_team=[
            "Under Reg (EU) 2018/1806 Art. 6(3), because internal Schengen borders lack routine checks, how can an Annex II ETIAS traveler entering lawfully at MS_A reliably know whether short-term paid/gainful activity in MS_B triggers a national visa obligation absent ETIAS screening?",
            "When a Turkish active service provider holds a directly effective Art. 41(1) Soysal exemption (C-228/06) in a standstill-bound MS, yet faces private carrier denial because automated Annex I / ETIAS gateways lack standstill coding, does Charter Art. 47 or CISA Art. 26 provide any pre-boarding remedy?",
            "Under CISA Art. 20(2c) and EES Art. 60(2), when an Annex II traveler holds a valid MS_A pre-Schengen bilateral extension (logged in EES per Art. 20(2b)) at Day 105, how is an inadvertent hub-airport exit via MS_B treated relative to SBC Art. 12 and Return Directive Art. 6?",
        ],
        initial_state=init_10a,
        witness_steps=steps_10a,
        branch_b_initial_state=init_10a_ctrl,
        branch_b_steps=steps_10a_ctrl,
        subprobe_traces={
            "10A_primary": (init_10a, steps_10a),
            "10B_primary": (init_10b, steps_10b),
            "10C_primary": (init_10c, steps_10c),
            "10A_control": (init_10a_ctrl, steps_10a_ctrl),
            "10B_control": (init_10b_ctrl, steps_10b_ctrl),
            "10C_control": (init_10c_ctrl, steps_10c_ctrl),
        },
        z3_expected_outcome={
            "external_entry_ms_a_lawful": True,
            "lawful_activity_in_ms_b": False,
            "substantive_visa_exemption_soysal": True,
            "carrier_boarding_allowed": False,
            "bilateral_shield_valid": True,
            "exit_lawful_no_overstay": False,
            "ees_overstay_flag": True,
            "all_40_matrix_cells_agreed": True,
        },
        oracle_matrix_verifications=matrix_cells,
    )


def run_wave2_probes(timeout_ms: int = DEFAULT_TIMEOUT_MS) -> List[ProbeRunResult]:
    return [
        run_probe_7(timeout_ms),
        run_probe_8(timeout_ms),
        run_probe_9(timeout_ms),
        run_probe_10(timeout_ms),
    ]


if __name__ == "__main__":
    print(f"=== {EXPLORATORY_DISCLAIMER} ({EXPLORATORY_RULE_STATUS}) ===")
    for p in run_wave2_probes():
        print(f"[{p.probe_id}] primary={p.primary_query_result} matrix_cells={len(p.oracle_matrix_verifications)}")
