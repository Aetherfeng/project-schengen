"""
Track 2 Approved Schengen Forward-Simulation Oracle (`schengen_oracle.py`, v1.1).

Promoted from verified `MODEL/exploratory/schengen_oracle.py` (commit `d1ac165`)
under PI-Authorized Track-2 Release v1.1 (building on `DEC-024`) and Independent
Red Team `05B` Round-5 clearance (`ROUND5_REPORT.md`, 17/17 disputes CLOSED).
Implements `SchengenOracle(LegalTransitionSystem)` reusing `core_kernel.py`.
Strictly separates:
  - Immutable `SpatialState.crossing_history` (ground-truth physical crossings)
  - Mutable `DatabaseState` shadow views (EES, VIS, SIS, ETIAS, CIR/MID, sync_queue)
  - 6-Plane `SchengenState` + 9-timestamp `EventTimestamps`
  - Core transition operations tagged with `ActProvenance` and `APPROVED_MODEL_v1.1`.

GOVERNANCE NOTICE:
    APPROVED_MODEL_v1.1 — PI-AUTHORIZED CORE KERNEL + PROBES 1–6 (ROUND-5 VERIFIED).
    Every RuleCard maps to verified `LEGAL/EU/`, `LEGAL/NATIONAL/`, or `DG HOME Annex 22`
    anchors + `CLAIM_LEDGER.csv` IDs, with abstracted domestic procedural triggers
    (`NAT-PROC-*`) explicitly disclosed per `05B` Round-5 `DSP-002`.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, replace
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple

from core_kernel import (
    APPROVED_DISCLAIMER,
    APPROVED_RULE_STATUS,
    ActProvenance,
    EventTimestamps,
    LegalTransitionSystem,
    RuleCard,
    TransitionResult,
    TransitionStep,
)


class CountryCode(str, Enum):
    MS_A = "MS_A"
    MS_B = "MS_B"
    MS_C = "MS_C"
    IE = "IE"
    CY = "CY"
    THIRD_COUNTRY = "THIRD_COUNTRY"


class LegalCategory(str, Enum):
    TCN_SHORT_STAY = "TCN_SHORT_STAY"
    TCN_RESIDENT = "TCN_RESIDENT"
    EU_LTR = "EU_LTR"
    EU_FAMILY_MEMBER = "EU_FAMILY_MEMBER"
    ASYLUM_APPLICANT = "ASYLUM_APPLICANT"


class DocType(str, Enum):
    PASSPORT = "PASSPORT"
    VISA_C_UNIFORM = "VISA_C_UNIFORM"
    VISA_D_LONG_STAY = "VISA_D_LONG_STAY"
    RESIDENCE_PERMIT_1030 = "RESIDENCE_PERMIT_1030"
    EU_FAMILY_CARD_10_20 = "EU_FAMILY_CARD_10_20"
    ETIAS_AUTH = "ETIAS_AUTH"
    RENEWAL_RECEIPT = "RENEWAL_RECEIPT"


class DocLegalStatus(str, Enum):
    VALID = "VALID"
    EXPIRED = "EXPIRED"
    REVOKED_EX_NUNC = "REVOKED_EX_NUNC"
    ANNULLED_EX_TUNC = "ANNULLED_EX_TUNC"
    SUSPENDED = "SUSPENDED"
    SUPERSEDED = "SUPERSEDED"


class EntryRight(str, Enum):
    PERMITTED = "PERMITTED"
    OVERRIDDEN_EU_FREE_MOVEMENT = "OVERRIDDEN_EU_FREE_MOVEMENT"
    REFUSED_MANDATORY = "REFUSED_MANDATORY"
    REFUSED_DISCRETIONARY = "REFUSED_DISCRETIONARY"
    INDETERMINATE_CONFLICT = "INDETERMINATE_CONFLICT"


class StayBasis(str, Enum):
    NONE = "NONE"
    SHORT_STAY_90_180 = "SHORT_STAY_90_180"
    NATIONAL_RESIDENCE = "NATIONAL_RESIDENCE"
    EU_FREE_MOVEMENT_DERIVED = "EU_FREE_MOVEMENT_DERIVED"
    PENDING_RENEWAL_DOMESTIC = "PENDING_RENEWAL_DOMESTIC"


class ZoneType(str, Enum):
    OUTSIDE_SCHENGEN = "OUTSIDE_SCHENGEN"
    CARRIER_GATE = "CARRIER_GATE"
    EXTERNAL_BORDER_CHECKPOINT = "EXTERNAL_BORDER_CHECKPOINT"
    INSIDE_TERRITORY = "INSIDE_TERRITORY"


class MIDLinkColor(str, Enum):
    WHITE = "WHITE"
    YELLOW = "YELLOW"
    GREEN = "GREEN"
    RED = "RED"


class ActionType(str, Enum):
    ENTER = "Enter"
    EXIT = "Exit"
    APPLY = "Apply"
    ISSUE = "Issue"
    REVOKE = "Revoke"
    ALERT = "Alert"
    WITHDRAW_ALERT = "WithdrawAlert"
    APPEAL = "Appeal"
    SUSPEND = "Suspend"
    CORRECT = "Correct"
    DELETE = "Delete"
    SYNCHRONIZE = "Synchronize"
    CHANGE_PASSPORT = "ChangePassport"
    CHANGE_RESIDENCE_STATUS = "ChangeResidenceStatus"
    PRE_BOARD_CHECK = "PreBoardCheck"


APPROVED_RULES: Dict[str, RuleCard] = {
    "EU-SBC-01": RuleCard(
        rule_id="EU-SBC-01",
        instrument="Regulation (EU) 2016/399 (Schengen Borders Code — CELEX 32016R0399)",
        article_pinpoint="Art. 6(1)-(2) & Art. 14",
        summary="External border entry check evaluates valid travel document, visa/ETIAS/permit, 90/180 short-stay conditions, SIS alerts, and substantive entitlement.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0001",),
    ),
    "EU-SBC-02": RuleCard(
        rule_id="EU-SBC-02",
        instrument="Regulation (EU) 2016/399 (Schengen Borders Code — CELEX 32016R0399)",
        article_pinpoint="Art. 6(5)(a)",
        summary="Mandatory transit exception authorising entry to reach permit/D-visa-issuing MS despite another MS's SIS alert, absent transit-MS national alert.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0001",),
    ),
    "EU-SBC-03": RuleCard(
        rule_id="EU-SBC-03",
        instrument="Regulation (EU) 2016/399 (Schengen Borders Code — CELEX 32016R0399)",
        article_pinpoint="Art. 12 & Art. 14 (with EES Art. 12(3) / Art. 16)",
        summary="Rebuttable duration-of-stay presumption, exit border event recording, and reasoned written refusal taking immediate effect.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0001", "CLM-0003"),
    ),
    "EU-SBC-04": RuleCard(
        rule_id="EU-SBC-04",
        instrument="Regulation (EU) 2016/399 as amended by Reg (EU) 2024/1717 (CELEX 32016R0399 / 32024R1717)",
        article_pinpoint="Art. 39 (notified residence permits list)",
        summary="Member State notification of Art. 2(16)(a)/(b) residence permits governing Schengen-wide border recognition.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0001", "CLM-0010"),
    ),
    "EU-CISA-01": RuleCard(
        rule_id="EU-CISA-01",
        instrument="Convention Implementing the Schengen Agreement (CELEX 42000A0922(02))",
        article_pinpoint="Art. 20(2)-(2d) & Art. 21(1)-(2a)",
        summary="90/180 intra-Schengen circulation for Art. 39 residence-permit/D-visa holders.",
        precedence_tier="EU_ACQUIS_CONVENTION_AS_AMENDED_BY_REGULATION",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0002",),
    ),
    "EU-CISA-02": RuleCard(
        rule_id="EU-CISA-02",
        instrument="Convention Implementing the Schengen Agreement (CELEX 42000A0922(02))",
        article_pinpoint="Art. 25",
        summary="SIS vs residence-permit conflict consultation framework operationalised by Reg (EU) 2018/1861 Arts. 27-30.",
        precedence_tier="EU_ACQUIS_CONVENTION_AS_AMENDED_BY_REGULATION",
        temporal_anchor="t_decision",
        claim_ids=("CLM-0002",),
    ),
    "EU-EES-01": RuleCard(
        rule_id="EU-EES-01",
        instrument="Regulation (EU) 2017/2226 (EES) & Regulation (EU) 2025/1534 (CELEX 32017R2226 / 32025R1534)",
        article_pinpoint="Art. 2(3)-(4) & Reg 2025/1534 progressive cutover",
        summary="Identity-category EES/ETIAS exemptions (permit/Art. 10-20 card holders) and t_cutover EES operational switch.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_legal_effect",
        claim_ids=("CLM-0003",),
    ),
    "EU-EES-02": RuleCard(
        rule_id="EU-EES-02",
        instrument="Regulation (EU) 2017/2226 (EES — CELEX 32017R2226)",
        article_pinpoint="Arts. 11, 12(3), 34 & 35(5)-(7)",
        summary="Automated 90/180 calculator, <=5 working-day advance erasure upon permit/nationality acquisition (Art. 35(6)), and DB rectification leaving crossing_history immutable.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_db_visible",
        claim_ids=("CLM-0003",),
    ),
    "EU-SIS-01": RuleCard(
        rule_id="EU-SIS-01",
        instrument="Regulation (EU) 2018/1860 (SIS Return — CELEX 32018R1860)",
        article_pinpoint="Arts. 3, 6 & 14(1)",
        summary="SIS return-alert lifecycle and deletion upon withdrawn/annulled return decision (parallel textual gap with Art. 40(2) suspension).",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_db_visible",
        claim_ids=("CLM-0004",),
    ),
    "EU-SIS-02": RuleCard(
        rule_id="EU-SIS-02",
        instrument="Regulation (EU) 2018/1861 (SIS Borders — CELEX 32018R1861)",
        article_pinpoint="Arts. 24 & 26",
        summary="Enters SIS Art. 24 refusal-of-entry alert and enforces heightened Dir 2004/38 threshold under Art. 26.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_db_visible",
        claim_ids=("CLM-0004",),
    ),
    "EU-SIS-03": RuleCard(
        rule_id="EU-SIS-03",
        instrument="Regulation (EU) 2018/1861 (SIS Borders — CELEX 32018R1861)",
        article_pinpoint="Arts. 27-30, 39 & 40(1)(a), 40(2)",
        summary="SIRENE prior/a-posteriori consultation on permit conflicts and SIS alert deletion/withdrawal (central visibility lags until t_db_visible).",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_db_visible",
        claim_ids=("CLM-0004",),
    ),
    "EU-IO-01": RuleCard(
        rule_id="EU-IO-01",
        instrument="Regulation (EU) 2019/817 (Interoperability — CELEX 32019R0817)",
        article_pinpoint="Art. 1(2) & Arts. 25-34",
        summary="MID biographical/transliteration YELLOW link detection, manual Art. 29/33 verification (WHITE), and eu-LISA DB synchronization (never creates substantive entitlements).",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_db_visible",
        claim_ids=("CLM-0005",),
    ),
    "EU-ETIAS-01": RuleCard(
        rule_id="EU-ETIAS-01",
        instrument="Regulation (EU) 2018/1240 (ETIAS — CELEX 32018R1240)",
        article_pinpoint="Art. 2(1)-(2)",
        summary="Mandatory ETIAS scope for Annex II visa-exempt TCNs and statutory exemptions for residence-permit/D-visa/Art. 10-20 card holders.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0089",),
    ),
    "EU-ETIAS-02": RuleCard(
        rule_id="EU-ETIAS-02",
        instrument="Regulation (EU) 2018/1240 (ETIAS — CELEX 32018R1240)",
        article_pinpoint="Arts. 20, 33 & 34",
        summary="Automated ETIAS cross-checks against EES/VIS/SIS/CIR-MID routing hits to human ENU adjudication.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_decision",
        claim_ids=("CLM-0089",),
    ),
    "EU-ETIAS-03": RuleCard(
        rule_id="EU-ETIAS-03",
        instrument="Regulation (EU) 2018/1240 (ETIAS — CELEX 32018R1240)",
        article_pinpoint="Art. 36",
        summary="Passport replacement supersedes old passport and invalidates single-passport-bound ETIAS travel authorisation.",
        precedence_tier="EU_REGULATION_DIRECTLY_APPLICABLE",
        temporal_anchor="t_legal_effect",
        claim_ids=("CLM-0089",),
    ),
    "EU-FM-01": RuleCard(
        rule_id="EU-FM-01",
        instrument="Directive 2004/38/EC (Free Movement — CELEX 32004L0038)",
        article_pinpoint="Arts. 3(1), 5(2), 5(4), 10 & 20",
        summary="Derived EU free-movement family entitlement (mobile EU sponsor + accompanying/joining + valid card/proven link; C-434/09 McCarthy & C-754/18 Ryanair).",
        precedence_tier="EU_DIRECTIVE_WITH_DIRECT_EFFECT_AND_PRIMARY_TREATY_ANCHOR",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0006",),
    ),
    "EU-FM-02": RuleCard(
        rule_id="EU-FM-02",
        instrument="Directive 2004/38/EC (Free Movement — CELEX 32004L0038)",
        article_pinpoint="Arts. 27 & 28 (CJEU C-503/03 Commission v Spain)",
        summary="Bars automatic SIS Art. 24 refusal for qualifying EU family members absent individualized Art. 27 genuine, present, sufficiently serious threat.",
        precedence_tier="EU_DIRECTIVE_WITH_DIRECT_EFFECT_AND_PRIMARY_TREATY_ANCHOR",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0006",),
    ),
    "EU-RET-01": RuleCard(
        rule_id="EU-RET-01",
        instrument="Directive 2008/115/EC (Return Directive — CELEX 32008L0115)",
        article_pinpoint="Arts. 5 & 6(2)",
        summary="Directs illegally staying TCN holding valid MS-2 permit to go to MS-2 rather than immediate third-country return.",
        precedence_tier="EU_DIRECTIVE_SCHENGEN_RELEVANT",
        temporal_anchor="t_decision",
        claim_ids=("CLM-0007",),
    ),
    "EU-RET-02": RuleCard(
        rule_id="EU-RET-02",
        instrument="Directive 2008/115/EC (Return Directive — CELEX 32008L0115)",
        article_pinpoint="Arts. 11 & 13",
        summary="Entry-ban departure trigger (C-225/16 Ouhrami) and effective judicial/suspensive remedy framework.",
        precedence_tier="EU_DIRECTIVE_SCHENGEN_RELEVANT",
        temporal_anchor="t_service",
        claim_ids=("CLM-0007",),
    ),
    "NAT-PROC-RESIDENCE-ISSUE": RuleCard(
        rule_id="NAT-PROC-RESIDENCE-ISSUE",
        instrument="Abstracted Domestic Procedural Trigger (National Law / Dir (EU) 2024/1233 / Reg (EC) 1030/2002)",
        article_pinpoint="Permit Application & Issuance Trigger (05B Round-5 DSP-002 Disclosure)",
        summary="Abstracts Member State domestic/Directive procedural trigger granting NATIONAL_RESIDENCE stay basis at t_legal_effect beneath directly applicable EES/SBC/SIS rules.",
        precedence_tier="ABSTRACTED_DOMESTIC_PROCEDURAL_TRIGGER",
        temporal_anchor="t_legal_effect",
        claim_ids=("CLM-0080", "CLM-0085"),
    ),
    "NAT-PROC-DOC-REVOKE": RuleCard(
        rule_id="NAT-PROC-DOC-REVOKE",
        instrument="Abstracted Domestic Procedural Trigger (National Law / Visa Code Reg (EC) 810/2009 Art. 34(2) / VIS Reg Art. 13)",
        article_pinpoint="Ex Nunc Document Revocation Trigger (05B Round-5 DSP-002 Disclosure)",
        summary="Abstracts ex nunc revocation trigger terminating document validity at t_legal_effect and queueing VIS/ETIAS sync.",
        precedence_tier="ABSTRACTED_DOMESTIC_PROCEDURAL_TRIGGER",
        temporal_anchor="t_legal_effect",
        claim_ids=("CLM-0086", "CLM-0088"),
    ),
    "NAT-PROC-APPEAL-SUSPEND": RuleCard(
        rule_id="NAT-PROC-APPEAL-SUSPEND",
        instrument="Abstracted Domestic Procedural Trigger (Dir 2008/115/EC Art. 13(2) / National Admin Procedure)",
        article_pinpoint="Appeal & Judicial Suspension at t_service (05B Round-5 DSP-002 Disclosure)",
        summary="Abstracts appeal filing and court-ordered judicial suspension taking legal effect upon service (t_service) beneath SIS Reg Art. 40 sync rules.",
        precedence_tier="ABSTRACTED_DOMESTIC_PROCEDURAL_TRIGGER",
        temporal_anchor="t_service",
        claim_ids=("CLM-0007",),
    ),
    "EU-CAR-02": RuleCard(
        rule_id="EU-CAR-02",
        instrument="CISA Art. 26 & Council Directive 2001/51/EC (Carrier Liability Directive — CELEX 42000A0922(02) / 32001L0051)",
        article_pinpoint="CISA Art. 26; Dir 2001/51/EC Arts. 2-4; CJEU C-754/18 Ryanair & C-412/17 Touring Tours",
        summary="Carrier pre-boarding document verification and return/penalty liability under strict SBC Art. 39 gating without SBC Art. 14 written refusal or EES entry; internal Schengen carrier checks barred absent Art. 25 controls.",
        precedence_tier="EU_DIRECTIVE_SCHENGEN_RELEVANT",
        temporal_anchor="t_pre_boarding_check",
        claim_ids=("CLM-0018",),
    ),
    "EU-API-01": RuleCard(
        rule_id="EU-API-01",
        instrument="Council Directive 2004/82/EC (API Directive — CELEX 32004L0082)",
        article_pinpoint="Arts. 3 & 4",
        summary="Air carrier API transmission at check-in; expressly does not discharge CISA Art. 26 / Dir 2001/51/EC document-verification liability.",
        precedence_tier="EU_DIRECTIVE_SCHENGEN_RELEVANT",
        temporal_anchor="t_pre_boarding_check",
        claim_ids=("CLM-0019",),
    ),
    "EU-PNR-01": RuleCard(
        rule_id="EU-PNR-01",
        instrument="Directive (EU) 2016/681 (PNR Directive — CELEX 32016L0681)",
        article_pinpoint="Arts. 8 & 14 (CJEU C-817/19 Ligue des droits humains)",
        summary="Air carrier PNR reservation data transfer to PIUs constrained by Charter Arts. 7, 8 & 52(1) proportionality safeguards.",
        precedence_tier="EU_DIRECTIVE",
        temporal_anchor="t_pre_boarding_check",
        claim_ids=("CLM-0020",),
    ),
    "EU-CHR-01": RuleCard(
        rule_id="EU-CHR-01",
        instrument="Charter of Fundamental Rights of the European Union (CELEX 12012P/TXT)",
        article_pinpoint="Arts. 7, 8, 18, 19, 47 & 52(1)",
        summary="Primary-law constitutional floor guaranteeing effective judicial remedy (Art. 47), data protection (Arts. 7-8), non-refoulement (Arts. 18-19), and proportionality (Art. 52(1)).",
        precedence_tier="EU_PRIMARY_CONSTITUTIONAL_LAW",
        temporal_anchor="t_pre_boarding_check",
        claim_ids=("CLM-0025",),
    ),
    "NAT-RENEWAL-ANNEX22": RuleCard(
        rule_id="NAT-RENEWAL-ANNEX22",
        instrument="EC DG HOME SBC Art. 39 / Annex 22 (11/08/2026) & EU CELLAR NIM vs National Provisional Renewal Statutes",
        article_pinpoint="SBC Art. 2(16)(b), Art. 39 Annex 22; CISA Art. 21; DE/FR/IT/ES/PL/HU Renewal Acts",
        summary="Cross-border re-entry and third-MS hub transit during timely permit renewal depend on official Annex 22 notification, direct-border-only national exceptions, or exit border-surrender extinguishment.",
        precedence_tier="EU_REGULATION_PLUS_OFFICIAL_ANNEX22_AND_NATIONAL_STATUTE",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0090", "CLM-0001", "CLM-0002", "CLM-0013", "CLM-0014", "CLM-0031", "CLM-0033", "CLM-0034", "CLM-0044"),
    ),
    "NAT-DE-AUFENTHG-81": RuleCard(
        rule_id="NAT-DE-AUFENTHG-81",
        instrument="Aufenthaltsgesetz (AufenthG — Germany)",
        article_pinpoint="Secs. 81(3)-(4), 84; DG HOME Annex 22 (DE)",
        summary="Fiktionsbescheinigung splits sharply: Sec. 81(4) Box 3 permits Schengen re-entry ONLY paired with expired permit + passport; Sec. 81(3) grants NO re-entry.",
        precedence_tier="NATIONAL_STATUTE_VERIFIED_WITH_ANNEX22",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0013", "CLM-0090"),
    ),
    "NAT-FR-CESEDA-RENEWAL": RuleCard(
        rule_id="NAT-FR-CESEDA-RENEWAL",
        instrument="CESEDA & CRPA (France)",
        article_pinpoint="Arts. R.431-12, R.431-15, R.431-15-1, R.431-15-2 CESEDA; DG HOME Annex 22 (FR)",
        summary="Timely renewal attestation de prolongation d'instruction / recepisse de renouvellement permits Schengen travel & re-entry ONLY when paired with expired card.",
        precedence_tier="NATIONAL_STATUTE_VERIFIED_WITH_ANNEX22",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0033", "CLM-0090"),
    ),
    "NAT-IT-TUI-RICEVUTA": RuleCard(
        rule_id="NAT-IT-TUI-RICEVUTA",
        instrument="D.Lgs. 286/1998 (TUI) & Nota Min. Interno 400/C/2006 (Italy)",
        article_pinpoint="Arts. 5 & 5(9-bis) TUI; Nota 400/C/2006; DG HOME Annex 22 (IT)",
        summary="Timely renewal ricevuta is NOT Annex 22 Schengen-transit notified: re-entry requires direct non-stop travel through the same Italian border crossing with expired permit + passport.",
        precedence_tier="NATIONAL_STATUTE_VERIFIED_WITH_ANNEX22",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0034", "CLM-0090"),
    ),
    "NAT-ES-RD1155-REGRESO": RuleCard(
        rule_id="NAT-ES-RD1155-REGRESO",
        instrument="Ley Orgánica 4/2000 & Real Decreto 1155/2024 (Spain)",
        article_pinpoint="Art. 5 RD 1155/2024 (90-day cap); DG HOME Annex 22 (ES)",
        summary="Autorización de regreso (max 90 days) permits re-entry ONLY directly at Spanish border posts with no CISA Art. 21 third-MS Schengen hub transit.",
        precedence_tier="NATIONAL_STATUTE_VERIFIED_WITH_ANNEX22",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0031", "CLM-0090"),
    ),
    "NAT-PL-CUDZ-108": RuleCard(
        rule_id="NAT-PL-CUDZ-108",
        instrument="Ustawa o cudzoziemcach (Act on Foreigners — Poland)",
        article_pinpoint="Arts. 108 & 206; DG HOME Annex 22 (PL)",
        summary="Voivode passport stamp (stempel) confers domestic lawful stay until final decision with NO re-entry or CISA Art. 21 circulation, while preserving post-exit domestic certificate.",
        precedence_tier="NATIONAL_STATUTE_VERIFIED_WITH_ANNEX22",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0014", "CLM-0090"),
    ),
    "NAT-HU-BTATV-20": RuleCard(
        rule_id="NAT-HU-BTATV-20",
        instrument="Act XC of 2023 (Btátv.) & Gov. Decree 35/2024 (Hungary)",
        article_pinpoint="20. § (4)-(5) Act XC of 2023 (Btátv.); DG HOME Annex 22 (HU)",
        summary="OIF ITJI entitles stay strictly inside Hungary with NO exit/re-entry right and mandates border surrender upon exit, extinguishing certificate validity.",
        precedence_tier="NATIONAL_STATUTE_VERIFIED_WITH_ANNEX22",
        temporal_anchor="t_execution",
        claim_ids=("CLM-0044", "CLM-0090"),
    ),
}


@dataclass(frozen=True)
class SchengenAction:
    action_type: ActionType
    country: CountryCode = CountryCode.MS_A
    doc_id: Optional[str] = None
    doc_type: Optional[DocType] = None
    target_id: Optional[str] = None
    new_bio_profile: Optional[str] = None
    new_category: Optional[LegalCategory] = None
    valid_until: Optional[int] = None
    note: str = ""
    transit_to_issuing_ms: bool = False
    carrier_strict_art39_gate: bool = True
    route_kind: str = "EXTERNAL_AIR"
    art28_prior_consultation_required: bool = False
    consultation_resolved: bool = False
    reintroduced_sbc_art25_controls: bool = False
    art27_public_policy_genuine_present_threat: bool = False
    same_italian_bcp_reentry: bool = True

    def to_dict(self) -> Dict[str, Any]:
        return {
            "action_type": self.action_type.value,
            "country": self.country.value,
            "doc_id": self.doc_id,
            "doc_type": self.doc_type.value if self.doc_type else None,
            "target_id": self.target_id,
            "new_bio_profile": self.new_bio_profile,
            "new_category": self.new_category.value if self.new_category else None,
            "valid_until": self.valid_until,
            "note": self.note,
            "transit_to_issuing_ms": self.transit_to_issuing_ms,
            "carrier_strict_art39_gate": self.carrier_strict_art39_gate,
            "route_kind": self.route_kind,
            "art28_prior_consultation_required": self.art28_prior_consultation_required,
            "consultation_resolved": self.consultation_resolved,
            "reintroduced_sbc_art25_controls": self.reintroduced_sbc_art25_controls,
            "art27_public_policy_genuine_present_threat": self.art27_public_policy_genuine_present_threat,
            "same_italian_bcp_reentry": self.same_italian_bcp_reentry,
        }


# --- 6 State Planes ---


@dataclass(frozen=True)
class IdentityState:
    person_id: str
    nationalities: Tuple[str, ...]
    biographical_variants: Tuple[str, ...]
    active_bio_profile: str
    eu_citizen: bool = False
    identity_categories: Tuple[LegalCategory, ...] = (LegalCategory.TCN_SHORT_STAY,)
    eu_sponsor_nationality_ms: Optional[CountryCode] = None
    eu_sponsor_host_ms: Optional[CountryCode] = None
    accompanying_or_joining_eu_sponsor: bool = False
    family_link_proven: bool = False


@dataclass(frozen=True)
class DocumentRecord:
    doc_id: str
    doc_type: DocType
    issuing_state: CountryCode
    linked_passport_id: Optional[str]
    territorial_scope: Tuple[CountryCode, ...]
    valid_from: int
    valid_until: int
    sbc_art39_notified: bool
    legal_status: DocLegalStatus
    physical_possession: bool
    bio_profile: str
    timestamps: EventTimestamps
    direct_issuing_ms_reentry_only: bool = False
    exit_extinguishes_validity: bool = False
    requires_expired_card_pairing: bool = False
    paired_expired_card_present: bool = True
    requires_same_bcp_reentry: bool = False


@dataclass(frozen=True)
class DocumentState:
    documents: Tuple[DocumentRecord, ...] = ()


@dataclass(frozen=True)
class CountryEntitlement:
    country: CountryCode
    entry_right: EntryRight
    stay_basis: Tuple[StayBasis, ...]
    intra_schengen_move: bool = False
    ees_exempt: bool = False
    etias_exempt: bool = False
    non_refoulement_shield: bool = False


@dataclass(frozen=True)
class EntitlementState:
    by_country: Tuple[CountryEntitlement, ...] = ()

    def get(self, country: CountryCode) -> Optional[CountryEntitlement]:
        for c in self.by_country:
            if c.country == country:
                return c
        return None


@dataclass(frozen=True)
class BorderEvent:
    event_id: str
    kind: str  # "ENTER" or "EXIT"
    country: CountryCode
    day_tick: int
    timestamps: EventTimestamps


@dataclass(frozen=True)
class SpatialState:
    physical_country: CountryCode = CountryCode.THIRD_COUNTRY
    zone_type: ZoneType = ZoneType.OUTSIDE_SCHENGEN
    legal_fiction_non_entry: bool = False
    crossing_history: Tuple[BorderEvent, ...] = ()
    last_border_outcome: str = "NONE"


@dataclass(frozen=True)
class ApplicationRecord:
    app_id: str
    target_doc_type: DocType
    country: CountryCode
    filed_at: int
    status: str = "PENDING"  # PENDING | GRANTED | REFUSED


@dataclass(frozen=True)
class AdminDecision:
    decision_id: str
    decision_kind: str  # ALERT_BASIS | REFUSAL | REVOCATION
    country: CountryCode
    target_id: str
    active: bool = True
    suspended: bool = False
    suspended_at: Optional[int] = None


@dataclass(frozen=True)
class AppealRecord:
    appeal_id: str
    decision_id: str
    filed_at: int
    auto_suspensive: bool = False
    judicial_stay_granted: bool = False
    stay_service_time: Optional[int] = None


@dataclass(frozen=True)
class SireneConsultation:
    consult_id: str
    alert_ms: CountryCode
    permit_ms: CountryCode
    initiated_at: int
    status: str = "PENDING"
    blocking_activation: bool = False


@dataclass(frozen=True)
class AdminProcState:
    pending_applications: Tuple[ApplicationRecord, ...] = ()
    active_decisions: Tuple[AdminDecision, ...] = ()
    active_appeals: Tuple[AppealRecord, ...] = ()
    sirene_consultations: Tuple[SireneConsultation, ...] = ()


@dataclass(frozen=True)
class EESFile:
    present: bool = False
    erased: bool = False
    entry_day: Optional[int] = None
    exit_day: Optional[int] = None
    overstayer_flag: bool = False
    calc_days: int = 0
    last_updated: Optional[int] = None
    stay_intervals: Tuple[Tuple[int, Optional[int]], ...] = ()


@dataclass(frozen=True)
class VISRecord:
    doc_id: str
    doc_type: DocType
    issuing_state: CountryCode
    status: DocLegalStatus
    visible_at: int


@dataclass(frozen=True)
class SISAlert24:
    alert_id: str
    issuing_ms: CountryCode
    decision_id: str
    active: bool
    db_entry_at: int
    db_visible_at: int
    withdrawn_at: Optional[int] = None
    withdraw_visible_at: Optional[int] = None
    pending_art28_consultation: bool = False


@dataclass(frozen=True)
class ETIASRecord:
    doc_id: str
    linked_passport_id: str
    status: DocLegalStatus
    bio_profile: str
    visible_at: int


@dataclass(frozen=True)
class CIRIdentity:
    cir_id: str
    bio_profile: str
    source_doc_id: str


@dataclass(frozen=True)
class MIDLink:
    link_id: str
    id_a: str
    id_b: str
    color: MIDLinkColor
    verified: bool


@dataclass(frozen=True)
class PendingSyncMessage:
    msg_id: str
    source_sys: str
    target_sys: str
    payload_kind: str  # EES_ERASE | SIS_WITHDRAW | VIS_STATUS | MID_CHECK
    target_id: str
    new_status: str
    visible_at: int


@dataclass(frozen=True)
class CarrierDataRecord:
    record_id: str
    route_kind: str
    checked_at: int
    outcome: str


@dataclass(frozen=True)
class DatabaseState:
    ees_file: EESFile = EESFile()
    vis_records: Tuple[VISRecord, ...] = ()
    sis_border_alerts: Tuple[SISAlert24, ...] = ()
    etias_record: Optional[ETIASRecord] = None
    cir_identities: Tuple[CIRIdentity, ...] = ()
    mid_links: Tuple[MIDLink, ...] = ()
    sync_queue: Tuple[PendingSyncMessage, ...] = ()
    national_alert_countries: Tuple[CountryCode, ...] = ()
    api_pnr_submissions: Tuple[CarrierDataRecord, ...] = ()
    ees_operational: bool = True
    ees_cutover_tick: Optional[int] = None


@dataclass(frozen=True)
class SchengenState:
    identity: IdentityState
    documents: DocumentState
    entitlements: EntitlementState
    spatial: SpatialState
    admin_proc: AdminProcState
    databases: DatabaseState
    clock: int = 0
    epistemic_label: str = APPROVED_DISCLAIMER
    rule_status: str = APPROVED_RULE_STATUS

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _upsert_entitlement(
    ent_state: EntitlementState, updated: CountryEntitlement
) -> EntitlementState:
    items = [c for c in ent_state.by_country if c.country != updated.country]
    items.append(updated)
    items.sort(key=lambda c: c.country.value)
    return EntitlementState(by_country=tuple(items))


def _is_doc_currently_valid(d: DocumentRecord, clock: int) -> bool:
    """A document is currently valid iff status is VALID and valid_from <= clock <= valid_until."""
    return d.legal_status == DocLegalStatus.VALID and d.valid_from <= clock <= d.valid_until


def _active_valid_passport(
    state: SchengenState, at_clock: Optional[int] = None
) -> Optional[DocumentRecord]:
    clk = state.clock if at_clock is None else at_clock
    for d in state.documents.documents:
        if d.doc_type == DocType.PASSPORT and _is_doc_currently_valid(d, clk):
            return d
    return None


def _has_valid_residence_permit(
    state: SchengenState,
    country: Optional[CountryCode] = None,
    at_clock: Optional[int] = None,
) -> bool:
    clk = state.clock if at_clock is None else at_clock
    for d in state.documents.documents:
        if d.doc_type == DocType.RESIDENCE_PERMIT_1030 and _is_doc_currently_valid(d, clk):
            if country is None or d.issuing_state == country:
                if (not d.territorial_scope) or (d.issuing_state in d.territorial_scope):
                    return True
    return False


# Public alias for callers referencing has_valid_res_permit
has_valid_res_permit = _has_valid_residence_permit


def _doc_bound_and_valid(
    d: DocumentRecord,
    pp: Optional[DocumentRecord],
    target_country: Optional[CountryCode],
    at_clock: int,
    check_scope: bool = True,
) -> bool:
    """
    Verify document validity window, physical possession, active passport linkage,
    biographical profile match, and optional territorial scope coverage.
    """
    if not (_is_doc_currently_valid(d, at_clock) and d.physical_possession):
        return False
    if pp is None:
        return False
    if d.linked_passport_id is not None and d.linked_passport_id != pp.doc_id:
        return False
    if d.bio_profile != pp.bio_profile:
        return False
    if check_scope and target_country is not None and d.territorial_scope and target_country not in d.territorial_scope:
        return False
    return True


def _has_sbc_art6_5a_transit_permit(
    state: SchengenState,
    entry_country: CountryCode,
    at_clock: int,
) -> bool:
    """
    SBC Art. 6(5)(a) transit entitlement: traveler physically holds a valid,
    Art. 39-notified residence permit, D-visa, or Annex 22 notified renewal receipt
    issued by another Member State.
    """
    pp = _active_valid_passport(state, at_clock=at_clock)
    for d in state.documents.documents:
        if d.issuing_state == entry_country or not d.sbc_art39_notified:
            continue
        if d.doc_type in (DocType.RESIDENCE_PERMIT_1030, DocType.VISA_D_LONG_STAY):
            if _doc_bound_and_valid(d, pp, None, at_clock, check_scope=False):
                return True
        elif d.doc_type == DocType.RENEWAL_RECEIPT:
            if (not d.requires_expired_card_pairing or d.paired_expired_card_present) and _doc_bound_and_valid(
                d, pp, None, at_clock, check_scope=False
            ):
                return True
    return False


def _is_annex_ii_visa_exempt(state: SchengenState) -> bool:
    """Return True iff traveler holds an Annex II visa-exempt nationality (or EU citizenship)."""
    return any(
        "ANNEX_II" in nat.upper() or nat.upper() == "EU_CITIZEN"
        for nat in state.identity.nationalities
    )


def _has_provisional_reentry_right(
    state: SchengenState,
    entry_country: CountryCode,
    at_clock: int,
    same_bcp: bool = True,
) -> bool:
    """
    Derive whether a provisional renewal document (`RENEWAL_RECEIPT`) confers
    external border re-entry into `entry_country` from statutory flags:
      - Annex 22 / SBC Art. 39 notified (`sbc_art39_notified=True`) -> Schengen-wide
        re-entry and third-MS hub transit (subject to expired-card pairing if required).
      - Direct national exception (`direct_issuing_ms_reentry_only=True`) -> re-entry
        only directly at `d.issuing_state`'s own external border (and same BCP when
        `requires_same_bcp_reentry=True`, e.g. IT Nota Min. Interno 400/C/2006),
        never third-MS transit.
      - Exit-extinguished documents (e.g. HU ITJI) have already been invalidated on
        exit and fail `_is_doc_currently_valid`.
    """
    pp = _active_valid_passport(state, at_clock=at_clock)
    for d in state.documents.documents:
        if d.doc_type != DocType.RENEWAL_RECEIPT:
            continue
        if d.requires_expired_card_pairing and not d.paired_expired_card_present:
            continue
        if not _doc_bound_and_valid(d, pp, None, at_clock, check_scope=False):
            continue
        if d.sbc_art39_notified:
            if (not d.territorial_scope) or (entry_country in d.territorial_scope):
                return True
        elif d.direct_issuing_ms_reentry_only and entry_country == d.issuing_state:
            if (not d.requires_same_bcp_reentry) or same_bcp:
                return True
    return False


def _has_valid_art39_eu_family_card(
    state: SchengenState,
    at_clock: Optional[int] = None,
    target_country: Optional[CountryCode] = None,
) -> bool:
    """
    Return True iff traveler holds a valid, passport-bound Art. 10/20 EU family card
    that IS notified under SBC Art. 39 (ordinary Schengen residence-permit exemption
    under SBC Art. 6(1)(b) / Art. 2(16), WITHOUT conferring Dir 2004/38 SIS override).
    """
    clk = state.clock if at_clock is None else at_clock
    pp = _active_valid_passport(state, at_clock=clk)
    for d in state.documents.documents:
        if (
            d.doc_type == DocType.EU_FAMILY_CARD_10_20
            and d.sbc_art39_notified
            and _doc_bound_and_valid(
                d, pp, target_country, clk, check_scope=(target_country is not None)
            )
        ):
            return True
    return False


def _has_valid_eu_family_card(
    state: SchengenState,
    at_clock: Optional[int] = None,
    target_country: Optional[CountryCode] = None,
) -> bool:
    clk = state.clock if at_clock is None else at_clock
    pp = _active_valid_passport(state, at_clock=clk)
    for d in state.documents.documents:
        if d.doc_type == DocType.EU_FAMILY_CARD_10_20 and _doc_bound_and_valid(
            d, pp, target_country, clk, check_scope=(target_country is not None)
        ):
            return True
    return False


def derive_dir_2004_38_entitlement(
    state: SchengenState,
    target_country: CountryCode,
    at_clock: Optional[int] = None,
) -> bool:
    """
    Derive Dir 2004/38 Art. 3(1) free-movement entitlement from primary facts:
      1. Mobile EU citizen sponsor (`eu_sponsor_host_ms != eu_sponsor_nationality_ms`,
         McCarthy C-434/09) exercising free movement in `target_country`.
      2. Traveler is `accompanying_or_joining_eu_sponsor`.
      3. Valid passport + either unexpired bound Art. 10/20 card OR `family_link_proven`.
    """
    clk = state.clock if at_clock is None else at_clock
    id_st = state.identity
    if id_st.eu_citizen:
        return True
    mobile_sponsor = (
        id_st.eu_sponsor_nationality_ms is not None
        and id_st.eu_sponsor_host_ms is not None
        and id_st.eu_sponsor_host_ms != id_st.eu_sponsor_nationality_ms
        and id_st.eu_sponsor_host_ms == target_country
    )
    if not (mobile_sponsor and id_st.accompanying_or_joining_eu_sponsor):
        return False
    pp = _active_valid_passport(state, at_clock=clk)
    if pp is None or not pp.physical_possession:
        return False
    has_card = _has_valid_eu_family_card(state, at_clock=clk, target_country=target_country)
    return has_card or id_st.family_link_proven


def _sync_derived_dir_2004_38_entitlement(
    state: SchengenState,
    target_country: CountryCode,
    at_clock: int,
) -> Tuple[EntitlementState, bool]:
    """
    Dynamically derive (or strip stale) `OVERRIDDEN_EU_FREE_MOVEMENT` entitlement
    for `target_country` without pre-seeding unconditional rights.
    """
    if state.identity.eu_citizen:
        return state.entitlements, True
    derived = derive_dir_2004_38_entitlement(state, target_country, at_clock=at_clock)
    cur_ent = state.entitlements.get(target_country)
    if derived:
        new_ent = _upsert_entitlement(
            state.entitlements,
            CountryEntitlement(
                country=target_country,
                entry_right=EntryRight.OVERRIDDEN_EU_FREE_MOVEMENT,
                stay_basis=(StayBasis.EU_FREE_MOVEMENT_DERIVED,),
                intra_schengen_move=True,
                ees_exempt=True,
                etias_exempt=True,
                non_refoulement_shield=cur_ent.non_refoulement_shield if cur_ent else False,
            ),
        )
        return new_ent, True
    if (
        cur_ent is not None
        and cur_ent.entry_right == EntryRight.OVERRIDDEN_EU_FREE_MOVEMENT
        and StayBasis.EU_FREE_MOVEMENT_DERIVED in cur_ent.stay_basis
    ):
        remaining = tuple(b for b in cur_ent.stay_basis if b != StayBasis.EU_FREE_MOVEMENT_DERIVED)
        if remaining:
            new_ent = _upsert_entitlement(
                state.entitlements,
                replace(
                    cur_ent,
                    entry_right=EntryRight.PERMITTED,
                    stay_basis=remaining,
                ),
            )
        else:
            items = tuple(c for c in state.entitlements.by_country if c.country != target_country)
            new_ent = EntitlementState(by_country=items)
        return new_ent, False
    return state.entitlements, False


def _has_visible_active_sis_alert(state: SchengenState) -> bool:
    for a in state.databases.sis_border_alerts:
        if (
            a.active
            and (not a.pending_art28_consultation)
            and a.db_visible_at <= state.clock
            and (a.withdraw_visible_at is None or state.clock < a.withdraw_visible_at)
        ):
            blocking_pending = any(
                c.alert_ms == a.issuing_ms
                and c.status == "PENDING"
                and c.blocking_activation
                for c in state.admin_proc.sirene_consultations
            )
            if not blocking_pending:
                return True
    return False


def judicial_suspension_active(
    state: SchengenState, decision_id: Optional[str] = None
) -> bool:
    """
    A judicial suspension takes legal effect only upon service (clock >= suspended_at),
    aligned with Z3 `t_approach_ms_c >= t_suspend_service`.
    """
    for d in state.admin_proc.active_decisions:
        if decision_id is not None and d.decision_id != decision_id:
            continue
        if d.suspended and d.suspended_at is not None and state.clock >= d.suspended_at:
            return True
    return False


def _has_unverified_yellow_mid(state: SchengenState) -> bool:
    for m in state.databases.mid_links:
        if m.color == MIDLinkColor.YELLOW and not m.verified:
            return True
    return False


def _etias_valid_for_active_passport(
    state: SchengenState, at_clock: Optional[int] = None
) -> bool:
    clk = state.clock if at_clock is None else at_clock
    pp = _active_valid_passport(state, at_clock=clk)
    etias = state.databases.etias_record
    if pp is None or etias is None:
        return False
    if not (
        etias.status == DocLegalStatus.VALID
        and etias.visible_at <= clk
        and etias.linked_passport_id == pp.doc_id
        and etias.bio_profile == pp.bio_profile
    ):
        return False
    matching_doc = next(
        (
            d
            for d in state.documents.documents
            if d.doc_id == etias.doc_id and d.doc_type == DocType.ETIAS_AUTH
        ),
        None,
    )
    if matching_doc is not None and not _is_doc_currently_valid(matching_doc, clk):
        return False
    return True


def compute_rolling_180_days(
    intervals: Sequence[Tuple[int, Optional[int]]],
    at_day: int,
) -> int:
    """
    Compute cumulative inclusive days spent in the 180-day sliding window
    [at_day - 179, at_day] per SBC Art. 6(1)-(2) and EES Reg Art. 11.
    Overlapping/same-day exit+re-entry intervals are merged so days are not double-counted.
    """
    win_start = at_day - 179
    clipped: List[Tuple[int, int]] = []
    for start_day, end_opt in intervals:
        end_day = at_day if end_opt is None else min(end_opt, at_day)
        s = max(start_day, win_start)
        e = min(end_day, at_day)
        if s <= e:
            clipped.append((s, e))
    if not clipped:
        return 0
    clipped.sort()
    merged: List[Tuple[int, int]] = [clipped[0]]
    for s, e in clipped[1:]:
        prev_s, prev_e = merged[-1]
        if s <= prev_e:
            merged[-1] = (prev_s, max(prev_e, e))
        else:
            merged.append((s, e))
    return sum(e - s + 1 for s, e in merged)


def _history_stay_intervals(
    crossing_history: Sequence[BorderEvent],
) -> Tuple[Tuple[int, Optional[int]], ...]:
    intervals: List[Tuple[int, Optional[int]]] = []
    open_start: Optional[int] = None
    for ev in crossing_history:
        if ev.kind == "ENTER" and open_start is None:
            open_start = ev.day_tick
        elif ev.kind == "EXIT" and open_start is not None:
            intervals.append((open_start, ev.day_tick))
            open_start = None
    if open_start is not None:
        intervals.append((open_start, None))
    return tuple(intervals)


def _ees_stay_intervals(ees: EESFile) -> Tuple[Tuple[int, Optional[int]], ...]:
    if ees.stay_intervals:
        return ees.stay_intervals
    if ees.entry_day is not None:
        return ((ees.entry_day, ees.exit_day),)
    return ()


def actual_overstayer(state: SchengenState) -> bool:
    """Ground-truth substantive overstayer check (independent of EES DB view)."""
    if (
        state.spatial.zone_type != ZoneType.INSIDE_TERRITORY
        or state.spatial.legal_fiction_non_entry
    ):
        return False
    if state.identity.eu_citizen:
        return False
    cur_country = state.spatial.physical_country
    if _has_valid_residence_permit(state, cur_country):
        return False
    ent = state.entitlements.get(cur_country)
    permits_for_country = [
        d
        for d in state.documents.documents
        if d.doc_type == DocType.RESIDENCE_PERMIT_1030 and d.issuing_state == cur_country
    ]
    if ent is not None:
        if StayBasis.PENDING_RENEWAL_DOMESTIC in ent.stay_basis:
            return False
        if StayBasis.NATIONAL_RESIDENCE in ent.stay_basis and not permits_for_country:
            return False
    enters = [e for e in state.spatial.crossing_history if e.kind == "ENTER"]
    exits = [e for e in state.spatial.crossing_history if e.kind == "EXIT"]
    if len(enters) <= len(exits):
        return False
    rolling_days = compute_rolling_180_days(
        _history_stay_intervals(state.spatial.crossing_history),
        state.clock,
    )
    return rolling_days > 90


def ees_reports_overstayer(state: SchengenState) -> bool:
    """EES shadow database overstayer flag."""
    ees = state.databases.ees_file
    return ees.present and (not ees.erased) and ees.overstayer_flag


class SchengenOracle(
    LegalTransitionSystem[SchengenState, SchengenAction, Tuple[str, str, str], BorderEvent]
):
    """
    Independent Python forward-simulation state machine (Track 2 Approved Model v1.1).
    Implements verified core transition operations with P1, P3, and P4 checks.
    """

    def entitlements(self, state: SchengenState) -> Sequence[Tuple[str, str, str]]:
        out: List[Tuple[str, str, str]] = []
        for c in state.entitlements.by_country:
            for basis in c.stay_basis:
                out.append((c.country.value, c.entry_right.value, basis.value))
        return tuple(sorted(out))

    def historical_facts(self, state: SchengenState) -> Sequence[BorderEvent]:
        return state.spatial.crossing_history

    def is_db_correction(self, action: SchengenAction) -> bool:
        return action.action_type in (ActionType.CORRECT, ActionType.DELETE)

    def is_sync_action(self, action: SchengenAction) -> bool:
        return action.action_type == ActionType.SYNCHRONIZE

    def precondition(self, state: SchengenState, step: TransitionStep[SchengenAction]) -> Tuple[bool, str]:
        act = step.action
        ts = step.timestamps
        if step.provenance != ActProvenance.LAWFUL_STATUTORY_ACT:
            return False, f"Track-2 approved model requires LAWFUL_STATUTORY_ACT, got {step.provenance.value}"

        ts_ok, ts_msg = ts.validate_lawful_timestamps(state.clock)
        if not ts_ok:
            return False, ts_msg

        at = act.action_type
        eval_clock = ts.t_execution
        if at == ActionType.ENTER:
            if state.spatial.zone_type == ZoneType.INSIDE_TERRITORY:
                return False, "Cannot Enter while already INSIDE_TERRITORY"
            if _active_valid_passport(state, at_clock=eval_clock) is None:
                return False, "No valid passport presented for external border entry"
            return True, "OK"

        if at == ActionType.EXIT:
            if state.spatial.zone_type != ZoneType.INSIDE_TERRITORY:
                return False, "Cannot Exit unless INSIDE_TERRITORY"
            return True, "OK"

        if at == ActionType.APPLY:
            if act.doc_type is None:
                return False, "Apply requires doc_type"
            app_clock = ts.t_application if ts.t_application is not None else ts.t_decision
            if app_clock < state.clock:
                return (
                    False,
                    f"Non-monotonic application clock: t_application ({app_clock}) < current_clock ({state.clock})",
                )
            return True, "OK"

        if at == ActionType.ISSUE:
            if act.doc_id is None or act.doc_type is None:
                return False, "Issue requires doc_id and doc_type"
            has_pending = any(
                a.target_doc_type == act.doc_type and a.country == act.country and a.status == "PENDING"
                for a in state.admin_proc.pending_applications
            )
            if not has_pending:
                return False, f"No pending application for {act.doc_type.value} in {act.country.value}"
            if (
                act.doc_type == DocType.RESIDENCE_PERMIT_1030
                and state.databases.ees_file.present
                and not state.databases.ees_file.erased
                and (ts.t_db_visible - ts.t_decision) > 7
            ):
                return (
                    False,
                    "EES Art. 35(6) 5-working-day limit exceeded under LAWFUL_STATUTORY_ACT: "
                    f"t_db_visible ({ts.t_db_visible}) - t_decision ({ts.t_decision}) > 7",
                )
            return True, "OK"

        if at == ActionType.REVOKE:
            if act.doc_id is None:
                return False, "Revoke requires doc_id"
            doc = next((d for d in state.documents.documents if d.doc_id == act.doc_id), None)
            if doc is None or not _is_doc_currently_valid(doc, eval_clock):
                return False, f"Document {act.doc_id} not VALID for revocation"
            return True, "OK"

        if at == ActionType.ALERT:
            if act.target_id is None:
                return False, "Alert requires target_id (alert_id)"
            return True, "OK"

        if at == ActionType.WITHDRAW_ALERT:
            if act.target_id is None:
                return False, "WithdrawAlert requires target_id (alert_id)"
            alert = next((a for a in state.databases.sis_border_alerts if a.alert_id == act.target_id), None)
            if alert is None or not alert.active:
                return False, f"SIS alert {act.target_id} not active"
            dec = next((d for d in state.admin_proc.active_decisions if d.decision_id == alert.decision_id), None)
            if dec is None or not (dec.suspended or not dec.active):
                return False, "Lawful WithdrawAlert requires suspended or inactive underlying decision"
            return True, "OK"

        if at == ActionType.APPEAL:
            if act.target_id is None:
                return False, "Appeal requires target_id (decision_id)"
            dec = next((d for d in state.admin_proc.active_decisions if d.decision_id == act.target_id), None)
            if dec is None or not dec.active:
                return False, f"Decision {act.target_id} not active for appeal"
            return True, "OK"

        if at == ActionType.SUSPEND:
            if act.target_id is None:
                return False, "Suspend requires target_id (decision_id)"
            has_appeal = any(ap.decision_id == act.target_id for ap in state.admin_proc.active_appeals)
            if not has_appeal:
                return False, f"No active appeal for decision {act.target_id}"
            return True, "OK"

        if at == ActionType.CORRECT:
            return True, "OK"

        if at == ActionType.DELETE:
            if act.target_id == "EES":
                ent = state.entitlements.get(act.country)
                exempt = (ent is not None and ent.ees_exempt) or _has_valid_residence_permit(
                    state, at_clock=eval_clock
                )
                if not exempt:
                    return False, "Lawful EES Art. 35(6) Delete requires EES-exempt / residence status"
                if not state.databases.ees_file.present or state.databases.ees_file.erased:
                    return False, "No active EES file to delete"
                return True, "OK"
            return True, "OK"

        if at == ActionType.SYNCHRONIZE:
            return True, "OK"

        if at == ActionType.CHANGE_PASSPORT:
            if act.doc_id is None:
                return False, "ChangePassport requires new passport doc_id"
            if _active_valid_passport(state, at_clock=eval_clock) is None:
                return False, "No existing passport to replace"
            return True, "OK"

        if at == ActionType.CHANGE_RESIDENCE_STATUS:
            if act.new_category is None:
                return False, "ChangeResidenceStatus requires new_category"
            return True, "OK"

        if at == ActionType.PRE_BOARD_CHECK:
            if act.route_kind.startswith("INTERNAL_SCHENGEN_") and not act.reintroduced_sbc_art25_controls:
                return (
                    False,
                    f"Systematic carrier document check on internal Schengen route ({act.route_kind}) "
                    "barred by Touring Tours (C-412/17) / SBC Art. 23 without reintroduced SBC Art. 25 controls",
                )
            if state.spatial.zone_type == ZoneType.INSIDE_TERRITORY:
                return False, "PreBoardCheck only applies prior to departure outside Schengen"
            pbc_clock = ts.t_pre_boarding_check if ts.t_pre_boarding_check is not None else eval_clock
            if _active_valid_passport(state, at_clock=pbc_clock) is None:
                return False, "No valid passport presented at pre-boarding carrier check"
            return True, "OK"

        return False, f"Unsupported action type: {at}"

    def step(self, state: SchengenState, step: TransitionStep[SchengenAction]) -> TransitionResult[SchengenState]:
        pre_ok, pre_msg = self.precondition(state, step)
        if not pre_ok:
            return TransitionResult(ok=False, next_state=None, violation_reason=pre_msg)

        act = step.action
        ts = step.timestamps
        at = act.action_type
        new_clock = max(state.clock, ts.t_execution)

        if at == ActionType.ENTER:
            return TransitionResult(ok=True, next_state=self._step_enter(state, act, ts, new_clock))
        if at == ActionType.EXIT:
            return TransitionResult(ok=True, next_state=self._step_exit(state, act, ts, new_clock))
        if at == ActionType.APPLY:
            return TransitionResult(ok=True, next_state=self._step_apply(state, act, ts, new_clock))
        if at == ActionType.ISSUE:
            return TransitionResult(ok=True, next_state=self._step_issue(state, act, ts, new_clock))
        if at == ActionType.REVOKE:
            return TransitionResult(ok=True, next_state=self._step_revoke(state, act, ts, new_clock))
        if at == ActionType.ALERT:
            return TransitionResult(ok=True, next_state=self._step_alert(state, act, ts, new_clock))
        if at == ActionType.WITHDRAW_ALERT:
            return TransitionResult(ok=True, next_state=self._step_withdraw_alert(state, act, ts, new_clock))
        if at == ActionType.APPEAL:
            return TransitionResult(ok=True, next_state=self._step_appeal(state, act, ts, new_clock))
        if at == ActionType.SUSPEND:
            return TransitionResult(ok=True, next_state=self._step_suspend(state, act, ts, new_clock))
        if at == ActionType.CORRECT:
            return TransitionResult(ok=True, next_state=self._step_correct(state, act, ts, new_clock))
        if at == ActionType.DELETE:
            return TransitionResult(ok=True, next_state=self._step_delete(state, act, ts, new_clock))
        if at == ActionType.SYNCHRONIZE:
            return TransitionResult(ok=True, next_state=self._step_synchronize(state, ts, new_clock))
        if at == ActionType.CHANGE_PASSPORT:
            return TransitionResult(ok=True, next_state=self._step_change_passport(state, act, ts, new_clock))
        if at == ActionType.CHANGE_RESIDENCE_STATUS:
            return TransitionResult(ok=True, next_state=self._step_change_residence_status(state, act, ts, new_clock))
        if at == ActionType.PRE_BOARD_CHECK:
            return TransitionResult(ok=True, next_state=self._step_pre_board_check(state, act, ts, new_clock))

        return TransitionResult(ok=False, next_state=None, violation_reason=f"Unhandled action {at}")

    def _step_enter(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        tmp_state = replace(state, clock=new_clock)
        synced_ent, dir_2004_38_derived = _sync_derived_dir_2004_38_entitlement(
            tmp_state, act.country, new_clock
        )
        tmp_state = replace(tmp_state, entitlements=synced_ent)
        ent = tmp_state.entitlements.get(act.country)
        is_eu_citizen = tmp_state.identity.eu_citizen
        non_refoulement = ent is not None and ent.non_refoulement_shield
        pp = _active_valid_passport(tmp_state)
        physical_docs_ok = (
            pp is not None
            and pp.physical_possession
            and ((not pp.territorial_scope) or (act.country in pp.territorial_scope))
        )
        has_sis_hit = _has_visible_active_sis_alert(tmp_state)
        on_national_alert = act.country in tmp_state.databases.national_alert_countries
        transit_override = (
            act.transit_to_issuing_ms
            and (not on_national_alert)
            and _has_sbc_art6_5a_transit_permit(tmp_state, act.country, new_clock)
        )
        has_art39_eu_family_card = _has_valid_art39_eu_family_card(
            tmp_state, at_clock=new_clock, target_country=act.country
        )
        has_valid_uniform_visa = any(
            d.doc_type == DocType.VISA_C_UNIFORM
            and _doc_bound_and_valid(d, pp, act.country, new_clock, check_scope=True)
            for d in tmp_state.documents.documents
        )
        is_annex_ii_visa_exempt = _is_annex_ii_visa_exempt(tmp_state)
        ees_f = tmp_state.databases.ees_file
        base_intervals = (
            _ees_stay_intervals(ees_f)
            if (ees_f.present and not ees_f.erased)
            else _history_stay_intervals(tmp_state.spatial.crossing_history)
        )
        projected_short_stay_days = compute_rolling_180_days(
            base_intervals + ((ts.t_execution, None),),
            ts.t_execution,
        )
        within_90_180_budget = projected_short_stay_days <= 90
        etias_short_stay_ok = (
            _etias_valid_for_active_passport(tmp_state)
            and is_annex_ii_visa_exempt
            and within_90_180_budget
        )
        provisional_reentry_ok = _has_provisional_reentry_right(
            tmp_state, act.country, new_clock, same_bcp=act.same_italian_bcp_reentry
        )
        pending_renewal_only = (
            ent is not None
            and StayBasis.PENDING_RENEWAL_DOMESTIC in ent.stay_basis
            and not any(
                b in ent.stay_basis
                for b in (
                    StayBasis.NATIONAL_RESIDENCE,
                    StayBasis.SHORT_STAY_90_180,
                    StayBasis.EU_FREE_MOVEMENT_DERIVED,
                )
            )
        )
        has_yellow_mid = _has_unverified_yellow_mid(tmp_state)
        if pending_renewal_only and not (
            is_eu_citizen or transit_override or dir_2004_38_derived or has_art39_eu_family_card
        ):
            etias_ok = (
                provisional_reentry_ok
                or has_valid_uniform_visa
                or etias_short_stay_ok
            )
            substantive_ok = (
                provisional_reentry_ok
                or has_valid_uniform_visa
                or etias_short_stay_ok
            )
        else:
            etias_ok = (
                is_eu_citizen
                or transit_override
                or dir_2004_38_derived
                or has_art39_eu_family_card
                or provisional_reentry_ok
                or has_valid_uniform_visa
                or (ent is not None and ent.etias_exempt)
                or etias_short_stay_ok
            )
            substantive_ok = (
                is_eu_citizen
                or transit_override
                or dir_2004_38_derived
                or has_art39_eu_family_card
                or provisional_reentry_ok
                or has_valid_uniform_visa
                or etias_short_stay_ok
                or (
                    ent is not None
                    and ent.entry_right in (EntryRight.PERMITTED, EntryRight.OVERRIDDEN_EU_FREE_MOVEMENT)
                )
            )

        # Mandatory statutory overrides: non-refoulement (SBC Art. 6(5)(c)/14(1)) & EU citizen (Dir 2004/38)
        if non_refoulement:
            outcome = "ADMITTED_NON_REFOULEMENT_OVERRIDE"
        elif is_eu_citizen:
            outcome = "ADMITTED_EU_CITIZEN_OVERRIDE"
        elif has_sis_hit and dir_2004_38_derived:
            # Dir 2004/38 Art. 27 & Commission v Spain (C-503/03): routine SIS Art. 24 alert
            # cannot automatically refuse a Dir 2004/38 beneficiary absent individualized Art. 27 threat.
            if act.art27_public_policy_genuine_present_threat:
                refusal = AdminDecision(
                    decision_id=f"REF_ART27_{new_clock}",
                    decision_kind="REFUSAL",
                    country=act.country,
                    target_id=act.country.value,
                    active=True,
                )
                new_admin = replace(
                    state.admin_proc,
                    active_decisions=state.admin_proc.active_decisions + (refusal,),
                )
                new_spatial = replace(
                    state.spatial,
                    last_border_outcome="REFUSED_DIR_2004_38_ART27_PUBLIC_POLICY",
                )
                return replace(tmp_state, admin_proc=new_admin, spatial=new_spatial)
            outcome = "ADMITTED_DIR_2004_38_ART27_SIS_OVERRIDE"
        elif has_sis_hit and not transit_override:
            refusal = AdminDecision(
                decision_id=f"REF_SIS_{new_clock}",
                decision_kind="REFUSAL",
                country=act.country,
                target_id=act.country.value,
                active=True,
            )
            new_admin = replace(
                state.admin_proc,
                active_decisions=state.admin_proc.active_decisions + (refusal,),
            )
            new_spatial = replace(
                state.spatial,
                last_border_outcome="REFUSED_SIS_ART24",
            )
            return replace(tmp_state, admin_proc=new_admin, spatial=new_spatial)
        elif (not etias_ok) or (not substantive_ok) or (not physical_docs_ok):
            if (not etias_ok) and has_yellow_mid:
                outcome = "LOCKED_ETIAS_AND_MID_YELLOW"
            elif etias_ok and substantive_ok and not physical_docs_ok:
                outcome = "REFUSED_NO_PHYSICAL_DOCUMENT"
            else:
                outcome = "REFUSED_BORDER_CHECK"
            refusal = AdminDecision(
                decision_id=f"REF_BORDER_{new_clock}",
                decision_kind="REFUSAL",
                country=act.country,
                target_id=act.country.value,
                active=True,
            )
            new_admin = replace(
                state.admin_proc,
                active_decisions=state.admin_proc.active_decisions + (refusal,),
            )
            new_spatial = replace(state.spatial, last_border_outcome=outcome)
            return replace(tmp_state, admin_proc=new_admin, spatial=new_spatial)
        elif has_yellow_mid:
            # Reg 2019/817 Arts. 1(2) & 29: unverified MID YELLOW link alone is NOT a ground
            # for formal SBC Art. 14 refusal; refer to manual second-line verification.
            new_spatial = replace(
                state.spatial,
                physical_country=act.country,
                zone_type=ZoneType.EXTERNAL_BORDER_CHECKPOINT,
                legal_fiction_non_entry=True,
                last_border_outcome="HELD_PENDING_MID_VERIFICATION",
            )
            return replace(tmp_state, spatial=new_spatial)
        else:
            outcome = (
                "ADMITTED_TRANSIT_SBC_ART6_5_A"
                if transit_override
                and (
                    has_sis_hit
                    or ent is None
                    or ent.entry_right not in (EntryRight.PERMITTED, EntryRight.OVERRIDDEN_EU_FREE_MOVEMENT)
                )
                else "ADMITTED"
            )

        ev = BorderEvent(
            event_id=f"EV_ENTER_{len(state.spatial.crossing_history)}",
            kind="ENTER",
            country=act.country,
            day_tick=ts.t_execution,
            timestamps=ts,
        )
        new_spatial = replace(
            state.spatial,
            physical_country=act.country,
            zone_type=ZoneType.INSIDE_TERRITORY,
            legal_fiction_non_entry=False,
            crossing_history=state.spatial.crossing_history + (ev,),
            last_border_outcome=outcome,
        )
        effective_cutover = ts.t_cutover if ts.t_cutover is not None else state.databases.ees_cutover_tick
        ees_op = True if effective_cutover is None else (ts.t_execution >= effective_cutover)
        new_db = replace(
            state.databases,
            ees_operational=ees_op,
            ees_cutover_tick=effective_cutover,
        )
        if (
            ees_op
            and (not is_eu_citizen)
            and (not transit_override)
            and (not dir_2004_38_derived)
            and (not has_art39_eu_family_card)
            and (not provisional_reentry_ok)
            and ent is not None
            and not ent.ees_exempt
        ):
            prior_ees = state.databases.ees_file
            if prior_ees.present and not prior_ees.erased:
                intervals = _ees_stay_intervals(prior_ees) + ((ts.t_execution, None),)
                prev_flag = prior_ees.overstayer_flag
            else:
                intervals = ((ts.t_execution, None),)
                prev_flag = False
            rolling_days = compute_rolling_180_days(intervals, ts.t_execution)
            new_ees = EESFile(
                present=True,
                erased=False,
                entry_day=ts.t_execution,
                exit_day=None,
                overstayer_flag=prev_flag or (rolling_days > 90),
                calc_days=rolling_days,
                last_updated=ts.t_db_entry,
                stay_intervals=intervals,
            )
            new_db = replace(new_db, ees_file=new_ees)

        return replace(tmp_state, spatial=new_spatial, databases=new_db)

    def _step_exit(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        ev = BorderEvent(
            event_id=f"EV_EXIT_{len(state.spatial.crossing_history)}",
            kind="EXIT",
            country=state.spatial.physical_country,
            day_tick=ts.t_execution,
            timestamps=ts,
        )
        new_spatial = replace(
            state.spatial,
            physical_country=CountryCode.THIRD_COUNTRY,
            zone_type=ZoneType.OUTSIDE_SCHENGEN,
            legal_fiction_non_entry=False,
            crossing_history=state.spatial.crossing_history + (ev,),
            last_border_outcome="EXITED",
        )
        updated_docs: List[DocumentRecord] = []
        extinguished_states: set[CountryCode] = set()
        for d in state.documents.documents:
            if d.exit_extinguishes_validity and d.legal_status == DocLegalStatus.VALID:
                updated_docs.append(replace(d, legal_status=DocLegalStatus.REVOKED_EX_NUNC, timestamps=ts))
                extinguished_states.add(d.issuing_state)
            else:
                updated_docs.append(d)

        new_ent = state.entitlements
        for ext_ms in extinguished_states:
            still_has_valid_renewal = any(
                d.doc_type == DocType.RENEWAL_RECEIPT
                and d.issuing_state == ext_ms
                and d.legal_status == DocLegalStatus.VALID
                for d in updated_docs
            )
            if not still_has_valid_renewal:
                cur_ent = new_ent.get(ext_ms)
                if cur_ent is not None and StayBasis.PENDING_RENEWAL_DOMESTIC in cur_ent.stay_basis:
                    remaining_bases = tuple(
                        b for b in cur_ent.stay_basis if b != StayBasis.PENDING_RENEWAL_DOMESTIC
                    )
                    if remaining_bases:
                        new_ent = _upsert_entitlement(
                            new_ent,
                            replace(cur_ent, stay_basis=remaining_bases),
                        )
                    else:
                        new_ent = EntitlementState(
                            by_country=tuple(c for c in new_ent.by_country if c.country != ext_ms)
                        )

        effective_cutover = ts.t_cutover if ts.t_cutover is not None else state.databases.ees_cutover_tick
        ees_op = True if effective_cutover is None else (ts.t_execution >= effective_cutover)
        ees = state.databases.ees_file
        if ees_op and ees.present and not ees.erased and ees.entry_day is not None:
            intervals = list(_ees_stay_intervals(ees))
            if intervals and intervals[-1][1] is None:
                intervals[-1] = (intervals[-1][0], ts.t_execution)
            else:
                intervals.append((ees.entry_day, ts.t_execution))
            intervals_tup = tuple(intervals)
            rolling_days = compute_rolling_180_days(intervals_tup, ts.t_execution)
            ees = replace(
                ees,
                exit_day=ts.t_execution,
                calc_days=rolling_days,
                overstayer_flag=ees.overstayer_flag or (rolling_days > 90),
                last_updated=ts.t_db_entry,
                stay_intervals=intervals_tup,
            )
        new_db = replace(
            state.databases,
            ees_file=ees,
            ees_operational=ees_op,
            ees_cutover_tick=effective_cutover,
        )
        return replace(
            state,
            clock=new_clock,
            documents=DocumentState(documents=tuple(updated_docs)),
            entitlements=new_ent,
            spatial=new_spatial,
            databases=new_db,
        )

    def _step_apply(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.doc_type is not None
        filed_at = ts.t_application if ts.t_application is not None else ts.t_decision
        app = ApplicationRecord(
            app_id=act.target_id or f"APP_{len(state.admin_proc.pending_applications)}",
            target_doc_type=act.doc_type,
            country=act.country,
            filed_at=filed_at,
            status="PENDING",
        )
        new_admin = replace(
            state.admin_proc,
            pending_applications=state.admin_proc.pending_applications + (app,),
        )
        return replace(state, clock=new_clock, admin_proc=new_admin)

    def _step_issue(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.doc_id is not None and act.doc_type is not None
        updated_apps: List[ApplicationRecord] = []
        marked = False
        for app in state.admin_proc.pending_applications:
            if not marked and app.target_doc_type == act.doc_type and app.country == act.country and app.status == "PENDING":
                updated_apps.append(replace(app, status="GRANTED"))
                marked = True
            else:
                updated_apps.append(app)

        new_doc = DocumentRecord(
            doc_id=act.doc_id,
            doc_type=act.doc_type,
            issuing_state=act.country,
            linked_passport_id=act.target_id,
            territorial_scope=(act.country,),
            valid_from=ts.t_legal_effect,
            valid_until=act.valid_until or (ts.t_legal_effect + 365),
            sbc_art39_notified=(act.doc_type == DocType.RESIDENCE_PERMIT_1030),
            legal_status=DocLegalStatus.VALID,
            physical_possession=True,
            bio_profile=state.identity.active_bio_profile,
            timestamps=ts,
        )
        new_docs = DocumentState(documents=state.documents.documents + (new_doc,))

        new_ent = state.entitlements
        new_db = state.databases
        if act.doc_type == DocType.RESIDENCE_PERMIT_1030:
            cur_ent = new_ent.get(act.country) or CountryEntitlement(
                country=act.country,
                entry_right=EntryRight.PERMITTED,
                stay_basis=(StayBasis.NONE,),
            )
            bases = tuple(sorted(set(cur_ent.stay_basis) - {StayBasis.NONE} | {StayBasis.NATIONAL_RESIDENCE}, key=lambda b: b.value))
            new_ent = _upsert_entitlement(
                new_ent,
                replace(
                    cur_ent,
                    entry_right=EntryRight.PERMITTED,
                    stay_basis=bases,
                    intra_schengen_move=True,
                    ees_exempt=True,
                    etias_exempt=True,
                ),
            )
            vis = VISRecord(
                doc_id=act.doc_id,
                doc_type=act.doc_type,
                issuing_state=act.country,
                status=DocLegalStatus.VALID,
                visible_at=ts.t_db_visible,
            )
            sync_msgs = state.databases.sync_queue
            if state.databases.ees_file.present and not state.databases.ees_file.erased:
                sync_msgs = sync_msgs + (
                    PendingSyncMessage(
                        msg_id=f"SYNC_EES_ERASE_{act.doc_id}",
                        source_sys="IMMIGRATION",
                        target_sys="EES",
                        payload_kind="EES_ERASE",
                        target_id="EES",
                        new_status="ERASED",
                        visible_at=ts.t_db_visible,
                    ),
                )
            new_db = replace(
                new_db,
                vis_records=new_db.vis_records + (vis,),
                sync_queue=sync_msgs,
            )
        elif act.doc_type == DocType.ETIAS_AUTH:
            pp = _active_valid_passport(state, at_clock=new_clock)
            etias_rec = ETIASRecord(
                doc_id=act.doc_id,
                linked_passport_id=act.target_id or (pp.doc_id if pp else ""),
                status=DocLegalStatus.VALID,
                bio_profile=state.identity.active_bio_profile,
                visible_at=ts.t_db_visible,
            )
            new_db = replace(new_db, etias_record=etias_rec)

        return replace(
            state,
            clock=new_clock,
            documents=new_docs,
            entitlements=new_ent,
            admin_proc=replace(state.admin_proc, pending_applications=tuple(updated_apps)),
            databases=new_db,
        )

    def _step_revoke(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.doc_id is not None
        new_docs: List[DocumentRecord] = []
        revoked_doc: Optional[DocumentRecord] = None
        for d in state.documents.documents:
            if d.doc_id == act.doc_id:
                revoked_doc = replace(d, legal_status=DocLegalStatus.REVOKED_EX_NUNC, timestamps=ts)
                new_docs.append(revoked_doc)
            else:
                new_docs.append(d)

        new_ent = state.entitlements
        if revoked_doc and revoked_doc.doc_type == DocType.RESIDENCE_PERMIT_1030:
            cur = new_ent.get(revoked_doc.issuing_state)
            if cur is not None:
                bases = tuple(b for b in cur.stay_basis if b != StayBasis.NATIONAL_RESIDENCE) or (StayBasis.NONE,)
                new_ent = _upsert_entitlement(
                    new_ent,
                    replace(
                        cur,
                        stay_basis=bases,
                        intra_schengen_move=False,
                        ees_exempt=False,
                        etias_exempt=False,
                    ),
                )

        sync_msg = PendingSyncMessage(
            msg_id=f"SYNC_REVOKE_{act.doc_id}_{ts.t_db_entry}",
            source_sys="IMMIGRATION",
            target_sys="VIS",
            payload_kind="VIS_STATUS",
            target_id=act.doc_id,
            new_status=DocLegalStatus.REVOKED_EX_NUNC.value,
            visible_at=ts.t_db_visible,
        )
        new_db = replace(state.databases, sync_queue=state.databases.sync_queue + (sync_msg,))
        return replace(
            state,
            clock=new_clock,
            documents=DocumentState(documents=tuple(new_docs)),
            entitlements=new_ent,
            databases=new_db,
        )

    def _step_alert(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.target_id is not None
        dec_id = f"DEC_{act.target_id}"
        other_ms_permits = [
            d
            for d in state.documents.documents
            if (
                d.doc_type in (DocType.RESIDENCE_PERMIT_1030, DocType.VISA_D_LONG_STAY)
                and _is_doc_currently_valid(d, new_clock)
                and d.issuing_state != act.country
            )
        ]
        has_prior_pending = any(
            c.alert_ms == act.country and c.status == "PENDING"
            for c in state.admin_proc.sirene_consultations
        )
        # Reg 2018/1861 Art. 28: automatically require prior SIRENE consultation whenever
        # the person holds a currently valid residence permit or D-visa in another MS.
        requires_art28 = bool(other_ms_permits) or act.art28_prior_consultation_required or has_prior_pending
        blocked_by_art28 = requires_art28 and (not act.consultation_resolved)

        dec = AdminDecision(
            decision_id=dec_id,
            decision_kind="ALERT_BASIS",
            country=act.country,
            target_id=act.target_id,
            active=not blocked_by_art28,
        )
        alert = SISAlert24(
            alert_id=act.target_id,
            issuing_ms=act.country,
            decision_id=dec_id,
            active=not blocked_by_art28,
            db_entry_at=ts.t_db_entry,
            db_visible_at=ts.t_db_visible,
            pending_art28_consultation=blocked_by_art28,
        )
        sirene = list(state.admin_proc.sirene_consultations)
        if other_ms_permits or act.art28_prior_consultation_required:
            if act.consultation_resolved:
                updated_sirene: List[SireneConsultation] = []
                resolved_any = False
                for c in sirene:
                    if c.alert_ms == act.country and c.status == "PENDING":
                        updated_sirene.append(
                            replace(c, status="RESOLVED_ALLOW_ALERT", blocking_activation=False)
                        )
                        resolved_any = True
                    else:
                        updated_sirene.append(c)
                sirene = updated_sirene
                if not resolved_any:
                    for d in other_ms_permits:
                        sirene.append(
                            SireneConsultation(
                                consult_id=f"SIRENE_{act.target_id}_{d.issuing_state.value}",
                                alert_ms=act.country,
                                permit_ms=d.issuing_state,
                                initiated_at=ts.t_db_entry,
                                status="RESOLVED_ALLOW_ALERT",
                                blocking_activation=False,
                            )
                        )
            else:
                for d in other_ms_permits:
                    if not any(
                        c.alert_ms == act.country
                        and c.permit_ms == d.issuing_state
                        and c.status == "PENDING"
                        for c in sirene
                    ):
                        sirene.append(
                            SireneConsultation(
                                consult_id=f"SIRENE_{act.target_id}_{d.issuing_state.value}",
                                alert_ms=act.country,
                                permit_ms=d.issuing_state,
                                initiated_at=ts.t_db_entry,
                                status="PENDING",
                                blocking_activation=blocked_by_art28,
                            )
                        )

        # Upsert AdminDecision and SISAlert24 in-place by ID so resolving an existing
        # Art. 28 consultation never appends duplicate IDs.
        existing_decs = list(state.admin_proc.active_decisions)
        dec_idx = next((i for i, d in enumerate(existing_decs) if d.decision_id == dec_id), None)
        if dec_idx is not None:
            existing_decs[dec_idx] = dec
        else:
            existing_decs.append(dec)

        existing_alerts = list(state.databases.sis_border_alerts)
        alert_idx = next((i for i, a in enumerate(existing_alerts) if a.alert_id == act.target_id), None)
        if alert_idx is not None:
            existing_alerts[alert_idx] = alert
        else:
            existing_alerts.append(alert)

        new_admin = replace(
            state.admin_proc,
            active_decisions=tuple(existing_decs),
            sirene_consultations=tuple(sirene),
        )
        new_db = replace(
            state.databases,
            sis_border_alerts=tuple(existing_alerts),
        )
        return replace(state, clock=new_clock, admin_proc=new_admin, databases=new_db)

    def _step_withdraw_alert(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.target_id is not None
        new_alerts: List[SISAlert24] = []
        for a in state.databases.sis_border_alerts:
            if a.alert_id == act.target_id:
                new_alerts.append(
                    replace(
                        a,
                        withdrawn_at=ts.t_db_entry,
                        withdraw_visible_at=ts.t_db_visible,
                    )
                )
            else:
                new_alerts.append(a)
        sync_msg = PendingSyncMessage(
            msg_id=f"SYNC_WITHDRAW_{act.target_id}_{ts.t_db_entry}",
            source_sys="N_SIS",
            target_sys="SIS_CENTRAL",
            payload_kind="SIS_WITHDRAW",
            target_id=act.target_id,
            new_status="INACTIVE",
            visible_at=ts.t_db_visible,
        )
        new_db = replace(
            state.databases,
            sis_border_alerts=tuple(new_alerts),
            sync_queue=state.databases.sync_queue + (sync_msg,),
        )
        return replace(state, clock=new_clock, databases=new_db)

    def _step_appeal(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.target_id is not None
        ap = AppealRecord(
            appeal_id=f"APP_{act.target_id}_{len(state.admin_proc.active_appeals)}",
            decision_id=act.target_id,
            filed_at=ts.t_decision,
            auto_suspensive=False,
        )
        new_admin = replace(
            state.admin_proc,
            active_appeals=state.admin_proc.active_appeals + (ap,),
        )
        return replace(state, clock=new_clock, admin_proc=new_admin)

    def _step_suspend(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.target_id is not None
        new_decs = tuple(
            replace(d, suspended=True, suspended_at=ts.t_service) if d.decision_id == act.target_id else d
            for d in state.admin_proc.active_decisions
        )
        new_apps = tuple(
            replace(ap, judicial_stay_granted=True, stay_service_time=ts.t_service)
            if ap.decision_id == act.target_id
            else ap
            for ap in state.admin_proc.active_appeals
        )
        new_admin = replace(state.admin_proc, active_decisions=new_decs, active_appeals=new_apps)
        return replace(state, clock=new_clock, admin_proc=new_admin)

    def _step_correct(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        new_db = state.databases
        if act.target_id == "MID":
            # Reg 2019/817 Art. 33: verified same-person transliteration/biographical update resolves to WHITE
            new_links = tuple(
                replace(m, color=MIDLinkColor.WHITE, verified=True) for m in new_db.mid_links
            )
            new_db = replace(new_db, mid_links=new_links)
        elif act.target_id == "EES":
            ees = replace(new_db.ees_file, overstayer_flag=False, last_updated=ts.t_db_entry)
            new_db = replace(new_db, ees_file=ees)
        return replace(state, clock=new_clock, databases=new_db)

    def _step_delete(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        new_db = state.databases
        if act.target_id == "EES":
            ees = replace(new_db.ees_file, erased=True, overstayer_flag=False, last_updated=ts.t_db_entry)
            new_db = replace(new_db, ees_file=ees)
        return replace(state, clock=new_clock, databases=new_db)

    def _step_synchronize(
        self, state: SchengenState, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        db = state.databases
        remaining: List[PendingSyncMessage] = []
        ees = db.ees_file
        vis_list = list(db.vis_records)
        sis_list = list(db.sis_border_alerts)
        mid_list = list(db.mid_links)

        for msg in db.sync_queue:
            if msg.visible_at <= new_clock:
                if msg.payload_kind == "EES_ERASE":
                    ees = replace(ees, erased=True, overstayer_flag=False, last_updated=new_clock)
                elif msg.payload_kind == "SIS_WITHDRAW":
                    sis_list = [
                        replace(a, active=False) if a.alert_id == msg.target_id else a
                        for a in sis_list
                    ]
                elif msg.payload_kind == "VIS_STATUS":
                    new_st = DocLegalStatus(msg.new_status)
                    vis_list = [
                        replace(v, status=new_st, visible_at=new_clock) if v.doc_id == msg.target_id else v
                        for v in vis_list
                    ]
                elif msg.payload_kind == "MID_CHECK":
                    active_bio = state.identity.active_bio_profile
                    pp = _active_valid_passport(state, at_clock=new_clock)
                    pp_id = pp.doc_id if pp else "PP_NEW"
                    for cir in db.cir_identities:
                        if cir.bio_profile != active_bio:
                            link_id = f"MID_{pp_id}_{cir.cir_id}"
                            if not any(m.link_id == link_id for m in mid_list):
                                mid_list.append(
                                    MIDLink(
                                        link_id=link_id,
                                        id_a=pp_id,
                                        id_b=cir.cir_id,
                                        color=MIDLinkColor.YELLOW,
                                        verified=False,
                                    )
                                )
            else:
                remaining.append(msg)

        effective_cutover = ts.t_cutover if ts.t_cutover is not None else db.ees_cutover_tick
        ees_op = True if effective_cutover is None else (new_clock >= effective_cutover)

        # Automated EES 90/180 rolling calculator runs on non-erased open EES entries only when EES is operational
        if ees_op and ees.present and (not ees.erased) and ees.entry_day is not None and ees.exit_day is None:
            rolling_days = compute_rolling_180_days(_ees_stay_intervals(ees), new_clock)
            overstay = ees.overstayer_flag or (rolling_days > 90)
            ees = replace(ees, calc_days=rolling_days, overstayer_flag=overstay, last_updated=new_clock)

        new_db = replace(
            db,
            ees_file=ees,
            vis_records=tuple(vis_list),
            sis_border_alerts=tuple(sis_list),
            mid_links=tuple(mid_list),
            sync_queue=tuple(remaining),
            ees_operational=ees_op,
            ees_cutover_tick=effective_cutover,
        )
        return replace(state, clock=new_clock, databases=new_db)

    def _step_change_passport(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.doc_id is not None
        new_bio = act.new_bio_profile or state.identity.active_bio_profile
        old_pp = _active_valid_passport(state, at_clock=new_clock)
        old_pp_id = old_pp.doc_id if old_pp else ""

        new_docs: List[DocumentRecord] = []
        for d in state.documents.documents:
            if d.doc_type == DocType.PASSPORT and d.legal_status == DocLegalStatus.VALID:
                new_docs.append(replace(d, legal_status=DocLegalStatus.SUPERSEDED, timestamps=ts))
            elif d.doc_type == DocType.ETIAS_AUTH and d.linked_passport_id == old_pp_id:
                new_docs.append(replace(d, legal_status=DocLegalStatus.REVOKED_EX_NUNC, timestamps=ts))
            else:
                new_docs.append(d)

        new_pp = DocumentRecord(
            doc_id=act.doc_id,
            doc_type=DocType.PASSPORT,
            issuing_state=CountryCode.THIRD_COUNTRY,
            linked_passport_id=None,
            territorial_scope=(CountryCode.MS_A, CountryCode.MS_B, CountryCode.MS_C),
            valid_from=ts.t_legal_effect,
            valid_until=act.valid_until or (ts.t_legal_effect + 3650),
            sbc_art39_notified=False,
            legal_status=DocLegalStatus.VALID,
            physical_possession=True,
            bio_profile=new_bio,
            timestamps=ts,
        )
        new_docs.append(new_pp)

        variants = tuple(sorted(set(state.identity.biographical_variants) | {new_bio}))
        new_identity = replace(
            state.identity,
            biographical_variants=variants,
            active_bio_profile=new_bio,
        )

        etias = state.databases.etias_record
        if etias is not None and etias.linked_passport_id == old_pp_id:
            etias = replace(etias, status=DocLegalStatus.REVOKED_EX_NUNC, visible_at=ts.t_db_visible)

        mid_msg = PendingSyncMessage(
            msg_id=f"SYNC_MID_{act.doc_id}_{ts.t_db_entry}",
            source_sys="BORDER_PORTAL",
            target_sys="CIR_MID",
            payload_kind="MID_CHECK",
            target_id=act.doc_id,
            new_status=new_bio,
            visible_at=ts.t_db_visible,
        )
        new_db = replace(
            state.databases,
            etias_record=etias,
            sync_queue=state.databases.sync_queue + (mid_msg,),
        )
        return replace(
            state,
            clock=new_clock,
            identity=new_identity,
            documents=DocumentState(documents=tuple(new_docs)),
            databases=new_db,
        )

    def _step_change_residence_status(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        assert act.new_category is not None
        cats = tuple(sorted({act.new_category}, key=lambda c: c.value))
        new_identity = replace(state.identity, identity_categories=cats)
        cur_ent = state.entitlements.get(act.country) or CountryEntitlement(
            country=act.country,
            entry_right=EntryRight.PERMITTED,
            stay_basis=(StayBasis.NONE,),
        )
        if act.new_category in (LegalCategory.TCN_RESIDENT, LegalCategory.EU_LTR):
            bases = tuple(
                sorted(
                    set(cur_ent.stay_basis) - {StayBasis.NONE} | {StayBasis.NATIONAL_RESIDENCE},
                    key=lambda b: b.value,
                )
            )
            updated_ent = replace(
                cur_ent,
                entry_right=EntryRight.PERMITTED,
                stay_basis=bases,
                intra_schengen_move=True,
                ees_exempt=True,
                etias_exempt=True,
            )
        else:
            has_permit = _has_valid_residence_permit(state, act.country, at_clock=new_clock)
            is_eu = state.identity.eu_citizen
            if has_permit or is_eu:
                bases = cur_ent.stay_basis
                etias_ex = cur_ent.etias_exempt
                intra_move = cur_ent.intra_schengen_move
            else:
                cleaned = set(cur_ent.stay_basis) - {StayBasis.NATIONAL_RESIDENCE, StayBasis.NONE}
                if not cleaned:
                    cleaned = (
                        {StayBasis.SHORT_STAY_90_180}
                        if act.new_category == LegalCategory.TCN_SHORT_STAY
                        else {StayBasis.NONE}
                    )
                bases = tuple(sorted(cleaned, key=lambda b: b.value))
                etias_ex = False
                intra_move = False
            updated_ent = replace(
                cur_ent,
                stay_basis=bases,
                intra_schengen_move=intra_move,
                ees_exempt=False,
                etias_exempt=etias_ex,
            )

        return replace(
            state,
            clock=new_clock,
            identity=new_identity,
            entitlements=_upsert_entitlement(state.entitlements, updated_ent),
        )

    def _step_pre_board_check(
        self, state: SchengenState, act: SchengenAction, ts: EventTimestamps, new_clock: int
    ) -> SchengenState:
        check_clock = ts.t_pre_boarding_check if ts.t_pre_boarding_check is not None else new_clock
        tmp_state = replace(state, clock=check_clock)
        synced_ent, dir_2004_38_derived = _sync_derived_dir_2004_38_entitlement(
            tmp_state, act.country, check_clock
        )
        pp = _active_valid_passport(tmp_state, at_clock=check_clock)
        physical_pp_ok = (
            pp is not None
            and pp.physical_possession
            and ((not pp.territorial_scope) or (act.country in pp.territorial_scope))
        )
        is_eu_citizen = state.identity.eu_citizen

        has_art39_doc = any(
            (
                (
                    d.doc_type in (DocType.RESIDENCE_PERMIT_1030, DocType.VISA_D_LONG_STAY, DocType.EU_FAMILY_CARD_10_20)
                    and d.sbc_art39_notified
                    and _doc_bound_and_valid(d, pp, act.country, check_clock, check_scope=True)
                )
                or (
                    d.doc_type == DocType.RENEWAL_RECEIPT
                    and d.sbc_art39_notified
                    and (not d.requires_expired_card_pairing or d.paired_expired_card_present)
                    and _doc_bound_and_valid(d, pp, act.country, check_clock, check_scope=True)
                )
            )
            for d in state.documents.documents
        )
        has_valid_uniform_visa = any(
            d.doc_type == DocType.VISA_C_UNIFORM
            and _doc_bound_and_valid(d, pp, act.country, check_clock, check_scope=True)
            for d in state.documents.documents
        )
        has_valid_etias = (
            _etias_valid_for_active_passport(tmp_state, at_clock=check_clock)
            and _is_annex_ii_visa_exempt(tmp_state)
        )
        has_dir_2004_38_unblocked = dir_2004_38_derived and (not act.carrier_strict_art39_gate)

        if physical_pp_ok and (
            is_eu_citizen
            or has_art39_doc
            or has_valid_uniform_visa
            or has_valid_etias
            or has_dir_2004_38_unblocked
        ):
            outcome = "CLEARED_BOARDING"
            rec = CarrierDataRecord(
                record_id=f"API_PNR_{len(state.databases.api_pnr_submissions)}",
                route_kind=act.route_kind,
                checked_at=check_clock,
                outcome=outcome,
            )
            new_db = replace(
                state.databases,
                api_pnr_submissions=state.databases.api_pnr_submissions + (rec,),
            )
        else:
            # Dir 2001/51/EC / CISA Art. 26 carrier-liability strict Art. 39 gate:
            # De facto boarding denial WITHOUT creating an EES refusal record or SBC Art. 14 decision.
            outcome = "DENIED_BOARDING_CARRIER_LIABILITY"
            new_db = state.databases

        new_spatial = replace(
            state.spatial,
            zone_type=ZoneType.CARRIER_GATE,
            last_border_outcome=outcome,
        )
        return replace(
            state,
            clock=new_clock,
            entitlements=synced_ent,
            spatial=new_spatial,
            databases=new_db,
        )
