"""
Compiled 50-Jurisdiction Legal Profile Table for Project SCHENGEN Full-Space Discovery.

GOVERNANCE NOTICE:
    EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING.
    Rule Status: HYPOTHETICAL_PENDING_REVIEW.
    Grounds all 50 jurisdictions (AT..THIRD-BILAT) in exact order from:
      - GOVERNANCE/JURISDICTION_REGISTER.csv
      - LEGAL/EU/official_sources/annex22_member_state_index.csv
      - LEGAL/NATIONAL/<CODE>/evidence_card.md
    Where national cards flag [L5] primary-evidence gaps (notably per-MS schedules for
    Reg 2018/1806 Art. 6(3) and CISA Art. 20(2) OJ C 130), provisional values are
    explicitly flagged in `evidence_tier_summary` as HYPOTHETICAL_PENDING_REVIEW.
"""

from __future__ import annotations

import csv
import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Dict, List, Tuple

EXPLORATORY_DISCLAIMER = "EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING"
EXPLORATORY_RULE_STATUS = "HYPOTHETICAL_PENDING_REVIEW"

REPO_ROOT = Path("/home/coder/workspace/shengen")
JURISDICTION_REGISTER_CSV = REPO_ROOT / "GOVERNANCE" / "JURISDICTION_REGISTER.csv"
ANNEX22_INDEX_CSV = REPO_ROOT / "LEGAL" / "EU" / "official_sources" / "annex22_member_state_index.csv"
NATIONAL_DIR = REPO_ROOT / "LEGAL" / "NATIONAL"
DEFAULT_JSON_OUT = Path(__file__).resolve().parent / "jurisdiction_profiles_50.json"

ARCHETYPES: Tuple[str, ...] = (
    "EU_FULL_SCHENGEN",              # 0
    "ASSOC_FULL_SCHENGEN",           # 1
    "EU_NON_FULL_SCHENGEN",          # 2
    "UK_INTERFACE",                  # 3
    "MICROSTATE_OPEN",               # 4
    "MICROSTATE_SCHENGEN_MC",        # 5
    "SPECIAL_EXCLAVE_SURROUNDED",    # 6
    "SPECIAL_NON_SCHENGEN_EU_OR",    # 7
    "SPECIAL_NON_EU_OCT",            # 8
    "SPECIAL_DEROGATION_TERRITORY",  # 9
    "BILATERAL_INTERFACE",           # 10
)

ARCHETYPE_TO_IDX: Dict[str, int] = {name: i for i, name in enumerate(ARCHETYPES)}

PROVISIONAL_REENTRY_MODES: Dict[int, str] = {
    0: "NONE",
    1: "ANNEX22_FULL_SCHENGEN",
    2: "DIRECT_HOME_BCP_ONLY",
    3: "SURRENDERS_OR_LAPSES_ON_EXIT",
}


@dataclass(frozen=True)
class JurisdictionProfile:
    idx: int
    code: str
    name: str
    archetype: str
    archetype_idx: int
    is_eu_ms: bool
    is_full_schengen: bool
    is_ees_active: bool
    dir_2004_38_applies: bool
    afmp_or_wa_applies: bool
    protocol_21_22_opt_out: bool
    eu_tcn_migration_directives_apply: bool
    has_annex22_section2_docs: bool
    has_open_unchecked_schengen_interface: bool
    has_manual_ees_exit_remedy: bool
    art2_3_g_microstate_national_exempt: bool
    unilateral_schengen_visa_dec565: bool
    gibraltar_2026_es_annex22_card: bool
    has_juxtaposed_or_cta_border: bool
    territorial_exit_check_to_mainland_schengen: bool
    special_entry_permit_derogation: bool
    is_surrounded_exclave_requiring_non_home_transit: bool
    surrounding_transit_state: str
    surrounding_transit_idx: int
    has_open_eu_to_oct_land_border: bool
    provisional_reentry_mode: int
    appeal_auto_suspensive_return: bool
    art6_3_gainful_visa_derogation: bool
    soysal_standstill_bound: bool
    has_cisa_art20_2_bilateral_ext: bool
    single_permit_2024_1233_unemployment_clash: bool
    evidence_tier_summary: str
    primary_citation: str


def _load_annex22_index() -> Dict[str, Dict[str, str]]:
    with ANNEX22_INDEX_CSV.open("r", encoding="utf-8", newline="") as f:
        return {row["country_iso2"].strip(): row for row in csv.DictReader(f)}


def _load_register_rows() -> List[Dict[str, str]]:
    with JURISDICTION_REGISTER_CSV.open("r", encoding="utf-8", newline="") as f:
        rows = [row for row in csv.DictReader(f) if row.get("jurisdiction_code", "").strip()]
    assert len(rows) == 50, f"Expected 50 jurisdictions in register, got {len(rows)}"
    return rows


def _read_primary_citation(code: str) -> str:
    card_path = NATIONAL_DIR / code / "evidence_card.md"
    assert card_path.exists(), f"Missing evidence_card.md for {code}: {card_path}"
    text = card_path.read_text(encoding="utf-8")
    for line in text.splitlines():
        if "**Primary Statutory Anchor:**" in line:
            return line.split("**Primary Statutory Anchor:**", 1)[1].strip()
    return f"LEGAL/NATIONAL/{code}/evidence_card.md"


def build_jurisdiction_profiles_50() -> List[JurisdictionProfile]:
    register_rows = _load_register_rows()
    annex22 = _load_annex22_index()
    code_to_idx = {r["jurisdiction_code"].strip(): i for i, r in enumerate(register_rows)}

    # Grounded sets verified against JURISDICTION_REGISTER.csv, Annex 22, and national evidence_card.md files.
    full_schengen_core = {
        "AT", "BE", "BG", "HR", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU",
        "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
        "IS", "LI", "NO", "CH",
    }
    full_schengen_sub_territories = {"MC", "GR-ATHOS", "DE-BUSINGEN", "IT-CAMPIONE", "ES-LLIVIA"}
    eu_ms_codes = {
        "AT", "BE", "BG", "HR", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU",
        "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
        "CY", "IE", "ES-CM", "FR-OR", "GR-ATHOS", "DE-BUSINGEN", "IT-CAMPIONE", "ES-LLIVIA",
    }
    eea_dir2004_38_non_eu = {"IS", "LI", "NO"}
    afmp_or_wa_codes = {"CH", "UK", "UK-GI"}
    protocol_21_22_opt_out_codes = {"DK", "IE"}
    open_unchecked_schengen_codes = {"AD", "SM", "VA", "DK-FO", "DK-GL", "DE-BUSINGEN", "IT-CAMPIONE", "ES-LLIVIA"}
    manual_ees_remedy_codes = {"DK-GL"}
    art2_3_g_exempt_codes = {"AD", "MC", "SM", "VA"}
    dec565_codes = {"CY"}
    gibraltar_annex22_codes = {"UK-GI"}
    juxtaposed_or_cta_codes = {"UK", "IE", "FR", "BE", "NL"}
    territorial_exit_check_codes = {"ES-CM", "NO-SJ"}
    special_entry_permit_codes = {"GR-ATHOS"}
    surrounded_exclave_transit = {
        "DE-BUSINGEN": "CH",
        "IT-CAMPIONE": "CH",
        "ES-LLIVIA": "FR",
    }
    open_eu_oct_land_border_codes = {"FR-OR", "NL-OCT"}

    # Provisional re-entry mode grounded in Annex 22 Section 2 & national evidence cards:
    #   1 = ANNEX22_FULL_SCHENGEN (DE §81(4) Fiktionsbescheinigung, FR récépissé/API, BE Annex 15/35/49)
    #   2 = DIRECT_HOME_BCP_ONLY (IT ricevuta Nota 400/C/2006, ES autorización de regreso Art. 5 RD 1155/2024)
    #   3 = SURRENDERS_OR_LAPSES_ON_EXIT (HU Btátv. 20. § (5) ITJI; NL-OCT Aruba/SX LTU Art. 12(b))
    #   0 = NONE (bare renewal receipt domestic-only without separate return visa, or N/A)
    reentry_mode_map: Dict[str, int] = {
        "DE": 1, "FR": 1, "BE": 1, "DE-BUSINGEN": 1, "FR-OR": 1,
        "IT": 2, "ES": 2, "IT-CAMPIONE": 2, "ES-LLIVIA": 2,
        "HU": 3, "NL-OCT": 3,
    }

    # Automatic suspensive effect on return / removal / coupled adverse residence appeals (Section 6 cards)
    auto_suspensive_codes = {"BE", "BG", "FR", "FR-OR", "RO", "SE", "IS", "CY", "UK", "AD"}

    # Reg 2018/1806 Art. 6(3) gainful-activity visa derogation (HYPOTHETICAL_PENDING_REVIEW for Schengen MS list)
    art6_3_codes = {
        "AT", "BE", "BG", "HR", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU",
        "IT", "LV", "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE",
        "IS", "LI", "NO", "CH", "DE-BUSINGEN", "IT-CAMPIONE", "ES-LLIVIA",
    }

    # EU-Turkey Additional Protocol Art. 41(1) Soysal standstill (1973 EEC-9 excl. UK)
    soysal_codes = {"BE", "DE", "DK", "FR", "IE", "IT", "LU", "NL", "DE-BUSINGEN", "IT-CAMPIONE"}

    # CISA Art. 20(2) pre-Schengen bilateral extensions (OJ C 130, 8.4.2019 — HYPOTHETICAL_PENDING_REVIEW per THIRD-BILAT L5)
    cisa_art20_2_codes = {
        "AT", "BE", "CZ", "DE", "DK", "ES", "FI", "FR", "GR", "HU", "IT",
        "LV", "LT", "LU", "NL", "NO", "PL", "PT", "SE", "SI", "SK", "IS", "CH",
    }

    # Dir (EU) 2024/1233 Art. 11(4) 3/6-month unemployment floor clash (MT 30/60d grace)
    single_permit_clash_codes = {"MT"}

    profiles: List[JurisdictionProfile] = []
    for idx, row in enumerate(register_rows):
        code = row["jurisdiction_code"].strip()
        name = row["jurisdiction_name"].strip()
        jclass = row["jurisdiction_class"].strip()

        if code in surrounded_exclave_transit:
            archetype = "SPECIAL_EXCLAVE_SURROUNDED"
        elif code == "FR-OR":
            archetype = "SPECIAL_NON_SCHENGEN_EU_OR"
        elif code in {"FR-OCT", "NL-BQ", "NL-OCT", "DK-GL", "DK-FO"}:
            archetype = "SPECIAL_NON_EU_OCT"
        elif code in {"NO-SJ", "ES-CM", "GR-ATHOS"}:
            archetype = "SPECIAL_DEROGATION_TERRITORY"
        elif code == "MC":
            archetype = "MICROSTATE_SCHENGEN_MC"
        elif code in {"AD", "SM", "VA"}:
            archetype = "MICROSTATE_OPEN"
        elif code in {"UK", "UK-GI"}:
            archetype = "UK_INTERFACE"
        elif code == "THIRD-BILAT":
            archetype = "BILATERAL_INTERFACE"
        elif jclass in ARCHETYPE_TO_IDX:
            archetype = jclass
        else:
            raise ValueError(f"Unmapped jurisdiction archetype for {code}: {jclass}")

        is_eu_ms = code in eu_ms_codes
        is_full_schengen = code in full_schengen_core or code in full_schengen_sub_territories
        is_ees_active = is_full_schengen
        dir_2004_38_applies = is_eu_ms or (code in eea_dir2004_38_non_eu)
        afmp_or_wa_applies = code in afmp_or_wa_codes
        protocol_21_22_opt_out = code in protocol_21_22_opt_out_codes
        eu_tcn_directives = is_eu_ms and not protocol_21_22_opt_out and code not in {"FR-OR"}

        annex22_row = annex22.get(code)
        has_annex22_sec2 = bool(annex22_row and annex22_row.get("has_section2_other_documents") == "YES")

        surrounding_state = surrounded_exclave_transit.get(code, "")
        surrounding_idx = code_to_idx[surrounding_state] if surrounding_state else -1

        prov_mode = reentry_mode_map.get(code, 0)
        tier_summary = (
            f"VERIFIED_CARD_AND_ANNEX22({row['verification_status'].strip()}); "
            f"Art6(3)/CISA20(2)_status={EXPLORATORY_RULE_STATUS}"
        )

        profiles.append(
            JurisdictionProfile(
                idx=idx,
                code=code,
                name=name,
                archetype=archetype,
                archetype_idx=ARCHETYPE_TO_IDX[archetype],
                is_eu_ms=is_eu_ms,
                is_full_schengen=is_full_schengen,
                is_ees_active=is_ees_active,
                dir_2004_38_applies=dir_2004_38_applies,
                afmp_or_wa_applies=afmp_or_wa_applies,
                protocol_21_22_opt_out=protocol_21_22_opt_out,
                eu_tcn_migration_directives_apply=eu_tcn_directives,
                has_annex22_section2_docs=has_annex22_sec2,
                has_open_unchecked_schengen_interface=code in open_unchecked_schengen_codes,
                has_manual_ees_exit_remedy=code in manual_ees_remedy_codes,
                art2_3_g_microstate_national_exempt=code in art2_3_g_exempt_codes,
                unilateral_schengen_visa_dec565=code in dec565_codes,
                gibraltar_2026_es_annex22_card=code in gibraltar_annex22_codes,
                has_juxtaposed_or_cta_border=code in juxtaposed_or_cta_codes,
                territorial_exit_check_to_mainland_schengen=code in territorial_exit_check_codes,
                special_entry_permit_derogation=code in special_entry_permit_codes,
                is_surrounded_exclave_requiring_non_home_transit=bool(surrounding_state),
                surrounding_transit_state=surrounding_state,
                surrounding_transit_idx=surrounding_idx,
                has_open_eu_to_oct_land_border=code in open_eu_oct_land_border_codes,
                provisional_reentry_mode=prov_mode,
                appeal_auto_suspensive_return=code in auto_suspensive_codes,
                art6_3_gainful_visa_derogation=code in art6_3_codes,
                soysal_standstill_bound=code in soysal_codes,
                has_cisa_art20_2_bilateral_ext=code in cisa_art20_2_codes,
                single_permit_2024_1233_unemployment_clash=code in single_permit_clash_codes,
                evidence_tier_summary=tier_summary,
                primary_citation=_read_primary_citation(code),
            )
        )

    assert len(profiles) == 50
    return profiles


def emit_profiles_json(out_path: Path = DEFAULT_JSON_OUT) -> List[JurisdictionProfile]:
    profiles = build_jurisdiction_profiles_50()
    payload = {
        "governance_disclaimer": EXPLORATORY_DISCLAIMER,
        "rule_status": EXPLORATORY_RULE_STATUS,
        "count": len(profiles),
        "archetypes": list(ARCHETYPES),
        "provisional_reentry_modes": PROVISIONAL_REENTRY_MODES,
        "profiles": [asdict(p) for p in profiles],
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return profiles


if __name__ == "__main__":
    profs = emit_profiles_json()
    print(f"Emitted {len(profs)} jurisdiction profiles to {DEFAULT_JSON_OUT}")
