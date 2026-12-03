#!/usr/bin/env python3
"""
Official EU Legal Database Ingestion Script (Stage 1 of PI 1->2->3 Pipeline).

Queries authoritative EU open-data endpoints directly:
1. EU Publications Office CELLAR SPARQL API (https://publications.europa.eu/webapi/rdf/sparql):
   - Extracts official National Implementation Measures (NIMs, Sector 7 CELEX) across all EU Member States
     for 12 core Schengen/Migration/Carrier/Data-Protection EU Directives.
   - Extracts Official Journal (OJ) C-series notices citing Regulation (EU) 2016/399 (SBC Art. 39 / Art. 2(16)
     residence permit lists).
2. European Commission DG HOME Border-Crossing Portal:
   - Discovers active official Annex 22 / SBC Art. 39 residence permit compilation links.

Zero fabricated data: every row carries its exact EU Publications Office CELEX/URI provenance.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import re
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent
SPARQL_ENDPOINT = "https://publications.europa.eu/webapi/rdf/sparql"
UA = "ProjectSCHENGEN/2.0 (computational legal audit; https://github.com/Aetherfeng/project-schengen)"

ISO3_TO_ISO2 = {
    "AUT": "AT", "BEL": "BE", "BGR": "BG", "HRV": "HR", "CYP": "CY",
    "CZE": "CZ", "DNK": "DK", "EST": "EE", "FIN": "FI", "FRA": "FR",
    "DEU": "DE", "GRC": "GR", "HUN": "HU", "IRL": "IE", "ITA": "IT",
    "LVA": "LV", "LTU": "LT", "LUX": "LU", "MLT": "MT", "NLD": "NL",
    "POL": "PL", "PRT": "PT", "ROU": "RO", "SVK": "SK", "SVN": "SI",
    "ESP": "ES", "SWE": "SE", "GBR": "UK",
}

DIRECTIVES = [
    ("32004L0038", "J", "Directive 2004/38/EC (EU Free Movement)"),
    ("32003L0109", "K", "Directive 2003/109/EC (Long-Term Residents)"),
    ("32003L0086", "L", "Directive 2003/86/EC (Family Reunification)"),
    ("32008L0115", "N", "Directive 2008/115/EC (Return Directive)"),
    ("32001L0051", "Q", "Directive 2001/51/EC (Carrier Liability)"),
    ("32004L0082", "Q", "Directive 2004/82/EC (API Directive)"),
    ("32016L0681", "Q", "Directive (EU) 2016/681 (PNR Directive)"),
    ("32001L0055", "M", "Directive 2001/55/EC (Temporary Protection)"),
    ("32016L0801", "O", "Directive (EU) 2016/801 (Students & Researchers)"),
    ("32021L1883", "O", "Directive (EU) 2021/1883 (EU Blue Card)"),
    ("32024L1233", "O", "Directive (EU) 2024/1233 (Single Permit Recast)"),
    ("32016L0680", "R", "Directive (EU) 2016/680 (Law Enforcement Directive)"),
]


def sparql_query(query: str, timeout: int = 35) -> list[dict]:
    url = SPARQL_ENDPOINT + "?" + urllib.parse.urlencode(
        {"query": query, "format": "application/sparql-results+json"}
    )
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))["results"]["bindings"]


def fetch_nims_for_directive(celex: str, module: str, label: str) -> list[dict]:
    query = f"""
PREFIX cdm: <http://publications.europa.eu/ontology/cdm#>
SELECT DISTINCT ?nim_celex ?country ?title ?oj_name ?oj_num ?oj_date ?eif_date ?notif_date ?act_type WHERE {{
  ?dir cdm:resource_legal_id_celex "{celex}"^^<http://www.w3.org/2001/XMLSchema#string> .
  ?nim cdm:measure_national_implementing_implements_resource_legal ?dir ;
       cdm:measure_national_implementing_implemented_by_country ?country .
  OPTIONAL {{ ?nim cdm:resource_legal_id_celex ?nim_celex . }}
  OPTIONAL {{ ?nim cdm:work_title ?title . }}
  OPTIONAL {{ ?nim cdm:measure_national_implementing_name_official_journal ?oj_name . }}
  OPTIONAL {{ ?nim cdm:measure_national_implementing_number_official_journal ?oj_num . }}
  OPTIONAL {{ ?nim cdm:measure_national_implementing_date_official_journal ?oj_date . }}
  OPTIONAL {{ ?nim cdm:resource_legal_date_entry-into-force ?eif_date . }}
  OPTIONAL {{ ?nim cdm:measure_national_implementing_date_notification ?notif_date . }}
  OPTIONAL {{ ?nim cdm:measure_national_implementing_type_act ?act_type . }}
}}
"""
    bindings = sparql_query(query, timeout=40)
    rows = []
    seen = set()
    for b in bindings:
        c_uri = b["country"]["value"]
        iso3 = c_uri.rsplit("/", 1)[-1]
        iso2 = ISO3_TO_ISO2.get(iso3, iso3)
        nim_celex = b.get("nim_celex", {}).get("value", "")
        title = b.get("title", {}).get("value", "").replace("\n", " ").strip()
        key = (celex, iso2, nim_celex, title)
        if key in seen:
            continue
        seen.add(key)
        rows.append({
            "directive_celex": celex,
            "module_id": module,
            "directive_name": label,
            "country_iso2": iso2,
            "country_iso3": iso3,
            "nim_celex": nim_celex,
            "act_type": b.get("act_type", {}).get("value", "").strip(),
            "national_act_title": title[:400],
            "official_journal_name": b.get("oj_name", {}).get("value", "").strip(),
            "official_journal_number": b.get("oj_num", {}).get("value", "").strip(),
            "official_journal_date": b.get("oj_date", {}).get("value", "").strip(),
            "entry_into_force_date": b.get("eif_date", {}).get("value", "").strip(),
            "notification_date": b.get("notif_date", {}).get("value", "").strip(),
            "source_provenance": "AUTHORITATIVE_EU_CELLAR_SPARQL_NIM",
        })
    return rows


def fetch_sbc_art39_notices() -> list[dict]:
    """Indexed lookup: Official Journal C-series works that cite 32016R0399 and are residence permit lists."""
    query = """
PREFIX cdm: <http://publications.europa.eu/ontology/cdm#>
SELECT DISTINCT ?celex ?date ?title WHERE {
  ?sbc cdm:resource_legal_id_celex "32016R0399"^^<http://www.w3.org/2001/XMLSchema#string> .
  ?work cdm:work_cites_work ?sbc ;
        cdm:resource_legal_id_celex ?celex ;
        cdm:work_date_document ?date .
  FILTER(STRSTARTS(STR(?celex), "520") || STRSTARTS(STR(?celex), "C20") || STRSTARTS(STR(?celex), "5"))
  ?expr cdm:expression_belongs_to_work ?work ;
        cdm:expression_uses_language <http://publications.europa.eu/resource/authority/language/ENG> ;
        cdm:expression_title ?title .
  FILTER(CONTAINS(LCASE(STR(?title)), "residence permits"))
} ORDER BY DESC(?date) LIMIT 80
"""
    bindings = sparql_query(query, timeout=40)
    out = []
    seen = set()
    for b in bindings:
        c = b["celex"]["value"]
        if c in seen:
            continue
        seen.add(c)
        out.append({
            "oj_celex": c,
            "document_date": b["date"]["value"],
            "title_en": b["title"]["value"].replace("\n", " ").strip(),
            "eurlex_url": f"https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:{c}",
            "source_provenance": "AUTHORITATIVE_EU_CELLAR_SPARQL_OJ",
        })
    return out


def fetch_dg_home_annex22_links() -> list[dict]:
    url = "https://home-affairs.ec.europa.eu/policies/schengen/border-crossing_en"
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    links = []
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            html = resp.read().decode("utf-8", errors="ignore")
        for m in re.finditer(r'href="([^"]+)"[^>]*>([^<]{3,200})<', html, re.IGNORECASE):
            href, text = m.group(1), re.sub(r"\s+", " ", m.group(2)).strip()
            low = (href + " " + text).lower()
            if any(k in low for k in ["residence", "annex 22", "annex22", "handbook", "2016/399", "art. 39", "article 39", "notification", "border guards"]):
                full = urllib.parse.urljoin(url, href)
                links.append({"label": text, "url": full})
    except Exception as e:
        links.append({"label": f"FETCH_ERROR: {e}", "url": url})
    # deduplicate
    seen = set()
    uniq = []
    for item in links:
        if item["url"] not in seen:
            seen.add(item["url"])
            uniq.append(item)
    return uniq


def main() -> None:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    all_nims = []
    counts_by_dir = {}
    matrix = defaultdict(lambda: defaultdict(int))

    for celex, mod, label in DIRECTIVES:
        rows = fetch_nims_for_directive(celex, mod, label)
        all_nims.extend(rows)
        counts_by_dir[celex] = len(rows)
        for r in rows:
            matrix[r["country_iso2"]][celex] += 1
        print(f"NIM {celex} ({label}): {len(rows)} official measures across {len({r['country_iso2'] for r in rows})} states")

    # Write eurlex_nim_transpositions.csv
    nim_csv = OUT_DIR / "eurlex_nim_transpositions.csv"
    fieldnames = [
        "directive_celex", "module_id", "directive_name", "country_iso2", "country_iso3",
        "nim_celex", "act_type", "national_act_title", "official_journal_name",
        "official_journal_number", "official_journal_date", "entry_into_force_date",
        "notification_date", "source_provenance",
    ]
    with open(nim_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(sorted(all_nims, key=lambda r: (r["directive_celex"], r["country_iso2"], r["nim_celex"])))

    # Write eurlex_nim_coverage_matrix.csv
    mat_csv = OUT_DIR / "eurlex_nim_coverage_matrix.csv"
    eu27_plus_uk = sorted(ISO3_TO_ISO2.values())
    dir_codes = [d[0] for d in DIRECTIVES]
    with open(mat_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["country_iso2"] + dir_codes + ["total_nims"])
        for c in eu27_plus_uk:
            vals = [matrix[c][d] for d in dir_codes]
            w.writerow([c] + vals + [sum(vals)])

    # Fetch OJ SBC Art. 39 residence permit update notices
    art39_notices = []
    art39_error = None
    try:
        art39_notices = fetch_sbc_art39_notices()
        print(f"SBC Art. 39 OJ Notices citing 32016R0399: {len(art39_notices)}")
    except Exception as e:
        art39_error = str(e)
        print("SBC Art. 39 CELLAR query note:", e)

    art39_csv = OUT_DIR / "sbc_art39_oj_notices.csv"
    with open(art39_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=["oj_celex", "document_date", "title_en", "eurlex_url", "source_provenance"])
        w.writeheader()
        w.writerows(art39_notices)

    # Fetch DG HOME border-crossing links
    dg_links = fetch_dg_home_annex22_links()
    print(f"DG HOME Annex 22 / border-crossing links discovered: {len(dg_links)}")

    # Compute SHA-256 hashes
    hashes = {}
    for p in [nim_csv, mat_csv, art39_csv]:
        hashes[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()

    # Write markdown ingestion report
    report = [
        "# Official EU Legal Database Ingestion Report (CELLAR SPARQL NIM + SBC Art. 39)",
        "",
        f"- **Ingestion Timestamp (UTC):** `{ts}`",
        f"- **Primary API Endpoint:** `{SPARQL_ENDPOINT}` (EU Publications Office CELLAR — authoritative open data)",
        f"- **Total Official National Implementation Measures (NIMs) Extracted:** **{len(all_nims):,}** across **12 core EU Directives** and **{len(matrix)} jurisdictions**",
        f"- **Official Journal SBC Art. 39 Residence-Permit Update Notices Extracted:** **{len(art39_notices)}**" + (f" *(query note: {art39_error})*" if art39_error else ""),
        "",
        "## 1. Extracted NIM Counts by EU Directive",
        "",
        "| Directive CELEX | Module | Formal Name | Official NIM Records | Countries Notifying |",
        "|---|---|---|---:|---:|",
    ]
    for celex, mod, label in DIRECTIVES:
        c_cnt = len({r["country_iso2"] for r in all_nims if r["directive_celex"] == celex})
        report.append(f"| `{celex}` | `{mod}` | {label} | **{counts_by_dir[celex]}** | {c_cnt} |")

    report.extend([
        "",
        "## 2. Official Journal SBC Art. 39 Residence-Permit Notices (Most Recent 15)",
        "",
        "| Date | OJ CELEX | Title | EUR-Lex Link |",
        "|---|---|---|---|",
    ])
    for n in art39_notices[:15]:
        report.append(f"| `{n['document_date']}` | `{n['oj_celex']}` | {n['title_en'][:100]} | [EUR-Lex]({n['eurlex_url']}) |")

    report.extend([
        "",
        "## 3. European Commission DG HOME Border-Crossing / Annex 22 Portal Links",
        "",
    ])
    for lk in dg_links[:20]:
        report.append(f"- [{lk['label']}]({lk['url']})")

    report.extend([
        "",
        "## 4. Artifact Integrity (SHA-256)",
        "",
    ])
    for name, h in hashes.items():
        report.append(f"- `{name}`: `{h}`")

    (OUT_DIR / "OFFICIAL_DB_INGESTION_REPORT.md").write_text("\n".join(report) + "\n", encoding="utf-8")
    print("Wrote OFFICIAL_DB_INGESTION_REPORT.md cleanly.")


if __name__ == "__main__":
    main()
