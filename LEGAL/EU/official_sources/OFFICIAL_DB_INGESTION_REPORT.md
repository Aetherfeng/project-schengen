# Official EU Legal Database Ingestion Report (Stage 1 — Cleaned & Verified)

- **Updated Timestamp (UTC):** `2026-12-03T17:00:09Z`
- **Authoritative Sources Ingested:**
  1. **EU Publications Office CELLAR SPARQL** (`https://publications.europa.eu/webapi/rdf/sparql`) — Sector-7 National Implementation Measures (NIMs)
  2. **European Commission DG HOME — SBC Art. 39 Official Notifications Compilation** (`lists_of_ms_notifications_article_39_en.pdf`, official date `01/09/2026`)
  3. **European Commission DG HOME — Practical Handbook for Border Guards, Annex 22** (`handbook-annex_22_EN.pdf` — Complete List of Residence Permits for 30 Member/Associated States)

## 1. Deduplicated EU-28 National Implementation Measures (CELLAR SPARQL NIMs)

- **Forensic Deduplication Note:** Raw CELLAR SPARQL join yielded `38,867` rows because omnibus national statutes carry multiple Sector-7 CELEX aliases across directives. Filtering strictly by exact directive prefix (`nim_celex` starting with `7 + directive_celex[1:]`) yields **4406 unique, authentic official national transposition measures** across **12 core EU Directives** and **28 jurisdictions** (EU-27 + pre-Brexit UK).

| Directive CELEX | Module | Formal Name | Deduplicated NIM Acts | Notifying States |
|---|---|---|---:|---:|
| `32004L0038` | `J` | Directive 2004/38/EC (EU Free Movement) | **711** | 28 |
| `32003L0109` | `K` | Directive 2003/109/EC (Long-Term Residents) | **524** | 24 |
| `32003L0086` | `L` | Directive 2003/86/EC (Family Reunification) | **226** | 25 |
| `32008L0115` | `N` | Directive 2008/115/EC (Return Directive) | **178** | 20 |
| `32001L0051` | `Q` | Directive 2001/51/EC (Carrier Liability) | **73** | 24 |
| `32004L0082` | `Q` | Directive 2004/82/EC (API Directive) | **92** | 24 |
| `32016L0681` | `Q` | Directive (EU) 2016/681 (PNR Directive) | **181** | 27 |
| `32001L0055` | `M` | Directive 2001/55/EC (Temporary Protection) | **419** | 27 |
| `32016L0801` | `O` | Directive (EU) 2016/801 (Students & Researchers) | **584** | 25 |
| `32021L1883` | `O` | Directive (EU) 2021/1883 (EU Blue Card) | **737** | 25 |
| `32024L1233` | `O` | Directive (EU) 2024/1233 (Single Permit Recast) | **347** | 15 |
| `32016L0680` | `R` | Directive (EU) 2016/680 (Law Enforcement Directive) | **334** | 28 |

## 2. Official Journal SBC Art. 39 Notifications (`lists_of_ms_notifications_article_39_en.pdf`, `01/09/2026`)

- **Total Official Journal Notifications Extracted:** **292**

| SBC Art. 39 Category | Extracted OJ Citations |
|---|---:|
| `BORDER_CROSSING_POINTS_ART_2_8` | **103** |
| `CROSS_BORDER_REGIONS_ART_42B` | **1** |
| `EXCEPTIONS_EXTERNAL_BORDERS_ART_5_2_A` | **1** |
| `MFA_MODEL_CARDS_ART_20_2` | **28** |
| `NATIONAL_SERVICES_ART_16_2` | **19** |
| `REFERENCE_AMOUNTS_ART_6_4` | **49** |
| `RESIDENCE_PERMITS_ART_2_16` | **91** |

### Most Recent 15 Residence-Permit (`Art. 2(16)`) Official Journal Updates

| Date | OJ Identifier | Official Journal Citation | Notification Summary |
|---|---|---|---|
| `2026-09-01` | `OJ C` | OJ C, C/2026/ 4714, 1.9.2026 | Lithuania |
| `2026-07-10` | `C/2026/3745` | OJ C, C/2026/3745, 10.7.2026 | Spain |
| `2026-06-25` | `C/2026/3447` | OJ C, C/2026/3447, 25.6.2026 | Czech Republic, The Netherlands |
| `2026-06-11` | `OJ C` | OJ C, C/2026 / 3116, 11.6.2026 | Belgium, Czech Republic, Luxembourg, Poland, Slovenia |
| `2026-02-24` | `OJ C` | OJ C, C/2026 / 1154, 24.2.2026 | Greece, Hungary, Italy |
| `2025-12-23` | `OJ C` | OJ C, C/2025/ 6765, 23.12.2025 | Czech Republic, Germany, Iceland |
| `2025-11-17` | `OJ C` | OJ C, C/2025/ 6217, 17.11.2025 | Austria, Denmark, France, Hungary, Luxembourg, Malta, Romania, Slovenia, Sweden |
| `2025-09-29` | `OJ C` | OJ C, C/2025/ 5255, 29.9.2025 | France, Portugal |
| `2025-09-08` | `OJ C` | OJ C, C/2025/ 5109, 1 8.9.2025 | Czech Republic, Poland |
| `2025-08-01` | `OJ C` | OJ C, C/2025/ 4339, 1.8.2025 | Bulgaria |
| `2025-07-01` | `C/2025/3595` | OJ C, C/2025/3595, 1.7.2025 | Cyprus |
| `2025-04-25` | `OJ C` | OJ C, C/ 2025/ 2330, 25.4.2025 | Czech Republic, Hungary |
| `2025-03-25` | `OJ C` | OJ C, C/ 2025/ 1859, 25.3.2025 | Germany, Spain |
| `2025-03-05` | `OJ C` | OJ C, C/ 2025/ 1504, 5.3.2025 | Greece |
| `2025-02-11` | `OJ C` | OJ C, C/ 2025/ 995, 11.2.2025 | Austria, Italy, Slovakia |

## 3. DG HOME Annex 22 Residence Permit Compilation (`handbook-annex_22_EN.pdf`)

- **Jurisdictions Indexed:** **30** (`29` Full Schengen + `CY` Cyprus)
- **Jurisdictions with Section 2 (Other / Provisional / Special Documents):** **12 / 30**
- **Verbatim Provisional / Re-entry Extract:** See `annex22_provisional_documents_extract.md`

## 4. Artifact Integrity (SHA-256)

- `eurlex_nim_transpositions.csv` (1,469,274 bytes): `94b833a2e03263ee2a3cac27b45e21590050770aee373afa3e841c276cfc000d`
- `eurlex_nim_coverage_matrix.csv` (1,140 bytes): `fd855163573f204e103373c9e3a0e19f692d0c493dba7d74ff7a356870838dc2`
- `sbc_art39_oj_notices.csv` (100,587 bytes): `df29e0ffa9f060934ff83feb5ca126d93016cee0981b48b5947c88cc38ec0538`
- `annex22_member_state_index.csv` (9,219 bytes): `9c1bcdaf03ba10529edc5b6da152a1adc9ad76777e87a04d71379b4b465449a1`
- `annex22_provisional_documents_extract.md` (36,875 bytes): `2abc8560140600527585893870d4364e25c463d38550271fb68365f45477d7fc`
