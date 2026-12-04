# Scope Register (`GOVERNANCE/SCOPE_REGISTER.md`)

> **Status**: Expanded Open Baseline v2.1 (`2026-12-03`, incorporating `05A` Blind Review findings `DSP-001`–`DSP-008` under `DEC-012`)  
> **Rule**: Additions are welcome and logged in `DECISION_LOG.md`. Any reduction requires a PI-approved `SCOPE_CHANGE_REQUEST.md`.

---

## 1. Canonical Module Code Legend (`A`–`R`) — Referenced by `JURISDICTION_REGISTER.csv`

| Module ID | Ring | Domain & Key Legal Instruments | Primary File | Audit State |
|---|---|---|---|---|
| **`A`** | Ring 1 | **Schengen Borders Code & LBT** (`Reg 2016/399`, `Reg 2024/1717` Art. 23a, `Reg (EC) 1931/2006` Local Border Traffic) | `LEGAL/EU/wave1_core_rule_cards.json`; `wave2_expanded_rule_cards.json` | `WAVE1_AND_WAVE2_AUDITED` |
| **`B`** | Ring 1 | **Visa Code** (`Reg 810/2009`, `Reg 2019/1155`, `Reg 2023/2667`) | `LEGAL/EU/wave3a_visa_it_rule_cards.json` | `WAVE3A_CORE_AUDITED` |
| **`C`** | Ring 1 | **Visa List Regulation** (`Reg 2018/1806`) | `LEGAL/EU/wave3a_visa_it_rule_cards.json` | `WAVE3A_CORE_AUDITED` |
| **`D`** | Ring 1 | **CISA Mobility & Consultation** (`42000A0922(02)` Arts. 18, 20(2), 21, 25, 26) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`E`** | Ring 1 | **Entry/Exit System (EES)** (`Reg 2017/2226`, `Reg 2025/1534`) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`F`** | Ring 1 | **Visa Information System (VIS)** (`Reg 767/2008`, `Reg 2021/1134`) | `LEGAL/EU/wave3a_visa_it_rule_cards.json` | `WAVE3A_CORE_AUDITED` |
| **`G`** | Ring 1 | **Schengen Information System (SIS)** (`Regs 2018/1860`, `2018/1861`, `2018/1862`) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`H`** | Ring 1 | **ETIAS** (`Reg 2018/1240`) | `LEGAL/EU/wave3a_visa_it_rule_cards.json` | `WAVE3A_CORE_AUDITED` |
| **`I`** | Ring 1 | **Interoperability, Eurodac & ECRIS-TCN** (`Regs 2019/817`, `2019/818`, `2024/1358` Eurodac, `2019/816` ECRIS-TCN) | `LEGAL/EU/wave1_core_rule_cards.json`; `wave2_expanded_rule_cards.json` | `WAVE1_AND_WAVE2_AUDITED` |
| **`J`** | Ring 3 | **EU Free Movement & International Agreements** (`Dir 2004/38/EC`, EEA, EU–CH AFMP, EU–UK Withdrawal Agreement Arts. 10/13–18, EU–Turkey Art. 41(1) *Soysal*) | `LEGAL/EU/wave1_core_rule_cards.json`; `wave2_expanded_rule_cards.json` | `WAVE1_AND_WAVE2_AUDITED` |
| **`K`** | Ring 3 | **Long-Term Residents** (`Dir 2003/109/EC`, `Dir 2011/51/EU`) | `LEGAL/EU/wave3b_migration_rule_cards.json` | `WAVE3B_CORE_AUDITED` |
| **`L`** | Ring 3 | **Family Reunification** (`Dir 2003/86/EC`) | `LEGAL/EU/wave3b_migration_rule_cards.json` | `WAVE3B_CORE_AUDITED` |
| **`M`** | Ring 3 | **International & Temporary Protection (incl. 2024 Pact)** (`Regs 2024/1347`, `2024/1348`, `2024/1351`, `2024/1356`, `Dir 2024/1346`, `Dir 2001/55/EC` Temporary Protection) | `LEGAL/EU/wave1_core_rule_cards.json`; `wave2_expanded_rule_cards.json` | `WAVE1_AND_WAVE2_AUDITED` |
| **`N`** | Ring 3 | **Return Procedures** (`Dir 2008/115/EC`) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`O`** | Ring 3 | **EU Residence & Migration Directives** (`Dirs 2024/1233`, `2021/1883`, `2016/801`, `2014/66`, `2014/36`, `Reg 1030/2002`) | `LEGAL/EU/wave3b_migration_rule_cards.json` | `WAVE3B_CORE_AUDITED` |
| **`P`** | Ring 2 | **Domestic Law of Relevant Jurisdictions** (8 divergence axes across all 50 rows of `JURISDICTION_REGISTER.csv`, anchored by CELLAR NIM & DG HOME Annex 22) | `LEGAL/NATIONAL/COVERAGE_50x8_SUMMARY.md`; `LEGAL/EU/official_sources/OFFICIAL_DB_INGESTION_REPORT.md` | `FIRST_PASS_50_OF_50_AND_OFFICIAL_DB_ANCHORED` |
| **`Q`** | Ring 1/3 | **Carrier Liability & Pre-Border Gatekeeping** (`Dir 2001/51/EC`, `CISA Art. 26`, `Dir 2004/82/EC` API, `Dir 2016/681` PNR, *Touring Tours* C-412/17) | `LEGAL/EU/wave2_expanded_rule_cards.json` | `WAVE2_CORE_AUDITED` |
| **`R`** | Ring 1/3 | **Fundamental Rights & Data Protection Floors** (`EU Charter Arts. 7, 8, 18, 19, 47`, `GDPR Reg 2016/679`, `LED Dir 2016/680`, *Ligue des droits humains* C-817/19) | `LEGAL/EU/wave2_expanded_rule_cards.json` | `WAVE2_CORE_AUDITED` |

---

## 2. Open Jurisdictional Scope Policy (`GOVERNANCE/JURISDICTION_REGISTER.csv`)
- **50 initial registered jurisdictions & special regimes** (expanded from 40 under `DSP-005`/`DSP-006`, matching `JURISDICTION_REGISTER.csv` exact row count = 50):
  1. **25 EU Full Schengen States** + **4 Associated Full Schengen States** (`IS, LI, NO, CH`) = **29** full Schengen states;
  2. **2 EU Non-Full-Schengen States** (`CY`, `IE`) = **2**;
  3. **2 UK / Gibraltar Interfaces** (`UK`, `UK-GI`) = **2**;
  4. **4 European Microstates** (`AD`, `MC`, `SM`, `VA`) = **4**;
  5. **12 Special Territorial Regimes & Exclaves**: `NO-SJ` (Svalbard), `ES-CM` (Ceuta & Melilla), `FR-OR` (EU Outermost Regions), `FR-OCT` (French non-EU OCTs), `NL-BQ` (Caribbean Netherlands BES), `NL-OCT` (Aruba/Curaçao/Sint Maarten), `DK-GL` (Greenland), `DK-FO` (Faroe Islands), `GR-ATHOS` (Mount Athos), `DE-BUSINGEN`, `IT-CAMPIONE`, `ES-LLIVIA` = **12**;
  6. **1 Third-Country International & Bilateral Interface** (`THIRD-BILAT`: CISA Art. 20(2), EU–Turkey Art. 41(1) *Soysal*, LBT bilaterals, EU Visa Facilitation/Readmission agreements) = **1**.
  - **Total**: `29 + 2 + 2 + 4 + 12 + 1 = 50` entries (open to further expansion; reductions require PI-approved `SCOPE_CHANGE_REQUEST.md`).

---

## 3. Dual-Track Formal Modeling & Legacy Boundary
- **`MODEL/approved/v1.0/` (`APPROVED_MODEL v1.0`, FROZEN)**: PI-authorized & `05B` Round-5 verified historical baseline containing Core Kernel + Probes 1–4 (`DEC-024`, SHA-256 frozen `7/7 OK`).
- **`MODEL/approved/v1.1/` (`APPROVED_MODEL v1.1`, ACTIVE)**: PI-authorized & `05B` Round-5 verified release adding **Probe 5** (Carrier Pre-Boarding Gatekeeping & *Ryanair*/*Touring Tours*/*McCarthy*/*Commission v Spain*) and **Probe 6** (7-Regime Multi-Country Renewal Asymmetry anchored in `[L1]` DG HOME Annex 22 + domestic statutes across `DE, FR, IT, ES, PL, HU`), bringing Track 2 to **6 / 6 verified probes** (`DEC-025`, SHA-256 frozen `7/7 OK`).
- **`MODEL/exploratory/` (`EXPLORATORY_MODEL`)**: Sandbox for future next-wave probes (e.g., `CY` Decision 565/2014 single-entry exhaustion, `AD`/`SM`/`VA`/`DK-FO` missing EES exit, `UK-GI` Gibraltar, 2024 Screening + Eurodac) tagged `HYPOTHETICAL_PENDING_REVIEW`.
- **`LEGACY_FROZEN/`**: Clean-Room v2 Mode (`DEC-002`); read-only mount point preserved if Stage 1–3.2.1 is imported later.
