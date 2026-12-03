# Scope Register (`GOVERNANCE/SCOPE_REGISTER.md`)

> **Status**: Expanded Open Baseline v2.1 (`2026-12-03`, incorporating `05A` Blind Review findings `DSP-001`–`DSP-008` under `DEC-012`)  
> **Rule**: Additions are welcome and logged in `DECISION_LOG.md`. Any reduction requires a PI-approved `SCOPE_CHANGE_REQUEST.md`.

---

## 1. Canonical Module Code Legend (`A`–`R`) — Referenced by `JURISDICTION_REGISTER.csv`

| Module ID | Ring | Domain & Key Legal Instruments | Primary File | Audit State |
|---|---|---|---|---|
| **`A`** | Ring 1 | **Schengen Borders Code & LBT** (`Reg 2016/399`, `Reg 2024/1717` Art. 23a, `Reg (EC) 1931/2006` Local Border Traffic) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`B`** | Ring 1 | **Visa Code** (`Reg 810/2009`, `Reg 2019/1155`, `Reg 2023/2667`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| **`C`** | Ring 1 | **Visa List Regulation** (`Reg 2018/1806`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| **`D`** | Ring 1 | **CISA Mobility & Consultation** (`42000A0922(02)` Arts. 18, 20(2), 21, 25, 26) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`E`** | Ring 1 | **Entry/Exit System (EES)** (`Reg 2017/2226`, `Reg 2025/1534`) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`F`** | Ring 1 | **Visa Information System (VIS)** (`Reg 767/2008`, `Reg 2021/1134`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| **`G`** | Ring 1 | **Schengen Information System (SIS)** (`Regs 2018/1860`, `2018/1861`, `2018/1862`) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`H`** | Ring 1 | **ETIAS** (`Reg 2018/1240`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| **`I`** | Ring 1 | **Interoperability, Eurodac & ECRIS-TCN** (`Regs 2019/817`, `2019/818`, `2024/1358` Eurodac, `2019/816` ECRIS-TCN) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_PARTIAL_EURODAC_PENDING` |
| **`J`** | Ring 3 | **EU Free Movement & International Agreements** (`Dir 2004/38/EC`, EEA, EU–CH AFMP, EU–UK Withdrawal Agreement Arts. 10/13–18, EU–Turkey Art. 41(1) *Soysal*) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`K`** | Ring 3 | **Long-Term Residents** (`Dir 2003/109/EC`, `Dir 2011/51/EU`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| **`L`** | Ring 3 | **Family Reunification** (`Dir 2003/86/EC`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| **`M`** | Ring 3 | **International & Temporary Protection (incl. 2024 Pact)** (`Regs 2024/1347`, `2024/1348`, `2024/1351`, `2024/1356`, `Dir 2024/1346`, `Dir 2001/55/EC` Temporary Protection) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_PARTIAL_TEMPPROT_PENDING` |
| **`N`** | Ring 3 | **Return Procedures** (`Dir 2008/115/EC`) | `LEGAL/EU/wave1_core_rule_cards.json` | `WAVE1_CORE_AUDITED` |
| **`O`** | Ring 3 | **EU Residence & Migration Directives** (`Dirs 2024/1233`, `2021/1883`, `2016/801`, `2014/66`, `2014/36`, `Reg 1030/2002`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| **`P`** | Ring 2 | **Domestic Law of Relevant Jurisdictions** (8 divergence axes across `JURISDICTION_REGISTER.csv`) | `LEGAL/NATIONAL/` | `BATCH1_5_STATES_AUDITED` |
| **`Q`** | Ring 1/3 | **Carrier Liability & Pre-Border Gatekeeping** (`Dir 2001/51/EC`, `CISA Art. 26`, `Dir 2004/82/EC` API, `Dir 2016/681` PNR, *Touring Tours* C-412/17) | `LEGAL/EU/wave1_core_rule_cards.json` | `ADDED_BY_DSP001_AUDIT_PENDING` |
| **`R`** | Ring 1/3 | **Fundamental Rights & Data Protection Floors** (`EU Charter Arts. 7, 8, 18, 19, 47`, `GDPR Reg 2016/679`, `LED Dir 2016/680`, *Ligue des droits humains* C-817/19) | `LEGAL/EU/` | `ADDED_BY_DSP004_AUDIT_PENDING` |

---

## 2. Open Jurisdictional Scope Policy (`GOVERNANCE/JURISDICTION_REGISTER.csv`)
- **49 initial registered jurisdictions & special regimes** (expanded from 40 under `DSP-005`/`DSP-006`):
  1. **25 EU Full Schengen States** + **4 Associated Full Schengen States** (`IS, LI, NO, CH`) = 29 initial seed states;
  2. **2 EU Non-Full-Schengen States** (`CY` with Decision 565/2014 single-entry exhaustion nuance, `IE` with Protocols 19/21 & CTA);
  3. **2 UK / Gibraltar Interfaces** (`UK` Withdrawal Agreement + juxtaposed controls + IE–NI CTA; `UK-GI` Gibraltar–Spain land border);
  4. **4 European Microstates** (`AD`, `MC`, `SM`, `VA` — explicitly flagging unrecorded EES exit false-overstay traps);
  5. **11 Special Territorial Regimes & Exclaves**: `NO-SJ` (Svalbard), `ES-CM` (Ceuta & Melilla LBT Reg 1931/2006), `FR-OR` (EU Outermost Regions incl. Saint-Martin `FR-MF`), `FR-OCT` (French non-EU OCTs), `NL-BQ` (Caribbean Netherlands BES), `NL-OCT` (Aruba/Curaçao/Sint Maarten incl. open border with `FR-MF`), `DK-GL` (Greenland), `DK-FO` (Faroe Islands), `GR-ATHOS` (Mount Athos), `DE-BUSINGEN`, `IT-CAMPIONE`, `ES-LLIVIA`;
  6. **Third-Country International & Bilateral Interfaces** (`THIRD-BILAT` covering CISA Art. 20(2), EU–Turkey Art. 41(1) *Soysal* standstill, LBT bilaterals, and EU Visa Facilitation/Readmission agreements).

---

## 3. Dual-Track Formal Modeling & Legacy Boundary
- **`MODEL/exploratory/` (`EXPLORATORY_MODEL`)**: Parallel exploratory modeling (`HYPOTHETICAL_PENDING_REVIEW`), remediated against `05B` `ATK-01`..`ATK-10` (pending `05B` re-verification).
- **`MODEL/approved/` (`APPROVED_MODEL`)**: Strictly empty until `CLAIM_LEDGER.csv` entries receive PI + Red Team sign-off.
- **`LEGACY_FROZEN/`**: Clean-Room v2 Mode (`DEC-002`); read-only mount point preserved if Stage 1–3.2.1 is imported later.
