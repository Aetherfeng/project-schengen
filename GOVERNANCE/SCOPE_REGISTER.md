# Scope Register (`GOVERNANCE/SCOPE_REGISTER.md`)

> **Status**: Active Open Baseline (`2026-12-02`)  
> **Rule**: Additions are welcome and logged in `DECISION_LOG.md`. Any reduction requires a PI-approved `SCOPE_CHANGE_REQUEST.md`.

---

## 1. Legal Modules In Scope (16 Initial Modules — Open to Expansion)

| Ring | Module ID | Domain | Primary Authoritative File | Current Audit State |
|---|---|---|---|---|
| Ring 1 | `A` | Schengen Borders Code (`Reg 2016/399`, `2024/1717`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 1 | `B` | Visa Code (`Reg 810/2009`, `2019/1155`, `2023/2667`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 1 | `C` | Visa List Regulation (`Reg 2018/1806`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 1 | `D` | CISA Mobility & Consultation (`42000A0922(02)` Arts. 18, 20, 21, 25) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 1 | `E` | Entry/Exit System (`Reg 2017/2226`, `2025/1534`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 1 | `F` | Visa Information System (`Reg 767/2008`, `2021/1134`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 1 | `G` | Schengen Information System (`Reg 2018/1860`, `1861`, `1862`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 1 | `H` | ETIAS (`Reg 2018/1240`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 1 | `I` | Interoperability (`Reg 2019/817`, `2019/818`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 3 | `J` | EU Free Movement Law (`Dir 2004/38/EC`, EEA/CH AFMP interfaces) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 3 | `K` | Long-Term Residents (`Dir 2003/109/EC`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 3 | `L` | Family Reunification (`Dir 2003/86/EC`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 3 | `M` | International Protection & 2024 Pact (`Regs 2024/1347, 1348, 1351, 1356`, `Dir 2024/1346`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 3 | `N` | Return Procedures (`Dir 2008/115/EC`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 3 | `O` | EU Residence & Migration Directives (`Dirs 2024/1233, 2021/1883, 2016/801, 2014/66, 2014/36`, `Reg 1030/2002`) | `LEGAL/EU/legal_universe_inventory.csv` | `INVENTORY_ONLY` |
| Ring 2 | `P` | Domestic Law of Relevant Jurisdictions (8 divergence axes) | `LEGAL/NATIONAL/legal_coverage_matrix.csv` | `INVENTORY_ONLY` |

### Explicitly Flagged Candidate Expansions (Pending `01` & `05A` Blind Review)
- **Data Protection & Remedies**: GDPR (`Reg 2016/679`), Law Enforcement Directive (`Dir 2016/680`), Charter of Fundamental Rights (`Art. 7, 8, 18, 19, 47`).
- **Carrier Liability**: Directive `2001/51/EC` & CISA Art. 26 (crucial for de facto boarding refusal vs substantive legal right!).
- **Local Border Traffic**: Regulation (EC) No `1931/2006` (explicitly exempted from EES under Art. 2(3)).
- **Temporary Protection**: Directive `2001/55/EC` (activated for Ukraine — major interaction with residence permits, CISA Art. 21, and EES).
- **Eurodac Regulation (2024 Pact)**: Regulation (EU) `2024/1358`.

---

## 2. Jurisdictional Scope Policy (No Hidden "29-State" Ceiling)
- Master register: [`GOVERNANCE/JURISDICTION_REGISTER.csv`](JURISDICTION_REGISTER.csv).
- The **29 full Schengen participating states** constitute an **initial audit seed list**, NOT a closed boundary.
- `JURISDICTION_REGISTER.csv` explicitly tracks non-identical overlapping legal sets:
  1. **EU Member States (27)** (including `CY` and `IE`, and `DK` Protocol 22 opt-outs),
  2. **Full Schengen States (29)** (25 EU MSs + 4 Associated States `IS, LI, NO, CH`),
  3. **EES / VIS / SIS / ETIAS operational zones** (note partial SIS participation of `CY` and `IE`),
  4. **European Microstates with de facto open Schengen borders** (`AD`, `MC`, `SM`, `VA` — explicitly addressed in EES Reg Art. 2(3) and SBC),
  5. **Special Territorial Regimes** (`NO-SJ` Svalbard, `ES-CM` Ceuta & Melilla, `FR-OM` French Overseas Territories, `DK-GLFO` Greenland/Faroe Islands, `GI` Gibraltar-Spain interface),
  6. **Third-Country Bilateral Visa-Waiver Interfaces** (CISA Art. 20(2) pre-Schengen agreements).

---

## 3. Dual-Track Formal Modeling Scope (`04 · Formal Methods`)
- **Track 1 — `MODEL/exploratory/` (`EXPLORATORY_MODEL`)**: Permitted to begin in parallel with `01`/`02` using explicitly labeled `HYPOTHETICAL_PENDING_REVIEW` rules to generate formal probes and stress-test legal assumptions. Never reported as confirmed findings.
- **Track 2 — `MODEL/approved/` (`APPROVED_MODEL`)**: Restricted strictly to rules holding `status = APPROVED_AUTHORITATIVE` in `GOVERNANCE/CLAIM_LEDGER.csv`. Sole permissible engine for official Stage 6–7 discovery and blind-holdout claims.

---

## 4. Legacy Scope Boundary (`LEGACY_FROZEN/`)
- Operating in **Clean-Room v2 Mode** (`DEC-002`): Stage 1–3.2.1 is not currently mounted in this workspace and does not block Stage 4–10 execution.
- If mounted later into `LEGACY_FROZEN/`, it remains strictly **read-only** and Agent `03` (`legacy-forensics`) will be activated to conduct independent forensic verification.
