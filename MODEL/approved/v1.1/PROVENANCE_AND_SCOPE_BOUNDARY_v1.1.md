# Provenance and Scope Boundary Manifest — `APPROVED_MODEL v1.1`

- **Release Tag:** `APPROVED_MODEL_v1.1`
- **Authorization Basis:** PI-Authorized Track-2 Release `v1.1` (`2026-12-04`, building on `DEC-024` in `GOVERNANCE/DECISION_LOG.md`)
- **Red-Team Clearance:** Independent Red Team `05B` Round-5 (`INDEPENDENT_REVIEW/stage2_adversarial/round5_reverification/ROUND5_REPORT.md`, baseline commit `d1ac165`, **17/17 formal disputes `DSP-009`..`DSP-025` `VERIFIED_FIXED_CLOSE`**, **6/6 probes `SURVIVES_AS_EXPLORATORY_QUESTION`**)
- **Baseline Immutability:** `MODEL/approved/v1.0/` remains **completely frozen and untouched** (`7/7` `SHA256SUMS.txt` verified intact).
- **Promoted Artifacts (`MODEL/approved/v1.1/`):**
  - `__init__.py`
  - `core_kernel.py` (9-timestamp `EventTimestamps`, `LegalTransitionSystem` with P1/P3/P4 runtime invariant checks, `RuleCard`, `TransitionStep`, `SearchManifestBuilder`)
  - `schengen_oracle.py` (`SchengenOracle` 6-plane state machine & `APPROVED_RULES` covering Probes 1–6 with 100% identical Round-5 mathematical & transition semantics)
  - `approved_probes_v1_1.py` (**ALL 6/6 verified probes**: Probes 1–4 + Round-5-verified Probe 5 & Probe 6)
  - `run_approved_v1_1.py` & `approved_v1_1_manifest.json` (`6/6` primary SAT, `6/6` differential Oracle agreement, `88` distinct queries, `94` solver calls, `0` `UNKNOWN`)
  - `SHA256SUMS.txt`

---

## 1. Delta from `v1.0` -> `v1.1`

`MODEL/approved/v1.0/` promoted the Core Kernel + Probes 1–4 while leaving `v1.0` frozen. `MODEL/approved/v1.1/` performs a pure, semantics-preserving promotion of the remaining two Round-5-verified probes from `d1ac165`:
1. **Probe 5 (`PROBE_5_CARRIER_PREBOARD_RYANAIR_DENIAL`):** Private-carrier pre-boarding gatekeeping (`CISA Art. 26` / `Dir 2001/51/EC` / `API Dir 2004/82/EC` / `PNR Dir (EU) 2016/681` / `Charter Art. 47`) vs. derived `Dir 2004/38/EC` Art. 3(1) / *Ryanair* (`C-754/18`) EU family card entitlement, *McCarthy* (`C-434/09`) static-sponsor & unaccompanied exclusions (`DSP-019`/`DSP-023` CLOSED), Art. 27 *Commission v Spain* (`C-503/03`) SIS proportionality, and *Touring Tours* (`C-412/17`) internal-route controls (`DSP-020` CLOSED).
2. **Probe 6 (`PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY`):** 7-regime multi-country provisional renewal asymmetry (`DE §81(4)`, `DE §81(3)`, `FR récépissé`, `IT ricevuta`, `ES autorización de regreso`, `PL Art. 108 stempel`, `HU Btátv. 20. § (5) ITJI`) anchored on `[L1]` EC DG HOME Annex 22 (`11/08/2026`) + EU CELLAR NIM + audited national statutes, verified across `14/14` regime×border + `20/20` ETIAS/Visa + `4/4` precision differential cells (`DSP-024`/`DSP-025` CLOSED).

---

## 2. Exact Claim & Rule-Card Traceability (Probes 1–6)

Every rule card in `schengen_oracle.py::APPROVED_RULES` and every step in `approved_probes_v1_1.py` binds directly to audited primary sources in `LEGAL/` and `GOVERNANCE/CLAIM_LEDGER.csv`:

| Model Rule ID | Source `LEGAL/` Anchor | `CLAIM_LEDGER.csv` ID(s) | Primary Legal Instrument & Pinpoint | Used In |
|---|---|---|---|---|
| `EU-SBC-01` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0001` | Reg (EU) 2016/399 (SBC) Arts. 6(1)–(2), 14 | Core Kernel; Probes 1–3, 4 setup, 6 |
| `EU-SBC-02` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0001` | Reg (EU) 2016/399 (SBC) Art. 6(5)(a) | Core Kernel; Probe 2 |
| `EU-SBC-03` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0001`, `CLM-0003` | Reg (EU) 2016/399 (SBC) Arts. 12 & 14; EES Art. 12(3)/16 | Core Kernel; Probes 1, 6 |
| `EU-SBC-04` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0001`, `CLM-0010` | Reg (EU) 2016/399 Art. 39 (as amended by Reg 2024/1717) | Core Kernel; Probes 5, 6 |
| `EU-CISA-01` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0002` | CISA Arts. 20(2)–(2d) & 21(1)–(2a) | Core Kernel; Probe 6 |
| `EU-CISA-02` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0002` | CISA Art. 25 | Core Kernel |
| `EU-EES-01` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0003` | Reg (EU) 2017/2226 Art. 2(3)–(4) & Reg (EU) 2025/1534 | Core Kernel; Probes 1, 4 |
| `EU-EES-02` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0003` | Reg (EU) 2017/2226 Arts. 11, 12(3), 34, 35(5)–(7) | Core Kernel; Probes 1, 4 |
| `EU-SIS-01` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0004` | Reg (EU) 2018/1860 Arts. 3, 6 & 14(1) | Core Kernel; Probe 2 |
| `EU-SIS-02` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0004` | Reg (EU) 2018/1861 Arts. 24 & 26 | Core Kernel; Probe 2 |
| `EU-SIS-03` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0004` | Reg (EU) 2018/1861 Arts. 27–30, 39 & 40(1)(a), 40(2) | Core Kernel; Probe 2 |
| `EU-IO-01` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0005` | Reg (EU) 2019/817 Art. 1(2) & Arts. 25–34 | Core Kernel; Probes 1–4 |
| `EU-ETIAS-01` | `LEGAL/EU/wave3a_visa_it_rule_cards.json` | `CLM-0089` | Reg (EU) 2018/1240 Art. 2(1)–(2) | Core Kernel; Probes 3, 6 |
| `EU-ETIAS-02` | `LEGAL/EU/wave3a_visa_it_rule_cards.json` | `CLM-0089` | Reg (EU) 2018/1240 Arts. 20, 33 & 34 | Core Kernel; Probe 3 |
| `EU-ETIAS-03` | `LEGAL/EU/wave3a_visa_it_rule_cards.json` | `CLM-0089` | Reg (EU) 2018/1240 Art. 36 | Core Kernel; Probe 3 |
| `EU-FM-01` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0006` | Dir 2004/38/EC Arts. 3(1), 5(2), 5(4), 10 & 20 (*McCarthy* `C-434/09`, *Ryanair* `C-754/18`) | Core Kernel; Probe 5 |
| `EU-FM-02` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0006` | Dir 2004/38/EC Arts. 27 & 28 (*Commission v Spain* `C-503/03`) | Core Kernel; Probe 5 |
| `EU-RET-01` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0007` | Dir 2008/115/EC Arts. 5 & 6(2) | Core Kernel |
| `EU-RET-02` | `LEGAL/EU/wave1_core_rule_cards.json` | `CLM-0007` | Dir 2008/115/EC Arts. 11 & 13 | Core Kernel |
| `EU-CAR-02` | `LEGAL/EU/wave2_expanded_rule_cards.json` | `CLM-0018` | CISA Art. 26; Dir 2001/51/EC Arts. 2–4; *Touring Tours* `C-412/17`; *Ryanair* `C-754/18` | Probe 5 |
| `EU-API-01` | `LEGAL/EU/wave2_expanded_rule_cards.json` | `CLM-0019` | Council Dir 2004/82/EC Arts. 3 & 4 | Probe 5 |
| `EU-PNR-01` | `LEGAL/EU/wave2_expanded_rule_cards.json` | `CLM-0020` | Dir (EU) 2016/681 Arts. 8 & 14; *Ligue des droits humains* `C-817/19` | Probe 5 |
| `EU-CHR-01` | `LEGAL/EU/wave2_expanded_rule_cards.json` | `CLM-0025` | Charter of Fundamental Rights Arts. 7, 8, 18, 19, 47 & 52(1) | Probe 5 |
| `NAT-PROC-RESIDENCE-ISSUE` | Abstracted trigger (`DSP-002` disclosure) | `CLM-0080`, `CLM-0085` | National Law / Dir (EU) 2024/1233 / Reg (EC) 1030/2002 | Probes 1, 4 |
| `NAT-PROC-DOC-REVOKE` | Abstracted trigger (`DSP-002` disclosure) | `CLM-0086`, `CLM-0088` | National Law / Visa Code Art. 34(2) / VIS Reg Art. 13 | Probe 4 |
| `NAT-PROC-APPEAL-SUSPEND` | Abstracted trigger (`DSP-002` disclosure) | `CLM-0007` | Dir 2008/115/EC Art. 13(2) / National Admin Procedure | Probe 2 |
| `NAT-RENEWAL-ANNEX22` | `LEGAL/EU/official_sources/` (`DG HOME Annex 22`, `CELLAR NIM`) + `LEGAL/NATIONAL/{DE,FR,IT,ES,PL,HU}/` | `CLM-0090`, `CLM-0001`, `CLM-0002`, `CLM-0013`, `CLM-0014`, `CLM-0031`, `CLM-0033`, `CLM-0034`, `CLM-0044` | EC DG HOME Annex 22 (`11/08/2026`) & SBC Art. 39 (`01/09/2026`); EU CELLAR NIM; DE/FR/IT/ES/PL/HU renewal acts | Probe 6 |
| `NAT-DE-AUFENTHG-81` | `LEGAL/NATIONAL/DE/evidence_card.md` + `Annex 22 (DE)` | `CLM-0013`, `CLM-0090` | AufenthG §§ 81(3)–(4), 84 | Probe 6 (`DE_81_4`, `DE_81_3`) |
| `NAT-FR-CESEDA-RENEWAL` | `LEGAL/NATIONAL/FR/evidence_card.md` + `Annex 22 (FR)` | `CLM-0033`, `CLM-0090` | CESEDA Arts. R.431-12, R.431-15, R.431-15-1, R.431-15-2 | Probe 6 (`FR_RECEPISSE_RENEWAL`) |
| `NAT-IT-TUI-RICEVUTA` | `LEGAL/NATIONAL/IT/evidence_card.md` + `Annex 22 (IT)` | `CLM-0034`, `CLM-0090` | D.Lgs. 286/1998 Art. 5(9-bis); Nota Min. Interno `400/C/2006` | Probe 6 (`IT_RICEVUTA`) |
| `NAT-ES-RD1155-REGRESO` | `LEGAL/NATIONAL/ES/evidence_card.md` + `Annex 22 (ES)` | `CLM-0031`, `CLM-0090` | LO 4/2000 & RD 1155/2024 Art. 5 (90-day cap) | Probe 6 (`ES_AUTORIZACION_REGRESO`) |
| `NAT-PL-CUDZ-108` | `LEGAL/NATIONAL/PL/evidence_card.md` + `Annex 22 (PL)` | `CLM-0014`, `CLM-0090` | Ustawa o cudzoziemcach Arts. 108 & 206 | Probe 6 (`PL_STEMPEL`) |
| `NAT-HU-BTATV-20` | `LEGAL/NATIONAL/HU/evidence_card.md` + `Annex 22 (HU)` | `CLM-0044`, `CLM-0090` | Act XC of 2023 (Btátv.) 20. § (4)–(5); Gov. Decree 35/2024 | Probe 6 (`HU_ITJI`) |

---

## 3. Honest Scope Boundaries (`v1.1` vs. Deferred `v2.0`)

1. **Probe 6 National-Law Grounding & Excluded `[L5]` Sub-Clauses:**
   - Probe 6's 7 national renewal regimes (`DE §81(4)`, `DE §81(3)`, `FR récépissé`, `IT ricevuta`, `ES autorización de regreso`, `PL Art. 108 stamp`, `HU Btátv. 20. § (5) ITJI`) are anchored strictly on `[L1]` official **EC DG HOME Annex 22 (`11/08/2026`, `handbook-annex_22_EN.pdf`)** + **EU CELLAR NIM (`CLM-0090`)** + the specifically cited `[L1]`/`[L2]` domestic statutes in `LEGAL/NATIONAL/{DE,FR,IT,ES,PL,HU}/evidence_card.md`.
   - Unrelated `[L5]` (`INSUFFICIENT_PRIMARY_EVIDENCE`) sub-clauses recorded in those 6 national evidence cards (such as full domestic permit taxonomies outside renewal receipts, unrelated municipal/service sub-articles, or national N.SIS/NUI internal operator decrees) are **explicitly excluded from `v1.1`**.
   - Probe 6 models these 7 regimes across 2 external border topologies (`direct_issuing_ms_border` vs. third-MS Schengen hub transit); it does not encode all 30 Annex 22 states.
2. **Mandatory `DSP-002` Disclosure (Probes 1, 2, and 4):**
   - Probes 1, 2, and 4 model Full-Schengen directly applicable EU Regulations (`EES`/`VIS`/`SIS`/`ETIAS`/`CIR-MID`/`SBC`) parameterized over three exogenous abstracted domestic/Directive procedural triggers (`NAT-PROC-RESIDENCE-ISSUE`, `NAT-PROC-DOC-REVOKE`, `NAT-PROC-APPEAL-SUSPEND`).
3. **Remaining `DSP-001`–`008` Items Deferred to Future `v2.0`:**
   - **Databases (`DSP-004`):** `Eurodac` (`Reg (EU) 2024/1358`) and `ECRIS-TCN` (`Reg (EU) 2019/816`) remain deferred to `v2.0`. (`v1.1` covers `EES`/`VIS`/`SIS`/`ETIAS`/`CIR-MID` + carrier API/PNR abstractions in Probe 5.)
   - **Jurisdictional & Territorial Edge Regimes (`DSP-005`/`006`/`007`):** `UK`, `CY` (Decision 565/2014), microstates (`AD`, `MC`, `SM`, `VA`), overseas countries & territories (`FR-OR`, `FR-OCT`, `NL-BQ`, `NL-OCT`, `DK-GL`, `DK-FO`), enclaves/exclaves (`DE-BUSINGEN`, `IT-CAMPIONE`, `ES-LLIVIA`), `NO-SJ`, `ES-CM`, `GR-ATHOS`, and bilateral overrides (`THIRD-BILAT`, *Soysal* `C-228/06`, Temporary Protection, EU–UK WA) remain deferred to `v2.0` edge probes (note `IE`/`CY` Art. 10/20 cards appear only as non-Schengen issuing-state inputs in Probe 5).
   - **Concurrent Consular Consultations & Full-Kernel POR (`DSP-008`):** Concurrent Visa Code Art. 22 consular consultations remain deferred to `v2.0`. Probe 4 remains an existential non-commutativity witness over the 4-action subset `(Revoke, Synchronize, ChangeResidenceStatus, Delete)` at `clock=10`, not an exhaustive 15-action POR proof.

---

## 4. Non-Blocking `05B` Round-5 Edge Notes (Recorded for Future `v1.2` Hardening)

Independent Red Team `05B` Round-5 (`ROUND5_REPORT.md` §3.2 & §4 item 3) recorded two non-blocking core-kernel edge observations (preserved unchanged in `v1.1` to maintain 100% Round-5 semantic identity) and two Probe 6 test-harness notes for future `v1.2` hardening:
1. **`_step_enter` empty `EntitlementState()` EES edge (`schengen_oracle.py`):** EES file creation is gated on `and ent is not None and not ent.ees_exempt`. If an Annex II ETIAS or Visa C traveler enters with an empty `EntitlementState()` (`ent is None`), entry succeeds (`ADMITTED`) while `ees_file.present` stays `False`. Probes 1–6 pre-seed `CountryEntitlement` when testing EES behavior and are unaffected.
2. **`_step_alert` empty `documents` manual Art. 28 edge (`schengen_oracle.py`):** Calling `_step_alert` with manual `art28_prior_consultation_required=True` and zero permit documents in `documents` blocks alert activation (`pending_art28_consultation=True`) while logging `0` `SireneConsultation` records. Probe 2 uses an explicit `RESIDENCE_PERMIT_1030` document (`RES_A`) and is unaffected.
3. **Probe 6 Round-5 §3.2 Harness Notes:** (a) Probe 6's `etias_visa_alignment_cells` loop uses `days_since_receipt_issued == 20` on the Z3 side while stepping Oracle `enter_day = 100` for `exhausted_90_180=True` across the 4 selected 180-day regimes (`DE_81_3`, `IT_RICEVUTA`, `PL_STEMPEL`, `HU_ITJI`), whereas `ES_AUTORIZACION_REGRESO` (90-day cap) is verified separately at day 95 in `precision_differential_cells`; (b) neither Probe 6 Z3 nor `_step_enter` models `within_90_180_budget` on `VISA_C_UNIFORM` (both agree in `v1.1`, while SBC Art. 6(1) 90/180 also applies to uniform visas in `v1.2` hardening).
