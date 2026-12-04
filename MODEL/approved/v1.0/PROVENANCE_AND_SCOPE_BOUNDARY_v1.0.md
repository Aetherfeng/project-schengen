# Provenance and Scope Boundary Manifest — `APPROVED_MODEL v1.0`

- **Release Tag:** `APPROVED_MODEL_v1.0`
- **Authorization Decision:** `DEC-024` (`GOVERNANCE/DECISION_LOG.md`, 2026-12-04 — Explicit Human Principal Investigator Authorization)
- **Red-Team Clearance:** Independent Red Team `05B` Round-5 (`INDEPENDENT_REVIEW/stage2_adversarial/round5_reverification/ROUND5_REPORT.md`, baseline commit `d1ac165`, **17/17 formal disputes `DSP-009`..`DSP-025` `VERIFIED_FIXED_CLOSE`**)
- **Promoted Artifacts (`MODEL/approved/v1.0/`):**
  - `__init__.py`
  - `core_kernel.py` (9-timestamp `EventTimestamps`, `LegalTransitionSystem` with P1/P3/P4 runtime invariant checks, `RuleCard`, `TransitionStep`, `SearchManifestBuilder`)
  - `schengen_oracle.py` (`SchengenOracle` 6-plane state machine & `APPROVED_RULES`)
  - `approved_probes_v1.py` (**Probes 1–4 ONLY**; Probes 5 and 6 remain strictly in `MODEL/exploratory/`)
  - `run_approved_v1.py` & `approved_v1_manifest.json` (`4/4` primary SAT, `4/4` differential Oracle agreement, `24` distinct queries, `28` solver calls, `0` `UNKNOWN`)
  - `SHA256SUMS.txt`

---

## 1. Exact Claim & Rule-Card Traceability

Every rule card in `schengen_oracle.py::APPROVED_RULES` and every step in `approved_probes_v1.py` binds directly to audited primary sources in `LEGAL/` and `GOVERNANCE/CLAIM_LEDGER.csv`:

| Model Rule ID | Source `LEGAL/EU/` Rule ID(s) | `CLAIM_LEDGER.csv` ID(s) | Primary Legal Instrument & Pinpoint | Used In |
|---|---|---|---|---|
| `EU-SBC-01` | `EU-SBC-01` | `CLM-0001` | Reg (EU) 2016/399 (SBC) Arts. 6(1)–(2), 14 | Core Kernel; Probes 1–3, Probe 4 setup |
| `EU-SBC-02` | `EU-SBC-02` | `CLM-0001` | Reg (EU) 2016/399 (SBC) Art. 6(5)(a) | Core Kernel; Probe 2 |
| `EU-SBC-03` | `EU-SBC-03` | `CLM-0001`, `CLM-0003` | Reg (EU) 2016/399 (SBC) Arts. 12 & 14; EES Art. 12(3)/16 | Core Kernel; Probe 1 |
| `EU-SBC-04` | `EU-SBC-04` | `CLM-0001`, `CLM-0010` | Reg (EU) 2016/399 Art. 39 (as amended by Reg 2024/1717) | Core Kernel |
| `EU-CISA-01` | `EU-CISA-01` | `CLM-0002` | CISA Arts. 20(2)–(2d) & 21(1)–(2a) | Core Kernel |
| `EU-CISA-02` | `EU-CISA-02` | `CLM-0002` | CISA Art. 25 | Core Kernel |
| `EU-EES-01` | `EU-EES-01` | `CLM-0003` | Reg (EU) 2017/2226 Art. 2(3)–(4) & Reg (EU) 2025/1534 | Core Kernel; Probes 1, 4 |
| `EU-EES-02` | `EU-EES-02` | `CLM-0003` | Reg (EU) 2017/2226 Arts. 11, 12(3), 34, 35(5)–(7) | Core Kernel; Probes 1, 4 |
| `EU-SIS-01` | `EU-SIS-01` | `CLM-0004` | Reg (EU) 2018/1860 Arts. 3, 6 & 14(1) | Core Kernel; Probe 2 |
| `EU-SIS-02` | `EU-SIS-02` | `CLM-0004` | Reg (EU) 2018/1861 Arts. 24 & 26 | Core Kernel; Probe 2 |
| `EU-SIS-03` | `EU-SIS-03` | `CLM-0004` | Reg (EU) 2018/1861 Arts. 27–30, 39 & 40(1)(a), 40(2) | Core Kernel; Probe 2 |
| `EU-IO-01` | `EU-IO-01` | `CLM-0005` | Reg (EU) 2019/817 Art. 1(2) & Arts. 25–34 | Core Kernel; Probes 1–4 |
| `EU-ETIAS-01` | `EU-ETIAS-01` | `CLM-0089` | Reg (EU) 2018/1240 Art. 2(1)–(2) | Core Kernel; Probe 3 |
| `EU-ETIAS-02` | `EU-ETIAS-02` | `CLM-0089` | Reg (EU) 2018/1240 Arts. 20, 33 & 34 | Core Kernel; Probe 3 |
| `EU-ETIAS-03` | `EU-ETIAS-03` | `CLM-0089` | Reg (EU) 2018/1240 Art. 36 | Core Kernel; Probe 3 |
| `EU-FM-01` | `EU-FM-01` | `CLM-0006` | Dir 2004/38/EC Arts. 3(1), 5(2), 5(4), 10 & 20 | Core Kernel |
| `EU-FM-02` | `EU-FM-02` | `CLM-0006` | Dir 2004/38/EC Arts. 27 & 28 | Core Kernel |
| `EU-RET-01` | `EU-RET-01` | `CLM-0007` | Dir 2008/115/EC Arts. 5 & 6(2) | Core Kernel |
| `EU-RET-02` | `EU-RET-02` | `CLM-0007` | Dir 2008/115/EC Arts. 11 & 13 | Core Kernel |
| `NAT-PROC-RESIDENCE-ISSUE` | Abstracted trigger (`DSP-002` disclosure) | `CLM-0080`, `CLM-0085` | National Law / Dir (EU) 2024/1233 / Reg (EC) 1030/2002 | Probes 1, 4 |
| `NAT-PROC-DOC-REVOKE` | Abstracted trigger (`DSP-002` disclosure) | `CLM-0086`, `CLM-0088` | National Law / Visa Code Art. 34(2) / VIS Reg Art. 13 | Probe 4 |
| `NAT-PROC-APPEAL-SUSPEND` | Abstracted trigger (`DSP-002` disclosure) | `CLM-0007` | Dir 2008/115/EC Art. 13(2) / National Admin Procedure | Probe 2 |

**Primary Source Corpus Anchors:**
- `LEGAL/EU/wave1_core_rule_cards.json` (`EU-SBC-01`..`04`, `EU-CISA-01`..`02`, `EU-EES-01`..`02`, `EU-SIS-01`..`03`, `EU-FM-01`..`02`, `EU-RET-01`..`02`, `EU-IO-01`)
- `LEGAL/EU/wave3a_visa_it_rule_cards.json` (`EU-ETIAS-01`..`03`)
- `LEGAL/CASE_LAW/wave1_cjeu_cases.md` (*Commission v Spain* `C-503/03`, *Ouhrami* `C-225/16`, *Landeshauptmann von Wien* `C-432/20`, *El Hassani* `C-403/16`, *Koushkaki* `C-84/12`, *Ryanair* `C-754/18`, *Gnandi* `C-181/16`, *R.N.N.S. and K.A.* `C-225/19 & C-226/19`, *NW* `C-368/20 & C-369/20`, *Touring Tours* `C-412/17 & C-474/17`)
- `INDEPENDENT_REVIEW/stage2_adversarial/round5_reverification/ROUND5_REPORT.md`

---

## 2. Explicit Scope Boundaries (`DSP-001`–`DSP-008`)

Per `GOVERNANCE/DSP_001_008_IMPACT_ASSESSMENT.md` and `ROUND5_REPORT.md` §5, `APPROVED_MODEL v1.0` formally models **Full-Schengen directly applicable EU Regulations** (`SBC` Reg 2016/399, `EES` Reg 2017/2226 & Reg 2025/1534, `VIS` Reg 767/2008 / 2021/1134, `SIS` Regs 2018/1860 & 2018/1861, `ETIAS` Reg 2018/1240, and `CIR/MID` Reg 2019/817) across generic Full-Schengen Member States (`MS_A`, `MS_B`, `MS_C`).

**Explicitly Excluded from `v1.0` (Out-of-Scope Boundaries):**
1. **Private-Carrier Pre-Boarding Gatekeeping (`DSP-001`):** *Probe 5* (`PROBE_5_CARRIER_PREBOARD_RYANAIR_DENIAL`) remains strictly inside `MODEL/exploratory/`. Probes 1–4 model state border/immigration/IT-system transitions only.
2. **Multi-Country National Renewal Receipts & Annex 22 (`DSP-002` / `DSP-005` / `DSP-006`):** *Probe 6* (`PROBE_6_MULTI_COUNTRY_RENEWAL_ASYMMETRY`) remains strictly inside `MODEL/exploratory/`.
3. **Jurisdictional Opt-Outs & Special Territories (`DSP-002` / `DSP-005` / `DSP-006` / `DSP-007`):** Ireland and Denmark Protocol 19/20/21/22 opt-outs, UK/Gibraltar, Cyprus Decision 565/2014, microstates (`AD`/`MC`/`SM`/`VA`), exclaves (`Büsingen`/`Campione`/`Llívia`), `NO-SJ`, `ES-CM`, `FR-OR`/`FR-OCT`, `NL-BQ`/`NL-OCT`, `DK-GL`/`DK-FO`, `GR-ATHOS`, and bilateral overrides (`THIRD-BILAT`, *Soysal* `C-228/06`, Temporary Protection, EU–UK WA) are excluded from `v1.0`.
4. **Database Scope (`DSP-004`):** `v1.0` models `EES`/`VIS`/`SIS`/`ETIAS`/`CIR-MID`. `Eurodac` (`Reg 2024/1358`) and `ECRIS-TCN` (`Reg 2019/816`) are deferred to `v2.0`.
5. **Concurrent Consultations & POR Scope (`DSP-008`):** Concurrent Visa Code Art. 22 consular consultations are excluded from `v1.0`. Probe 4 is an **existential non-commutativity proof** across the 4-action subset `(Revoke, Synchronize, ChangeResidenceStatus, Delete)` at `clock=10` (covering all 6 unordered / 12 ordered off-diagonal pairs and discovering all 3 non-commuting pairs), not an exhaustive concurrency proof over all 15 kernel actions.

---

## 3. Mandatory `05B` Round-5 `DSP-002` Disclosure (Abstracted Domestic Procedural Triggers)

Per `ROUND5_REPORT.md` §5, Probes 1, 2, and 4 cover **Full-Schengen directly applicable EU Regulations (`EES`/`VIS`/`SIS`/`ETIAS`/`CIR-MID`/`SBC`) parameterized over three abstracted domestic/Directive procedural triggers**:
- **`NAT-PROC-RESIDENCE-ISSUE`** (Probes 1 & 4 setup): abstracts domestic/Directive (`Dir (EU) 2024/1233`, `Reg (EC) 1030/2002`) permit application and issuance granting `NATIONAL_RESIDENCE` at `t_legal_effect`.
- **`NAT-PROC-DOC-REVOKE`** (Probe 4): abstracts ex nunc document revocation (`National Law` / `Visa Code Art. 34(2)` / `VIS Reg Art. 13`) terminating document validity at `t_legal_effect` and queueing VIS/ETIAS synchronization.
- **`NAT-PROC-APPEAL-SUSPEND`** (Probe 2): abstracts appeal filing and court-ordered judicial suspension taking legal effect at `t_service` (`Dir 2008/115/EC Art. 13(2)` / `National Admin Procedure`) beneath `Reg (EU) 2018/1861 Art. 40` synchronization.

These triggers act strictly as exogenous parameterized inputs to the EU Regulation state transitions; `v1.0` does not encode Member State-specific domestic substantive eligibility statutes.

---

## 4. Non-Blocking `v1.1` Kernel Edge Notes (Recorded by `05B` Round-5)

Independent Red Team `05B` Round-5 (`ROUND5_REPORT.md` §4 item 3) recorded two non-blocking edge observations in `schengen_oracle.py` for future `v1.1` hardening; neither affects Probes 1–4:
1. **`_step_enter` empty `EntitlementState()` edge:** EES file creation is gated on `and ent is not None and not ent.ees_exempt`. If an Annex II ETIAS or Visa C traveler enters with an empty `EntitlementState()` (`ent is None`), entry succeeds (`ADMITTED`) while `ees_file.present` stays `False`. Probes 1–4 pre-seed `CountryEntitlement` and are unaffected.
2. **`_step_alert` empty `documents` manual Art. 28 edge:** Calling `_step_alert` with manual `art28_prior_consultation_required=True` and zero permit documents in `documents` blocks alert activation (`pending_art28_consultation=True`) while logging `0` `SireneConsultation` records. Probe 2 uses an explicit `RESIDENCE_PERMIT_1030` document (`RES_A`) and is unaffected.
