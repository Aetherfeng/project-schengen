# Project SCHENGEN — Stage 1 Blind Legal Scope Review (Agent 05A)

> **Blinding Attestation**: Strictly read-only review conducted exclusively against `GOVERNANCE/PROJECT_CHARTER.md`, `GOVERNANCE/RESEARCH_QUESTIONS.md`, `GOVERNANCE/JURISDICTION_REGISTER.csv`, and external primary EU legal sources. Zero files in `LEGAL/`, `MODEL/`, `EXPERIMENTS/`, or `docs/` were accessed.
> **Baseline Date**: `2026-12-02` | **Charter Version**: `2.0.0-clean-room` | **Subagent ID**: `779e1458-29ba-4c1f-88cf-c3e5e17d4542`
> **Freeze Status**: FROZEN VERBATIM BY AGENT 00 (see `SHA256SUMS.txt`)

---

## 1. Critique of RQ0–RQ9 (Hidden Assumptions, Narrowing Biases & Conflations)

1. **RQ0 — Artificial "Strict Compliance" & State-Actor Narrowing**:
   - *False premise*: Requiring anomalies to emerge *"even when every institutional actor strictly complies with its applicable law"* artificially excludes the most common real-world failure mode in EU multi-level governance: authorities strictly complying with valid *domestic* procedural rules that conflict with un-transposed EU directives, Charter rights, or CJEU rulings not yet codified nationally.
   - *Actor omission*: Restricts interaction to a *"natural person"* and institutional actors, omitting **private carriers** (airlines, ferry/coach operators acting as *de facto* extraterritorial border enforcers under CISA Art. 26 and Directive 2001/51/EC) and **employers/sponsors** (Blue Card, Single Permit, Family Reunification), whose compliance decisions block movement before any border authority acts.
   - *Algorithmic blind spot*: Treats EU IT systems as passive legal mirrors rather than rule-generating engines (e.g., ETIAS automated screening rules under Regulation (EU) 2018/1240 Arts. 33–34).

2. **RQ1 (Engine A) — Broken Normative Hierarchy & Synchronicity Bias**:
   - *Defective hierarchy*: `EU primary > EU regulation > national law` omits **EU Directives** (direct effect vs. national transposition), **Treaty Protocols 19, 21, and 22** (which are *primary law* carving out Schengen/Title V instruments for IE and DK), **EU international agreements** (e.g., EU–Turkey Additional Protocol Art. 41(1); EU–CH AFMP; EU–UK Withdrawal Agreement), **Charter Arts. 7/8/18/19/47 & Art. 52(3) ECHR floors**, and **CISA Art. 20(2) pre-Schengen bilaterals**.
   - *Synchronicity bias*: Requiring two rules to clash *"at the same instant t, on the same legal question"* misses **retroactive (*ex tunc*) state re-writing** (annulment of a permit/refusal), **delayed clock starts** (*Ouhrami* C-225/16), and **spatially asymmetric validity** (e.g., a status valid in CY or FR-OM that is legally non-existent in mainland Schengen).

3. **RQ2 (Engine B) — Missing Timestamps & Clock-Semantics Conflation**:
   - *Omitted timestamps*: Six timestamps miss three decisive legal anchors: **`t_application`** (controls minor ageing-out under Directive 2003/86/EC, asylum/Dublin cutoffs, and pending-appeal shields), **`t_pre_boarding_check`** (carrier API/PNR/Timatic check outside Schengen), and **`t_cutover`** (EES progressive deployment / stamp-to-EES transition overlaps).
   - *Conflation*: Rolling 90/180-day backward windows (SBC Art. 6(1)), fixed statutory expiries, judicial suspensive effect (automatic vs. discretionary), and data-retention clocks have incompatible mathematical semantics and cannot be collapsed into generic timestamp offsets.

4. **RQ3 (Engine C) — State-Centric & Mutual-Recognition Blindness**:
   - Models conflicts strictly across *Member States* (`State A`, `State B`, `State C`), omitting **EU-level actors** (eu-LISA CIR/MID automated flagging, ETIAS Central Unit, Frontex) and **private carriers** enforcing Directive 2001/51/EC without judicial remedy. Also fails to distinguish where an explicit EU conflict-resolution rule exists (CISA Art. 25 consultation for SIS alerts vs. residence permits) from where none exists (e.g., non-Schengen EU Member State permits or microstate stays).

5. **RQ4 (Engine D) — Silent Drop of `Eurodac` & Data-Protection Unlawfulness**:
   - *Internal contradiction*: `Eurodac` appears in `PROJECT_CHARTER.md` §1 and `RQ0`, yet is **silently dropped from `RQ4`**, alongside **API (Directive 2004/82/EC)**, **PNR (Directive (EU) 2016/681)**, and **ECRIS-TCN (Regulation (EU) 2019/816)**—all of which interact with CIR/MID (Regulations (EU) 2019/817–818).
   - *Legality blind spot*: Treats database inconsistency solely as operational desynchronization (stale alerts, orphaned MID links), ignoring that **operationally consistent** bulk linkage or retention can itself breach **GDPR (Regulation (EU) 2016/679)**, **LED (Directive (EU) 2016/680)**, and **Charter Arts. 7 & 8** (*Ligue des droits humains*, C-817/19).

6. **RQ5 (Engine E) & RQ6 (Engine F) — Narrow Rights Catalog & Normative Bias**:
   - *RQ5 omissions*: Omits **Temporary Protection (Directive 2001/55/EC)**, **EU–UK Withdrawal Agreement (Art. 10/13–18)** residents, **Local Border Traffic (Regulation (EC) No 1931/2006)**, **Blue Card (Directive (EU) 2021/1883)** mobility, **ICT (Directive 2014/66/EU)**, and **Association Agreement standstill rights** (*Soysal*, C-228/06).
   - *RQ6 bias*: Grouping *"dual nationality switching"* and *"CISA Art. 20(2)"* under *"Legal Circumvention & Structural Loopholes"* risks misclassifying treaty-guaranteed rights (e.g., dual EU/TCN citizens excluded from EES/ETIAS by SBC Art. 2(5) and EES Art. 2(1)–(2)) as loopholes.

7. **RQ7–RQ9 — Formal & Empirical Validity Gaps**:
   - **RQ7** treats $T_A, T_B$ as atomic deterministic transitions, overlooking **concurrent multi-state consultations** (CISA Art. 25, Visa Code Art. 22) and **tacit administrative decisions**.
   - **RQ8** clusters by *national procedural model* but ignores **border-modality clustering** (air/sea carrier-gated vs. land external vs. reintroduced internal controls vs. open microstate enclaves).
   - **RQ9** lacks an external validation standard when **all 41 rows** of `JURISDICTION_REGISTER.csv` remain `EU_STATUS_VERIFIED_NATIONAL_PENDING` or `PENDING_LEGAL_AUDIT`; precision/recall against unverified national assumptions measures internal model consistency, not real-world legal precision.

---

## 2. Omitted / Under-Scoped EU Instruments & CJEU Doctrines

| Regime / Doctrine | Exact Instrument / Case Citation | Why Omission Distorts the Model |
|---|---|---|
| **Carrier Liability & Pre-Border Gatekeeping** | **Council Directive 2001/51/EC** (`32001L0051`, supplementing CISA Art. 26); **Directive 2004/82/EC** (`32004L0082`, API); **Directive (EU) 2016/681** (`32016L0681`, PNR) | Shifts entry screening to private carriers outside Schengen; creates *de facto* refusals of boarding without EES refusal records or Charter Art. 47 remedies. |
| **Internal Carrier Checks Prohibition** | *Touring Tours und Travel* (**Joined Cases C-412/17 & C-474/17**) | Prohibits systematic national requirements on coach carriers to check passports/permits at internal borders (equivalent to prohibited border checks under SBC Arts. 22–23). |
| **Fundamental Rights & Data Protection** | **EU Charter Arts. 7, 8, 18, 19, 47**; **GDPR Regulation (EU) 2016/679** (`32016R0679`); **LED Directive (EU) 2016/680** (`32016L0680`) | Primary-law constraints on automated border profiling, data retention, rectification of CIR/MID links, non-refoulement, and judicial review. |
| **Right to Effective Remedy in Visa / PNR** | *R.N.N.S. and K.A.* (**Joined Cases C-225/19 & C-226/19**); *Ligue des droits humains* (**C-817/19**) | *R.N.N.S.* requires disclosing the objecting MS and ground in Visa Code Art. 22 consultations (Charter Art. 47). *Ligue* restricts bulk intra-EU PNR processing and opaque algorithmic rules. |
| **Temporary Protection Regime** | **Council Directive 2001/55/EC** (`32001L0055`) + Council Implementing Decision (EU) 2022/382 | Creates a parallel protection/mobility regime interacting ambiguously with EES Art. 2(3) exemptions and 90/180 clocks across Member States. |
| **2024 Asylum & Border Pact** | **Screening Regulation (EU) 2024/1356** (`32024R1356`); **Eurodac Regulation (EU) 2024/1358** (`32024R1358`); **ECRIS-TCN Regulation (EU) 2019/816** (`32019R0816`) | Reg 2024/1356 creates a pre-entry *"non-entry fiction"* while Reg 2024/1358 mandates biometric Eurodac capture—colliding directly with EES entry/refusal and Return Directive triggers. |
| **2024 SBC Internal Controls & Art. 23a Transfers** | **Regulation (EU) 2024/1717** (`32024R1717`); *NW v Landespolizeidirektion Steiermark* (**Joined Cases C-368/20 & C-369/20**) | Codifies internal border reintroduction caps (*NW*) and introduces **SBC Art. 23a** rapid internal-border transfers, bypassing full Return Directive 2008/115/EC procedures. |
| **Asylum Appeal / Return / Entry-Ban Clocks** | *Gnandi* (**C-181/16**); *Ouhrami* (**C-225/16**) | *Gnandi* bars return enforcement during pending asylum appeals; *Ouhrami* starts entry-ban clocks only upon actual departure—creating deadlocks when exit is unrecorded. |
| **Free Movement & Visa Thresholds** | *Ryanair* (**C-754/18**); *E.P.* (**C-380/18**); *Soysal and Savatli* (**C-228/06**) | *Ryanair*: Dir 2004/38 permanent residence cards (even from IE/CY) exempt TCN family members from visas. *E.P.*: distinguishes SBC Art. 6(1)(e) public-policy threat from Dir 2004/38. *Soysal*: EU–Turkey Art. 41(1) standstill exempts qualifying Turkish service providers from new visa rules. |
| **Local Border Traffic** | **Regulation (EC) No 1931/2006** (`32006R1931`) | Exempts LBT permit holders from EES (Reg 2017/2226 Art. 2(3)(e)) and 90/180 limits within border zones, creating acute boundary-crossing traps (e.g., `ES-CM`). |

---

## 3. Audit of `JURISDICTION_REGISTER.csv` (Omissions & Misclassifications)

1. **Missing `UK` and `UK-GI` (Gibraltar) Interfaces — Critical Omission**:
   - `JURISDICTION_REGISTER.csv` contains **no row for the UK or Gibraltar**. Yet: (a) UK Withdrawal Agreement Art. 10/13–18 beneficiaries hold residence documents triggering EES Art. 2(3) exemptions; (b) UK–FR/BE/NL juxtaposed controls (e.g., Le Touquet / Channel Tunnel) place Schengen exit/entry checks physically inside UK territory; (c) the **Ireland–Northern Ireland** land border connects `IE` to a third country via the Common Travel Area (Protocol 20); and (d) **Gibraltar (`UK-GI`)** shares a land border with `ES` subject to post-Brexit Schengen/EES interface rules.
2. **Row 31 (`CY` — Cyprus) — Decision 565/2014/EU vs. EES Asymmetry**:
   - Lists `NOT_YET_IN_FULL_SCHENGEN_EES_SCOPE` and notes unilateral Schengen visa acceptance under **Decision No 565/2014/EU**. Since BG, HR, and RO entered full Schengen (`2023_01_01` / `2025_01_01`), CY is the sole EU state still relying on Decision 565/2014/EU without EES. Crucially, the register misses the **single-entry Schengen visa & clock-split trap**: flying Schengen → CY triggers an **EES exit** and stops the 90/180 clock, *exhausting* a single-entry Schengen visa even though CY accepted that visa under Decision 565/2014/EU. Also `G(SIS_since_2023_07)` omits that CY SIS participation does not yet carry Schengen Art. 24 external-border exclusion across internal borders.
3. **Row 38 (`ES-CM` — Ceuta and Melilla) — Misclassified Schengen Status**:
   - Classifies `ES-CM` as `PART_OF_SCHENGEN_WITH_EXIT_DOCUMENT_CHECKS_TO_MAINLAND_ES`, obscuring Spain's **Accession Protocol Declaration on Ceuta and Melilla** and **LBT Regulation (EC) No 1931/2006** (plus EES Art. 67 / Art. 2(3)(e)). Travelers entering Ceuta/Melilla visa-free under the Morocco LBT regime cannot lawfully enter mainland Schengen—the sea/air exit check enforces a *territorially bounded non-Schengen entry regime*, not a mere internal exit formality.
4. **Rows 33–36 (`AD`, `MC`, `SM`, `VA` — Microstates) — EES Missing-Exit Trap**:
   - Rightly distinguishes `MC` (SBC Art. 39 permits via France) from `AD`, `SM`, and `VA` (no SBC Art. 39 permits), yet marks `B,C,D,F,G,H,I` as inapplicable. Because `IT`/`FR`/`ES` conduct **no routine EES exit checks** into `SM`/`VA` (and limited checks into `AD`), a TCN lawfully residing in `SM` or `AD` on a local permit accumulates **false EES overstay days** upon re-entering `IT`/`FR`/`ES` to depart Schengen. Also omits pending **EU–Andorra / EU–San Marino Association Agreements**.
5. **Row 39 (`FR-OM`) & Missing Dutch Caribbean (`NL-BQ` / `NL-CW-AW-SX`)**:
   - `FR-OM` conflates **EU Outermost Regions** (TFEU Art. 349/355(1): Guadeloupe, Martinique, Guyane, Réunion, Mayotte, Saint-Martin—where EU free movement, Return Directive, and asylum law apply despite Schengen exclusion) with **non-EU OCTs** (TFEU Part Four: French Polynesia, New Caledonia, Saint-Pierre-et-Miquelon, Saint-Barthélemy). Worse, it misses the **open land border on Saint-Martin (`FR-MF`) / Sint Maarten (`NL-SX`)** between an EU Outermost Region and a non-EU Dutch OCT, and fails to give Dutch Caribbean territories (`BES` vs. `AW/CW/SX`) a dedicated row parallel to `FR-OM` and `DK-GLFO`.
6. **Row 40 (`DK-GLFO`) & Unlisted Special Territorial Regimes**:
   - Lumps Greenland and the Faroe Islands together despite distinct territorial visa-endorsement and Nordic Passport Union rules. Completely omits **Mount Athos (`GR`)** (Accession Act Joint Declaration derogating from Schengen/free-movement access), **Büsingen (`DE` exclave in `CH` customs/border zone)**, **Campione d'Italia (`IT` exclave in `CH`)**, and **Llívia (`ES` exclave in `FR`)**.
7. **Row 41 (`THIRD-BILAT`) & Opaque Schema Governance**:
   - Captures *only* CISA Art. 20(2) stay extensions, omitting **EU–Turkey Art. 41(1) standstill** (*Soysal*), **LBT bilaterals** (Reg 1931/2006), and **EU Visa Facilitation / Readmission Agreements**.
   - Every single row (lines 2–42) is `EU_STATUS_VERIFIED_NATIONAL_PENDING` or `PENDING_LEGAL_AUDIT`, and `applicable_modules` uses undocumented codes `A`–`P` without any schema legend in `GOVERNANCE/`.

---

## 4. Top 5 High-Risk Cross-Regime Interactions

1. **EES Automated 90/180 Engine vs. CISA Art. 20(2) Bilaterals + Microstate / CY / Svalbard Exits**:
   A TCN uses a CISA Art. 20(2) bilateral extension (EES Art. 60(2)), spends weeks inside `AD`/`SM`/`VA` on a microstate permit without EES exit registration, or exits to `CY` (Decision 565/2014/EU) or `NO-SJ` (Svalbard). Automated EES calculations generate false overstay alerts or exhaust single-entry visas, trapping the traveler in incompatible entry/exit records.
2. **Dir 2004/38 Visa Exemption (*Ryanair* C-754/18) vs. Carrier Liability (Dir 2001/51/EC)**:
   A TCN family member of an EU citizen holding an `IE` or `CY` permanent residence card (or UK Withdrawal Agreement card) is legally exempt from Schengen visas and EES registration when exercising free movement, yet airlines facing Directive 2001/51/EC fines deny boarding because the card is absent from SBC Art. 39 / VIS / ETIAS—producing an unrecorded *de facto* entry refusal with zero Charter Art. 47 redress.
3. **Temporary Protection / *Gnandi* Appeal Shield vs. SIS Art. 24 Alert + SBC Art. 23a Transfer**:
   A person holds Temporary Protection (Dir 2001/55/EC) or a suspensive asylum appeal (*Gnandi*, C-181/16) in State A while carrying an un-executed SIS Art. 24 entry ban from State B whose *Ouhrami* (C-225/16) clock has not started. Encountered at a reintroduced internal border (Reg 2024/1717), State C faces conflicting duties between Art. 23a rapid transfer, Charter Art. 19 non-refoulement, and CISA Art. 25 SIS consultation.
4. **Screening Regulation (EU) 2024/1356 "Non-Entry Fiction" + Eurodac (2024/1358) vs. EES Entry/Refusal**:
   A person apprehended at an external border (or inland without an entry record) enters up to 7 days of pre-entry screening under a statutory *"non-entry fiction"* while biometrically enrolled in Eurodac (feeding CIR/MID). Simultaneously, EES requires either an entry or a refusal-of-entry record—creating a split-brain CIR/MID state (physically present, legally un-entered, Eurodac-registered, EES-absent).
5. **CIR/MID Identity Links (Regs 2019/817–818) vs. Dual Nationality + GDPR/LED (2016/679, 2016/680)**:
   A person acquires EU citizenship (exempt from EES/ETIAS under SBC Art. 2(5)) or renews a passport with transliteration shifts. CIR/MID links the new document to prior TCN EES/VIS/SIS records via yellow/red links; absent automated purging and Charter Art. 47 / GDPR Art. 16 rectification clocks, lawful EU citizens or dual-national visa-exempt travelers face systemic false alerts at automated e-gates.

---

## 5. Verifiable Audit Checklist (For Stage 2 & Main-Team Cross-Comparison)

- [ ] **Module Legend Traceability**: Does `GOVERNANCE/` or `LEGAL/` define every module code `A`–`P` in `JURISDICTION_REGISTER.csv`, and does every applicable module map to verified primary texts?
- [ ] **National Verification Closure**: Are all 41 rows upgraded beyond `EU_STATUS_VERIFIED_NATIONAL_PENDING` / `PENDING_LEGAL_AUDIT` before any RQ8 generalizability claim is made?
- [ ] **Missing Jurisdictions & Split Territories**: Are `UK` (Withdrawal Agreement + juxtaposed controls + CTA), `UK-GI` (Gibraltar), Dutch Caribbean (`BES` vs. `AW/CW/SX`), `GR` Mount Athos, and `FR-OM` OR-vs-OCT split explicitly modeled?
- [ ] **Carrier & Pre-Boarding Layer**: Are Directive 2001/51/EC, Directive 2004/82/EC (API), Directive (EU) 2016/681 (PNR), and *Touring Tours* (C-412/17 & C-474/17) encoded as pre-border transition gates?
- [ ] **2024 Pact & Eurodac Integration**: Does Engine D (`RQ4`) include Eurodac (Reg 2024/1358), ECRIS-TCN (Reg 2019/816), Screening (Reg 2024/1356) non-entry fiction, and SBC Art. 23a (Reg 2024/1717)?
- [ ] **Primary-Law & Data-Protection Overrides**: Are Charter Arts. 7/8/18/19/47, GDPR (2016/679), LED (2016/680), Protocol 19/21/22 opt-outs, and *Soysal* / *Ryanair* / *R.N.N.S.* / *Gnandi* / *Ligue des droits humains* formalized as hard legal constraints?
- [ ] **Enclave & CY Single-Entry Clock Traps**: Can the formal model reproduce (a) `IT`/`FR`/`ES` → `SM`/`VA`/`AD` unrecorded-exit EES overstay, (b) `ES-CM` LBT non-Schengen containment, and (c) Schengen → `CY` single-entry exhaustion under Decision 565/2014/EU?
- [ ] **Timestamp Completeness**: Does the formal state machine distinguish `t_application`, `t_pre_boarding_check`, and `t_cutover` in addition to the 6 timestamps in `RQ2`?
