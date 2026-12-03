# Research Questions (`GOVERNANCE/RESEARCH_QUESTIONS.md`)

> **Status**: Expanded Baseline v2.1 (`2026-12-03`, incorporating `05A` Blind Review findings `DSP-001`–`DSP-008` under `DEC-012`)  
> **Rule**: Expansions permitted via `DECISION_LOG.md`; removals require PI-approved `SCOPE_CHANGE_REQUEST.md`.

---

## Overarching Research Question (RQ0)
**RQ0**: When a natural person interacts sequentially with multiple valid rules across the EU Schengen acquis, cross-regime EU migration/asylum/free-movement/data-protection law, domestic laws of relevant jurisdictions, EU international & bilateral agreements, interoperable EU information systems (`EES`, `VIS`, `SIS`, `ETIAS`, `CIR/MID`, `Eurodac`, `ECRIS-TCN`, `API/PNR`), and **private gatekeepers acting under statutory compliance duties** (carriers under `Dir 2001/51/EC` / `CISA Art. 26`, employers/sponsors), what **unexpected legal states** can emerge—including both (Track 1A) when every institutional & private actor strictly complies with its own applicable domestic/EU rule, and (Track 1B) when domestic statutory compliance collides with un-transposed EU directives, Charter rights, or CJEU rulings?

---

## Six Primary Inquiry Axes (Mapped to Search Engines A–F)

### RQ1 — Legal State Conflicts (Engine A)
Can two or more valid, applicable rules simultaneously assign mutually incompatible legal outcomes to the same person on the same legal question—including synchronic clashes at instant $t$, **retroactive (*ex tunc*) re-writing** (annulment), **delayed clock starts** (*Ouhrami* C-225/16), and **spatially asymmetric validity**—after properly applying the full EU multi-level normative hierarchy:
> `EU Treaties + Charter of Fundamental Rights (Arts. 7, 8, 18, 19, 47) + Treaty Protocols 19/21/22` $>$ `EU International Agreements (EU–CH AFMP, EU–UK WA, EU–Turkey Art. 41(1) standstill)` $>$ `EU Regulations & Direct-Effect Directives` $>$ `National Statutes (incl. CISA Art. 20(2) / LBT bilaterals where preserved)` $>$ `Administrative Practice`?

### RQ2 — Temporal Paradoxes (Engine B)
What systemic legal anomalies arise from divergences among the **nine distinct legal timestamps**—application submission time (`t_application`), pre-boarding carrier check time (`t_pre_boarding_check`), legal effect time (`t_legal_effect`), administrative decision time (`t_decision`), service/notification time (`t_service`), database entry time (`t_db_entry`), cross-border visibility time (`t_db_visible`), physical execution time (`t_execution`), and system transition cutover time (`t_cutover`, e.g. EES progressive rollout)—or from combining distinct statutory clock semantics (rolling 90/180 backward windows, fixed expiries, automatic vs discretionary suspensive effect, *Ouhrami* departure-triggered entry bans, age-out cutoffs, and retention/erasure clocks)?

### RQ3 — Cross-Border & Multi-Actor Administrative Conflicts (Engine C)
When two or more jurisdictions, **EU-level algorithmic/central bodies** (`eu-LISA` CIR/MID automated flagging, `ETIAS Central Unit`, `Frontex`), or **private carriers** (enforcing `Dir 2001/51/EC` without Charter Art. 47 remedies) independently execute lawful acts, under what sequences does the system enter a state that no single authority can resolve without violating another rule—distinguishing areas with explicit EU conflict-resolution rules (e.g., `CISA Art. 25` / `Reg 2018/1861 Arts. 27–30` SIRENE consultation) from areas lacking any resolution protocol (non-Schengen EU MS permits, microstates, carrier boarding denials)?

### RQ4 — Multi-Database Inconsistencies & Data-Protection Unlawfulness (Engine D)
Across **`EES`**, **`VIS`** (incl. `Reg 2021/1134`), **`SIS`** (`2018/1860`, `2018/1861`, `2018/1862`), **`ETIAS`**, **`CIR/MID`** (`2019/817`, `2019/818`), **`Eurodac`** (`Reg 2024/1358`), **`ECRIS-TCN`** (`Reg 2019/816`), and **`API/PNR`** (`Dir 2004/82/EC`, `Dir 2016/681`), what lawful operational sequences produce either:
1. **Cross-database desynchronization with concrete legal consequence** (e.g., un-erased EES records after Art. 35(6) exempt status acquisition, stale SIS alerts after judicial suspension under Art. 40(1)(a) vs 40(2), Screening `Reg 2024/1356` non-entry fiction + Eurodac vs EES split-brain, orphaned MID links), OR
2. **Substantive data-protection / fundamental-rights unlawfulness even when databases are operationally consistent** (breaching **GDPR `Reg 2016/679`**, **LED `Dir 2016/680`**, or **Charter Arts. 7 & 8**, cf. *Ligue des droits humains* C-817/19)?

### RQ5 — Unexpected Rights Loss (Engine E)
Under what lawful sequences can an individual who has validly acquired a substantive legal entitlement—including entry/stay, `CISA Art. 21` circulation, `Dir 2004/38` derived free-movement rights (incl. *Ryanair* C-754/18 IE/CY cards), **EU–UK Withdrawal Agreement** (`Arts. 10, 13–18`) residence rights, **Temporary Protection** (`Dir 2001/55/EC`), **Local Border Traffic** (`Reg 1931/2006`), **EU LTR** (`Dir 2003/109`), **EU Blue Card** (`Dir 2021/1883`) & **ICT** (`Dir 2014/66`) mobility, **Family Reunification** (`Dir 2003/86`), **Single Permit** (`Dir 2024/1233`) unemployment grace, **EU–Turkey Art. 41(1) standstill** (*Soysal* C-228/06), or **Charter Art. 19 non-refoulement**—unexpectedly lose or be blocked from exercising that right without an explicit statutory termination ground?

### RQ6 — Legal Circumvention & Structural Loopholes vs. Intended Carve-Outs (Engine F)
What repeatable lawful action sequences—via cross-jurisdiction procedural asymmetries, travel-document changes, or database update latency—enable outcomes contradicting an explicit statutory cap or restriction, while **strictly excluding treaty-guaranteed rights and intentional legislative carve-outs** (such as dual EU/TCN citizens exempted under `SBC Art. 2(5)` & `EES Art. 2(1)–(2)`, `CISA Art. 20(2)` bilateral agreements, `Dir 2016/801` >90-day mobility, and `Reg 1931/2006` LBT zones, all tagged `LAWFUL_INTENDED_EXCEPTION`)?

---

## Methodological & Formal Verification Sub-Questions

- **RQ7 (Commutativity, Concurrency & Tacit Decisions / Lean P5)**: For pairs of administrative or database operations assumed legally independent—extending beyond atomic sequential steps to **concurrent multi-state consultations** (`CISA Art. 25`, `Visa Code Art. 22`) and **tacit administrative decisions**—where does $T_A(T_B(S)) \neq T_B(T_A(S))$ occur, and what statutory priority or hidden dependency does it expose?
- **RQ8 (Jurisdictional & Border-Modality Generalizability)**: To what extent do discovered anomalies generalize across both (a) **domestic procedural models** (suspensive vs non-suspensive appeals, Art. 39 vs domestic-only renewal receipts) AND (b) **border modalities** (air/sea carrier-gated external borders, juxtaposed UK–FR/BE/NL controls, land external borders, reintroduced internal controls / Art. 23a transfers, and open microstate enclaves)?
- **RQ9 (True Discovery vs. False Positives under Blinding)**: Under strict two-stage Red Team review (`05A` blind scope review + `05B` adversarial code review) and custodian-held blind holdout testing grounded in primary-verified domestic statutes, what is the system's empirically verified precision, recall, and false-positive taxonomy?
