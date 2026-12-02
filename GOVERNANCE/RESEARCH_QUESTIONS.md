# Research Questions (`GOVERNANCE/RESEARCH_QUESTIONS.md`)

> **Status**: Frozen Baseline v2.0 (`2026-12-02`) — Expansions permitted via `DECISION_LOG.md`; removals require PI-approved `SCOPE_CHANGE_REQUEST.md`.

---

## Overarching Research Question (RQ0)
**RQ0**: When a natural person interacts sequentially with multiple valid rules across the EU Schengen acquis, cross-regime EU migration/asylum/free-movement law, domestic laws of relevant jurisdictions, bilateral agreements, and interoperable EU information systems (`EES`, `VIS`, `SIS`, `ETIAS`, `CIR/MID`, `Eurodac`), what **unexpected legal states** can emerge **even when every institutional actor strictly complies with its applicable law**?

---

## Six Primary Inquiry Axes (Mapped to Search Engines A–F)

### RQ1 — Legal State Conflicts (Engine A)
Can two or more valid, applicable rules simultaneously assign mutually incompatible legal outcomes to the same person, on the same legal question, at the same instant $t$, after properly accounting for normative hierarchy (`EU primary > EU regulation > national law`), territorial competence, and statutory *lex specialis* exceptions?

### RQ2 — Temporal Paradoxes (Engine B)
What systemic legal anomalies arise from divergences among the **six distinct legal timestamps**—legal effect time (`t_legal_effect`), administrative decision time (`t_decision`), service/notification time (`t_service`), database entry time (`t_db_entry`), cross-border visibility time (`t_db_visible`), and physical execution time (`t_execution`)—or from combining separately lawful statutory deadlines (e.g., 90/180 rolling windows, *ex tunc* annulment vs *ex nunc* revocation, appeal suspensive windows, *Ouhrami* entry-ban start clocks, retention/erasure periods)?

### RQ3 — Cross-Border Administrative Conflicts (Engine C)
When two or more jurisdictions independently execute lawful national or EU-delegated administrative acts (e.g., State A issues/renews/revokes a residence permit; State B conducts external/internal border control; State C issues or withdraws a SIS alert or return decision), under what action sequences does the transnational system enter a state that no single authority can lawfully resolve without violating another rule?

### RQ4 — Multi-Database Inconsistencies with Legal Consequence (Engine D)
Across `EES`, `VIS` (including upgraded `Reg 2021/1134`), `SIS` (`2018/1860`, `2018/1861`, `2018/1862`), `ETIAS`, and `CIR/MID` (`2019/817`, `2019/818`), what lawful operational sequences produce cross-database divergences—such as un-erased EES records after Art. 35(6) exempt status acquisition, stale SIS alerts after judicial suspension, orphaned MID yellow/red links after legitimate biographical/passport changes—that trigger **concrete legal duty breaches or adverse legal consequences**?

### RQ5 — Unexpected Rights Loss (Engine E)
Under what lawful sequences can an individual who has validly acquired a substantive legal entitlement (entry right, lawful stay, CISA Art. 21 circulation, Dir 2004/38 derived free-movement right, EU LTR status, Dir 2003/86 family right, Dir 2024/1233 unemployment grace, non-refoulement shield) unexpectedly lose that entitlement through the operation of another legal regime without an explicit statutory termination ground?

### RQ6 — Legal Circumvention & Structural Loopholes (Engine F)
What repeatable lawful action sequences—via cross-jurisdiction procedural asymmetries, travel document changes, dual nationality switching, or database update latency—enable outcomes that contradict an explicit statutory cap or restriction, and how are these formally distinguished from **intentional legislative carve-outs** (e.g., CISA Art. 20(2) bilateral agreements, Dir 2016/801 >90-day mobility)?

---

## Methodological & Formal Verification Sub-Questions

- **RQ7 (Commutativity / Lean P5)**: For pairs of administrative or database operations assumed legally independent, where does $T_A(T_B(S)) \neq T_B(T_A(S))$ occur, and does each non-commutativity witness reveal an explicit statutory ordering, a hidden cross-regime dependency, or a modeling omission?
- **RQ8 (Jurisdictional Generalizability)**: To what extent are discovered anomalies local artifacts of a single domestic procedural model (e.g., non-suspensive appeal or non-SBC-Art. 39 renewal receipts) versus structural properties recurring across distinct jurisdictional clusters?
- **RQ9 (True Discovery vs. False Positives under Blinding)**: Under strict two-stage Red Team review (`05A` blind scope review + `05B` adversarial code review) and custodian-held blind holdout testing, what is the system's empirically verified precision, recall, and false-positive taxonomy?
