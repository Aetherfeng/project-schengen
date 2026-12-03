# Wave 1 Primary-Source EU Acquis Audit — Core Rule Cards Summary

- **Agent**: `01 (EU Acquis Research)`
- **Date**: `2026-12-03`
- **Source Companion**: [`wave1_core_rule_cards.json`](file:///home/coder/workspace/shengen/LEGAL/EU/wave1_core_rule_cards.json)
- **CJEU Companion**: [`wave1_cjeu_cases.md`](file:///home/coder/workspace/shengen/LEGAL/CASE_LAW/wave1_cjeu_cases.md)
- **Governance Note**: Every item carries explicit provenance (`AUTHORITATIVE_EURLEX_VERIFIED`, `CANDIDATE_HYPOTHESIS`, or `INTERPRETIVE_DISPUTE`) and marks unextracted sub-paragraph text as `PENDING_ARTICLE_TEXT_EXTRACTION`.

---

## 1. Rule Card Index (18 Core Cards)

| Rule ID | Module | CELEX | Pinpoint | Core Normative Function | Provenance |
|---|---|---|---|---|---|
| `EU-SBC-01` | A | `32016R0399` | Art. 6(1)-(2) | TCN short-stay entry conditions & 90/180 counting rule | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-SBC-02` | A | `32016R0399` | Art. 6(5)(a) | Mandatory transit to issuing MS for permit/D-visa holders | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-SBC-03` | A | `32016R0399` | Art. 12 & Art. 14 | Missing-stamp irregular-stay presumption & immediate written refusal | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-SBC-04` | A | `32016R0399 / 32024R1717` | Art. 23a & Art. 39 | Internal-border police transfer (2024/1717) & permit notification list | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-CISA-01` | D | `42000A0922(02)` | Art. 20(2)-(2d) & 21(1)-(2a) | Pre-Schengen bilateral waivers (amended by EES Art. 60) & Art. 21 circulation | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-CISA-02` | D | `42000A0922(02)` | Art. 25 | Bilateral consultation on residence permit vs SIS refusal alert | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-EES-01` | E | `32017R2226 / 32025R1534` | Art. 2(3)-(4) & Reg 2025/1534 | EES scope exemptions, EU-family calculator carve-out & progressive start | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-EES-02` | E | `32017R2226` | Arts. 11, 34, 35(5)-(7), 60(2) | Automated calculator, 3/5-yr retention & <=5 working-day advance erasure | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-SIS-01` | G | `32018R1860` | Arts. 3, 6 & 14 | Return alerts: entry without delay, exit confirmation & deletion | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-SIS-02` | G | `32018R1861` | Arts. 24 & 26 | Refusal-of-entry alerts, departure trigger & free-movement threshold | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-SIS-03` | G | `32018R1861` | Arts. 27-30, 39 & 40 | 10-day SIRENE consultation, 3-yr review & alert deletion grounds | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-FM-01` | J | `32004L0038` | Arts. 5(2), 5(4), 10 & 20 | TCN family visa exemption (Art. 10/20 cards) & border proof opportunity | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-FM-02` | J | `32004L0038` | Arts. 27 & 28 | Genuine, present, sufficiently serious threat standard | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-RET-01` | N | `32008L0115` | Arts. 5 & 6(2) | Non-refoulement/family safeguard & return-to-MS-2 rule for permit holders | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-RET-02` | N | `32008L0115` | Arts. 11 & 13 | Entry bans (<=5 yrs / serious threat) & effective suspensive review | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-IO-01` | I | `32019R0817` | Art. 1(2) & Arts. 25-34 | Interop non-alteration rule & MID yellow/green/red/white link workflow | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-CAR-01` | A / P | `32001L0051` | Arts. 2-4 | Private carrier document checks, return duty & sanctions | `CANDIDATE_HYPOTHESIS` |
| `EU-SCR-01` | M | `32024R1356` | Art. 6 | Mandatory external-border screening & legal fiction of non-entry | `AUTHORITATIVE_EURLEX_VERIFIED` |

---

## 2. Key Cross-Article Friction Points (Directly Observed in Primary Texts)

1. **EES Art. 35(6) Statutory 5-Working-Day Erasure Window vs. Art. 12(3) Overstay Flag (`PROBE_1`)**:
   - Under `Reg (EU) 2017/2226 Art. 35(6)`, when a short-stay TCN acquires MS citizenship or an Art. 2(3) residence permit/card/D-visa, the issuing MS must erase the EES individual file and Art. 12(3) overstay entry *"without delay, and in any event not later than five working days"* from acquisition.
   - Because up to 5 working days of latency is statutorily lawful, an automated Day-91 overstayer flag can arise purely from lawful statutory timing when a permit takes effect on Day 89/90. Under `Art. 35(5)`, acquiring a legal right to stay entitles the TCN to erasure and an effective judicial remedy, while `SBC Art. 14(2)` makes border refusals immediately effective with non-suspensive appeal (`Art. 14(3)`).

2. **SIS Reg 2018/1861 Art. 40(1)(a) vs. Art. 40(2) Deletion Asymmetry on Judicial Suspension (`PROBE_2`)**:
   - `Reg (EU) 2018/1861 Art. 40(2)` expressly mandates deleting restrictive-measure alerts when terminated, **"suspended"** or annulled. By contrast, `Art. 40(1)(a)` mandates deleting Art. 24 refusal alerts only when the underlying national decision is **"withdrawn or annulled"** (and `Reg 2018/1860 Art. 14(1)` uses the same *"withdrawn or annulled"* phrasing for return alerts).
   - Consequently, when a national court grants interim suspension of a return decision/entry ban under `Dir 2008/115 Art. 13(2)`, a central SIS Art. 24 alert may remain visible during interim proceedings or sync lag. At an external border of MS-C, a holder of a valid MS-A residence permit must invoke `SBC Art. 6(5)(a)` mandatory transit (unless on MS-C's national alert list) and `Reg 2018/1861 Arts. 27/30` SIRENE consultation (10-calendar-day reply window).

3. **ETIAS Passport Binding + MID Yellow Link on Lawful Transliteration Change (`PROBE_3` & `DSP-001`)**:
   - Under `Reg (EU) 2019/817 Art. 30(1)`, a biometric match combined with altered identity data (e.g., lawful passport renewal with name transliteration change) triggers a **yellow link** requiring manual verification under `Art. 29`. Although `Art. 1(2)` states interoperability does not alter substantive entry grounds, an unverified yellow link plus passport-bound ETIAS invalidation can stall automated gates or trigger risk-averse carrier boarding refusals (`Dir 2001/51/EC`) outside `SBC Art. 14` safeguards.

4. **EES Art. 2(3) vs. Art. 2(4) Split for EU Citizens' TCN Family Members**:
   - Holders of `Dir 2004/38` Art. 10/20 residence cards are fully exempt from EES (`Art. 2(3)`). TCN family members *without* a card are registered in EES, but `Art. 2(4)` exempts them from the 90/180 calculator and overstayer alert generation—highlighting the distinction between declaratory free-movement rights (`Art. 5(4)`, `Ryanair C-754/18`) and database automation.

5. **CISA Art. 20(2)-(2d) Bilateral Extensions & Exit-Border Constraint**:
   - Amended by `EES Reg Art. 60(2)`, pre-Schengen bilateral stay extensions are valid **only** on the extending Member State's territory (`Art. 20(2c)`) and require external exit from that same Member State, alongside mandatory manual entry into EES (`Art. 20(2b)`). Departing through another Schengen MS or delayed `Art. 20(2b)` logging creates automated overstay anomalies.

6. **Pre-Entry Non-Entry Fiction (`Reg 2024/1356 Art. 6`) & Pre-Boarding Carrier Gate (`Dir 2001/51/EC`)**:
   - Both ends of the border process create legal/spatial decoupling: carriers execute pre-boarding document checks without `SBC Art. 14` forms (`DSP-001`), while Screening `Art. 6` maintains legal non-entry for up to 7 days inside physical territory pending database screening.
