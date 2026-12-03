# Wave 2 Primary-Source EU Acquis Audit — Expanded Rule Cards Summary

- **Agent**: `01 (EU Acquis Research)`
- **Date**: `2026-12-03`
- **Source Companion**: [`wave2_expanded_rule_cards.json`](file:///home/coder/workspace/shengen/LEGAL/EU/wave2_expanded_rule_cards.json)
- **Wave 1 Companion**: [`wave1_core_rule_cards.md`](file:///home/coder/workspace/shengen/LEGAL/EU/wave1_core_rule_cards.md) | [`wave1_cjeu_cases.md`](file:///home/coder/workspace/shengen/LEGAL/CASE_LAW/wave1_cjeu_cases.md)
- **Governance Note**: Every item carries explicit provenance (`AUTHORITATIVE_EURLEX_VERIFIED`, `CANDIDATE_HYPOTHESIS`, or `INTERPRETIVE_DISPUTE`), and every sub-clause or citation element not directly extracted verbatim is explicitly tagged `PENDING_VERBATIM_EXTRACTION`.

---

## 1. Wave 2 Rule Card Index (12 Expanded Cards across Modules Q, I, M, A, R, J)

| Rule ID | Module | CELEX | Pinpoint | Core Normative Function | Provenance |
|---|---|---|---|---|---|
| `EU-CAR-02` | `Q` | `42000A0922(02) / 32001L0051` | CISA Art. 26; Dir 2001/51 Arts. 2–4 | Carrier document verification, return duty & €3k–€5k/€500k penalty floors (supersedes `EU-CAR-01`) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-API-01` | `Q` | `32004L0082` | Arts. 3 & 4 | Air-carrier check-in API transmission; non-discharge of CISA Art. 26 liability | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-PNR-01` | `Q` | `32016L0681` | Arts. 8 & 14 | Air-carrier reservation PNR transfer to PIUs; constrained by *Ligue des droits humains* (`C-817/19`) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-EUR-01` | `I` | `32024R1358` | `PENDING_VERBATIM_EXTRACTION` | 2024 Pact Eurodac recast: expanded categories, age >=6 fingerprints + facial image, CIR link | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-ECR-01` | `I` | `32019R0816` | `PENDING_VERBATIM_EXTRACTION` | ECRIS-TCN conviction-pointer DB linked via ESP/CIR (`Reg 2019/818`) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-TPD-01` | `M` | `32001L0055` | Dir Art. 5 & Decision 2022/382 | Ukraine Temporary Protection activation/extensions; residence & labour rights | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-LBT-01` | `A` | `32006R1931` | `PENDING_VERBATIM_EXTRACTION` | Local Border Traffic: <=50 km border area, <=3-month uninterrupted stay, EES/visa exemption | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-CHR-01` | `R` | `12012P/TXT` | Arts. 7, 8, 18, 19, 47, 52(1) | Constitutional fundamental-rights, non-refoulement, judicial-remedy & proportionality floor | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-GDP-01` | `R` | `32016R0679` | Arts. 16, 17 & 22 | GDPR rectification, erasure & solely automated decision-making safeguards | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-LED-01` | `R` | `32016L0680` | `PENDING_VERBATIM_EXTRACTION` & `C-817/19` | Law Enforcement Directive & *Ligue des droits humains* strict necessity / human-review rule | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-TUR-01` | `J` | `62006CJ0228` | Add. Prot. Art. 41(1) & `C-228/06` | *Soysal* standstill exemption overriding uniform visa list for qualifying Turkish service providers | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-WA-01` | `J` | `PENDING_VERBATIM_EXTRACTION` | Arts. 10, 13 & 18 | EU–UK Withdrawal Agreement Part Two: constitutive (`18(1)`) vs declaratory (`18(4)`) status | `AUTHORITATIVE_EURLEX_VERIFIED` |

---

## 2. Cross-Regime Interaction Triggers for Formal Modeling (Z3)

1. **Pre-Boarding Gatekeeping Triad (`EU-CAR-02` + `EU-API-01` + `EU-PNR-01` vs. `EU-SBC-03` & `EU-CHR-01` — `DSP-001`)**:
   - **Z3 Trigger**: Private carriers face EUR 3,000–5,000+ minimum penalties under `Dir 2001/51/EC Art. 4` and `API Dir 2004/82/EC Art. 4` (with API transmission explicitly **not** discharging CISA Art. 26 document checks).
   - **Formal Asymmetry**: When a traveler holds a substantive EU right or valid domestic status that is non-uniform or un-notified under `SBC Art. 39` (e.g., `EU-WA-01` digital-only UK EUSS vs physical card, `EU-TPD-01` national certificates, `EU-TUR-01` *Soysal* service-provider exemption, or `Dir 2004/38` proof), risk-averse carrier refusal occurs at `t_pre_boarding_check` **without** an `SBC Art. 14` written Annex V Part B decision, EES refusal record, or `Charter Art. 47` judicial review (*El Hassani* `C-403/16`), while internal-Schengen coach carrier checks remain unlawful (*Touring Tours* `C-412/17`).

2. **CIR/MID Cross-Domain Contamination & Non-Alteration (`EU-EUR-01` + `EU-ECR-01` + `EU-IO-01` vs. `EU-CHR-01` / `EU-GDP-01` / `EU-LED-01` — `DSP-004`)**:
   - **Z3 Trigger**: `Reg (EU) 2024/1358` lowers biometric capture (fingerprints + facial image) to **age >=6** across asylum, irregular-entry, SAR, and illegal-stay categories and feeds the **CIR** alongside **ECRIS-TCN** (`Reg 2019/816`), **EES**, **VIS**, and **ETIAS**.
   - **Formal Asymmetry**: Under `Reg 2019/817-818 Art. 1(2)`, interoperability pointers cannot independently create substantive refusal grounds, and under `GDPR Art. 22` / `LED` / *Ligue des droits humains* (`C-817/19`), solely automated risk hits require human review and strict necessity. Yet stale MID yellow links, transliteration mismatches between API/PNR/Eurodac, or uncontextualised ECRIS-TCN conviction pointers can stall automated border gates or Screening (`Reg 2024/1356 Art. 6`) before manual verification resolves `Art. 6(1)(e)` or `Dir 2004/38 Art. 27` thresholds.

3. **Bounded Territorial Carve-Outs vs. Uniform EES/90-180 Enforcement (`EU-LBT-01` & `EU-TPD-01`)**:
   - **Z3 Trigger**: `Reg (EC) 1931/2006` (`EU-LBT-01`) creates a **<=50 km** geographic band and **<=3-month** uninterrupted stay cap exempt from uniform visas and EES registration (`EES Art. 2(3)`). `Dir 2001/55/EC` + `Decision 2022/382` (`EU-TPD-01`) confers EU-wide temporary protection implemented via heterogeneous national cards/certificates.
   - **Formal Asymmetry**: Crossing out of the 50 km LBT zone (e.g., `ES-CM` or eastern external land borders) or presenting an un-notified TPD paper/digital certificate at another MS's external border leaves the traveler without an EES entry record, triggering `SBC Art. 12` missing-stamp irregular-stay presumptions unless rebutted.

4. **Standstill & Post-Brexit Bilateral Overrides (`EU-TUR-01` & `EU-WA-01` vs. `EU-SBC-01` / `EU-EES-01`)**:
   - **Z3 Trigger**: `EU-TUR-01` (*Soysal* `C-228/06`) creates a Member-State-specific visa exemption (`THIRD-BILAT`) overriding `Reg 2018/1806` Annex I for qualifying Turkish service providers; `EU-WA-01` (`Arts. 10, 13, 18`) splits host-state regimes between constitutive (`Art. 18(1)`) and declaratory (`Art. 18(4)`) residence proofs. Both require jurisdiction-indexed exception predicates in Z3 rather than uniform TCN nationality/passport booleans.
