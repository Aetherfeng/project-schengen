# Wave 3A Primary-Source EU Acquis Audit — Ring-1 Visa & IT Systems (`B`, `C`, `F`, `H`)

- **Agent**: `01 (EU Acquis Research)`
- **Date**: `2026-12-03`
- **Source Companion**: [`wave3a_visa_it_rule_cards.json`](file:///home/coder/workspace/shengen/LEGAL/EU/wave3a_visa_it_rule_cards.json)
- **Prior Waves**: [`wave1_core_rule_cards.md`](file:///home/coder/workspace/shengen/LEGAL/EU/wave1_core_rule_cards.md) | [`wave2_expanded_rule_cards.md`](file:///home/coder/workspace/shengen/LEGAL/EU/wave2_expanded_rule_cards.md) | [`wave1_cjeu_cases.md`](file:///home/coder/workspace/shengen/LEGAL/CASE_LAW/wave1_cjeu_cases.md)
- **Governance Note**: Every item carries explicit provenance (`AUTHORITATIVE_EURLEX_VERIFIED`, `CANDIDATE_HYPOTHESIS`, or `INTERPRETIVE_DISPUTE`), and every unextracted sub-clause or operational date is explicitly marked `PENDING_VERBATIM_EXTRACTION`.

---

## 1. Wave 3A Rule Card Index (11 Cards across Modules B, C, F, H)

| Rule ID | Module | CELEX | Pinpoint | Core Normative Function | Provenance |
|---|---|---|---|---|---|
| `EU-VC-01` | `B` | `32009R0810 / 32019R1155` | Arts. 24, 25 & 25a | Uniform C-visa cascade MEV (1/2/5 yr), Art. 25 LTV derogation & Art. 25a readmission linkage | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-VC-02` | `B` | `32009R0810 / 32019R1155 / 32023R2667` | Arts. 22, 30 & 32 | Non-conferral of entry right (Art. 30), exhaustive refusal/judicial review (*Koushkaki*/*El Hassani*/*R.N.N.S.*) & EU VAP digitalisation | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-VC-03` | `B` | `32009R0810 / 32019R1155` | Arts. 33 & 34 | Post-entry extension (free *force majeure*/humanitarian vs €30 personal) & annulment (*ex tunc*) vs revocation (*ex nunc*) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-VL-01` | `C` | `32018R1806` | Arts. 1, 3, 4, 6 & Annexes I–II | Annex I vs II visa routing & Art. 6 national exceptions (esp. Art. 6(3) gainful-activity visa derogation) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-VL-02` | `C` | `32018R1806` | Arts. 7 & 8 | Reciprocity mechanism & temporary visa-suspension mechanism (9-month + 18-month) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-VIS-01` | `F` | `32008R0767 / 32017R2226` | Arts. 9–14, 18 & 18a | Short-stay visa storage/decisions, border verification & EES–VIS interoperability (`Art. 18a`) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-VIS-02` | `F` | `32021R1134 / 32008R0767` | Chapter IIIb (`PENDING_VERBATIM_EXTRACTION`) | Upgraded VIS expansion to long-stay visas (D) & residence permits (cross-border revocation visibility & pre-issuance checks) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-VIS-03` | `F` | `32008R0767 / 32021R1134` | Arts. 23, 24, 25 & 34 | 5-year retention cap from expiry/revocation/decision, early erasure upon citizenship & access logging | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-ETIAS-01` | `H` | `32018R1240` | Art. 2(1)–(2) | Mandatory scope for Annex II TCNs & statutory exemptions (permits, D-visas, Dir 2004/38 Art. 10/20 cards, LBT) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-ETIAS-02` | `H` | `32018R1240` | Arts. 20, 33 & 34 | Automated cross-checks (EES/VIS/SIS/Eurodac/ECRIS-TCN/Interpol/Europol), Art. 33 screening rules & Art. 34 watchlist | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-ETIAS-03` | `H` | `32018R1240` | Arts. 36, 37, 40, 41 & 44 | 3-year passport-bound validity, non-conferral of entry right (`36(6)`), annulment/revocation (`40`/`41`) & LTV ETIAS (`44`) | `AUTHORITATIVE_EURLEX_VERIFIED` |

---

## 2. Cross-Regime Z3 Interaction Triggers (`B`, `C`, `F`, `H` ↔ `A`, `D`, `E`, `G`, `I`, `J`, `P`, `Q`, `R`)

1. **Gainful-Activity Uniformity Fracture (`EU-VL-01` `Art. 6(3)` vs. `EU-ETIAS-01` + `EU-SBC-01`)**:
   - **Z3 Trigger**: Under `Reg (EU) 2018/1806 Art. 6(3)`, an individual Member State (`MS-B`) may require a national/short-stay visa from an Annex II national carrying out paid/gainful activity, even though the traveler is visa-exempt under `Art. 4` (requiring only ETIAS under `EU-ETIAS-01`) when crossing an external border at `MS-A`.
   - **Formal Asymmetry**: In Z3, short-stay visa exemption cannot be modeled as a Schengen-wide function of `nationality` alone (`Annex I` vs `Annex II`); it must be indexed by `(nationality, intended_ms, gainful_activity_flag, bilateral_override)` alongside `EU-TUR-01` (*Soysal*) and `Art. 8` temporary suspension windows (`EU-VL-02`).

2. **Annulment *ex tunc* vs. Revocation *ex nunc* & Cascade/EES Retroactivity (`EU-VC-01`, `EU-VC-03`, `EU-ETIAS-03` vs. `EU-EES-02`, `EU-RET-01`)**:
   - **Z3 Trigger**: Both `Visa Code Art. 34(1)` and `ETIAS Art. 40` annul *ex tunc* when issuing conditions were absent at `t_issue`, whereas `Visa Code Art. 34(2)` and `ETIAS Art. 41` revoke *ex nunc* when conditions cease later.
   - **Formal Asymmetry**: *Ex tunc* annulment destroys lawful-use history required for `Art. 24(2)` 1/2/5-year cascade MEVs and raises an unresolved EES/Return conflict over whether prior days spent inside Schengen under an subsequently annulled visa convert retroactively into `irregular_stay` days for `Dir 2008/115/EC` entry-ban or `EES Art. 12(3)` flagging. Meanwhile, *ex nunc* `ETIAS Art. 41` revocation triggered by a new SIS alert or passport-change MID link invalidates carrier boarding clearance mid-journey.

3. **Pre- vs. Post-Upgraded VIS Operational Temporal Split (`EU-VIS-02` vs. `EU-SBC-02`, `EU-CISA-02`, `EU-CAR-02`)**:
   - **Z3 Trigger**: Before `Reg (EU) 2021/1134` Chapter IIIb enters operation, VIS (`EU-VIS-01`) holds only short-stay C-visas, leaving border guards in `MS-B` unable to query whether a presented `MS-A` national D-visa or residence permit was revoked domestically (unless separately flagged via SIS Art. 38 document alert). Post-go-live, Chapter IIIb creates cross-border visibility of issued/refused/revoked D-visas and residence permits plus automated multi-DB pre-issuance vetting.
   - **Formal Asymmetry**: Z3 models must parameterise `upgraded_vis_operational ∈ {False, True}` and distinguish `Reg 1030/2002` cards registered in VIS from un-registered domestic renewal receipts (`SBC Art. 39` gap) and `Art. 25` 5-year vs citizen-acquisition early erasure (`EU-VIS-03`).

4. **Possession ≠ Entry Right vs. Pre-Boarding Carrier Liability (`EU-VC-02` `Art. 30` & `EU-ETIAS-03` `Art. 36(6)` vs. `EU-CAR-02` & `EU-SBC-03`)**:
   - **Z3 Trigger**: Both `Visa Code Art. 30` and `ETIAS Art. 36(6)` decouple travel-authorisation possession from external-border admission (`SBC Art. 6(1)`). Conversely, `ETIAS Art. 36` binds ETIAS strictly to a single travel-document number, and `Visa Code Art. 25` / `ETIAS Art. 44` create LTV territorial bounds.
   - **Formal Asymmetry**: If an Annex II TCN renews a passport (triggering `ETIAS Art. 36` invalidation or `MID` yellow link `EU-IO-01`), or holds a `Dir 2004/38` card / `EU-WA-01` digital status exempt under `ETIAS Art. 2(2)` (`EU-ETIAS-01`), or transits a non-consenting hub while holding an `Art. 25` / `Art. 44` LTV authorisation, private carrier gateways (`EU-CAR-02`, `DSP-001`) may block boarding before border guards or `Charter Art. 47` remedies (*El Hassani* `C-403/16`, *R.N.N.S.* `C-225/19`) can be reached.

5. **Algorithmic Screening & Multi-DB Hits (`EU-ETIAS-02` `Arts. 20, 33, 34` vs. `EU-IO-01`, `EU-CHR-01`, `EU-GDP-01`)**:
   - **Z3 Trigger**: Every ETIAS application runs automated cross-checks (`Art. 20`) across EES, VIS, SIS, Eurodac, ECRIS-TCN, Europol, Interpol SLTD/TDAWN, `Art. 33` screening rules, and `Art. 34` watchlist. Any hit routes to manual ENU review (96h–30d).
   - **Formal Asymmetry**: Although `Art. 33` bans sole sex/age or discriminatory risk indicators and `Art. 20` requires human review before `Art. 37` refusal, stale `SIS Art. 40(1)(a)` suspended alerts, `MID` yellow links, or opaque `Art. 34` watchlist/ENU objections create `DSP-004`/`DSP-008` adjudication bottlenecks without transparent judicial verification.
