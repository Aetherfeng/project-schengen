# Wave 3B Primary-Source EU Acquis Audit — Migration & Residence Directives (Modules K, L, O)

- **Agent**: `01 (EU Acquis Research)`
- **Date**: `2026-12-03`
- **Source Companion**: [`wave3b_migration_rule_cards.json`](file:///home/coder/workspace/shengen/LEGAL/EU/wave3b_migration_rule_cards.json)
- **Prior Waves**: [`wave1_core_rule_cards.md`](file:///home/coder/workspace/shengen/LEGAL/EU/wave1_core_rule_cards.md) | [`wave2_expanded_rule_cards.md`](file:///home/coder/workspace/shengen/LEGAL/EU/wave2_expanded_rule_cards.md) | [`wave1_cjeu_cases.md`](file:///home/coder/workspace/shengen/LEGAL/CASE_LAW/wave1_cjeu_cases.md)
- **Governance Note**: Every item carries explicit provenance (`AUTHORITATIVE_EURLEX_VERIFIED`, `CANDIDATE_HYPOTHESIS`, or `INTERPRETIVE_DISPUTE`), and every sub-clause or citation element not verbatim-extracted in this session is explicitly tagged `PENDING_VERBATIM_EXTRACTION`.

---

## 1. Wave 3B Rule Card Index (11 Cards across Modules K, L, O)

| Rule ID | Module | CELEX | Pinpoint | Core Normative Function | Provenance |
|---|---|---|---|---|---|
| `EU-LTR-01` | `K` | `32003L0109 / 32011L0051` | Arts. 3, 4 & 5 | 5-year continuous residence LTR acquisition, resources/insurance/integration, intl. protection extension (`2011/51/EU`), DK/IE opt-outs | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-LTR-02` | `K` | `32003L0109 / 62020CJ0432` | Art. 9(1)(c), Art. 9(4) & `C-432/20` | 12-month EU absence loss (interrupted by brief return under *Landeshauptmann von Wien* `C-432/20`), 6-year MS-1 absence, automatic MS-1 loss upon MS-2 LTR grant | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-LTR-03` | `K` | `32003L0109` | Chapter III (Arts. 14–23) | Intra-EU mobility >3 months to MS-2 (labour-market test option, Art. 23 MS-2 LTR grant triggering Art. 9(4) MS-1 loss) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-FAM-01` | `L` | `32003L0086 / 62016CJ0550` | Arts. 4, 7, Ch. V (Art. 12) & `C-550/16` | Nuclear family right, sponsor resources/accommodation, refugee Ch. V exemptions, DK/IE opt-outs, minor age-out locked at `t_asylum_application` (*A & S* `C-550/16`) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-FAM-02` | `L` | `32003L0086` | Arts. 15 & 16 | Autonomous residence permit after max 5 years (Art. 15) vs cascading withdrawal/non-renewal when sponsor loses status (Art. 16(3), tempered by Art. 17) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-MIG-01` | `O` | `32024L1233` | Art. 11 (incl. Art. 11(4)) | Single Permit Recast (transposition `2026-05-21`): employer-change right + 3-month (<2 yrs held) / 6-month (>2 yrs held) unemployment grace floor | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-MIG-02` | `O` | `32021L1883` | Ch. II, Art. 15 & Art. 18 | EU Blue Card Recast: 3-month (<2 yrs) / 6-month (>=2 yrs) cumulative unemployment buffer, Art. 15 job-search access, Art. 18 multi-MS LTR accumulation | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-MIG-03` | `O` | `32021L1883` | Arts. 20 & 21 | EU Blue Card intra-EU mobility: Art. 20 short-term business (90/180 in MS-2) & Art. 21 long-term MS-2 mobility after 12 months in MS-1 | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-MIG-04` | `O` | `32016L0801` | Arts. 25, 27–31 | Students & Researchers: notification-based 180/360 researcher & 360-day student mobility exceeding CISA 90/180 + >=9-month post-study job-search stay | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-MIG-05` | `O` | `32014L0066 / 32014L0036` | ICT & Seasonal Workers | ICT (90/180 short-term notification + mobile-ICT >90d); Seasonal Workers `<=90d` (EES-subject short-stay visa) vs `>90d` (EES-exempt D-visa/permit) | `AUTHORITATIVE_EURLEX_VERIFIED` |
| `EU-MIG-06` | `O` | `32002R1030 / 32017R1954` | Uniform Format & `SBC Art. 39` | Reg 1030/2002 (+ Reg 2017/1954 upgraded card from `2020-07-10`) biometric format vs substantive domestic grant timing gap | `AUTHORITATIVE_EURLEX_VERIFIED` |

---

## 2. Cross-Regime Interaction Triggers for Formal Modeling (Z3)

1. **Physical Card vs. Substantive Status Divergence (`EU-MIG-06` + `EU-LTR-02` vs. `EU-SBC-01` / `EU-CISA-01` / `EU-EES-01`)**:
   - **Z3 Trigger**: Two symmetric timing gaps decouple possession of a physical `Reg (EC) 1030/2002` card from substantive EU/domestic lawful status:
     - *Substantive grant ahead of card (`t_grant < t_card_delivery`)*: TCN holds domestic residence/renewal status (or `Dir 2016/801` Art. 25 job-search / `Dir 2021/1883` Art. 21 pending MS-2 mobility), yet lacks an `SBC Art. 39`-notified `Reg 1030/2002` card, exposing them to carrier refusal (`EU-CAR-02`) and EES/SBC Art. 12 irregular-stay flags.
     - *Substantive loss ahead of card expiry (`t_status_loss < t_card_expiry`)*: Under `Dir 2003/109/EC` Art. 9(4) (acquisition of MS-2 LTR or 6-year MS-1 absence) or Art. 9(1)(c) (12-month EU absence), MS-1 LTR status ceases by operation of law while an unexpired 5-year physical card remains in hand; conversely, under *Landeshauptmann von Wien* (`C-432/20`), brief EU visits interrupt the 12-month clock without generating EES/stamp logs (`EES Art. 2(3)` exemption).

2. **Statutory Unemployment Grace Floors vs. Cascading Derived-Family Loss (`EU-MIG-01` + `EU-MIG-02` vs. `EU-FAM-02`)**:
   - **Z3 Trigger**: Both `Dir (EU) 2024/1233` Art. 11(4) (transposition `2026-05-21`) and `Dir (EU) 2021/1883` Chapter II prohibit permit withdrawal during a **3-month** (`<2 yrs` held) or **6-month** (`>=2 yrs` held) unemployment buffer.
   - **Formal Asymmetry**: If a sponsor's permit is withdrawn after exhausting the grace window (or during an un-notified Art. 11 employer-change / >3-month sufficient-resources dispute), `Dir 2003/86/EC` Art. 16(3) triggers cascading withdrawal/non-renewal for family members who have not yet crossed the Art. 15 **5-year** autonomous-permit threshold (subject to Art. 17 proportionality).

3. **Intra-EU Mobility Ceilings Exceeding `CISA Art. 21` (`EU-MIG-04` + `EU-MIG-03` + `EU-MIG-05` + `EU-LTR-03` vs. `EU-CISA-01` / `EU-SBC-04`)**:
   - **Z3 Trigger**: `CISA Art. 21` caps inter-Schengen stay on an MS-1 permit at **90/180 days**, matching Blue Card Art. 20 and ICT short-term mobility, whereas `Dir (EU) 2016/801` Art. 28 (researchers: **180/360 days**) and Art. 31 (students: **360 days**) authorise extended MS-2 residence purely by **notification** without issuing a separate MS-2 `Reg 1030/2002` card.
   - **Formal Asymmetry**: During `SBC Art. 23a` internal border police checks or MS-2 administrative checks, an MS-1 card + MS-2 notification receipt appears as a >90-day CISA Art. 21 overstay unless the formal solver models `Dir 2016/801` notification-based lex specialis overrides.

4. **Hybrid `<=90d` vs. `>90d` Authorisation Boundary & EES Clock (`EU-MIG-05` vs. `EU-EES-01` / `EU-SBC-03`)**:
   - **Z3 Trigger**: `Dir 2014/36/EU` bifurcates seasonal workers into `<=90d` stays (short-stay visa -> **EES-logged** & `90/180` clock active) vs `>90d` stays (D-visa / seasonal permit -> **EES-exempt**). Transitioning in-country from `<=90d` to `>90d` without an external exit event creates an open EES entry record liable to trigger automated `EES Art. 12(3)` / `SBC Art. 12` overstay alerts (`PROBE_1` analogue).

5. **Temporal Anchor Locking for Minor Age-Out (`EU-FAM-01` + *A & S* `C-550/16`)**:
   - **Z3 Trigger**: Under *A & S* (`C-550/16`), an unaccompanied minor refugee's age is frozen at `t_asylum_application` rather than `t_recognition` or `t_family_application`, overriding chronological aging caused by administrative delay (provided the reunification request is filed within ~3 months of recognition).

6. **Territorial Opt-Out Matrix (`DK`, `IE`, Associated States `CH/NO/IS/LI`)**:
   - **Z3 Trigger**: Denmark and Ireland opt out of **all** Module K, L, and O Directives (`32003L0109`, `32011L0051`, `32003L0086`, `32024L1233`, `32021L1883`, `32016L0801`, `32014L0066`, `32014L0036`), and Schengen Associated States (`CH`, `NO`, `IS`, `LI`) are non-EU states outside these migration directives (while bound by Schengen `Reg 1030/2002`, `SBC`, `CISA`, `EES`). Formal mobility edges (`MS-1 -> MS-2`) MUST restrict Chapter III / Blue Card / Students-Researchers / ICT / Seasonal edges to participating EU Member States.
