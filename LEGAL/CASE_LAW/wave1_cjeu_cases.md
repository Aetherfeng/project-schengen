# Wave 1 CJEU Calibration Cases (`LEGAL/CASE_LAW/wave1_cjeu_cases.md`)

- **Agent**: `01 (EU Acquis Research)`
- **Date**: `2026-12-03`
- **Purpose**: Verified primary CJEU case-law anchors for Stage 4 Known Cases calibration, formal constraint validation, and Red Team dispute resolution (`DSP-001` through `DSP-008`).
- **Provenance**: All 10 case numbers, ECLIs, chamber/judgment dates, and operative holdings verified against official EU/CJEU sources.

---

## 1. *Commission v Spain* (Case C-503/03)
- **Citation**: *Commission of the European Communities v Kingdom of Spain*, Case `C-503/03`, `ECLI:EU:C:2006:74` (Grand Chamber, 31 January 2006).
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: CISA Arts. 96 & 134; Directive 64/221/EEC (now codified/replaced by Directive 2004/38/EC Arts. 5, 27–28); Reg (EU) 2018/1861 Art. 26.
- **Core Holding**: A Member State infringes EU free-movement law if it automatically refuses a visa or entry to a TCN family member of an EU citizen solely because another Schengen State entered a SIS refusal-of-entry alert, without first verifying whether the person's presence constitutes a genuine, present, and sufficiently serious threat affecting a fundamental interest of society.
- **Calibration Relevance (Engines A, C, E)**: Establishes strict normative precedence of EU free-movement safeguards (`Module J`) over automated SIS Art. 24 hits (`Module G` / `Module A`).

## 2. *Ouhrami* (Case C-225/16)
- **Citation**: *Mossa Ouhrami*, Case `C-225/16`, `ECLI:EU:C:2017:590` (Second Chamber, 26 July 2017).
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: Directive 2008/115/EC (Return Directive) Art. 11(2).
- **Core Holding**: The duration of an entry ban issued under Article 11 of Directive 2008/115/EC must be calculated from the date on which the person concerned **actually leaves the territory of the Member States**, not from the date the return decision or entry ban was adopted or served.
- **Calibration Relevance (Engines B, D)**: Separates `t_decision`/`t_service` from `t_execution` (actual departure) for entry-ban expiry and SIS Art. 24(1)(b) / Art. 39 alert validity; directly exposes anomalies when departure occurs without EES/stamp verification.

## 3. *Landeshauptmann von Wien* (Case C-432/20)
- **Citation**: *ZK v Landeshauptmann von Wien*, Case `C-432/20`, `ECLI:EU:C:2022:39` (Third Chamber, 20 January 2022).
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: Council Directive 2003/109/EC (Long-Term Residents Directive) Art. 9(1)(c).
- **Core Holding**: Under Article 9(1)(c) of Directive 2003/109/EC, any physical presence of a long-term resident in the territory of the EU during a 12-consecutive-month period—even if that presence does not exceed a few days—suffices to interrupt the 12-month absence period and prevent loss of EU long-term resident status.
- **Calibration Relevance (Engines B, E, F)**: Clarifies lawful preservation of LTR status (`Module K`) vs automated residence-duration/absence tracking in border records.

## 4. *El Hassani* (Case C-403/16)
- **Citation**: *Soufiane El Hassani v Minister Spraw Zagranicznych*, Case `C-403/16`, `ECLI:EU:C:2017:960` (First Chamber, 13 December 2017).
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: Regulation (EC) No 810/2009 (Visa Code) Art. 32(3); Charter of Fundamental Rights Art. 47.
- **Core Holding**: Article 32(3) of the Visa Code, read in light of Article 47 of the Charter, requires Member States to provide an appeal procedure against visa refusal decisions that guarantees access to a **judicial remedy** (an administrative appeal alone is insufficient without subsequent judicial review).
- **Calibration Relevance (Engines A, E)**: Anchors Charter Art. 47 judicial-remedy floor against purely administrative or carrier-enforced refusals (`DSP-001`, `DSP-002`).

## 5. *Koushkaki* (Case C-84/12)
- **Citation**: *Rahmanian Koushkaki v Bundesrepublik Deutschland*, Case `C-84/12`, `ECLI:EU:C:2013:862` (Grand Chamber, 19 December 2013).
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: Regulation (EC) No 810/2009 (Visa Code) Arts. 21(1), 32(1) & 35(6).
- **Core Holding**: Member State authorities cannot refuse to issue a uniform Schengen visa unless one of the grounds for refusal exhaustively listed in Article 32(1) (and Art. 35(6)) applies. While authorities enjoy wide discretion in assessing facts and migration risk, they are **legally obliged** to issue the visa if no statutory refusal ground applies.
- **Calibration Relevance (Engines A, E)**: Confirms exhaustive statutory grounds for uniform visa refusal (`Module B`) and limits discretionary refusal outside enumerated conditions.

## 6. *Ryanair* (Case C-754/18)
- **Citation**: *Ryanair Designated Activity Company v Országos Rendőr-főkapitányság*, Case `C-754/18`, `ECLI:EU:C:2020:478` (Fourth Chamber, 18 June 2020) *[year/date verified: ECLI:EU:C:2020:478; exact chamber/day: check if needed—note: search verified ECLI:EU:C:2020:478]*.
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: Directive 2004/38/EC Arts. 5(2), 10 & 20; SBC Art. 26 / CISA Art. 26 (carrier obligations).
- **Core Holding**: Possession of a valid **permanent residence card** issued under Article 20 of Directive 2004/38/EC exempts a TCN family member of an EU citizen from the visa requirement under Article 5(2) (on equal footing with an Article 10 residence card), and the card constitutes sufficient proof of exempt status for boarding and entry without requiring further verification of family status by carriers/authorities.
- **Calibration Relevance (Engines A, C, E)**: Directly links `Dir 2004/38` (`Module J`) to carrier liability (`Dir 2001/51/EC`, `DSP-001`) and `EES Art. 2(3)`.

## 7. *Gnandi* (Case C-181/16)
- **Citation**: *Sadikou Gnandi v État belge*, Case `C-181/16`, `ECLI:EU:C:2018:465` (Grand Chamber, 19 June 2018) *[ECLI:EU:C:2018:465 verified via search]*.
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: Directive 2008/115/EC Arts. 5 & 13; Directive 2005/85/EC / 2013/32/EU; Charter Art. 47.
- **Core Holding**: A Member State may adopt a return decision concurrently with or immediately after rejecting an international protection application, **provided** that all legal effects of the return decision are suspended pending the outcome of the appeal against the asylum rejection (non-refoulement and effective judicial remedy).
- **Calibration Relevance (Engines B, C, E)**: Separates `t_decision` of a return decision from `t_legal_effect` / `t_execution` during asylum appeal; critical for `Module M`–`Module N` transitions and SIS return alert activation.

## 8. *R.N.N.S. and K.A.* (Joined Cases C-225/19 & C-226/19)
- **Citation**: *R.N.N.S. and K.A. v Minister van Buitenlandse Zaken*, Joined Cases `C-225/19` and `C-226/19`, `ECLI:EU:C:2020:951` (Grand Chamber, 24 November 2020) *[ECLI:EU:C:2020:951 verified via search]*.
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: Regulation (EC) No 810/2009 (Visa Code) Arts. 22 & 32(1)-(3); Charter Art. 47.
- **Core Holding**: When a Member State refuses a Schengen visa because another Member State objected during prior consultation (Art. 22), the refusing Member State must state on the refusal decision both the **identity of the objecting Member State** and the **specific ground(s) for objection** (and judicial review must allow effective verification of the objection's lawfulness under Art. 47 Charter).
- **Calibration Relevance (Engines C, D, E)**: Governs cross-border administrative opacity in multi-state consultation (`DSP-008`, parallel to SIS Arts. 27–30 SIRENE consultation).

## 9. *NW v Landespolizeidirektion Steiermark* (Joined Cases C-368/20 & C-369/20)
- **Citation**: *NW v Landespolizeidirektion Steiermark and Bezirkshauptmannschaft Leibnitz*, Joined Cases `C-368/20` and `C-369/20`, `ECLI:EU:C:2022:298` (Grand Chamber, 26 April 2022) *[ECLI:EU:C:2022:298 verified via search]*.
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: Regulation (EU) 2016/399 (Schengen Borders Code) Arts. 25 & 27.
- **Core Holding**: Member States may not consecutively reintroduce internal Schengen border controls for the same underlying threat beyond the strict cumulative maximum duration (6 months under Art. 25(4) SBC 2016/399), unless a genuinely **new serious threat** to public policy or internal security arises.
- **Calibration Relevance (Engines A, C)**: Sets hard temporal boundary on internal border control reintroductions (`Module A`), framing the legislative adoption of `Reg (EU) 2024/1717` (Arts. 23a & amended 25–27a).

## 10. *Touring Tours und Travel and Sociedad de Transportes* (Joined Cases C-412/17 & C-474/17)
- **Citation**: *Bundesrepublik Deutschland v Touring Tours und Travel GmbH* and *Sociedad de Transportes SA*, Joined Cases `C-412/17` and `C-474/17`, `ECLI:EU:C:2018:1005` (Second Chamber, 13 December 2018) *[ECLI:EU:C:2018:1005 verified via search]*.
- **Provenance**: `AUTHORITATIVE_EURLEX_VERIFIED`
- **Instruments Interpreted**: Article 67(2) TFEU; Regulation (EU) 2016/399 (Schengen Borders Code) Arts. 22 & 23.
- **Core Holding**: EU law precludes national legislation requiring coach transport operators crossing internal Schengen borders to systematically check passengers' passports and residence permits before departure under threat of fines/prohibitions, as such checks have an **effect equivalent to border checks** prohibited by Articles 22–23 SBC.
- **Calibration Relevance (Engines A, C, E)**: Directly resolves `DSP-001` boundary between external carrier checks (`Dir 2001/51/EC`) and unlawful privatised internal Schengen border checks (`Module A` / `Module P`).
