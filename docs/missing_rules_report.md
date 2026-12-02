# Missing Rules & Legacy Coverage Audit Report (Stage 4 Phase 1)

> **Audit Date**: `2026-12-02`  
> **Scope**: Workspace legacy audit (Stage 1–3.2.1) + Structural gap identification across Modules A–P of the Schengen Legal Universe.  
> **Epistemic Integrity Rule**: No legacy rules, statutory clauses, or SHA-256 checksums may be fabricated. Every gap item below is explicitly classified as `[AUTHORITATIVE]`, `[CANDIDATE]`, or `[DISPUTED]`.

---

## 1. Workspace Legacy Audit Status (Stage 1–3.2.1)

### 1.1 Observed Workspace State
A direct filesystem inspection of `/home/coder/workspace` conducted on `2026-12-02` confirmed:
- Only an empty directory `/home/coder/workspace/shengen/` exists.
- **Not present on disk**: Stage 1–3.2.1 source code (Python/Z3/Lean), the existing **17 rules**, original regulatory snapshots, original Z3 search outputs, the **54 synthetic cases**, legacy known-case reproductions, prior audit reports, and SHA-256 verification manifests.

### 1.2 Audit Disposition
- **Legacy 17-Rule Extraction**: `BLOCKED_PENDING_LEGACY_REPO_IMPORT`
- **54 Synthetic Cases Reclassification to Regression Suite**: `BLOCKED_PENDING_LEGACY_REPO_IMPORT`
- **SHA-256 Integrity Re-Verification**: `BLOCKED_PENDING_LEGACY_REPO_IMPORT`

### 1.3 Deterministic Legacy Audit Protocol (Ready Upon Mount into `legacy_frozen/`)
Once the research lead mounts or clones the Stage 1–3.2.1 repository into `/home/coder/workspace/shengen/legacy_frozen/` (read-only), Phase 1B will automatically execute:
1. Verify all existing SHA-256 manifests against `legacy_frozen/` and record immutable baseline hashes.
2. Extract each of the **17 legacy rules** into a structured table (`legacy_rule_id`, `source_file`, `line_range`, `cited_article`, `actual_encoded_predicate`, `hidden_assumptions`, `target_stage5_module`, `discrepancy_flags`).
3. Map the **54 synthetic cases** verbatim into `datasets/regression_cases/` with zero modification and confirm they are excluded from all discovery metrics.
4. Diff the extracted 17 rules against the 16-module universe (`legal_universe_inventory.csv`) to quantify exact rule-level coverage delta.

---

## 2. Structural Missing-Rule Analysis (Modules A–P)

Even prior to line-by-line extraction of the 17 legacy rules, the legacy prototype's documented scope (centered on short-stay 90/180 calculation, EES retention/deletion deadlines, and narrow IT/FR comparisons) leaves **12 major structural rule clusters** unmodeled or severely under-specified.

### Cluster 1 — Border Entry, Refusal, Transit Exceptions & Internal Border Transfers (Module A)
- `[AUTHORITATIVE]` **SBC Art. 6(5)(a) Mandatory Transit Exception**: TCNs not fulfilling all Art. 6(1) conditions (including holding a SIS alert from MS-B) who hold a valid residence permit or long-stay visa issued by MS-A MUST be authorized to enter for transit to reach MS-A, unless they appear on the national alert list of the transit MS.
- `[AUTHORITATIVE]` **SBC Art. 12 Presumption of Irregular Stay & Rebuttal**: Missing exit record in EES creates a rebuttable presumption of exceeding authorized stay, with explicit evidentiary rebuttal procedures and mandatory EES record correction.
- `[AUTHORITATIVE]` **SBC Art. 23a Internal Border Transfer Procedure (Reg 2024/1717)**: New fast-track bilateral transfer procedure for TCNs apprehended in internal border zones without formal internal border control reintroduction, subject to explicit carve-outs for asylum applicants and EU free movement beneficiaries.
- `[DISPUTED]` **Art. 6(5)(a) vs. Active SIS Art. 24 Alert + Carrier Liability**: Legal scope when an airline/border guard refuses boarding/entry to a residence-permit holder due to another MS's SIS alert before SIRENE consultation concludes.

### Cluster 2 — Visa Lifecycle Asymmetries & Passport Continuity (Modules B & C)
- `[AUTHORITATIVE]` **Visa Code Art. 34 Annulment (*ex tunc*) vs. Revocation (*ex nunc*)**: Annulment voids a visa retroactively if issuance conditions were not met at the time of issue; revocation terminates validity prospectively if conditions are no longer met.
- `[AUTHORITATIVE]` **Visa Code Art. 25 Limited Territorial Validity (LTV) Visas**: Visas valid only in one or a subset of Schengen MSs, creating spatial-validity partitions inside the Schengen Area.
- `[AUTHORITATIVE]` **Reg 2018/1806 Art. 6(3) Gainful Activity Visa Derogation**: Individual MSs may re-impose visa obligations on Annex II visa-exempt nationals carrying out paid activities, breaking uniform Schengen visa-exemption symmetry.
- `[CANDIDATE]` **Dual-Nationality & Passport-Replacement Identity Split**: Traveler switches between an Annex I passport and an Annex II passport, or holds a valid multi-year visa sticker in a full/expired passport accompanied by a new passport.
- `[DISPUTED]` **Retroactive Effect of Visa Annulment on Prior EES Stay Days**: Whether an *ab initio* visa annulment under Art. 34(1) retroactively reclassifies completed prior visits in EES as irregular stays for future 90/180 or ETIAS risk scoring.

### Cluster 3 — CISA Art. 20(2) Bilateral Agreements & Art. 21 Circulation Boundaries (Module D)
- `[AUTHORITATIVE]` **CISA Art. 20(2) Pre-Schengen Bilateral Visa-Waiver Agreements**: Certain Annex II nationals may legally stay beyond 90/180 days in specific MSs under pre-existing bilateral agreements, explicitly acknowledged in EES Reg Art. 60(2).
- `[AUTHORITATIVE]` **CISA Art. 21 + SBC Art. 39 Notification Gate**: Only residence permits and temporary documents formally notified by the issuing MS under SBC Art. 39 confer intra-Schengen circulation rights and external-border visa exemption.
- `[CANDIDATE]` **Automated EES Overstayer False Positives Under Art. 20(2)**: EES automated calculator flags a traveler as an overstayer when their >90-day stay is lawful under a bilateral agreement in MS-A, and they later exit via MS-B.

### Cluster 4 — EES Progressive-Start Cutover & Exemption / Erasure Dynamics (Module E)
- `[AUTHORITATIVE]` **EES Reg Art. 2(3) Statutory Exemptions & Art. 35(6) Mandatory Erasure**: Acquisition of a MS residence permit, D-visa, Dir 2004/38 family card, or EU citizenship requires immediate erasure of the individual EES file without delay.
- `[AUTHORITATIVE]` **Reg (EU) 2025/1534 Progressive-Start Exclusion**: Records created during the `2025-10-12` to `2026-04-10` progressive rollout are excluded from automated EES overstayer alerts and ETIAS automated checks, with manual stamps controlling.
- `[CANDIDATE]` **Status Transition Lag (Short-Stay Visitor → Domestic Residence Permit Holder)**: TCN enters lawfully on short stay (recorded in EES), applies in-country for a residence permit, acquires domestic lawful stay before physical card issuance, and triggers an EES Day-91 overstayer flag because Art. 35(6) erasure has not fired.
- `[DISPUTED]` **Straddling the 2026-04-10 Cutover**: Evidentiary reconciliation when a single 180-day rolling window combines pre-cutover manual stamps and post-cutover electronic EES entries.

### Cluster 5 — VIS Upgrade (Reg 2021/1134) & Residence-Permit Cross-Border Visibility (Module F)
- `[AUTHORITATIVE]` **Reg (EU) 2021/1134 Expansion of VIS**: Extends VIS beyond short-stay C-visas to national long-stay visas (D) and residence permits (including revocation/withdrawal decisions).
- `[CANDIDATE]` **Pre-Go-Live vs. Post-Go-Live Revocation Asymmetry**: MS-A revokes a residence permit; before VIS synchronization completes (or where a non-upgraded interface exists), MS-B border guards still admit the traveler on the physical card, OR VIS shows revoked before national service-of-decision takes legal effect.

### Cluster 6 — SIS Borders, Return & Police Alert Interactions (Module G)
- `[AUTHORITATIVE]` **Reg 2018/1861 Arts. 27–30 & Reg 2018/1860 Arts. 9–12 SIRENE Consultation**: Mandatory bilateral consultation whenever MS-A holds/grants a residence permit and MS-B enters or maintains a SIS refusal or return alert (10/14-day response windows).
- `[AUTHORITATIVE]` **Reg 2018/1860 Art. 6 Return Confirmation & Art. 14 Mandatory Deletion**: Exit via any Schengen external border must trigger return confirmation and immediate deletion of the SIS return alert (converting to an Art. 24 refusal alert only if an entry ban accompanies it).
- `[AUTHORITATIVE]` **Reg 2018/1862 Art. 38 Invalidated Travel Document Alerts**: Separate object-level alert on lost/stolen/invalidated passports or residence cards.
- `[CANDIDATE]` **Judicial Suspension vs. Stale SIS Alert**: National court in MS-A suspends an expulsion/return decision (`t_service` / `t_legal_effect`), but SIS alert deletion lags (`t_db_entry` / `t_db_visible`), causing MS-B to execute refusal of entry or detention.
- `[DISPUTED]` **Unresolved Arts. 27–30 Consultation Deadlock**: Legal status of the TCN at external borders during an unanswered or prolonged SIRENE consultation where MS-A neither withdraws the permit nor MS-B deletes the alert.

### Cluster 7 — ETIAS Pre-Travel Screening & Automated Revocation (Module H)
- `[AUTHORITATIVE]` **Reg 2018/1240 Arts. 20, 40–41 Automated Cross-Checks & Revocation**: ETIAS is strictly bound to a single travel document number; any new hit in SIS/EES/VIS triggers automated reassessment and revocation.
- `[CANDIDATE]` **Mid-Journey / Status-Transition ETIAS Revocation**: Traveler's passport renewal automatically voids ETIAS, or an erroneous EES overstayer flag (caused by un-erased short-stay entry after acquiring a residence permit) triggers ETIAS refusal/revocation in a subsequent trip.

### Cluster 8 — Interoperability, CIR & Multiple-Identity Detector (Module I)
- `[AUTHORITATIVE]` **Reg 2019/817 Arts. 1(2), 25–34 Non-Creation of Substantive Rights & MID Links**: Interoperability MUST NOT alter underlying substantive legal grounds; yellow links require manual verification before adverse decisions; red links indicate confirmed identity fraud.
- `[CANDIDATE]` **Legitimate Biographical Change → MID Yellow/Red Link Lockout**: Name change (marriage), transliteration variance, gender-marker update, or dual-passport usage triggers a MID yellow link across VIS/EES/ETIAS/Eurodac, delaying or blocking border crossing despite valid legal status.
- `[CANDIDATE]` **Orphaned MID Links After EES Erasure**: Source EES record is erased under Art. 35(6), but a derivative CIR/MID link retains a stale association with an old VIS/Eurodac/SIS entry.

### Cluster 9 — EU Free Movement Override & Declaratory Rights (Module J)
- `[AUTHORITATIVE]` **Dir 2004/38 Arts. 5(2), 5(4), 10, 20, 27–28**: TCN family members of mobile EU citizens hold *declaratory* derived rights (residence card evidences, does not create, the right), are exempt from 90/180 & EES when holding Art. 10/20 cards, and may only be refused on elevated public-policy grounds (personal conduct: genuine, present, sufficiently serious threat).
- `[AUTHORITATIVE]` **CJEU *Commission v Spain* (C-503/03) & Reg 2018/1861 Art. 26**: A pre-existing SIS Art. 24 refusal alert CANNOT automatically bar entry of a TCN family member of an EU citizen without substantive verification of current threat.
- `[DISPUTED]` **Declaratory Right Without Physical Art. 10/20 Card at Automated EES Borders**: TCN family member traveling with an EU citizen (or joining them) while holding only a pending application certificate faces automated EES registration / carrier boarding denial despite substantive Dir 2004/38 Art. 5(4) rights.

### Cluster 10 — Long-Term Residents, Family Reunification & Sectoral Mobility Directives (Modules K, L, O)
- `[AUTHORITATIVE]` **Dir 2003/109 Art. 9(4) Status Shift**: Acquiring EU LTR status in MS-2 automatically extinguishes EU LTR status in MS-1; 12-month continuous absence outside EU triggers loss of status (subject to CJEU *Landeshauptmann von Wien* C-432/20 brief-return ruling).
- `[AUTHORITATIVE]` **Dir 2003/86 Art. 15–16 Derived Family Status**: Revocation or lapse of the sponsor's permit cascades to dependent family members unless autonomous status under Art. 15 has vested.
- `[AUTHORITATIVE]` **Dir 2024/1233 Art. 11 & Dir 2021/1883 Unemployment Grace & Sectoral Mobility**: Single Permit (3–6 months unemployment protection post-May 2026), EU Blue Card (Art. 20–21 short/long-term mobility), and Students/Researchers Dir 2016/801 (notification-based 180/360 or 360-day stays exceeding CISA 90/180).
- `[CANDIDATE]` **Unnotified Mobility vs. CISA 90/180 Cap**: Researcher/student lawfully staying 200 days in MS-2 under Dir 2016/801 notification (no MS-2 physical card issued) encounters police/internal-border check applying CISA Art. 21's 90/180 limit.

### Cluster 11 — International Protection, 2024 Pact & Return Procedures (Modules M & N)
- `[AUTHORITATIVE]` **Reg 2024/1348 & Reg 2024/1356 Legal Fiction of Non-Entry**: During 7-day external-border screening and up to 12-week asylum border procedures, applicants are physically inside MS territory while legally deemed "not to have entered" the territory.
- `[AUTHORITATIVE]` **Dir 2008/115 Art. 6(2) Inter-MS Redirect Duty**: MS-1 MUST order an irregularly staying TCN who holds a valid residence permit from MS-2 to proceed immediately to MS-2 instead of issuing a third-country return decision (absent public policy/security threat).
- `[AUTHORITATIVE]` **CJEU *Ouhrami* (C-225/16) Entry-Ban Clock Start**: An entry ban's duration under Dir 2008/115 Art. 11 begins running from the date the TCN *actually leaves* EU territory, NOT from the date the return/entry-ban decision was issued or served.
- `[CANDIDATE]` **Art. 6(2) Blindness**: MS-1 issues a return decision + SIS return alert because MS-2's residence permit is not yet visible in VIS or because MS-2 extended it via domestic decree-law (e.g., PT-style blanket extension).

### Cluster 12 — National Law Asymmetries Across All 29 Schengen States (Module P)
- `[CANDIDATE]` **Pending-Renewal Trap (29-State Divergence)**: Domestic temporary stay documents (*Fiktionsbescheinigung* 81(3) vs 81(4), *récépissé*, *ricevuta*, Polish voivodeship stamp, Spanish *autorización de regreso*, Portuguese decree-law extension, Swedish/Dutch no-reentry pending renewal) differ sharply on: (a) domestic lawful stay, (b) re-entry via issuing MS external border, (c) transit/re-entry via *another* Schengen MS external border, and (d) SBC Art. 39 notification.
- `[CANDIDATE]` **Decision Effective Time vs. Service Time vs. Database Entry Time**: Domestic administrative codes diverge on whether revocation takes effect upon signature (`t_decision`), upon notification/delivery (`t_service`), or after appeal-window expiry, while VIS/SIS/EES updates fire on independent timelines (`t_db_entry`, `t_db_visible`).
- `[CANDIDATE]` **Opt-Out & Association Asymmetries**: Denmark (Protocol 22), Iceland, Liechtenstein, Norway, and Switzerland apply the Schengen acquis (and EEA/AFMP free movement) without participating in EU TCN migration directives (LTR, Blue Card, Single Permit, Family Reunification, Students/Researchers).

---

## 3. Missing State Variables (Why Boolean Models Cannot Represent These Interactions)

A model that compresses a person into `(has_residence_permit: Bool, days_in_180: Int)` is structurally incapable of expressing ANY of the 12 clusters above. Specifically, the following state dimensions were missing and are now formally specified in [`state_variable_design.md`](state_variable_design.md):

1. **Multi-Document / Multi-Nationality Set**: Simultaneous active/expired/revoked passports, C-visas, LTV visas, D-visas, uniform residence permits, national renewal receipts (with `sbc_art39_notified` flag), and ETIAS authorisations.
2. **Jurisdiction-Indexed Rights Vector**: Entry right, lawful stay basis, intra-Schengen circulation right, and work/mobility authorization indexed per Schengen state (`CountryCode -> Entitlement`).
3. **Explicit Spatial vs. Legal-Fiction Position**: Physical country, border zone (`EXTERNAL_BORDER`, `INTERNAL_BORDER_ZONE`, `TRANSIT_ZONE`, `TERRITORY`, `OUTSIDE_SCHENGEN`), AND boolean `legal_fiction_non_entry` (for Screening/Border Procedure).
4. **Administrative & Judicial Procedure State**: Concurrent pending applications, renewals, active revocations/annulments, appeals, automatic vs. judicial suspensive effects, and active SIRENE Arts. 27–30 consultations.
5. **Independent Per-Database Shadow States**: Separate records & timestamps for `EES`, `VIS`, `SIS_BORDERS`, `SIS_RETURN`, `SIS_POLICE_DOC`, `ETIAS`, `CIR/MID` (including `MIDLinkColor ∈ {NONE, WHITE, YELLOW, GREEN, RED}`), and `EURODAC_LINK`.
6. **Six Distinct Legal Timestamps**: Strict separation of `t_legal_effect`, `t_decision`, `t_service`, `t_db_entry`, `t_db_visible`, and `t_execution`.
7. **Lawfulness Provenance Tag**: Explicit separation on every transition between `LAWFUL_STATUTORY_ACT`, `UNLAWFUL_ADMIN_ACT`, `DATA_ENTRY_ERROR`, and `INTERPRETIVE_DISPUTE_BRANCH` so search engines never misclassify administrative illegality as an intra-system statutory conflict.
