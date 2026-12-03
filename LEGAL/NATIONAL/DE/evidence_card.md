# National Law Evidence Card — DE (Germany)

- **Jurisdiction Code:** `DE` | **Name:** Germany
- **Classification:** `EU_FULL_SCHENGEN` | **EU Member State:** `YES` | **EES:** `FULL_EES_OPERATIONAL`
- **Applicable Modules:** `A,B,C,D,E,F,G,H,I,J,K,L,M,N,O,P` (No EU opt-outs)
- **Primary Statutory Anchor:** *Gesetz über den Aufenthalt, die Erwerbstätigkeit und die Integration von Ausländern im Bundesgebiet (Aufenthaltsgesetz – AufenthG)*; *Verwaltungsverfahrensgesetz (VwVfG)*

---

## 1. Residence Permit Categories & Legal Nature (Constitutive vs. Declaratory)
- `[L1]` Bound by Schengen Borders Code (Reg. (EU) 2016/399), Uniform Format Regulation (EC) 1030/2002, Directive 2004/38/EC (declaratory EU free-movement rights), and all EU TCN migration directives (LTR, Family Reunification, Blue Card, Single Permit, Students/Researchers, ICT, Seasonal).
- `[L2]` **§ 4 AufenthG** (*Erfordernis eines Aufenthaltstitels*) establishes that third-country nationals require a residence title (*Aufenthaltstitel*) for entry and stay unless exempted by EU law or international agreements; statutory titles include *Visum*, *Aufenthaltserlaubnis*, *Blaue Karte EU*, and *Niederlassungserlaubnis*.
- `[L5]` `INSUFFICIENT_PRIMARY_EVIDENCE` for exact domestic statutory wording distinguishing constitutive TCN titles under AufenthG vs. declaratory EU/EEA cards under *FreizügG/EU* (not fetched in current batch).

## 2. Issuance, Renewal, Revocation & Automatic Lapse Rules
- `[L2]` **§ 51 AufenthG** (*Beendigung der Rechtmäßigkeit des Aufenthalts; Fortgeltung von Beschränkungen*) exhaustively governs automatic lapse (*Erlöschen*) of residence titles, including departure for a non-temporary reason, expulsion, or leaving the federal territory and failing to re-enter within the statutory period (6-month absence rule flagged in `legal_coverage_matrix.csv`).
- `[L2]` **§ 81 AufenthG** governs applications for issuance and renewal (*Verlängerung*) of residence titles.
- `[L5]` `INSUFFICIENT_PRIMARY_EVIDENCE` for exact sub-paragraph exceptions to § 51 AufenthG lapse (e.g., permanent residence / Blue Card extended absence thresholds) and exact revocation (*Widerruf* / *Rücknahme*) grounds in **§ 52 AufenthG** (HTML text not extracted).

## 3. Pending Application / Renewal Temporary Lawful Stay
- `[L2]` **§ 81 Abs. 3 & 4 AufenthG** creates statutory *Fiktionswirkung*, attested by the **Fiktionsbescheinigung**:
  - **§ 81 Abs. 4 AufenthG (*Fortbestandsfiktion*, Box 3):** Timely application for extension or another residence title causes the previous residence title to be deemed to continue in force until the authority's decision.
  - **§ 81 Abs. 3 AufenthG (*Erlaubnisfiktion* / *Duldungsfiktion*, Boxes 1–2):** Initial applications where no prior residence title existed (e.g., visa-free short-stay transition) or late applications where only deportation is suspended.
- `[L1]` `[L3]` **SBC Art. 39 EU Notification Status (Official Journal List of Residence Permits):**
  - **Box 3 (§ 81 Abs. 4 AufenthG):** Notified under Art. 39 SBC as authorizing Schengen travel and re-entry **only** when presented together with the expired residence permit and a valid passport.
  - **Boxes 1 or 2 (§ 81 Abs. 3 AufenthG):** Explicitly notified in the EU Art. 39 list as **not** conferring a right of entry or re-entry without a visa (domestic stay inside DE only).
  - **Box 4:** EU Freedom of Movement / EU-Switzerland Agreement provisional proof for family members of EU/EEA or Swiss nationals.

## 4. Competent National Authorities & Institutional Splits
- `[L2]` **§ 71 AufenthG** (*Zuständigkeiten*) allocates administrative competence:
  - Decentralised municipal/district **Ausländerbehörden** (at *Land* level) handle domestic residence permits, renewals, and *Fiktionsbescheinigungen*.
  - **Auslandsvertretungen** (German diplomatic missions abroad) handle visa issuance.
- `[L3]` **Bundespolizei (Federal Police)** executes federal border protection and external/internal border checks; **Bundeskriminalamt (BKA)** manages Germany's national N.SIS operations.

## 5. Decision Effective Time (Adoption vs. Service/Notification)
- `[L2]` **§ 43 VwVfG** (*Wirksamkeit des Verwaltungsaktes*) governs when federal administrative acts take legal effect (upon notification/service *Bekanntgabe*).
- `[L5]` `INSUFFICIENT_PRIMARY_EVIDENCE` for exact statutory text of § 41 / § 43 VwVfG, *VwZG* service rules, and *Land* administrative procedure act equivalents (single-norm page yielded navigation shell only).

## 6. Appeal, Judicial Remedy & Automatic vs. Discretionary Suspensive Effect
- `[L2]` **§ 84 AufenthG** (*Wirksamkeit von Widerspruch und Klage*) mandates that administrative objections (*Widerspruch*) and judicial actions (*Klage*) against specified immigration decisions — including refusal of a residence title and immigration restrictions — have **no automatic suspensive effect** (*keine aufschiebende Wirkung*), leaving departure obligations enforceable unless stayed.
- `[L5]` `INSUFFICIENT_PRIMARY_EVIDENCE` for statutory exceptions in § 84 AufenthG and discretionary judicial interim relief mechanics under *VwGO § 80(5)*.

## 7. Domestic Border & Immigration Procedures
- `[L1]` `[L4]` Full Schengen external air/sea borders plus active/reintroduced internal land border controls (`DESTINATION_TRANSIT_INTERNAL_CTRL` in `JURISDICTION_REGISTER.csv`).
- `[L3]` **Bundespolizei** performs border checks using EES and SIS; enforces *Fiktionsbescheinigung* box-level distinctions at borders.
- `[L5]` `INSUFFICIENT_PRIMARY_EVIDENCE` for exact *Bundespolizeigesetz (BPolG)* statutory subsections governing domestic border checks and refusal/return procedures.

## 8. National Interfaces with EU Databases (EES/VIS/SIS/ETIAS/N.SIS/NUI)
- `[L1]` Participates fully in **EES** (operational since April 2026), **VIS**, **SIS**, and **ETIAS**.
- `[L3]` **Bundespolizei** operates frontline EES/SIS border verification; **Bundeskriminalamt (BKA)** manages Germany's **N.SIS** national database operations.
- `[L5]` `INSUFFICIENT_PRIMARY_EVIDENCE` for exact domestic statutory basis of the **NUI** (National Uniform Interface), **AZR** (*Ausländerzentralregister*) integration, and *Bundesverwaltungsamt (BVA)* VIS/ETIAS national unit decrees.
