# Unified Person Legal State & Legal Operations Design (Stage 4 Phase 1)

> **Design Objective**: Replace boolean/scalar prototypes (`has_permit`, `days <= 90`) with an expressive, multi-jurisdiction, multi-database, multi-timestamp **Unified Legal State Machine** capable of representing simultaneous, partially contradictory, and asynchronously synchronized legal states across all 29 Schengen states and 6 EU IT systems.
>
> **Dual-Target Semantics**: Every type and transition defined here maps 1-to-1 to (1) **Z3 SMT-LIB / Python Z3** for bounded model checking and anomaly search (Stage 5–6), and (2) **Lean 4** inductive types for machine-checked theorem proving (Stage 8).

---

## 1. Core Algebraic Structure

$$\mathcal{S} = \text{Identity} \times \text{Documents} \times \text{Entitlements} \times \text{Spatial} \times \text{AdminProc} \times \text{Databases} \times \text{History} \times \text{Clock}$$

A person does **not** hold a single global boolean `is_legal : Bool`. At any global wall-clock instant $t \in \mathbb{N}$ (discrete day/hour ticks or real-valued ordered timestamps), the same individual can simultaneously possess:
- A valid uniform residence permit in State $A$,
- An expired short-stay visa in an old passport linked in VIS,
- An un-erased EES entry record from before acquiring the residence permit,
- A pending residence-renewal application in State $A$ with a non-SBC-Art. 39 receipt,
- A judicially suspended return decision in State $B$ whose SIS alert has not yet been deleted,
- A MID `YELLOW` identity link across CIR due to a transliteration change on passport renewal.

---

## 2. Nine Distinct Legal Timestamps (Mandatory Temporal Separation — Expanded per `DSP-003` / `DEC-012`)

Never collapse legal time into a single `timestamp` field. Every administrative act, status transition, pre-boarding gate, or database mutation carries a structured **9-tuple `EventTimestamps`** (expanded from 6 to 9 timestamps after Stage 1 Blind Review `DSP-003`):

| Field | Symbol | Legal Meaning | Example |
|---|---|---|---|
| **Application Time** | `t_application` | Instant an application or procedural claim is formally lodged | Controls minor age-out under Dir 2003/86/EC (*A & S* C-550/16), Dublin/AMMR cutoffs, and pending-application stay shields |
| **Pre-Boarding Check Time** | `t_pre_boarding_check` | Instant a private carrier verifies travel documents / ETIAS / API / PNR outside Schengen under Dir 2001/51/EC & CISA Art. 26 | Airline denies boarding to *Ryanair* C-754/18 IE/CY cardholder before reaching Schengen external border |
| **Legal Effect Time** | `t_legal_effect` | Instant the legal right, obligation, or revocation takes substantive legal effect (may be retroactive for *ex tunc* annulment or deferred for delayed entry into force) | Visa annulment (*ex tunc* to issue date); residence permit validity start |
| **Decision Time** | `t_decision` | Instant the competent authority formally adopts/signs the administrative or judicial act | Prefecture signs permit revocation order |
| **Service / Notification Time** | `t_service` | Instant the decision is legally served/notified to the individual under national administrative law | Registered mail / digital portal receipt date |
| **Database Entry Time** | `t_db_entry` | Instant an officer or national system writes/updates the record in a national or central EU IT system | N.SIS operator enters Art. 24 alert or triggers EES Art. 35(6) erasure |
| **Database Visibility Time** | `t_db_visible` | Instant the updated record becomes queryable by another Member State's border/visa/police authorities via ESP/CIR/central DB | MS-B border guard sees MS-A's revocation or alert deletion |
| **Physical Execution Time** | `t_execution` | Instant a physical/operational border or enforcement action occurs | Actual external border crossing, physical departure starting Dir 2008/115 Art. 11 entry-ban clock (*Ouhrami* C-225/16) |
| **System Cutover Time** | `t_cutover` | Statutory transition instant between legacy and upgraded legal/IT regimes | EES progressive-start cutover (`2025-10-12` → `2026-04-10`, Reg 2025/1534); 2024 Asylum Pact application dates (`2026-06-12` / `2026-07-01`) |

### Key Temporal Anomaly Windows Exposed by This 6-Tuple
- **Retroactive Annulment Gap**: `t_legal_effect < t_decision` (e.g., Visa Code Art. 34 annulment voiding already-completed EES stays).
- **Unserved Decision Window**: `t_decision <= t < t_service` (decision exists internally; national law may bar legal effect before service, yet `t_db_entry` already updated VIS/SIS!).
- **Database Sync Lag**: `t_legal_effect <= t < t_db_visible` (legal status changed, e.g. permit granted or alert judicially suspended, but remote MS border system still sees stale state).
- **Premature Database Effect**: `t_db_visible < t_legal_effect` (automated system blocks traveler before legal revocation or entry ban legally takes effect).
- **Clock-Start Divergence**: Entry ban duration counted from `t_execution` (actual exit) rather than `t_decision` or `t_service`.

---

## 3. Unified State Planes (`PersonLegalState`)

### 3.1 Plane 1 — Identity & Status Category (`IdentityState`)
```text
IdentityState {
  person_id              : PersonId
  nationalities          : Set<CountryCode>         -- supports dual/multiple nationality (Annex I + Annex II!)
  biographical_variants  : Set<BioProfile>          -- name/transliteration/gender-marker changes (MID trigger)
  eu_citizen             : Bool
  family_links           : Set<FamilyLink>          -- (sponsor_id, relation_type, sponsor_free_movement_active)
  identity_categories    : Set<LegalCategory>       -- {TCN_SHORT_STAY, TCN_RESIDENT, EU_FAMILY_MEMBER,
                                                    --  EU_LTR, BLUE_CARD, RESEARCHER_STUDENT, ICT,
                                                    --  SEASONAL_WORKER, ASYLUM_APPLICANT, REFUGEE,
                                                    --  SUBSIDIARY_PROTECTION, STATELESS}
  bilateral_waiver_elig  : Map<CountryCode, Bool>   -- CISA Art. 20(2) pre-Schengen bilateral agreement flags
}
```

### 3.2 Plane 2 — Documents & Authorisations (`DocumentState`)
Supports an arbitrary set of concurrent documents across multiple passports and states:
```text
DocumentRecord {
  doc_id                 : DocId
  doc_type               : Enum { PASSPORT, VISA_C_UNIFORM, VISA_C_LTV, VISA_D_LONG_STAY,
                                  RESIDENCE_PERMIT_1030, EU_FAMILY_CARD_10_20, EU_LTR_CARD,
                                  ETIAS_AUTH, RENEWAL_RECEIPT, RETURN_VISA, ASYLUM_DOC, REFUGEE_TRAVEL_DOC }
  issuing_state          : CountryCode
  linked_passport_id     : Option<DocId>            -- critical for ChangePassport / ETIAS invalidation / visa-in-old-passport
  territorial_scope      : Set<CountryCode>         -- ALL_29_SCHENGEN vs LTV subset vs ISSUING_STATE_ONLY
  valid_from             : Timestamp
  valid_until            : Timestamp
  sbc_art39_notified     : Bool                     -- whether document is notified under SBC Art. 39 list
  legal_status           : Enum { VALID, EXPIRED, REVOKED_EX_NUNC, ANNULLED_EX_TUNC,
                                  SUSPENDED, LOST_STOLEN_INVALIDATED, SUPERSEDED, DECREE_EXTENDED }
  physical_possession    : Bool                     -- distinguishes substantive grant from delayed physical card delivery
  timestamps             : EventTimestamps
}
```

### 3.3 Plane 3 — Jurisdiction-Indexed Legal Entitlements (`EntitlementState`)
Derived from primary rules (and checked for conflicts by Engine A & loss by Engine E):
```text
CountryEntitlement {
  country                : CountryCode
  entry_right            : Enum { PERMITTED, PERMITTED_TRANSIT_ONLY_ART6_5A, PERMITTED_HUMANITARIAN_ART6_5C,
                                  REFUSED_MANDATORY, REFUSED_DISCRETIONARY, OVERRIDDEN_NON_REFOULEMENT,
                                  OVERRIDDEN_EU_FREE_MOVEMENT, INDETERMINATE_CONFLICT }
  stay_basis             : Set<StayBasis>           -- multiple simultaneous bases possible!
                           -- {SHORT_STAY_90_180, BILATERAL_ART20_2, NATIONAL_RESIDENCE, EU_LTR,
                           --  CISA_ART21_CIRCULATION, SECTORAL_MOBILITY_GT90, PENDING_RENEWAL_DOMESTIC,
                           --  ASYLUM_RIGHT_TO_REMAIN, EU_FREE_MOVEMENT_DERIVED, TOLERATED_POSTPONED_RETURN, NONE}
  intra_schengen_move    : Bool                     -- lawful CISA Art. 21 or sectoral mobility right
  ees_exempt             : Bool                     -- EES Reg Art. 2(3)
  etias_exempt           : Bool                     -- ETIAS Reg Art. 2(2)
  non_refoulement_shield : Bool                     -- overrides refusal/return
  unemployment_grace_end : Option<Timestamp>        -- Dir 2024/1233 Art. 11 / Dir 2021/1883
  absence_lapse_counter  : Map<DocId, Nat>          -- tracks MS-specific / 12-month EU LTR absence clocks
}
```

### 3.4 Plane 4 — Spatial, Border & Legal-Fiction State (`SpatialState`)
```text
SpatialState {
  physical_country       : CountryCode              -- 29 Schengen states, CY, IE, or THIRD_COUNTRY
  zone_type              : Enum { OUTSIDE_SCHENGEN, EXTERNAL_BORDER_CHECKPOINT, TRANSIT_ZONE,
                                  INTERNAL_BORDER_ZONE, INSIDE_TERRITORY }
  legal_fiction_non_entry: Bool                     -- TRUE during Reg 2024/1356 Screening or Reg 2024/1348 Border Procedure
  internal_border_ctrl   : Map<CountryCode, Bool>   -- SBC Arts. 25-35 active temporary controls
  crossing_history       : List<BorderEvent>        -- IMMUTABLE ground-truth physical crossings (Lean P3!)
}
```
> **Crucial Lean P3 Distinction**: `SpatialState.crossing_history` records immutable **ground-truth historical facts** (actual physical entries/exits), strictly separated from `DatabaseState.ees_records` (which may contain missing exits, clerical errors, or post-hoc Art. 35 corrections/erasures).

### 3.5 Plane 5 — Administrative & Judicial Procedural State (`AdminProcState`)
```text
AdminProcState {
  pending_applications   : Set<ApplicationRecord>   -- visa, residence permit, renewal, LTR, asylum, ETIAS
  active_decisions       : Set<AdminDecision>       -- refusal, revocation, annulment, return decision, entry ban, transfer
  active_appeals         : Set<AppealRecord>        -- (decision_id, filed_at, auto_suspensive, judicial_stay_granted)
  sirene_consultations   : Set<SireneConsultation>  -- Reg 2018/1861 Arts. 27-30 / Reg 2018/1860 Arts. 9-12
                           -- (alert_ms, permit_ms, initiated_at, deadline_at, status: PENDING|RESOLVED_KEEP_PERMIT|RESOLVED_WITHDRAW)
  return_obligations     : Set<ReturnOrder>         -- Dir 2008/115 (voluntary_deadline, entry_ban_len, clock_started_at_exit)
}
```

### 3.6 Plane 6 — Multi-Database Shadow State (`DatabaseState`)
Each EU database maintains an **independent, explicitly timestamped view** so asynchronous drift, partial deletion, and identity-link conflicts are first-class states:
```text
DatabaseState {
  ees_file               : Option<EESIndividualFile>  -- entry/exit/refusal records, calc_90_180_days,
                                                      -- overstayer_flag, progressive_start_excluded, erased_flag, timestamps
  vis_records            : Set<VISRecord>             -- C-visas + upgraded Reg 2021/1134 D-visas/residence permits, status, timestamps
  sis_border_alerts      : Set<SISAlert24>            -- Reg 2018/1861 Art. 24 refusal alerts (issuing_ms, active, review_due, timestamps)
  sis_return_alerts      : Set<SISReturnAlert>        -- Reg 2018/1860 return alerts (issuing_ms, exit_confirmed, active, timestamps)
  sis_doc_alerts         : Set<SISObjectAlert38>      -- Reg 2018/1862 Art. 38 invalidated/stolen document alerts
  etias_record           : Option<ETIASRecord>        -- linked_passport_id, status, hit_flags, timestamps
  cir_identities         : Set<CIRIdentity>           -- Reg 2019/817-818 unified identity records
  mid_links              : Set<MIDLink>               -- (id_a, id_b, color: WHITE|YELLOW|GREEN|RED, verified, source_systems)
  eurodac_record         : Option<EurodacRecord>      -- Reg 2024/1358 biometric/asylum/screening presence (linked to CIR/MID)
  ecris_tcn_record       : Option<EcrisTcnRecord>     -- Reg 2019/816 criminal-record pointer (linked to CIR/MID)
  api_pnr_submissions    : Set<CarrierDataRecord>     -- Dir 2004/82/EC API & Dir 2016/681 PNR pre-border records
  sync_queue             : Set<PendingSyncMessage>    -- in-flight updates (source_sys, target_sys, visible_at)
}
```

---

## 4. Legal Operations Library (18 Formal State Transitions)

Every transition has signature:
$$\text{Transition} : \text{State} \times \text{Action} \to \text{Result}(\text{State}, \text{PreconditionViolation})$$

Every action instance carries a mandatory **Lawfulness Provenance Tag**:
```text
ActProvenance ∈ {
  LAWFUL_STATUTORY_ACT,        -- Strictly satisfies all statutory preconditions & authority scope
  UNLAWFUL_ADMIN_ACT,          -- Violates statutory precondition/jurisdiction (tracked separately!)
  DATA_ERROR_OR_OMISSION,      -- Technical/clerical DB error or missed mandatory update
  INTERPRETIVE_DISPUTE_BRANCH  -- Branch reflecting contested legal interpretation (explicitly flagged)
}
```
> **Search Discipline**: Primary discovery runs constrain all actors to `LAWFUL_STATUTORY_ACT` to find *true systemic legal conflicts*. Unlawful acts, data errors, and interpretive branches are toggled in separate diagnostic modes and NEVER merged into systemic-conflict statistics.

### Complete 18-Operation Specification Table

| # | Action | Actor / Authority | Primary Legal Basis | Core Preconditions (Lawful Mode) | Primary State & DB Delta | Commutativity / POR Class |
|---|---|---|---|---|---|---|
| 1 | `Issue` | Consulate / Immigration / ENU | Visa Code Arts. 24–25; ETIAS Art. 36; Dir 2024/1233; National Law | Pending valid application; statutory conditions met (or Art. 25/44 LTV derogation); SIS consultation cleared if Art. 24 hit | Adds `VALID` document; updates `VIS` / `ETIAS`; if residence permit/D-visa, triggers `EES` Art. 35(6) erasure obligation | `DOC_CREATE(ms, doc_type)` |
| 2 | `Refuse` | Consulate / Border / Immigration / ENU | SBC Art. 14; Visa Code Art. 32; ETIAS Art. 37 | Statutory refusal ground met; no overriding non-refoulement or Dir 2004/38 bar | Creates refusal `AdminDecision`; writes `EES` refusal / `VIS` / `ETIAS` record; opens appeal window | `DECISION_ADVERSE(ms)` |
| 3 | `Revoke` | Issuing / Competent MS Authority | Visa Code Art. 34(2); ETIAS Art. 41; Dir 2003/109 Art. 9; National Law | Conditions no longer met (*ex nunc*); competence over document | Marks doc `REVOKED_EX_NUNC` at `t_legal_effect`; queues `VIS`/`ETIAS` update; triggers derived-family cascade check (Dir 2003/86) | `DOC_TERM(doc_id)` |
| 4 | `Annul` | Competent MS Authority | Visa Code Art. 34(1); ETIAS Art. 40; National Law | Conditions not met at time of issuance (*ex tunc*) | Marks doc `ANNULLED_EX_TUNC` (`t_legal_effect <= t_issue`); queues `VIS`/`ETIAS` update; flags historical-stay reassessment | `DOC_TERM(doc_id)` |
| 5 | `Extend` | Competent MS Authority | Visa Code Art. 33; National Decree-Law | Force majeure / humanitarian / serious personal reasons (visa) or statutory blanket extension | Extends `valid_until` on doc; updates `VIS` (note: national decree-law extension may NOT propagate to `VIS`/`EES`!) | `DOC_MUTATE(doc_id)` |
| 6 | `Renew` | MS Immigration Authority | National Law; Dir 2003/109; Dir 2024/1233 | Timely renewal application (or grace period); substantive criteria met | Issues successor permit; supersedes old card; optionally closes pending `RENEWAL_RECEIPT`; updates `VIS` | `DOC_MUTATE(doc_id)` |
| 7 | `Enter` | Border Authority + Traveler | SBC Arts. 6, 8; Dir 2004/38 Art. 5; Reg 2024/1356 | At external border (or internal with controls); entry right permitted (or Art. 6(5) transit/humanitarian or non-refoulement); if screening/border proc, sets `legal_fiction_non_entry = true` | Updates `SpatialState` + appends immutable `crossing_history`; if not EES-exempt, writes `EES` entry record (`t_execution`) | `BORDER_MOVE` |
| 8 | `Exit` | Border Authority + Traveler | SBC Art. 8; EES Reg Art. 16; Reg 2018/1860 Art. 6 | Inside Schengen moving to `OUTSIDE_SCHENGEN` | Appends immutable `crossing_history`; closes open `EES` entry pair; triggers `SIS_RETURN` Art. 6 exit confirmation & starts `Ouhrami` entry-ban clock | `BORDER_MOVE` |
| 9 | `Apply` | Traveler → Competent Authority | Visa Code; ETIAS; Dir 2024/1233; Reg 2024/1348; National Law | Jurisdiction competent; required dossier/biometrics submitted | Adds `ApplicationRecord`; may issue `RENEWAL_RECEIPT` or `ASYLUM_DOC` (`sbc_art39_notified` parameterized by MS); may trigger `EURODAC`/`VIS` entry | `PROC_OPEN(ms)` |
| 10 | `Appeal` | Traveler → Admin Body / Court | SBC Art. 14(3); Visa Code Art. 32(3); Dir 2008/115 Art. 13; Reg 2024/1348 Art. 68 | Active adverse `AdminDecision` within national statutory appeal window | Adds `AppealRecord`; if national/EU rule provides automatic suspensive effect, suspends enforcement of target decision | `PROC_APPEAL(decision_id)` |
| 11 | `Suspend` | Court / Administrative Authority | Dir 2008/115 Art. 13(2); Reg 2024/1348 Art. 68; National Admin Proc | Pending appeal or interim-relief motion; statutory suspension threshold met | Sets `judicial_stay_granted = true` on decision; mandates suspension/deletion of associated `SIS` return/refusal alert (latency modeled via `t_db_visible`) | `PROC_SUSPEND(decision_id)` |
| 12 | `Correct` | Responsible MS Authority / eu-LISA | EES Reg Art. 35; SBC Art. 12; Reg 2018/1861 Art. 44; Reg 2019/817 Art. 32 | Rebuttal evidence / verified factual inaccuracy / MID yellow-link verification | Modifies `DatabaseState` record ONLY (`EES`/`VIS`/`SIS`/`MID`); **MUST NOT alter immutable `SpatialState.crossing_history`** (Lean P3!) | `DB_MAINTAIN(sys)` |
| 13 | `Delete` | Responsible MS Authority / System | EES Reg Arts. 34, 35(6); Reg 2018/1860 Art. 14; Reg 2018/1861 Art. 39 | Retention period expired, exempt status acquired (Art. 35(6)), exit confirmed, or underlying decision withdrawn | Marks DB record erased; queues propagation to `CIR`/`MID` (modeling potential orphaned-link lag!) | `DB_MAINTAIN(sys)` |
| 14 | `Alert` | N.SIS / SIRENE / Return Authority | Reg 2018/1861 Art. 24; Reg 2018/1860 Art. 3; Reg 2018/1862 Art. 38 | Underlying return decision, entry ban, public-policy threat, or invalidated travel document exists | Writes `SIS` alert; if traveler holds/applies for permit in another MS, opens mandatory `SireneConsultation` (Arts. 27–30); queues `ETIAS` automated hit | `DB_ALERT(ms)` |
| 15 | `WithdrawAlert` | Issuing N.SIS / SIRENE | Reg 2018/1861 Art. 40; Reg 2018/1860 Art. 14 | Underlying decision annulled/suspended/expired, SIRENE consultation resolved to delete, or EU citizenship/free-movement acquired | Deactivates `SIS` alert at `t_db_entry` → visible at `t_db_visible`; resolves linked `SireneConsultation` | `DB_ALERT(ms)` |
| 16 | `Synchronize` | eu-LISA / National Interfaces (ESP/CIR/MID) | Reg 2019/817; Reg 2019/818; EES Art. 8 | Non-empty `sync_queue` whose delivery time `<= current_clock` (or scheduled batch sync) | Advances `t_db_visible` across `EES`/`VIS`/`SIS`/`ETIAS`/`CIR`/`MID`; executes `MID` matching (may emit `YELLOW`/`RED` link); **MUST NOT create substantive entitlements** (Lean P4!) | `DB_SYNC` |
| 17 | `ChangePassport` | Traveler + Issuing Third Country / MS | ETIAS Art. 36; Visa Code Handbook; Reg 2018/1862 Art. 38 | Traveler acquires new travel document (expiry, full pages, loss/theft, dual nationality, or name change) | Adds new `PASSPORT`; old passport `EXPIRED` or `LOST_STOLEN_INVALIDATED`; auto-invalidates passport-bound `ETIAS`; tests visa-in-old-passport & `MID` link continuity | `DOC_IDENTITY` |
| 18 | `ChangeResidenceStatus` | Traveler + MS Authority / Statutory Event | Dir 2003/109 Art. 9(4); Dir 2004/38; Dir 2021/1883; Reg 2024/1347 | Statutory status transition (e.g., short-stay → resident; LTR MS-1 → LTR MS-2; marriage to EU citizen; sponsor permit loss; 12-month EU absence; naturalisation) | Mutates `identity_categories`, `stay_basis`, `ees_exempt`; triggers mandatory downstream duties (e.g., EES Art. 35(6) erasure, MS-1 LTR extinguishment, SIS Art. 40 deletion) | `STATUS_TRANS` |
| 19 | `PreBoardCheck` | Private Carrier (Airline / Ferry / Coach) | Dir 2001/51/EC; CISA Art. 26; Dir 2004/82/EC (API); Dir 2016/681 (PNR); *Touring Tours* C-412/17 | Traveler attempts boarding to Schengen external border (`t_pre_boarding_check`); carrier queries ETIAS/VIS carrier gateway + SBC Art. 39 doc rules (prohibited as systematic check on internal coach routes) | Either clears boarding (writes API/PNR record) OR issues *de facto* boarding denial **without** creating an EES refusal record or Charter Art. 47 judicial appeal notice (`DSP-001`) | `CARRIER_GATE` |

---

## 5. Dual Formal Mapping (Z3 SMT vs. Lean 4)

### 5.1 Z3 / SMT-LIB Encoding Strategy (Stage 5–6)
- **Bounded Model Checking (BMC) Unrolling**: State is unrolled across steps $s_0, s_1, \dots, s_k$ (`k = 2 → 10 → 20+`).
- **Finite-Domain BitVectors / EnumSorts**: `CountryCode` (parameterized to active symmetry-reduced subset of states in L1–L4, expandable to full 29+2 profile vectors in Stage 9–10), `DocType`, `LegalStatus`, `MIDLinkColor`, `ActProvenance`.
- **Quantifier-Free Linear Integer Arithmetic (QF_LIA)**: All 6 timestamps (`t_legal_effect`, ..., `t_execution`), 90/180 rolling-window sums (via difference constraints over bounded event slots), retention periods, SIRENE 10/14-day deadlines, unemployment 3/6-month windows.
- **Exact Separation of Ground Truth vs. DB View**: Separate SMT arrays/records for `crossing_history[i]` vs `ees_entry[i]`, enabling direct SMT queries for `ees_overstayer(s_k) ∧ ¬actual_overstayer(s_k)` (Engine D/E).

### 5.2 Lean 4 Formal Type Skeleton (Stage 8 Preview)
```lean
namespace LegalStateSpaceCore

structure EventTimestamps where
  t_legal_effect : Int
  t_decision     : Int
  t_service      : Int
  t_db_entry     : Int
  t_db_visible   : Int
  t_execution    : Int
  deriving DecidableEq, Repr

inductive ActProvenance
  | lawfulStatutory
  | unlawfulAdmin
  | dataError
  | interpretiveDispute (issueId : String)
  deriving DecidableEq, Repr

structure TransitionStep (State Action : Type) where
  action     : Action
  provenance : ActProvenance
  timestamps : EventTimestamps

class LegalTransitionSystem (State Action Entitlement Fact : Type) where
  precondition   : State → Action → Prop
  step           : State → Action → Option State
  entitlements   : State → Entitlement → Prop
  historicalFact : State → Fact → Prop
  isDbCorrection : Action → Prop
  isSyncAction   : Action → Prop
  independent    : Action → Action → State → Prop

end LegalStateSpaceCore
```
Notice how `LegalStateSpaceCore` cleanly separates the **domain-agnostic formal legal state-machine kernel** from the Schengen-specific instantiation (`SchengenState`, `SchengenAction`, `SchengenEntitlement`, `PhysicalCrossing`), directly supporting future migration to US Immigration, International Trade, and International Environmental Law while keeping Stage 4–10 laser-focused on Schengen!
