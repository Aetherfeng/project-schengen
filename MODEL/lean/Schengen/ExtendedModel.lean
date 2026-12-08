import Schengen.Calendar
import Schengen.Jurisdiction

namespace Schengen

/-- CIR/MID identity link status under Reg (EU) 2019/817 Arts. 28–33. -/
inductive MidLinkColor where
  | none
  | yellow  -- Art. 30 provisional link requiring manual verification (NEVER formal border refusal alone)
  | white   -- Art. 33 confirmed same identity (resolves yellow link)
  | green   -- Art. 31 confirmed different persons
  deriving Repr, DecidableEq

/-- Transport route modality for carrier liability (Dir 2001/51/EC & Touring Tours C-412/17). -/
inductive RouteMode where
  | externalAir
  | internalSchengenCoach
  | internalSchengenAir
  | internalSchengenFerry
  deriving Repr, DecidableEq

def RouteMode.isInternalSchengen : RouteMode → Bool
  | .externalAir => false
  | .internalSchengenCoach | .internalSchengenAir | .internalSchengenFerry => true

/-- Border / carrier outcome codes matching frozen v1.1 `SchengenOracle`. -/
inductive BorderOutcome where
  | none
  | admitted
  | admittedTransitArt6_5_a
  | admittedDir2004_38Art27Override
  | admittedNonRefoulementOverride
  | administrativeHoldMidYellow
  | refusedSisArt24
  | refusedDir2004_38Art27Threat
  | refusedBorderCheck
  | clearedBoarding
  | deniedBoardingCarrierLiability
  deriving Repr, DecidableEq

/-- Substantive legal state (strictly separated from IT database & carrier state). -/
structure ExtLegalState where
  isAnnexII : Bool := false
  euCitizen : Bool := false
  nonRefoulementShield : Bool := false
  -- Directive 2004/38 Art. 3(1) primary facts (McCarthy C-434/09 mobile-sponsor derivation)
  euSponsorNat : Option Jurisdiction := none
  euSponsorHost : Option Jurisdiction := none
  accompanyingEuSponsor : Bool := false
  familyLinkProven : Bool := false
  -- Active passport & biographical profile
  passportId : Nat := 1
  bioDrift : Bool := false
  -- Uniform Art. 39 residence permit
  rpIssuingMs : Option Jurisdiction := none
  rpValidFrom : Nat := 0
  rpValidUntil : Nat := 0
  rpRevoked : Bool := false
  -- EU Family Card (Dir 2004/38 Art. 10/20)
  euCardIssuingMs : Option Jurisdiction := none
  euCardArt39Notified : Bool := false
  euCardLinkedPassport : Nat := 1
  euCardValidFrom : Nat := 0
  euCardValidUntil : Nat := 0
  -- Uniform C-visa
  hasUniformVisaC : Bool := false
  visaValidFrom : Nat := 0
  visaValidUntil : Nat := 0
  -- Provisional renewal document (Probe 6)
  provisionalRegime : Option RenewalRegime := none
  provisionalIssuedDay : Nat := 0
  provisionalPairedExpiredCard : Bool := false
  provisionalDomesticCertIntact : Bool := false
  -- Judicial suspension (Probe 2)
  judicialSuspensionDecisionDay : Option Nat := none
  judicialSuspensionServiceDay : Option Nat := none
  -- Rolling short-stay days used in 180-day window
  shortStayDaysUsed : Nat := 0
  deriving Repr, DecidableEq

/-- Derived Directive 2004/38 Art. 3(1) entitlement (McCarthy C-434/09: sponsor must be mobile,
    traveler must accompany/join, and hold valid bound Art. 10/20 card or proven family link). -/
def ExtLegalState.euCardBoundValid (l : ExtLegalState) (day : Nat) : Bool :=
  l.euCardIssuingMs.isSome &&
    decide (l.euCardLinkedPassport = l.passportId) &&
    !l.bioDrift &&
    decide (l.euCardValidFrom ≤ day ∧ day ≤ l.euCardValidUntil)

def ExtLegalState.dir2004_38Derived (l : ExtLegalState) (day : Nat) : Bool :=
  match l.euSponsorNat, l.euSponsorHost with
  | some nat, some host =>
      nat.isEuMs && host.isEuMs && decide (nat ≠ host) &&
        l.accompanyingEuSponsor && (l.euCardBoundValid day || l.familyLinkProven)
  | _, _ => false

def ExtLegalState.hasValidUniformRp (l : ExtLegalState) (day : Nat) : Bool :=
  match l.rpIssuingMs with
  | some ms => ms.isFullSchengen && !l.rpRevoked &&
      decide (l.rpValidFrom ≤ day ∧ day ≤ l.rpValidUntil)
  | none => false

def ExtLegalState.hasValidUniformRpFrom (l : ExtLegalState) (ms : Jurisdiction) (day : Nat) : Bool :=
  l.hasValidUniformRp day && decide (l.rpIssuingMs = some ms)

def ExtLegalState.hasValidVisaC (l : ExtLegalState) (day : Nat) : Bool :=
  l.hasUniformVisaC && decide (l.visaValidFrom ≤ day ∧ day ≤ l.visaValidUntil)

def ExtLegalState.judicialSuspensionActive (l : ExtLegalState) (day : Nat) : Bool :=
  l.judicialSuspensionServiceDay.any (· ≤ day)

/-- Evaluates provisional renewal re-entry right for a border crossing at `borderMs` on `day`. -/
def ExtLegalState.provisionalReentryAllowed (l : ExtLegalState) (borderMs : Jurisdiction)
    (sameBcp : Bool) (day : Nat) : Bool :=
  match l.provisionalRegime with
  | none => false
  | some r =>
      let p := r.profile
      let withinCap := decide (l.provisionalIssuedDay ≤ day ∧
        day ≤ l.provisionalIssuedDay + p.maxValidityDays)
      let pairingOk := !p.requiresExpiredCardPairing || l.provisionalPairedExpiredCard
      l.provisionalDomesticCertIntact && withinCap && pairingOk &&
        if p.annex22Notified then borderMs.isFullSchengen
        else if p.directHomeBcpOnly then
          decide (borderMs = p.issuingMs) && (!p.requiresSameBcp || sameBcp)
        else false

/-- Interoperable EU IT database & carrier-gate state (strictly separated from `ExtLegalState`). -/
structure ExtSystemState where
  -- SIS Art. 24 refusal alert & Art. 28 SIRENE prior consultation
  sisAlertActive : Bool := false
  sisIssuingMs : Option Jurisdiction := none
  sisPendingArt28Consult : Bool := false
  sisDeletionVisibleDay : Option Nat := none
  -- ETIAS authorization bound to single passport version (Reg 2018/1240 Art. 36)
  etiasIssued : Bool := false
  etiasBoundPassport : Nat := 1
  etiasValidUntil : Nat := 365
  -- CIR/MID identity link color (Reg 2019/817 Arts. 28–33)
  midLink : MidLinkColor := .none
  -- EES presence & calculated days (for Probe 4 all-pair commutativity)
  eesActive : Bool := false
  eesErased : Bool := false
  eesCalcDays : Nat := 0
  eesPendingErase : Bool := false
  -- Last border / carrier decision
  lastOutcome : BorderOutcome := .none
  sbcArt14RefusalRecorded : Bool := false
  deriving Repr, DecidableEq

def ExtSystemState.etiasValid (sys : ExtSystemState) (passportId : Nat) (day : Nat) : Bool :=
  sys.etiasIssued && decide (sys.etiasBoundPassport = passportId) && decide (day ≤ sys.etiasValidUntil)

structure ExtState where
  clock : Nat := 0
  legal : ExtLegalState := {}
  sys : ExtSystemState := {}
  /-- Legislative-fix feature flags for P8 unbounded elimination proofs:
      default `false` matches current positive EU law (frozen v1.1). -/
  patchSisArt40IncludesSuspension : Bool := false
  patchCarrierRecognizesNonArt39EuCards : Bool := false
  deriving Repr, DecidableEq

inductive ExtAction where
  | issueSisAlert (ms : Jurisdiction)
  | resolveArt28Consult (ms : Jurisdiction) (maintainAlert : Bool)
  | suspendDecision (ms : Jurisdiction) (serviceDay : Nat)
  | syncSis (ms : Jurisdiction)
  | renewPassportTranslit (newPassportId : Nat)
  | correctMidToWhite
  | revokePermit (ms : Jurisdiction)
  | changeResidenceStatus (grantResident : Bool)
  | syncEes
  | exitSchengen
  | enterBorder (borderMs : Jurisdiction) (transitToIssuingMs : Bool)
      (art27Threat : Bool) (sameBcp : Bool) (hasNationalAlertAtBorder : Bool)
  | preBoardCheck (destMs : Jurisdiction) (route : RouteMode)
      (reintroducedArt25 : Bool) (carrierStrictArt39Gate : Bool)
  deriving Repr, DecidableEq

structure ExtEvent where
  action : ExtAction
  day : Nat
  deriving Repr, DecidableEq

def extPrecondition (s : ExtState) (e : ExtEvent) : Bool :=
  decide (s.clock ≤ e.day) &&
    match e.action with
    | .issueSisAlert ms => ms.isFullSchengen
    | .resolveArt28Consult ms _ =>
        s.sys.sisPendingArt28Consult && decide (s.sys.sisIssuingMs = some ms)
    | .suspendDecision ms serviceDay =>
        decide (e.day ≤ serviceDay) &&
        (decide (s.sys.sisIssuingMs = some ms) || decide (s.legal.rpIssuingMs = some ms))
    | .syncSis ms => ms.isFullSchengen
    | .renewPassportTranslit newId => decide (s.legal.passportId < newId)
    | .correctMidToWhite => decide (s.sys.midLink = .yellow)
    | .revokePermit ms => s.legal.hasValidUniformRpFrom ms e.day
    | .changeResidenceStatus _ => true
    | .syncEes => true
    | .exitSchengen => true
    | .enterBorder borderMs _ _ _ _ => borderMs.isFullSchengen
    | .preBoardCheck destMs route reintroducedArt25 _ =>
        destMs.isFullSchengen &&
        (!route.isInternalSchengen || reintroducedArt25)

def extAdvance (s : ExtState) (e : ExtEvent) : ExtState :=
  let day := e.day
  let base := { s with clock := day }
  match e.action with
  | .issueSisAlert ms =>
      -- Reg 2018/1861 Art. 28: auto-detect valid uniform RP in another MS -> pending consultation
      let hasOtherMsRp := match s.legal.rpIssuingMs with
        | some rpMs => s.legal.hasValidUniformRp day && decide (rpMs ≠ ms)
        | none => false
      if hasOtherMsRp then
        { base with sys := { s.sys with
            sisAlertActive := false
            sisIssuingMs := some ms
            sisPendingArt28Consult := true } }
      else
        { base with sys := { s.sys with
            sisAlertActive := true
            sisIssuingMs := some ms
            sisPendingArt28Consult := false } }
  | .resolveArt28Consult _ maintainAlert =>
      { base with sys := { s.sys with
          sisAlertActive := maintainAlert
          sisPendingArt28Consult := false } }
  | .suspendDecision _ serviceDay =>
      let legal' := { s.legal with
        judicialSuspensionDecisionDay := some day
        judicialSuspensionServiceDay := some serviceDay }
      -- Current law (patch=false): SIS Art. 40(1)(a) omits "suspended" -> alert stays active!
      -- Patched law (patch=true): Art. 40(1)(a) amended to include "suspended" -> delete alert on service!
      let sys' :=
        if s.patchSisArt40IncludesSuspension && decide (serviceDay ≤ day) then
          { s.sys with sisAlertActive := false, sisDeletionVisibleDay := some serviceDay }
        else if s.patchSisArt40IncludesSuspension then
          { s.sys with sisDeletionVisibleDay := some serviceDay }
        else s.sys
      { base with legal := legal', sys := sys' }
  | .syncSis _ =>
      let delReady := s.sys.sisDeletionVisibleDay.any (· ≤ day)
      let sys' := if delReady then
        { s.sys with sisAlertActive := false, sisDeletionVisibleDay := none }
      else s.sys
      { base with sys := sys' }
  | .renewPassportTranslit newId =>
      let legal' := { s.legal with passportId := newId, bioDrift := true }
      let mid' := if s.sys.eesActive || s.sys.etiasIssued then MidLinkColor.yellow else s.sys.midLink
      { base with legal := legal', sys := { s.sys with midLink := mid' } }
  | .correctMidToWhite =>
      { base with
        legal := { s.legal with bioDrift := false }
        sys := { s.sys with midLink := .white, etiasBoundPassport := s.legal.passportId } }
  | .revokePermit _ =>
      { base with
        legal := { s.legal with rpRevoked := true }
        sys := { s.sys with eesPendingErase := false } }
  | .changeResidenceStatus grantResident =>
      -- Matches frozen v1.1 `SchengenOracle._step_change_residence_status` & `status_change_leaves_database_as_is`:
      -- modifies substantive legal status ONLY, leaving `s.sys` (EES/SIS/MID) untouched.
      if grantResident then
        { base with
          legal := { s.legal with rpRevoked := false, rpIssuingMs := s.legal.rpIssuingMs.or (some .msA),
                                  rpValidUntil := max s.legal.rpValidUntil (day + 365) } }
      else
        { base with
          legal := { s.legal with rpRevoked := true } }
  | .syncEes =>
      let sys' :=
        if s.sys.eesPendingErase && s.sys.eesActive then
          { s.sys with eesActive := false, eesErased := true, eesPendingErase := false }
        else if s.sys.eesActive && !s.sys.eesErased then
          { s.sys with eesCalcDays := s.sys.eesCalcDays + 1 }
        else s.sys
      { base with sys := sys' }
  | .exitSchengen =>
      let intact' := match s.legal.provisionalRegime with
        | some r => s.legal.provisionalDomesticCertIntact && !r.profile.exitExtinguishesDomesticCert
        | none => false
      { base with legal := { s.legal with provisionalDomesticCertIntact := intact' } }
  | .enterBorder borderMs transitToIssuingMs art27Threat sameBcp hasNationalAlert =>
      -- Apply patched synchronous SIS deletion if suspension service day has arrived
      let sisActive :=
        if s.patchSisArt40IncludesSuspension && s.legal.judicialSuspensionActive day then false
        else s.sys.sisAlertActive
      let dir2004 := s.legal.dir2004_38Derived day
      let hasArt39Rp := s.legal.hasValidUniformRp day
      let transitOverride :=
        transitToIssuingMs && hasArt39Rp && !hasNationalAlert &&
        decide (s.legal.rpIssuingMs ≠ some borderMs)
      let provOk := s.legal.provisionalReentryAllowed borderMs sameBcp day
      let visaOk := s.legal.hasValidVisaC day
      let etiasOk := s.legal.isAnnexII && s.sys.etiasValid s.legal.passportId day &&
                     decide (s.legal.shortStayDaysUsed < 90)
      let outcome : BorderOutcome :=
        if s.legal.nonRefoulementShield then .admittedNonRefoulementOverride
        else if s.legal.euCitizen then .admitted
        else if sisActive && dir2004 then
          if art27Threat then .refusedDir2004_38Art27Threat
          else .admittedDir2004_38Art27Override
        else if sisActive && transitOverride then .admittedTransitArt6_5_a
        else if sisActive then .refusedSisArt24
        else if decide (s.sys.midLink = .yellow) &&
                (dir2004 || hasArt39Rp || visaOk || provOk || s.legal.isAnnexII) then
          -- Reg (EU) 2019/817 Arts. 1(2) & 29: unverified MID yellow triggers administrative
          -- verification hold, NEVER a formal refusal of entry.
          .administrativeHoldMidYellow
        else if dir2004 || hasArt39Rp || provOk || visaOk || etiasOk then .admitted
        else .refusedBorderCheck
      let art14 := match outcome with
        | .refusedSisArt24 | .refusedDir2004_38Art27Threat | .refusedBorderCheck => true
        | _ => false
      { base with sys := { s.sys with
          sisAlertActive := sisActive
          lastOutcome := outcome
          sbcArt14RefusalRecorded := art14 } }
  | .preBoardCheck _ _ _ carrierStrictArt39Gate =>
      let dir2004 := s.legal.dir2004_38Derived day
      let hasArt39Doc :=
        s.legal.hasValidUniformRp day ||
        (s.legal.euCardBoundValid day && s.legal.euCardArt39Notified)
      let visaOk := s.legal.hasValidVisaC day
      let etiasOk := s.legal.isAnnexII && s.sys.etiasValid s.legal.passportId day &&
                     decide (s.legal.shortStayDaysUsed < 90)
      let dir2004Unblocked :=
        dir2004 && (!carrierStrictArt39Gate || s.patchCarrierRecognizesNonArt39EuCards)
      let cleared := s.legal.euCitizen || hasArt39Doc || visaOk || etiasOk || dir2004Unblocked
      let outcome := if cleared then BorderOutcome.clearedBoarding
                     else BorderOutcome.deniedBoardingCarrierLiability
      -- Carrier denial creates NO SBC Art. 14 written refusal record!
      { base with sys := { s.sys with lastOutcome := outcome, sbcArt14RefusalRecorded := false } }

def extStep (s : ExtState) (e : ExtEvent) : Option ExtState :=
  if extPrecondition s e then some (extAdvance s e) else none

def extReplay (s : ExtState) (events : List ExtEvent) : Option ExtState :=
  events.foldlM extStep s

end Schengen
