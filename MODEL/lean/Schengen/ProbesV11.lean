import Schengen.ExtendedModel

namespace Schengen

/-! # Formal Verification of Frozen v1.1 Probes 2, 3, 4 (All Pairs), 5, and 6 + P7 Rights Protection -/

/-! ## Probe 2: SIS Suspension Sync-Lag Refusal, SBC Art. 6(5)(a) Transit Override & Art. 28 Consultation -/

def probe2Init : ExtState := {
  clock := 0
  legal := {
    isAnnexII := true
    rpIssuingMs := some .msA
    rpValidFrom := 0
    rpValidUntil := 365
    rpRevoked := true
  }
  sys := {
    sisAlertActive := true
    sisIssuingMs := some .msB
  }
}

/-- Probe 2 witness: MS_B issues SIS alert; judicial suspension is served at day 5;
    under current SIS Art. 40(1)(a) (omitting "suspended"), alert persists and MS_C refuses entry. -/
theorem probe2_reaches_sis_suspension_refusal :
    ∃ result,
      extReplay probe2Init
        [ ⟨.suspendDecision .msB 5, 2⟩,
          ⟨.syncSis .msC, 6⟩,
          ⟨.enterBorder .msC false false true false, 10⟩ ] = some result ∧
      result.legal.judicialSuspensionActive 10 = true ∧
      result.sys.sisAlertActive = true ∧
      result.sys.lastOutcome = .refusedSisArt24 := by
  let r := (extReplay probe2Init
    [ ⟨.suspendDecision .msB 5, 2⟩,
      ⟨.syncSis .msC, 6⟩,
      ⟨.enterBorder .msC false false true false, 10⟩ ]).getD probe2Init
  exact ⟨r, by decide⟩

/-- P7 Protection Theorem (SBC Art. 6(5)(a)): For ANY state where a traveler holds a valid
    uniform Art. 39 RP issued by another MS (`rpIssuingMs = some rpMs`, `rpMs ≠ borderMs`),
    is transiting directly to `rpMs`, and has NO national alert at `borderMs`,
    `enterBorder` MUST NOT emit `refusedSisArt24` (admits under Art. 6(5)(a) or higher override). -/
theorem p7_sbc_art6_5_a_transit_never_refused_sis (s : ExtState) (borderMs rpMs : Jurisdiction)
    (day : Nat) (art27Threat sameBcp : Bool) (result : ExtState)
    (hStep : extStep s ⟨.enterBorder borderMs true art27Threat sameBcp false, day⟩ = some result)
    (hRp : s.legal.hasValidUniformRpFrom rpMs day = true)
    (hDiff : rpMs ≠ borderMs)
    (hNoDirThreat : !(s.legal.dir2004_38Derived day && art27Threat) = true) :
    result.sys.lastOutcome ≠ .refusedSisArt24 ∧
    result.sys.lastOutcome ≠ .refusedBorderCheck := by
  unfold extStep at hStep
  split at hStep
  · rename_i hPre
    injection hStep with hEq
    subst hEq
    have hRpValid : s.legal.hasValidUniformRp day = true := by
      unfold ExtLegalState.hasValidUniformRpFrom at hRp
      exact (Bool.and_eq_true _ _).mp hRp |>.1
    have hRpMs : s.legal.rpIssuingMs = some rpMs := by
      unfold ExtLegalState.hasValidUniformRpFrom at hRp
      exact of_decide_eq_true ((Bool.and_eq_true _ _).mp hRp |>.2)
    have hNe : s.legal.rpIssuingMs ≠ some borderMs := by
      rw [hRpMs]
      intro h
      injection h with hEqMs
      exact hDiff hEqMs
    simp only [extAdvance, hRpValid, hNe, decide_true, Bool.not_false, Bool.and_true,
      Bool.true_and, Bool.true_or, Bool.or_true]
    cases s.legal.nonRefoulementShield <;> cases s.legal.euCitizen <;>
      cases s.patchSisArt40IncludesSuspension <;> cases s.legal.judicialSuspensionActive day <;>
      cases s.sys.sisAlertActive <;> cases s.sys.midLink <;>
      cases hDir : s.legal.dir2004_38Derived day <;> cases hThr : art27Threat <;>
      simp_all
  · cases hStep

/-- P7 Protection Theorem (Reg 2018/1861 Art. 28): Issuing a SIS Art. 24 alert from `ms`
    against a traveler holding a valid Art. 39 RP in another MS (`rpMs ≠ ms`) MUST automatically
    defer activation into `sisPendingArt28Consult = true` with `sisAlertActive = false`. -/
theorem p7_art28_prior_consultation_blocks_unilateral_sis (s : ExtState) (ms rpMs : Jurisdiction)
    (day : Nat) (result : ExtState)
    (hStep : extStep s ⟨.issueSisAlert ms, day⟩ = some result)
    (hRp : s.legal.hasValidUniformRpFrom rpMs day = true)
    (hDiff : rpMs ≠ ms) :
    result.sys.sisAlertActive = false ∧ result.sys.sisPendingArt28Consult = true := by
  unfold extStep at hStep
  split at hStep
  · injection hStep with hEq
    subst hEq
    have hRpValid : s.legal.hasValidUniformRp day = true :=
      ((Bool.and_eq_true _ _).mp hRp).1
    have hRpMs : s.legal.rpIssuingMs = some rpMs :=
      of_decide_eq_true ((Bool.and_eq_true _ _).mp hRp).2
    simp [extAdvance, hRpMs, hRpValid, hDiff]
  · cases hStep

/-! ## Probe 3: Passport Transliteration Drift, ETIAS Art. 36 & CIR/MID Yellow/White Links -/

def probe3Init : ExtState := {
  clock := 0
  legal := {
    isAnnexII := true
    passportId := 1
    bioDrift := false
    shortStayDaysUsed := 10
  }
  sys := {
    eesActive := true
    etiasIssued := true
    etiasBoundPassport := 1
    etiasValidUntil := 365
    midLink := .none
  }
}

/-- Probe 3 witness: Passport renewal with transliteration drift invalidates ETIAS passport binding
    and raises MID YELLOW link, causing administrative verification hold (not formal refusal);
    subsequent `correctMidToWhite` resolves to MID WHITE (Art. 33) and admits smoothly. -/
theorem probe3_mid_yellow_hold_and_white_resolution :
    ∃ holdState clearedState,
      extReplay probe3Init
        [ ⟨.renewPassportTranslit 2, 5⟩,
          ⟨.enterBorder .msA false false true false, 10⟩ ] = some holdState ∧
      holdState.sys.midLink = .yellow ∧
      holdState.sys.lastOutcome = .administrativeHoldMidYellow ∧
      holdState.sys.sbcArt14RefusalRecorded = false ∧
      extReplay holdState
        [ ⟨.correctMidToWhite, 12⟩,
          ⟨.enterBorder .msA false false true false, 13⟩ ] = some clearedState ∧
      clearedState.sys.midLink = .white ∧
      clearedState.sys.lastOutcome = .admitted := by
  let h := (extReplay probe3Init
    [ ⟨.renewPassportTranslit 2, 5⟩,
      ⟨.enterBorder .msA false false true false, 10⟩ ]).getD probe3Init
  let c := (extReplay h
    [ ⟨.correctMidToWhite, 12⟩,
      ⟨.enterBorder .msA false false true false, 13⟩ ]).getD probe3Init
  exact ⟨h, c, by decide⟩

/-- P7 Protection Theorem (Reg 2019/817 Arts. 1(2) & 29): When a traveler with substantive
    Annex II / residence / Dir 2004/38 right encounters an unverified MID YELLOW link
    with NO active SIS alert, the border outcome is NEVER a formal refusal of entry. -/
theorem p7_mid_yellow_never_formal_refusal_for_annex2 (s : ExtState) (borderMs : Jurisdiction)
    (day : Nat) (tr art27 sameBcp natAlert : Bool) (result : ExtState)
    (hStep : extStep s ⟨.enterBorder borderMs tr art27 sameBcp natAlert, day⟩ = some result)
    (hAnnex2 : s.legal.isAnnexII = true)
    (hNoSis : s.sys.sisAlertActive = false)
    (hYellow : s.sys.midLink = .yellow) :
    result.sys.sbcArt14RefusalRecorded = false ∧
    result.sys.lastOutcome ≠ .refusedBorderCheck ∧
    result.sys.lastOutcome ≠ .refusedSisArt24 := by
  unfold extStep at hStep
  split at hStep
  · injection hStep with hEq
    subst hEq
    simp only [extAdvance, hAnnex2, hNoSis, hYellow, decide_true, Bool.or_true, Bool.true_and,
      Bool.false_and, Bool.and_false, ite_self]
    cases s.legal.nonRefoulementShield <;> cases s.legal.euCitizen <;> simp
  · cases hStep

/-! ## Probe 4 (P5 Complete): All 3 Remaining Non-Commuting Action Pairs from Reachable States -/

def probe4Init : ExtState := {
  clock := 5
  legal := {
    rpIssuingMs := some .msA
    rpValidFrom := 0
    rpValidUntil := 365
    rpRevoked := false
  }
  sys := {
    eesActive := true
    eesErased := false
    eesCalcDays := 5
    eesPendingErase := true
  }
}

/-- Pair 1: `(Revoke, ChangeResidenceStatus(true))` does not commute from reachable state. -/
theorem p5_revoke_changeStatus_non_commutative :
    ∃ ab ba,
      extReplay probe4Init [⟨.revokePermit .msA, 10⟩, ⟨.changeResidenceStatus true, 10⟩] = some ab ∧
      extReplay probe4Init [⟨.changeResidenceStatus true, 10⟩, ⟨.revokePermit .msA, 10⟩] = some ba ∧
      ab.legal.rpRevoked = false ∧ ba.legal.rpRevoked = true ∧ ab ≠ ba := by
  let ab := (extReplay probe4Init [⟨.revokePermit .msA, 10⟩, ⟨.changeResidenceStatus true, 10⟩]).getD probe4Init
  let ba := (extReplay probe4Init [⟨.changeResidenceStatus true, 10⟩, ⟨.revokePermit .msA, 10⟩]).getD probe4Init
  exact ⟨ab, ba, by decide⟩

/-- Pair 2: `(Revoke, Synchronize(EES))` does not commute from reachable state. -/
theorem p5_revoke_syncEes_non_commutative :
    ∃ ab ba,
      extReplay probe4Init [⟨.revokePermit .msA, 10⟩, ⟨.syncEes, 10⟩] = some ab ∧
      extReplay probe4Init [⟨.syncEes, 10⟩, ⟨.revokePermit .msA, 10⟩] = some ba ∧
      ab.sys.eesErased = false ∧ ba.sys.eesErased = true ∧ ab ≠ ba := by
  let ab := (extReplay probe4Init [⟨.revokePermit .msA, 10⟩, ⟨.syncEes, 10⟩]).getD probe4Init
  let ba := (extReplay probe4Init [⟨.syncEes, 10⟩, ⟨.revokePermit .msA, 10⟩]).getD probe4Init
  exact ⟨ab, ba, by decide⟩

/-- Control Pair (Matching Frozen v1.1 Probe 4 `UNSAT` Control):
    For EVERY state `s`, ANY `grantResident : Bool`, and ANY `day ≥ s.clock`,
    `(Synchronize(EES), ChangeResidenceStatus)` ALWAYS commutes because `ChangeResidenceStatus`
    modifies substantive legal status only while `Synchronize(EES)` modifies database state only. -/
theorem p5_syncEes_changeStatus_commute (s : ExtState) (grantResident : Bool) (day : Nat)
    (hClock : s.clock ≤ day) :
    extReplay s [⟨.syncEes, day⟩, ⟨.changeResidenceStatus grantResident, day⟩] =
    extReplay s [⟨.changeResidenceStatus grantResident, day⟩, ⟨.syncEes, day⟩] := by
  cases grantResident <;>
    simp [extReplay, extStep, extPrecondition, extAdvance, hClock]

/-! ## Probe 5: Carrier Pre-Boarding Gate (*Ryanair* C-754/18, *McCarthy* C-434/09,
    *Commission v Spain* C-503/03, *Touring Tours* C-412/17) -/

def probe5RyanairInit : ExtState := {
  clock := 0
  legal := {
    euSponsorNat := some .msB
    euSponsorHost := some .ie
    accompanyingEuSponsor := true
    euCardIssuingMs := some .ie
    euCardArt39Notified := false
    euCardLinkedPassport := 1
    euCardValidFrom := 0
    euCardValidUntil := 365
    passportId := 1
  }
}

/-- Probe 5 witness (*Ryanair* C-754/18 vs Dir 2001/51/EC): Mobile EU sponsor + accompanying TCN
    holding valid non-Art.-39 IE Art. 10/20 card has derived Dir 2004/38 right yet is denied
    boarding under strict Art. 39 carrier gate with ZERO SBC Art. 14 written refusal record. -/
theorem probe5_ryanair_carrier_denial :
    ∃ result,
      extStep probe5RyanairInit ⟨.preBoardCheck .msA .externalAir false true, 10⟩ = some result ∧
      probe5RyanairInit.legal.dir2004_38Derived 10 = true ∧
      result.sys.lastOutcome = .deniedBoardingCarrierLiability ∧
      result.sys.sbcArt14RefusalRecorded = false := by
  let r := (extStep probe5RyanairInit ⟨.preBoardCheck .msA .externalAir false true, 10⟩).getD probe5RyanairInit
  exact ⟨r, by decide⟩

/-- P7 Protection Theorem (*McCarthy* C-434/09): A static EU sponsor (`nat = host`) OR an
    unaccompanied cardholder NEVER derives Directive 2004/38 Art. 3(1) free-movement entitlement. -/
theorem p7_mccarthy_static_or_unaccompanied_never_derives_dir2004_38 (l : ExtLegalState) (day : Nat)
    (hFail : (l.euSponsorNat = l.euSponsorHost) ∨ l.accompanyingEuSponsor = false) :
    l.dir2004_38Derived day = false := by
  unfold ExtLegalState.dir2004_38Derived
  cases hN : l.euSponsorNat <;> cases hH : l.euSponsorHost <;> simp
  rcases hFail with hEq | hUnacc
  · rw [hN, hH] at hEq
    injection hEq with hEqJ
    simp [hEqJ]
  · simp [hUnacc]

/-- P7 Protection Theorem (*Commission v Spain* C-503/03 & Dir 2004/38 Art. 27):
    A genuine derived Dir 2004/38 beneficiary facing a routine SIS Art. 24 alert WITHOUT
    an individualized Art. 27 genuine/present public-policy threat MUST be admitted. -/
theorem p7_commission_v_spain_art27_sis_override (s : ExtState) (borderMs : Jurisdiction)
    (day : Nat) (tr sameBcp natAlert : Bool) (result : ExtState)
    (hStep : extStep s ⟨.enterBorder borderMs tr false sameBcp natAlert, day⟩ = some result)
    (hDir : s.legal.dir2004_38Derived day = true)
    (hNoNonRef : s.legal.nonRefoulementShield = false)
    (hNotEu : s.legal.euCitizen = false)
    (hSis : s.sys.sisAlertActive = true)
    (hNoPatch : s.patchSisArt40IncludesSuspension = false) :
    result.sys.lastOutcome = .admittedDir2004_38Art27Override := by
  unfold extStep at hStep
  split at hStep
  · injection hStep with hEq
    subst hEq
    simp [extAdvance, hDir, hNoNonRef, hNotEu, hSis, hNoPatch]
  · cases hStep

/-- P7 Protection Theorem (*Touring Tours* C-412/17): On ALL internal Schengen routes
    (COACH, AIR, FERRY) without reintroduced SBC Art. 25 controls, `preBoardCheck` is unlawful
    (`extStep` returns `none`). -/
theorem p7_touring_tours_bars_internal_carrier_checks (s : ExtState) (destMs : Jurisdiction)
    (route : RouteMode) (day : Nat) (strictGate : Bool)
    (hInt : route.isInternalSchengen = true) :
    extStep s ⟨.preBoardCheck destMs route false strictGate, day⟩ = none := by
  simp [extStep, extPrecondition, hInt]

/-! ## Probe 6: 7-Regime Multi-Country Renewal Asymmetry (DE, FR, IT, ES, PL, HU) -/

def makeProbe6State (r : RenewalRegime) (paired : Bool) : ExtState := {
  clock := 0
  legal := {
    provisionalRegime := some r
    provisionalIssuedDay := 0
    provisionalPairedExpiredCard := paired
    provisionalDomesticCertIntact := true
  }
}

/-- Probe 6 Hub Asymmetry: Identically situated renewing TCN at day 30 is admitted via third-MS
    Schengen hub `msB` under `DE §81(4)` & `FR récépissé`, yet REFUSED via hub under `IT ricevuta`,
    `ES autorización de regreso`, `DE §81(3)`, `PL stempel`, and `HU ITJI`. -/
theorem probe6_hub_reentry_asymmetry_all_7_regimes :
    (makeProbe6State .de81_4 true).legal.provisionalReentryAllowed .msB true 30 = true ∧
    (makeProbe6State .frRecepisse true).legal.provisionalReentryAllowed .msB true 30 = true ∧
    (makeProbe6State .itRicevuta true).legal.provisionalReentryAllowed .msB true 30 = false ∧
    (makeProbe6State .esRegreso true).legal.provisionalReentryAllowed .msB true 30 = false ∧
    (makeProbe6State .de81_3 false).legal.provisionalReentryAllowed .msB true 30 = false ∧
    (makeProbe6State .plStempel true).legal.provisionalReentryAllowed .msB true 30 = false ∧
    (makeProbe6State .huItji true).legal.provisionalReentryAllowed .msB true 30 = false := by
  decide

/-- Probe 6 Direct National Border vs Cap/Same-BCP Precision:
    - `ES` allows direct Spanish border at day 90, refuses at day 91 (RD 1155/2024 Art. 5 90-day cap).
    - `IT` allows direct Italian same-BCP at day 30, refuses different Italian BCP (Nota 400/C/2006). -/
theorem probe6_es_90d_cap_and_it_same_bcp :
    (makeProbe6State .esRegreso true).legal.provisionalReentryAllowed .es true 90 = true ∧
    (makeProbe6State .esRegreso true).legal.provisionalReentryAllowed .es true 91 = false ∧
    (makeProbe6State .itRicevuta true).legal.provisionalReentryAllowed .it true 30 = true ∧
    (makeProbe6State .itRicevuta true).legal.provisionalReentryAllowed .it false 30 = false := by
  decide

/-- Probe 6 Causal Split (`HU` Btátv. 20. § (5) vs `PL` Art. 108):
    Exiting Schengen extinguishes `HU_ITJI` domestic certificate (`false`) while preserving
    `PL_STEMPEL` domestic certificate (`true`). -/
theorem probe6_hu_exit_surrender_vs_pl_preservation :
    ∃ rHu rPl,
      extStep (makeProbe6State .huItji true) ⟨.exitSchengen, 10⟩ = some rHu ∧
      extStep (makeProbe6State .plStempel true) ⟨.exitSchengen, 10⟩ = some rPl ∧
      rHu.legal.provisionalDomesticCertIntact = false ∧
      rPl.legal.provisionalDomesticCertIntact = true := by
  let rHu := (extStep (makeProbe6State .huItji true) ⟨.exitSchengen, 10⟩).getD (makeProbe6State .huItji true)
  let rPl := (extStep (makeProbe6State .plStempel true) ⟨.exitSchengen, 10⟩).getD (makeProbe6State .plStempel true)
  exact ⟨rHu, rPl, by decide⟩

end Schengen
