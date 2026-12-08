import Lean.Data.Json
import Schengen

open Lean Schengen

private def outcomeToString : BorderOutcome → String
  | .none => "NONE"
  | .admitted => "ADMITTED"
  | .admittedTransitArt6_5_a => "ADMITTED_TRANSIT_SBC_ART6_5_A"
  | .admittedDir2004_38Art27Override => "ADMITTED_DIR2004_38_ART27_OVERRIDE"
  | .admittedNonRefoulementOverride => "ADMITTED_NON_REFOULEMENT_OVERRIDE"
  | .administrativeHoldMidYellow => "ADMINISTRATIVE_HOLD_MID_YELLOW"
  | .refusedSisArt24 => "REFUSED_SIS_ART24"
  | .refusedDir2004_38Art27Threat => "REFUSED_DIR2004_38_ART27_THREAT"
  | .refusedBorderCheck => "REFUSED_BORDER_CHECK"
  | .clearedBoarding => "CLEARED_BOARDING"
  | .deniedBoardingCarrierLiability => "DENIED_BOARDING_CARRIER_LIABILITY"

private def regimeName : RenewalRegime → String
  | .de81_4 => "DE_81_4"
  | .de81_3 => "DE_81_3"
  | .frRecepisse => "FR_RECEPISSE_RENEWAL"
  | .itRicevuta => "IT_RICEVUTA"
  | .esRegreso => "ES_AUTORIZACION_REGRESO"
  | .plStempel => "PL_STEMPEL"
  | .huItji => "HU_ITJI"

private def projectProbe2 : Except String Json := do
  -- Primary witness: MS-A valid RP + MS-B SIS Art. 24 + judicial suspension served at Day 10 -> MS-C ordinary border refusal
  let init : ExtState := {
    clock := 0
    legal := {
      rpIssuingMs := some .msA
      rpValidFrom := 0
      rpValidUntil := 365
    }
    sys := {
      sisAlertActive := true
      sisIssuingMs := some .msB
    }
  }
  let some refused := extReplay init [
    ⟨.suspendDecision .msB 10, 8⟩,
    ⟨.enterBorder .msC false false false false, 12⟩
  ] | throw "probe2 primary replay failed"
  let some transitAdmitted := extReplay init [
    ⟨.suspendDecision .msB 10, 8⟩,
    ⟨.enterBorder .msC true false false false, 12⟩
  ] | throw "probe2 transit replay failed"
  let some patched := extReplay { init with patchSisArt40IncludesSuspension := true } [
    ⟨.suspendDecision .msB 10, 8⟩,
    ⟨.syncSis .msB, 10⟩,
    ⟨.enterBorder .msC false false false false, 12⟩
  ] | throw "probe2 patched replay failed"
  return Json.mkObj [
    ("primary_outcome", toJson (outcomeToString refused.sys.lastOutcome)),
    ("primary_judicial_suspension_active", toJson (refused.legal.judicialSuspensionActive 12)),
    ("primary_ms_a_permit_valid", toJson (refused.legal.hasValidUniformRpFrom .msA 12)),
    ("transit_outcome", toJson (outcomeToString transitAdmitted.sys.lastOutcome)),
    ("patched_sis_art40_outcome", toJson (outcomeToString patched.sys.lastOutcome))
  ]

private def projectProbe3 : Except String Json := do
  let init : ExtState := {
    clock := 0
    legal := {
      isAnnexII := true
      passportId := 1
      shortStayDaysUsed := 10
    }
    sys := {
      etiasIssued := true
      etiasBoundPassport := 1
      etiasValidUntil := 365
      eesActive := true
    }
  }
  let some locked := extReplay init [
    ⟨.renewPassportTranslit 2, 10⟩,
    ⟨.enterBorder .msA false false false false, 15⟩
  ] | throw "probe3 locked replay failed"
  let some resolved := extReplay init [
    ⟨.renewPassportTranslit 2, 10⟩,
    ⟨.correctMidToWhite, 12⟩,
    ⟨.enterBorder .msA false false false false, 15⟩
  ] | throw "probe3 resolved replay failed"
  return Json.mkObj [
    ("locked_outcome", toJson (outcomeToString locked.sys.lastOutcome)),
    ("locked_has_yellow_mid", toJson (decide (locked.sys.midLink = .yellow))),
    ("locked_etias_valid", toJson (locked.sys.etiasValid locked.legal.passportId 15)),
    ("locked_formal_refusal_recorded", toJson locked.sys.sbcArt14RefusalRecorded),
    ("resolved_outcome", toJson (outcomeToString resolved.sys.lastOutcome)),
    ("resolved_mid_white", toJson (decide (resolved.sys.midLink = .white)))
  ]

private def projectProbe4Pairs : Except String Json := do
  -- Pair 1: (Revoke, ChangeResidenceStatus)
  let initRC : ExtState := {
    clock := 0
    legal := { rpIssuingMs := some .msA, rpValidFrom := 0, rpValidUntil := 365 }
    sys := { eesActive := true, eesCalcDays := 1 }
  }
  let some rcAB := extReplay initRC [⟨.revokePermit .msA, 10⟩, ⟨.changeResidenceStatus true, 10⟩]
    | throw "probe4 RC AB failed"
  let some rcBA := extReplay initRC [⟨.changeResidenceStatus true, 10⟩, ⟨.revokePermit .msA, 10⟩]
    | throw "probe4 RC BA failed"

  -- Pair 2: (Revoke, Synchronize)
  let initRS : ExtState := {
    clock := 0
    legal := { rpIssuingMs := some .msA, rpValidFrom := 0, rpValidUntil := 365 }
    sys := { eesActive := true, eesPendingErase := true, eesCalcDays := 1 }
  }
  let some rsAB := extReplay initRS [⟨.revokePermit .msA, 10⟩, ⟨.syncEes, 10⟩]
    | throw "probe4 RS AB failed"
  let some rsBA := extReplay initRS [⟨.syncEes, 10⟩, ⟨.revokePermit .msA, 10⟩]
    | throw "probe4 RS BA failed"

  -- Pair 3 (control check): (Synchronize, ChangeResidenceStatus) with no pending erasure -> commutes
  let initSC : ExtState := {
    clock := 0
    legal := { rpIssuingMs := some .msA, rpValidFrom := 0, rpValidUntil := 365 }
    sys := { eesActive := true, eesPendingErase := false, eesCalcDays := 1 }
  }
  let some scAB := extReplay initSC [⟨.syncEes, 10⟩, ⟨.changeResidenceStatus true, 10⟩]
    | throw "probe4 SC AB failed"
  let some scBA := extReplay initSC [⟨.changeResidenceStatus true, 10⟩, ⟨.syncEes, 10⟩]
    | throw "probe4 SC BA failed"

  return Json.mkObj [
    ("revoke_change_states_equal", toJson (decide (rcAB = rcBA))),
    ("revoke_sync_states_equal", toJson (decide (rsAB = rsBA))),
    ("revoke_sync_ab_erased", toJson rsAB.sys.eesErased),
    ("revoke_sync_ba_erased", toJson rsBA.sys.eesErased),
    ("sync_change_no_pending_states_equal", toJson (decide (scAB = scBA)))
  ]

private def projectProbe5 : Except String Json := do
  -- Primary witness: Ryanair C-754/18 (IE Art. 10 card, non-Art.-39 notified, mobile FR sponsor in IE, accompanying -> DE)
  let initRyanair : ExtState := {
    clock := 0
    legal := {
      euSponsorNat := some .fr
      euSponsorHost := some .ie
      accompanyingEuSponsor := true
      euCardIssuingMs := some .ie
      euCardArt39Notified := false
      euCardLinkedPassport := 1
      euCardValidFrom := 0
      euCardValidUntil := 365
    }
    sys := {}
  }
  let some denied := extStep initRyanair ⟨.preBoardCheck .de .externalAir false true, 20⟩
    | throw "probe5 ryanair denied failed"
  let some patched := extStep { initRyanair with patchCarrierRecognizesNonArt39EuCards := true }
      ⟨.preBoardCheck .de .externalAir false true, 20⟩
    | throw "probe5 ryanair patched failed"
  -- McCarthy C-434/09 static sponsor (FR in FR) -> no Dir 2004/38 derived right
  let initMcCarthy : ExtState := {
    clock := 0
    legal := {
      euSponsorNat := some .fr
      euSponsorHost := some .fr
      accompanyingEuSponsor := true
      euCardIssuingMs := some .ie
      euCardArt39Notified := false
      euCardLinkedPassport := 1
      euCardValidFrom := 0
      euCardValidUntil := 365
    }
    sys := {}
  }
  -- Touring Tours C-412/17: internal Schengen coach without Art. 25 reintroduction -> precondition false (step = none)
  let touringStep := extStep initRyanair ⟨.preBoardCheck .de .internalSchengenCoach false true, 20⟩
  -- Commission v Spain C-503/03: routine SIS alert without Art. 27 threat -> overridden at border
  let some spainOverride := extStep { initRyanair with sys := { sisAlertActive := true, sisIssuingMs := some .es } }
      ⟨.enterBorder .de false false false false, 20⟩
    | throw "probe5 spain override failed"
  return Json.mkObj [
    ("ryanair_outcome", toJson (outcomeToString denied.sys.lastOutcome)),
    ("ryanair_dir2004_38_derived", toJson (denied.legal.dir2004_38Derived 20)),
    ("ryanair_sbc_art14_recorded", toJson denied.sys.sbcArt14RefusalRecorded),
    ("ryanair_patched_outcome", toJson (outcomeToString patched.sys.lastOutcome)),
    ("mccarthy_dir2004_38_derived", toJson (initMcCarthy.legal.dir2004_38Derived 20)),
    ("touring_tours_internal_coach_rejected", toJson touringStep.isNone),
    ("commission_v_spain_override_outcome", toJson (outcomeToString spainOverride.sys.lastOutcome))
  ]

private def projectProbe6 : Except String Json := do
  let allRegimes : List RenewalRegime :=
    [.de81_4, .de81_3, .frRecepisse, .itRicevuta, .esRegreso, .plStempel, .huItji]
  let mut matrixCells : List Json := []
  for r in allRegimes do
    let p := r.profile
    let paired := match r with | .de81_3 => false | _ => true
    for direct in [true, false] do
      let borderMs := if direct then p.issuingMs else .msC
      let init : ExtState := {
        clock := 0
        legal := {
          provisionalRegime := some r
          provisionalIssuedDay := 10
          provisionalPairedExpiredCard := paired
          provisionalDomesticCertIntact := true
        }
        sys := {}
      }
      let some exited := extStep init ⟨.exitSchengen, 20⟩ | throw "probe6 exit failed"
      let some entered := extStep exited ⟨.enterBorder borderMs false false true false, 30⟩
        | throw "probe6 enter failed"
      let allowed := decide (entered.sys.lastOutcome = .admitted)
      matrixCells := matrixCells ++ [Json.mkObj [
        ("regime", toJson (regimeName r)),
        ("direct_issuing_ms_border", toJson direct),
        ("has_prior_expired_permit", toJson paired),
        ("lean_reentry_allowed", toJson allowed),
        ("lean_outcome", toJson (outcomeToString entered.sys.lastOutcome))
      ]]

  -- 4 Precision differential checks matching frozen v1.1 Probe 6
  let itState : ExtState := {
    clock := 0
    legal := {
      provisionalRegime := some .itRicevuta
      provisionalIssuedDay := 10
      provisionalPairedExpiredCard := true
      provisionalDomesticCertIntact := true
    }
  }
  let some itDiffBcp := extStep itState ⟨.enterBorder .it false false false false, 30⟩
    | throw "it diff bcp failed"

  let esState : ExtState := {
    clock := 0
    legal := {
      provisionalRegime := some .esRegreso
      provisionalIssuedDay := 10
      provisionalPairedExpiredCard := true
      provisionalDomesticCertIntact := true
    }
  }
  let some esDay105 := extStep esState ⟨.enterBorder .es false false true false, 105⟩
    | throw "es day 105 failed"

  let plState : ExtState := {
    clock := 0
    legal := {
      provisionalRegime := some .plStempel
      provisionalIssuedDay := 10
      provisionalPairedExpiredCard := true
      provisionalDomesticCertIntact := true
    }
  }
  let some plExit := extStep plState ⟨.exitSchengen, 20⟩ | throw "pl exit failed"

  let huState : ExtState := {
    clock := 0
    legal := {
      provisionalRegime := some .huItji
      provisionalIssuedDay := 10
      provisionalPairedExpiredCard := true
      provisionalDomesticCertIntact := true
    }
  }
  let some huExit := extStep huState ⟨.exitSchengen, 20⟩ | throw "hu exit failed"

  return Json.mkObj [
    ("regime_matrix_14_cells", toJson matrixCells),
    ("precision_checks", Json.mkObj [
      ("IT_RICEVUTA_DIFFERENT_BCP", toJson (decide (itDiffBcp.sys.lastOutcome = .admitted))),
      ("ES_AUTORIZACION_REGRESO_DAY_95_EXPIRED", toJson (decide (esDay105.sys.lastOutcome = .admitted))),
      ("PL_STEMPEL_POST_EXIT_CERTIFICATE_INTACT", toJson plExit.legal.provisionalDomesticCertIntact),
      ("HU_ITJI_POST_EXIT_CERTIFICATE_INTACT", toJson huExit.legal.provisionalDomesticCertIntact)
    ])
  ]

def main : IO Unit := do
  let res : Except String Json := do
    let p2 ← projectProbe2
    let p3 ← projectProbe3
    let p4 ← projectProbe4Pairs
    let p5 ← projectProbe5
    let p6 ← projectProbe6
    return Json.mkObj [
      ("probe_2", p2),
      ("probe_3", p3),
      ("probe_4_extended", p4),
      ("probe_5", p5),
      ("probe_6", p6)
    ]
  match res with
  | .ok j => IO.println j.compress
  | .error msg => throw (IO.userError msg)
