import Init

namespace Schengen

/-- Normative precedence hierarchy (EU primary law > directly applicable EU regulation >
    EU international agreement > EU directive direct effect > national law). -/
inductive NormTier where
  | nationalLaw
  | euDirectiveDirect
  | euIntlAgreement
  | euRegulation
  | euCharterPrimary
  deriving Repr, DecidableEq

def NormTier.rank : NormTier → Nat
  | .nationalLaw => 1
  | .euDirectiveDirect => 2
  | .euIntlAgreement => 3
  | .euRegulation => 4
  | .euCharterPrimary => 5

def NormTier.overrides (high low : NormTier) : Bool :=
  decide (low.rank < high.rank)

theorem charter_overrides_all_lower (t : NormTier) (h : t ≠ .euCharterPrimary) :
    NormTier.euCharterPrimary.overrides t = true := by
  cases t <;> simp_all [NormTier.overrides, NormTier.rank]

theorem regulation_overrides_national :
    NormTier.euRegulation.overrides .nationalLaw = true := by decide

/-- Typed jurisdiction universe for frozen v1.1 + Stage-1 multi-country proofs.
    Note: abstract bilateral registry entries (e.g. `THIRD-BILAT`) are NOT inhabitants
    of `Jurisdiction` by construction, preventing non-territorial reification at compile time. -/
inductive Jurisdiction where
  | msA
  | msB
  | msC
  | de
  | fr
  | it
  | es
  | pl
  | hu
  | ie
  | cy
  | externalThird
  deriving Repr, DecidableEq

def Jurisdiction.isFullSchengen : Jurisdiction → Bool
  | .msA | .msB | .msC | .de | .fr | .it | .es | .pl | .hu => true
  | .ie | .cy | .externalThird => false

def Jurisdiction.isEuMs : Jurisdiction → Bool
  | .externalThird => false
  | _ => true

def Jurisdiction.issuesArt39UniformPermit (j : Jurisdiction) : Bool :=
  j.isFullSchengen

def Jurisdiction.dir2004_38Applies (j : Jurisdiction) : Bool :=
  j.isEuMs

theorem external_not_schengen : Jurisdiction.externalThird.isFullSchengen = false := rfl

theorem ie_eu_but_not_full_schengen :
    Jurisdiction.ie.isEuMs = true ∧ Jurisdiction.ie.isFullSchengen = false := ⟨rfl, rfl⟩

theorem cy_eu_but_not_full_schengen :
    Jurisdiction.cy.isEuMs = true ∧ Jurisdiction.cy.isFullSchengen = false := ⟨rfl, rfl⟩

/-- Seven audited European provisional renewal regimes from frozen v1.1 Probe 6
    (anchored in DG HOME Annex 22 dated 11/08/2026 & national statutes). -/
inductive RenewalRegime where
  | de81_4        -- DE § 81(4) AufenthG Fiktionsbescheinigung (Annex 22 notified, paired w/ expired card)
  | de81_3        -- DE § 81(3) AufenthG initial/late fiction (no prior expired card, no re-entry)
  | frRecepisse   -- FR récépissé de renouvellement + expired card (Annex 22 notified)
  | itRicevuta    -- IT TUI Art. 5(9-bis) + Nota 400/C/2006 (direct same Italian BCP only, no hub transit)
  | esRegreso     -- ES RD 1155/2024 Art. 5 autorización de regreso (max 90d, direct Spanish BCP only)
  | plStempel     -- PL Art. 108 Ustawa o cudzoziemcach passport stamp (domestic only; preserved on exit)
  | huItji        -- HU 2024 Btátv. 20. § (5) ITJI (domestic only; surrendered & extinguished on exit)
  deriving Repr, DecidableEq

structure RegimeProfile where
  issuingMs : Jurisdiction
  annex22Notified : Bool
  requiresExpiredCardPairing : Bool
  directHomeBcpOnly : Bool
  requiresSameBcp : Bool
  maxValidityDays : Nat
  exitExtinguishesDomesticCert : Bool
  hasPriorExpiredPermit : Bool
  deriving Repr, DecidableEq

def RenewalRegime.profile : RenewalRegime → RegimeProfile
  | .de81_4      => ⟨.de, true,  true,  false, false, 180, false, true⟩
  | .de81_3      => ⟨.de, false, false, false, false, 180, false, false⟩
  | .frRecepisse => ⟨.fr, true,  true,  false, false, 180, false, true⟩
  | .itRicevuta  => ⟨.it, false, true,  true,  true,  180, false, true⟩
  | .esRegreso   => ⟨.es, false, false, true,  false,  90, false, true⟩
  | .plStempel   => ⟨.pl, false, false, false, false, 180, false, true⟩
  | .huItji      => ⟨.hu, false, false, false, false, 180, true,  true⟩

theorem hu_extinguishes_while_pl_preserves :
    RenewalRegime.huItji.profile.exitExtinguishesDomesticCert = true ∧
    RenewalRegime.plStempel.profile.exitExtinguishesDomesticCert = false := ⟨rfl, rfl⟩

theorem es_regreso_90day_cap :
    RenewalRegime.esRegreso.profile.maxValidityDays = 90 := rfl

theorem it_ricevuta_requires_same_bcp :
    RenewalRegime.itRicevuta.profile.directHomeBcpOnly = true ∧
    RenewalRegime.itRicevuta.profile.requiresSameBcp = true := ⟨rfl, rfl⟩

end Schengen
