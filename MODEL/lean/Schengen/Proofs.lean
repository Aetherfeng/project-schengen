import Schengen.Model

namespace Schengen

theorem successful_step_precondition {s result : State} {e : Event}
    (h : step s e = some result) : precondition s e = true := by
  unfold step at h
  split at h
  · assumption
  · contradiction

theorem successful_step_update {s result : State} {e : Event}
    (h : step s e = some result) : result = advance s e := by
  simpa [step, successful_step_precondition h] using h.symm

theorem successful_step_clock {s result : State} {e : Event}
    (h : step s e = some result) : result.clock = e.time.execution := by
  rw [successful_step_update h]
  cases action : e.action <;> simp [advance, action]
  all_goals split <;> rfl

/-- Synchronization can change data while preserving the legal state and the crossing fact. -/
theorem synchronize_preserves_legal_and_history {s result : State} {t : Timestamps}
    (h : step s ⟨.synchronize, t, true⟩ = some result) :
    result.legal = s.legal ∧ result.entryHistory = s.entryHistory := by
  rw [successful_step_update h]
  exact ⟨rfl, rfl⟩

theorem correction_preserves_legal_and_history {s result : State} {t : Timestamps}
    (h : step s ⟨.correct, t, true⟩ = some result) :
    result.legal = s.legal ∧ result.entryHistory = s.entryHistory := by
  rw [successful_step_update h]
  exact ⟨rfl, rfl⟩

theorem deletion_preserves_legal_and_history {s result : State} {t : Timestamps}
    (h : step s ⟨.delete, t, true⟩ = some result) :
    result.legal = s.legal ∧ result.entryHistory = s.entryHistory := by
  rw [successful_step_update h]
  exact ⟨rfl, rfl⟩

theorem application_opens_pending_but_grants_no_residence {s result : State} {t : Timestamps}
    (h : step s ⟨.apply, t, true⟩ = some result) :
    result.legal.pendingApplication = true ∧ result.legal.permit = s.legal.permit ∧
      result.legal.nationalResidence = s.legal.nationalResidence := by
  rw [successful_step_update h]
  exact ⟨rfl, rfl, rfl⟩

theorem issuance_grants_residence_and_queues_erasure {s result : State} {t : Timestamps}
    (h : step s ⟨.issue, t, true⟩ = some result) (active : s.ees.active = true) :
    result.legal.pendingApplication = false ∧ result.legal.nationalResidence = true ∧
      result.legal.permit = some ⟨t.effect, t.effect + 365⟩ ∧
      result.ees.entryDay = s.ees.entryDay ∧ result.ees.erased = s.ees.erased ∧
      result.ees.eraseVisible = some t.visible := by
  rw [successful_step_update h]
  simp [advance, active]

theorem status_change_leaves_database_as_is {s result : State} {t : Timestamps}
    (h : step s ⟨.changeResidenceStatus, t, true⟩ = some result) :
    result.legal.nationalResidence = true ∧ result.legal.residentCategory = true ∧
      result.ees = s.ees := by
  rw [successful_step_update h]
  exact ⟨rfl, rfl, rfl⟩

/-- Accepted same-execution-time application and EES correction commute. -/
theorem application_correction_commute {s a b ab ba : State} {ta tb : Timestamps}
    (sameTick : ta.execution = tb.execution)
    (ha : step s ⟨.apply, ta, true⟩ = some a)
    (hb : step s ⟨.correct, tb, true⟩ = some b)
    (hab : step a ⟨.correct, tb, true⟩ = some ab)
    (hba : step b ⟨.apply, ta, true⟩ = some ba) : ab = ba := by
  rw [successful_step_update hab, successful_step_update hba,
    successful_step_update ha, successful_step_update hb]
  simp [advance, sameTick]

def synchronizeDeleteSetup : List Event :=
  [.at .enter 0, .at .changeResidenceStatus 5]

theorem synchronize_delete_counterexample :
    ∃ reachable ab ba,
      replay initial synchronizeDeleteSetup = some reachable ∧
      replay reachable [.at .synchronize 10, .at .delete 10] = some ab ∧
      replay reachable [.at .delete 10, .at .synchronize 10] = some ba ∧
      ab.ees.calcDays = 11 ∧ ba.ees.calcDays = 1 ∧ ab ≠ ba := by
  let reachable := (replay initial synchronizeDeleteSetup).getD initial
  let ab := (replay reachable [.at .synchronize 10, .at .delete 10]).getD initial
  let ba := (replay reachable [.at .delete 10, .at .synchronize 10]).getD initial
  exact ⟨reachable, ab, ba, by decide⟩

def probe1Events (entry application effect decision service dbEntry visible evalDay : Nat) :
    List Event :=
  [ .at .enter entry, .at .apply application,
    ⟨.issue, ⟨effect, decision, service, dbEntry, visible, service, none, none, none⟩, true⟩,
    ⟨.changeResidenceStatus,
      ⟨effect, decision, service, service, service, service, none, none, none⟩, true⟩,
    .at .synchronize evalDay ]

set_option maxRecDepth 4096 in
theorem probe1_reaches_anomaly :
    ∃ result,
      replay initial (probe1Events 0 1 1 90 90 90 91 90) = some result ∧
      result.legal.nationalResidence = true ∧ result.ees.eraseVisible = some 91 ∧
      result.ees.calcDays = 91 ∧ anomaly result = true := by
  let result := (replay initial (probe1Events 0 1 1 90 90 90 91 90)).getD initial
  exact ⟨result, by decide⟩

set_option maxRecDepth 4096 in
theorem probe1_erasure_control :
    ∃ result,
      replay initial (probe1Events 0 1 1 90 90 90 91 91) = some result ∧
      result.legal.nationalResidence = true ∧ result.ees.erased = true ∧
      anomaly result = false := by
  let result := (replay initial (probe1Events 0 1 1 90 90 90 91 91)).getD initial
  exact ⟨result, by decide⟩

end Schengen
