import Schengen

/-!
# Axiom & Soundness Audit (`CheckAxioms.lean`)

Prints the Lean 4 kernel axiom footprint of every key theorem across the entire
`Schengen` proof library (original Codex `Calendar` / `Proofs` baseline plus
Stage 1 `Jurisdiction` / `ProbesV11` / `UnboundedP8`).

Verification invariant:
- ZERO occurrences of `sorryAx`
- ZERO custom axioms (only standard Lean 4 kernel axioms `propext`, `Quot.sound`,
  `Classical.choice`, or empty `[]`)
-/

-- Calendar & Rolling 90/180
#print axioms Schengen.workingDays_le_calendarDays
#print axioms Schengen.erasureDeadline_iff
#print axioms Schengen.holiday_changes_deadline
#print axioms Schengen.rollingDays_le_180
#print axioms Schengen.duplicate_interval_no_double_count
#print axioms Schengen.day_90_91_cutoff

-- Normative Hierarchy & Typed Jurisdictions
#print axioms Schengen.charter_overrides_all_lower
#print axioms Schengen.regulation_overrides_national
#print axioms Schengen.external_not_schengen
#print axioms Schengen.ie_eu_but_not_full_schengen
#print axioms Schengen.cy_eu_but_not_full_schengen
#print axioms Schengen.hu_extinguishes_while_pl_preserves
#print axioms Schengen.es_regreso_90day_cap
#print axioms Schengen.it_ricevuta_requires_same_bcp

-- Original Probe 1 + Probe 4 Baseline (Codex)
#print axioms Schengen.successful_step_clock
#print axioms Schengen.synchronize_preserves_legal_and_history
#print axioms Schengen.correction_preserves_legal_and_history
#print axioms Schengen.deletion_preserves_legal_and_history
#print axioms Schengen.application_correction_commute
#print axioms Schengen.synchronize_delete_counterexample
#print axioms Schengen.probe1_reaches_anomaly
#print axioms Schengen.probe1_erasure_control

-- Frozen v1.1 Probes 2–6 + P5 All-Pair Non-Commutativity + P7 Higher-Rights Overrides
#print axioms Schengen.probe2_reaches_sis_suspension_refusal
#print axioms Schengen.p7_sbc_art6_5_a_transit_never_refused_sis
#print axioms Schengen.p7_art28_prior_consultation_blocks_unilateral_sis
#print axioms Schengen.probe3_mid_yellow_hold_and_white_resolution
#print axioms Schengen.p7_mid_yellow_never_formal_refusal_for_annex2
#print axioms Schengen.p5_revoke_changeStatus_non_commutative
#print axioms Schengen.p5_revoke_syncEes_non_commutative
#print axioms Schengen.p5_syncEes_changeStatus_commute
#print axioms Schengen.probe5_ryanair_carrier_denial
#print axioms Schengen.p7_mccarthy_static_or_unaccompanied_never_derives_dir2004_38
#print axioms Schengen.p7_commission_v_spain_art27_sis_override
#print axioms Schengen.p7_touring_tours_bars_internal_carrier_checks
#print axioms Schengen.probe6_hub_reentry_asymmetry_all_7_regimes
#print axioms Schengen.probe6_es_90d_cap_and_it_same_bcp
#print axioms Schengen.probe6_hu_exit_surrender_vs_pl_preservation

-- Unbounded Trace Invariants (P1–P4), Parametric Reachability (P6), & Legislative-Fix Elimination (P8)
#print axioms Schengen.p1_replay_clock_monotone
#print axioms Schengen.p3_replay_history_immutable
#print axioms Schengen.p2_p4_db_only_trace_preserves_legal_and_history
#print axioms Schengen.p6_sis_suspension_parametric
#print axioms Schengen.p8_ees_realtime_erasure_eliminates_day91_unbounded
#print axioms Schengen.p8_sis_art40_suspension_patch_eliminates_probe2_unbounded
#print axioms Schengen.p8_carrier_recognition_eliminates_ryanair_denial_unbounded
#print axioms Schengen.p8_uniform_annex22_eliminates_probe6_asymmetry_unbounded
