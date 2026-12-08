import Init

namespace Schengen

/-- Days elapsed after the start, including the end day. -/
def calendarDays (start finish : Nat) : Nat := finish - start

/-- The frozen model implements this calendar proxy for the working-day ceiling. -/
def erasureWithinModelDeadline (decision visible : Nat) : Bool :=
  decide (decision ≤ visible ∧ calendarDays decision visible ≤ 7)

/-- Monday is day 0. The holiday list is supplied explicitly. -/
def workingDay (holidays : List Nat) (day : Nat) : Bool :=
  day % 7 < 5 && !holidays.contains day

def workingDays (holidays : List Nat) (start finish : Nat) : Nat :=
  ((List.range (calendarDays start finish)).filter fun offset =>
    workingDay holidays (start + offset + 1)).length

theorem workingDays_le_calendarDays (holidays : List Nat) (start finish : Nat) :
    workingDays holidays start finish ≤ calendarDays start finish := by
  unfold workingDays
  simpa using (List.length_filter_le
    (fun offset => workingDay holidays (start + offset + 1))
    (List.range (calendarDays start finish)))

theorem erasureDeadline_iff (decision visible : Nat) :
    erasureWithinModelDeadline decision visible = true ↔
      decision ≤ visible ∧ visible ≤ decision + 7 := by
  simp only [erasureWithinModelDeadline, decide_eq_true_eq, calendarDays]
  omega

/-- A longer calendar interval can still contain only five working days. -/
theorem holiday_changes_deadline :
    workingDays [7] 0 8 = 5 ∧ erasureWithinModelDeadline 0 8 = false := by decide

structure Interval where
  entry : Int
  exit : Option Int
  deriving Repr, DecidableEq

def Interval.contains (interval : Interval) (day : Int) : Bool :=
  decide (interval.entry ≤ day) && interval.exit.all (fun finish => decide (day ≤ finish))

/-- Count distinct occupied days, including both endpoints, in the 180-day window. -/
def rollingDays (intervals : List Interval) (atDay : Int) : Nat :=
  ((List.range 180).filter fun (offset : Nat) =>
    intervals.any fun interval => interval.contains (atDay - (offset : Int))).length

theorem rollingDays_le_180 (intervals : List Interval) (atDay : Int) :
    rollingDays intervals atDay ≤ 180 := by
  unfold rollingDays
  simpa using (List.length_filter_le
    (fun (offset : Nat) => intervals.any fun interval => interval.contains (atDay - (offset : Int)))
    (List.range 180))

theorem duplicate_interval_no_double_count (interval : Interval) (atDay : Int) :
    rollingDays [interval, interval] atDay = rollingDays [interval] atDay := by
  unfold rollingDays
  simp

theorem day_90_91_cutoff :
    rollingDays [⟨0, none⟩] 89 = 90 ∧ rollingDays [⟨0, none⟩] 90 = 91 := by decide

end Schengen
