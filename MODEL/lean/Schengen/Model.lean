import Schengen.Calendar

namespace Schengen

structure Timestamps where
  effect : Nat
  decision : Nat
  service : Nat
  dbEntry : Nat
  visible : Nat
  execution : Nat
  application : Option Nat := none
  preBoard : Option Nat := none
  cutover : Option Nat := none
  deriving Repr, DecidableEq

def Timestamps.at (day : Nat) : Timestamps :=
  ⟨day, day, day, day, day, day, none, none, none⟩

def Timestamps.valid (t : Timestamps) (clock : Nat) : Bool :=
  decide (t.decision ≤ t.service ∧ t.decision ≤ t.dbEntry ∧
    t.dbEntry ≤ t.visible ∧ t.decision ≤ t.execution ∧ clock ≤ t.execution) &&
    t.application.all (· ≤ t.decision) &&
    t.preBoard.all (fun p => decide (clock ≤ p ∧ p ≤ t.execution))

structure Permit where
  validFrom : Nat
  validUntil : Nat
  deriving Repr, DecidableEq

structure LegalState where
  pendingApplication : Bool := false
  permit : Option Permit := none
  nationalResidence : Bool := false
  residentCategory : Bool := false
  deriving Repr, DecidableEq

def LegalState.permitValid (legal : LegalState) (day : Nat) : Bool :=
  legal.permit.any fun p => decide (p.validFrom ≤ day ∧ day ≤ p.validUntil)

structure EES where
  entryDay : Option Nat := none
  erased : Bool := false
  flag : Bool := false
  calcDays : Nat := 0
  lastUpdated : Option Nat := none
  eraseVisible : Option Nat := none
  cutover : Option Nat := none
  deriving Repr, DecidableEq

def EES.active (db : EES) : Bool := db.entryDay.isSome && !db.erased

def EES.reportsOverstay (db : EES) : Bool := db.active && db.flag

def EES.erase (db : EES) (day : Nat) : EES :=
  { db with erased := true, flag := false, lastUpdated := some day }

structure State where
  clock : Nat := 0
  entryHistory : Option Nat := none
  legal : LegalState := {}
  ees : EES := {}
  deriving Repr, DecidableEq

def initial : State := {}

inductive Action where
  | enter
  | apply
  | issue
  | changeResidenceStatus
  | correct
  | delete
  | synchronize
  deriving Repr, DecidableEq

structure Event where
  action : Action
  time : Timestamps
  lawful : Bool := true
  deriving Repr, DecidableEq

def Event.at (action : Action) (day : Nat) : Event := ⟨action, .at day, true⟩

def precondition (s : State) (e : Event) : Bool :=
  e.lawful && e.time.valid s.clock && (match e.action with
    | .enter => s.entryHistory.isNone
    | .apply => decide (s.clock ≤ e.time.application.getD e.time.decision)
    | .issue => s.legal.pendingApplication &&
        (!s.ees.active || erasureWithinModelDeadline e.time.decision e.time.visible)
    | .delete => s.ees.active &&
        (s.legal.nationalResidence || s.legal.permitValid e.time.execution)
    | .changeResidenceStatus | .correct | .synchronize => true)

def EES.synchronize (db : EES) (t : Timestamps) : EES :=
  let visible := db.eraseVisible.any (· ≤ t.execution)
  let updated := if visible then { db.erase t.execution with eraseVisible := none } else db
  let effectiveCutover := t.cutover.or db.cutover
  let updated := { updated with cutover := effectiveCutover }
  if effectiveCutover.all (· ≤ t.execution) && updated.active then
    match updated.entryDay with
    | none => updated
    | some entry =>
      let days := rollingDays [⟨(entry : Int), none⟩] (t.execution : Int)
      { updated with
        calcDays := days
        flag := updated.flag || decide (days > 90)
        lastUpdated := some t.execution }
  else updated

def advance (s : State) (e : Event) : State :=
  let t := e.time
  let next := { s with clock := t.execution }
  match e.action with
  | .enter =>
    let cutover := t.cutover.or s.ees.cutover
    let db := { s.ees with cutover }
    let db := if cutover.all (· ≤ t.execution) && !s.legal.nationalResidence then
      { db with
        entryDay := some t.execution
        calcDays := 1
        lastUpdated := some t.dbEntry
        erased := false
        flag := false }
      else db
    { next with entryHistory := some t.execution, ees := db }
  | .apply => { next with legal := { s.legal with pendingApplication := true } }
  | .issue =>
    let legal := { s.legal with
      pendingApplication := false
      nationalResidence := true
      permit := some ⟨t.effect, t.effect + 365⟩ }
    let db := if s.ees.active then { s.ees with eraseVisible := some t.visible } else s.ees
    { next with legal, ees := db }
  | .changeResidenceStatus =>
    { next with legal := { s.legal with nationalResidence := true, residentCategory := true } }
  | .correct => { next with ees := { s.ees with flag := false, lastUpdated := some t.dbEntry } }
  | .delete => { next with ees := s.ees.erase t.dbEntry }
  | .synchronize => { next with ees := s.ees.synchronize t }

def step (s : State) (e : Event) : Option State :=
  if precondition s e then some (advance s e) else none

def replay (s : State) (events : List Event) : Option State :=
  events.foldlM step s

def actualOverstay (s : State) : Bool :=
  match s.entryHistory with
  | none => false
  | some entry =>
    !s.legal.permitValid s.clock &&
      !(s.legal.nationalResidence && s.legal.permit.isNone) &&
      rollingDays [⟨(entry : Int), none⟩] (s.clock : Int) > 90

def anomaly (s : State) : Bool := s.ees.reportsOverstay && !actualOverstay s

end Schengen
