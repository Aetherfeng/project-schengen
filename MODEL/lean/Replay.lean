import Lean.Data.Json
import Schengen

open Lean Schengen

def parseEvent (encoded : String) : Except String Event := do
  let name :: ticks := encoded.splitOn ":" | throw "missing action"
  let action ← match name with
    | "ENTER" => pure Action.enter
    | "APPLY" => pure Action.apply
    | "ISSUE" => pure Action.issue
    | "CHANGE_RESIDENCE_STATUS" => pure Action.changeResidenceStatus
    | "CORRECT" => pure Action.correct
    | "DELETE" => pure Action.delete
    | "SYNCHRONIZE" => pure Action.synchronize
    | _ => throw s!"unsupported action: {name}"
  let [effect, decision, service, dbEntry, visible, execution] ← ticks.mapM
    (fun tick => match tick.toNat? with
      | some value => pure value
      | none => throw s!"invalid tick: {tick}") |
    throw "expected six nonnegative timestamps"
  return ⟨action, ⟨effect, decision, service, dbEntry, visible, execution, none, none, none⟩, true⟩

def projection (s : State) : Json :=
  Json.mkObj [
    ("clock", toJson s.clock),
    ("history_entry", toJson s.entryHistory),
    ("pending", toJson s.legal.pendingApplication),
    ("national_residence", toJson s.legal.nationalResidence),
    ("permit_valid", toJson (s.legal.permitValid s.clock)),
    ("resident_category", toJson s.legal.residentCategory),
    ("ees_entry", toJson s.ees.entryDay),
    ("ees_erased", toJson s.ees.erased),
    ("ees_last_updated", toJson s.ees.lastUpdated),
    ("ees_calc_days", toJson s.ees.calcDays),
    ("erase_visible", toJson s.ees.eraseVisible),
    ("ees_reports_overstayer", toJson s.ees.reportsOverstay),
    ("actual_overstayer", toJson (actualOverstay s)) ]

def runProjection (events : List String) : Except String (List Json) := do
  let events ← events.mapM parseEvent
  let (_, states) ← events.foldlM (fun (s, states) event => do
    let some next := step s event | throw s!"transition rejected: {repr event}"
    return (next, projection next :: states)) (initial, [projection initial])
  return states.reverse

def main (args : List String) : IO Unit :=
  match runProjection args with
  | .ok states => IO.println (toJson states).compress
  | .error msg => throw (IO.userError msg)
