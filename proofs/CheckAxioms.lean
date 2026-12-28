import Lean.Elab.Command
import Lean.Util.CollectAxioms
import Keymaker

open Lean Elab Command

-- Audit every policy theorem when the module grows.
run_cmd do
  let allowed := [``propext, ``Quot.sound, ``Classical.choice]
  let mut checked : Nat := 0
  for (name, info) in (← getEnv).constants.toList do
    if (`Keymaker).isPrefixOf name && info.isTheorem then
      checked := checked + 1
      for axiomName in ← collectAxioms name do
        unless allowed.contains axiomName do
          throwError m!"{name} depends on unexpected axiom {axiomName}"
  if checked == 0 then
    throwError "no Keymaker theorems found"
  logInfo m!"audited axioms for {checked} Keymaker theorems"
