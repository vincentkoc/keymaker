import Keymaker

open Keymaker

def outcomeFromCase : String → Option MutationOutcome
  | "confirmed" => some .confirmed
  | "failed-before-write" => some .failedBeforeWrite
  | "uncertain-timeout" => some .uncertainTimeout
  | _ => none

def actionFromCase : String → Option NextAction
  | "finish" => some .finish
  | "refuse" => some .reportRefusal
  | "stop" => some .stopUnknownNoRetry
  | _ => none

def main (args : List String) : IO Unit := do
  let [path] := args | throw (IO.userError "expected the shared policy fixture path")
  let cases ← IO.FS.readFile path
  let mut checked := 0
  for line in cases.splitOn "\n" do
    if !line.isEmpty then
      checked := checked + 1
      let valid := match line.splitOn "\t" with
        | ["env", names, key, value, expectation] =>
          (expectation == "keep" || expectation == "drop") &&
            (allowEnvPair (names.splitOn ",") key value == (expectation == "keep"))
        | ["mutation", outcome, action] =>
          match outcomeFromCase outcome, actionFromCase action with
          | some result, some expected => decide (handleMutationOutcome result = expected)
          | _, _ => false
        | _ => false
      unless valid do throw (IO.userError s!"shared policy case {checked} failed: {line}")
  if checked == 0 then throw (IO.userError "shared policy fixture contains no cases")
  IO.println s!"checked {checked} shared policy cases"
