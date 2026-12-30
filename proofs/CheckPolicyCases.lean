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
        | ["env-allowlist", names, allowlist, key, value, expectation] =>
          (expectation == "keep" || expectation == "drop") &&
            (allowEnvPairAllowlist (names.splitOn ",") (allowlist.splitOn ",") key value ==
              (expectation == "keep"))
        | ["cache-lifetime", refresh, max, expected] =>
          match refresh.toNat?, max.toNat? with
          | some r, some m =>
            (expected == "true" || expected == "false") &&
              (cacheLifetimeAllowed r m == (expected == "true"))
          | _, _ => false
        | ["cache-key", name, registered, expected] =>
          ([registered, expected].all (fun flag => flag == "true" || flag == "false")) &&
            (cacheKeySupported name (registered == "true") == (expected == "true"))
        | ["keychain-mode", store, requested, expected] =>
          ([requested, expected].all (fun flag => flag == "true" || flag == "false")) &&
            (allowNoninteractiveKeychain store (requested == "true") == (expected == "true"))
        | ["keychain-status", status, expected] =>
          match status.toInt? with
          | some code => (expected == "true" || expected == "false") &&
              (keychainStatusAllowsData code == (expected == "true"))
          | none => false
        | ["keychain-preflight", status, unlocked, expected] =>
          match status.toInt? with
          | some code => ([unlocked, expected].all (fun flag => flag == "true" || flag == "false")) &&
              (keychainReadyForRead code (unlocked == "true") == (expected == "true"))
          | none => false
        | ["ssh-pin-sources", localPin, referencePin, expected] =>
          ([localPin, referencePin, expected].all (fun flag => flag == "true" || flag == "false")) &&
            (allowSshPinSources (localPin == "true") (referencePin == "true") ==
              (expected == "true"))
        | ["ssh-pin-match", pin, expected] =>
          (expected == "true" || expected == "false") &&
            (["none", "same", "different"].contains pin) &&
            (allowSshIdentity (if pin == "none" then none else some (pin == "same")) ==
              (expected == "true"))
        | ["ssh-auth", available, vault, runtime, expected] =>
          ([available, vault, runtime, expected].all (fun flag => flag == "true" || flag == "false")) &&
            (allowSshAuthRoute (available == "true") (vault == "true") (runtime == "true") ==
              (expected == "true"))
        | ["ssh-route", length, seen, sameAuthority, expected] =>
          match length.toNat? with
          | some n =>
            ([seen, sameAuthority, expected].all (fun flag => flag == "true" || flag == "false")) &&
              (allowSshRouteStep n (seen == "true") (sameAuthority == "true") == (expected == "true"))
          | none => false
        | ["ssh-forward", localPort, remotePort, expected] =>
          match localPort.toNat?, remotePort.toNat? with
          | some l, some r =>
            (expected == "true" || expected == "false") &&
              (allowSshForwardPorts l r == (expected == "true"))
          | _, _ => false
        | ["mosh-mode", tty, forwarding, fixed, expected] =>
          ([tty, forwarding, fixed, expected].all (fun flag => flag == "true" || flag == "false")) &&
            (allowMoshTransport (tty == "true") (forwarding == "true") (fixed == "true") ==
              (expected == "true"))
        | ["mosh-ports", firstPort, lastPort, expected] =>
          match firstPort.toNat?, lastPort.toNat? with
          | some first, some last =>
            (expected == "true" || expected == "false") &&
              (allowMoshPorts first last == (expected == "true"))
          | _, _ => false
        | ["cache-store", platform, store, expected] =>
          ((expected == "true") || (expected == "false")) &&
            (cacheStoreSupported platform store == (expected == "true"))
        | ["cache", bound, age, refresh, max, limited, expected] =>
          match age.toNat?, refresh.toNat?, max.toNat? with
          | some a, some r, some m =>
            ([bound, limited, expected].all (fun flag => flag == "true" || flag == "false")) &&
              (mayServeCachedKey (bound == "true") a r m (limited == "true") ==
                (expected == "true"))
          | _, _, _ => false
        | ["mutation", outcome, action] =>
          match outcomeFromCase outcome, actionFromCase action with
          | some result, some expected => decide (handleMutationOutcome result = expected)
          | _, _ => false
        | _ => false
      unless valid do throw (IO.userError s!"shared policy case {checked} failed: {line}")
  if checked == 0 then throw (IO.userError "shared policy fixture contains no cases")
  IO.println s!"checked {checked} shared policy cases"
