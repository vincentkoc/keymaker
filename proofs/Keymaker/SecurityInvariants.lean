/-!
# Keymaker Security Invariants (Lean 4 Formal Specification)

Machine-checked theorems mirroring `src/policy.rs`, `src/env_scrub.rs`,
`src/crypto_policy.rs`, `src/store.rs`, and `src/backends/mod.rs`.
These are policy models. The Rust implementation is exercised separately.
-/

namespace Keymaker

/-- 1. Vault-pinning non-escape -/
structure SecretRef where
  scheme : String
  vault  : String
  item   : String
  field  : String
  deriving DecidableEq, Repr

structure ProfilePolicy where
  scheme : String
  pinnedVaults : List String
  deriving DecidableEq, Repr

def allowRef (p : ProfilePolicy) (r : SecretRef) : Bool :=
  (r.scheme == p.scheme) && (r.vault ∈ p.pinnedVaults) && !r.item.isEmpty && !r.field.isEmpty

theorem vault_pinning_non_escape (p : ProfilePolicy) (r : SecretRef) :
    allowRef p r = true → r.vault ∈ p.pinnedVaults ∧ r.scheme = p.scheme := by
  intro h
  unfold allowRef at h
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  exact ⟨h.1.1.2, h.1.1.1⟩

theorem allow_ref_iff (p : ProfilePolicy) (r : SecretRef) :
    allowRef p r = true ↔
      r.scheme = p.scheme ∧ r.vault ∈ p.pinnedVaults ∧
        r.item.isEmpty = false ∧ r.field.isEmpty = false := by
  simp [allowRef, Bool.and_assoc]

theorem unpinned_vault_always_refused (p : ProfilePolicy) (r : SecretRef)
    (h : r.vault ∉ p.pinnedVaults) : allowRef p r = false := by
  cases hAllow : allowRef p r with
  | false => rfl
  | true => exact False.elim (h (vault_pinning_non_escape p r hAllow).1)

/-- 2. Zero ambient auth fallback -/
inductive TokenSource where
  | profileStore
  | explicitRuntimeEnv
  | ambientSession
  deriving DecidableEq, Repr

inductive TokenResolution where
  | ok (src : TokenSource)
  | refused
  deriving DecidableEq, Repr

def resolveToken (useRuntimeEnv : Bool) (hasProfileToken hasRuntimeToken _hasAmbient : Bool) : TokenResolution :=
  if useRuntimeEnv then
    if hasRuntimeToken then .ok .explicitRuntimeEnv else .refused
  else
    if hasProfileToken then .ok .profileStore else .refused

theorem never_uses_ambient_auth (useRuntime hasProfile hasRuntime hasAmbient : Bool) :
    resolveToken useRuntime hasProfile hasRuntime hasAmbient ≠ .ok .ambientSession := by
  cases useRuntime <;> cases hasProfile <;> cases hasRuntime <;> simp [resolveToken]

theorem ambient_alone_always_refuses (useRuntime hasAmbient : Bool) :
    resolveToken useRuntime false false hasAmbient = .refused := by
  cases useRuntime <;> simp [resolveToken]

theorem runtime_mode_uses_only_runtime_token (hasProfile hasRuntime hasAmbient : Bool) :
    resolveToken true hasProfile hasRuntime hasAmbient =
      if hasRuntime then .ok .explicitRuntimeEnv else .refused := by
  rfl

theorem store_mode_uses_only_profile_token (hasProfile hasRuntime hasAmbient : Bool) :
    resolveToken false hasProfile hasRuntime hasAmbient =
      if hasProfile then .ok .profileStore else .refused := by
  rfl

def allowNoninteractiveKeychain (store : String) (requested : Bool) : Bool :=
  !requested || store == "keychain"

theorem explicit_noninteractive_mode_requires_keychain (store : String) :
    allowNoninteractiveKeychain store true = true ↔ store = "keychain" := by
  simp [allowNoninteractiveKeychain]

theorem unspecified_noninteractive_mode_preserves_store (store : String) :
    allowNoninteractiveKeychain store false = true := by
  simp [allowNoninteractiveKeychain]

def keychainStatusAllowsData (status : Int) : Bool :=
  status == 0

theorem keychain_failure_cannot_supply_data (status : Int) (failed : status ≠ 0) :
    keychainStatusAllowsData status = false := by
  simp [keychainStatusAllowsData, failed]

def keychainReadyForRead (status : Int) (unlocked : Bool) : Bool :=
  keychainStatusAllowsData status && unlocked

theorem keychain_read_requires_unlocked_store (status : Int) (unlocked : Bool) :
    keychainReadyForRead status unlocked = true ↔ status = 0 ∧ unlocked = true := by
  simp [keychainReadyForRead, keychainStatusAllowsData]

/-- 3. Environment scrubbing policy. String.toUpper and toLower fold ASCII. -/
def blockedKeyPrefixes : List String :=
  ["OP_", "KEYMAKER_TOKEN_", "FLEET_OP_TOKEN_", "BW_", "BWS_", "VAULT_TOKEN",
    "VAULT_ADDR", "BAO_", "SOPS_AGE_KEY"]

def blockedValuePrefixes : List String :=
  ["op://", "bws://", "bw://", "vault://", "sops://", "keepass://"]

def isBlockedEnvKey (k : String) : Bool :=
  blockedKeyPrefixes.any (fun p => k.toUpper.startsWith p)

def isBlockedEnvVal (v : String) : Bool :=
  blockedValuePrefixes.any (fun p => v.toLower.startsWith p)

def allowEnvPair (bootstrapNames : List String) (key value : String) : Bool :=
  !(isBlockedEnvKey key || isBlockedEnvVal value ||
    bootstrapNames.any (fun name => key.toUpper == name.toUpper))

def allowEnvPairAllowlist (bootstrapNames allowlist : List String) (key value : String) : Bool :=
  allowlist.any (fun name => name == key) && allowEnvPair bootstrapNames key value

theorem allowlist_drops_unlisted_env (bootstrapNames allowlist : List String) (key value : String)
    (unlisted : key ∉ allowlist) :
    allowEnvPairAllowlist bootstrapNames allowlist key value = false := by
  have notFound : allowlist.any (fun name => name == key) = false := by
    apply List.any_eq_false.mpr
    intro name member
    simp only [beq_iff_eq]
    intro same
    exact unlisted (same ▸ member)
  simp [allowEnvPairAllowlist, notFound]

theorem configured_bootstrap_always_dropped (names : List String) (key value name : String)
    (member : name ∈ names) (sameName : key.toUpper = name.toUpper) :
    allowEnvPair names key value = false := by
  have found : names.any (fun candidate => key.toUpper == candidate.toUpper) = true :=
    List.any_eq_true.mpr ⟨name, member, by simp [sameName]⟩
  simp [allowEnvPair, found]

def scrubEnv (env : List (String × String)) : List (String × String) :=
  env.filter (fun kv => !(isBlockedEnvKey kv.1 || isBlockedEnvVal kv.2))

theorem mem_scrub_env_iff (env : List (String × String)) (k v : String) :
    (k, v) ∈ scrubEnv env ↔
      (k, v) ∈ env ∧ isBlockedEnvKey k = false ∧ isBlockedEnvVal v = false := by
  simp [scrubEnv, List.mem_filter]

theorem scrub_env_removes_all_blocked (env : List (String × String)) (k v : String) :
    (k, v) ∈ scrubEnv env → isBlockedEnvKey k = false ∧ isBlockedEnvVal v = false :=
  fun h => ((mem_scrub_env_iff env k v).mp h).2

theorem scrub_env_idempotent (env : List (String × String)) :
    scrubEnv (scrubEnv env) = scrubEnv env := by
  simp [scrubEnv, List.filter_filter]

#guard isBlockedEnvKey "vAuLt_AdDr"
#guard isBlockedEnvKey "bAo_ToKeN"
#guard isBlockedEnvKey "sOpS_aGe_KeY_fIlE"
#guard isBlockedEnvVal "BwS://project/secret"
#guard isBlockedEnvVal "KeePass://database#entry:Password"

/-- 4. Uncertain mutation safety (never retry on timeout/unknown) -/
inductive MutationOutcome where
  | confirmed
  | failedBeforeWrite
  | uncertainTimeout
  deriving DecidableEq, Repr

inductive NextAction where
  | finish
  | reportRefusal
  | stopUnknownNoRetry
  | retryWrite
  deriving DecidableEq, Repr

def handleMutationOutcome : MutationOutcome → NextAction
  | .confirmed => .finish
  | .failedBeforeWrite => .reportRefusal
  | .uncertainTimeout => .stopUnknownNoRetry

theorem uncertain_mutation_never_retries (o : MutationOutcome) :
    handleMutationOutcome o ≠ .retryWrite := by
  cases o <;> simp [handleMutationOutcome]

/-- 5. Atomic token store transition preservation -/
structure TokenSlot where
  activeToken : Option String
  deriving DecidableEq, Repr

def atomicProvision (slot : TokenSlot) (candidate : String) (verified : Bool) : TokenSlot :=
  if verified then { activeToken := some candidate } else slot

theorem failed_provision_preserves_prior_token (slot : TokenSlot) (candidate : String) :
    atomicProvision slot candidate false = slot := by
  rfl

theorem verified_provision_selects_candidate (slot : TokenSlot) (candidate : String) :
    atomicProvision slot candidate true = { activeToken := some candidate } := by
  rfl

def allowSshPinSources (localPin referencePin : Bool) : Bool :=
  !(localPin && referencePin)

theorem conflicting_ssh_pin_sources_refused : allowSshPinSources true true = false := rfl

def allowSshIdentity (pinMatches : Option Bool) : Bool :=
  pinMatches.getD true

theorem ssh_pin_mismatch_refused : allowSshIdentity (some false) = false := rfl

theorem matching_ssh_pin_allows_identity : allowSshIdentity (some true) = true := rfl

def allowSshAuthRoute (available vault runtimeToken : Bool) : Bool :=
  available && (!runtimeToken || vault)

theorem unavailable_ssh_auth_route_refused (vault runtimeToken : Bool) :
    allowSshAuthRoute false vault runtimeToken = false := rfl

theorem external_ssh_agent_refuses_runtime_token :
    allowSshAuthRoute true false true = false := rfl

theorem available_ssh_agent_allows_its_own_auth :
    allowSshAuthRoute true false false = true := rfl

def allowSshRouteStep (length : Nat) (seen sameAuthority : Bool) : Bool :=
  decide (length < 4) && !seen && sameAuthority

theorem ssh_route_cycle_refused (length : Nat) (sameAuthority : Bool) :
    allowSshRouteStep length true sameAuthority = false := by simp [allowSshRouteStep]

theorem ssh_route_limit_refused (length : Nat) (seen sameAuthority : Bool)
    (limit : 4 ≤ length) : allowSshRouteStep length seen sameAuthority = false := by
  simp [allowSshRouteStep, Nat.not_lt.mpr limit]

theorem ssh_route_mixed_authority_refused (length : Nat) (seen : Bool) :
    allowSshRouteStep length seen false = false := by simp [allowSshRouteStep]

def allowSshForwardPorts (localPort remotePort : Nat) : Bool :=
  decide (1 ≤ localPort ∧ localPort ≤ 65535) &&
    decide (1 ≤ remotePort ∧ remotePort ≤ 65535)

theorem ssh_forward_excludes_port_zero (remotePort : Nat) :
    allowSshForwardPorts 0 remotePort = false := by simp [allowSshForwardPorts]

def allowMoshTransport (tty forwarding fixedCommand : Bool) : Bool :=
  !(tty || forwarding || fixedCommand)

theorem mosh_tcp_forwarding_refused (tty fixedCommand : Bool) :
    allowMoshTransport tty true fixedCommand = false := by simp [allowMoshTransport]

theorem mosh_fixed_command_refused (tty forwarding : Bool) :
    allowMoshTransport tty forwarding true = false := by simp [allowMoshTransport]

def allowMoshPorts (firstPort lastPort : Nat) : Bool :=
  allowSshForwardPorts firstPort lastPort && decide (firstPort ≤ lastPort)

theorem reversed_mosh_port_range_refused (firstPort lastPort : Nat)
    (h : lastPort < firstPort) : allowMoshPorts firstPort lastPort = false := by
  simp [allowMoshPorts, Nat.not_le.mpr h]

/-- 6. Weak SSH key & cipher rejection -/
inductive SshKeyKind where
  | ed25519
  | skEd25519
  | ecdsaP384
  | ecdsaP521
  | rsa (bits : Nat)
  | dsa
  | unknown
  deriving DecidableEq, Repr

def allowSshKey : SshKeyKind → Bool
  | .ed25519 => true
  | .skEd25519 => true
  | .ecdsaP384 => true
  | .ecdsaP521 => true
  | .rsa bits => decide (bits ≥ 3072)
  | .dsa => false
  | .unknown => false

theorem dsa_always_rejected : allowSshKey .dsa = false := rfl

theorem weak_rsa_always_rejected (bits : Nat) (h : bits < 3072) :
    allowSshKey (.rsa bits) = false := by
  unfold allowSshKey
  simp [Nat.not_le.mpr h]

theorem strong_key_requirements (k : SshKeyKind) (h : allowSshKey k = true) :
    k ≠ .dsa ∧ k ≠ .unknown ∧ (∀ bits, k = .rsa bits → bits ≥ 3072) := by
  cases k with
  | dsa => simp [allowSshKey] at h
  | unknown => simp [allowSshKey] at h
  | rsa bits =>
      unfold allowSshKey at h
      simp only [decide_eq_true_eq] at h
      refine ⟨by simp, by simp, ?_⟩
      intro b hb
      cases hb
      exact h
  | ed25519 => refine ⟨by decide, by decide, fun _ hb => by cases hb⟩
  | skEd25519 => refine ⟨by decide, by decide, fun _ hb => by cases hb⟩
  | ecdsaP384 => refine ⟨by decide, by decide, fun _ hb => by cases hb⟩
  | ecdsaP521 => refine ⟨by decide, by decide, fun _ hb => by cases hb⟩

inductive SshCipher where
  | chacha20Poly1305
  | aes256Gcm
  | aes256Ctr
  | aes128Gcm
  | aes128Cbc
  | tripleDesCbc
  | arcfour
  deriving DecidableEq, Repr

def allowCipher : SshCipher → Bool
  | .chacha20Poly1305 => true
  | .aes256Gcm => true
  | .aes256Ctr => true
  | .aes128Gcm => true
  | .aes128Cbc => false
  | .tripleDesCbc => false
  | .arcfour => false

theorem weak_ciphers_rejected :
    allowCipher .aes128Cbc = false ∧
    allowCipher .tripleDesCbc = false ∧
    allowCipher .arcfour = false := by
  exact ⟨rfl, rfl, rfl⟩

/-! ## API cache admission and delivery policy -/

def maxCacheAgeSeconds : Nat := 604800

def cacheLifetimeAllowed (refresh max : Nat) : Bool :=
  decide (0 < refresh) && decide (refresh ≤ max) && decide (max ≤ maxCacheAgeSeconds)

theorem cache_lifetime_bounded (refresh max : Nat)
    (allowed : cacheLifetimeAllowed refresh max = true) :
    0 < refresh ∧ refresh ≤ max ∧ max ≤ maxCacheAgeSeconds := by
  unfold cacheLifetimeAllowed at allowed
  simp only [Bool.and_eq_true, decide_eq_true_eq] at allowed
  exact ⟨allowed.1.1, allowed.1.2, allowed.2⟩

def hasCacheableSuffix (name : String) : Bool :=
  name.endsWith "_API_KEY" || name.endsWith "_SIGNING_KEY" || name.endsWith "_SIGNING_CERT"

def cacheKeySupported (name : String) (registered : Bool) : Bool :=
  registered && hasCacheableSuffix name

theorem unregistered_key_cannot_be_cached (name : String) :
    cacheKeySupported name false = false := by
  simp [cacheKeySupported]

theorem cache_key_requires_allowed_suffix (name : String)
    (unsupported : hasCacheableSuffix name = false) :
    cacheKeySupported name true = false := by
  simp [cacheKeySupported, unsupported]

def mayServeCachedKey (bindingMatches : Bool) (age refresh max : Nat) (rateLimited : Bool) : Bool :=
  bindingMatches && decide (age < max) && (decide (age < refresh) || rateLimited)

theorem cache_requires_binding (age refresh max : Nat) (limited : Bool) :
    mayServeCachedKey false age refresh max limited = false := by
  simp [mayServeCachedKey]

theorem cache_never_serves_at_hard_expiry (bound limited : Bool) (age refresh max : Nat)
    (expired : max ≤ age) : mayServeCachedKey bound age refresh max limited = false := by
  simp [mayServeCachedKey, Nat.not_lt.mpr expired]

theorem stale_cache_requires_rate_limit (bound : Bool) (age refresh max : Nat)
    (stale : refresh ≤ age) : mayServeCachedKey bound age refresh max false = false := by
  simp [mayServeCachedKey, Nat.not_lt.mpr stale]

def cacheStoreSupported (platform store : String) : Bool :=
  (platform == "macos" && (store == "os" || store == "keychain")) ||
    (platform == "linux" && (store == "os" || store == "systemd"))

theorem windows_cache_is_unavailable (store : String) :
    cacheStoreSupported "windows" store = false := by
  simp [cacheStoreSupported]

theorem linux_does_not_substitute_keychain :
    cacheStoreSupported "linux" "keychain" = false := by decide

end Keymaker
