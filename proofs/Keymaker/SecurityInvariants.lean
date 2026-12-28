/-!
# Keymaker Security Invariants (Lean 4 Formal Specification)

Machine-checked theorems mirroring `src/policy.rs`, `src/env_scrub.rs`,
`src/crypto_policy.rs`, `src/store.rs`, and `src/backends/mod.rs`.
Zero `sorry`, zero custom axioms.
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

/-- 3. Environment scrubbing completeness -/
def isBlockedEnvKey (k : String) : Bool :=
  k.startsWith "OP_" || k.startsWith "KEYMAKER_TOKEN_" ||
  k.startsWith "FLEET_OP_TOKEN_" || k.startsWith "BW_" ||
  k.startsWith "BWS_" || k.startsWith "VAULT_TOKEN"

def isBlockedEnvVal (v : String) : Bool :=
  v.startsWith "op://" || v.startsWith "bws://" ||
  v.startsWith "bw://" || v.startsWith "vault://" || v.startsWith "sops://"

def scrubEnv (env : List (String × String)) : List (String × String) :=
  env.filter (fun kv => !(isBlockedEnvKey kv.1 || isBlockedEnvVal kv.2))

theorem scrub_env_removes_all_blocked (env : List (String × String)) (k v : String) :
    (k, v) ∈ scrubEnv env → isBlockedEnvKey k = false ∧ isBlockedEnvVal v = false := by
  intro h
  unfold scrubEnv at h
  rw [List.mem_filter] at h
  have hclean := h.2
  simp only [Bool.not_eq_true', Bool.or_eq_false_iff] at hclean
  exact hclean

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
      refine ⟨by decide, by decide, ?_⟩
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

end Keymaker
