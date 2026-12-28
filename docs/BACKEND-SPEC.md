# Keymaker VaultBackend Specification

Every secret provider in `keymaker` implements one small Rust trait (`VaultBackend` in `src/backends/mod.rs`) in its own single-file module under `src/backends/`. Core policy enforcement, filesystem/ACL checks, environment scrubbing, and secret zeroization happen **outside** the backend so each backend stays short, auditable, and easy to refactor.

## 1. Security Invariants (MUST Hold for Every Backend)

1. **Pin Before Invoke:** Core `policy::check_reference()` validates that the parsed URI's vault segment belongs to `profile.vaults` *before* calling any backend method. Backends MUST still pass the explicit vault/mount/file argument to their underlying CLI and refuse if empty.
2. **Zero Ambient Auth:** Every backend subprocess MUST be spawned with a scrubbed environment (`env_scrub::clean_env()`), passing ONLY the explicit profile token variable (never inheriting `OP_*`, `BW_*`, `BWS_*`, `VAULT_*`, `SOPS_*`, `KEYMAKER_TOKEN_*`, or URI env vars from the caller).
3. **Zero Secret Leakage in Metadata or Errors:**
   - `lookup()` MUST strip all field values and return only bounded metadata (`id`, `title`, `vault`, `category`, `field_labels`).
   - `verify_vaults()` MUST NOT read item fields.
   - Error messages MUST suppress raw CLI stdout/stderr when a secret value could appear.
4. **Non-Interactive Fail-Closed:** Backends MUST disable interactive prompts (`--no-interactive` / closed stdin `/dev/null` unless streaming payload via stdin) so headless agent runs never hang.
5. **Uncertain Mutations Never Retry:** For write operations (`doc_backup`), a timeout or ambiguous exit status MUST return `KeymakerError::Uncertain` and MUST NOT automatically retry.
6. **Memory Hygiene:** Returned secret strings MUST be wrapped in `zeroize::Zeroizing<String>` so token and secret buffers are wiped on drop.

## 2. Trait Surface (`src/backends/mod.rs`)

```rust
pub trait VaultBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn scheme(&self) -> &'static str;
    fn supports_offline(&self) -> bool;
    fn parse_ref(&self, raw: &str) -> Result<SecretRef, KeymakerError>;
    fn verify_vaults(&self, ctx: &BackendContext, vaults: &[String]) -> Result<(), KeymakerError>;
    fn resolve(&self, ctx: &BackendContext, reference: &SecretRef) -> Result<Zeroizing<String>, KeymakerError>;
    fn lookup(&self, ctx: &BackendContext, vault: &str, query: Option<&str>, item: Option<&str>) -> Result<LookupResult, KeymakerError>;
    fn doc_backup(&self, ctx: &BackendContext, req: &DocBackupRequest) -> Result<DocBackupOutcome, KeymakerError> {
        Err(KeymakerError::Refusal(format!("backend '{}' does not support document backup", self.name())))
    }
    fn doctor(&self, ctx: &BackendContext) -> Vec<DoctorFinding>;
}
```

## 3. Adding a New Backend (4 Steps)

1. Create `src/backends/<name>.rs` (< ~250 lines, zero external SDK crates unless strictly justified; prefer wrapping the native audited CLI).
2. Implement `VaultBackend` following all six security invariants above.
3. Register the backend in `src/backends/mod.rs` (`backend_for(name)`).
4. Add focused unit tests in `src/backends/<name>.rs` using a fake CLI stub verifying:
   - valid and invalid URI parsing,
   - cross-vault rejection,
   - scrubbed subprocess environment (zero leaked caller vars),
   - metadata `lookup()` discards secret values,
   - `doctor()` reports binary availability cleanly without touching secrets.
