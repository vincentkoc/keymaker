# keymaker

Lean, verifiable, cross-OS credential and ephemeral SSH broker for AI agent fleets.

`keymaker` opens scoped, vault-pinned doors between agents and external systems without exposing bootstrap tokens, ambient auth, or wider vault access.

## Design Principles

- **Explicit vault pinning:** every profile lists the exact vault IDs/mounts/files it may touch. Widening an upstream service account never widens an agent's blast radius.
- **Zero ambient fallback:** missing or invalid profile credentials refuse closed; `keymaker` never falls back to desktop sessions, ambient `SSH_AUTH_SOCK`, or another profile.
- **Process-local injection:** `keymaker run` strips all bootstrap tokens and secret URI env vars before spawning the child, injects only the requested keys, and scrubs tokens from memory with `zeroize`.
- **Composable by design:** `keymaker ssh-agent <target> -- <cmd...>` runs an ephemeral TTL `ssh-agent` around *any* transport (`ssh`, `mosh`, `rsync`, `scp`, `git`) with zero transport-specific hardcoding. Offline mode works natively via local encrypted backends (`sops-age`) with zero network calls.
- **Strong crypto enforcement:** rejects weak SSH key algorithms (`ssh-dss`, RSA < 3072 bits) and weak ciphers/KEX/MACs (`3des-cbc`, `*-cbc`, `arcfour*`, `hmac-sha1`, `hmac-md5`, `diffie-hellman-group1-sha1`), and flags issues in `doctor` and `status`.
- **Formally verified policy core:** `proofs/Keymaker/SecurityInvariants.lean` proves the core policy invariants in Lean 4 with zero `sorry`.

## Commands

```bash
# Run a command with scoped secrets injected into its process environment
keymaker run personal --key GITHUB_TOKEN -- gh api user
keymaker run personal --env API_KEY=op://<vault>/<item>/<field> -- ./tool

# Run any SSH-based transport (ssh, mosh, rsync, git) with an ephemeral scoped ssh-agent
keymaker ssh-agent builder -- mosh builder
keymaker ssh-agent builder -- rsync -az ./dist/ builder:/srv/app/

# Direct hardened SSH wrapper (enforces strong ciphers, KEX, MACs, and known hosts)
keymaker ssh builder -- uname -a
keymaker ssh-target builder

# Metadata-only lookup (values are always discarded), diagnostics, and token provisioning
keymaker lookup personal --vault <vault-id> --query deploy
keymaker provision personal --store file --stdin < /path/to/pipe
keymaker status
keymaker doctor
```

## Backends

Each backend lives in one small, self-contained module under `src/backends/` implementing the [`VaultBackend`](docs/BACKEND-SPEC.md) contract:

| Backend | Module | URI Scheme | Offline | Status |
|---|---|---|---|---|
| 1Password (`op`) | `src/backends/onepassword.rs` | `op://<vault>/<item>/<field>` | No | Primary |
| SOPS + age (`sops`) | `src/backends/sops_age.rs` | `sops://<vault-file>#<dot.path>` | Yes | Supported |
| Bitwarden (`bws`/`bw`) | `src/backends/bitwarden.rs` | `bws://<project>/<secret>` | No | Supported |
| HashiCorp Vault / OpenBao | `src/backends/hashicorp_vault.rs` | `vault://<mount>/<path>#<field>` | No | Supported |

Read [`docs/BACKEND-SPEC.md`](docs/BACKEND-SPEC.md) before adding or refactoring a backend.

## Verification

```bash
# Rust unit, property, and security-invariant tests
cargo test
cargo clippy --all-targets -- -D warnings

# Lean 4 formal proofs (zero sorry, standard axioms only)
cd proofs && lake build
```
