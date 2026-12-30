![A hand carrying a ring of brass keys toward a sunlit doorway](docs/keymaker.jpg)

# Keymaker

Give an AI agent the key it needs without handing it the whole vault. Inject named secrets into a build or start a temporary SSH agent for a deployment. Keymaker is part of [vstack](https://github.com/vincentkoc/vstack).

[![CI](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml)
[![MIT](https://img.shields.io/badge/license-MIT-24634f)](LICENSE)
[![Sponsor](https://img.shields.io/badge/Sponsor-vincentkoc-bd4574)](https://github.com/sponsors/vincentkoc)

**English** · [简体中文](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ru.md)

## Install

On macOS or Linux, install the binary with Homebrew:

```sh
brew install vincentkoc/tap/keymaker
```

You can also download a native archive from [GitHub Releases](https://github.com/vincentkoc/keymaker/releases/latest). Choose Linux x86-64 or ARM64, macOS Intel or Apple Silicon, or Windows x86-64. Check the archive against the release's `sha256sums.txt`, extract it, and put `keymaker` (or `keymaker.exe`) on your `PATH`. The release manifest records the source revision and binary hashes. macOS archives are not Developer ID signed or notarized.

<details>
<summary>Install a Linux DEB or RPM package</summary>

Linux packages are tested on Ubuntu 22.04 and Rocky Linux 9. After downloading and verifying the package for your architecture, install it with:

```sh
# Ubuntu 22.04 x86-64; use arm64 instead of amd64 on ARM64.
sudo dpkg -i ./keymaker_0.3.1_amd64.deb

# Rocky Linux 9 x86-64; use aarch64 instead of x86_64 on ARM64.
sudo rpm -i ./keymaker-0.3.1-1.x86_64.rpm
```

</details>

Backend tools such as `op`, `bws`, `vault`, `sops`, or `keepassxc-cli` are installed separately. The source-install walkthrough below works without a vault account.

<details>
<summary>Build from source</summary>

Install from source with Git and stable Rust (Cargo). The first build downloads dependencies. Make sure Cargo’s `bin` directory is on your `PATH`.

```sh
git clone https://github.com/vincentkoc/keymaker.git
cd keymaker
cargo install --locked --path .
keymaker --version
```

</details>

## Try it without a vault

On macOS or Linux, run this block in Bash. It creates a temporary profile with one name, `BUILD_TOKEN`, then asks for `PROD_TOKEN`. You don’t need an account, a token or the 1Password CLI.

```bash
(
  set -e
  umask 077
  demo=$(mktemp -d)
  trap 'rm -f "$demo/profiles.toml"; rmdir "$demo"' EXIT
  export KEYMAKER_CONFIG_DIR="$demo"
  cat > "$demo/profiles.toml" <<'TOML'
[profiles.build]
backend = "op"
vaults = ["abcdefghijklmnopqrstuvwxyz"]
[profiles.build.keys]
BUILD_TOKEN = "op://abcdefghijklmnopqrstuvwxyz/ci/token"
TOML
  keymaker status
  keymaker run build --key PROD_TOKEN -- echo 'unexpected'
)
```

`status` lists `BUILD_TOKEN` and reports `"token_present": false`. The second command **should fail** with exit code `2` before Keymaker contacts the vault or runs `echo`:

```text
keymaker: refused: key 'PROD_TOKEN' is not registered in profile 'build'
```

## Use your own profile

A build agent needs a staging token. Your deployment tool needs an SSH key for one host. Keymaker is a Rust CLI that handles both: it passes named secrets to a child process or starts a temporary SSH agent for a command.

Each profile lists the vaults, projects, mounts or files it can use. Giving the upstream account access to another vault doesn’t add that vault to the profile.

Keymaker reads `profiles.toml` from `~/.config/keymaker` on macOS and Linux or `%LOCALAPPDATA%\keymaker` on Windows. `KEYMAKER_CONFIG_DIR` overrides this directory. On Unix, keep the directory private (`700`) and the file readable and writable only by its owner (`600`). Store references in the file, not secret values.

The examples below assume a configured `build` profile, a registered `builder` target and the relevant backend CLI. Replace the names with your own. Only pass secrets to a command you trust: it can read and forward them.

### Run a command

```sh
keymaker run build --key BUILD_TOKEN -- ./build
```

`--key` looks up a registered name. `--env NAME=URI` accepts a direct reference within the profile’s scope. `--secret-file-key NAME` and `--secret-file-env NAME=URI` materialize the secret into a `0600` temp file (inside a `0700` temp directory removed when the child exits) and pass that path in `NAME`. Keymaker filters configured runtime-token variables, known bootstrap variables, and secret references before adding the requested values. Pass `--clear-env` (optionally with repeatable `--allow-env NAME`) to start the child with an allowlist-only environment; `--redact-output` pipes child stdout/stderr and replaces injected secret values with `[REDACTED]`; `--audit-log PATH` appends a secret-free JSONL record (timestamp, profile, key names, command digest, exit code). Provider CLIs receive only the process and certificate settings they need and the credential chosen for that profile.

### Connect over SSH

```sh
keymaker ssh-target builder
keymaker ssh builder -- uname -a
keymaker ssh-agent builder -- git ls-remote builder:team/app.git
```

`ssh-target` shows the target settings. `ssh` checks known hosts strictly and applies [SSH algorithm restrictions](src/crypto_policy.rs). `ssh-agent` makes a temporary agent available to Git, rsync, mosh or another transport. The transport controls its own connection settings. The default key lifetime is 300 seconds. Scoped agents currently use Unix sockets. The managed `ssh` route uses the literal configured host, a verified single identity, and standard known hosts or the target’s absolute `known_hosts` path. It uses its own SSH options.

Set an SSH target's `public_key` to its expected OpenSSH public key to verify
the loaded identity without a vault lookup for the public key. Use one pin
source per target. The existing `public_key_ref` field selects a vault lookup.

A target can also define named auth routes. Set an explicit `known_hosts`
file on the target and a `public_key` pin on each route. An `ssh-agent` route
takes an absolute `socket` path and uses the existing agent. A `vault` route
takes a `profile` and a `key_ref` and starts a temporary agent.

```sh
keymaker ssh builder --auth desktop
keymaker ssh builder --auth automation -- uname -a
```

Here `desktop` and `automation` are names from `[ssh_targets.builder.auth]`.
Keymaker selects the requested route and reports an error if it is unavailable.

Managed SSH accepts `--tty` and `--local-forward LOCAL:REMOTE`. Local forwards
bind to loopback and fail if their listener cannot start. Set `jump` on a target
to the name of another registered target. Every hop must pin its public identity
and known-hosts file. A route has up to four hops under one auth authority.

Managed Mosh uses the same SSH route for bootstrap. Configure the absolute
`frontend` and `client` paths and their SHA-256 digests in `[mosh]`. Run
`keymaker ssh builder --auth desktop --mosh --mosh-ports 60000:60010` to
select a UDP range. The server binds to its SSH endpoint address by default.
For a qualified route, `mosh_bind_server` can select another bind address on
the SSH target. Use the SSH mode for TCP forwarding.

## Backends

| Backend | Reference | Offline |
| --- | --- | --- |
| [1Password](src/backends/onepassword.rs) | `op://<vault-id>/<item>/<field>` | No |
| [Bitwarden Secrets Manager (experimental)](docs/BITWARDEN.md) | `bws://<project>/<secret>` | No |
| [HashiCorp Vault / OpenBao](src/backends/hashicorp_vault.rs) | `vault://<mount>/<path>#<field>` | No |
| [SOPS + age](src/backends/sops_age.rs) | `sops://<file>#<dot.path>` | Yes |
| [KeePass / KeePassXC](docs/KEEPASS.md) | `keepass://<absolute-file>#<entry-path>:<attribute>` | Yes |

Bitwarden Secrets Manager is experimental: the real-CLI smoke test passes, but authenticated end-to-end verification is still pending. See [the starter issue](https://github.com/vincentkoc/keymaker/issues/17) to help verify the dedicated fixture.

For 1Password, pin the 26-character lowercase alphanumeric vault ID, not its display name.

Use `keymaker doctor` for diagnostics and `keymaker lookup --help` for metadata searches. For file storage, `keymaker provision build --store file --stdin` reads a token from a private pipe. Never put a token on the command line. If a write returns exit code `3`, check the result before retrying. Run document backups for each vault and title through a single Keymaker config directory on one host. Local processes serialize writes using that directory. Coordinate writers externally when multiple config directories or hosts share a vault and title.

See the [profile fields](src/config.rs) and the [backend specification](docs/BACKEND-SPEC.md) for configuration and implementation details.

## Noninteractive macOS Keychain profiles

Set `keychain_noninteractive = true` alongside `token_store = "keychain"` on a
profile used by unattended jobs. Keymaker reads the item for that profile from
the current user's Keychain search list with interaction disabled. Establish
access for the installed Keymaker binary in the intended execution context
before switching the profile. An unavailable or denied item stops the request.
Existing profiles keep their current retrieval path unless they opt in.
`keymaker status` checks item presence without reading the token. If the
lookup fails, `token_presence_error` contains the Keychain OSStatus.

## Opt-in API key cache

On macOS and compatible Linux systems, Keymaker can keep selected 1Password
API keys in the OS credential store to reduce vault reads.

<details>
<summary>Configure the API key cache</summary>

Keymaker can cache explicitly selected API keys from a locally enrolled
1Password profile. Register names ending in `_API_KEY` with pinned `op://`
references. Set the profile's `binary` to the absolute path of its trusted
1Password CLI. Example:

```toml
[profiles.personal.keys]
EXAMPLE_API_KEY = "op://abcdefghijklmnopqrstuvwxyz/example/credential"

[profiles.personal.cache]
store = "os"
keys = ["EXAMPLE_API_KEY"]
refresh_after = "12h"
max_age = "24h"
```

Cacheable registered names end with `_API_KEY`, `_SIGNING_KEY`, or `_SIGNING_CERT`, and `max_age` may be set up to `7d` (`604800` seconds; units `s`, `m`, `h`, or `d`).

Pass the example key with `keymaker run personal --key EXAMPLE_API_KEY -- command`. A hit
doesn't contact 1Password. After 12 hours, the next use attempts one refresh.
A successful fetch restarts both deadlines. A recognized rate-limit error
allows reuse before the hard expiry and suppresses another attempt for one
minute. Other refresh failures refuse reuse. The cache checks the exact
reference and enrolled token before each use. Ad hoc references, runtime tokens,
and SSH operations use their own paths.

`keymaker cache status personal --key NAME` reports stored timestamps without
printing credentials. Use `keymaker cache clear personal --key NAME` after
rotating a key or to force a fresh read.

The macOS backend writes generic-password items to the default Keychain under
the `keymaker.cache` service. The account includes the profile, key name, and a
hash of the configuration directory to isolate separate enrollments. Keychain
access runs without prompting. A locked or inaccessible store causes an error.
A local system service must use its own enrolled token and a pre-provisioned,
noninteractively accessible Keychain. Set an absolute `keychain_path` in its
cache table and validate the actual service identity before relying on logout
or reboot behavior.

On Linux, `store = "os"` uses the same settings with systemd user-scoped encrypted credentials. The OS must provide `/usr/bin/systemd-creds`
and its user credential service. Use `store = "systemd"` to require that
backend explicitly. The cache directory contains ciphertext only.
An unavailable or denied OS store refuses the opted-in request.
Windows currently refuses an opted-in cache.

</details>

## Verification

CI tests Rust on Linux, macOS and Windows. The [Lean 4 proofs](proofs/Keymaker/SecurityInvariants.lean) cover the policy model, including vault selection and environment filtering. They do not verify the Rust binary or external tools. To run the checks from the repository root, install rustfmt and Clippy with Rust, and use elan for Lean.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
(cd proofs && lake build && lake env lean CheckAxioms.lean)
```

## Why Keymaker?

The name is a nod to the Keymaker in *The Matrix Reloaded*. He carries a ring full of keys. You only need the one that opens your door.
