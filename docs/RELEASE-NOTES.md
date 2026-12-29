# Keymaker 0.3.1

macOS Keychain profiles can opt into native noninteractive token retrieval with
`keychain_noninteractive = true`. The installed Keymaker binary needs access
to the existing Keychain item. Keymaker checks the selected store is unlocked
before requesting token data and stops on denial without opening a prompt.
Profile status checks request only item presence.

# Keymaker 0.3.0

SSH targets can pin an OpenSSH public key in local configuration. Keymaker
checks the loaded identity against the pin before launching the connection.
Temporary SSH agents also work when a deeply nested temporary directory
would exceed the operating system's socket path limit.

Named SSH auth routes allow the same registered target to use an existing local
agent or an enrolled vault profile. Each route pins its public identity.

Managed SSH supports remote TTY requests, loopback port forwarding, and bounded,
pinned jump chains. Transport cleanup owns the child process group and restores
foreground terminal state on return.

Managed Mosh reuses the pinned SSH bootstrap and accepts a configured UDP
port range. The qualified frontend and client are SHA-256 pinned.

# Keymaker 0.2.1

This release adds opt-in caching for registered `_API_KEY` credentials from
locally enrolled 1Password profiles. macOS uses Keychain. Linux
uses systemd user-scoped encrypted credentials and requires a compatible
`systemd-creds` installation and user credential service.

Successful refresh renews the cache. Recognized 1Password rate limiting can
reuse a matching entry up to its configured expiry; other refresh failures
refuse reuse. Inspect or clear entries with `keymaker cache status` and
`keymaker cache clear`. An unavailable OS store refuses an opted-in request.
SSH and runtime-token requests keep their existing credential paths.

Windows credential injection remains supported, but opting into the cache is
not yet supported. Follow [the Windows cache task](https://github.com/vincentkoc/keymaker/issues/22).

Native downloads cover Linux x86-64 and ARM64, macOS Intel and Apple Silicon,
and Windows x86-64. Linux downloads include statically linked archives and
DEB/RPM packages. Checksums and a source-bound build manifest accompany the
release.

Keymaker passes explicitly selected credentials to a command and can start a
temporary SSH agent. Backend tools such as `op`, `bws`, `vault`, `sops` or
`keepassxc-cli` must be installed separately for the configured backend.

Bitwarden Secrets Manager is **experimental** until its authenticated fixture
has been verified; see [the verification task](https://github.com/vincentkoc/keymaker/issues/17).
Temporary SSH agents currently require Unix sockets, so the scoped SSH route
is not supported on Windows. Windows credential injection is supported.

macOS archives are not Developer ID signed or notarized. Install only from the
trusted release and verify the published checksum. See the repository README
for configuration, trust boundaries, and source installation.
