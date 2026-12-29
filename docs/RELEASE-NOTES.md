## OS-backed API key caching

Keymaker can cache explicitly registered OpenAI and Daybreak API keys in
macOS Keychain and the Linux systemd user credential store. Successful refresh renews the cache. Recognized 1Password
rate limiting can reuse a matching entry up to its configured expiry.
Inspect or clear entries with `keymaker cache status` and `keymaker cache clear`.
SSH and Windows keep their existing credential paths.

Keymaker's first release provides native binaries for Linux x86-64 and ARM64,
macOS Intel and Apple Silicon, and Windows x86-64. Linux downloads include
statically linked archives and DEB/RPM packages. Checksums and a source-bound
build manifest accompany the release.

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
