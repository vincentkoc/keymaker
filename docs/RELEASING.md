# Releasing Keymaker

`scripts/release-targets.json` owns the supported targets and native runner
inventory. The Release workflow builds each target with `cargo build --locked`,
runs the extracted archive's version and help commands, and installs the Linux
packages into fresh Ubuntu 22.04 and Rocky Linux 9 containers on the matching
architecture. Linux binaries must be statically linked. These package checks
cover those distributions; they do not claim every Linux distribution is tested.
Windows builds statically link the C runtime and reject PE imports that would
require the Visual C++ redistributable.

1. Update `Cargo.toml`, `Cargo.lock`, and `docs/RELEASE-NOTES.md` for the release.
2. Open a PR and wait for CI and every Release candidate job to pass.
3. Squash merge the checked PR. Dispatch Release on `main` and verify all five
   native jobs and the assembly job pass at the exact merged revision. The main
   push run of `ci.yml` must also succeed at that exact revision before tagging.
4. Create a signed annotated `v<version>` tag at that revision and push the tag.
5. Verify the tag workflow and all release assets, checksums, and manifest.

Only a tag matching the Cargo version and the current main revision, with a
passing main push CI run at that revision, can publish.
PR and manual runs have read-only repository access and retain verified candidate
artifacts for seven days. The publish job alone can write releases. Publication
does not overwrite an existing release; investigate a partial failure before
taking any recovery action. Never move a published version tag.

The first release does not automatically publish to external package services.
Homebrew formulas and Cloudsmith uploads must use the exact released artifacts
and be verified independently before documenting those installation channels.
