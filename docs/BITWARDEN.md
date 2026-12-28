# Bitwarden Secrets Manager (experimental)

**Experimental:** the real-CLI smoke test is covered, but the authenticated fixture has not yet been verified end to end. Track or contribute that work in [the starter issue](https://github.com/vincentkoc/keymaker/issues/17).

Use the [Bitwarden Secrets Manager CLI](https://bitwarden.com/help/secrets-manager-cli/)
and a machine account with read access to the project. Pin the lowercase project
UUID. A reference selects a secret by ID or unique key inside that project.

```toml
[profiles.build]
backend = "bws"
vaults = ["00000000-0000-4000-8000-000000000001"]

[profiles.build.keys]
API_KEY = "bws://00000000-0000-4000-8000-000000000001/API_KEY"
```

For an EU or compatible self-hosted Secrets Manager endpoint, set
`KEYMAKER_BWS_SERVER_URL` to its base URL. The upstream Vaultwarden project
serves Bitwarden Password Manager clients. See its
[Secrets Manager support discussion](https://github.com/dani-garcia/vaultwarden/discussions/5702)
for the separate `bws` API.

## Run the live check

The Bitwarden CLI end-to-end workflow runs a credential-free smoke test on a
Linux VM. For authenticated verification, create a dedicated Secrets Manager
project with a secret named `KEYMAKER_E2E` whose value is
`keymaker-bws-e2e-value`. Give a fixture machine account read access to that project.

A repository maintainer creates the `bws-e2e` GitHub environment with its deployment branch restricted to `main`. Add the
`KEYMAKER_E2E_BWS_PROJECT` variable with the project UUID and the
`KEYMAKER_E2E_BWS_TOKEN` secret with the machine account's access token.
For a non-default endpoint add the `KEYMAKER_E2E_BWS_SERVER_URL` variable.
Dispatch **Bitwarden CLI end-to-end** on `main` with **authenticated** enabled.

On a Linux VM with `bws`, Bash, jq and Rust installed, supply the fixture token
in `KEYMAKER_TOKEN_FIXTURE` through your secret manager and run:

```sh
cargo build --locked
KEYMAKER_E2E_BWS_PROJECT=<project-uuid> bash tests/e2e/bws.sh authenticated
```

Contributors can run this locally with their own disposable Linux VM and dedicated fixture; repository administrator access is not required. Record the Keymaker commit, `bws` version, commands and pass/fail results. Share no tokens, secret values or raw provider output. A maintainer performs the protected `main` workflow dispatch before the experimental status is reassessed.
