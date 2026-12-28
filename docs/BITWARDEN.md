# Bitwarden Secrets Manager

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

Create the repository's `bws-e2e` GitHub environment with its deployment branch restricted to `main`. Add the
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
