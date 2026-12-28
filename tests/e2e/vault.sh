#!/usr/bin/env bash
set -euo pipefail
umask 077

image=${1:?pass a Vault or OpenBao image}
cli=${2:?pass the CLI name (vault or bao)}
keymaker=${3:-target/debug/keymaker}
work=$(mktemp -d)
container=
cleanup() {
  if [[ -n "$container" ]]; then
    docker rm -f "$container" >/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

container=$(docker run --detach --network none --entrypoint "$cli" "$image" \
  server -dev -dev-no-store-token -dev-root-token-id=fixture-root -dev-listen-address=127.0.0.1:8200)
export VAULT_ADDR=http://127.0.0.1:8200
export KEYMAKER_VAULT_ADDR="$VAULT_ADDR"
export KEYMAKER_E2E_VAULT_CONTAINER="$container" KEYMAKER_E2E_VAULT_CLI="$cli"

cat > "$work/provider" <<'SH'
#!/usr/bin/env bash
exec docker exec -i -e VAULT_ADDR -e VAULT_TOKEN -e BAO_ADDR -e BAO_TOKEN "$KEYMAKER_E2E_VAULT_CONTAINER" "$KEYMAKER_E2E_VAULT_CLI" "$@"
SH
chmod +x "$work/provider"
export VAULT_TOKEN=fixture-root

for ((attempt=0; attempt<30; attempt++)); do
  if "$work/provider" status >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
"$work/provider" status >/dev/null
"$work/provider" kv put -mount=secret fixture password=fixture-vault-value
"$work/provider" kv put -mount=secret unrelated password=fixture-other-value
"$work/provider" secrets enable -path=other kv-v2
"$work/provider" kv put -mount=other fixture password=fixture-unpinned
"$work/provider" policy write fixture - <<'HCL'
path "secret/data/*" {
  capabilities = ["read"]
}
path "secret/metadata/*" {
  capabilities = ["list"]
}
HCL
token=$("$work/provider" token create -policy=fixture -field=token -ttl=5m)

# OpenBao prefers these native variables over its VAULT_ compatibility variables.
export BAO_ADDR=http://127.0.0.1:1 BAO_TOKEN=ambient-openbao-token
export KEYMAKER_CONFIG_DIR="$work/keymaker"
export KEYMAKER_SSH_CONFIG="$work/no-ssh-config"
mkdir -p "$KEYMAKER_CONFIG_DIR"
cat > "$KEYMAKER_CONFIG_DIR/profiles.toml" <<TOML
[profiles.fixture]
backend = "vault"
binary = "$work/provider"
vaults = ["secret"]

[profiles.denied]
backend = "vault"
binary = "$work/provider"
vaults = ["other"]

[profiles.fixture.keys]
FIXTURE_VALUE = "vault://secret/fixture#password"
TOML

"$keymaker" doctor | jq -e '.[] | select(.component == "backend:vault(fixture)" and .severity == "ok")' >/dev/null
if "$keymaker" run fixture --key FIXTURE_VALUE -- true; then
  echo "accepted ambient Vault token" >&2
  exit 1
fi
if printf '%s\n' "$token" | "$keymaker" provision denied --stdin; then
  echo "provision accepted a token with no access to the pinned mount" >&2
  exit 1
fi
printf '%s\n' "$token" | "$keymaker" provision fixture --stdin
"$keymaker" lookup fixture --query FIXTURE | jq -e '[.items[].id] == ["fixture"]' >/dev/null
"$keymaker" lookup fixture --item fixture | jq -e '
  .items[0].field_labels == ["password"] and
  (tostring | contains("fixture-vault-value") | not)
' >/dev/null

if printf '%s\n' invalid-token | "$keymaker" provision fixture --stdin; then
  echo "provision accepted an invalid token" >&2
  exit 1
fi
"$keymaker" run fixture --key FIXTURE_VALUE -- sh -ec '
  test "$FIXTURE_VALUE" = fixture-vault-value
  test -z "${VAULT_TOKEN+x}"
  test -z "${BAO_TOKEN+x}"
  test -z "${BAO_ADDR+x}"
'
if "$keymaker" run fixture --env FIXTURE_VALUE=vault://other/fixture#password -- true; then
  echo "accepted a reference outside the pinned mount" >&2
  exit 1
fi
