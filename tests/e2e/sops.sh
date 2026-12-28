#!/usr/bin/env bash
set -euo pipefail
umask 077

keymaker=${1:-target/debug/keymaker}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export KEYMAKER_CONFIG_DIR="$work/keymaker"
export XDG_CONFIG_HOME="$work/ambient"
export KEYMAKER_SSH_CONFIG="$work/no-ssh-config"
mkdir -p "$KEYMAKER_CONFIG_DIR" "$XDG_CONFIG_HOME/sops/age"

age-keygen -o "$work/age.key" 2>/dev/null
age-keygen -o "$work/wrong.key" 2>/dev/null
recipient=$(age-keygen -y "$work/age.key")
printf '%s\n' '{"app":{"password":"fixture-sops-secret","port":443},"other":"fixture-sops-other"}' > "$work/plain.json"
sops encrypt --age "$recipient" --config /dev/null "$work/plain.json" > "$work/pinned.json"
sops encrypt --age "$recipient" --config /dev/null "$work/plain.json" > "$work/unpinned.json"
rm -- "$work/plain.json"

cat > "$KEYMAKER_CONFIG_DIR/profiles.toml" <<TOML
[profiles.fixture]
backend = "sops-age"
vaults = ["$work/pinned.json"]

[profiles.fixture.keys]
FIXTURE_VALUE = "sops://$work/pinned.json#app.password"
TOML

"$keymaker" doctor | jq -e '.[] | select(.component == "backend:sops-age(fixture)" and .severity == "ok")' >/dev/null
printf '%s\n' "$work/age.key" | "$keymaker" provision fixture --stdin
"$keymaker" lookup fixture --query APP | jq -e '
  .items[0].field_labels == ["app.password", "app.port"] and
  (tostring | contains("fixture-sops-") | not)
' >/dev/null

SOPS_AGE_KEY_FILE="$work/wrong.key" AMBIENT_REF="SoPs://elsewhere#password" \
  "$keymaker" run fixture --key FIXTURE_VALUE -- sh -ec '
    test "$FIXTURE_VALUE" = fixture-sops-secret
    test -z "${SOPS_AGE_KEY_FILE+x}"
    test -z "${AMBIENT_REF+x}"
  '

# The normal default location must not rescue a rejected explicit identity.
cp "$work/age.key" "$XDG_CONFIG_HOME/sops/age/keys.txt"
if printf '%s\n' "$work/wrong.key" | "$keymaker" provision fixture --stdin; then
  echo "provision accepted the wrong explicit identity" >&2
  exit 1
fi
"$keymaker" run fixture --key FIXTURE_VALUE -- sh -ec 'test "$FIXTURE_VALUE" = fixture-sops-secret'

for ref in "$work/unpinned.json#app.password" "$work/pinned.json#app.port" "$work/pinned.json#app.missing"; do
  if "$keymaker" run fixture --env "FIXTURE_VALUE=sops://$ref" -- true; then
    echo "accepted a reference that should be refused" >&2
    exit 1
  fi
done

# Exercise the inline identity form through explicit runtime mode as well.
KEYMAKER_TOKEN_FIXTURE=$(awk '/^AGE-SECRET-KEY-/{print}' "$work/age.key") \
  "$keymaker" run fixture --runtime-token --key FIXTURE_VALUE -- sh -ec '
    test "$FIXTURE_VALUE" = fixture-sops-secret
    test -z "${KEYMAKER_TOKEN_FIXTURE+x}"
  '
