#!/usr/bin/env bash
set -euo pipefail
umask 077

keymaker=${1:-target/debug/keymaker}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export KEYMAKER_CONFIG_DIR="$work/keymaker"
export KEYMAKER_SSH_CONFIG="$work/no-ssh-config"
mkdir -p "$KEYMAKER_CONFIG_DIR"

database="$work/fixture.kdbx"
printf '%s\n' 'fixture-unlock' 'fixture-unlock' | keepassxc-cli db-create -q -p -t 100 "$database"
printf '%s\n' 'fixture-unlock' | keepassxc-cli mkdir -q "$database" Apps
printf '%s\n' 'fixture-unlock' 'fixture-entry-value' | keepassxc-cli add -q -p \
  --username fixture-entry-user "$database" Apps/Example
printf '%s\n' 'fixture-unlock' 'fixture-root-value' | keepassxc-cli add -q -p \
  "$database" /Example
cp "$database" "$work/unpinned.kdbx"

cat > "$KEYMAKER_CONFIG_DIR/profiles.toml" <<TOML
[profiles.fixture]
backend = "keepass"
vaults = ["$database"]

[profiles.fixture.keys]
FIXTURE_VALUE = "keepass://$database#Apps/Example:Password"
ROOT_VALUE = "keepass://$database#Example:Password"
TOML

"$keymaker" doctor | jq -e '.[] | select(.component == "backend:keepass(fixture)" and .severity == "ok")' >/dev/null
printf '%s\n' 'fixture-unlock' | "$keymaker" provision fixture --stdin
if printf '%s\n' 'wrong-password' | "$keymaker" provision fixture --stdin; then
  echo "accepted an invalid database password" >&2
  exit 1
fi
"$keymaker" lookup fixture --query APPS --item Apps/Example | jq -e '
  [.items[].id] == ["Apps/Example"] and
  (.items[0].field_labels | index("Password") != null) and
  (tostring | contains("fixture-entry-") | not)
' >/dev/null
AMBIENT_REF="KeePass://elsewhere#example:Password" \
  "$keymaker" run fixture --key FIXTURE_VALUE --key ROOT_VALUE -- sh -ec '
    test "$FIXTURE_VALUE" = fixture-entry-value
    test "$ROOT_VALUE" = fixture-root-value
    test -z "${AMBIENT_REF+x}"
  '
KEYMAKER_TOKEN_FIXTURE=fixture-unlock "$keymaker" run fixture --runtime-token \
  --env "FIXTURE_USER=keepass://$database#Apps/Example:UserName" -- sh -ec '
    test "$FIXTURE_USER" = fixture-entry-user
    test -z "${KEYMAKER_TOKEN_FIXTURE+x}"
  '
for ref in "$work/unpinned.kdbx#Apps/Example:Password" "$database#Apps/Example:Unknown" "$database#Missing:Password"; do
  if "$keymaker" run fixture --env "FIXTURE_VALUE=keepass://$ref" -- true; then
    echo "accepted a reference that should be refused" >&2
    exit 1
  fi
done
