#!/usr/bin/env bash
set -euo pipefail
umask 077

mode=${1:?pass smoke or authenticated}
keymaker=${2:-target/debug/keymaker}
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export KEYMAKER_CONFIG_DIR="$work/keymaker"
export KEYMAKER_SSH_CONFIG="$work/no-ssh-config"
mkdir -p "$KEYMAKER_CONFIG_DIR"

project=${KEYMAKER_E2E_BWS_PROJECT:-00000000-0000-4000-8000-000000000001}
if ! [[ "$project" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
  echo "the fixture project must be a lowercase UUID" >&2
  exit 1
fi

cat > "$KEYMAKER_CONFIG_DIR/profiles.toml" <<TOML
[profiles.fixture]
backend = "bws"
vaults = ["$project"]

[profiles.fixture.keys]
FIXTURE_VALUE = "bws://$project/KEYMAKER_E2E"
TOML

"$keymaker" doctor | jq -e '.[] | select(.component == "backend:bitwarden(fixture)" and .severity == "ok")' >/dev/null
case "$mode" in
  smoke)
    bws secret list --help | grep -F '[PROJECT_ID]'
    if printf '%s\n' invalid-test-token | "$keymaker" provision fixture --stdin; then
      echo "accepted an invalid bws token" >&2
      exit 1
    fi
    test ! -e "$KEYMAKER_CONFIG_DIR/tokens/fixture.token"
    ;;
  authenticated)
    : "${KEYMAKER_E2E_BWS_PROJECT:?configure the fixture project UUID}"
    : "${KEYMAKER_TOKEN_FIXTURE:?configure a read-only fixture machine account token}"
    printf '%s\n' "$KEYMAKER_TOKEN_FIXTURE" | "$keymaker" provision fixture --stdin
    "$keymaker" lookup fixture --item KEYMAKER_E2E | jq -e '
      [.items[].title] == ["KEYMAKER_E2E"] and
      (tostring | contains("keymaker-bws-e2e-value") | not)
    ' >/dev/null
    "$keymaker" run fixture --key FIXTURE_VALUE -- sh -ec '
      test "$FIXTURE_VALUE" = keymaker-bws-e2e-value
      test -z "${KEYMAKER_TOKEN_FIXTURE+x}"
      test -z "${BWS_ACCESS_TOKEN+x}"
    '
    ;;
  *)
    echo "expected smoke or authenticated mode" >&2
    exit 1
    ;;
esac
