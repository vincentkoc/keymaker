#!/usr/bin/env bash
set -euo pipefail
umask 077

keymaker=${1:-target/debug/keymaker}
work=$(mktemp -d "$HOME/keymaker-ssh.XXXXXXXX")
server=
desktop_agent=
cleanup() {
  if [[ -n "$desktop_agent" ]]; then
    kill "$desktop_agent" 2>/dev/null || true
    wait "$desktop_agent" 2>/dev/null || true
  fi
  if [[ -n "$server" ]]; then
    kill "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  rm -rf -- "$work"
}
trap cleanup EXIT

for key in identity host other-host; do
  ssh-keygen -q -t ed25519 -C fixture -N '' -f "$work/$key"
done
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
printf '[127.0.0.1]:%s %s\n' "$port" "$(cat "$work/host.pub")" > "$work/known_hosts"
printf '[127.0.0.1]:%s %s\n' "$port" "$(cat "$work/other-host.pub")" > "$work/wrong_hosts"

cat > "$work/sshd.conf" <<CONF
Port $port
ListenAddress 127.0.0.1
HostKey $work/host
AuthorizedKeysFile $work/identity.pub
PidFile $work/sshd.pid
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers $(id -un)
UsePAM yes
CONF
sudo install -d -m 755 /run/sshd
sudo -n /usr/sbin/sshd -D -e -f "$work/sshd.conf" > "$work/sshd.log" 2>&1 &
server=$!
for ((i=0; i<50; i++)); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    break
  fi
  if ! kill -0 "$server" 2>/dev/null; then
    cat "$work/sshd.log" >&2
    exit 1
  fi
  sleep 0.1
done

ssh-agent -D -a "$work/desktop.sock" > "$work/desktop.log" 2>&1 &
desktop_agent=$!
for ((i=0; i<50; i++)); do
  [[ -S "$work/desktop.sock" ]] && break
  sleep 0.1
done
test -S "$work/desktop.sock"
SSH_AUTH_SOCK="$work/desktop.sock" ssh-add "$work/identity"

# Credential fixture supplies a synthetic key. SSH and its agent are real OpenSSH.
cat > "$work/provider" <<'SH'
#!/usr/bin/env bash
set -eu
test "$OP_SERVICE_ACCOUNT_TOKEN" = fixture-token
printf '%s\n' "${3##*/}" >> "${0%/*}/reads"
case "$3" in
  */private) cat "${0%/*}/identity" ;;
  */public) cat "${0%/*}/identity.pub" ;;
  *) exit 2 ;;
esac
SH
chmod 700 "$work/provider"
export KEYMAKER_CONFIG_DIR="$work/config"
export KEYMAKER_TOKEN_FIXTURE=fixture-token
mkdir "$KEYMAKER_CONFIG_DIR"
vault=abcdefghijklmnopqrstuvwxyz
cat > "$KEYMAKER_CONFIG_DIR/profiles.toml" <<TOML
[profiles.fixture]
backend = "op"
vaults = ["$vault"]
binary = "$work/provider"

[ssh_targets.fixture]
profile = "fixture"
key_ref = "op://$vault/fixture/private"
public_key = "$(cat "$work/identity.pub")"
host = "127.0.0.1"
user = "$(id -un)"
port = $port
ttl_seconds = 2
known_hosts = "$work/known_hosts"

[ssh_targets.fixture.auth.automation]
kind = "vault"
profile = "fixture"
key_ref = "op://$vault/fixture/private"
public_key = "$(cat "$work/identity.pub")"

[ssh_targets.fixture.auth.desktop]
kind = "ssh-agent"
socket = "$work/desktop.sock"
public_key = "$(cat "$work/identity.pub")"

[ssh_targets.desktop-only]
host = "127.0.0.1"
user = "$(id -un)"
port = $port
known_hosts = "$work/known_hosts"

[ssh_targets.desktop-only.auth.desktop]
kind = "ssh-agent"
socket = "$work/desktop.sock"
public_key = "$(cat "$work/identity.pub")"

[ssh_targets.wrong-identity]
profile = "fixture"
key_ref = "op://$vault/fixture/private"
public_key = "$(cat "$work/other-host.pub")"
host = "127.0.0.1"
user = "$(id -un)"
port = $port
known_hosts = "$work/known_hosts"

[ssh_targets.wrong-host]
profile = "fixture"
key_ref = "op://$vault/fixture/private"
host = "127.0.0.1"
user = "$(id -un)"
port = $port
known_hosts = "$work/wrong_hosts"
TOML

result=$("$keymaker" ssh fixture --runtime-token -- printf fixture-ssh-ok)
test "$result" = fixture-ssh-ok
test "$(cat "$work/reads")" = private

result=$(SSH_AUTH_SOCK=/invalid/ambient.sock "$keymaker" ssh fixture --auth desktop -- printf desktop-ok)
test "$result" = desktop-ok
result=$("$keymaker" ssh desktop-only --auth desktop -- printf desktop-only-ok)
test "$result" = desktop-only-ok
test "$(cat "$work/reads")" = private
kill -0 "$desktop_agent"
SSH_AUTH_SOCK="$work/desktop.sock" ssh-add -L >/dev/null

if "$keymaker" ssh fixture --auth desktop --runtime-token -- true 2>"$work/desktop-runtime"; then
  echo "SSH accepted a runtime token for a borrowed agent" >&2
  exit 1
fi
grep -q "does not accept runtime tokens" "$work/desktop-runtime"
if "$keymaker" ssh fixture --auth unavailable --runtime-token -- true 2>"$work/unavailable-auth"; then
  echo "SSH fell back after an unavailable named route" >&2
  exit 1
fi
grep -q "selected SSH auth route is unavailable" "$work/unavailable-auth"
test "$(cat "$work/reads")" = private

result=$("$keymaker" ssh fixture --auth automation --runtime-token -- printf automation-ok)
test "$result" = automation-ok
test "$(wc -l < "$work/reads" | tr -d ' ')" = 2

if "$keymaker" ssh wrong-identity --runtime-token -- true 2>"$work/identity-refusal"; then
  echo "SSH accepted a mismatched public identity" >&2
  exit 1
fi
grep -q "loaded SSH identity does not match the configured public key" "$work/identity-refusal"
if "$keymaker" ssh wrong-host --runtime-token -- true 2>"$work/host-refusal"; then
  echo "SSH accepted an unrecognized host key" >&2
  exit 1
fi
grep -q "Host key verification failed" "$work/host-refusal"

socket=$("$keymaker" ssh-agent fixture --runtime-token -- sh -ec '
  ssh-add -L >/dev/null
  sleep 3
  if ssh-add -L >/dev/null 2>&1; then
    echo "SSH identity survived its lifetime" >&2
    exit 1
  fi
  printf "%s\n" "$SSH_AUTH_SOCK"
')
test -n "$socket"
test ! -e "$socket"

cat >> "$KEYMAKER_CONFIG_DIR/profiles.toml" <<TOML

[ssh_targets.conflicting-pin]
profile = "fixture"
key_ref = "op://$vault/fixture/private"
public_key = "$(cat "$work/identity.pub")"
public_key_ref = "op://$vault/fixture/public"
host = "127.0.0.1"
TOML
read_count=$(wc -l < "$work/reads")
if "$keymaker" ssh conflicting-pin --runtime-token -- true 2>"$work/pin-conflict"; then
  echo "SSH accepted conflicting public key sources" >&2
  exit 1
fi
grep -q "may configure only one public key source" "$work/pin-conflict"
test "$(wc -l < "$work/reads")" = "$read_count"
