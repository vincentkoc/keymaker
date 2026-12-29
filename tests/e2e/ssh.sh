#!/usr/bin/env bash
set -euo pipefail
umask 077

keymaker=${1:-target/debug/keymaker}
sshd=(/usr/sbin/sshd)
pam=no
if [[ "$(uname -s)" == Linux ]]; then
  sudo -n install -d -m 755 /run/sshd
  sshd=(sudo -n /usr/sbin/sshd)
  pam=yes
fi
work=$(mktemp -d "$HOME/keymaker-ssh.XXXXXXXX")
fixture_path=/usr/bin:/bin
if [[ "${KEYMAKER_TEST_MOSH:-0}" == 1 ]]; then
  mosh_server=$(command -v mosh-server)
  fixture_path="${mosh_server%/*}:$fixture_path"
fi
server=
jump_server=
tunnel=
desktop_agent=
cleanup() {
  if [[ -n "$tunnel" ]]; then
    kill "$tunnel" 2>/dev/null || true
    wait "$tunnel" 2>/dev/null || true
  fi
  if [[ -n "$jump_server" ]]; then
    kill "$jump_server" 2>/dev/null || true
    wait "$jump_server" 2>/dev/null || true
  fi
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

for key in identity host other-host jump-identity jump-host; do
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
UsePAM $pam
SetEnv PATH=$fixture_path
CONF
"${sshd[@]}" -D -e -f "$work/sshd.conf" > "$work/sshd.log" 2>&1 &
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

jump_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
printf '[127.0.0.1]:%s %s\n' "$jump_port" "$(cat "$work/jump-host.pub")" > "$work/jump-known-hosts"
printf '[127.0.0.1]:%s %s\n' "$jump_port" "$(cat "$work/other-host.pub")" > "$work/wrong-jump-hosts"
cat > "$work/jump.conf" <<CONF
Port $jump_port
ListenAddress 127.0.0.1
HostKey $work/jump-host
AuthorizedKeysFile $work/jump-identity.pub
PidFile $work/jump.pid
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
AllowUsers $(id -un)
AllowTcpForwarding yes
UsePAM $pam
SetEnv PATH=$fixture_path
CONF
"${sshd[@]}" -D -e -f "$work/jump.conf" > "$work/jump.log" 2>&1 &
jump_server=$!
for ((i=0; i<50; i++)); do
  if (exec 3<>"/dev/tcp/127.0.0.1/$jump_port") 2>/dev/null; then
    break
  fi
  kill -0 "$jump_server"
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
  */jump) cat "${0%/*}/jump-identity" ;;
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

[ssh_targets.via-jump]
profile = "fixture"
key_ref = "op://$vault/fixture/private"
public_key = "$(cat "$work/identity.pub")"
host = "127.0.0.1"
user = "$(id -un)"
port = $port
known_hosts = "$work/known_hosts"
jump = "jump"

[ssh_targets.jump]
profile = "fixture"
key_ref = "op://$vault/fixture/jump"
public_key = "$(cat "$work/jump-identity.pub")"
host = "127.0.0.1"
user = "$(id -un)"
port = $jump_port
known_hosts = "$work/jump-known-hosts"

[ssh_targets.cycle]
profile = "fixture"
key_ref = "op://$vault/fixture/private"
public_key = "$(cat "$work/identity.pub")"
host = "127.0.0.1"
user = "$(id -un)"
port = $port
known_hosts = "$work/known_hosts"
jump = "cycle"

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

result=$("$keymaker" ssh via-jump --runtime-token -- printf via-jump-ok)
test "$result" = via-jump-ok
test "$(tail -n 2 "$work/reads")" = "$(printf 'private\njump')"

cp "$work/jump-known-hosts" "$work/correct-jump"
cp "$work/wrong-jump-hosts" "$work/jump-known-hosts"
if "$keymaker" ssh via-jump --runtime-token -- true 2>"$work/jump-refusal"; then
  echo "SSH accepted an unrecognized jump host key" >&2
  exit 1
fi
grep -q "Host key verification failed" "$work/jump-refusal"
mv "$work/correct-jump" "$work/jump-known-hosts"

read_count=$(wc -l < "$work/reads")
if "$keymaker" ssh cycle --runtime-token -- true 2>"$work/cycle-refusal"; then
  echo "SSH accepted a cyclic jump route" >&2
  exit 1
fi
grep -q "SSH jump chain must be acyclic" "$work/cycle-refusal"
if "$keymaker" ssh fixture --runtime-token --local-forward 0:443 -- true 2>"$work/port-refusal"; then
  echo "SSH accepted an out-of-range forwarding port" >&2
  exit 1
fi
grep -q "SSH local forwarding requires" "$work/port-refusal"
test "$(wc -l < "$work/reads")" = "$read_count"

argument="one two; ' three"
result=$("$keymaker" ssh fixture --runtime-token -- printf '<%s>' "$argument")
test "$result" = "<$argument>"
result=$("$keymaker" ssh fixture --runtime-token --tty -- sh -c 'test -t 0 && printf tty-ok')
test "$result" = tty-ok

if "$keymaker" ssh fixture --runtime-token --local-forward "$port:$port" -- true 2>"$work/occupied-port"; then
  echo "SSH ignored failure to bind an occupied local port" >&2
  exit 1
fi
grep -Eqi "address already in use|could not request local forwarding" "$work/occupied-port"

forward_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')
"$keymaker" ssh fixture --runtime-token --local-forward "$forward_port:$port" -- sleep 8 &
tunnel=$!
python3 - "$forward_port" <<'PYTHON'
import socket
import sys
import time

for _ in range(50):
    try:
        with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=0.2) as sock:
            assert sock.recv(256).startswith(b"SSH-2.0-")
            break
    except OSError:
        time.sleep(0.1)
else:
    raise AssertionError("managed loopback forward did not become ready")
PYTHON
kill -TERM "$tunnel"
status=0
wait "$tunnel" || status=$?
tunnel=
test "$status" = 143
python3 "$(dirname "$0")/ssh-pty.py" "$keymaker"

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

if [[ "${KEYMAKER_TEST_MOSH:-0}" == 1 ]]; then
  cp -L "$(command -v mosh)" "$work/mosh"
  cp -L "$(command -v mosh-client)" "$work/mosh-client"
  chmod 700 "$work/mosh" "$work/mosh-client"
  frontend_digest=$(shasum -a 256 "$work/mosh" | awk '{print $1}')
  client_digest=$(shasum -a 256 "$work/mosh-client" | awk '{print $1}')
  cat >> "$KEYMAKER_CONFIG_DIR/profiles.toml" <<TOML

[mosh]
frontend = "$work/mosh"
frontend_sha256 = "$frontend_digest"
client = "$work/mosh-client"
client_sha256 = "$client_digest"
TOML

  read_count=$(wc -l < "$work/reads")
  if "$keymaker" ssh fixture --runtime-token --mosh --local-forward 8080:80 -- true 2>"$work/mosh-conflict"; then
    echo "managed Mosh accepted TCP forwarding" >&2
    exit 1
  fi
  if "$keymaker" ssh fixture --runtime-token --mosh --mosh-ports 60000:59999 -- true 2>"$work/mosh-range"; then
    echo "managed Mosh accepted a reversed UDP range" >&2
    exit 1
  fi
  grep -q "invalid managed Mosh UDP port or range" "$work/mosh-range"
  test "$(wc -l < "$work/reads")" = "$read_count"

  python3 "$(dirname "$0")/mosh-pty.py" "$keymaker" fixture
  python3 "$(dirname "$0")/mosh-pty.py" "$keymaker" via-jump
fi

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
