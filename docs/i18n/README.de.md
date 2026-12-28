![Eine Hand hält einen Ring mit Messingschlüsseln in Richtung einer sonnenbeschienenen Tür](../../docs/keymaker.jpg)

# Keymaker

Gib einem KI-Agenten den Schlüssel, den er braucht, ohne ihm gleich den ganzen Tresor zu öffnen.

Keymaker ist Teil von [vstack](https://github.com/vincentkoc/vstack).

[![CI](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml)
[![MIT-Lizenz](https://img.shields.io/badge/license-MIT-24634f)](../../LICENSE)
[![Projekt unterstützen](https://img.shields.io/badge/Sponsor-vincentkoc-bd4574)](https://github.com/sponsors/vincentkoc)

[English](https://github.com/vincentkoc/keymaker/blob/main/README.md) · [简体中文](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.fr.md) · **Deutsch** · [Русский](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ru.md)

Ein Build-Agent braucht ein Token für die Staging-Umgebung. Dein Deployment-Tool braucht einen SSH-Schlüssel für einen einzigen Host. Keymaker ist ein in Rust geschriebenes Kommandozeilenprogramm für beide Fälle: Es übergibt Secrets anhand ihres Namens an einen Kindprozess oder startet für einen Befehl einen temporären SSH-Agenten.

Jedes Profil legt fest, welche Tresore, Projekte, Mounts oder Dateien es nutzen darf. Wenn du dem Konto beim Anbieter Zugriff auf einen weiteren Tresor gewährst, wird dieser dadurch nicht ins Profil aufgenommen.

## Ohne Tresor ausprobieren

Für die Installation aus dem Quellcode brauchst du Git und die stabile Version von Rust mit Cargo. Beim ersten Build lädt Cargo die Abhängigkeiten herunter. Achte darauf, dass das `bin`-Verzeichnis von Cargo in deinem `PATH` steht.

```sh
git clone https://github.com/vincentkoc/keymaker.git
cd keymaker
cargo install --locked --path .
keymaker --version
```

Führe den folgenden Block unter macOS oder Linux in Bash aus. Er erstellt ein temporäres Profil mit nur einem registrierten Namen, `BUILD_TOKEN`, und fordert dann `PROD_TOKEN` an. Dafür brauchst du weder ein Konto noch ein Token noch die 1Password-CLI.

```bash
(
  set -e
  umask 077
  demo=$(mktemp -d)
  trap 'rm -f "$demo/profiles.toml"; rmdir "$demo"' EXIT
  export KEYMAKER_CONFIG_DIR="$demo"
  cat > "$demo/profiles.toml" <<'TOML'
[profiles.build]
backend = "op"
vaults = ["abcdefghijklmnopqrstuvwxyz"]
[profiles.build.keys]
BUILD_TOKEN = "op://abcdefghijklmnopqrstuvwxyz/ci/token"
TOML
  keymaker status
  keymaker run build --key PROD_TOKEN -- echo 'unexpected'
)
```

`status` listet `BUILD_TOKEN` auf und meldet `"token_present": false`. Der zweite Befehl **soll mit Exit-Code `2` fehlschlagen**, noch bevor Keymaker den Tresor kontaktiert oder `echo` ausführt:

```text
keymaker: refused: key 'PROD_TOKEN' is not registered in profile 'build'
```

## Ein eigenes Profil verwenden

Keymaker liest die Datei `profiles.toml` unter macOS und Linux aus `~/.config/keymaker`, unter Windows aus `%LOCALAPPDATA%\keymaker`. Mit `KEYMAKER_CONFIG_DIR` kannst du ein anderes Verzeichnis angeben. Unter Unix solltest du den Zugriff auf das Verzeichnis auf den Eigentümer beschränken (`700`). Auch die Datei sollte nur der Eigentümer lesen und schreiben dürfen (`600`). Speichere in der Datei nur Verweise auf Secrets, nicht deren Werte.

Die folgenden Beispiele setzen ein konfiguriertes Profil `build`, ein registriertes Ziel `builder` und die CLI des jeweiligen Backends voraus. Ersetze die Namen durch deine eigenen. Übergib Secrets nur an Befehle, denen du vertraust: Sie können die Werte lesen und weitergeben.

### Einen Befehl ausführen

```sh
keymaker run build --key BUILD_TOKEN -- ./build
```

`--key` schlägt einen registrierten Namen nach. Mit `--env NAME=URI` kannst du direkt auf ein Secret verweisen, sofern das Profil den Zugriff erlaubt. Keymaker filtert [bekannte Bootstrap-Variablen und Verweise auf Secrets](../../src/env_scrub.rs) heraus, bevor es die angeforderten Werte hinzufügt. Andere Umgebungsvariablen können weiterhin an den Kindprozess gelangen.

### Eine SSH-Verbindung herstellen

```sh
keymaker ssh-target builder
keymaker ssh builder -- uname -a
keymaker ssh-agent builder -- git ls-remote builder:team/app.git
```

`ssh-target` zeigt die Einstellungen des Ziels an. `ssh` prüft den Hostschlüssel strikt anhand der Liste bekannter Hosts und setzt die [Einschränkungen für SSH-Algorithmen](../../src/crypto_policy.rs) durch. `ssh-agent` stellt Git, rsync, mosh oder einem anderen Transportprogramm einen temporären Agenten zur Verfügung. Die Verbindungseinstellungen legt das jeweilige Programm selbst fest. Standardmäßig ist der Schlüssel 300 Sekunden lang gültig.

## Backends

| Backend | Verweis | Offline nutzbar |
| --- | --- | --- |
| [1Password](../../src/backends/onepassword.rs) | `op://<vault-id>/<item>/<field>` | Nein |
| [Bitwarden Secrets Manager](../../src/backends/bitwarden.rs) | `bws://<project>/<secret>` | Nein |
| [HashiCorp Vault / OpenBao](../../src/backends/hashicorp_vault.rs) | `vault://<mount>/<path>#<field>` | Nein |
| [SOPS + age](../../src/backends/sops_age.rs) | `sops://<file>#<dot.path>` | Ja |

Gib bei 1Password die feste Tresor-ID an, nicht den Anzeigenamen. Die ID besteht aus 26 Zeichen (Kleinbuchstaben und Ziffern).

Nutze `keymaker doctor` zur Diagnose. Hinweise zur Suche nach Metadaten findest du mit `keymaker lookup --help`. Zum Speichern in einer Datei liest `keymaker provision build --store file --stdin` das Token aus einer privaten Pipe. Gib ein Token niemals direkt in der Befehlszeile an. Wenn ein Schreibvorgang den Exit-Code `3` zurückgibt, prüfe das Ergebnis, bevor du den Vorgang wiederholst.

Einzelheiten zu Konfiguration und Implementierung findest du in der Übersicht der [Profilfelder](../../src/config.rs) und in der [Backend-Spezifikation](../../docs/BACKEND-SPEC.md).

## Überprüfung

Die CI testet den Rust-Code unter Linux, macOS und Windows. Die [Beweise in Lean 4](../../proofs/Keymaker/SecurityInvariants.lean) decken das Regelmodell ab, einschließlich der Auswahl des Tresors und der Filterung von Umgebungsvariablen. Sie verifizieren weder das kompilierte Rust-Programm noch externe Werkzeuge. Um die Prüfungen im Stammverzeichnis des Repositorys auszuführen, installiere Rust mit rustfmt und Clippy und verwende für Lean den Toolchain-Manager elan.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
(cd proofs && lake build)
```

## Warum Keymaker?

Der Name ist eine Anspielung auf den Schlüsselmacher aus *Matrix Reloaded*. Er trägt einen ganzen Bund Schlüssel bei sich. Du brauchst nur den einen, der deine Tür öffnet.
