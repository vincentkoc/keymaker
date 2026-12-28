![Une main tend un trousseau de clés en laiton vers une porte éclairée par le soleil](../../docs/keymaker.jpg)

# Keymaker

Donnez à un agent d’IA la clé dont il a besoin sans lui ouvrir tout le coffre-fort.

Keymaker fait partie de [vstack](https://github.com/vincentkoc/vstack).

[![Intégration continue](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml)
[![Licence MIT](https://img.shields.io/badge/license-MIT-24634f)](../../LICENSE)
[![Soutenir le projet](https://img.shields.io/badge/Sponsor-vincentkoc-bd4574)](https://github.com/sponsors/vincentkoc)

[English](https://github.com/vincentkoc/keymaker/blob/main/README.md) · [简体中文](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.es.md) · **Français** · [Deutsch](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ru.md)

Un agent de compilation a besoin d’un jeton pour l’environnement de préproduction. Votre outil de déploiement a besoin d’une clé SSH pour un seul serveur. Keymaker est un outil en ligne de commande écrit en Rust qui répond à ces deux besoins : il transmet à un processus enfant les secrets que vous désignez par leur nom ou démarre un agent SSH temporaire pour exécuter une commande.

Chaque profil énumère les coffres-forts, les projets, les points de montage ou les fichiers qu’il peut utiliser. Si vous donnez au compte utilisé chez le fournisseur l’accès à un autre coffre-fort, celui-ci n’est pas pour autant ajouté au profil.

## Essayez Keymaker sans coffre-fort

Installez Keymaker à partir des sources avec Git et la version stable de Rust (avec Cargo). La première compilation télécharge les dépendances. Vérifiez que le répertoire `bin` de Cargo figure dans votre `PATH`.

```sh
git clone https://github.com/vincentkoc/keymaker.git
cd keymaker
cargo install --locked --path .
keymaker --version
```

Sous macOS ou Linux, exécutez ce bloc dans Bash. Il crée un profil temporaire dans lequel un seul nom est enregistré, `BUILD_TOKEN`, puis demande `PROD_TOKEN`. Vous n’avez besoin ni d’un compte, ni d’un jeton, ni de l’outil en ligne de commande de 1Password.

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

`status` affiche `BUILD_TOKEN` et indique `"token_present": false`. La deuxième commande **doit échouer** avec le code de sortie `2` avant que Keymaker ne contacte le coffre-fort ou n’exécute `echo` :

```text
keymaker: refused: key 'PROD_TOKEN' is not registered in profile 'build'
```

## Utilisez votre propre profil

Keymaker lit le fichier `profiles.toml` dans `~/.config/keymaker` sous macOS et Linux ou dans `%LOCALAPPDATA%\keymaker` sous Windows. Vous pouvez choisir un autre répertoire avec `KEYMAKER_CONFIG_DIR`. Sous Unix, gardez le répertoire privé (`700`) et réservez les droits de lecture et d’écriture du fichier à son propriétaire (`600`). Enregistrez dans le fichier les références aux secrets, pas leurs valeurs.

Les exemples ci-dessous supposent que vous avez configuré le profil `build`, enregistré la cible `builder` et installé l’outil en ligne de commande du gestionnaire de secrets correspondant. Remplacez ces noms par les vôtres. Ne transmettez des secrets qu’à une commande de confiance : elle peut les lire et les retransmettre.

### Exécuter une commande

```sh
keymaker run build --key BUILD_TOKEN -- ./build
```

`--key` recherche un nom enregistré. `--env NAME=URI` accepte une référence directe dans les limites du profil. Keymaker filtre les [variables d’initialisation et les références à des secrets qu’il reconnaît](../../src/env_scrub.rs) avant d’ajouter les valeurs demandées. Le processus enfant peut toujours recevoir d’autres variables d’environnement.

### Se connecter en SSH

```sh
keymaker ssh-target builder
keymaker ssh builder -- uname -a
keymaker ssh-agent builder -- git ls-remote builder:team/app.git
```

`ssh-target` affiche les paramètres de la cible. `ssh` vérifie rigoureusement l’identité du serveur à l’aide de la liste des hôtes connus et applique les [restrictions sur les algorithmes SSH](../../src/crypto_policy.rs). `ssh-agent` met un agent temporaire à la disposition de Git, de rsync, de mosh ou d’un autre outil de transport. Chaque outil gère ses propres paramètres de connexion. Par défaut, la clé reste valide pendant 300 secondes.

## Gestionnaires de secrets

| Gestionnaire | Référence | Fonctionne hors ligne |
| --- | --- | --- |
| [1Password](../../src/backends/onepassword.rs) | `op://<vault-id>/<item>/<field>` | Non |
| [Bitwarden Secrets Manager](../../src/backends/bitwarden.rs) | `bws://<project>/<secret>` | Non |
| [HashiCorp Vault / OpenBao](../../src/backends/hashicorp_vault.rs) | `vault://<mount>/<path>#<field>` | Non |
| [SOPS + age](../../src/backends/sops_age.rs) | `sops://<file>#<dot.path>` | Oui |

Pour 1Password, indiquez l’identifiant du coffre-fort (26 caractères composés de lettres minuscules et de chiffres), et non son nom d’affichage.

Utilisez `keymaker doctor` pour diagnostiquer les problèmes et `keymaker lookup --help` pour savoir comment rechercher des métadonnées. Pour le stockage dans un fichier, `keymaker provision build --store file --stdin` lit un jeton via un tube privé. Ne saisissez jamais de jeton sur la ligne de commande. Si une opération d’écriture renvoie le code de sortie `3`, vérifiez le résultat avant de réessayer.

Pour plus de détails sur la configuration et la mise en œuvre, consultez les [champs du profil](../../src/config.rs) et la [spécification des gestionnaires de secrets](../../docs/BACKEND-SPEC.md).

## Vérification

Le système d’intégration continue teste le code Rust sous Linux, macOS et Windows. Les [preuves formelles en Lean 4](../../proofs/Keymaker/SecurityInvariants.lean) portent sur le modèle de politique de sécurité, notamment la sélection des coffres-forts et le filtrage des variables d’environnement. Elles ne vérifient ni le binaire Rust ni les outils externes. Pour lancer les vérifications depuis la racine du dépôt, installez rustfmt et Clippy avec Rust et utilisez elan pour gérer Lean.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
(cd proofs && lake build)
```

## Pourquoi Keymaker ?

Le nom est un clin d’œil au Maître des clés de *Matrix Reloaded*. Il porte tout un trousseau de clés. Vous n’avez besoin que de celle qui ouvre votre porte.
