![Una mano lleva un manojo de llaves de latón hacia una puerta iluminada por el sol](../../docs/keymaker.jpg)

# Keymaker

Dale a un agente de IA la llave que necesita sin darle acceso a toda la bóveda.

Keymaker forma parte de [vstack](https://github.com/vincentkoc/vstack).

[![Integración continua](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml)
[![Licencia MIT](https://img.shields.io/badge/license-MIT-24634f)](../../LICENSE)
[![Patrocinar](https://img.shields.io/badge/Sponsor-vincentkoc-bd4574)](https://github.com/sponsors/vincentkoc)

[English](https://github.com/vincentkoc/keymaker/blob/main/README.md) · [简体中文](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ko.md) · **Español** · [Français](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ru.md)

Un agente de compilación necesita un token para el entorno de preproducción. Tu herramienta de despliegue necesita una clave SSH para un solo servidor. Keymaker es una herramienta de línea de comandos escrita en Rust que resuelve ambos casos: pasa los secretos que indiques por nombre a un proceso hijo o inicia un agente SSH temporal para ejecutar un comando.

Cada perfil enumera las bóvedas, los proyectos, los puntos de montaje o los archivos que puede usar. Si le das a la cuenta del proveedor acceso a otra bóveda, esa bóveda no se añade al perfil.

## Prueba Keymaker sin una bóveda

Instala Keymaker desde el código fuente con Git y la versión estable de Rust (con Cargo). La primera compilación descarga las dependencias. Asegúrate de que el directorio `bin` de Cargo esté en tu `PATH`.

```sh
git clone https://github.com/vincentkoc/keymaker.git
cd keymaker
cargo install --locked --path .
keymaker --version
```

En macOS o Linux, ejecuta este bloque en Bash. Crea un perfil temporal con un único nombre registrado, `BUILD_TOKEN`, y luego solicita `PROD_TOKEN`. No necesitas una cuenta, un token ni la herramienta de línea de comandos de 1Password.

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

`status` muestra `BUILD_TOKEN` e indica `"token_present": false`. El segundo comando **debe fallar** con el código de salida `2` antes de que Keymaker se conecte a la bóveda o ejecute `echo`:

```text
keymaker: refused: key 'PROD_TOKEN' is not registered in profile 'build'
```

## Usa tu propio perfil

Keymaker lee el archivo `profiles.toml` de `~/.config/keymaker` en macOS y Linux o de `%LOCALAPPDATA%\keymaker` en Windows. Puedes cambiar ese directorio con `KEYMAKER_CONFIG_DIR`. En Unix, mantén el directorio privado (`700`) y limita los permisos de lectura y escritura del archivo a su propietario (`600`). Guarda en el archivo las referencias a los secretos, no sus valores.

Los ejemplos siguientes suponen que ya has configurado el perfil `build`, registrado el destino `builder` e instalado la herramienta de línea de comandos del gestor de secretos correspondiente. Sustituye esos nombres por los tuyos. Pasa secretos solo a comandos de confianza: pueden leerlos y reenviarlos.

### Ejecuta un comando

```sh
keymaker run build --key BUILD_TOKEN -- ./build
```

`--key` busca un nombre registrado. `--env NAME=URI` acepta una referencia directa dentro de los límites del perfil. Keymaker filtra las [variables de inicialización y referencias a secretos que reconoce](../../src/env_scrub.rs) antes de añadir los valores solicitados. El proceso hijo aún puede recibir otras variables de entorno.

### Conéctate por SSH

```sh
keymaker ssh-target builder
keymaker ssh builder -- uname -a
keymaker ssh-agent builder -- git ls-remote builder:team/app.git
```

`ssh-target` muestra la configuración del destino. `ssh` verifica estrictamente la identidad del servidor con la lista de servidores conocidos y aplica las [restricciones de algoritmos SSH](../../src/crypto_policy.rs). `ssh-agent` pone un agente temporal a disposición de Git, rsync, mosh u otro programa de transporte. Cada programa gestiona su propia configuración de conexión. De forma predeterminada, la clave es válida durante 300 segundos.

## Gestores de secretos

| Gestor | Referencia | Funciona sin conexión |
| --- | --- | --- |
| [1Password](../../src/backends/onepassword.rs) | `op://<vault-id>/<item>/<field>` | No |
| [Bitwarden Secrets Manager](../../src/backends/bitwarden.rs) | `bws://<project>/<secret>` | No |
| [HashiCorp Vault / OpenBao](../../src/backends/hashicorp_vault.rs) | `vault://<mount>/<path>#<field>` | No |
| [SOPS + age](../../src/backends/sops_age.rs) | `sops://<file>#<dot.path>` | Sí |

Para 1Password, especifica el ID de la bóveda (26 caracteres entre letras minúsculas y dígitos), no su nombre visible.

Usa `keymaker doctor` para diagnosticar problemas y `keymaker lookup --help` para consultar cómo buscar metadatos. Si guardas el token en un archivo, `keymaker provision build --store file --stdin` lo lee a través de una tubería privada. Nunca escribas un token en la línea de comandos. Si una operación de escritura devuelve el código de salida `3`, comprueba el resultado antes de volver a intentarlo.

Para más detalles sobre la configuración y la implementación, consulta los [campos del perfil](../../src/config.rs) y la [especificación de los gestores de secretos](../../docs/BACKEND-SPEC.md).

## Verificación

El sistema de integración continua prueba el código Rust en Linux, macOS y Windows. Las [demostraciones formales en Lean 4](../../proofs/Keymaker/SecurityInvariants.lean) abarcan el modelo de políticas, incluida la selección de bóvedas y el filtrado de variables de entorno. No verifican el binario de Rust ni las herramientas externas. Para ejecutar las comprobaciones desde la raíz del repositorio, instala rustfmt y Clippy junto con Rust y usa elan para gestionar Lean.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
(cd proofs && lake build)
```

## ¿Por qué Keymaker?

El nombre es un guiño al Cerrajero de *Matrix Reloaded*. Él lleva un llavero lleno de llaves. Tú solo necesitas la que abre tu puerta.
