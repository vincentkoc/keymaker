![Рука со связкой латунных ключей тянется к освещённому солнцем дверному проёму](../../docs/keymaker.jpg)

# Keymaker

Дайте ИИ-агенту нужный ключ, не открывая ему доступ ко всему хранилищу.

Keymaker — часть [vstack](https://github.com/vincentkoc/vstack).

[![CI](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml)
[![Лицензия MIT](https://img.shields.io/badge/license-MIT-24634f)](../../LICENSE)
[![Поддержать проект](https://img.shields.io/badge/Sponsor-vincentkoc-bd4574)](https://github.com/sponsors/vincentkoc)

[English](https://github.com/vincentkoc/keymaker/blob/main/README.md) · [简体中文](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.de.md) · **Русский**

Агенту сборки нужен токен для доступа к тестовому стенду (staging). Инструменту развёртывания нужен SSH-ключ для одного конкретного хоста. С обеими задачами справится Keymaker — утилита командной строки, написанная на Rust. Она передаёт дочернему процессу секреты по их именам или запускает временный SSH-агент для выполнения команды.

В каждом профиле перечислены доступные ему хранилища, проекты, точки монтирования или файлы. Если вы предоставите учётной записи в исходном сервисе доступ ещё к одному хранилищу, в профиль оно автоматически не добавится.

## Как попробовать без хранилища

Для установки из исходного кода понадобятся Git и стабильная версия Rust с Cargo. При первой сборке Cargo скачает зависимости. Убедитесь, что каталог `bin` утилиты Cargo указан в `PATH`.

```sh
git clone https://github.com/vincentkoc/keymaker.git
cd keymaker
cargo install --locked --path .
keymaker --version
```

В macOS или Linux выполните в Bash следующий блок команд. Он создаст временный профиль с единственным зарегистрированным именем `BUILD_TOKEN`, а затем запросит `PROD_TOKEN`. Вам не понадобятся ни учётная запись, ни токен, ни утилита командной строки 1Password.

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

Команда `status` выведет имя `BUILD_TOKEN` и значение `"token_present": false`. Вторая команда **должна завершиться с ошибкой** и кодом `2` ещё до того, как Keymaker обратится к хранилищу или запустит `echo`:

```text
keymaker: refused: key 'PROD_TOKEN' is not registered in profile 'build'
```

## Как использовать свой профиль

В macOS и Linux Keymaker читает файл `profiles.toml` из каталога `~/.config/keymaker`, а в Windows — из `%LOCALAPPDATA%\keymaker`. Чтобы указать другой каталог, задайте переменную `KEYMAKER_CONFIG_DIR`. В Unix разрешите доступ к каталогу только владельцу (`700`). Читать и изменять файл тоже должен только его владелец (`600`). Храните в файле ссылки на секреты, а не сами значения.

В примерах ниже предполагается, что вы уже настроили профиль `build`, зарегистрировали целевой хост `builder` и установили утилиту командной строки для нужного бэкенда. Подставьте свои имена. Передавайте секреты только тем командам, которым доверяете: они могут прочитать эти значения и передать их дальше.

### Выполнение команды

```sh
keymaker run build --key BUILD_TOKEN -- ./build
```

Параметр `--key` задаёт поиск по зарегистрированному имени. С помощью `--env NAME=URI` можно указать прямую ссылку на секрет, если профиль разрешает к нему доступ. Прежде чем добавить запрошенные значения, Keymaker удаляет из окружения [известные переменные начальной загрузки и ссылки на секреты](../../src/env_scrub.rs). Другие переменные окружения по-прежнему могут попасть в дочерний процесс.

### Подключение по SSH

```sh
keymaker ssh-target builder
keymaker ssh builder -- uname -a
keymaker ssh-agent builder -- git ls-remote builder:team/app.git
```

Команда `ssh-target` показывает параметры целевого хоста. Команда `ssh` строго сверяет ключ хоста со списком известных хостов и применяет [ограничения на алгоритмы SSH](../../src/crypto_policy.rs). Команда `ssh-agent` предоставляет Git, rsync, mosh или другой программе передачи данных временный SSH-агент. Параметрами соединения управляет сама программа. По умолчанию срок действия ключа — 300 секунд.

## Бэкенды

| Бэкенд | Формат ссылки | Работа без сети |
| --- | --- | --- |
| [1Password](../../src/backends/onepassword.rs) | `op://<vault-id>/<item>/<field>` | Нет |
| [Bitwarden Secrets Manager (экспериментально)](../BITWARDEN.md) | `bws://<project>/<secret>` | Нет |
| [HashiCorp Vault / OpenBao](../../src/backends/hashicorp_vault.rs) | `vault://<mount>/<path>#<field>` | Нет |
| [SOPS + age](../../src/backends/sops_age.rs) | `sops://<file>#<dot.path>` | Да |

Для 1Password укажите в профиле идентификатор хранилища, а не его отображаемое имя. Идентификатор состоит из 26 символов — строчных латинских букв и цифр.

Для диагностики запустите `keymaker doctor`, а для справки по поиску метаданных — `keymaker lookup --help`. При сохранении в файл команда `keymaker provision build --store file --stdin` считывает токен из приватного канала (pipe). Никогда не указывайте токен в командной строке. Если операция записи завершилась с кодом `3`, проверьте результат, прежде чем повторять её.

Подробнее о настройке и реализации см. в описании [полей профиля](../../src/config.rs) и [спецификации бэкенда](../../docs/BACKEND-SPEC.md).

## Проверка

Система непрерывной интеграции (CI) тестирует код на Rust в Linux, macOS и Windows. [Доказательства на Lean 4](../../proofs/Keymaker/SecurityInvariants.lean) охватывают модель правил доступа, включая выбор хранилища и фильтрацию переменных окружения. Они не проверяют ни скомпилированную программу на Rust, ни внешние инструменты. Чтобы запустить проверки из корневого каталога репозитория, установите Rust вместе с rustfmt и Clippy, а для установки Lean используйте elan.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
(cd proofs && lake build)
```

## Почему Keymaker?

Название — отсылка к Мастеру ключей из фильма *«Матрица: Перезагрузка»*. Он носит с собой целую связку ключей. А вам нужен лишь тот, что открывает вашу дверь.
