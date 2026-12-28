![황동 열쇠 꾸러미를 들고 햇살이 비치는 문 쪽으로 뻗은 손](../../docs/keymaker.jpg)

# Keymaker

AI 에이전트에게 금고를 통째로 맡길 필요는 없습니다. 꼭 필요한 열쇠 하나만 건네세요.

Keymaker는 [vstack](https://github.com/vincentkoc/vstack)의 일부입니다.

[![지속적 통합](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml)
[![MIT 라이선스](https://img.shields.io/badge/license-MIT-24634f)](../../LICENSE)
[![후원하기](https://img.shields.io/badge/Sponsor-vincentkoc-bd4574)](https://github.com/sponsors/vincentkoc)

[English](https://github.com/vincentkoc/keymaker/blob/main/README.md) · [简体中文](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.zh-CN.md) · [日本語](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ja.md) · **한국어** · [Español](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ru.md)

빌드 에이전트에는 스테이징 환경용 토큰이 필요하고, 배포 도구에는 특정 호스트에 접속할 SSH 키가 필요합니다. Rust로 작성한 CLI 도구인 Keymaker는 두 가지를 모두 지원합니다. 이름으로 지정한 시크릿을 자식 프로세스에 전달하거나 명령 실행을 위해 임시 SSH 에이전트를 시작합니다.

각 프로필에는 사용할 수 있는 금고, 프로젝트, 마운트 지점 또는 파일을 명시합니다. 백엔드 서비스에서 계정에 다른 금고의 접근 권한을 부여해도 해당 금고가 프로필에 자동으로 추가되지는 않습니다.

## 금고 없이 사용해 보기

Git과 Rust 안정 버전(Cargo 포함)을 사용해 소스에서 설치합니다. 처음 빌드할 때 의존성 패키지를 다운로드합니다. Cargo의 `bin` 디렉터리가 `PATH`에 포함되어 있는지 확인하세요.

```sh
git clone https://github.com/vincentkoc/keymaker.git
cd keymaker
cargo install --locked --path .
keymaker --version
```

macOS 또는 Linux에서 Bash로 아래 코드를 실행하세요. `BUILD_TOKEN`이라는 이름 하나만 등록한 임시 프로필을 만든 뒤 `PROD_TOKEN`을 요청합니다. 계정이나 토큰, 1Password CLI는 필요하지 않습니다.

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

`status`를 실행하면 `BUILD_TOKEN`과 `"token_present": false`가 표시됩니다. 두 번째 명령은 종료 코드 `2`로 **실패하는 것이 정상입니다**. 이때 Keymaker는 아직 금고에 접속하지도, `echo`를 실행하지도 않은 상태입니다.

```text
keymaker: refused: key 'PROD_TOKEN' is not registered in profile 'build'
```

## 내 프로필 사용하기

Keymaker는 macOS와 Linux에서는 `~/.config/keymaker`에서, Windows에서는 `%LOCALAPPDATA%\keymaker`에서 `profiles.toml`을 읽습니다. `KEYMAKER_CONFIG_DIR`로 다른 디렉터리를 지정할 수 있습니다. Unix에서는 소유자만 디렉터리에 접근할 수 있도록 권한을 `700`으로 설정하고, 소유자만 파일을 읽고 쓸 수 있도록 파일 권한을 `600`으로 설정하세요. 파일에는 시크릿 값 자체가 아니라 참조만 저장하세요.

아래 예시는 `build` 프로필을 설정하고 `builder` 대상을 등록했으며 해당 백엔드의 CLI를 사용할 수 있다고 가정합니다. 예시에 쓰인 이름은 사용 환경에 맞게 바꾸세요. 시크릿을 받은 명령은 값을 읽고 다른 곳으로 전달할 수 있으므로 신뢰하는 명령에만 시크릿을 전달하세요.

### 명령 실행하기

```sh
keymaker run build --key BUILD_TOKEN -- ./build
```

`--key`는 등록된 이름으로 시크릿을 찾습니다. `--env NAME=URI`로는 프로필에서 허용한 범위 내의 참조를 직접 지정할 수 있습니다. Keymaker는 [알려진 부트스트랩 변수와 시크릿 참조](../../src/env_scrub.rs)를 걸러낸 다음 요청한 값을 추가합니다. 그 밖의 환경 변수는 자식 프로세스에 전달될 수 있습니다.

### SSH로 접속하기

```sh
keymaker ssh-target builder
keymaker ssh builder -- uname -a
keymaker ssh-agent builder -- git ls-remote builder:team/app.git
```

`ssh-target`은 접속 대상의 설정을 보여 줍니다. `ssh`는 접속 대상을 알려진 호스트 목록과 엄격하게 대조하고 [SSH 알고리즘 제한](../../src/crypto_policy.rs)을 적용합니다. `ssh-agent`를 사용하면 Git, rsync, mosh 등의 전송 도구에서 임시 SSH 에이전트를 이용할 수 있습니다. 연결 설정은 각 전송 도구가 직접 관리합니다. 키의 기본 유효 기간은 300초입니다.

## 백엔드

| 백엔드 | 참조 형식 | 오프라인 사용 |
| --- | --- | --- |
| [1Password](../../src/backends/onepassword.rs) | `op://<vault-id>/<item>/<field>` | 불가 |
| [Bitwarden Secrets Manager](../../src/backends/bitwarden.rs) | `bws://<project>/<secret>` | 불가 |
| [HashiCorp Vault / OpenBao](../../src/backends/hashicorp_vault.rs) | `vault://<mount>/<path>#<field>` | 불가 |
| [SOPS + age](../../src/backends/sops_age.rs) | `sops://<file>#<dot.path>` | 가능 |

1Password에서는 표시 이름 대신 영문 소문자와 숫자로 이루어진 26자 ID로 금고를 고정하세요.

진단하려면 `keymaker doctor`를 실행하세요. 메타데이터 검색 방법은 `keymaker lookup --help`로 확인할 수 있습니다. 파일에 저장할 때 `keymaker provision build --store file --stdin`은 비공개 파이프에서 토큰을 읽습니다. 토큰을 명령줄에 직접 입력하지 마세요. 쓰기 작업에서 종료 코드 `3`이 반환되면 다시 시도하기 전에 쓰기 결과를 확인하세요.

설정과 구현에 관한 자세한 내용은 [프로필 설정 항목](../../src/config.rs)과 [백엔드 명세](../../docs/BACKEND-SPEC.md)를 참고하세요.

## 검증

CI에서는 Linux, macOS, Windows에서 Rust 코드를 테스트합니다. [Lean 4 증명](../../proofs/Keymaker/SecurityInvariants.lean)은 금고 선택과 환경 변수 필터링을 포함한 정책 모델을 다룹니다. Rust 바이너리나 외부 도구는 검증하지 않습니다. 저장소 루트에서 아래 검사를 실행하려면 Rust와 함께 rustfmt와 Clippy를 설치하고 Lean은 elan으로 관리하세요.

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
(cd proofs && lake build)
```

## 왜 Keymaker인가요?

영화 《매트릭스 2: 리로디드》에 등장하는 키메이커에게서 이름을 따왔습니다. 그는 열쇠가 잔뜩 달린 고리를 들고 다니지만, 우리에게 필요한 건 내 문을 열 수 있는 열쇠 하나뿐입니다.
