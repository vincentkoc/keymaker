![一只手提着一串黄铜钥匙，伸向洒满阳光的门口](../../docs/keymaker.jpg)

# Keymaker

只把 AI 智能体需要的那把钥匙交给它，不必把整个保险库都交出去。

Keymaker 是 [vstack](https://github.com/vincentkoc/vstack) 的一部分。

[![持续集成](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml)
[![MIT 许可证](https://img.shields.io/badge/license-MIT-24634f)](../../LICENSE)
[![赞助](https://img.shields.io/badge/Sponsor-vincentkoc-bd4574)](https://github.com/sponsors/vincentkoc)

[English](https://github.com/vincentkoc/keymaker/blob/main/README.md) · **简体中文** · [日本語](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ja.md) · [한국어](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ru.md)

构建智能体需要一个预发布环境的令牌，部署工具需要一把用来连接特定主机的 SSH 密钥。Keymaker 是用 Rust 编写的命令行工具，两种需求都能满足：它可以按名称把指定的机密传给子进程，也可以为一条命令启动临时 SSH 代理。

每个配置档案（profile）都会列出它可以使用的保险库、项目、挂载点或文件。即使上游账号获得了另一个保险库的访问权限，该保险库也不会自动加入配置档案。

## 不用保险库也能试用

使用 Git 和稳定版 Rust（含 Cargo）从源码安装。首次构建时会下载依赖项。请确保 Cargo 的 `bin` 目录已加入 `PATH`。

```sh
git clone https://github.com/vincentkoc/keymaker.git
cd keymaker
cargo install --locked --path .
keymaker --version
```

在 macOS 或 Linux 上，用 Bash 运行下面的代码。它会创建一个临时配置档案，只注册 `BUILD_TOKEN` 这一个名称，然后尝试获取 `PROD_TOKEN`。整个过程不需要账号、令牌或 1Password CLI。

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

`status` 会列出 `BUILD_TOKEN`，并显示 `"token_present": false`。第二条命令**应该失败**，退出码为 `2`。此时 Keymaker 还没有访问保险库，也没有运行 `echo`：

```text
keymaker: refused: key 'PROD_TOKEN' is not registered in profile 'build'
```

## 使用自己的配置档案

Keymaker 从以下目录读取 `profiles.toml`：macOS 和 Linux 上是 `~/.config/keymaker`，Windows 上是 `%LOCALAPPDATA%\keymaker`。可以用 `KEYMAKER_CONFIG_DIR` 指定其他目录。在 Unix 上，请将目录权限设为 `700`，仅允许所有者访问；将文件权限设为 `600`，仅允许所有者读写。文件中只存放机密的引用，不要存放机密本身。

以下示例假定你已配置好 `build` 档案、注册了 `builder` 目标，并安装了相应后端的 CLI。请把示例中的名称换成你自己的名称。只向可信的命令传递机密，因为命令可以读取机密，也可以将其转发出去。

### 运行命令

```sh
keymaker run build --key BUILD_TOKEN -- ./build
```

`--key` 按已注册的名称查找机密。`--env NAME=URI` 可以直接指定配置档案允许范围内的引用。Keymaker 会先过滤掉[已知的引导变量和机密引用](../../src/env_scrub.rs)，再加入请求的值。其他环境变量仍可能传给子进程。

### 通过 SSH 连接

```sh
keymaker ssh-target builder
keymaker ssh builder -- uname -a
keymaker ssh-agent builder -- git ls-remote builder:team/app.git
```

`ssh-target` 显示目标设置。`ssh` 会严格核对已知主机记录，并执行 [SSH 算法限制](../../src/crypto_policy.rs)。`ssh-agent` 为 Git、rsync、mosh 等传输工具提供临时 SSH 代理。连接设置由传输工具自行控制。密钥的默认有效期为 300 秒。

## 后端

| 后端 | 引用格式 | 可离线使用 |
| --- | --- | --- |
| [1Password](../../src/backends/onepassword.rs) | `op://<vault-id>/<item>/<field>` | 否 |
| [Bitwarden Secrets Manager](../../src/backends/bitwarden.rs) | `bws://<project>/<secret>` | 否 |
| [HashiCorp Vault / OpenBao](../../src/backends/hashicorp_vault.rs) | `vault://<mount>/<path>#<field>` | 否 |
| [SOPS + age](../../src/backends/sops_age.rs) | `sops://<file>#<dot.path>` | 是 |

使用 1Password 时，请用由 26 个小写字母或数字组成的 ID 锁定保险库，不要用显示名称。

运行 `keymaker doctor` 进行诊断，运行 `keymaker lookup --help` 查看如何搜索元数据。选择文件存储时，`keymaker provision build --store file --stdin` 会从私有管道读取令牌。切勿把令牌写在命令行中。如果写入操作返回退出码 `3`，请先检查写入结果，再决定是否重试。

有关配置和实现的详细信息，请参阅[配置档案字段](../../src/config.rs)和[后端规范](../../docs/BACKEND-SPEC.md)。

## 验证

CI 会在 Linux、macOS 和 Windows 上测试 Rust 代码。[Lean 4 证明](../../proofs/Keymaker/SecurityInvariants.lean)覆盖了策略模型，包括保险库选择和环境变量过滤，但并不验证 Rust 二进制文件或外部工具。要在仓库根目录运行以下检查，请在安装 Rust 时一并安装 rustfmt 和 Clippy，并使用 elan 管理 Lean。

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
(cd proofs && lake build)
```

## 为什么叫 Keymaker？

这个名字是向电影《黑客帝国 2：重装上阵》中的制钥人（Keymaker）致敬。他随身带着满满一串钥匙，而你只需要能打开自己那扇门的那一把。
