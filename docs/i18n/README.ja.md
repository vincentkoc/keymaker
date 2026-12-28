![真鍮の鍵を束ねたキーリングを手に、日の差す戸口へ向かう様子](../../docs/keymaker.jpg)

# Keymaker

AI エージェントに渡すのは、必要な鍵を 1 本だけ。保管庫を丸ごと預ける必要はありません。

Keymaker は [vstack](https://github.com/vincentkoc/vstack) の一部です。

[![継続的インテグレーション](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vincentkoc/keymaker/actions/workflows/ci.yml)
[![MIT ライセンス](https://img.shields.io/badge/license-MIT-24634f)](../../LICENSE)
[![スポンサーになる](https://img.shields.io/badge/Sponsor-vincentkoc-bd4574)](https://github.com/sponsors/vincentkoc)

[English](https://github.com/vincentkoc/keymaker/blob/main/README.md) · [简体中文](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.zh-CN.md) · **日本語** · [한국어](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ko.md) · [Español](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.es.md) · [Français](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.fr.md) · [Deutsch](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.de.md) · [Русский](https://github.com/vincentkoc/keymaker/blob/main/docs/i18n/README.ru.md)

ビルドエージェントにはステージング環境のトークンが、デプロイツールには特定のホストに接続するための SSH 鍵が必要です。Rust 製の CLI ツール、Keymaker はその両方に対応します。名前で指定したシークレットを子プロセスに渡したり、コマンドの実行時に一時的な SSH エージェントを起動したりできます。

各プロファイルには、利用できる保管庫、プロジェクト、マウントポイント、ファイルを明記します。接続先のサービスでアカウントに別の保管庫へのアクセス権を付与しても、その保管庫がプロファイルに自動で追加されることはありません。

## 保管庫なしで試す

Git と安定版の Rust（Cargo を含む）を使ってソースからインストールします。初回ビルド時に依存パッケージがダウンロードされます。Cargo の `bin` ディレクトリが `PATH` に含まれていることを確認してください。

```sh
git clone https://github.com/vincentkoc/keymaker.git
cd keymaker
cargo install --locked --path .
keymaker --version
```

macOS または Linux の Bash で以下を実行します。`BUILD_TOKEN` という名前だけを登録した一時プロファイルを作成し、そこから `PROD_TOKEN` の取得を試みます。アカウントもトークンも、1Password CLI も必要ありません。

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

`status` の出力には `BUILD_TOKEN` と `"token_present": false` が表示されます。2 つ目のコマンドは終了コード `2` で**失敗するのが正常です**。この時点では、Keymaker はまだ保管庫にアクセスしておらず、`echo` も実行していません。

```text
keymaker: refused: key 'PROD_TOKEN' is not registered in profile 'build'
```

## 自分のプロファイルを使う

Keymaker は、macOS と Linux では `~/.config/keymaker`、Windows では `%LOCALAPPDATA%\keymaker` から `profiles.toml` を読み込みます。`KEYMAKER_CONFIG_DIR` で別のディレクトリを指定できます。Unix ではディレクトリにアクセスできるのは所有者だけ（`700`）、ファイルを読み書きできるのも所有者だけ（`600`）にしてください。ファイルにはシークレットの値そのものではなく、参照を記述します。

以下の例では、`build` プロファイルの設定と `builder` ターゲットの登録が済んでいて、対応するバックエンドの CLI が使えることを前提としています。名前はご自身の環境に合わせて置き換えてください。シークレットを受け取ったコマンドは、その値を読み取ることも転送することもできます。信頼できるコマンドにだけ渡してください。

### コマンドを実行する

```sh
keymaker run build --key BUILD_TOKEN -- ./build
```

`--key` は登録済みの名前でシークレットを検索します。`--env NAME=URI` では、プロファイルで許可された範囲内の参照を直接指定できます。Keymaker は[既知のブートストラップ用変数とシークレットへの参照](../../src/env_scrub.rs)を取り除いてから、要求された値を追加します。ほかの環境変数は子プロセスに引き継がれる場合があります。

### SSH で接続する

```sh
keymaker ssh-target builder
keymaker ssh builder -- uname -a
keymaker ssh-agent builder -- git ls-remote builder:team/app.git
```

`ssh-target` はターゲットの設定を表示します。`ssh` は接続先を既知のホストの記録と厳密に照合し、[SSH アルゴリズムの制限](../../src/crypto_policy.rs)を適用します。`ssh-agent` を使うと、Git、rsync、mosh などの通信ツールから一時的な SSH エージェントを利用できます。接続設定は各ツールが管理します。鍵の有効期間はデフォルトで 300 秒です。

## バックエンド

| バックエンド | 参照形式 | オフラインでの利用 |
| --- | --- | --- |
| [1Password](../../src/backends/onepassword.rs) | `op://<vault-id>/<item>/<field>` | 不可 |
| [Bitwarden Secrets Manager](../../src/backends/bitwarden.rs) | `bws://<project>/<secret>` | 不可 |
| [HashiCorp Vault / OpenBao](../../src/backends/hashicorp_vault.rs) | `vault://<mount>/<path>#<field>` | 不可 |
| [SOPS + age](../../src/backends/sops_age.rs) | `sops://<file>#<dot.path>` | 可 |

1Password では、表示名ではなく、英小文字と数字からなる 26 文字の ID で保管庫を固定してください。

診断には `keymaker doctor` を使います。メタデータの検索方法は `keymaker lookup --help` で確認できます。保存先がファイルの場合、`keymaker provision build --store file --stdin` は専用の非公開パイプからトークンを読み取ります。トークンは決してコマンドラインに直接書かないでください。書き込み時に終了コード `3` が返った場合は、再試行する前に書き込み結果を確認してください。

設定や実装の詳細は、[プロファイルの設定項目](../../src/config.rs)と[バックエンド仕様](../../docs/BACKEND-SPEC.md)をご覧ください。

## 検証

CI では Linux、macOS、Windows 上で Rust コードをテストします。[Lean 4 による証明](../../proofs/Keymaker/SecurityInvariants.lean)の対象は、保管庫の選択や環境変数のフィルタリングを含むポリシーモデルです。Rust の実行バイナリや外部ツールは検証の対象ではありません。リポジトリのルートで以下のチェックを実行するには、Rust と一緒に rustfmt と Clippy をインストールし、Lean の管理には elan を使ってください。

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
(cd proofs && lake build)
```

## なぜ Keymaker という名前なのか？

名前の由来は、映画『マトリックス リローデッド』に登場するキーメーカーです。彼はいつも大きな鍵束を持ち歩いています。でも、あなたに必要なのは、自分の扉を開ける 1 本だけです。
