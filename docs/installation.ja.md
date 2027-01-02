<!-- translated-from: docs/installation.md; source-blob: b60f7e9964c45784958fe6bc495d3d6724ee5afa -->

<a id="installing-agent-guard"></a>

# Agent Guardのインストール

[English](installation.md) · [한국어](installation.ko.md) · 日本語

この文書は[英語の正本](installation.md)の日本語訳です。

Agent Guardは一つのプログラムです。使い方に合わせて選んでください。

| 使う場所 | インストール | 更新 |
| --- | --- | --- |
| Claude Code | [プラグイン](#plugins) | `claude plugin update agent-guard@agent-guard` |
| Codex | [プラグイン](#plugins) | `codex plugin marketplace upgrade agent-guard` |
| ターミナルとGit hook | [スタンドアロン版](#standalone-installation)または[Homebrew](#homebrew) | `agent-guard update` または `brew upgrade JeongJaeSoon/tap/agent-guard` |
| GitHub Actions | [Action](integrations.md#github-actions)（英語） | ワークフローのバージョンを上げる |

プラグインとスタンドアロン版は、互いを必要としません。インストールした後は、[検証](verification.ja.md)のプローブを実行してください。

<a id="requirements"></a>

## 必要なもの

- arm64またはx86_64のmacOS、またはx86_64かarm64のLinux
- `git`

ほかのプログラムは要りません。`gitleaks`、`jq`、`awk` はもう使いません。Windowsには対応していません。FreeBSDなどほかのシステムでは、チェックアウトしたソースからRustと `scripts/build-program.sh` でプログラムを作ってください。

<a id="plugins"></a>

## プラグイン

`vX.Y.Z` を、確認したリリースに置き換えてください。

```sh
claude plugin marketplace add 94soon/agent-guard@vX.Y.Z --scope user
claude plugin install agent-guard@agent-guard --scope user

codex plugin marketplace add 94soon/agent-guard@vX.Y.Z
codex plugin add agent-guard@agent-guard
```

`@vX.Y.Z` を付けなければ、最新のリリースが入ります。固定したタグを別のタグに変えるには、marketplaceを削除し、新しいタグで追加し直してください。marketplaceを削除するとプラグインも削除されます。

プログラムはリリースのタグにだけあります。`main` ブランチにはないので、`main` をチェックアウトして使うプラグインは呼び出しをブロックし、プログラムがないと伝えます。

インストールや更新の後は、新しいセッションを始めてください。Codexでは **Review hooks** も開き、`agent-guard@agent-guard` のhookを一つずつ見て信頼してください。Codexは信頼されていないhookを実行せず、更新するとまた信頼が必要になります。信頼を待つhookがあれば `agent-guard doctor` が知らせます。この確認を省くには `AGENT_GUARD_CODEX_TRUST_CHECK=off` を設定してください。

`codex exec` は、信頼を待つhookがあっても知らせません。更新した後も同じで、すべてのコマンドをhookなしで実行します。使う前に `agent-guard doctor` を実行し、`Codex trusts the hooks` の行が出ることを確かめてください。

プラグインは `agent-guard` を `PATH` に入れません。プラグインのプログラムは `~/.claude/plugins/cache/agent-guard/agent-guard/current/bin/agent-guard` です。

<a id="standalone-installation"></a>

## スタンドアロン版

```sh
curl -fsSL https://github.com/94soon/agent-guard/releases/latest/download/bootstrap.sh | sh
```

インストーラーは、何かを変える前にリリースのSHA-256を照合します。その後 `~/.agent-guard` にインストールし、`~/.local/bin` に `agent-guard` のリンクを作り、[シェル連携](operations.md#claude-shell-integration)（英語）を設定します。更新に失敗したときは古いバージョンが残ります。`~/.local/bin` が `PATH` にあることを確かめてから実行してください。

```sh
agent-guard version
agent-guard doctor
agent-guard smoke-test
```

決まったリリースを入れる場合や、別のフォルダーに入れる場合は次のようにします。

```sh
printf 'Reviewed release version (X.Y.Z): '
IFS= read -r guard_version
curl -fsSL "https://github.com/94soon/agent-guard/releases/download/v${guard_version}/bootstrap.sh" | \
  AGENT_GUARD_VERSION="$guard_version" \
  AGENT_GUARD_HOME="$HOME/.agent-guard" \
  AGENT_GUARD_BIN_DIR="$HOME/.local/bin" sh
```

Claude Codeで `cat`、`head`、`printenv` を元のままにするには、インストール時に `AGENT_GUARD_COMMAND_WRAPPING=off` を指定してください。更新してもこの選択は残ります。

<a id="homebrew"></a>

## Homebrew

```sh
brew tap JeongJaeSoon/tap
brew install JeongJaeSoon/tap/agent-guard
agent-guard version
```

このインストールはHomebrewが管理します。`agent-guard update` ではなく `brew upgrade` で更新してください。

<a id="before-the-next-major-version"></a>
<a id="moving-to-version-40"></a>

## バージョン4.0への移行

バージョン4.0は、シェルスクリプトに代わる新しいプログラムです。ほとんどの人は、新しいセッションを始め、Codexではhookを信頼し直すだけで済みます。残っている古い設定は `agent-guard doctor` が一つずつ示します。

戻すときは、先に[以前のリリースに戻す](#going-back-to-an-older-release)を読んでください。バージョン4.0で新しくできた設定が残っていると、以前のリリースはすべての呼び出しをブロックします。

| 以前 | バージョン4.0 | すること |
| --- | --- | --- |
| ポリシーパック（policy pack） | [二つのルールファイル](configuration.md#added-rules)（英語）、`rules.toml` と `secrets.toml` | パックが残っていると呼び出しがブロックされます。`agent-guard rules check` を実行し、ルールを移してください |
| 個人データの検査 `AGENT_GUARD_PII_*` | [`class = "personal"` のルール](configuration.md#personal-data)（英語） | `AGENT_GUARD_PII_HOOK_MODE` が有効だと呼び出しがブロックされます。ルールを書き、設定を消してください |
| `gitleaks`、`jq` とその設定、`setup --install`、`checksum` | 不要です。ルールはプログラムの中にあります | 設定とActionの入力を消してください。ほかで使わなければ `gitleaks` も削除できます |
| `AGENT_GUARD_INFRA_FAILURE_MODE` | 終わらなかった検査は必ずブロックします | 設定を消してください |
| コンテナの保護、`AGENT_GUARD_SESSION_ROLE` | なくなりました | [`command` のルール](configuration.md#rules-for-calls)（英語）か、ホストの権限設定を使ってください |
| `AGENT_GUARD_KEY_NAME_REDACT`、`AGENT_GUARD_WRITE_SECRET_MODE` | なくなりました | 設定を消してください |
| `agent-guard plugin install`、`update`、`uninstall` | なくなりました | ホストのプラグインコマンドを使ってください |
| スキル `/agent-guard:setup-agent-guard`（Codexでは `$agent-guard:setup-agent-guard`） | `/agent-guard:doctor`（Codexでは `$agent-guard:doctor`） | 新しい名前を使ってください。`/doctor` だけだと、Claude Codeが自分自身を点検します |
| `AGENT_GUARD_DENY_BASH_PATTERNS` のファイルは組み込みのパターンに代わるものでした | 組み込みの検査に加わります | 自分で書いたパターンだけを残してください |
| マスクした表示の `[MASKED]` | `[REDACTED]` | 古い印を探すスクリプトを直してください |
| シェル連携 | そのまま動き、新しい版があります | `doctor` が知らせたら `agent-guard setup-shell` を一度実行してください |

<a id="going-back-to-an-older-release"></a>

### 以前のリリースに戻す

この順番を守ってください。以前のリリースは、設定ファイルに知らない名前がある間はすべての呼び出しをブロックし、`gitleaks` と `jq` がまた必要です。

1. `~/.config/agent-guard/settings` から、次の名前がある行を消してください。バージョン3.23.0は、このファイルでこれらの名前を知りません。

   - `AGENT_GUARD_CODEX_TRUST_CHECK`
   - `AGENT_GUARD_DENY_ANY_CASE`
   - `AGENT_GUARD_DENY_GLOB_READS`
   - `AGENT_GUARD_LOG_MODE`
   - `AGENT_GUARD_MASK_DENY_VALUES`
   - `AGENT_GUARD_SCAN_INPUT_MAX_BYTES`

   `AGENT_GUARD_DENY_BASH_PATTERNS` を設定しているなら、以前のリリースの組み込みパターンをそのファイルに戻すか、設定を消してください。以前のリリースでは、このファイルが組み込みのパターンに代わります。
2. 以前のリリースをそのタグでインストールしてください。

   - プラグイン: `claude plugin marketplace remove agent-guard` または `codex plugin marketplace remove agent-guard` でmarketplaceを削除し、[プラグイン](#plugins)のとおりに以前のタグで追加し直して、プラグインをインストールしてください。
   - スタンドアロン版: [リリースを一つに固定する](#standalone-installation)コマンドを使ってください。このコマンドは、インストーラーもそのリリースのものを使います。バージョン4.0のインストーラーは以前のリリースをインストールしません。以前のリリースのシェル連携も一緒に設定されます。
   - Homebrewには最新のリリースしかありません。Homebrewから削除し、スタンドアロン版を使ってください。
3. `gitleaks` 8.30.1と `jq` をインストールしてください。以前のリリースの `agent-guard checksum` が、`gitleaks` をインストールするコマンドを出力します。バージョン3.23.0の[Runtime dependencies](https://github.com/94soon/agent-guard/blob/v3.23.0/docs/installation.md#runtime-dependencies)（英語）を見てください。プラグインだけの場合、プログラムは `~/.claude/plugins/cache/agent-guard/agent-guard/` または `~/.codex/plugins/cache/agent-guard/agent-guard/` の下にある、以前のバージョンのフォルダーの `bin/agent-guard` です。
4. 新しいセッションを始めてください。Codexでは **Review hooks** でhookを信頼し直してください。それまでCodexはすべてのコマンドをhookなしで実行します。

バージョン4.0のシェル連携は、バージョン3.23.0でも動きます。ただし、そのリリースはClaude Codeのセッションを始めるときに、シェル連携をもう読み込めないと警告することがあるので、そのリリースの `agent-guard setup-shell` を一度実行してください。コマンドのラップを外していた場合は `--no-command-wrapping` を付けてください。

以前のリリースはバージョン4.0のログを読めます。`rules.toml` と `secrets.toml` は読まないので、そこに書いたルールは適用されません。

<a id="removing-an-installation"></a>

## 削除

先に、各リポジトリのGit hookを削除してください。プログラムがなくなると、このhookはすべてのコミットをブロックします。

```sh
cd <each-repository-with-the-hook>
git config --get core.hooksPath   # prints githooks while the hook is active
git config --unset core.hooksPath
rm githooks/pre-commit
```

するとGitは `.git/hooks` をまた使います。`githooks/` に使っているほかのhookがあれば、`core.hooksPath` は残し、`githooks/pre-commit` だけを消してください。

次に、インストールしたときと同じ方法で削除します。Claude CodeかCodexのプラグインコマンド、または `brew uninstall JeongJaeSoon/tap/agent-guard` を使ってください。スタンドアロン版では、`~/.zshrc` か `~/.bashrc` の `# >>> agent-guard` から `# <<< agent-guard` までの三行を消し、リンクと `~/.agent-guard` を消す前にパスを確かめてください。

```sh
command -v agent-guard
readlink "$(command -v agent-guard)"
```

`~/.config/agent-guard` の設定は、自分で消すまで残ります。
