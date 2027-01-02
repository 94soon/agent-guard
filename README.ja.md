<!-- translated-from: README.md; source-blob: 8fbdca3e8422a5199ba94f042bd170075a739617 -->

<p align="center">
  <a href="https://github.com/94soon/agent-guard/releases"><img src="docs/assets/icon.png" alt="Agent Guard icon" width="128" height="128"></a>
</p>

<h1 align="center">Agent Guard</h1>

<p align="center">
  <a href="https://github.com/94soon/agent-guard/actions/workflows/ci.yml"><img src="https://github.com/94soon/agent-guard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/94soon/agent-guard/releases/latest"><img src="https://img.shields.io/github/v/release/94soon/agent-guard" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/94soon/agent-guard" alt="MIT license"></a>
  <a href="https://pickaplugin.com/p/agent-guard"><img src="https://pickaplugin.com/badge/agent-guard.svg" alt="PickAPluginエディターのおすすめ"></a>
</p>

[English](README.md) · [한국어](README.ko.md) · 日本語

**AIコーディングエージェントによる秘密情報の漏えいを防ぐ、ローカルで動くガードです。**

> 危険な `.env` の読み取りをブロックし、出力に含まれる秘密の値をマスクして、変更がGitに入る前に検査します。アカウントもテレメトリーもありません。

この文書は[英語の正本](README.md)の日本語訳です。インストールと検証のガイドは日本語で、ほかのガイドは英語です。

---

Agent Guardは、Claude Code、Codex、Git hook、GitHub Actions、ターミナルで使えます。背後にサービスを持たない一つのプログラムで、何もコンピューターの外に送りません。

- **ツールの実行前に**、保護対象ファイルを開く、秘密の値を出力する、送る、ファイルに書くといった呼び出しをブロックします。
- **ツールの実行後に**、モデルが読む前に出力の秘密の値をマスクします。`API_TOKEN` のような変数の値は、単独で出力されてもマスクしますが、[いくつかの例外](docs/configuration.md#values-of-secret-variables)（英語）があります。
- **コミットやpushの前に**、Gitに入る内容から秘密の値を探します。

複数の保護手段の一つとして使ってください。GitHub Secret Scanning、Push Protection、レビュー、適切な認証情報の管理は引き続き必要です。Agent Guardは秘密情報の保管庫、DLP、EDRではありません。

**うっかりした漏えいを減らすツールで、すべてを防ぐことはできません。** ホストがフックに任せないため、マスクできない出力があります。

| ホスト | モデルにそのまま見えるもの |
| --- | --- |
| Claude Code | 失敗した呼び出しの出力。このときAgent Guardは変数かルールの名前を伝え、キーを変えるように言います |
| Codex | コマンドの実行中に表示された出力と、失敗したMCP呼び出しの結果 |

見つけられない値も含めた全体の一覧は[出力のマスクの範囲](docs/integrations.md#output-masking-coverage)（英語）にあります。

![Claude CodeでのAgent Guard: エージェントがBashの`cat`やReadで秘密鍵を含む.envを読むとブロックされ、shell integration有効時にユーザーが直接実行した`! cat .env`では鍵が[REDACTED]になります](docs/demo.gif)

<a id="quick-start"></a>

## クイックスタート

Claude CodeまたはCodexで、`vX.Y.Z` を使いたいリリースに置き換えて実行します。

```sh
claude plugin marketplace add 94soon/agent-guard@vX.Y.Z --scope user
claude plugin install agent-guard@agent-guard --scope user

codex plugin marketplace add 94soon/agent-guard@vX.Y.Z
codex plugin add agent-guard@agent-guard
```

新しいセッションを始め、スキル `doctor` でhookが動くことを確認します。

```text
# Claude Code
/agent-guard:doctor

# Codex
$agent-guard:doctor
```

名前は全部入力してください。`/doctor` だけだと、Claude Codeが自分自身を点検します。コマンド `agent-guard doctor` は設定とルールを確認し、スキルはそれに加えてsmoke testと二つのプローブを今のセッションで実行します。

ターミナルでリポジトリを検査するには、[スタンドアロン版](docs/installation.ja.md#standalone-installation)を使います。

```sh
agent-guard scan-working-tree
agent-guard scan-staged
agent-guard scan-path .
```

<a id="protected-files-in-shell-commands"></a>

## シェルコマンドの中の保護対象ファイル

Agent Guardはコマンドを読み、それぞれの部分の働きで判定します。`.env` のような保護対象ファイルの名前を含むコマンドは、次のように扱われます。

| コマンド | 結果 |
| --- | --- |
| ファイルを開く、または外に送る | ブロック |
| 検索パターンやコミットメッセージのように、名前が文字としてあるだけ | 通過 |
| `grep -r` のように、保護対象ファイルのあるフォルダーを検索する | 保護対象ファイルを除いて実行 |
| 判定できるところまで読み取れない | ブロック |
| 検査が答えを返さない | ブロック |

保護対象ファイルの一覧と変更方法は[設定](docs/configuration.md#protected-files)（英語）にあります。

<a id="keep-secrets-out-of-git"></a>

## 秘密の値をGitに入れない

コミットに入った鍵は、ファイルを消した後も履歴に長く残ります。その前に三つの検査があります。

| コミットする人 | 漏えいを止めるもの |
| --- | --- |
| Claude CodeまたはCodexのエージェント | プラグインが `git commit` や `git push` で加わる内容を検査し、秘密の値があればコマンドをブロックします。Git hookや署名を省くオプションも拒否します |
| このコンピューターを使う全員 | [Git hook](docs/integrations.md#native-git-hook)（英語）が、すべてのコミットのステージされた変更を検査します |
| push後の全員 | [GitHub Action](docs/integrations.md#github-actions)（英語）がリポジトリのファイルを検査します |

終わらなかった検査を問題なしとは扱いません。その場合、ツールの呼び出し、プロンプト、コミットはブロックされ、出力は全体がマスクされます。

<a id="documentation"></a>

## ドキュメント

| したいこと | ガイド |
| --- | --- |
| Agent Guardをインストール、更新、削除する | [インストール](docs/installation.ja.md) |
| バージョン3から移行する | [バージョン4.0への移行](docs/installation.ja.md#moving-to-version-40) |
| 各ホストで何が検査され、何がされないかを知る | [連携](docs/integrations.md)（英語） |
| 自分の環境で動いているかを確かめる | [検証](docs/verification.ja.md) |
| 設定を変える、会社のルールを加える | [設定](docs/configuration.md)（英語） |
| チームに展開する、問題を解決する | [運用](docs/operations.md)（英語） |

Agent Guardはarm64とx86_64のmacOSとLinuxで動き、必要なのは `git` だけです。Windowsには対応していません。

- [プライバシーとデータの扱い](PRIVACY.md)
- [セキュリティポリシー](SECURITY.md)
- [サポート](SUPPORT.md)
- [サードパーティ通知](THIRD_PARTY_NOTICES.md)
- [変更履歴](CHANGELOG.md)
- [既知の制限](docs/integrations.md#limits-and-backstops)

Agent Guardが会話の記録に秘密情報が残るのを防いだときは、[開発を支援](https://github.com/sponsors/JeongJaeSoon)できます。
