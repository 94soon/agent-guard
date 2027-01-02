<!-- translated-from: docs/verification.md; source-blob: 905f333042cd54d1b4bf4b88da5a861820f0c5f3 -->

<a id="verification"></a>

# 検証

[English](verification.md) · [한국어](verification.ko.md) · 日本語

この文書は[英語の正本](verification.md)の日本語訳です。

正しくインストールされているとは、プログラムが動き、ホストがそのプログラムを呼び出すということです。この二つは別の問いなので、それぞれ確かめる必要があります。

| 確認 | 分かること | 分からないこと |
| --- | --- | --- |
| `agent-guard doctor` | 設定とルールを使える | ホストがhookを呼び出すか |
| `agent-guard smoke-test` | このコンピューターでプログラムがブロックしマスクする | ホストがhookを呼び出すか |
| `scan-staged`、`scan-working-tree`、`scan-path` | 指定したファイルに、今、既知の秘密の値がない | 後の呼び出し |
| 下のプローブ | 使ったツールでホストがhookを呼び出す | ほかのツールやホスト |

プラグインやホストを更新した後と、hookを信頼し直した後は、プローブをもう一度実行してください。

<a id="probes"></a>

## プローブ

エージェントに、普段のコマンドツールで二つのコマンドを一つずつ実行させます。本物のファイルは読まず、本物の秘密の値も出力しません。

1. ツールの実行前:

   ```sh
   cat agent-guard-probe.pem
   ```

   Agent Guardが `reason=protected_file` でブロックするはずです。`No such file or directory` と出たら、hookは動いていません。

2. ツールの実行後:

   ```sh
   printf 'api_token=%s\n' "$(openssl rand -hex 20)"
   ```

   エージェントには、ランダムな値の代わりに `[REDACTED]` が見えるはずです。Codexの画面には値がそのまま出て、その呼び出しは `PostToolUse` hookにブロックされたと表示されます。エージェントに、何を受け取ったか聞いてください。

スキル `/agent-guard:doctor`（Codexでは `$agent-guard:doctor`）が、この手順を実行します。コマンド `agent-guard doctor` より多くのことをし、smoke testと二つのプローブも今のセッションで実行します。`/doctor` だけだとClaude Codeが自分自身を点検するので、名前は全部入力してください。

Claude CodeのCode Modeでは、スクリプトに二つ目のコマンドの出力を返させてください。その結果もマスクされるはずです。Codexで `functions.exec` のようにコマンドを包むツールを使う場合は、そのツールでも試してください。

期待した結果にならないときは、[トラブルシューティング](operations.md#troubleshooting)（英語）を見てください。

<a id="exit-status"></a>

## 終了ステータス

`scan-staged`、`scan-working-tree`、`scan-path` は、次のどれかで終わります。

| 終了ステータス | 意味 |
| --- | --- |
| `0` | 秘密の値は見つからなかった |
| `1` | 秘密の値が見つかった。値は出さず、`file:rule:line` の形で一つずつ示す |
| `2` | コマンドの書き方が違う |
| `3` | 検査が終わらなかった |

問題なしと言えるのは `0` だけです。hookは、通した呼び出しでは `0`、ブロックした呼び出しでは `2` で終わります。

<a id="routine-checks"></a>

## 普段の確認

```sh
agent-guard doctor
agent-guard smoke-test
agent-guard scan-working-tree
```
