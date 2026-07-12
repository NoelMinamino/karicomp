# Phase 0 実装タスクブリーフ（生成AIコーダー向け）

このファイルは `docs/ARCHITECTURE.md` の一部（2節 MVP/Phase 0）だけを切り出し、生成AIコーダー（Gemini Pro 3.1等）に単独タスクとして渡すためのものです。

設計書全体を丸ごと渡すと、Phase 1〜4のテストケースYAMLやAssertion Engineまで先走って実装しようとする（スコープが暴走する）ことがあるため、**Phase 0だけに閉じたタスクとして明示的に切り出しています。**

---

## 前提として渡すもの

1. `docs/ARCHITECTURE.md`（全体設計書。参照専用、実装対象は2節のみ）
2. このファイル（`docs/tasks/phase0-send-command.md`）
3. 空の Go モジュール（後述の「事前準備」を先にこちらで済ませておく）

## 事前準備（AIに渡す前に人間側でやっておくこと）

コーディングエージェントは、更地から `go mod init` させるより、最低限の骨組みがある状態から始めさせたほうが脱線しにくいです。

```bash
mkdir -p karicomp/cmd/karicomp karicomp/internal/sender docs
cd karicomp
go mod init github.com/<yourorg>/karicomp
go get github.com/miekg/dns@latest
git init && git add -A && git commit -m "chore: scaffold karicomp"
```

この状態でリポジトリを渡す（またはこのディレクトリ構成をAIに明示する）。

## タスクゴール

`docs/ARCHITECTURE.md` の **2節（MVP / Phase 0）** に従い、以下を実装する。

> 任意の宛先に任意のバイト列（パケット）を送り、応答を受け取って中身をダンプ・簡易チェックできるCLIコマンド `karicomp send` を実装する。

## スコープに含めるもの（Do）

- [ ] `cmd/karicomp/main.go`: CLIエントリポイント。サブコマンド `send` を持つ（今後 `run` 等を足す前提で、フラット構造ではなくサブコマンド構造にすること）
- [ ] `internal/sender` パッケージ: 送受信ロジック本体。CLIから独立して呼び出せる公開APIにする
- [ ] 以下のCLIフラグをすべて実装する（`docs/ARCHITECTURE.md` 2.2節の表を参照）
  - `--target <host:port>`（必須）
  - `--proto <udp|tcp>`（デフォルト `udp`）
  - `--hex <hexstr|->`（`-` で標準入力から読み込み）
  - `--file <path|->`（`-` で標準入力から読み込み。`--hex` と併用不可、どちらか一方）
  - `--qname <name>` / `--qtype <type>`（`--hex`/`--file` と併用不可。正常系クエリを `miekg/dns` で組み立てる）
  - `--edns`（真偽値フラグ、デフォルトOFF）
  - `--udp-size <bytes>`（デフォルト `4096`、`--edns` 未指定時は無視してよい）
  - `--dnssec`（DOビット、`--edns` 未指定時はエラーにする）
  - `--timeout <duration>`（デフォルト `2s`、Goの `time.ParseDuration` 書式）
- [ ] 応答の出力:
  - 生バイト列の16進ダンプ
  - `miekg/dns` によるデコード結果（デコード失敗時は「デコード不能」と表示し、プロセスは異常終了させない）
  - RCODE、フラグ（AA/TC/RD/RA/AD/CD）、応答時間（ms）、応答サイズ（bytes）のサマリ
- [ ] タイムアウト到達時は **エラー終了ではなく「無応答（no response, timeout=Xs）」という結果として出力**し、exit codeは正常系と区別できるようにする（例: 応答あり=0, 無応答=2, 送信自体の失敗=1、など。具体的な数値はAIに提案させてよい）
- [ ] `--hex` と `--file` それぞれで `-` 指定時に標準入力から読み込めること
- [ ] ユニットテスト: `internal/sender` に対して、ローカルに立てた簡易UDP/TCPリスナー（テストダブル）を使い、送信バイト列がそのまま相手に届くこと・タイムアウトが機能することを検証するテストを書く

## スコープに含めないもの（Don't / Non-goals）

これらはPhase 1以降であり、今回は実装しない。AIが先回りして作り始めた場合は差し戻す。

- YAMLテストケース定義の読み込み（`testcase` パッケージ）
- 正常系ビルダーと異常系ビルダーの分離（`builder/normal`, `builder/raw`）
- Assertion Engine（期待値との自動照合、`expect:` の判定）
- レポート出力（JSON/HTML/JUnit）
- ゾーン転送（AXFR/IXFR）、NOTIFY、TSIG、DNSSEC署名検証
- `wire` パッケージによる意図的な不正パケット生成ヘルパー（今回は「与えられたバイト列をそのまま送る」までで良く、壊れたバイト列自体を組み立てる機能は不要）

## 受け入れ基準（Acceptance Criteria）

- [ ] `karicomp send --target 127.0.0.1:53 --proto udp --qname example.test. --qtype A` が動作し、応答サマリが表示される
- [ ] `echo "<hex>" | karicomp send --target 127.0.0.1:53 --proto udp --hex -` が動作する
- [ ] `--timeout 500ms` を指定し、応答のないポートに対して実行した場合、500ms前後でタイムアウトし「無応答」として結果が出る（ハングしない）
- [ ] `--edns --udp-size 4096 --dnssec` を付けた場合と付けない場合とで、送信されるクエリのOPTレコード有無・DOビットが正しく切り替わることをユニットテストで確認できる
- [ ] `go vet` / `go build ./...` が通る
- [ ] `go test ./...` が通る

## Gemini Pro 3.1 への投げ方（プロンプト例）

リポジトリ全体（`docs/ARCHITECTURE.md` を含む）をコンテキストに渡せるツール（Gemini Code Assist、Cline、Cursor等でGeminiをバックエンドにしている場合など）であれば、以下のように指示する。ファイル全体を渡せない場合は、このタスクブリーフの内容をそのままプロンプト本文に貼り付ける。

```
docs/ARCHITECTURE.md の2節（MVP / Phase 0）と、
docs/tasks/phase0-send-command.md に記載された内容にもとづき、
karicomp send コマンドを実装してください。

厳守事項:
- docs/tasks/phase0-send-command.md の「スコープに含めないもの」に
  挙げた機能は実装しないでください。実装が必要だと感じても、
  該当箇所にTODOコメントを残すだけに留めてください。
- 受け入れ基準の各項目を満たすことを、実装後に自分で説明してください。
- 標準ライブラリと github.com/miekg/dns 以外の外部依存追加は、
  追加前に理由を提示してください（無断で依存を増やさない）。
- internal/sender のpublic APIは、後でCLI以外（テストランナー等）
  からも呼び出せるように、cmd/karicomp に依存しない形で設計してください。

まず実装方針（ファイル構成・関数シグネチャ案）を箇条書きで提示し、
私が承認してからコードを生成してください。
```

最後の一文（方針提示→承認→生成）が重要です。いきなりフルの差分を生成させると、Non-goalsに書いた機能まで「親切に」実装してしまうことがあるため、**設計の骨子だけ先に出させてレビューしてから、実装に進ませる**運用を推奨します。

## レビュー時のチェックポイント（人間側）

- `internal/sender` が `cmd/karicomp` の型（`flag.FlagSet` 等）に直接依存していないか（CLIから独立している必要がある）
- タイムアウトと通信エラー（コネクションリセット等）が同じエラーパスに丸め込まれていないか（結果種別として区別できているか）
- `--hex -` と `--file -` の標準入力読み込みで、大きめの入力（例: 64KB程度のAXFR応答相当）でも壊れずに読めるか
- テストがローカルのポートを掴んで実行される設計になっていて、CI上で他のテストとポート競合を起こさないか（`:0` で動的ポート割り当てを使っているか）
