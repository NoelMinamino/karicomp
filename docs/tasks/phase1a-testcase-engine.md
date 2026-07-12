# Phase 1a 実装タスクブリーフ（生成AIコーダー向け）

`docs/ARCHITECTURE.md` の 12節「ロードマップ / Phase 1a」に対応する実装タスクです。
Phase 0（`karicomp send`）は実装・動作確認済みであることを前提とします。

このタスクは2つの作業を**同時に1つのタスクとして**進めます:

1. `internal/sender` を `internal/builder`（normal/raw）と `internal/transport` に分割・昇格するリファクタ
2. YAMLテストケース定義の読み込み（`internal/testcase`）とAssertion Engine（`internal/assertion`）の骨組み構築、およびそれらを実行する `karicomp run` サブコマンドの追加

対象RFCカテゴリはこのマイルストーンでは**基本メッセージフォーマット（RFC 1035）とEDNS（RFC 6891）のみ**に絞ります。ゾーン転送/NOTIFY、DNSSEC、TSIG、any_of/none_ofのORロジックは次のマイルストーン（Phase 1b以降）です。

---

## 前提

- Phase 0で `karicomp send` が動作済み（`cmd/karicomp/{main,send}.go`, `internal/sender/{sender,sender_test}.go`）
- 本タスク完了後も **`karicomp send` の既存の使い方・出力形式・終了コードは変更しない**（後方互換を壊さない）

## タスクゴール

1. `karicomp send` の内部実装を、責務ごとに分割したパッケージ経由で動くようにリファクタする（外部から見た挙動は不変）
2. `karicomp run --cases <dir> --target <host:port>` を新設し、YAMLで定義したテストケース群を対象サーバーに対して実行し、MUST/SHOULD別に合否をレポートできるようにする
3. RFC 1035（基本メッセージフォーマット）・RFC 6891（EDNS）のテストケースを最低8件、実際に動く形で用意する

## 1. リファクタ方針（`internal/sender` → `builder` + `transport`）

### 1.1 責務分割

- `internal/builder/normal`: `miekg/dns` を使った正常系クエリの組み立て（`--qname`/`--qtype`/`--edns`/`--udp-size`/`--dnssec` 相当のオプションを受け取り `*dns.Msg` を返す）
- `internal/builder/raw`: 生バイト列（`--hex`/`--file` 相当、または16進文字列の直接指定）をそのまま `[]byte` として扱う薄いラッパー。**この時点では意図的な破損パケット生成ロジック（動的なwireビルダー）は実装しない**。テストケースYAML側に事前生成済みの16進文字列を埋め込む形で十分。
- `internal/transport`: UDP/TCP送受信、タイムアウト制御。Phase 0の `sender.Send` が持っていたネットワークI/O部分をここに移す。2バイト長プレフィックスの扱い（TCPで生バイト列を送る場合は付与しない）はPhase 0で決めた仕様のまま維持する。

### 1.2 `internal/sender` の扱い

- `internal/sender` パッケージは薄い合成レイヤーとして残してよい（`builder` で `*dns.Msg` または `[]byte` を作り、`transport` で送る、という2ステップを1関数にまとめたもの）。
- `cmd/karicomp/send.go` は原則として `internal/sender` の公開APIを呼ぶだけのままで良い（インターフェース変更が必要な場合は最小限に留める）。
- **既存の `sender_test.go` のテストケースは全て通ったままであること**（動的ポート利用の方針も維持）。

## 2. テストケース定義（`internal/testcase`）

`docs/ARCHITECTURE.md` 5節のYAMLフォーマットをベースに、このマイルストーンで**実際に使うフィールドのみ**サポートする（未対応フィールドは将来のために構造体に持たせておいてよいが、パース・実行ロジックは実装しなくてよい）。

### 2.1 このマイルストーンで対応するフィールド

```yaml
id: MSG-001
rfc: "RFC 1035 §4.1.1"
title: "クエリのQRビットは0でなければならない"
category: message-format
severity: MUST              # MUST | SHOULD のみ対応（MAYは未対応でよい）
query:
  builder: normal            # normal | raw のみ対応
  qname: "example.test."
  qtype: A
  edns:                      # builder:normal の場合のみ、省略可
    enabled: false
    udp_size: 4096
    dnssec: false
expect:
  rcode: NOERROR
  flags:
    qr: true
    aa: false                # 対象がKariDNSの権威ゾーン外なら false 想定、等
  edns_present: false
notes: "任意の補足コメント"
```

- `query.builder: raw` の場合は `query.hex` に直接16進文字列を書けるようにする（`docs/ARCHITECTURE.md` 5節の `hex_template` ファイル参照方式は次のマイルストーンで対応。今回は簡易的にYAML内に直書きでよい）。
- `expect` で対応するのは `rcode` / `flags.{qr,aa,tc,rd,ra,ad,cd}` / `edns_present` の3種類のみ。`answer_contains` 等は次マイルストーン以降。
- `any_of` / `none_of` のORロジックは**今回は実装しない**（Non-goals参照）。

### 2.2 ローダー

- `internal/testcase.LoadDir(path string) ([]Case, error)`: 指定ディレクトリ以下のYAMLファイルを再帰的に読み込み、パースする。壊れたYAMLファイルが1つあっても全体を止めず、エラーとして記録して他のケースは読み込み継続する（テストケース集自体の堅牢性のため）。

## 3. Assertion Engine（`internal/assertion`）

- `internal/assertion.Evaluate(c testcase.Case, resp *sender.Response) Result`
- 判定できるのは2.1節で定義したexpectフィールドのみ。
- `Result` には少なくとも以下を含める:
  - `Pass bool`
  - `Severity string`（`MUST`/`SHOULD`）
  - `FailedFields []string`（どのexpectフィールドで不一致だったか。デバッグ用）
- **MUSTが1件でも失敗した場合と、SHOULDのみ失敗した場合を区別してレポートに出せること**（今回のレビューで最重要視するポイント）。両者を同列に「失敗件数」として合算しない。

## 4. `karicomp run` サブコマンド

```
karicomp run --target 127.0.0.1:53 --cases testdata/cases/
```

- 指定ディレクトリのテストケースを全件実行し、標準出力に結果サマリを出す。
- 出力イメージ（厳密なフォーマットはAI提案でよいが、MUST/SHOULDの内訳は必須）:

```
Running 8 test cases against 127.0.0.1:53...

[PASS] MSG-001 (MUST)  RFC 1035 §4.1.1  クエリのQRビットは0でなければならない
[PASS] MSG-002 (MUST)  RFC 1035 §4.1.1  応答のQRビットは1でなければならない
[FAIL] EDNS-001 (MUST) RFC 6891 §6.1.1  未知のEDNSオプションは無視されるべき
       -> expected edns_present=true, got=false
[PASS] MSG-004 (SHOULD) RFC 1035 §4.1.1  ...

--- Summary ---
MUST:   7/8 passed (1 failed)
SHOULD: 2/2 passed
Total:  9/10 passed

Exit code: 1 (MUST failure exists)
```

- 終了コード方針: **MUSTの失敗が1件でもあれば非ゼロ終了**（CI連携を見据える）。SHOULDのみの失敗はexit code 0のままで良いが、サマリには必ず表示する（具体的な終了コード番号はAIに提案させ、`docs/ARCHITECTURE.md` 9節「レポーティング」との整合を意識させる）。
- JSON/HTML/JUnit出力（`internal/report`）は**今回は実装しない**。標準出力のテキストで十分。

## 5. 用意するテストケース（最低8件、RFC1035/6891のみ）

以下を目安に、実際に動くYAMLファイルとして `testdata/cases/message-format/` と `testdata/cases/edns/` に配置する。具体的なexpect値はAIに提案させてよいが、最低このカバレッジは満たすこと。

**基本メッセージフォーマット（RFC 1035）**
- クエリのQRビットは0である（MUST）
- 応答のQRビットは1である（MUST）
- クエリと応答でヘッダIDが一致する（MUST）
- 権威ゾーン内へのクエリでAAビットが立つ（MUST、対象ゾーンはテスト実行時に指定できるようにする）
- クエリのCLASSと応答のCLASSが一致する（MUST）

**EDNS（RFC 6891）**
- 未知のEDNSオプションを含むクエリでも正常応答が返る（MUST）
- EDNS付きクエリに対し応答にもOPT疑似RRが含まれる（SHOULD、実装依存の幅があるためMUSTにしない）
- サポートしないEDNSバージョンを指定した場合BADVERSが返る（MUST）

## スコープに含めないもの（Non-goals）

- ゾーン転送（AXFR/IXFR）、NOTIFY、TSIG、DNSSEC署名検証のテストケース
- `any_of` / `none_of` のORロジック
- `answer_contains` など、expectの高度なフィールド
- 動的な不正パケット生成（`wire` パッケージ）。今回はYAML内に直書きした16進文字列のみで代用する
- JSON/HTML/JUnitレポート出力
- `docs/ARCHITECTURE.md` 5節の `hex_template` ファイル参照方式（今回はYAML直書きで代用）

## 受け入れ基準

- [ ] `karicomp send` の既存の使い方・出力・終了コードが変わっていない（既存の使用例で再確認）
- [ ] `internal/sender/sender_test.go` が全て通る
- [ ] `internal/builder/normal`, `internal/builder/raw`, `internal/transport` が新設され、それぞれ独立してユニットテスト可能
- [ ] `internal/testcase.LoadDir` が最低8件のYAMLケースを正しくパースする
- [ ] `internal/assertion.Evaluate` がMUST失敗とSHOULD失敗を区別して返す
- [ ] `karicomp run --target <実サーバ> --cases testdata/cases/` を実行すると、MUST/SHOULD内訳付きのサマリが標準出力に出る
- [ ] MUST失敗が1件でもあれば非ゼロ終了になる
- [ ] `go vet ./... && go build ./... && go test ./...` が通る

## Gemini Pro 3.1 への投げ方（プロンプト例）

```
docs/ARCHITECTURE.md の12節（ロードマップ Phase 1a）と、
docs/tasks/phase1a-testcase-engine.md に記載された内容にもとづき、
以下を実装してください。

1. internal/sender を internal/builder(normal/raw) と
   internal/transport に分割するリファクタ
   （karicomp send の既存の挙動・出力・終了コードは変更しないこと）
2. internal/testcase, internal/assertion の新設
3. karicomp run サブコマンドの追加

厳守事項:
- docs/tasks/phase1a-testcase-engine.md の「スコープに含めないもの」に
  挙げた機能は実装しないでください。必要だと感じてもTODOコメントに留めてください。
- MUST failureとSHOULD failureは明確に区別して扱ってください。
  合算した「失敗件数」だけを出すことは避けてください。
- karicomp send の後方互換性を壊す変更をした場合は、
  その理由を明示してください。

まず実装方針（ファイル構成・型定義・karicomp runの出力フォーマット案）を
箇条書きで提示し、私が承認してからコードを生成してください。
```

## レビュー時のチェックポイント（人間側）

- リファクタ後も `karicomp send` の出力・終了コードが1文字も変わっていないか（diffだけでなく実際にPhase 0で使ったコマンド例を再実行して確認）
- `internal/builder/raw` が「意図的な破損パケット生成」まで先走って実装していないか（Non-goals逸脱チェック）
- MUST/SHOULDの集計が正しく分離されているか（SHOULD失敗でexit codeが非ゼロになっていないか）
- テストケースYAMLの `expect.flags.aa` を使うテストケースについて、対象ゾーンが実際にKariDNSで権威を持っているゾーンでないと誤検出する点をコメントで注意喚起しているか
- `testcase.LoadDir` が壊れたYAML1件で全体を止めていないか（堅牢性の確認）
