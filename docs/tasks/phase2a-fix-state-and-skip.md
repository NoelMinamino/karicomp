# Phase 2a-fix 実装タスクブリーフ（生成AIコーダー向け）

`docs/ARCHITECTURE.md` の 12節「ロードマップ / Phase 2a-fix」に対応する実装タスクです。
karicompのPhase 2a（TSIG実装）において、2つのバグが発覚したため修正します。実パケットのHexDumpによる検証（独自ツール`dag`と`dig`による確認）の結果、対象のBINDサーバーはRFCに完全準拠しており、**問題はkaricompの実装側にあります**。

**このブリーフは前回の`--var tsigMandatory=true/false`による暫定実装を置き換えるものです。** 前回の実装は動作はしましたが、`run.go`内にカテゴリ名（`tsig`/`zone-transfer`）に依存したハードコード分岐があり、かつ`--var`とテスト対象ゾーンの実際のTSIG要件が一致していないと偽陽性のFAILが発生する問題がありました。今回は`--capabilities`フラグによる、オペレーターが対象環境の性質を明示的に宣言する方式に置き換えます。

---

## 1. テスト間の状態汚染（State Pollution）の修正

- **事象**: TSIGテスト単独実行（5件）ではPASSするが、全件実行（24件）に混ぜるとFAILする。
- **原因（推定）**: `internal/builder/normal`において、`dns.Msg`のインスタンス（特にExtraセクションのTSIG情報）が使い回されており、テストごとに状態がクリーンアップされていない。
- **修正指示**: Builderがリクエストを生成する際、必ず`dns.Msg`を新規作成するかディープコピーし、前回のテストのTSIG状態が引き継がれないように修正すること。

### 修正前に確認してほしいこと

前回の修正報告では「古いバイナリを実行していたことが原因」という説明と、「念のため明示的なクリーンアップを追加した」という対応が同時に出てきて、実際にコード側にバグがあったのかどうかが判然としませんでした。今回は以下を明確にしてください。

- 修正前のソースコードのまま最新バイナリを再ビルドして実行した場合、TSIG-002〜004のNOERROR問題は**再現するかどうか**
- 再現する場合、`dns.Msg`・`Config`・`Extra`スライスのうち、具体的に**どのオブジェクトが、なぜ使い回されていたのか**
- 「念のため」の防御的な修正だけで済ませず、実際に問題を引き起こしていた箇所への修正であることが分かるようにすること

## 2. `requires`フィールドと`--capabilities`フラグによるSKIP機構

- **事象**: TSIG必須の環境に対して、TSIGなしのAXFRテスト（XFER-001など）を実行するとFAILになる。これはサーバーのRFC違反ではなく、テスト環境とテストケースの前提のミスマッチである。
- **修正指示**: YAMLスキーマに`requires: [tsig]`のような前提条件フィールドを追加し、`karicomp run`に`--capabilities`フラグを追加する。テストケースの`requires`が、オペレーターが`--capabilities`で宣言した集合に含まれていない場合は、FAILではなく`SKIP`としてテストをスキップし、レポートに集計する。

### 2.1 YAMLスキーマ

```yaml
id: TSIG-002
rfc: "RFC 8945 §5.3, §6"
title: "誤った鍵で署名した場合、応答はBADSIGになる"
category: tsig
severity: MUST
requires: [tsig]
query:
  builder: normal
  qname: "{{ .zone }}"
  qtype: A
  tsig:
    key_name: "{{ .tsigKeyName }}"
    algorithm: "hmac-sha256"
    secret: "{{ .tsigWrongSecret }}"
expect:
  rcode: BADSIG
```

```yaml
id: XFER-001
rfc: "RFC 5936 §2.2"
title: "AXFR応答は先頭と末尾がSOAで、シリアルが一致する"
category: zone-transfer
severity: MUST
requires: [open-transfer]
query:
  builder: axfr
  qname: "{{ .zone }}"
transfer_expect:
  starts_with_soa: true
  ends_with_soa: true
  soa_serial_matches: true
```

### 2.2 `--capabilities`フラグ

```
# TSIG必須ゾーン(example.com.)に対して実行する場合
karicomp run --target 172.31.15.5:53 --cases testdata/cases \
  --var zone=example.com. --var tsigKeyName=transfer-key --var tsigSecret=... \
  --capabilities tsig

# TSIG不要ゾーン(example.net.)に対して実行する場合
karicomp run --target 172.31.15.5:53 --cases testdata/cases \
  --var zone=example.net. \
  --capabilities open-transfer
```

- `--capabilities`はカンマ区切りで複数指定可能（`--capabilities tsig,open-transfer`）
- テストケースの`requires`に列挙されたタグが、`--capabilities`で宣言された集合に**全て含まれていない場合**、そのテストケースは実行せず`SKIP`とする
- `requires`が未指定のテストケースは、これまで通り常に実行する（後方互換）
- `--capabilities`を何も指定しない場合、`requires`付きのテストケースは全てSKIPになる

### 2.3 判定ロジック（重要: カテゴリ名でのハードコード分岐を避ける）

**`run.go`の中に「カテゴリが`tsig`ならこう判定する」「カテゴリが`zone-transfer`ならこう判定する」といった、テストケースの`category`やIDを文字列比較する分岐を書かないこと。** 前回の実装（`--var tsigMandatory=true/false`を`run.go`内でカテゴリ判定に使っていた実装）はこの点が問題だった。

判定は単純に「`requires`にあるタグが`--capabilities`で宣言された集合の部分集合かどうか」だけで行う、データ駆動の仕組みにすること。

```go
// 例: 汎用的な判定
func isRequirementSatisfied(requires []string, declaredCapabilities map[string]bool) bool {
	for _, tag := range requires {
		if !declaredCapabilities[tag] {
			return false
		}
	}
	return true
}
```

`tag`の意味（`tsig`とは何か、`open-transfer`とは何か）はYAMLとオペレーターの申告だけで決まり、コード側はタグ名の集合演算しか行わない。これにより、Phase 2b以降で`requires: [dnssec]`のような新しいタグを追加する際も、コードの変更は不要（YAML側にタグを書き、オペレーターが`--capabilities dnssec`を追加するだけ）になる。

### 2.4 SKIPステータスの扱い

- `karicomp run`の出力に`[SKIP]`という新しいステータス行を追加する（例: `[SKIP] XFER-001 (MUST) RFC 5936 §2.2 ... -> requires: [open-transfer], declared capabilities: [tsig]`）
- Summary集計に`Skipped: N`を追加する。**SKIPはMUST/SHOULDの分母・分子どちらにも含めない**
- 終了コードの判定（MUST失敗があれば非ゼロ）は、SKIPされたテストケースを無視して行う

### 2.5 用意するテストケースの調整

- `XFER-001`〜`XFER-004`（TSIGなし前提のAXFR/IXFR）に`requires: [open-transfer]`を付与する
- `TSIG-001`〜`TSIG-004`、`TSIG-AXFR-01`に`requires: [tsig]`を付与する
- `MSG-*`, `EDNS-*`, `ANS-*`, `ANY-*`, `NTFY-*`は`requires`なし（常に実行、環境非依存）のまま維持する

## 3. 未解決事項の確認（前回のログから持ち越し）

前回の実行結果で、`zone=example.net.`に対する`XFER-003`が`record_count_exact=1, got=117`となっていました。`--var zoneSerialCurrent`を指定していない状態でロードエラーにならず実行されていたので、以下を確認してください。

- `xfer-003.yaml`が`zoneSerialCurrent`をどう使っているか（テンプレート変数として使っているなら、`missingkey=error`が効いているはずなので、未指定ならロードエラーになるはず）
- ロードエラーにならず実行された理由（デフォルト値が設定されている、変数を使っていない等）
- 意図した挙動なのか、修正が必要な別のバグなのか

## スコープに含めないもの（Non-goals）

- `requires`タグの自動検出（サーバーに事前プローブして自動判定する等）。今回はオペレーターが`--capabilities`で明示的に宣言する方式のみ
- `requires`の複雑な論理式（AND/ORの組み合わせ等）。今回は「リストに列挙したタグが全て`--capabilities`に含まれること」という単純なAND条件のみ
- Phase 2bで予定しているDNSSEC関連の`requires`タグ（`dnssec`等）の実装。今回はTSIG関連の`tsig`/`open-transfer`のみ対応し、タグの仕組み自体を汎用的に作っておく
- `--show-request`のような追加のデバッグ機能（今回のスコープには含めない。必要になれば別タスクとする）

## 受け入れ基準

- [ ] 状態汚染について、「再現するかどうか」「どのオブジェクトが原因か」が明確に説明されている
- [ ] `requires`/`--capabilities`の判定ロジックが、カテゴリ名やテストIDの文字列比較ではなく、タグ集合の包含関係だけで判定される汎用的な仕組みになっている（`run.go`にカテゴリ名のハードコードがないこと）
- [ ] `--var tsigMandatory`のような手動フラグは廃止され、`--capabilities`に置き換わっている
- [ ] `SKIP`はMUST/SHOULD集計にも終了コード判定にも影響しない
- [ ] `172.31.15.5`の`example.com.`（TSIG必須ゾーン）に対し`--capabilities tsig`で実行した場合、TSIG系がPASSしXFER-001〜004がSKIPになる
- [ ] `172.31.15.5`の`example.net.`（TSIG不要ゾーン）に対し`--capabilities open-transfer`で実行した場合、XFER系がPASSしTSIG系がSKIPになる
- [ ] `--capabilities`を何も指定しない場合、`requires`付きテストケースは全てSKIPになり、`requires`なしのテストケース（Phase 1a/1b/1cの大半）は従来通り実行される
- [ ] `XFER-003`の`got=117`問題について、原因が説明されている
- [ ] `go vet ./... && go build ./... && go test ./...`が通る
- [ ] 一時的な検証用`*.go`ファイル・デバッグログが最終コードに残っていない

## Gemini Pro 3.1 への投げ方（プロンプト例）

```
karicompのPhase 2a (TSIG実装) において、2つのバグが発覚したため
修正してください。実パケットのHexDumpによる検証の結果、対象の
BINDサーバーはRFCに完全準拠しており、問題はkaricompの実装側に
あります。

前回、--var tsigMandatory=true/false による暫定対応を実装
いただきましたが、これは run.go 内にカテゴリ名に依存した
ハードコード分岐があり、--var と実際のゾーンのTSIG要件が
一致しないと偽陽性のFAILが発生する問題がありました。今回は
以下の設計に置き換えてください。

1. テスト間の状態汚染（State Pollution）の修正

事象: TSIGテスト単独実行(5件)ではPASSするが、全件実行(24件)に
混ぜるとFAILする。
修正指示: Builderがリクエストを生成する際、必ず dns.Msg を
新規作成するかディープコピーし、前回のテストのTSIG状態が
引き継がれないように修正すること。

修正前に、修正前のソースコードのまま最新バイナリを再ビルドして
実行した場合に問題が再現するかどうかを確認し、再現する場合は
どのオブジェクトが原因か具体的に特定してから修正してください。

2. requires フィールドと --capabilities フラグによるSKIP機構

YAMLスキーマに requires: [tsig] のような前提条件フィールドを
追加し、karicomp run に --capabilities フラグ（カンマ区切りで
複数指定可）を追加してください。テストケースの requires が
--capabilities で宣言された集合に含まれていない場合は SKIP と
してください。

重要: 判定ロジックは、テストケースの category や ID を文字列
比較する分岐にしないでください。requires のタグ集合が
--capabilities のタグ集合の部分集合かどうか、という単純な
集合演算だけで判定する汎用的な仕組みにしてください。
--var tsigMandatory のような手動フラグは廃止してください。

3. 未解決事項の確認

前回、zone=example.net. に対する XFER-003 が
record_count_exact=1, got=117 となっていました。--var
zoneSerialCurrent を指定していないのにロードエラーにならず
実行されていた理由を確認し、報告してください。

完了報告時は、必ず以下2パターンの実行結果を両方とも提示して
ください。
a. example.com.（TSIG必須ゾーン）+ --capabilities tsig
b. example.net.（TSIG不要ゾーン）+ --capabilities open-transfer
c. --capabilities を何も指定しない場合、requires付きテストが
   全てSKIPになること

まず実装方針（状態汚染の再現確認結果、requires/--capabilitiesの
判定ロジック設計、XFER-003の調査結果）を提示し、私が承認してから
コードを生成してください。
```

## レビュー時のチェックポイント（人間側）

- 状態汚染の原因説明が具体的か（「〇〇構造体が△△のタイミングで生成され、□□が使い回されていた」と名指しできているか）
- `requires`/`--capabilities`の判定が`run.go`内でカテゴリ名やテストIDをハードコードした分岐になっていないか（タグ集合の包含関係だけで判定されているか）
- `--var tsigMandatory`が完全に廃止され、`--capabilities`に置き換わっているか
- `SKIP`が本当にMUST集計・終了コードに影響していないか
- 3パターン（tsig環境／open-transfer環境／capabilities未指定）の実行結果が全て提示されているか
- `XFER-003`の`got=117`問題が放置されずに説明・対応されているか
