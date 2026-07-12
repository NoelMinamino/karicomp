# Phase 1c 実装タスクブリーフ（生成AIコーダー向け）

`docs/ARCHITECTURE.md` の 12節「ロードマップ / Phase 1c」に対応する実装タスクです。
Phase 1a（基本メッセージフォーマット+EDNS）、Phase 1b（AXFR/IXFR/NOTIFY）は完了・動作確認済みであることを前提とします。

このタスクは3つの機能を**1つのマイルストーンとして順番に**実装します。依存関係があるため、この順序を守ってください。

1. `hex_template`ファイル分離（他の2つより単純で、後の作業のノイズを減らすため最初に着手）
2. `answer_contains`（expectの新フィールド追加）
3. `any_of`/`none_of`のORロジック（`answer_contains`を含む既存のexpect全体をラップする機能なので最後）

---

## 1. `hex_template`ファイル分離

### 1.1 現状の課題

Phase 1a/1bまでは、`builder: raw`のテストケース（EDNS-003等）はYAML内に16進文字列を直書きしていた。`docs/ARCHITECTURE.md` 5節で当初想定していた「ファイル参照方式」に揃える。

### 1.2 仕様

```yaml
query:
  builder: raw
  hex_template: "edns-badvers.tmpl"   # testdata/wire-templates/ 以下のファイル名
```

- 参照先ファイルは`testdata/wire-templates/`に配置する（`docs/ARCHITECTURE.md` 10節のディレクトリ構成に既に記載済み）
- ファイルの中身は16進文字列で、Phase 1bで導入した`dnsNameToHex`を含む既存のテンプレート関数・`--var`変数展開（`text/template`、`missingkey=error`）がそのまま使えるようにする（`hex:`直書きと同じテンプレートエンジンを再利用し、別実装を作らない）
- **既存の`hex:`直書き記法は廃止しない**。`hex:`と`hex_template:`は両方使える状態を維持し、互いに排他（両方指定されたらロード時エラー）とする
- `testcase.LoadDir`に、テンプレートファイルの読み込み元ディレクトリ（例: `testdata/wire-templates/`、YAMLファイルからの相対パスかCLIから指定するベースディレクトリか、どちらの方式にするかは実装者判断で良いが、方針提示時に明記させる）

### 1.3 移行

- 既存のEDNS-003等、直書きしていたテストケースを`hex_template`方式に置き換える（動作は変えない）

## 2. `answer_contains`

### 2.1 仕様

```yaml
expect:
  rcode: NOERROR
  answer_contains:
    - type: A
      name: "{{ .zone }}"
    - type: AAAA
      name: "{{ .zone }}"
      # rdata指定は任意。指定した場合のみ値まで照合する
      rdata: "127.0.0.1"
```

- `answer_contains`はリスト形式。**リストの各要素は「Answerセクション中に、この条件に一致するRRが最低1件存在する」ことを意味し、リスト全体はAND**（全要素が満たされて初めてPASS）
- 各要素で指定可能なフィールド: `type`（必須）、`name`（省略可）、`rdata`（省略可、文字列としてRRのRDATA表現と比較。厳密なバイト比較ではなく`miekg/dns`の`String()`表現などで人間可読な比較にしてよい）
- `rcode`/`flags`/`edns_present`など既存のexpectフィールドと**同じexpectブロック内に共存できる**（`answer_contains`だけの排他的ブロックにはしない）

### 2.2 既存Evaluate関数への統合

`internal/assertion.Evaluate`に`answer_contains`の判定を追加する。`FailedFields`には、どの`answer_contains`要素が満たされなかったかが分かるメッセージを含める（例: `"answer_contains[1]: no AAAA record found for name={{ .zone }}"`）。

## 3. `any_of` / `none_of`

### 3.1 仕様

```yaml
# any_of の例: どちらかの応答が返れば合格
expect:
  any_of:
    - rcode: NOERROR
    - rcode: NXDOMAIN

# none_of の例: 列挙した状態のいずれにも一致しなければ合格
expect:
  none_of:
    - rcode: SERVFAIL
    - rcode: REFUSED
```

- `any_of`/`none_of`は**expectブロックのトップレベルで、`rcode`/`flags`/`edns_present`/`answer_contains`と排他**とする（同じexpectブロックに`rcode:`と`any_of:`を両方書いた場合はロード時エラーにする）。理由: 「プレーンな条件」と「OR条件」が混在すると評価順序や優先度の解釈が曖昧になり、YAMLを読む人にとって分かりにくくなるため
- `any_of`/`none_of`のリストの各要素は、`rcode`/`flags`/`edns_present`/`answer_contains`を含む通常のexpectブロックと同じ形式（**ネストした`any_of`/`none_of`は今回サポートしない**。Non-goals参照）
- 判定ロジック:
  - `any_of`: リスト中のいずれか1つの要素が（既存の`Evaluate`と同じロジックで）合格すればPASS
  - `none_of`: リスト中の**どの要素にも一致しなければ**PASS（1つでも一致したらFAIL）
- `FailedFields`には、`any_of`の場合は「どの候補にもマッチしなかった」ことと各候補との差分要約、`none_of`の場合は「どの候補にマッチしてしまったか」を含める

### 3.2 実装方針

`Evaluate`関数を、単一のexpectブロックを評価する内部関数として括り出し（例: `evaluateSingle`）、トップレベルの`Evaluate`は「`any_of`/`none_of`が指定されていればそれぞれのロジックで`evaluateSingle`を複数回呼ぶ、指定されていなければ従来通り`evaluateSingle`を1回呼ぶ」という形にリファクタする。

## 用意するテストケースの更新

- 既存のテストケースを壊さないことを最優先とする（Phase 1a/1bで作った14件が全てそのままPASSし続けること）
- `answer_contains`を使った新規ケースを最低2件追加する（例: 権威応答のAレコードの中身を検証するケース）
- `any_of`/`none_of`を使った新規ケースを最低2件追加する（例: 存在しない名前へのクエリはNXDOMAINまたはNOERROR+空Answerのどちらでも許容する、といったRFCの解釈幅がある項目に使うと実用的）
- `hex_template`移行を、既存の`builder: raw`ケース全件（EDNS-001, EDNS-003）に適用する

## スコープに含めないもの（Non-goals）

- `any_of`/`none_of`のネスト（`any_of`の中に`any_of`を入れる等）
- `answer_contains`でのAuthority/Additionalセクションの検証（Answerセクションのみ対象）
- `rdata`の厳密なワイヤーフォーマット比較（人間可読な文字列比較で十分とする）
- JSON/HTML/JUnitレポート出力（このマイルストーンでは扱わない。ロードマップ12節に判断根拠を明記済み）
- `hex_template`ファイルの再利用性を高めるための共通テンプレートライブラリ化（今回はテストケースごとに1ファイル置くだけの単純な形でよい）

## 受け入れ基準

- [ ] Phase 1a/1bで作成済みの14件のテストケースが、修正後も全てそのままPASSする（後方互換の確認）
- [ ] `hex_template`と`hex`が両方使え、両方指定時はロード時エラーになる
- [ ] `hex_template`ファイル内でも`{{ .zone }}`等の変数展開・`dnsNameToHex`が使える
- [ ] `answer_contains`が`rcode`等の既存フィールドと共存でき、AND条件として正しく評価される
- [ ] `any_of`/`none_of`が`rcode`/`flags`/`edns_present`/`answer_contains`と同一ブロックに混在した場合、ロード時エラーになる
- [ ] `any_of`/`none_of`のFAIL時、`FailedFields`にどの候補と何が違ったか／どの候補に一致してしまったかが分かる情報が出る
- [ ] 新規テストケース（`answer_contains`×2以上、`any_of`/`none_of`×2以上）が実サーバーに対して意図通りの結果になる
- [ ] `go vet ./... && go build ./... && go test ./...`が通る（Windowsでは`cmd /c "..."`形式で実行し結果を貼り付ける）
- [ ] 一時的な検証用`*.go`ファイルがリポジトリに残っていない

## Gemini Pro 3.1 への投げ方（プロンプト例）

```
docs/ARCHITECTURE.md の12節（ロードマップ Phase 1c）と、
docs/tasks/phase1c-expect-extensions.md に記載された内容にもとづき、
以下を順番に実装してください。

1. hex_template ファイル分離
2. answer_contains によるexpect拡張
3. any_of / none_of のORロジック

厳守事項:
- docs/tasks/phase1c-expect-extensions.md の「スコープに含めないもの」に
  挙げた機能は実装しないでください。必要だと感じてもTODOコメントに
  留めてください。
- Phase 1a/1bで作成済みの14件のテストケースが、実装後も全て
  そのままPASSすることを、実装完了時に実際に実行して確認して
  ください。
- any_of/none_of と rcode/flags/edns_present/answer_contains が
  同一expectブロックに混在した場合はロード時エラーにしてください
  （実行時エラーではなく、テストケース読み込み時点で検知する
  ことが望ましいです）。
- ビルド確認は cmd /c "go vet ./... && go build ./... && go test ./..."
  の形式で実行し、テスト用に作成した一時的な *.go ファイルが
  残っていないか確認してからコミットしてください。

まず実装方針（hex_templateの参照ディレクトリ解決方法、
evaluateSingleへのリファクタ方針、YAMLパース時のバリデーション方法）を
箇条書きで提示し、私が承認してからコードを生成してください。
```

## レビュー時のチェックポイント（人間側）

- `hex_template`の参照パス解決が、実行ディレクトリに依存して壊れやすくなっていないか（`testdata/cases/`からの相対パスなのか、`testdata/wire-templates/`固定なのか、実装方針で明言させる）
- `any_of`/`none_of`と他フィールドの排他チェックが、YAMLパース時点（`testcase.LoadDir`）で行われているか、それとも`assertion.Evaluate`実行時まで気づかない実装になっていないか
- `answer_contains`の`rdata`比較が、`miekg/dns`のRR文字列表現の空白・大小文字の違いなどで意図せずFAILしないか（IPv6アドレスの表記ゆれ等）
- 既存14件のテストケースが本当に全部PASSしたままか、diffだけでなく実際に`karicomp run`を再実行して確認する
