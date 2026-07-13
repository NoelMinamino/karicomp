# Phase 2a 実装タスクブリーフ（生成AIコーダー向け）

`docs/ARCHITECTURE.md` の 12節「ロードマップ / Phase 2a」に対応する実装タスクです。
Phase 1（1a/1b/1c）は完了・初回コミット済みであることを前提とします。

対象RFCは **TSIG（RFC 8945）** です。今回は**単発クエリへの署名・応答検証**に絞ります。AXFR/IXFRのメッセージストリームに対するTSIG連続署名（RFC 8945 §5.3.1、いわゆる「途中のメッセージは省略可、一定間隔でMACチェーンを検証する」複雑な仕組み）は次のマイルストーン（Phase 2b）に回します。

---

## 重要な前提: 秘密鍵はYAMLにハードコードしない

TSIGの鍵（secret）はテストケースYAMLに直接書き込まず、既存の`--var`テンプレート変数機構を使って実行時に渡す。これは以下の理由による。

- YAMLファイルはリポジトリにコミットされるため、実鍵をハードコードすると漏洩リスクになる
- Phase 1のテンプレート機構（`{{ .zone }}`等）がそのまま流用できる

```yaml
query:
  builder: normal
  qname: "{{ .zone }}"
  qtype: A
  tsig:
    key_name: "{{ .tsigKeyName }}"
    algorithm: "hmac-sha256"
    secret: "{{ .tsigSecret }}"    # base64エンコードされた鍵
```

実行例:
```
karicomp run --target 172.31.15.5:53 --cases testdata/cases \
  --var zone=ldns.local. \
  --var tsigKeyName=karicomp-test-key \
  --var tsigSecret=<base64-secret>
```

README等（Phase 3で整備予定）には、**テスト専用の鍵を使い、本番運用中の鍵を絶対に使わないこと**を明記する旨、コード上のコメントとしても残しておく。

## タスクゴール

1. `builder`にTSIG署名機能を追加する（正常系クエリに対して）
2. `transport`（または`sender`）に、受信した応答のTSIG検証機能を追加する
3. `testcase`/`assertion`がTSIGの成功・失敗ケースを検証できるように拡張する
4. RFC 8945のテストケースを最低5件用意する

## 1. Builder層の拡張

`internal/builder/normal`に、TSIG署名オプションを追加する。

- `miekg/dns`が提供するTSIG機能（`dns.Msg.SetTsig()`、`dns.TsigGenerate()`等）を使う。車輪の再発明はしない
- サポートするアルゴリズムは`hmac-sha256`をデフォルトとする（`dns.HmacSHA256`）。他アルゴリズム（`hmac-sha1`等）は`algorithm`フィールドで切り替え可能にしておくが、テストケースとしては`hmac-sha256`のみ用意すれば良い
- 意図的に不正な鍵・不正な時刻で署名する「異常系」を作れるようにする（BADSIG/BADKEY/BADTIME検証用）。具体的には:
  - `tsig.secret`に誤った値を渡す → 署名はできるが、サーバー側の検証でBADSIGになるはず
  - `tsig.key_name`にサーバーが認識しない名前を渡す → BADKEYになるはず
  - `tsig.fudge_override`のように、署名時刻をわざと大きくずらせるオプションを追加する → BADTIMEになるはず（`dns.TsigGenerate`の第3引数などで時刻を操作できるか確認し、できなければ`transport`層で送信直前にTSIGタイムスタンプを書き換える形でも良い）

## 2. Transport/Sender層の拡張

- 応答に含まれるTSIG RRを検証する機能を追加する（`dns.TsigVerify`相当）
- 検証結果（成功/BADSIG/BADKEY/BADTIME/TSIGなし）を`Response`に新しいフィールドとして持たせる（例: `TsigStatus string`）
- 既存の`karicomp send`/`karicomp run`（TSIGを使わないテストケース）の挙動は一切変更しない

## 3. テストケース定義フォーマットの拡張

`QueryDef`に`tsig`ブロックを追加する（2.1節参照）。`ExpectDef`には、TSIG検証結果を確認するためのフィールドを追加する。

```yaml
id: TSIG-002
rfc: "RFC 8945 §5.3, §6"
title: "誤った鍵で署名した場合、応答はBADSIGになる"
category: tsig
severity: MUST
query:
  builder: normal
  qname: "{{ .zone }}"
  qtype: A
  tsig:
    key_name: "{{ .tsigKeyName }}"
    algorithm: "hmac-sha256"
    secret: "{{ .tsigWrongSecret }}"   # 意図的に誤った鍵
expect:
  rcode: BADSIG
notes: "サーバー側に {{ .tsigKeyName }} という名前の鍵が設定されており、tsigWrongSecretは意図的に異なる値であることが前提"
```

- 既存の`rcode`/`flags`/`edns_present`/`answer_contains`/`any_of`/`none_of`の仕組みをそのまま流用できる（`rcode: BADSIG`のように、RCODE比較の仕組みで表現する。Phase 1aで解決したRCODE名前空間衝突問題があるので、`BADSIG`/`BADVERS`の扱いが引き続き正しいことを確認する）
- 応答のTSIG RRそのものの検証（`assertion`側で`Response.TsigStatus`を見る）が必要なケース（例: 正常系で「応答に正しいTSIGが付いていること」を確認する）については、`expect`に新フィールド`tsig_verified: true`のようなものを追加する

## 4. 用意するテストケース（最低5件）

- 正しい鍵で署名したクエリに対し、応答も正しく検証できる（MUST, RFC 8945 §4-5）
- 誤った鍵（secretの値が異なる）で署名した場合、応答はBADSIGになる（MUST, §5.3, §6）
- サーバーが認識しない鍵名を指定した場合、応答はBADKEYになる（MUST, §5.3, §6）
- 許容範囲（fudge）を超えて時刻がずれた署名の場合、応答はBADTIMEになる（MUST, §5.2）
- TSIGなしの通常クエリは、TSIGを要求しないゾーンに対しては引き続き正常応答する（MUST, 後方互換の確認。Phase 1のテストケースがそのまま使える）

## スコープに含めないもの（Non-goals）

- AXFR/IXFRのメッセージストリームに対するTSIG連続署名（RFC 8945 §5.3.1）。Phase 2bで扱う
- NOTIFYへのTSIG付与
- `hmac-sha256`以外のアルゴリズムのテストケース（実装上サポートしておくのは良いが、テストケースとして用意するのは`hmac-sha256`のみで良い）
- TKEY（RFC 2930、動的な鍵交換）
- 複数の鍵を使い分けるキーローテーションのテスト
- JSON/HTML/JUnitレポート出力（引き続き見送り）

## 受け入れ基準

- [ ] Phase 1a/1b/1cで作成済みの18件のテストケースが、修正後も全てそのままPASSする（後方互換の確認）
- [ ] `internal/builder/normal`がTSIG署名（正常系・誤鍵・誤鍵名・時刻ずれ）に対応する
- [ ] `Response`に`TsigStatus`相当のフィールドが追加され、`assertion`から参照できる
- [ ] 最低5件のテストケースが、TSIGを実際に要求するよう設定したKariDNS/BINDに対して実行でき、想定通りの結果になる
- [ ] テストケースYAML・コード上に、実鍵をハードコードしていないこと、テスト専用鍵を使うべきことのコメントが残っている
- [ ] `go vet ./... && go build ./... && go test ./...`が通る（Windowsでは`cmd /c "..."`形式で実行し結果を貼り付ける）
- [ ] 一時的な検証用`*.go`ファイルがリポジトリに残っていない
- [ ] **検証は問題が起きうる実際の対象サーバー（TSIGを要求する設定のサーバー）に対して行い、TSIGと無関係な8.8.8.8のような外部サーバーへの実行結果だけで完了報告しないこと**（過去のセッションで実際に問題になったパターンの再発防止）

## Gemini Pro 3.1 への投げ方（プロンプト例）

```
docs/ARCHITECTURE.md の12節（ロードマップ Phase 2a）と、
docs/tasks/phase2a-tsig.md に記載された内容にもとづき、
TSIG（RFC 8945）の単発クエリ署名・検証を実装してください。

厳守事項:
- docs/tasks/phase2a-tsig.md の「スコープに含めないもの」に
  挙げた機能は実装しないでください。必要だと感じてもTODOコメントに
  留めてください。
- TSIGの秘密鍵はテストケースYAMLにハードコードせず、--var経由の
  テンプレート変数として渡してください。
- Phase 1a/1b/1cで作成済みの18件のテストケースが、実装後も
  全てそのままPASSすることを、実装完了時に実際に実行して
  確認してください。
- 完了報告時は、必ずTSIGを実際に要求するよう設定した
  KariDNS/BINDサーバーに対する実行結果を添えてください。
  TSIGと無関係な外部サーバー(8.8.8.8等)への実行結果だけでの
  完了報告はしないでください。
- ビルド確認は cmd /c "go vet ./... && go build ./... && go test ./..."
  の形式で実行し、テスト用の一時的な *.go ファイルが残っていないか
  確認してからコミットしてください。

まず実装方針（TSIG署名・検証のファイル構成、型定義、
BADTIMEを意図的に発生させる方法）を箇条書きで提示し、
私が承認してからコードを生成してください。
```

## レビュー時のチェックポイント（人間側）

- テストケースYAMLや生成された一時ファイルに、本物に見える鍵っぽい文字列が紛れ込んでいないか（コミット前に`git diff`で確認する価値がある）
- `BADTIME`を発生させる方法が、`dns.TsigGenerate`のAPIの正しい使い方になっているか、それとも無理やり時刻を書き換える力技になっているか（後者でも動けば良いが、実装コメントで理由を明記させる）
- RCODE比較まわりで、Phase 1aで発生した名前空間衝突（BADVERS/BADSIG）と同様の問題が、TSIGの他のエラーコード（BADKEY, BADTIME等）でも起きていないか、`dns.RcodeToString`相当のマップを再確認する
- TSIG検証に失敗した場合のエラーメッセージが、`karicomp send`/`karicomp run`双方で分かりやすく表示されるか
