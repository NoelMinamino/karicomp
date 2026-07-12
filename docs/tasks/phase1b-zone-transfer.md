# Phase 1b 実装タスクブリーフ（生成AIコーダー向け）

`docs/ARCHITECTURE.md` の 12節「ロードマップ / Phase 1b」に対応する実装タスクです。
Phase 1a（`karicomp run`、`testcase`/`assertion`の骨組み、基本メッセージフォーマット+EDNS）は完了・動作確認済みであることを前提とします。

対象RFCは **AXFR（RFC 5936）、IXFR（RFC 1995）、NOTIFY（RFC 1996）** です。

---

## 前提として理解しておくこと

Phase 1aまでの`transport`は「1リクエスト送信→1レスポンス受信」という単発の往復のみを扱っていました。AXFR/IXFRはこれと根本的に異なり、**1本のTCPコネクション上で、複数のDNSメッセージが連続して送られてくる**（RFC 5936 §2.2、RFC 1995 §2）という性質を持ちます。したがって`transport`に新しい受信モードを追加する必要があります。

NOTIFYは逆に単発の往復で扱えます（RFC 1996 §3.7-3.11）。プライマリからセカンダリへの通知という文脈で使われるメッセージですが、テストツールとしては「NOTIFYメッセージを送りつけて、サーバーが仕様通りに応答するか」を確認する形で十分カバーできます（`karicomp`自身がセカンダリとして動作する必要はない）。

## タスクゴール

1. `transport`に、TCP上で複数のDNSメッセージを終了条件まで受信し続ける機能を追加する（AXFR/IXFR用）
2. `builder`にAXFR/IXFR/NOTIFYクエリの構築を追加する
3. `testcase`/`assertion`をゾーン転送のセッション全体（複数メッセージ）に対する検証ができるように拡張する
4. RFC 5936/1995/1996のテストケースを最低6件用意する

## 1. Transport層の拡張

### 1.1 新しい受信モード

`internal/transport`に、既存の単発送受信APIとは別に、ゾーン転送用のAPIを追加する。

```go
// internal/transport/transfer.go (新設ファイル)

// TransferResult は複数DNSメッセージからなるゾーン転送セッションの結果を表します。
type TransferResult struct {
	Status       ResultStatus  // 既存のResultStatusを再利用(Success/Timeout/Error)
	Error        error
	Messages     []*dns.Msg    // 受信した順番通りのメッセージ一覧
	RawMessages  [][]byte      // 各メッセージの生バイト列（デコード不能なものが混ざっていても記録するため）
	MessageCount int
	TotalRTT     time.Duration // 最初の送信から最後のメッセージ受信までの合計時間
}

// Transfer はAXFR/IXFRクエリをTCPで送信し、終了条件を満たすまで
// 複数メッセージを受信し続けます。
//
// 終了条件（RFC 5936 §2.2）: 最初に受信したメッセージの最初のRRがSOAであり、
// 以降受信したメッセージ列の中で、最後に現れるRRが「同じSOA（NAME+RDATA一致）」
// であるメッセージを受信した時点で転送完了とみなす。
//
// タイムアウトは「メッセージ間のアイドルタイムアウト」として扱う
// （1メッセージ受信するたびにタイマーをリセットする。ゾーン全体の
// 転送に固定の総時間制限をかけると、大きなゾーンで誤タイムアウトするため）。
func Transfer(ctx context.Context, target string, timeout time.Duration, query *dns.Msg) (*TransferResult, error)
```

- コネクションは1本のTCPソケットを使い回し、2バイト長プレフィックス付きメッセージを順に読み込む（`miekg/dns`の`dns.Conn`が持つ`ReadMsg`/`WriteMsg`相当の機能を使ってよい。車輪の再発明はしない）。
- 開始SOAのシリアル番号を記録しておき、終了SOAのシリアルと一致するかも記録する（IXFRで「差分なし＝SOA1件のみ」のケースと、「差分あり＝複数SOAが混在するが最初と最後は一致するはずのシリアル」のケースを区別できるようにするため）。
- 異常系（コネクションが完了前に切断される、最初のRRがSOAでない等）は`Status: StatusError`とし、それまでに受信できたメッセージは`Messages`に残しておく（デバッグしやすくするため）。

### 1.2 既存の単発送受信APIは変更しない

Phase 0/1aで作った`Send`系のAPI・CLI(`karicomp send`)の挙動は一切変更しない。

## 2. Builder層の拡張

`internal/builder/normal`に、AXFR/IXFR/NOTIFY用のクエリ構築を追加する。

- AXFR: `qtype=AXFR(252)`、常にTCP（UDPでのAXFRは規定されていないため、`--proto udp`と`axfr`ビルダーの組み合わせはCLI/テストケース側でエラーにする）
- IXFR: `qtype=IXFR(251)`、Authorityセクションに開始シリアル番号を示すSOAレコードを1件含める必要がある（RFC 1995 §3）。テストケースYAMLで開始シリアルを指定できるようにする
- NOTIFY: `opcode=NOTIFY(4)`、通常のクエリと同様の1問い合わせ構造。UDP/TCPどちらでも可（デフォルトUDP）

## 3. テストケース定義フォーマットの拡張

Phase 1aの`ExpectDef`に、ゾーン転送セッション全体を検証するための新フィールドを追加する。単発の`rcode`/`flags`/`edns_present`とは別枠にする。

```yaml
id: XFER-001
rfc: "RFC 5936 §2.2"
title: "AXFR応答は先頭と末尾がSOAで、シリアルが一致する"
category: zone-transfer
severity: MUST
query:
  builder: axfr
  qname: "{{ .zone }}"
transfer_expect:
  starts_with_soa: true
  ends_with_soa: true
  soa_serial_matches: true    # 先頭SOAと末尾SOAのシリアルが一致するか
  min_message_count: 1
notes: "AXFR転送が許可されている送信元から実行することが前提"
```

```yaml
id: XFER-004
rfc: "RFC 1995 §4"
title: "変更がない場合のIXFR応答はSOA単体である"
category: zone-transfer
severity: MUST
query:
  builder: ixfr
  qname: "{{ .zone }}"
  ixfr_serial: "{{ .zoneSerialCurrent }}"   # 現在のシリアルと同じ値を渡す想定
transfer_expect:
  message_count_exact: 1
  record_count_exact: 1   # SOA1件のみ
```

- `transfer_expect`は`assertion`側に新しい評価関数（例: `assertion.EvaluateTransfer`）を作り、既存の`Evaluate`（単発応答用）とは別関数にする。無理に1つの関数に統合しない。
- NOTIFYは単発応答なので、既存の`ExpectDef`（`rcode`/`flags`）をそのまま使い回せる。新しいフィールドは不要。

## 4. `karicomp run` / `karicomp send` への反映

- `karicomp run`: `query.builder`が`axfr`/`ixfr`の場合は`transport.Transfer`を呼び、`transfer_expect`で評価する。`notify`の場合は既存の単発送受信パスをそのまま使う。
- `karicomp send`: デバッグ用に、`--qtype AXFR`または`--qtype IXFR`を指定した場合、複数メッセージを全て16進ダンプ＋デコード結果表示できるようにする（`transport.Transfer`を流用）。これはPhase 0の`send`コマンドの正常な拡張であり、後方互換は壊さない（既存のqtype指定時の挙動は変えない）。

## 5. 用意するテストケース（最低6件）

**AXFR（RFC 5936）**
- 転送応答は先頭と末尾がSOAで、シリアルが一致する（MUST, §2.2）
- 許可されていない送信元からのAXFR要求はREFUSEDになる（MUST, §2.3）※環境依存。テスト実行環境のACL設定に依存するため、`notes`に前提条件を明記し、CIでは「対象サーバーのACL設定次第でPASS/FAILが変わりうる」ことを明示する

**IXFR（RFC 1995）**
- 変更がない場合のIXFR応答はSOA単体である（MUST, §4）
- サーバーが増分転送に対応しない場合、AXFR相当のフルゾーン転送で応答してよい（SHOULD, §4 のfallback規定。`transfer_expect`は`starts_with_soa`/`ends_with_soa`のみ確認し、内容の詳細検証はしない）

**NOTIFY（RFC 1996）**
- NOTIFYメッセージに対し、サーバーは同じQUESTIONセクションを含む応答を返す（MUST, §3.7-3.11）
- NOTIFYへの応答はopcodeがNOTIFYのまま、QRビットが1になっている（MUST, §3.11）

## スコープに含めないもの（Non-goals）

- TSIGによる転送認可・署名検証（Phase 2）
- IXFRの増分差分の内容（追加/削除されたレコードの中身）の詳細検証。今回は「先頭/末尾がSOA」「メッセージ数」「レコード数」といった封筒レベルの検証のみ
- `karicomp`自身がセカンダリとして動作し、プライマリから送られてくるNOTIFYを受信するリスナーモード。今回は「NOTIFYを送りつけて応答を確認する」方向のみ
- `any_of`/`none_of`のORロジック、`answer_contains`（Phase 1aのNon-goalsを継続）
- JSON/HTML/JUnitレポート出力（Phase 1aのNon-goalsを継続）
- ゾーンサイズが極端に大きい場合のメモリ効率（`Messages []*dns.Msg`を全部メモリに保持する設計で今回は良い。ストリーミング処理への最適化は将来の課題）

## 受け入れ基準

- [ ] `karicomp send`・`karicomp run`（Phase 1a分）の既存の使い方・出力・終了コードが変わっていない
- [ ] `internal/transport.Transfer`が新設され、単体テスト可能（ローカルの簡易TCPリスナーで複数メッセージを返すテストダブルを用意し、正しく全メッセージを受信できることを確認）
- [ ] アイドルタイムアウト（メッセージ間で無応答が続いた場合にハングしない）が単体テストで確認できる
- [ ] `testcase`が`transfer_expect`ブロックをパースできる
- [ ] `assertion.EvaluateTransfer`が新設され、`starts_with_soa`/`ends_with_soa`/`soa_serial_matches`/`min_message_count`/`message_count_exact`/`record_count_exact`を評価できる
- [ ] 最低6件のテストケース（AXFR×2、IXFR×2、NOTIFY×2）が実際のKariDNS/BINDに対して実行でき、想定通りの結果が出る
- [ ] `go vet ./... && go build ./... && go test ./...`が通る（Windows環境では`cmd /c "go vet ./... && go build ./... && go test ./..."`で実行し、結果を貼り付けること）

## Gemini Pro 3.1 への投げ方（プロンプト例）

```
docs/ARCHITECTURE.md の12節（ロードマップ Phase 1b）と、
docs/tasks/phase1b-zone-transfer.md に記載された内容にもとづき、
AXFR/IXFR/NOTIFYのテストケース対応を実装してください。

厳守事項:
- docs/tasks/phase1b-zone-transfer.md の「スコープに含めないもの」に
  挙げた機能は実装しないでください。必要だと感じてもTODOコメントに
  留めてください。
- karicomp send / karicomp run (Phase 1a分)の既存の挙動・出力・
  終了コードを変更する場合は、その理由を明示してください。
- internal/transport.Transfer のタイムアウトは「メッセージ間の
  アイドルタイムアウト」であり、転送全体の固定時間制限では
  ないことを実装で正しく区別してください。
- ビルド確認は cmd /c "go vet ./... && go build ./... && go test ./..."
  の形式で実行し、テスト用に作成した一時的な *.go ファイル
  (main関数を含むスクリプト等)が残っていないか、コミット前に
  必ず確認してください（過去のセッションでこれが原因のビルド
  失敗がありました）。

まず実装方針（ファイル構成・型定義・transfer_expectの評価ロジック案）を
箇条書きで提示し、私が承認してからコードを生成してください。
```

## レビュー時のチェックポイント（人間側）

- `Transfer`のタイムアウトが「全体固定時間」になっていないか（大きめのゾーンでテストして確認する価値がある）
- AXFR応答が複数のTCPパケットに分割されて届く場合（1つの`dns.Msg`が複数のTCPセグメントにまたがるケース）でも正しく読み切れているか
- IXFRで「差分なし＝SOA1件」と「差分あり＝複数SOA」を正しく区別できているか（`message_count_exact`だけでなく`record_count_exact`も見ているか）
- NOTIFYのテストケースが、対象サーバーがそのゾーンの権威を持っているかどうかに関わらず一貫した挙動を検証できているか（Phase 1aでハマった「qnameのテンプレート変数化忘れ」と同種の罠がないか）
- 一時的な検証用`*.go`ファイル（`test_*.go`等）がリポジトリに残っていないか（Phase 1aで実際に発生した問題）
