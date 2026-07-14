# karicomp 設計書
### KariDNS Authoritative RFC Implementation Compatibility Checker

- 版: v0.2（ドラフト）
- ツール名: **karicomp**（KariDNS Authoritative RFC Implementation Compatibility Checker）
- コマンド名: `karicomp`
- 対象言語: Go
- 想定用途: (1) 自社運用実装（KariDNS）の継続的CI検証 → (2) 汎用OSSとしての実装間比較・検証ツールへ拡張
- 対象範囲: 基本プロトコル / EDNS / DNSSEC基礎 / ゾーン転送(AXFR/IXFR) / NOTIFY / TCP・UDPトランスポート挙動
- 位置づけ: KariDNS（権威DNSサーバー本体）シリーズのコンパニオンツール

---

## 1. 目的

権威DNSサーバー実装（KariDNS, BIND, NSD, Knot, PowerDNS, CoreDNSなど）を対象に、RFCで規定された挙動に実際に準拠しているかを、正常系・異常系の両方のパケットを用いて機械的に検証する。既存ツール（Zonemasterは委任品質・運用ベストプラクティス寄り、ednscompはEDNSに限定、Ferretは研究用途で継続保守されていない）ではカバーされない、パケットレベルの網羅的コンプライアンステストを埋める。

まずはKariDNS自身の継続的CI検証を主目的として開発を始め、将来的に汎用OSS化することを見据え、特定実装への依存や自社固有ゾーンへの依存を避けた設計とする。

## 2. MVP（Phase 0）: 任意パケット送信＋応答確認

いきなり全体アーキテクチャ（テストケースYAML、重大度分類、Assertion Engineのフルセット）を作り込むのではなく、最初のマイルストーンは以下に絞る。

> **任意の宛先に任意のバイト列（パケット）を送り、応答を受け取って中身をダンプ・簡易チェックできる。**

### 2.1 スコープ

- UDP / TCP それぞれで、任意の宛先ホスト:ポートに対して任意のバイト列を送信できる。
- 入力は16進文字列 or バイナリファイル or **標準入力（パイプ）** 、または `miekg/dns` で組み立てた正常系クエリ（qname/qtype指定）のいずれでも良い。
- 応答を受信し、以下を出力する:
  - 生のバイト列（16進ダンプ）
  - `miekg/dns` でのデコードを試行した結果（デコード不能なら「デコード不能」として記録し、落とさない）
  - RCODE、各種フラグ（AA/TC/RD/RA/AD/CD）、応答時間、応答サイズの簡易サマリ
- 異常時（タイムアウト、コネクションリセットなど）もエラーとして落とさず結果として記録する。特に**無応答（タイムアウト）自体を正常な結果の一種として明示的に区別**できるようにする（RRLのサイレントドロップ検証で必須）。

### 2.2 CLIフラグ設計

最初からCLIコマンドと内部ロジックを分離しておく。後でTest Runner（Phase 1以降）から同じロジックを呼び出すため。

```
# 16進文字列を直接指定
karicomp send --target 203.0.113.1:53 --proto udp --hex "abcd0100000100000000000006..."

# 標準入力（パイプ）からバイト列を読み込む（--hex - または --file - で明示）
xxd -r -p malformed_packet.hex | karicomp send --target 203.0.113.1:53 --proto udp --file -
echo "abcd0100..." | karicomp send --target 203.0.113.1:53 --proto udp --hex -

# 正常系クエリをmiekg/dnsで組み立てて送信（EDNS付与はデフォルトOFF、明示的にON）
karicomp send --target 203.0.113.1:53 --proto udp --qname example.test. --qtype A
karicomp send --target 203.0.113.1:53 --proto udp --qname example.test. --qtype A --edns --udp-size 4096 --dnssec

# タイムアウトを明示指定（RRLのサイレントドロップ検証など、無応答を待つケース）
karicomp send --target 203.0.113.1:53 --proto udp --qname example.test. --qtype A --timeout 1s
```

導入時点で以下のフラグをMVPスコープに含める（レビュー指摘反映）:

| フラグ | 内容 | 備考 |
|---|---|---|
| `--hex <hexstr\|->` | 16進文字列を直接指定、`-` で標準入力から読み込み | シェルの引数長制限を回避。他ツール生成の異常パケットをパイプで連結できる |
| `--file <path\|->` | バイナリファイルを指定、`-` で標準入力から読み込み | `--hex -` と等価だがバイナリを直接扱いたい場合用 |
| `--timeout <duration>` | 応答待ちタイムアウト（デフォルト2秒、`1s`/`500ms`などGoの`time.Duration`書式） | RRLのサイレントドロップ検証のように無応答が正常応答であるケースでハングしないようにする。タイムアウト到達は「エラー」ではなく「無応答」という結果種別として記録する |
| `--edns` | EDNS0を付与するかどうか（デフォルトOFF＝レガシー512バイト制限） | 明示的にON/OFFを選べることでバッファサイズ処理の挙動差を確認できる |
| `--udp-size <bytes>` | EDNS0のUDPペイロードサイズ（`--edns`指定時のみ有効、デフォルト4096） | |
| `--dnssec` | EDNS0のDOビットを立てる（`--edns`指定時のみ有効） | DNSSEC対応バッファ処理のテストに使う |
| `--proto <udp\|tcp>` | トランスポート指定 | デフォルトudp |
| `--target <host:port>` | 送信先 | 必須 |

- `internal/sender` パッケージに送受信ロジックを持たせ、CLI (`cmd/karicomp`) はこれを呼ぶだけの薄い層にする。
- この`sender`パッケージが、後述する Packet Builder / Transport Layer の最初の実装になる。
- 標準入力読み込み・タイムアウト制御・EDNSオプション組み立ては、いずれも後段（Phase 1）のYAMLテストケース定義（`query.edns.udp_size` 等）とパラメータ名を揃えておき、CLIフラグとYAMLフィールドの対応が直感的になるようにする。

### 2.3 このMVPで得られるもの

- KariDNS開発時の手動デバッグにすぐ使える（curlのDNS版のような使い勝手）。
- Transport Layer（UDP/TCP、タイムアウト、TCPフォールバックの有無）を早期に固められる。
- RRLのサイレントドロップのような「無応答こそが正常」なケースをタイムアウト指定込みで確認できる。
- EDNSのON/OFF・UDPサイズ・DOビットを切り替えながら、バッファサイズ処理の挙動差を早期に確認できる。
- 異常系バイト列を試しながら、`wire`パッケージ（6.2節）に切り出すべき操作が具体的に見えてくる。
- ここまでできた時点で、YAMLテストケース化（5節）・Assertion Engine（8節）に進む。

## 3. 全体アーキテクチャ（Phase 1以降の完成形）

```
+-------------------+     +------------------+     +-------------------+
|  Test Case Store   | --> |   Test Runner     | --> |   Result Reporter  |
|  (YAML/JSON定義)   |     |  (実行エンジン)    |     | (JSON/HTML/JUnit)  |
+-------------------+     +------------------+     +-------------------+
                                   |
                     +-------------+-------------+
                     |                           |
             +---------------+           +----------------+
             | Packet Builder |           | Transport Layer |
             | (正常系/異常系) |           | (UDP/TCP/EDNS)  |
             +---------------+           +----------------+
                     |                           |
                     +-------------+-------------+
                                   |
                          +------------------+
                          | Assertion Engine  |
                          | (期待値との照合)   |
                          +------------------+
```

主要コンポーネント:

1. **Test Case Store**: テストケースをコードから分離し、宣言的（YAML/JSON）に定義。RFCセクション番号・テストID・期待結果をひもづけて管理する。
2. **Packet Builder**: 正常系パケットは `miekg/dns` で組み立て、異常系（意図的に不正な）パケットは自前のワイヤーフォーマット・ビルダーでバイト列を直接構築する。
3. **Transport Layer**: UDP/TCP送受信、EDNSバッファサイズ制御、TCPフォールバック、コネクション再利用、タイムアウト/リトライを制御する。
4. **Assertion Engine**: RCODE、フラグ、セクション内容、TTL、順序、パケットサイズなどを期待値と照合するルールベースの検証器。
5. **Result Reporter**: JSON（機械可読）、HTML（人間可読）、JUnit XML（CI連携）で出力。

## 4. 対象RFCとテストカテゴリ

| カテゴリ | 主なRFC | 概要 |
|---|---|---|
| 基本メッセージフォーマット | RFC 1035, RFC 1123 | ヘッダフラグ、QDCOUNT等、圧縮ポインタ、ラベル長制限、ホスト名文字種 |
| TTL/権威応答の意味論 | RFC 2181 | TTLの扱い、AA/RA/RDフラグの意味、RRSetの一貫性 |
| EDNS(0) | RFC 6891, RFC 7873 (Cookie) | OPT疑似RR、UDPペイロードサイズ、未知オプションの無視、バージョン不一致時のBADVERS |
| TCP/UDPトランスポート | RFC 1035 §4.2, RFC 7766 | UDPでのTC設定によるTCPフォールバック、TCPでの複数クエリ処理、キープアライブ |
| ワイルドカード・空非終端 | RFC 1034 §4.3.3, RFC 4592 | ワイルドカード一致規則、Empty Non-Terminalの扱い |
| CNAME/DNAME | RFC 1034, RFC 6672 | CNAMEチェーン、DNAME書き換え |
| ネガティブキャッシュ・NXDOMAIN | RFC 2308, RFC 8020 | SOAのAuthority格納、NXDOMAINでの意図しない再帰的照会禁止 |
| ANYクエリ | RFC 8482 | ANYへのHINFO/最小応答での代替 |
| DNSSEC基礎 | RFC 4033-4035, RFC 5155, RFC 9276 | DNSKEY/RRSIG/NSEC/NSEC3応答、NSEC3イテレーション制限 |
| ゾーン転送 | RFC 5936 (AXFR), RFC 1995 (IXFR) | TCP必須、TSIG併用時の挙動、シリアル比較、複数メッセージ分割 |
| NOTIFY | RFC 1996 | NOTIFYへの応答、ソースIP検証、再送制御 |
| TSIG | RFC 8945 | 署名検証、時刻ずれ許容、BADSIG/BADTIMEの扱い |
| 不正/境界値パケット全般 | 各RFC横断 | 極端に短いパケット、不正圧縮ポインタループ、ラベル長オーバー、QDCOUNT不一致など |

自社用途としては「基本メッセージフォーマット」「EDNS」「TCP/UDP」「ゾーン転送/NOTIFY」をPhase 1の必須スコープとし、DNSSEC・TSIGはPhase 2に位置づけることを推奨する（12節ロードマップ参照）。Phase 0（MVP）はテストカテゴリを問わず、任意バイト列を送って応答を確認できる土台のみを対象とする。

## 5. テストケース定義フォーマット（案）

```yaml
id: EDNS-001
rfc: "RFC 6891 §6.2.1"
title: "未知のEDNSオプションは無視されるべき"
category: edns
target:
  transport: udp
query:
  builder: normal          # normal | raw
  qname: "example.test."
  qtype: A
  edns:
    udp_size: 4096
    options:
      - code: 65001        # 未割当のプライベートオプション
        data: "DEADBEEF"
expect:
  rcode: NOERROR
  flags:
    aa: true
  edns_present: true
  # 未知オプションを含む応答であっても正しくRRを返すことを確認
  answer_contains:
    - { type: A, name: "example.test." }
severity: MUST     # MUST | SHOULD | MAY（RFCのキーワードに対応）
notes: "オプション自体をエコーする必要はないが、クエリ自体は正常応答すべき"
```

異常系（raw builder）の例:

```yaml
id: MSG-014
rfc: "RFC 1035 §4.1.4"
title: "圧縮ポインタの自己参照ループ"
category: message-format
query:
  builder: raw
  hex_template: "compression_loop.tmpl"   # バイト列テンプレート、プレースホルダ置換
expect:
  # サーバーが無限ループ/クラッシュせず、FORMERRかタイムアウトせず応答すること
  rcode: FORMERR
  no_crash: true
  response_time_max_ms: 2000
severity: MUST
```

ポイント:

- `severity` は RFC の MUST/SHOULD/MAY に対応させ、レポートで重大度別に集計できるようにする。
- `builder: raw` のケースは生成ロジックをテンプレート化し、bytes操作をテストケースYAMLから分離する（テンプレートはGoコードまたは別ファイルで管理）。
- 各implementationの既知の解釈差異（RFCが曖昧な箇所）は `interpretation: strict | lenient` のようなタグを持たせ、実装ごとの許容ポリシーを切り替えられるようにする。

## 6. Packet Builder 設計

### 5.1 正常系（miekg/dns ベース）

- `github.com/miekg/dns` の `dns.Msg` / `dns.Client` を利用し、RFC準拠の標準的なクエリを構築する。
- EDNSオプション、TSIG署名、AXFR/IXFRトランザクションもこのライブラリでカバーできる範囲は極力活用し、車輪の再発明を避ける。

### 5.2 異常系（raw byte builder）

- `miekg/dns` は内部でパケットの妥当性を検証してしまうため、意図的に不正な値（負のラベル長、ポインタループ、宣言サイズと実サイズの不一致など）を作るには生バイト列操作が必要。
- 独自の `wire` パッケージを実装し、以下のプリミティブを提供する:
  - `wire.Header{}` : ID, フラグビット単位のセット（不正な組み合わせも許容）
  - `wire.Label` : ラベル長を任意値に上書き可能（RFC違反も明示的に許容）
  - `wire.Pointer` : 圧縮ポインタのオフセットを任意指定（ループ生成用）
  - `wire.RawBytes` : 完全に自由なバイト列注入（Fuzzingシード用）
- 破損パケットのテンプレートは `testdata/wire-templates/` 以下にバイナリまたは16進文字列として保存し、パラメータ化して再利用する。
- go-fuzz / `go test -fuzz` との連携を見据え、Builder は決定的なシードから再現可能な形で壊れたパケットを生成できるようにする（将来的にFuzzingベースのテストケース自動発見にも拡張可能）。

## 7. Transport Layer 設計

- UDP: ソケットごとに送信元ポートをランダム化（0x20エンコーディング対応も見据える）。TCフラグが立った応答を受けたら自動でTCPへフォールバックするテストと、あえてフォールバックしないテスト（TC無視時の挙動確認）の両方を用意する。
- TCP: 複数クエリのパイプライン処理、RFC 7766のキープアライブ、EDNS TCP Keepaliveオプション、AXFR/IXFRの複数メッセージ分割受信を実装。
- タイムアウト・リトライ回数はテストケースごとに上書き可能なグローバル設定を持つ。
- 生パケットを送る場合でも、送信自体は正規のソケットAPIを使い、パケットの「中身」だけを壊す（ネットワーク層より下は正常にする）方針とする。

## 8. Assertion Engine 設計

- ルールは宣言的YAMLの `expect` セクションから生成し、以下の軸で検証する:
  - RCODE / フラグ（AA, TC, RD, RA, AD, CD）
  - セクション内のRRの有無・順序・TTL・RDATA
  - パケットサイズ（512バイト制限、EDNSサイズ制限）
  - タイムアウト有無・応答時間
  - クラッシュ検出（複数回同一クエリを送り、疎通が失われないことを確認する「サーバー生存確認」オプション）
- 期待値に幅を持たせるため、`any_of` / `none_of` のようなORロジックもサポートする（RFCが複数の妥当な応答を許容している場合に対応）。

## 9. レポーティング

- 機械可読な JSON（他ツールとの連携、差分比較用）
- 人間可読な HTML（RFCセクションごとのMUST/SHOULD/MAY集計、実装間比較表）
- JUnit XML（既存CIパイプラインへの統合）
- 将来的な複数実装比較（BIND vs NSD vs 自社実装など）を見据え、レポートは「実装名」をディメンションとして持たせる。

## 10. ディレクトリ構成案

```
karicomp/
├── cmd/
│   └── karicomp/             # CLIエントリポイント（send, run などのサブコマンド）
├── internal/
│   ├── sender/               # ★MVP: 任意パケット送受信ロジック（Phase 0の中核）
│   ├── testcase/             # YAML/JSONのロード・検証（Phase 1以降）
│   ├── builder/
│   │   ├── normal/           # miekg/dnsベースのビルダー
│   │   └── raw/               # 生バイト列ビルダー(wireパッケージ)
│   ├── transport/            # UDP/TCP実装（senderから昇格・共通化）
│   ├── assertion/            # 検証エンジン（Phase 1以降）
│   └── report/               # JSON/HTML/JUnit出力（Phase 1以降）
├── testdata/
│   ├── cases/                 # YAMLテストケース本体（カテゴリ別ディレクトリ）
│   └── wire-templates/        # 異常系パケットテンプレート
├── docs/
│   └── rfc-coverage.md         # RFCセクションとテストIDの対応表
└── go.mod
```

`internal/sender` はMVP段階での実装であり、Phase 1で `builder` / `transport` に責務を分割・昇格させていく想定（最初から過剰に抽象化しない）。

## 11. 実装言語の検討

**Go を推奨する。** 理由:

- `github.com/miekg/dns` という、DNSメッセージの構築・パース・トランスポート（TCP/UDP/DoT/DoH含む）・TSIG・AXFR/IXFRまでカバーする成熟したライブラリが存在し、正常系の実装コストを大幅に削減できる。
- 単一バイナリにクロスコンパイルできるため、CI環境や配布（OSS化時）が容易。
- goroutineによる並行クエリ送信・タイムアウト制御が言語標準機能で書きやすく、大量テストケースの並列実行に向く。
- `go test -fuzz` が標準搭載されており、異常系パケット生成をFuzzingに拡張する際の親和性が高い。

**比較検討した代替案:**

| 言語 | メリット | デメリット |
|---|---|---|
| Python (dnspython, scapy) | プロトタイピングが速い、scapyで任意バイト列操作が容易 | 大量並行実行時の速度・型安全性に劣る。配布時にランタイム依存が残る |
| Rust (hickory-dns/trust-dns) | 高速、メモリ安全性が高く、生バイト列操作も型で守れる | ライブラリのAXFR/TSIG対応がGoのmiekg/dnsほど枯れていない。学習コストがチームによっては高い |
| C (ldns, knotベースのツール群と親和) | 既存DNS実装(BIND/NSD/Knot)と同じエコシステム、業界の慣習に合う | 安全性の担保が難しく、異常系パケットを扱うツール自体が脆弱性を持ちやすい。OSS化後のコントリビューションハードルが高い |

結論として、正常系はライブラリで高速に開発しつつ異常系は自前のバイト列操作が必要という要件（今回選択した方針）とGoの相性は良く、既存資産（miekg/dns）の充実度も踏まえてGoが妥当な選択だと考える。

## 12. ロードマップ

- **Phase 0（MVP）**: `karicomp send` による任意宛先・任意バイト列の送信と応答ダンプ・簡易サマリ表示を実装する（2節参照）。CLIとロジック（`internal/sender`）を最初から分離しておく。
- **Phase 1（自社用途・基礎固め）**: `internal/sender` を `builder`（normal/raw）と `transport` に分割・昇格させつつ、基本メッセージフォーマット、EDNS、TCP/UDPトランスポート、ゾーン転送/NOTIFYのYAMLテストケースを整備し、KariDNSをCIで継続検証できる状態にする。
  - **Phase 1a（完了）**: リファクタ（builder/transport分割）とYAMLテストケース定義＋Assertion Engineの骨組みを同時並行で進める。対象RFCカテゴリは基本メッセージフォーマット（RFC 1035）とEDNS（RFC 6891）に絞り、重大度はMUST/SHOULDまで区別してレポートに出す（`docs/tasks/phase1a-testcase-engine.md` 参照）。ゾーン転送/NOTIFY、any_of/none_ofのORロジック、DNSSEC/TSIGはPhase 1b以降に回す。
  - **Phase 1b（完了）**: ゾーン転送（AXFR/IXFR, RFC 5936/1995）とNOTIFY（RFC 1996）のテストケース対応。TCP上での複数DNSメッセージのストリーム受信という、Phase 1aにはなかった新しい能力を追加（`docs/tasks/phase1b-zone-transfer.md` 参照）。TSIGによる転送認可、IXFRの差分内容の詳細検証、NOTIFYのリスナーモード（karicomp自身がセカンダリとしてNOTIFYを受信する側になること）はPhase 1c以降に回す。
  - **Phase 1c（完了）**: `any_of`/`none_of`のORロジック、`answer_contains`によるexpect表現の拡張、`hex_template`ファイル分離を実装（`docs/tasks/phase1c-expect-extensions.md` 参照）。JSON/HTML/JUnitレポート出力は**当面見送る**方針とした。現状の標準出力（MUST/SHOULD別集計・失敗理由の明示・終了コード連動）はシェルのリダイレクト（`> result.txt`）で十分機械可読性を満たしており、構造化データとして加工する必要が出るのはPhase 3の複数実装比較表を作る段階だと判断したため。
  - **Phase 1（全体として完了）**: 基本メッセージフォーマット・EDNS・ゾーン転送(AXFR/IXFR)・NOTIFY、計18件のテストケースがKariDNS想定のBIND権威サーバーに対してMUST/SHOULD含め想定通りに動作することを確認済み。初回コミット済み。README整備・RFCカバレッジ表の作成はPhase 3（公開準備）のタイミングにまとめて行う方針とした（Phase 1の間は変更が多く、都度更新するコストが高いため）。
- **Phase 2（現行マイルストーン・範囲拡張）**: DNSSEC基礎（署名検証まではせず、応答フォーマットの妥当性中心）、TSIGを追加。
  - **Phase 2a（TSIG機能実装完了、アーキテクチャ修正が現行マイルストーン）**: TSIG（RFC 8945）を先に対応する。単発クエリへの署名・応答検証、BADSIG/BADKEY/BADTIMEのエラーケースに絞る（`docs/tasks/phase2a-tsig.md` 参照）。AXFR/IXFRのメッセージストリームに対するTSIG連続署名（RFC 8945 §5.3.1）はPhase 2bで扱う。
    - **Phase 2a-fix（完了）**: TSIG実装の検証過程で、(1) Builder層の状態汚染（実際には`run.go`でのTSIGフィールド未マッピングとQType文字列フォールバックが原因と判明）と、(2) テスト実行環境の前提条件（TSIG必須/任意）を表現・判定する仕組みの欠如、という2つのバグを修正した。実パケットのhexdump比較（独自ツール`dag`による検証）で確定した。YAMLの`requires`フィールドと、オペレーターが対象環境の性質を明示的に宣言する`--capabilities`フラグによるSKIP機構で対応（`docs/tasks/phase2a-fix-state-and-skip.md`参照）。
    - **Phase 2a（全体として完了）**: TSIG（RFC 8945）の単発クエリ署名・検証、SKIP機構を含め完了。検証過程で、BINDの`allow-transfer`がIPベース/キーベースのOR条件で働くこと（IP許可があるとTSIGの正誤に関わらず転送が成功する）が判明した。Phase 2bで真にTSIG認可のみをテストする場合は、`allow-transfer`をキーのみの条件にした環境が必要になる点に注意。
  - **Phase 2b（完了）**: DNSSEC基礎。DNSKEY/RRSIGの応答形式の妥当性、NSEC3の応答形式（RFC 4035, 5155）、NSEC3イテレーション制限（RFC 9276）まで実装完了。`ldns.local`（BIND `dnssec-policy`、イテレーション0・ソルト長0）で8件全PASS。実装過程で`run.go`のQTypeハードコード分岐（Phase 1a以来の技術的負債）を`dns.StringToType`による動的解決に置き換え。TSIG署名付きAXFR（連続署名）はPhase 2c以降に回す。
    - **Phase 2b-fix（現行マイルストーン）**: 実運用で見えた2つの改善。(1) `requires`を満たさないテストケースが、テンプレート展開時の`missingkey=error`でロードエラーになってしまう（本来はSKIPだけで済むはず）問題を、`requires`判定をテンプレート展開より前に行う2段階ロード方式で解消する。(2) 送受信した生パケットをHexダンプ表示する`--show-request`/`--show-response`オプションを`karicomp run`にも追加する。詳細は`docs/tasks/phase2b-fix-tooling.md`参照。
  - **Phase 2b（次のマイルストーン）**: DNSSEC基礎。署名検証はしない前提で、DNSKEY/RRSIGの応答形式の妥当性に加え、NSEC/NSEC3の応答形式（RFC 4035, 5155）、NSEC3イテレーション制限などの還元ポリシー関連（RFC 9276）まで最初から範囲に含める。TSIGでのAXFR認可との組み合わせ（TSIG署名付きAXFR）もここで扱う。
- **Phase 3（汎用OSS化準備）**: 自社固有のゾーン名・鍵情報への依存を排除し、テスト対象サーバーを設定ファイルで差し替え可能にする。複数実装（BIND/NSD/Knot/PowerDNS/CoreDNS）に対する回帰テストをサンプルとして用意し、README・RFCカバレッジ表を整備した上で公開する。
- **Phase 4（コミュニティ運用）**: RFC更新（例: 新しいEDNSオプションのRFC化）への追従、テストケースの外部コントリビューション受け入れ体制の整備。

## 13. 参考にした既存ツール（設計時の参照先）

- Zonemaster（.SE / AFNIC）: テストケース定義の粒度・重大度分類の考え方は参考になる。
- ISC ednscomp: EDNSオプション周りのテスト観点の参考。
- Ferret / SCALEアプローチ（UCLA, Microsoft Research, USENIX NSDI'22）: ゾーンファイルとクエリを組み合わせて実装差分を検出する発想は、将来のFuzzing拡張フェーズで参考にする価値がある。
