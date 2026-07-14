# Phase 2b 実装タスクブリーフ（生成AIコーダー向け）

`docs/ARCHITECTURE.md` の 12節「ロードマップ / Phase 2b」に対応する実装タスクです。
Phase 2a（TSIG、Phase 2a-fix含む）は完了・初回コミット済みであることを前提とします。

対象RFCは **DNSSEC基礎（RFC 4033-4035, RFC 5155, RFC 9276）** です。方針として、署名の暗号学的検証（実際にRRSIGの署名がDNSKEYで検証できるか）までは踏み込まず、**応答に含まれるDNSSEC関連RRの形式・構造がRFC通りかどうか**に絞ります。

**署名環境の準備が完了したため、このブリーフは実装フェーズとして進めます。**

## 確認済み環境情報

BINDの`dnssec-policy`によるNSEC3署名済みテストゾーン`ldns.local`で、以下を確認済み：

- `dig ldns.local A +dnssec`: `RRSIG`が正しく返る（アルゴリズム13 = ECDSAP256SHA256）
- `dig www.ldns.local A +dnssec`（存在しない名前）: `NXDOMAIN`とともに複数の`NSEC3`レコード（closest encloser proof）と対応する`RRSIG`が返る
- `NSEC3`パラメータ: `1 0 0 -`（ハッシュアルゴリズム1=SHA-1、フラグ0、**イテレーション0**、**ソルトなし**）— RFC 9276の推奨設定通り
- ローカルで`delv +rtrace`によるフルチェーン検証（`local` → `ldns.local`）も構築済みで`fully validated`が確認できているが、**karicompの検証範囲にはこのチェーン検証を含めない**（Non-goals通り、応答フォーマットの妥当性のみを見る）

テストケースの`{{ .zone }}`には`ldns.local`を使う想定で進める。

---

## 前提: なぜ署名検証をしないのか

`docs/ARCHITECTURE.md`の当初方針通り、karicompは「権威サーバーがRFC準拠のフォーマットで応答しているか」を検証するツールであり、リゾルバのような信頼チェーン検証（DNSKEYで実際にRRSIGを検証し、親ゾーンのDSと突き合わせる）はスコープ外です。理由は2つあります。

- 信頼チェーン検証はリゾルバ側の責務であり、権威サーバー自体のコンプライアンステストとしては「正しい形式のRRを返しているか」の方が本質的
- 暗号検証ロジックを実装すると、そのロジック自体にバグが入りうるリスクが増え、テストツールとしての単純さが損なわれる

## タスクゴール

1. DNSKEY/RRSIGの応答形式を検証するテストケース（構造・フィールドの妥当性チェック）を用意する
2. NSEC3の応答形式（NXDOMAIN証明、NSEC3PARAM）を検証するテストケースを用意する
3. RFC 9276のイテレーション数・ソルト長の推奨値チェックを実装する
4. Assertion Engineに、RRの特定フィールド（NSEC3PARAMのIterations等）を検査する新しい判定を追加する

## 1. 対象RFCとテスト観点

| ID(案) | RFC | 観点 | 重大度 |
|---|---|---|---|
| DNSSEC-001 | RFC 4035 §2.2, RFC 4034 §2.1 | DOビット付きクエリに対し、DNSKEY RRSetとそれをカバーするRRSIGが応答に含まれる | MUST |
| DNSSEC-002 | RFC 4034 §2.1.2 | DNSKEY RRのProtocolフィールドが3である | MUST |
| DNSSEC-003 | RFC 4035 §3.1.1 | DOビット付きAクエリに対し、A RRSetをカバーするRRSIGが応答に含まれる | MUST |
| DNSSEC-004 | RFC 4034 §3.1 | RRSIGのType Coveredフィールドが、実際にカバーしているRRSetのTYPEと一致する | MUST |
| DNSSEC-005 | RFC 5155 §7.2.2 | 存在しない名前へのDOビット付きクエリで、NXDOMAINを証明するNSEC3レコードが応答に含まれる | MUST |
| DNSSEC-006 | RFC 5155 §4.1.3 | NSEC3PARAMのハッシュアルゴリズムが1（SHA-1）である | MUST |
| DNSSEC-007 | RFC 9276 §3.1 | NSEC3のイテレーション数が0であることが望ましい | SHOULD |
| DNSSEC-008 | RFC 9276 §3.2 | NSEC3のソルト長が0であることが望ましい | SHOULD |

DNSSEC-007/008はRFC 9276がSHOULDレベルの推奨事項（ゾーン運用者はイテレーション0・ソルト長0にすべき）であるため、severityは`SHOULD`とする。BIND側の`dnssec-policy`設定（案内済みのイテレーション0設定）と一致していれば、これらはPASSするはずで、KariDNS側の実装確認にも使える。

## 2. YAMLスキーマの拡張

既存の`answer_contains`（Phase 1c）で「RRの型・名前が含まれているか」はカバーできるが、NSEC3PARAMの内部フィールド（Iterations, SaltLength, HashAlgorithm）を検査する仕組みが今はないため、新しい`expect`フィールドを追加する。

```yaml
id: DNSSEC-001
rfc: "RFC 4035 §2.2"
title: "DOビット付きクエリでDNSKEYとRRSIGが応答に含まれる"
category: dnssec
severity: MUST
requires: [dnssec]
query:
  builder: normal
  qname: "{{ .zone }}"
  qtype: DNSKEY
  edns:
    enabled: true
    dnssec: true
expect:
  rcode: NOERROR
  answer_contains:
    - type: DNSKEY
      name: "{{ .zone }}"
    - type: RRSIG
      name: "{{ .zone }}"
```

```yaml
id: DNSSEC-007
rfc: "RFC 9276 §3.1"
title: "NSEC3のイテレーション数は0が望ましい"
category: dnssec
severity: SHOULD
requires: [dnssec]
query:
  builder: normal
  qname: "{{ .zone }}"
  qtype: SOA
  edns:
    enabled: true
    dnssec: true
expect:
  rcode: NOERROR
  nsec3_constraints:
    max_iterations: 0
    max_salt_length: 0
```

- `requires: [dnssec]`を新設し、Phase 2a-fixで作った`--capabilities`によるSKIP機構をそのまま流用する（`requirementCheckers`相当の対応表に`"dnssec"`のエントリを1行追加するだけで済む設計になっているはず）
- `nsec3_constraints`は新しい`expect`フィールドで、応答中の`NSEC3PARAM`（または`NSEC3`）RRを探し、`Iterations`/`SaltLength`/`Hash`の各フィールドを検査する

## 3. Assertion Engineの拡張

`internal/assertion`に、`nsec3_constraints`を評価する関数を追加する。

- 応答のAnswer/Authorityセクションから`*dns.NSEC3PARAM`または`*dns.NSEC3`型のRRを探す（`miekg/dns`の型アサーションで、文字列パースではなく構造体のフィールドに直接アクセスする。Phase 1cで`answer_contains`の`rdata`比較を文字列完全一致にした際の教訓と同様、数値フィールドは型安全にアクセスすること）
- `max_iterations`が指定されていれば`rr.Iterations <= max_iterations`を確認
- `max_salt_length`が指定されていれば`len(rr.Salt)/2 <= max_salt_length`（Saltは16進文字列として保持されるため、バイト長換算に注意。`rr.SaltLength`フィールドが`miekg/dns`にあればそちらを使う）を確認
- 該当RRが応答に存在しない場合は、`FailedFields`に「NSEC3PARAM/NSEC3が見つからない」旨を明記してFAILとする

`DNSSEC-004`（RRSIGのType Covered検証）についても同様に、`*dns.RRSIG`型のRRを探し、`TypeCovered`フィールドが期待する型（例: クエリしたQTYPEに対応する型）と一致するかを、文字列比較ではなく型安全な数値比較で行う。

## 4. 用意するテストケース

上記の表（DNSSEC-001〜008、計8件）を最低ラインとする。全て`requires: [dnssec]`を付与し、`--capabilities dnssec`を宣言した場合のみ実行される。

## スコープに含めないもの（Non-goals）

- RRSIGの暗号学的な署名検証（DNSKEYを使った実際の検証）
- 親ゾーンへのDS登録、信頼チェーンの検証
- 通常のNSEC（NSEC3ではない）の応答形式検証。テスト環境がNSEC3で構築される前提のため、NSEC形式は今回のスコープ外とする
- CD/ADビットの詳細な意味論（権威サーバーの非validating応答におけるADビットの扱いは実装差が大きく、RFC上の要求も曖昧なため見送る）
- 鍵ロールオーバー・アルゴリズムロールオーバーのテスト
- TSIG署名付きAXFR（Phase 2aで扱わなかった、AXFR/IXFRメッセージストリームへのTSIG連続署名）。これはPhase 2cで扱う

## 受け入れ基準（実装フェーズ移行後）

- [x] BINDの`dnssec-policy`によるNSEC3署名済みテストゾーン（イテレーション0、ソルト長0）が準備されている（`ldns.local`で確認済み）
- [ ] DNSSEC-001〜008の8件のテストケースが作成され、`requires: [dnssec]`が付与されている
- [ ] `--capabilities`の対応表（Phase 2a-fixで作った`requirementCheckers`相当）に`dnssec`タグが1行追加されているだけで、既存の`run.go`のカテゴリ判定ロジックに変更が入っていない
- [ ] `nsec3_constraints`の評価が、文字列パースではなく`miekg/dns`の型を通した数値比較で行われている
- [ ] Phase 1a〜2a-fixで作成済みの全テストケースが、修正後も後方互換を保っている（`--capabilities`に`dnssec`を含めない場合、DNSSEC系は全てSKIPされる）
- [ ] `go vet ./... && go build ./... && go test ./...`が通る
- [ ] `ldns.local`に対し`--capabilities dnssec`で実行し、DNSSEC-001〜006がPASS、DNSSEC-007/008（SHOULD）もPASSすることを確認する
- [ ] `--capabilities`に`dnssec`を含めずに実行した場合、DNSSEC系が全てSKIPになることを確認する

## Gemini Pro 3.1 への投げ方（プロンプト例）

```
docs/ARCHITECTURE.md の12節（ロードマップ Phase 2b）と、
docs/tasks/phase2b-dnssec.md に記載された内容にもとづき、
DNSSEC基礎（RFC 4033-4035, RFC 5155, RFC 9276）の応答フォーマット
検証を実装してください。署名の暗号学的検証（DNSKEYによる実際の
RRSIG検証）は行いません。

テスト対象ゾーンは ldns.local（BINDのdnssec-policyでNSEC3・
イテレーション0・ソルト長0で署名済み）です。

厳守事項:
- docs/tasks/phase2b-dnssec.md の「スコープに含めないもの」に
  挙げた機能（暗号学的検証、信頼チェーン、通常のNSEC、CD/AD
  ビットの意味論、鍵ロールオーバー、TSIG署名付きAXFR）は
  実装しないでください。必要だと感じてもTODOコメントに
  留めてください。
- requires: [dnssec] は、Phase 2a-fixで実装した --capabilities
  によるSKIP機構（requirementCheckers相当の対応表）にタグを
  1行追加するだけで対応してください。run.go にカテゴリ名を
  ハードコードした分岐を新たに作らないでください。
- nsec3_constraints の評価（イテレーション数・ソルト長）は、
  RRの文字列表現をパースするのではなく、miekg/dns の
  *dns.NSEC3PARAM または *dns.NSEC3 型のフィールド
  （Iterations, Salt等）に型安全にアクセスして判定してください。
- Phase 1a〜2a-fixで作成済みの全テストケースが、実装後も
  後方互換を保つことを確認してください。
- 完了報告時は、(a) --capabilities dnssec で実行し
  DNSSEC-001〜008が想定通りPASSする結果と、(b) --capabilities
  に dnssec を含めない場合にDNSSEC系が全てSKIPになる結果の
  両方を提示してください。

まず実装方針（YAMLスキーマのnsec3_constraints詳細設計、
Assertion Engineでの型アサーションの具体的な実装イメージ、
DNSSEC-004のType Covered検証ロジック）を箇条書きで提示し、
私が承認してからコードを生成してください。
```

## レビュー時のチェックポイント（人間側）

- `nsec3_constraints`の評価が本当に型安全か（`rr.Iterations`のような数値フィールドへの直接アクセスになっているか、文字列パースで代用していないか）
- `--capabilities`の対応表に`dnssec`を1行足すだけで済んでいるか（`run.go`にカテゴリ名のハードコードが増えていないか、Phase 2a-fixで確立した設計原則が保たれているか）
- DNSSEC-005（NXDOMAIN証明のNSEC3）で、実際の応答に含まれる複数のNSEC3レコード（closest encloser proof）のうち、どれか1つでも見つかればPASSとする設計になっているか（3件全てを固定的に要求する設計になっていないか。ゾーンのレコード構成が変わると該当NSEC3の内容も変わりうるため）
- DNSSEC-007/008がSHOULDとして扱われ、FAILしてもMUST集計・終了コードに影響しないことになっているか
- Phase 1a〜2a-fixのテストケースが後方互換を保っているか（`--capabilities`未指定時にDNSSEC系がエラーにならずSKIPされるか）
