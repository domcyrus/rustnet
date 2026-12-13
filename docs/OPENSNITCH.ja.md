[English](OPENSNITCH.md) | [简体中文](OPENSNITCH.zh-CN.md)

# RustNet の観測結果を OpenSnitch で確認する

開発版向けです。RustNet は受動的に観測し、独立した Apache-2.0 の補助ツールが保存済みの記録をローカルで解析します。ユーザーが確認、取り込み、有効化したルールを OpenSnitch が適用します。補助ツールに root 権限や Linux ケーパビリティは不要です。パケット取得、デーモンとの通信、外部接続、テレメトリーは行いません。RustNet のサンドボックスと権限降格は変わりません。通常のインストールには含まれません。将来は個別の Cargo パッケージやリリース添付ファイルとして配布できますが、実験段階では公開を無効にしています。

## 取得と確認

ソースツリーでビルドします。RustNet にだけ[通常のキャプチャ権限](../INSTALL.md)を与え、補助ツールは一般ユーザーで実行してください。

```sh
cargo build --locked --release -p rustnet-monitor -p rustnet-opensnitch
umask 077
target/release/rustnet --headless --headless-details full --no-resolve-dns \
  --duration 60 --output jsonl-delta > capture.jsonl
target/release/rustnet-opensnitch --input capture.jsonl --dry-run
target/release/rustnet-opensnitch --input capture.jsonl --security-findings --json
```

既定では報告だけを行い、`--dry-run` は省略できます。対象は送信元がローカルの TCP と UDP です。DNS クエリや復号した QUIC クライアント Initial から UDP の開始側を識別します。開始側不明の検出結果は報告専用です。各 ID は実行パス、IP、ポート、プロトコルの組み合わせを表します。絞り込みの前に同じ組み合わせの検出結果と制限を集約し、制限が一つでもあれば全体を報告専用とします。観測しただけで通信を信頼しないでください。

- バージョン 1 の単一行 JSON と JSONL スナップショットに対応します。バージョン 2 の差分には完全な基準レコードと連続した番号が必要です。更新前の検出 ID を保持し、削除した接続は条件別に集約します。完全なスナップショットで現行集合を再設定します。パケット損失、取得失敗、世代の欠落を警告します。差分の断絶、件数不一致、未知の形式、1 レコードが 16 MiB 超、同時接続数または条件の組み合わせが 10,000 超の場合は停止します。完全なスナップショットの位置で分割してください。
- 完全な詳細には、既存の検出器による接続別の `security.findings` と、該当する場合は `security.tls`、`security.ssh` が加わります。旧版と基本記録にはこの情報がありません。件数制限のある要約例を PID で結合したり、画面の文字列を解析したりしません。検出なしでも安全とは限りません。
- TLS のサーバー選択値とクライアント提案、不完全な記録を区別します。SSH の選択は双方の KEXINIT から推定します。現代的な従来暗号も耐量子暗号も安全な選択になり得ます。弱いアルゴリズム、古い QUIC 草案、ダウングレードの兆候、TLS 防御機能の不足は両端で確認してください。Terrapin（CVE-2023-48795）の可能性があれば双方の SSH を更新します。平文認証やデータベースには暗号化を必須とし、露出した認証情報を変更します。

## Linux で選択したルールを一時出力する

確認した記録を使い、出所を別途確認します。ID を報告の値に置き換え、複数選択には `--select` を繰り返します。すべての一致通信を止めたい場合に限り `deny` を選び、必要性を確認した場合に限り `allow` を選びます。

```sh
target/release/rustnet-opensnitch --input capture.jsonl \
  --security-findings --select REVIEWED_ID --action deny --output ./review
```

記録上の正確な帰属（`exact-tuple`、`procfs-exact` または `startup-snapshot`）、実行ファイルの絶対パス、ユニキャスト宛先が必要です。`--include-historic` や `--output json` の履歴も同じ条件で出力できます。プロセスは終了済みでも構いません。確認用ホストの PID やファイルは調べません。帰属が曖昧な接続、削除済みや疑わしいパス、検出されたコンテナや Kubernetes の通信は報告専用です。

**記録は認証されていません。** `kubernetes` や `container` が null でもホスト上の実行とは断定できません。既定のビルドには Kubernetes 検出機能がありません。管理者が手動で取り込む前に取得元ホスト、名前空間、実行ファイル、現在の宛先を別途確認し、不明なら取り込まないでください。

すべての運用ルールの場所を避け、信頼できる親の下に新規または空のディレクトリを指定します。親のシンボリックリンクを解決し、親への遡及、出力先自体のシンボリックリンク、既定の `/etc/opensnitchd/rules` 以下と検出できる inode 別名を拒否します。親は自分または root が所有し、グループの書き込みは可能です。全員が書き込める場合は sticky ビットが必要です。独自の配置やアクセス制限があると別名を検出できない場合があります。一式をリネームで公開し、ディレクトリは 0700、ファイルは 0600 に制限します。`manifest.json` で動作、条件、帰属、時刻、根拠、改善案、ファイル名を確認します。ルールは `rules/*.json` だけです。名前には動作、安全な文字に変換した実行ファイル名、ポート、条件のハッシュが入ります。記録、標準出力のログ、出力ファイルは安全に管理し、不要になったら削除してください。元データは機微情報を含む場合があります。アプリのペイロード、認証情報、SNI、画面の詳細は転記しません。

## 判断、取り込み、取り消し

**ルールは将来の安全なセッションを含む全一致通信に適用されます。** OpenSnitch は TLS 暗号スイート、SSH 鍵交換、PQC を強制できません。同じインタープリターを複数ユーザーやスクリプトが利用でき、CDN の IP を無関係なサイトが共有する場合があります。IP は変化し、SNI は暗号化されたり DNS キャッシュと異なったりします。ホスト名やワイルドカードへの変換は行いません。

各ルールは無効、優先指定なしで、大文字小文字を区別して `process.path`、`dest.ip`、`dest.port`、`protocol`（tcp/udp または tcp6/udp6）を AND で完全一致させます。[OpenSnitch 1.8.0](https://github.com/evilsocket/opensnitch/blob/v1.8.0/daemon/rule/loader.go) は有効なルールを名前順に調べます。通常の allow は暫定で、最初に一致した優先ルール、deny または reject で探索が止まります。一致しない通信は UI と既定動作に依存します。許可ルールを足しても既定拒否にはならず、既定拒否の下で個別に拒否しても他の宛先は許可されません。

既存ルールをバックアップし、名前の衝突を確認します。OpenSnitch 1.8.0 のメインメニューの **Import rules** は、選択したディレクトリの全ファイルをルールとして読み込み、接続中の全ノードに取り込みます。対象ノードだけを接続し、全ファイルを確認してから `./review/rules/` を選びます。`manifest.json` はその外に置いてください。手動で配置する場合は [OpenSnitch の手順](https://github.com/evilsocket/opensnitch/wiki/Rules) に従います。

**Rules** で各ルールが無効であることと 4 条件を確認します。起動直後にルールが表示されない場合は、再度取り込む前にデーモンの読み込み完了を待って GUI を再接続します。確認済みのルールを右クリックして **Enable** を選び、対象と対象外の通信を試します。取り消すには取り込んだ名前だけを無効化または削除し、必要ならバックアップを復元します。一時出力を消しても取り込みは取り消されません。

## 検証

Debian 13 arm64 で [v1.8.0](https://github.com/evilsocket/opensnitch/tree/v1.8.0) を検証しました。`cargo test --locked -p rustnet-opensnitch` を実行します。`cargo test --locked -p rustnet-monitor opensnitch_reviews` で両形式の実際の出力を検証します。上流のビルド環境と Go バインディングを用意し、`RUSTNET_OPENSNITCH` を補助ツールの絶対パスに設定します。上流の `daemon` から `go test -count=1 /absolute/path/to/scripts/opensnitch/upstream_test.go` を実行すると、無効状態、IPv4 TCP、IPv6 UDP、非一致例、優先順をメモリー内で検証できます。

隔離した仮想リンクで RustNet が IPv4 と IPv6 の TCP、UDP 通信を取得しました。クライアント終了後に一般ユーザーがルールを出力しました。OpenSnitch GUI は IPv6 TCP（8080）と IPv4、IPv6 UDP（53）のルールを、4 条件を保持したまま無効な状態で取り込みました。GUI で有効化してデーモンを再起動すると、その 3 件だけが遮断されました。実行ファイル、IP、ポート、プロトコルのいずれかを変えると通信できました。IPv4 TCP は別途、手動で有効化したコピーで検証しました。単一ノードで nftables と `proc` プロセス監視を使用しました。他の版と複数ノードへの取り込みは未検証です。
