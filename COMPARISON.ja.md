<p align="center"><a href="COMPARISON.md">English</a> | <a href="COMPARISON.zh-CN.md">简体中文</a> | <strong>日本語</strong></p>

# 他ツールとの比較

> **最終確認日:** 2026-12-10。ネットワーク監視ツールは継続的に変化します。以下の内容は、この時点で公開されていた一次情報に基づいています。変更や誤りがある場合は、出典リンクを添えて Issue または Pull Request を作成してください。

ネットワーク監視ツールは、軽量な帯域幅の確認からアクティブな診断、詳細なパケットフォレンジックまで、それぞれ異なる用途向けに設計されています。このページでは、RustNet が意図的に実装していない機能も含め、ライセンス、ガバナンス、プライバシー、技術的機能の各観点から RustNet と代表的なオープンソースツールを比較します。

## ライセンス、ガバナンス、データ処理

| 項目 | RustNet | NetWatch | Wireshark / TShark | bandwhich | NetHogs | iftop |
| --- | --- | --- | --- | --- | --- | --- |
| **ライセンス** | Apache 2.0（明示的な特許許諾あり） | MIT（TUI および `netwatch-sdk`。明示的な特許許諾なし） | GPL-2.0-or-later | MIT | GPL-2.0-or-later | GPL-2.0-or-later |
| **プロジェクト運営** | 独立したオープンソースプロジェクト | NetWatch Labs によるオープンソース TUI および SDK | Wireshark Foundation（非営利団体） | 独立したオープンソースプロジェクト | 独立したオープンソースプロジェクト | 独立したオープンソースプロジェクト |
| **商用版・クラウドエコシステム** | なし | 別途ホスト型の NetWatch Cloud SaaS を提供（クローズドソースのバックエンド） | トレーニングやサポート等のサードパーティエコシステムあり。本体はオープンソース | なし | なし | なし |
| **アカウントとクラウド依存** | なし | ローカルでの TUI 利用には不要（アカウントは NetWatch Cloud 向け。任意の `--remote` ストリーミングあり） | なし | なし | なし | なし |
| **テレメトリとローカルデータ処理** | ローカル処理、テレメトリなし。逆引き DNS はデフォルトで有効（`--no-resolve-dns` で無効化可能）。ローカル GeoIP データベースを使用 | デフォルトでローカル処理、クラウドへの自動送信なし。任意の `--remote`、`geoip update`、アクティブプローブ、デフォルト無効の AI Insights を搭載 | ローカル処理、テレメトリなし。名前解決は無効化可能 | ローカル処理、テレメトリなし。逆引き DNS は任意（`--no-resolve` で無効化可能） | ローカル処理、テレメトリなし | ローカル処理、テレメトリなし。逆引き DNS は任意（`-n` で無効化可能） |

## 技術的機能と対応プラットフォーム

| 項目 | RustNet | NetWatch | Wireshark / TShark | bandwhich | NetHogs | iftop |
| --- | --- | --- | --- | --- | --- | --- |
| **監視方式** | パッシブな読み取り専用キャプチャ（アクティブプローブなし。キャプチャ権限が必要） | パケットキャプチャとソケット検査に加え、アクティブプローブ（レイテンシ、traceroute、ターゲットプローブ）を実行。基本的なインターフェース・ソケット表示は非特権で動作 | パッシブキャプチャおよびオフラインのパケット解析 | パッシブなパケットキャプチャ（パケットサイズ集計） | パッシブなパケットキャプチャ | パッシブなパケットキャプチャ |
| **プロセス帰属** | Linux（eBPF + procfs）、macOS（PKTAP + `lsof`）、Windows（ETW + IP Helper）、FreeBSD（`sockstat`） | Linux（procfs + `netwatch-sdk` 経由の eBPF ヒント）、macOS（`lsof` / PKTAP）、Windows（IP Helper）、FreeBSD（`sockstat`） | 最近のリリースで対応（`dumpcap --process-info`）：Linux（`NETLINK_SOCK_DIAG` + `/proc/<pid>/fd`、他ユーザーのプロセス取得には `CAP_SYS_PTRACE` または root が必要で、すでに閉じたソケットは帰属不可）、macOS（`libproc`、および `pktap` デコード）、Windows（IP Helper + Toolhelp）。FreeBSD バックエンドは未実装 | Linux（`/proc`）、macOS（`lsof`）、Windows（WinAPI） | Linux（`/proc`）。macOS および FreeBSD は接続のみ表示 | なし（ホストとポートの組ごとに集計） |
| **コンテナおよび Kubernetes 帰属** | Linux コンテナ帰属を標準搭載（cgroup による Docker、Podman、LXC 識別）および任意の `kubernetes` 機能（ローカル cgroup と kubelet ログ、`kubectl-rustnet` 対応） | 現バージョンでは組み込みの Kubernetes や cgroup Pod 帰属の記載なし（`--net=host --pid=host` でコンテナ実行は可能） | ネイティブのホスト Pod/コンテナ帰属なし（デバッグコンテナで `tshark`/`dumpcap` が広く利用される） | 組み込みのコンテナ・Kubernetes 帰属なし | 組み込みのコンテナ・Kubernetes 帰属なし | 組み込みのコンテナ・Kubernetes 帰属なし |
| **プロトコル解析（メタデータ / DPI）** | 約 20 の主要プロトコル向けパッシブ DPI を内蔵（HTTP、TLS/SNI、DNS、SSH、QUIC、データベース、VPN ハンドシェイク、LAN プロトコルなど） | パケットデコードを内蔵（HTTP、TLS/SNI、DNS、QUIC、JA4）に加え、ベースライン診断およびエグレスポリシー検査を搭載 | 数千のプロトコルディセクタ | なし | なし | なし |
| **ペイロード検査と TLS 復号** | なし（メタデータのみの DPI。ペイロード全体や TLS 復号には Wireshark または NetWatch を使用） | あり（ライブパケット検査および `SSLKEYLOGFILE` による任意の TLS 1.2/1.3 復号） | あり（ペイロード全体の検査、ストリーム再構築、TLS/プロトコル復号） | なし | なし | なし |
| **サンドボックスと権限削減** | 初期化後のケーパビリティ削除および root UID 降格（Linux、macOS、FreeBSD）、Linux Landlock、macOS Seatbelt、Windows トークン特権削除および Job Object 制限（Windows はファイルシステム・ネットワークのサンドボックスなし。FreeBSD は UID 降格のみで Capsicum 未対応） | Linux でのケーパビリティ削除、Landlock ワーカーポリシー、対応 Linux アーキテクチャでのスレッド単位 `socket(2)` 制限。macOS、Windows、FreeBSD のサンドボックスは未実装 | `dumpcap` による権限分離（キャプチャ処理と非特権ディセクタを分離） | Linux ファイルケーパビリティ（`setcap`）対応。組み込みの初期化後サンドボックスなし | Linux ファイルケーパビリティ（`setcap`）対応。組み込みの初期化後サンドボックスなし | 組み込みの初期化後サンドボックスなし |
| **ヘッドレス動作とメトリクス** | `--headless` によりバージョン付き JSONL（増分更新やパッシブ診断結果を含む）または単一の JSON スナップショットを出力。Prometheus 連携は外部エクスポーターを使用 | `diagnose run --format json`、内蔵 Prometheus エクスポーター（`daemon --metrics`）、任意の `--remote` ストリーミング | `tshark` および `dumpcap`（JSON、EK、PDML、テキスト出力） | 生テキスト出力モード（`--raw`） | トレースモード（`-t`） | テキストモード（`-t`） |
| **キャプチャ出力** | PCAP（`.connections.jsonl` サイドカー付き）およびリアルタイム注釈付き PCAPNG | PCAP および PCAPNG（実験的な JSON パケットコメント付き） | PCAPNG および PCAP にネイティブ対応 | 非対応 | 非対応 | 非対応 |
| **対応 OS** | Linux、macOS、Windows、FreeBSD | Linux、macOS、Windows、FreeBSD | Linux、macOS、Windows、BSD およびその他の Unix 系 OS | Linux、macOS、Windows（Android はベストエフォート） | Linux（完全なプロセス帰属）、macOS・FreeBSD（接続のみ） | Linux、macOS、BSD およびその他の Unix 系 OS |

## 各ツールについての補足

### RustNet

RustNet は Apache 2.0 の独立したオープンソースプロジェクトであり、商用版、有料機能プラン、クラウドサービスはありません。パッシブかつローカルファーストなリアルタイム接続監視に特化しており、プロセス・コンテナ・Kubernetes 帰属、メタデータのみの DPI、ヘッドレス JSON スナップショット、Wireshark 互換の PCAP/PCAPNG 出力、および複数プラットフォームでの初期化後サンドボックスを備えています。アクティブプローブ、TLS 復号、ペイロード全体の保持は意図的に行いません。サンドボックスの適用範囲やネットワーク通信の詳細は [SECURITY.md](SECURITY.md)、プラットフォームごとのバックエンド構成は [ARCHITECTURE.md](ARCHITECTURE.md) を参照してください。

### NetWatch

NetWatch（`netwatch-tui`）は Rust 製のターミナル向けネットワーク診断ツールで、パケットキャプチャやソケット検査に加え、ホップ単位のレイテンシ測定、traceroute、エグレスポリシー検査、診断ルールといったアクティブ診断機能、内蔵 Prometheus メトリクスデーモン、非特権でのインターフェース・ソケット表示、および `SSLKEYLOGFILE` による任意の TLS 復号を備えています。

ライセンスとエコシステムは次の 3 つの要素に分かれています。

- **`netwatch`（TUI）:** MIT ライセンスで提供され、アカウントやサブスクリプション、クラウドへの自動アップロードなしでローカル動作します。
- **`netwatch-sdk`:** ワイヤフォーマット型、コレクター、eBPF イベント収集を提供する MIT ライセンスの共有 Rust crate です。`netwatch` の `Cargo.toml` では、デフォルトの `ebpf` 機能が `netwatch-sdk` に依存しています。
- **NetWatch Cloud:** NetWatch Labs が提供する別途ホスト型の SaaS で、`netwatch-agent` と `netwatch-sdk` を用いた複数ホストのフリート監視を対象としています。`netwatch-sdk` の README によると、`netwatch-cloud` の SaaS バックエンドはクローズドソースです。

### Wireshark と TShark

Wireshark とそのコマンドライン版である TShark は、数千のプロトコルディセクタとペイロード全体の解析に対応するパケットフォレンジックの標準ツールです。最近のリリースでは、`dumpcap`、`tshark`、GUI に OS のソケットテーブル参照を用いたネイティブのプロセス帰属（`--process-info`）も追加されています（Linux は `NETLINK_SOCK_DIAG` と `/proc/<pid>/fd`、macOS は `libproc`、Windows は IP Helper）。Linux 側の実装は eBPF ではなくソケットテーブルと `/proc` のポーリングに基づくため、短命なソケットやすでに閉じたソケットを取りこぼす場合があり、他ユーザーのプロセス帰属には `CAP_SYS_PTRACE` または root 権限が必要です。RustNet は、Linux eBPF、macOS PKTAP、Windows ETW、FreeBSD `sockstat` を用いたリアルタイムのターミナル接続監視で Wireshark を補完し、`--pcapng-export` や `--pcap-export` により詳細な解析用のキャプチャを出力できます。

### bandwhich、NetHogs、iftop

- **bandwhich** は、MIT ライセンスの軽量な Rust 製 TUI ツールで、DPI やキャプチャ出力を行わず、プロセス・接続・リモートアドレスごとの帯域幅を集計します。リポジトリの README には、現在受動的なメンテナンス状態であることが記載されています。
- **NetHogs** は、Linux 上で `/proc` と `libpcap` を使ってプロセスごとの帯域幅をリアルタイムに表示する実績ある GPL-2.0 ツールです。
- **iftop** は、プロセス帰属や DPI を行わず、ホストとポートの組ごとにインターフェース帯域幅を表示する定番の GPL-2.0 コンソールツールです。

## 一次情報

2026-12-10 時点の確認先:

- **RustNet:** [リポジトリ](https://github.com/domcyrus/rustnet)、[Cargo.toml](Cargo.toml)、[SECURITY.md](SECURITY.md)、[ARCHITECTURE.md](ARCHITECTURE.md)、[KUBERNETES.ja.md](KUBERNETES.ja.md)
- **NetWatch:** [netwatch リポジトリ](https://github.com/matthart1983/netwatch)、[netwatch Cargo.toml](https://github.com/matthart1983/netwatch/blob/main/Cargo.toml)、[netwatch CAPABILITIES.md](https://github.com/matthart1983/netwatch/blob/main/docs/CAPABILITIES.md)、[netwatch-sdk リポジトリ](https://github.com/matthart1983/netwatch-sdk)、[NetWatch Cloud](https://www.netwatchlabs.com/cloud)
- **Wireshark / TShark:** [Wireshark 公式サイト](https://www.wireshark.org/)、[Wireshark リポジトリ](https://github.com/wireshark/wireshark)、[Wireshark COPYING](https://github.com/wireshark/wireshark/blob/master/COPYING)、[process_lookup-linux.c](https://github.com/wireshark/wireshark/blob/master/wsutil/process_lookup-linux.c)
- **bandwhich:** [bandwhich リポジトリ](https://github.com/imsnif/bandwhich)、[bandwhich Cargo.toml](https://github.com/imsnif/bandwhich/blob/main/Cargo.toml)
- **NetHogs:** [NetHogs リポジトリ](https://github.com/raboof/nethogs)、[NetHogs COPYING](https://github.com/raboof/nethogs/blob/main/COPYING)
- **iftop:** [iftop ホームページ](https://www.ex-parrot.com/~pdw/iftop/)
