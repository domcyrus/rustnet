<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/rustnet-heading-dark.svg">
    <img src="./assets/rustnet-heading.svg" alt="RustNet" width="192" height="48">
  </picture>
</h1>

<p align="center">
  <a href="https://ratatui.rs/"><img src="https://ratatui.rs/built-with-ratatui/badge.svg" alt="Ratatui を使用"></a>
  <a href="https://github.com/domcyrus/rustnet/actions"><img src="https://github.com/domcyrus/rustnet/workflows/Rust/badge.svg" alt="ビルド状況"></a>
  <a href="https://crates.io/crates/rustnet-monitor"><img src="https://img.shields.io/crates/v/rustnet-monitor.svg" alt="Crates.io のバージョン"></a>
  <a href="https://github.com/domcyrus/rustnet/releases"><img src="https://img.shields.io/github/v/release/domcyrus/rustnet.svg" alt="最新リリース"></a>
  <a href="https://repology.org/project/rustnet/versions"><img src="https://repology.org/badge/tiny-repos/rustnet.svg" alt="パッケージの収録状況"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache 2.0 ライセンス"></a>
</p>

<p align="center"><a href="https://domcyrus.github.io/rustnet/">公式サイト</a> · <a href="README.md">English</a> | <a href="README.zh-CN.md">简体中文</a> | <strong>日本語</strong></p>

<p align="center"><strong>ネットワークを、ターミナルで。</strong></p>

RustNet は Rust 製のオープンソースのネットワーク監視ツールです。複数の OS に対応し、各プロセスの接続先をリアルタイムで確認できます。

RustNet は `ss`/`iftop` と Wireshark の間を埋めるツールです。Linux、macOS、Windows、FreeBSD で TCP、UDP、QUIC の通信を受動的に監視します。SSH 経由でも利用でき、クラウドサービスや能動的なプローブは不要です。

<p align="center">
  <img src="./assets/rustnet.gif" alt="RustNet デモ" width="800">
</p>

## RustNet を選ぶ理由

- **独立性とプライバシー重視:** Apache 2.0 ライセンスの完全なオープンソースです。アカウント、サブスクリプション、テレメトリ、クラウド依存はありません。すべての機能を誰でも利用でき、ネットワークデータは利用者の管理下に留まります。
- **プロセスとコンテナの特定:** Linux eBPF（`fentry`/`fexit` と `kprobe`）、macOS PKTAP、Windows ETW/IP Helper、FreeBSD `sockstat` により短命なプロセスも含めて接続元を特定します。さらにデーモンソケット不要で Docker、Podman、LXC、Kubernetes の Pod / Namespace 帰属にも対応しています。
- **内蔵パッシブ診断:** 展開可能な **Health & Host** ビューで、TCP ハンドシェイク失敗、リセット、ゼロウィンドウによる停滞、DNS の失敗・タイムアウト、平文 HTTP 4xx/5xx エラー、レガシー・平文プロトコルをひと目で把握できます。
- **深いプロトコル解析と高速フィルタリング:** HTTP、HTTPS/TLS（SNI/ALPN）、QUIC、DNS、SSH、MySQL、Redis、PostgreSQL、WireGuard、OpenVPN、MQTT、802.1Q VLAN を識別。vim/fzf 風のクエリ（`process:`、`sni:`、`port:`、`state:`、`container:`、`/regex/`）でリアルタイムに絞り込めます。
- **完全パッシブかつセキュリティ重視の設計:** 能動的なプローブ通信を行わず、最小権限での実行に対応し、初期化後に root とキャプチャ権限を破棄したうえで、対応プラットフォームでサンドボックスを適用します（Linux Landlock、macOS Seatbelt、Windows のトークン特権削除および Job Object による子プロセス制限）。出力ファイルを検証し、キャプチャしたデータはローカルで処理します。適用範囲、制約、およびオプションの逆引き DNS の動作は [SECURITY.md](SECURITY.md) を参照してください。
- **スクリプト向けヘッドレスモードと Wireshark 出力:** バージョン付き JSON/JSONL 差分ストリーム（`--headless`）で自動化や別プロセスの非特権メトリクスエクスポーターと連携でき、PCAP や注釈付き PCAPNG として出力できます。
- **公式リポジトリで広く提供:** **Homebrew Core**、**Arch Linux 公式 `extra`**、**Void Linux 公式リポジトリ**、**Alpine `community`**、**Nixpkgs**、**WinGet**、**Scoop Main** に収録されており、可搬性の高い Linux 静的バイナリも提供しています。

## インストール

RustNet は各ディストリビューションやパッケージマネージャーの公式リポジトリ、およびビルド済みバイナリからインストールできます:

| プラットフォーム / リポジトリ | コマンド |
| --- | --- |
| macOS / Linux（**Homebrew Core**） | `brew install rustnet` |
| Arch Linux（**公式 `extra` リポジトリ**） | `sudo pacman -S rustnet` |
| Void Linux（**公式 XBPS リポジトリ**） | `sudo xbps-install -S rustnet` |
| Alpine Linux（**`edge/community`**） | `apk add rustnet` |
| Nix / NixOS（**Nixpkgs**） | `nix-shell -p rustnet` |
| Ubuntu 22.04+ / Linux Mint 21+（PPA） | `sudo add-apt-repository ppa:domcyrus/rustnet`<br>`sudo apt update && sudo apt install rustnet` |
| Fedora 43+（COPR） | `sudo dnf copr enable domcyrus/rustnet`<br>`sudo dnf install rustnet` |
| Windows（**WinGet**） | `winget install --id domcyrus.RustNet --exact --source winget` |
| Windows（**Scoop Main** / **Chocolatey**） | `scoop install rustnet` または `choco install rustnet` |
| Cargo（**ビルド済みバイナリ** / ソース） | `cargo binstall rustnet-monitor` または `cargo install rustnet-monitor` |

Windows では [Npcap](https://npcap.com) も必要です（v1.7.0 以降はデフォルト設定に対応）。Linux 向け静的 musl バイナリ、`.deb`/`.rpm`、openSUSE、Pop!_OS、FreeBSD、Docker、Android（Termux）、ソースビルドについては[インストールガイド](INSTALL.md)を参照してください。

### コード署名ポリシー（Code signing policy）

[SignPath.io](https://signpath.io/) がコード署名サービスを無償で提供し、[SignPath Foundation](https://signpath.org/) が証明書を提供しています。

このポリシーは RustNet リポジトリからビルドした Windows 実行ファイルと MSI インストーラーに適用されます。コミッター、レビュアー、署名承認者の3つの役割は、いずれも [Marco Cadetg (@domcyrus)](https://github.com/domcyrus) が単独で担当します。本番用の署名申請は、一件ごとに本人が SignPath で手動承認する必要があります。

**プライバシーポリシー。** RustNet は取得したトラフィックをローカルで処理し、テレメトリを収集しません。DNS 逆引きは既定で有効で、観測した IP アドレスがシステムに設定された DNS リゾルバーに送信される場合があります。問い合わせにはリゾルバーのプライバシーポリシーが適用されます。`--no-resolve-dns` で逆引きを無効にできます。詳しくは[ネットワーク通信（英語）](SECURITY.md#no-external-communication)を参照してください。

## クイックスタート

パケットキャプチャにはプラットフォームに応じた権限設定が必要です。権限を設定したあと、TUI を起動します:

```bash
# Linux（setcap でケーパビリティを設定した後、または sudo で実行）:
rustnet

# macOS（sudo で PKTAP のプロセス情報を有効化。初期化後に root 権限は破棄されます）:
sudo rustnet
```

macOS で BPF へのアクセスを設定すれば `sudo` なしでも実行できます（プロセス特定は `lsof` にフォールバックします）。Linux のケーパビリティや macOS の BPF 設定、トラブルシューティングは [INSTALL.md](INSTALL.md#permissions-setup) を参照してください。

**主な操作:** `/` で接続を絞り込み、`Enter` で詳細表示、`a` でプロセスごとにグループ化、`t` で履歴表示を切り替え、`h` でヘルプ、`q` で終了。基本操作と表示の見方は[使用ガイド](USAGE.ja.md)を参照してください。

## スクリーンショット

<table>
  <tr>
    <td colspan="2" align="center"><strong>ヘルスとホスト</strong><br>診断結果を展開し、TCP 接続を拒否した宛先を確認<br><img src="./assets/screenshots/health-host.png" width="800" alt="RustNet のヘルスとホスト画面に表示された TCP ハンドシェイクの詳細"></td>
  </tr>
  <tr>
    <td align="center"><strong>Overview</strong><br>接続と通信量をリアルタイム表示<br><img src="./assets/screenshots/overview.png" width="400" alt="RustNet Overview"></td>
    <td align="center"><strong>Details</strong><br>プロセス、プロトコル、通信先の情報<br><img src="./assets/screenshots/details.png" width="400" alt="RustNet Details"></td>
  </tr>
  <tr>
    <td align="center"><strong>Graph</strong><br>通信量とアプリケーションのグラフ<br><img src="./assets/screenshots/graph.png" width="400" alt="RustNet Graph"></td>
    <td align="center"><strong>Activity</strong><br>プロセスごとの通信量<br><img src="./assets/screenshots/activity.png" width="400" alt="RustNet Activity"></td>
  </tr>
  <tr>
    <td align="center"><strong>Host sockets</strong><br>待ち受け中およびバインド済みのエンドポイント<br><img src="./assets/screenshots/host.png" width="400" alt="RustNet Host sockets"></td>
    <td align="center"><strong>DNS</strong><br>パッシブに観測した DNS クエリと応答<br><img src="./assets/screenshots/dns.png" width="400" alt="RustNet DNS"></td>
  </tr>
</table>

## ドキュメント

- [使用方法](USAGE.ja.md)：基本操作、表示、設定
- [QUIC 検査](QUIC.ja.md)：ハンドシェイク保持とライブラリ互換性（v1.7.0 以降で利用可能）
- [Kubernetes とコンテナ](KUBERNETES.ja.md)：所有者特定とキャプチャの出力
- [他ツールとの比較](COMPARISON.ja.md)：類似ツールとの比較
- [貢献](CONTRIBUTING.ja.md)：コントリビューションガイド

以下の詳細ガイドは英語版です。各ガイドの先頭から簡体字中国語版にも移動できます。

- [インストール](INSTALL.md)：対応プラットフォーム、権限設定、静的バイナリ、トラブルシューティング
- [使用方法の詳細](USAGE.md)：全オプション、フィルター、自動化、キャプチャの出力
- [セキュリティ](SECURITY.md)：サンドボックス、権限管理、ネットワーク通信、サプライチェーンセキュリティ
- [アーキテクチャ](ARCHITECTURE.md)：プラットフォーム別の実装と性能
- [プロファイリング](PROFILING.md)：CPU およびヘッドレススナップショットの性能計測
- [変更履歴](CHANGELOG.md)：リリース済みおよび今後の変更

### リリースと互換性に関する注意

- **ドキュメントの対象バージョン:** デモ GIF とスクリーンショットは v1.8.0 のものです（隔離した Linux 環境で生成した通信を eBPF `fentry`/`fexit` で記録しています）。`main` からリンクされるガイドには[未リリースの変更](CHANGELOG.md#unreleased)が含まれる場合があります。インストール済みリリースを使う場合は該当タグのドキュメント（例: [v1.8.0 のドキュメント](https://github.com/domcyrus/rustnet/blob/v1.8.0/README.ja.md)）を参照し、`rustnet --version` と `rustnet --help` を確認してください。
- **Unix の出力安全性（v1.7.0 以降）:** Unix の出力先に信頼できるディレクトリが必要で、診断ログは排他的に新規作成されます。
- **ARM DEB パッケージ（v1.7.0 以降）:** 古い glibc および Debian 13 の time64 ライブラリとの互換性を修正しています。詳細は [INSTALL.md](INSTALL.md#debianubuntu-deb-packages) を参照してください。
- **Windows Npcap（v1.7.0 以降）:** v1.7.0 以降はデフォルト設定に対応しています。v1.6.0 では「WinPcap API compatible mode」が必要です。

## プロジェクトの方針

あなたのネットワーク、あなたのデータ、あなたのツール。

RustNet は独立したオープンソースプロジェクトです。法的拘束力のある保証ではなく、継続的なプロジェクトの方針として以下を掲げています。

- すべての機能は [Apache License 2.0](LICENSE) の下で引き続き無償で提供します。
- 商用版、有料機能プラン、ホスト型クラウド版は提供しません。オープンソースソフトウェアは真にオープンであり続けるべきだという考えのもと、すべての機能を誰にでも無償で提供します。
- アカウント、サブスクリプション、クラウドサービスは不要です。
- テレメトリの収集や、キャプチャしたネットワークデータの自動送信は行いません。
- データの管理権は利用者にあり、処理はローカルで行われ、エクスポートは利用者が明示的に実行した場合にのみ行われます。
- 開発の優先順位は、利用者のニーズ、技術的品質、セキュリティ、信頼性に基づいて決定します。

サポート対象の製品は `rustnet` バイナリです。ワークスペース内の crate の API は内部用であり、互換性を維持するための処理を残さずに変更される場合があります。

RustNet のターミナル UI には [ratatui](https://github.com/ratatui-org/ratatui)、パケットキャプチャには [libpcap](https://www.tcpdump.org/)/[Npcap](https://npcap.com/) を使用しています。貢献者は [CONTRIBUTORS.md](CONTRIBUTORS.md) を参照してください。

RustNet のようなオープンソースプロジェクトに Windows 向けのコード署名を無償で提供してくださる [SignPath.io](https://signpath.io/) と [SignPath Foundation](https://signpath.org/projects/rustnet/) に感謝します。

ライセンスは [Apache License 2.0](LICENSE) です。
