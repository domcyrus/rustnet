<p align="center"><a href="CONTRIBUTING.md">English</a> | <a href="CONTRIBUTING.zh-CN.md">简体中文</a> | <strong>日本語</strong></p>

# RustNet への貢献

プルリクエストを歓迎します！バグ修正、機能追加、ドキュメントの改善、フィードバックなど、あらゆる貢献が RustNet の改善につながります。

## プロジェクトの範囲<a id="project-scope"></a>

RustNet は小さく高速であることを目指しています。よく書かれた実装であっても、すべてのプロトコルや機能がコアツールに適しているとは限りません。

特にディープパケットインスペクション（DPI）では、次の条件を満たすプロトコルを重視します。

- 多くの RustNet ユーザーが実際のネットワークで遭遇すること。
- 有用な情報を表示できること。TLS に移行する前に存在を確認できるだけでなく、実際のメタデータを抽出できるだけの平文通信があること。
- 過度な保守コストを伴わず、既存のアーキテクチャに適合すること。

現在の通信ではほとんど見られない、ほぼ常に TLS で暗号化される、または用途がごく限定的なプロトコルは、コードが正しくても PR を見送る場合があります。新しいプロトコルについては、実装に多くの時間を費やす前に、issue で適合性を相談することをお勧めします。

## パフォーマンスと最適化<a id="performance-optimizations"></a>

コードの明快さと保守性を維持する小さな変更も含め、パフォーマンスの改善を歓迎します。何が改善するかを説明し、主張する効果に見合う根拠を示してください。

- **効果の範囲を明確にする。** 小さな最適化には、対象を絞ったベンチマーク、メモリアロケーションの測定、または削減される処理の明確な説明が根拠になります。マイクロベンチマークが測定するのは個々の操作であり、アプリケーション全体の性能ではありません。
- **全体的な効果は測定する。** CPU 使用率、メモリ使用量、スループット、応答性の改善を主張する場合は、代表的な負荷で再現可能な変更前後の測定結果を示してください。プロファイリング（[PROFILING.md](PROFILING.md)、英語）はボトルネックの特定に役立ちますが、すべての PR にフレームグラフが必要なわけではありません。
- **効果と複雑さのバランスを取る。** 小さな簡素化はホットパスに限りません。複雑さを増す変更では、保守コストに見合う効果を示してください。

### ヘッドレススナップショット

手動実行する release テストは、スナップショット構築、出力形式への変換、シリアライズ、ペイロード量を測定し、キャッシュ出力と完全シリアライズを比較します。マトリクスではアクティブ/履歴件数とメタデータ量を変えます。PCAP リプレイは待機せず、トレース時刻の 500 ms ごとに採取し、5 秒ごとにクリーンアップします。

```bash
RUSTNET_PROFILE_CSV=/tmp/matrix.csv cargo test --locked --release --lib \
  profile_headless_matrix -- --ignored --nocapture --test-threads=1
python3 scripts/summarize-headless-profile.py /tmp/matrix.csv

RUSTNET_PROFILE_PCAP=/path/to/capture.pcap RUSTNET_PROFILE_CSV=/tmp/replay.csv \
  cargo test --locked --release --lib profile_headless_pcap \
  -- --ignored --nocapture --test-threads=1
python3 scripts/summarize-headless-profile.py /tmp/replay.csv
```

毎回新しい CSV ファイル名を使ってください。既存ファイルは上書きしません。30 分の合成トレースは `python3 scripts/generate-headless-profile.py /tmp/churn.pcap` で生成できます（安定負荷には `--active 1000 --churn 0` を追加）。

計測にはキャプチャ、解析/トラッキング、ホスト情報の補完、出力 I/O は含みません。リプレイ先のホストアドレスを使い、並行ワーカーはありません。キャッシュなしの参考処理が先にメモリを温めるため、その比率は公平な改善率ではありません。**代表的なライブキャプチャの検証は未完了です**。合成リプレイの結果は本番環境の CPU やメモリ測定ではありません。

## 開発の流れ<a id="development-workflow"></a>

一般的なオープンソースのフォークと機能ブランチの方式を採用しています。

1. **既存の issue と PR を確認する。** 小さく焦点を絞った変更は、直接 PR を作成できます。大きな機能、新しいプロトコル、アーキテクチャのリファクタリングでは、プロジェクトに適合しない作業を避けるため、先に issue で方針を相談することをお勧めします。
2. リポジトリをフォークする
3. フォークをローカルにクローンする
4. `main` から機能ブランチを作成する（`git checkout -b feature/your-feature`）
5. 変更を加える
6. フォークにプッシュする（`git push origin feature/your-feature`）
7. `main` に対するプルリクエストを作成し、関連する issue があればリンクする

## コード品質の要件<a id="code-quality-requirements"></a>

コードの変更では、次の点を確認してください。

- **ユニットテスト**: 複雑または重要なコードパスにはテストを追加する
- **不要なコードの削除**: 未使用のコード、インポート、依存関係を削除する
- **コードスタイル**: 既存のコードスタイルとパターンに従う
- **Clippy**: すべての clippy 警告を修正する
  ```bash
  cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
  ```
- **clippy 警告の抑制を避ける**: `#[allow(clippy::...)]` で警告を抑制せず、引数の削減やリファクタリングなどで原因を解決する。抑制が避けられない場合は PR で相談する。
- **フォーマット**: フォーマッターを実行する
  ```bash
  cargo fmt
  ```
- **テスト**: ワークスペース全体のテストを実行する
  ```bash
  cargo test --locked --workspace --all-features
  ```
- **セキュリティ監査**: 依存関係を変更する場合は、既知の脆弱性を確認する
  ```bash
  cargo audit
  ```

## CI チェック<a id="ci-checks"></a>

PR を作成すると、CI パイプラインで次のようなチェックが自動的に実行されます。

- Clippy による lint
- コードのフォーマット確認
- 複数プラットフォームでのビルド
- テストスイート

マージ前に、該当する CI チェックの失敗を解消してください。チェックの完了前でも、フィードバックを求めて PR を作成できます。

### Windows のコード署名をテストする

1. SignPath の RustNet プロジェクトに信頼済みビルドシステム GitHub.com を関連付けます。[`windows-exe`](.github/signpath/windows-exe.xml) と [`windows-msi`](.github/signpath/windows-msi.xml) の成果物構成を作成し、CI ユーザーに `test-signing` への申請権限を付与します。
2. GitHub の **Settings > Secrets and variables > Actions** で、CI トークンをシークレット `SIGNPATH_API_TOKEN` に保存します。リポジトリ変数 `SIGNPATH_ORGANIZATION_ID`、`SIGNPATH_PROJECT_SLUG`、`SIGNPATH_TEST_SIGNING_POLICY_SLUG`、`SIGNPATH_TEST_CERT_THUMBPRINT`（テスト証明書の SHA-1 拇印。空白を含まない 40 桁の十六進数）を設定します。
3. **Actions > Test-sign Windows > Run workflow** で対象ブランチを選びます。x64、x86、ARM64 の実行ファイルに自己署名のテスト証明書で署名し、ZIP と MSI を作成してから両方のインストーラーに署名します。7日以内に Windows 用 ZIP 3件と `build-windows-msi` をダウンロードできます。テスト成果物は配布しないでください。

本番では CI ユーザーに `release-signing` への申請権限を付与し、`SIGNPATH_RELEASE_SIGNING_POLICY_SLUG` と `SIGNPATH_RELEASE_CERT_THUMBPRINT` を別途設定します。[リリースワークフロー](RELEASE.md#5-create-and-push-git-tag)では各申請を手動で承認します。

## 依存関係の方針<a id="dependency-policy"></a>

依存関係の追加は慎重に判断してください。

- 十分な理由がなければ依存関係を追加しない
- 可能であれば標準ライブラリを優先する
- 追加する場合は PR の説明に理由を書く
- メンテナンス状況とセキュリティの実績を考慮する

## セキュリティ<a id="security"></a>

ネットワーク監視ツールにとって、セキュリティは重要です。

- コードを書く際はセキュリティを意識する
- インジェクションやバッファの問題など、一般的な脆弱性を持ち込まない
- ユーザー入力やネットワークデータの解析を慎重に扱う
- セキュリティ上の問題は責任ある方法で報告する（[SECURITY.md](SECURITY.md)、英語を参照）

## PR ガイドライン<a id="pr-guidelines"></a>

- 何を変更したか、その理由を明確に説明する
- 関連する issue があればリンクする
- PR の範囲を絞り、1 つの機能または修正を扱う
- レビューのフィードバックに対応する
- 提出する変更をレビューして理解し、説明が差分と一致していることを確認する
- 変更に関連するチェックを実行する。PR テンプレートにはコード変更用の標準コマンドが記載されています。実行したチェックと、実行できなかったチェックおよびその理由を報告してください。ドキュメントのみの変更では、文章、リンク、翻訳を確認すればよく、Rust のビルドやテストは不要です。
- ユーザーに見える変更は、同じ PR で `CHANGELOG.md` の `## [Unreleased]` セクションに追加する

## ドキュメント<a id="documentation"></a>

- README は簡潔に保つ。短い紹介、主なインストール方法、デモとスクリーンショット、主な特徴、詳細ガイドへのリンクを載せます。長い機能一覧、セットアップ手順、CLI リファレンス、実装の詳細は追加しないでください。
- 詳細は関連するガイド（`INSTALL.md`、`USAGE.ja.md`、`SECURITY.md`、`ARCHITECTURE.md` など）に記載し、必要に応じて README からリンクする。
- README の紹介やメディアで、未リリースの機能を利用可能として扱わない。開発版のみの情報はガイドと `CHANGELOG.md` に明記してください。リリース時には 3 言語の README のリリース情報と説明を更新し、英語、中国語、日本語の内容を揃えてください。

## 重複するプルリクエスト<a id="duplicate-pull-requests"></a>

複数の PR が同じ問題を解決する場合、メンテナーは提出順ではなく、コード品質、テストの網羅性、アーキテクチャへの適合性で評価します。プロジェクトに最も適した PR をマージし、他の PR は感謝とともにクローズします。別の PR を採用する場合でも、ドキュメント、テスト、境界条件への対応など、有用な部分を取り込み、貢献を明記することがあります。

既存の PR を確認し、関連する issue で計画を共有すると、作業の重複を避けやすくなります。

## AI を活用した貢献<a id="ai-assisted-contributions"></a>

AI を活用した貢献も歓迎し、他の貢献と同じ基準を適用します。変更を理解してレビューし、上記の方法で検証し、フィードバックに対応する責任は提出者にあります。明快で正しく、保守しやすい貢献に役立つツールを自由に使ってください。

## 質問がある場合<a id="questions"></a>

質問がある場合や、作業を始める前に貢献内容を相談したい場合は、お気軽に issue を作成してください。
