# ShadowLens - 高精度マルチエージェント AI コードセキュリティ監査プラットフォーム

<div style="width: 100%; max-width: 600px; margin: 0 auto;">
  <img src="frontend/public/images/logo.png" alt="ShadowLens Logo" style="width: 100%; height: auto; display: block; margin: 0 auto;">
</div>

<div align="center">

[![Based on DeepAudit](https://img.shields.io/badge/Upstream-lintsinghua%2FDeepAudit%20v4.0.5-4154c9.svg)](https://github.com/lintsinghua/DeepAudit)
[![License: AGPL-3.0](https://img.shields.io/badge/License-AGPL--3.0-blue.svg)](LICENSE)
[![React](https://img.shields.io/badge/React-18-61dafb.svg)](https://reactjs.org/)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.7-3178c6.svg)](https://www.typescriptlang.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-009688.svg)](https://fastapi.tiangolo.com/)
[![Python](https://img.shields.io/badge/Python-3.11+-3776ab.svg)](https://www.python.org/)

<p align="center">
  <a href="README.md">English</a> | <a href="README_CN.md">简体中文</a> | <strong>日本語</strong>
</p>

</div>

> [!NOTE]
> **アップストリーム帰属と GNU AGPL-3.0 準拠：** **ShadowLens** は [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)（`v4.0.5`）に基づく改変派生物であり、全体として [GNU Affero General Public License v3.0（AGPL-3.0）](LICENSE) の下で提供されます。AGPL-3.0 第 5(a) 条に基づく改変内容と日付（`2026-12-23`）および対応ソースコード情報は [NOTICE](NOTICE) をご参照ください。

---

## ✨ ShadowLens の主な強化点

ShadowLens はアップストリーム DeepAudit の決定論的コード解析および 6 段階対抗型マルチエージェントエンジンを基盤とし、光学精密デザインシステム、組み込み AGPL-3.0 透明性 UI、および任意の 2 層アーキテクチャ分離インターフェースを追加しています。

### 🎨 4 テーマ・セマンティックデザインシステム

単一の `data-theme` ソースオブトゥルースと WCAG-AA 検証済み HSL トークンにより、ちらつきゼロ（Zero-FOUC）のテーマ切替とチャート全体の動的配色を実現します：

| テーマ | キー | ビジュアル設計 |
| :--- | :--- | :--- |
| **Obsidian Precision** *(既定)* | `obsidian` | 精密グラファイト基調と光学インディゴ／シアンアクセント |
| **Stealth Tactical HUD** | `tactical` | ステルス深夜レーダー HUD とアイスシアンテレメトリ表現 |
| **Midnight Arcade** | `arcade` | ミッドナイトアーケード配色、立体ボタンとピクセル表示アクセント |
| **Daylight Precision** | `daylight` | 印刷用 PDF/HTML レポートと調和した高コントラスト明色キャンバス |

### 🧩 2 層 AGPL-3.0 アーキテクチャ分離

ShadowLens は **デフォルト無効** の明確な拡張境界を備えており、コアの AGPL-3.0 コードベースを汚染せずに外部ルールパックや独立監査エンジンを連携できます。完全な仕様は **[docs/architecture/extension-protocol.md](docs/architecture/extension-protocol.md)** を参照してください。

- **データプレーン — 外部プロンプト＆SAST ルールパックローダー（`SHADOWLENS_PACK_DIR`）：**
  - 外部ディレクトリ（`pack.yaml`）から役割別プロンプト（`append` / `replace`）および Semgrep / ast-grep YAML ルールを厳格なパス検証付きで読み込み可能。
  - チェックポイント保存時のシステムプロンプト自動マスキング（`[EXTERNAL_PROMPT_REDACTED]`）、ルール ID 難読化、および `finally` ブロックでのサンドボックス一時ルール強制削除を保証します。
- **コントロールプレーン — 独立リモート／サイドカー監査エンジン（`SHADOWLENS_REMOTE_ENGINE_URL`）：**
  - 汎用 HTTP/SSE 仕様 **ShadowLens Engine Protocol v1**（`/v1/health`、`/v1/audits`、`/v1/audits/{run_id}/events`、`/v1/audits/{run_id}/cancel`、`/v1/audits/{run_id}/result`）を通じて独立プロセス上のリモートエンジンと連携でき、任意でローカル HardGate 検証（`SHADOWLENS_REMOTE_VERIFY_HARDGATE`）も実行できます。
- **ローカルプライベート設定の分離：** `.gitignore` はデフォルトで `.shadowlens-local/`、`docker-compose.private.yml`、`*.private.env` を除外します。

### 📜 組み込み AGPL-3.0 ライセンス・ソースコード開示

- `GET /api/v1/config/defaults` が実行時のブランドおよび AGPL-3.0 コンプライアンス情報（`appName`、`license`、`sourceRepoUrl`、`upstreamRepoUrl`）を返却します。
- Web UI 上に `AGPL-3.0 · Source` リンクとインタラクティブな法的通知ダイアログを配置し、AGPL-3.0 第 13 条に基づきネットワーク利用者へ対応ソースコードへのアクセス手段を提供します。

---

## ⚡ 主要監査機能

**ShadowLens** は静的スキャンの警告を、根拠となるファイル・シンボル・ファイル横断コールパスへ結び付けます。リポジトリまたは ZIP を取り込むと決定論的インデックスを構築し、リスクに応じてスライスを配分、すべての候補を独立レビュー・検証して根拠チェーン・最小修正 diff・カバレッジ・コスト付きレポートを出力します。

| 主要機能 | ShadowLens の実現方式 | モード |
| :--- | :--- | :--- |
| **決定論的コード解析** | Tree-sitter AST、SQLite FTS5、コールグラフ、オンデマンド LSP ナビゲーション、任意の Joern CPG / CodeQL データフロー解析 | Agent |
| **6 段階対抗型 Multi-Agent + HardGate** | HardGate がソース引用を厳密検証し、Critic と Verifier が Shared Blackboard 上で独立レビュー・検証 | Agent |
| **リポジトリ全体集約スキャンとチェックポイント** | リスク別に関連ファイルを集約、対象/除外範囲指定とスライス単位の永続チェックポイントによる自動再試行・再開 | Agent |
| **4 形式レポート出力** | 根拠チェーン、最小修正 diff、カバレッジ、コストを含む Markdown / JSON / Daylight HTML / Daylight PDF エクスポート | Agent |
| **4 テーマ光学ワークベンチ＆ランチャー** | 即時起動の Optical Launchpad、トークン駆動ダッシュボードチャート、4 テーマ切替（`Obsidian` / `Tactical` / `Arcade` / `Daylight`） | 共通 |
| **2 層拡張分離インターフェース** | 任意の外部プロンプト／ルールパックローダーおよび Protocol v1 リモート／サイドカーエンジンプロバイダー（既定無効） | Agent |
| **プロジェクト管理** | GitHub / GitLab / Gitea / Bitbucket / Gitblit インポート、ZIP アップロード、10 以上の言語に対応 | 共通 |
| **即時分析とファイル単位スキャン** | コードスニペットの秒速診断および What-Why-How 形式のファイル単位スキャン | 共通 |
| **監査ルール・プロンプト・20+ LLM** | OWASP Top 10 内蔵＋カスタムルール、英語/中国語バイリンガル UI、20+ LLM プロバイダー、Ollama、SSRF 保護付きカスタム中継 | 共通 |

---

## 🏗️ システムアーキテクチャ

### 全体アーキテクチャ図

<div align="center">
<img src="docs/assets/README-show/架构图.png" alt="監査エンジンアーキテクチャ図" width="90%">
</div>

### 🔄 6 段階監査ワークフロー

| フェーズ | 入力・処理・出力 |
| :--- | :--- |
| 1. **Baseline** | CodeIndex が Tree-sitter と SQLite FTS5 で AST・シンボル索引・コールグラフを構築。Docker サンドボックスが言語別にオフライン SAST（Semgrep、Bandit、Gitleaks、OSV-Scanner、Gosec、Cppcheck、PHPStan）と任意の外部ルール・Joern CPG / CodeQL を実行。 |
| 2. **Architect** | 外部エントリポイントと認証・検証などの防御機構を特定し、テイント仕様を記録してファイル横断コールチェーン沿いの優先スライスを設計。 |
| 3. **Parallel Hunt** | リスク別にスライスを集約し、対象範囲の関連ファイルと SAST シグナルを 100% カバー。並列 Hunter が `submit_candidate_finding` と `complete_slice` で根拠を提出、HardGate が検証しカスタムルールで亜種を探索。 |
| 4. **Critic** | 独立したコンテキストで候補を再審査し、誤検知を除外して深刻度を校正。同一ファイル内の候補は逐次審査して相互重複除外を防止。 |
| 5. **Verifier** | 独立してサンドボックス回帰テスト（Tier B）またはファイル横断の静的根拠チェーン検証（Tier C）を実行し、修正ガイドと最小修正 diff を出力。 |
| 6. **Report** | セキュリティスコア、スライスカバレッジ、コストを集計し、Markdown / JSON / HTML（エスケープ済み） / PDF（WeasyPrint）で出力。 |

### 🛡️ 対応する脆弱性タイプ

<table>
<tr>
<td>

| 脆弱性タイプ | 説明 |
|---------|------|
| `sql_injection` | SQL インジェクション |
| `xss` | クロスサイトスクリプティング |
| `command_injection` | コマンドインジェクション |
| `path_traversal` | パストラバーサル |
| `ssrf` | サーバーサイドリクエストフォージェリ |
| `xxe` | XML 外部実体参照インジェクション |

</td>
<td>

| 脆弱性タイプ | 説明 |
|---------|------|
| `insecure_deserialization` | 安全でないデシリアライゼーション |
| `hardcoded_secret` | ハードコードされた機密情報 |
| `weak_crypto` | 弱い暗号アルゴリズム |
| `authentication_bypass` | 認証バイパス |
| `authorization_bypass` | 認可バイパス |
| `idor` | 安全でない直接オブジェクト参照 |

</td>
</tr>
</table>

### 📂 プロジェクトコード構造

```text
ShadowLens/
├── NOTICE                           # AGPL-3.0 第 5(a) 条改変通知・アップストリーム帰属
├── LICENSE                          # GNU AGPL-3.0 ライセンス原文
├── backend/app/services/
│   ├── audit_engine/
│   │   ├── agents/                  # 役割分担とスライス計画
│   │   ├── blackboard/              # 共有黒板と HardGate 根拠検証
│   │   ├── extensions/              # 任意データプレーンローダー＆コントロールプレーン Protocol v1
│   │   ├── intelligence/            # コード索引、LSP、Layer B
│   │   ├── runtime/                 # モデル呼び出し、ツールプロトコル、イベント
│   │   ├── sandbox/                 # タスクコンテナとイメージルーティング
│   │   ├── sast/                    # オフラインスキャンとシグナル正規化
│   │   └── tools/                   # 役割別監査ツール
│   └── llm/                         # 20+ モデルアダプタ、ルーティング、キャッシュ
├── frontend/src/
│   ├── assets/brand/                # ShadowLens 光学アパーチャ SVG ロゴ・ワードマーク
│   ├── assets/styles/               # 4 テーマ・セマンティック CSS トークン基盤
│   └── pages/AgentAudit/            # Optical Launchpad と V3 ターミナルワークベンチ
├── docker/sandbox/                  # モジュラーサンドボックスイメージ
├── examples/                        # 公開サンプル拡張パック＆サイドカーエンジンスタブ
└── docs/
    └── architecture/
        └── extension-protocol.md    # 2 層 AGPL-3.0 分離＆Protocol v1 仕様書
```

関連ドキュメント：[拡張プロトコルと分離アーキテクチャ](docs/architecture/extension-protocol.md) · [システムアーキテクチャ](docs/ARCHITECTURE.md) · [エンジン実装](docs/AGENT_AUDIT_ARCHITECTURE.md) · [Agent 監査ガイド](docs/AGENT_AUDIT.md)

---

## 📊 アップストリームエンジンのベンチマークおよび実績

ShadowLens はアップストリーム **[lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)** v4.0.x の決定論的マルチエージェント監査エンジンを継承しています。以下のベンチマーク評価および CVE 実績はアップストリーム DeepAudit チームにより公開されたものです：

### OWASP BenchmarkJava v1.2（アップストリーム DeepAudit v4.0.0）

**274 ケース層化抽出（OWASP スコア：93.0% · TPR：93.0% · FPR：0.0% · 適合率：100.0% · F1：96.4% · 8/11 カテゴリ 100.0%）**

| カテゴリ | CWE | TP | FN | FP | TN | TPR | FPR | スコア |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ldapi` | CWE-90 | 3 | 0 | 0 | 3 | 100.0% | 0.0% | **100.0%** |
| `pathtraver` | CWE-22 | 13 | 0 | 0 | 13 | 100.0% | 0.0% | **100.0%** |
| `securecookie` | CWE-614 | 4 | 0 | 0 | 3 | 100.0% | 0.0% | **100.0%** |
| `sqli` | CWE-89 | 27 | 0 | 0 | 23 | 100.0% | 0.0% | **100.0%** |
| `trustbound` | CWE-501 | 8 | 0 | 0 | 4 | 100.0% | 0.0% | **100.0%** |
| `weakrand` | CWE-330 | 22 | 0 | 0 | 27 | 100.0% | 0.0% | **100.0%** |
| `xpathi` | CWE-643 | 1 | 0 | 0 | 2 | 100.0% | 0.0% | **100.0%** |
| `xss` | CWE-79 | 25 | 0 | 0 | 21 | 100.0% | 0.0% | **100.0%** |
| `cmdi` | CWE-78 | 12 | 1 | 0 | 13 | 92.3% | 0.0% | **92.3%** |
| `crypto` | CWE-327 | 10 | 3 | 0 | 12 | 76.9% | 0.0% | **76.9%** |
| `hash` | CWE-328 | 7 | 6 | 0 | 11 | 53.8% | 0.0% | **53.8%** |
| **全体（マクロ / マイクロ）** | | **132** | **10** | **0** | **132** | **93.0%** | **0.0%** | **93.0%** |

> *アップストリーム DeepAudit v4.0.0 の実測条件：`standard` エンジン、`max_concurrency=12`、Critic・Verifier 有効、稼働時間 35m 49s、OpenRouter `deepseek/deepseek-v4.1-flash-1017` で約 US$2.44。アップストリーム DeepAudit チーム（[@lintsinghua](https://github.com/lintsinghua)・[@ez-lbz](https://github.com/ez-lbz)）による 17 プロジェクト計 55 件の CVE 発見一覧は [CVEList.md](CVEList.md) を参照してください。*

---

## 🔌 対応 LLM プラットフォーム

<table>
<tr>
<td align="center" valign="top" width="33%">
<strong>国際・アグリゲーター</strong>
<p>
OpenAI · Anthropic Claude · Google Gemini<br/>
xAI · Mistral AI · Azure OpenAI<br/>
OpenRouter（マルチモデル &amp; Auto Router）<br/>
SiliconFlow · Groq · Together AI · Fireworks AI
</p>
</td>
<td align="center" valign="top" width="33%">
<strong>中国プラットフォーム</strong>
<p>
DeepSeek（V4-Pro / V4.1-Flash）<br/>
Tongyi Qwen（Qwen4-Max / Qwen3.8）<br/>
Zhipu GLM（GLM-5.4 / GLM-5.3）<br/>
Moonshot Kimi · Baidu Wenxin · MiniMax · Doubao
</p>
</td>
<td align="center" valign="top" width="33%">
<strong>ローカル &amp; カスタム中継</strong>
<p>
<strong>Ollama</strong>（DeepSeek / Qwen / GLM / Llama）<br/>
<em>ソースコードは完全にオンプレミスで保持</em><br/>
<strong>OpenAI 互換カスタム中継</strong><br/>
<em>DNS/IP SSRF 保護付きパブリック HTTPS 対応</em>
</p>
</td>
</tr>
</table>

詳細は [LLM プラットフォーム設定](docs/LLM_PROVIDERS.md) を参照してください。

---

## 🚀 クイックスタート

### 方法一：クローンして Docker Compose でデプロイ（推奨）

```bash
# 1. ShadowLens をクローン
git clone https://github.com/XavierJu007/DeepAudit.git ShadowLens && cd ShadowLens

# 2. 環境変数を設定
cp backend/env.example backend/.env
# backend/.env に SECRET_KEY（openssl rand -hex 32）、BOOTSTRAP_ADMIN_EMAIL、
# BOOTSTRAP_ADMIN_PASSWORD（12〜72 UTF-8 バイト）、LLM API キーを設定してください。
# 任意：SHADOWLENS_SOURCE_REPO_URL、SHADOWLENS_PACK_DIR、SHADOWLENS_REMOTE_ENGINE_URL。

# 3. 起動（初回起動時はサンドボックスイメージのビルドに数分かかります）
docker compose up -d
```

> 起動後は **http://localhost:3000** にアクセスしてサインインしてください。

### 方法二：ローカルソース開発

要件：**Python 3.11+**、**Node.js 20+**、**PostgreSQL 15+**、**Docker**（サンドボックス用）。

```bash
# 1. データベース等の起動
docker compose up -d redis db adminer

# 2. バックエンド起動
cd backend
cp env.example .env   # SECRET_KEY と BOOTSTRAP_ADMIN_* を設定
uv sync && source .venv/bin/activate
alembic upgrade head
uvicorn app.main:app --reload

# 3. フロントエンド起動（別ターミナル）
cd frontend
cp .env.example .env
pnpm install && pnpm dev

# 4. ベースサンドボックスイメージをビルド（リポジトリルートで実行、言語拡張は任意）
bash docker/sandbox/build.sh base
```

外部拡張パック・リモート／サイドカーエンジン・プライベート Compose オーバーライド（`docker-compose.private.yml`）の詳細は [docs/architecture/extension-protocol.md](docs/architecture/extension-protocol.md) を参照してください。

---

## 📄 ライセンス・改変通知・アップストリーム帰属

- **ライセンス：** ShadowLens は全体として **[GNU Affero General Public License v3.0（AGPL-3.0）](LICENSE)** の下で公開されています。
- **改変通知：** AGPL-3.0 第 5(a) 条に基づく改変内容と日付（`2026-12-23`）は **[NOTICE](NOTICE)** に記載しています。
- **対応ソースコード（AGPL-3.0 第 13 条）：** [https://github.com/XavierJu007/DeepAudit](https://github.com/XavierJu007/DeepAudit)（デプロイごとに `SHADOWLENS_SOURCE_REPO_URL` で設定可能）。
- **アップストリーム：** **[lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)**（v4.0.5）を基にした派生物です。オリジナル開発者の [@lintsinghua](https://github.com/lintsinghua) および DeepAudit コントリビューターの皆様に感謝いたします。

## 謝辞

- **アップストリーム基盤** — [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)
- **バックエンドとモデル** — [FastAPI](https://fastapi.tiangolo.com/), [LiteLLM](https://litellm.ai/)
- **コード解析** — [Tree-sitter](https://tree-sitter.github.io/tree-sitter/), [Semgrep](https://semgrep.dev/), [Bandit](https://bandit.readthedocs.io/), [Gitleaks](https://github.com/gitleaks/gitleaks), [OSV-Scanner](https://google.github.io/osv-scanner/), [ast-grep](https://ast-grep.github.io/), [Joern](https://joern.io/), [CodeQL](https://codeql.github.io/)
- **レポートとフロントエンド** — [WeasyPrint](https://weasyprint.org/), [React](https://react.dev/), [Vite](https://vite.dev/), [Radix UI](https://www.radix-ui.com/), [TailwindCSS](https://tailwindcss.com/), [shadcn/ui](https://ui.shadcn.com/)

---

## ⚠️ セキュリティ・法令遵守および免責事項

- **正当な許可範囲での利用**：ShadowLens はサイバーセキュリティの学術研究・教育・正当な許可を得た環境での評価のみを目的としています。無許可の脆弱性テスト・ペネトレーションテスト・違法利用は厳禁です。
- **コードプライバシー**：クラウド LLM やカスタム中継を利用する場合、対象コードスニペットは設定されたエンドポイントに送信されます。機密コードにはローカルモデル（Ollama 等）を使用し、データ保護法令を遵守してください。
- **脆弱性報告の責任**：発見した脆弱性は正当な手順で責任ある報告を行い、違法行為に悪用しないでください。
- **免責事項**：利用者は自身の行為に対して一切の法的責任を負い、メンテナーおよびアップストリーム作者は本プロジェクトの利用により生じた直接・間接の損害について責任を負いません。詳細は [DISCLAIMER.md](DISCLAIMER.md) および [SECURITY.md](SECURITY.md) を参照してください。
