# ShadowLens - 高精度多智能体 AI 代码安全审计平台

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
  <a href="README.md">English</a> | <strong>简体中文</strong> | <a href="README_JA.md">日本語</a>
</p>

</div>

> [!NOTE]
> **上游溯源与 GNU AGPL-3.0 合规声明：** **ShadowLens** 基于开源项目 [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)（`v4.0.5`）二次开发，整体继续遵循 [GNU Affero General Public License v3.0（AGPL-3.0）](LICENSE) 开源。依照 AGPL-3.0 第 5(a) 条的修改说明与修改日期（`2026-12-23`）以及对应源码信息请参阅 [NOTICE](NOTICE)。

---

## ✨ ShadowLens 核心升级

ShadowLens 完整继承了上游 DeepAudit 的两层确定性代码智能与六阶段对抗式多智能体审计引擎，并在此基础上带来全新光学精密设计体系、原生 AGPL-3.0 合规透明机制以及可选双层架构隔离接口：

### 🎨 四套语义化主题系统

以 `data-theme` 为唯一真相源，全部颜色通过 WCAG-AA 对比度校验的语义化 HSL Token 驱动，具备零闪烁（Zero-FOUC）加载与全站图表实时换肤能力：

| 主题名称 | 标识 | 视觉风格 |
| :--- | :--- | :--- |
| **Obsidian Precision（暗影光学，默认）** | `obsidian` | 精密石墨基底配光学靛蓝与青色高光 |
| **Stealth Tactical HUD（战术雷达）** | `tactical` | 暗夜战术光学雷达风配冰青遥测提示 |
| **Midnight Arcade（午夜街机）** | `arcade` | 午夜街机色调配复古像素展示字体与立体按键反馈 |
| **Daylight Precision（浅色极简）** | `daylight` | 高对比度浅色编辑画布，与打印级 PDF/HTML 报告视觉一致 |

### 🧩 双层 AGPL-3.0 架构隔离接口

ShadowLens 提供清晰且**默认关闭**的扩展隔离边界，便于运维与安全团队在不污染核心 AGPL-3.0 代码库的前提下接入外部规则包或独立审计引擎。完整协议与架构规范请参阅：**[docs/architecture/extension-protocol.md](docs/architecture/extension-protocol.md)**。

- **数据平面（Data Plane）— 外部提示词与 SAST 规则包加载器（`SHADOWLENS_PACK_DIR`）：**
  - 支持从外部目录（`pack.yaml`）加载各角色提示词扩展（`append` / `replace`）与 Semgrep / ast-grep YAML 规则集，并强制路径越界校验。
  - 内置严格防泄露不变量：写入检查点前自动将外部系统提示词脱敏为 `[EXTERNAL_PROMPT_REDACTED]`，支持规则 ID 混淆屏蔽，并在 `finally` 块中强制清理沙箱临时规则目录。
- **控制平面（Control Plane）— 独立远程 / Sidecar 审计引擎协议（`SHADOWLENS_REMOTE_ENGINE_URL`）：**
  - 支持通过通用 HTTP/SSE 协议 **ShadowLens Engine Protocol v1**（`/v1/health`、`/v1/audits`、`/v1/audits/{run_id}/events`、`/v1/audits/{run_id}/cancel`、`/v1/audits/{run_id}/result`）对接独立进程的远程引擎服务，并可选启用本地 HardGate 二次校验（`SHADOWLENS_REMOTE_VERIFY_HARDGATE`）。
- **本地私有配置隔离：** `.gitignore` 默认忽略 `.shadowlens-local/`、`docker-compose.private.yml` 与 `*.private.env`。

### 📜 内置 AGPL-3.0 许可与源码披露

- 通过 `GET /api/v1/config/defaults` 提供运行时品牌与合规元数据（`appName`、`license`、`sourceRepoUrl`、`upstreamRepoUrl`）。
- 前端界面提供醒目的 `AGPL-3.0 · 查看源码` 入口与交互式开源许可弹窗，保障所有网络交互用户依据 AGPL-3.0 第 13 条免费获取当前运行版本的完整对应源代码。

---

## ⚡ 核心审计能力

**ShadowLens** 将静态扫描告警精确还原到具体文件、符号和跨文件调用链。导入仓库或 ZIP 后，平台为审计范围建立确定性代码索引，按风险调度审查切片，再对每条候选发现进行独立复核与验证，最终输出保留证据链、最小修复 diff、覆盖率与实际用量的专业报告。

| 核心能力 | ShadowLens 实现方式 | 模式 |
| :--- | :--- | :--- |
| **确定性代码智能** | Tree-sitter AST、SQLite FTS5、调用图与按需 LSP 导航，可选 Joern CPG 或 CodeQL 跨文件污点数据流分析 | Agent |
| **六阶段对抗式 Multi-Agent + HardGate** | HardGate 逐项核对源码引文，Critic 与 Verifier 独立复核与验证，Shared Blackboard 持久化候选与裁决 | Agent |
| **全仓聚合深扫与细粒度检查点** | 按风险合并相关文件审查，支持目标/排除范围，切片与复核检查点落盘支持自动重试与一键断点续跑 | Agent |
| **四格式专业报告导出** | 输出含证据链、最小修复 diff、切片覆盖率与用量的 Markdown / JSON / Daylight HTML / Daylight PDF 报告 | Agent |
| **四主题光学工作台与启动台** | 即开即用的 Optical Launchpad、Token 化仪表盘图表与 4 套即时切换主题（`Obsidian` / `Tactical` / `Arcade` / `Daylight`） | 通用 |
| **双层扩展隔离接口** | 可选外部提示词/规则包加载器与 Protocol v1 远程/Sidecar 引擎提供者（默认关闭） | Agent |
| **项目管理** | 支持 GitHub / GitLab / Gitea / Bitbucket / Gitblit 导入与 ZIP 上传，覆盖 10+ 编程语言 | 通用 |
| **即时分析与逐文件扫描** | 代码片段秒级诊断，或针对小型代码库执行逐文件 What-Why-How 五维扫描 | 通用 |
| **审计规则、提示词与 20+ 模型** | 内置 OWASP Top 10 与自定义规则集，中英文双语 UI，支持 20+ 模型供应商、本地 Ollama 与防 SSRF 自定义中转站 | 通用 |

---

## 🏗️ 系统架构

### 整体架构图

<div align="center">
<img src="docs/assets/README-show/架构图.png" alt="审计引擎架构图" width="90%">
</div>

### 🔄 六阶段审计工作流

| 阶段 | 输入、处理与输出 |
| :--- | :--- |
| 1. **Baseline** | CodeIndex 用 Tree-sitter 和 SQLite FTS5 建立 AST、符号索引与调用图。Docker 沙箱按语言运行离线 SAST（Semgrep、Bandit、Gitleaks、OSV-Scanner、Gosec、Cppcheck、PHPStan），可选接入外部规则包、Joern CPG 或 CodeQL。 |
| 2. **Architect** | 识别外部入口与鉴权、校验等防御机制，记录项目污点规范，提出优先审查的跨文件调用链切片。 |
| 3. **Parallel Hunt** | 按风险聚合切片，将范围内 100% 已识别的安全相关文件和 SAST 信号纳入计划。Hunter 并行使用 `submit_candidate_finding` 和 `complete_slice` 提交证据与分诊结果，经 HardGate 校验，并用自定义规则扩查变体。 |
| 4. **Critic** | 使用独立上下文复核候选，排除误报并校准严重性。同一文件的候选按顺序审查，避免并发复核时互判为重复项。 |
| 5. **Verifier** | 独立运行相关的沙箱回归测试（Tier B），或核对可跨文件追溯的静态证据链（Tier C）。确认时给出修复指南与最小修复 diff。 |
| 6. **Report** | 汇总安全评分、切片覆盖率和费用，导出 Markdown / JSON / HTML（转义不可信内容） / PDF（WeasyPrint 渲染）。 |

### 🛡️ 支持的漏洞类型

<table>
<tr>
<td>

| 漏洞类型 | 描述 |
|---------|------|
| `sql_injection` | SQL 注入 |
| `xss` | 跨站脚本攻击 |
| `command_injection` | 命令注入 |
| `path_traversal` | 路径遍历 |
| `ssrf` | 服务端请求伪造 |
| `xxe` | XML 外部实体注入 |

</td>
<td>

| 漏洞类型 | 描述 |
|---------|------|
| `insecure_deserialization` | 不安全反序列化 |
| `hardcoded_secret` | 硬编码密钥 |
| `weak_crypto` | 弱加密算法 |
| `authentication_bypass` | 认证绕过 |
| `authorization_bypass` | 授权绕过 |
| `idor` | 不安全直接对象引用 |

</td>
</tr>
</table>

### 📂 项目代码结构

```text
ShadowLens/
├── NOTICE                           # AGPL-3.0 第 5(a) 条修改声明与上游署名
├── LICENSE                          # 原始 GNU AGPL-3.0 许可证全文
├── backend/app/services/
│   ├── audit_engine/
│   │   ├── agents/                  # 角色分工与切片规划
│   │   ├── blackboard/              # 共享黑板与 HardGate 证据校验
│   │   ├── extensions/              # 可选数据平面规则包加载器与控制平面 Protocol v1 客户端
│   │   ├── intelligence/            # 代码索引、LSP 与 Layer B
│   │   ├── runtime/                 # 模型调用、工具协议与事件流
│   │   ├── sandbox/                 # 任务容器与镜像路由
│   │   ├── sast/                    # 离线扫描与信号归一化
│   │   └── tools/                   # 按角色提供的审计工具
│   └── llm/                         # 20+ 模型适配、路由与缓存
├── frontend/src/
│   ├── assets/brand/                # ShadowLens 光学光圈 SVG 标识与字标
│   ├── assets/styles/               # 四主题语义化 CSS Token 体系
│   └── pages/AgentAudit/            # 光学启动台与 V3 终端工作台
├── docker/sandbox/                  # 模块化沙箱镜像
├── examples/                        # 公开示例扩展包与 Sidecar 引擎最小示例
└── docs/
    └── architecture/
        └── extension-protocol.md    # 双层 AGPL-3.0 架构隔离与 Protocol v1 规范
```

延伸文档：[扩展协议与隔离架构](docs/architecture/extension-protocol.md) · [系统架构与文档索引](docs/ARCHITECTURE.md) · [引擎实现](docs/AGENT_AUDIT_ARCHITECTURE.md) · [Agent 审计指南](docs/AGENT_AUDIT.md)

---

## 📊 上游引擎基准评测与漏洞发现记录

ShadowLens 底层沿用上游 **[lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)** v4.0.x 确定性多智能体审计引擎。以下评测与 CVE 记录均由上游 DeepAudit 团队实测发布：

### OWASP BenchmarkJava v1.2（上游 DeepAudit v4.0.0）

**274 个分层抽样用例（OWASP 得分：93.0% · TPR：93.0% · FPR：0.0% · 精确率：100.0% · F1：96.4% · 8/11 类满分）**

| 用例类别 | CWE | TP | FN | FP | TN | TPR | FPR | 得分 |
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
| **总体（宏平均 / 微平均）** | | **132** | **10** | **0** | **132** | **93.0%** | **0.0%** | **93.0%** |

> *以上为上游 DeepAudit v4.0.0 实测数据（`standard` 引擎，`max_concurrency=12`，启用 Critic 与 Verifier，活跃耗时 35m 49s，经 OpenRouter 调用 `deepseek/deepseek-v4.1-flash-1017` 费用约 US$2.44）。上游 DeepAudit 团队成员 [@lintsinghua](https://github.com/lintsinghua) 与 [@ez-lbz](https://github.com/ez-lbz) 亦在 17 个知名开源项目中累计披露 55 个 CVE，详见 [CVEList.md](CVEList.md)。*

---

## 🔌 支持的 LLM 平台

<table>
<tr>
<td align="center" valign="top" width="33%">
<strong>国际与聚合平台</strong>
<p>
OpenAI · Anthropic Claude · Google Gemini<br/>
xAI · Mistral AI · Azure OpenAI<br/>
OpenRouter（多模型聚合与 Auto Router）<br/>
SiliconFlow · Groq · Together AI · Fireworks AI
</p>
</td>
<td align="center" valign="top" width="33%">
<strong>国内平台</strong>
<p>
DeepSeek（V4-Pro / V4.1-Flash）<br/>
通义千问（Qwen4-Max / Qwen3.8）<br/>
智谱 GLM（GLM-5.4 / GLM-5.3）<br/>
Moonshot Kimi · 文心一言 · MiniMax · 豆包
</p>
</td>
<td align="center" valign="top" width="33%">
<strong>本地部署与自定义中转站</strong>
<p>
<strong>Ollama</strong>（DeepSeek / Qwen / GLM / Llama）<br/>
<em>使用内网模型时，源码留在内网</em><br/>
<strong>OpenAI 兼容中转站</strong><br/>
<em>默认支持公网 HTTPS，内置 DNS/IP 防 SSRF 校验</em>
</p>
</td>
</tr>
</table>

详见 [LLM 平台与配置](docs/LLM_PROVIDERS.md)。

---

## 🚀 快速开始

### 方式一：克隆仓库并通过 Docker Compose 部署（推荐）

```bash
# 1. 克隆 ShadowLens 仓库
git clone https://github.com/XavierJu007/DeepAudit.git ShadowLens && cd ShadowLens

# 2. 配置环境变量
cp backend/env.example backend/.env
# 编辑 backend/.env：填写 SECRET_KEY（openssl rand -hex 32）、BOOTSTRAP_ADMIN_EMAIL、
# BOOTSTRAP_ADMIN_PASSWORD（12–72 UTF-8 字节）及 LLM API Key。
# 可选配置：SHADOWLENS_SOURCE_REPO_URL、SHADOWLENS_PACK_DIR、SHADOWLENS_REMOTE_ENGINE_URL。

# 3. 一键启动（首次启动会自动构建沙箱镜像，可能需要几分钟）
docker compose up -d
```

> 启动成功后访问 **http://localhost:3000** 登录体验。

> 🪟 **Windows 用户**：请参阅 [Windows 快速部署指南](docs/WINDOWS_DEPLOY.md)（Docker Desktop + PowerShell 全程步骤与常见问题）。

### 方式二：本地源码开发

环境要求：**Python 3.11+**、**Node.js 20+**、**PostgreSQL 15+**、**Docker**（用于沙箱）。

```bash
# 1. 启动基础设施服务
docker compose up -d redis db adminer

# 2. 启动后端
cd backend
cp env.example .env   # 填写 SECRET_KEY 与 BOOTSTRAP_ADMIN_*
uv sync && source .venv/bin/activate
alembic upgrade head
uvicorn app.main:app --reload

# 3. 启动前端（另开终端）
cd frontend
cp .env.example .env
pnpm install && pnpm dev

# 4. 构建基础沙箱镜像（在仓库根目录执行，Java/Go/C++ 等语言扩展可按需添加）
bash docker/sandbox/build.sh base
```

如需配置外部扩展包、独立 Sidecar 引擎或私有 Compose 覆盖文件（`docker-compose.private.yml`），请参阅 [docs/architecture/extension-protocol.md](docs/architecture/extension-protocol.md)。

---

## 📄 许可证、修改声明与上游致谢

- **开源协议：** 本项目整体遵循 **[GNU Affero General Public License v3.0（AGPL-3.0）](LICENSE)** 开源。
- **修改声明：** 依据 AGPL-3.0 第 5(a) 条的修改说明（修改日期 `2026-12-23`）详见 **[NOTICE](NOTICE)**。
- **对应源码（AGPL-3.0 第 13 条）：** [https://github.com/XavierJu007/DeepAudit](https://github.com/XavierJu007/DeepAudit)（可通过环境变量 `SHADOWLENS_SOURCE_REPO_URL` 按部署实例配置）。
- **上游项目：** 基于 **[lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)**（v4.0.5）二次开发，衷心感谢 [@lintsinghua](https://github.com/lintsinghua) 及 DeepAudit 社区贡献者的原创工作。

## 致谢

- **上游基础项目** — [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)
- **后端与模型** — [FastAPI](https://fastapi.tiangolo.com/), [LiteLLM](https://litellm.ai/)
- **代码分析** — [Tree-sitter](https://tree-sitter.github.io/tree-sitter/), [Semgrep](https://semgrep.dev/), [Bandit](https://bandit.readthedocs.io/), [Gitleaks](https://github.com/gitleaks/gitleaks), [OSV-Scanner](https://google.github.io/osv-scanner/), [ast-grep](https://ast-grep.github.io/), [Joern](https://joern.io/), [CodeQL](https://codeql.github.io/)
- **报告与前端** — [WeasyPrint](https://weasyprint.org/), [React](https://react.dev/), [Vite](https://vite.dev/), [Radix UI](https://www.radix-ui.com/), [TailwindCSS](https://tailwindcss.com/), [shadcn/ui](https://ui.shadcn.com/)

---

## ⚠️ 安全声明、隐私与免责条款

- **合法授权使用**：ShadowLens 仅供网络空间安全学术研究、教学学习及经合法授权的安全评估使用，严禁任何未经授权的漏洞测试、渗透测试或非法用途。
- **代码隐私与合规**：使用云端 LLM 服务商或中转站时，待审计代码片段将发送至所配置的模型端点；处理敏感或内部代码请使用本地模型（如 Ollama），并严格遵守数据保护与隐私法规。
- **漏洞上报责任**：发现任何安全漏洞请通过合法渠道负责任地上报，严禁利用漏洞从事非法活动。
- **免责声明**：使用者需对自身行为承担全部法律责任，维护者与上游作者不对任何因使用本项目产生的直接或间接损失负责。完整政策请参阅 [DISCLAIMER.md](DISCLAIMER.md) 与 [SECURITY.md](SECURITY.md)。
