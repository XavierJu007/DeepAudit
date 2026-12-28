# ShadowLens - Precision Multi-Agent AI Code Security Audit Platform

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
  <strong>English</strong> | <a href="README_CN.md">简体中文</a> | <a href="README_JA.md">日本語</a>
</p>

</div>

> [!NOTE]
> **Upstream Attribution & GNU AGPL-3.0 Compliance:** **ShadowLens** is a modified derivative work based on [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit) (`v4.0.5`), licensed as a whole under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE). See [NOTICE](NOTICE) for the Section 5(a) modification summary (dated `2026-12-23`) and Corresponding Source details.

---

## ✨ What's New in ShadowLens

ShadowLens builds directly on DeepAudit's deterministic code intelligence and 6-phase adversarial multi-agent engine, adding an optical-precision visual design system, built-in AGPL-3.0 compliance transparency, and optional dual-layer extension isolation:

### 🎨 4-Theme Semantic Design System

Governed by a single `data-theme` source of truth with WCAG-AA verified HSL design tokens, instant zero-FOUC theme loading, and CSS-token-driven charts across the entire platform:

| Theme | Key | Visual Direction |
| :--- | :--- | :--- |
| **Nixie Analog Precision** *(default)* | `nixie` | Warm bakelite & brushed brass workbench with glowing Nixie tube chronometer |
| **Stealth Tactical HUD** | `tactical` | Stealth midnight radar HUD with crisp ice-cyan telemetry cues |
| **Midnight Arcade** | `arcade` | Midnight arcade palette with tactile shadows & pixel display accents |
| **Daylight Precision** | `daylight` | High-contrast editorial light canvas aligned with print PDF/HTML reports |

### 🧩 Dual-Layer AGPL-3.0 Architectural Isolation

ShadowLens provides clean, **off-by-default** extension boundaries so operators can plug in external packs or independent audit engines without tangling private deployment assets with the core AGPL-3.0 codebase. Full protocol specification: **[docs/architecture/extension-protocol.md](docs/architecture/extension-protocol.md)**.

- **Data Plane — External Prompt & SAST Rule Pack Loader (`SHADOWLENS_PACK_DIR`):**
  - Load external role prompt overrides (`append` / `replace`) and Semgrep / ast-grep YAML rule sets from an external directory (`pack.yaml`) with strict path containment.
  - Enforces strict anti-leak invariants: external system prompts are redacted to `[EXTERNAL_PROMPT_REDACTED]` before checkpoint persistence, rule IDs can be masked to opaque identifiers, and staged sandbox rules are removed in a `finally` block.
- **Control Plane — Arm's-Length Remote / Sidecar Audit Engine (`SHADOWLENS_REMOTE_ENGINE_URL`):**
  - Delegate audit runs to an independent HTTP/SSE engine service implementing **ShadowLens Engine Protocol v1** (`/v1/health`, `/v1/audits`, `/v1/audits/{run_id}/events`, `/v1/audits/{run_id}/cancel`, `/v1/audits/{run_id}/result`) over generic JSON/SSE contracts, with optional local HardGate verification (`SHADOWLENS_REMOTE_VERIFY_HARDGATE`).
- **Local Override Hygiene:** `.shadowlens-local/`, `docker-compose.private.yml`, and `*.private.env` are ignored in `.gitignore` by default.

### 🛡️ Reversible LLM Egress Masking (`Privacy Plane`)

Before prompts or tool outputs leave ShadowLens for an external LLM endpoint, the built-in Privacy Plane deterministically masks credentials, private keys, authorization headers, webhook URLs, and optional PII / custom terms with scoped placeholders (or optional format-preserving stand-ins), then restores them transparently in non-streaming responses, streaming `token` / `reasoning` deltas, and tool-call JSON arguments without persisting raw values in audit logs or reports:

- **Live Preview:** Test masking rules locally via `POST /api/v1/config/masking-preview` (`Cache-Control: no-store`, 32 KB limit, zero outbound LLM call).
- **Operator Controls:**

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `SHADOWLENS_MASKING_MODE` | `default` | Policy mode: `default` (user-configurable), `force` (locked on; secrets cannot be bypassed), or `disabled` (forced off). |
| `SHADOWLENS_MASKING_FORCE_PII` | `false` | When `true`, forces PII categories (email, phone, ID card, bank card) on regardless of user settings. |
| `SHADOWLENS_MASKING_ALLOW_LOCAL_BYPASS` | `false` | When `true`, lets users skip masking for trusted local LLM endpoints (ignored in `force` mode). |
| `SHADOWLENS_MASKING_ALLOW_CUSTOM_REGEX` | `false` | When `true`, permits user-defined `extraPatterns` regex rules with safety validation. |

### 📜 Built-in AGPL-3.0 Source & Legal Transparency

- Exposes runtime branding & AGPL-3.0 compliance metadata (`appName`, `license`, `sourceRepoUrl`, `upstreamRepoUrl`) via `GET /api/v1/config/defaults`.
- Displays a prominent `AGPL-3.0 · Source` entry and interactive Legal & Corresponding Source dialog in the web interface so remote network users can inspect attribution and obtain Corresponding Source per AGPL-3.0 Section 13.

---

## ⚡ Core Audit Capabilities

**ShadowLens** connects static scanner signals to the exact files, symbols, and cross-file call paths that prove or refute them. Import a Git repository or ZIP archive to index the codebase deterministically, schedule risk-weighted audit slices, and validate every candidate finding through independent review and verification.

| Capability | How ShadowLens Delivers It | Mode |
| :--- | :--- | :--- |
| **Deterministic Code Intelligence** | Tree-sitter AST, SQLite FTS5, call graph, and on-demand LSP navigation, with optional Joern CPG or CodeQL cross-file data-flow analysis | Agent |
| **6-Phase Adversarial Multi-Agent Engine** | HardGate validates every citation against actual source; Critic and Verifier assess evidence independently via a Shared Blackboard | Agent |
| **Full-Repo Coalescing & Checkpoints** | Groups related files by risk, supports target/exclude scopes, and persists slice/review checkpoints for automatic retry or one-click resume | Agent |
| **Four Report Formats** | Export findings with evidence chains, remediation diffs, coverage, and cost in Markdown / JSON / Daylight HTML / Daylight PDF | Agent |
| **4-Theme Optical Workbench & Launchpad** | Instant Optical Launchpad, CSS-token Dashboard charts, and 4 switchable themes (`Nixie` / `Tactical` / `Arcade` / `Daylight`) | General |
| **Dual-Layer Extension Isolation** | Optional external prompt/rule pack loader and Protocol v1 remote/sidecar engine provider (disabled by default) | Agent |
| **Reversible LLM Egress Masking** | Privacy Plane masks secrets, private keys, auth headers, webhooks, and optional PII / custom terms before LLM calls and restores them across text, streams, and tool JSON | General |
| **Project Management** | GitHub / GitLab / Gitea / Bitbucket / Gitblit import, ZIP upload, multi-project workspace, 10+ programming languages | General |
| **Instant Analysis & File-by-File Scan** | Paste snippets for second-level checks, or run targeted file-by-file scans with What-Why-How analysis | General |
| **Audit Rules, Prompts & 20+ LLMs** | Built-in OWASP Top 10 & custom rule sets, bilingual EN/ZH UI, 20+ LLM providers, Ollama, and SSRF-protected OpenAI-compatible relays | General |

---

## 🏗️ System Architecture

### Architecture Diagram

<div align="center">
<img src="docs/assets/README-show/架构图.png" alt="Audit Engine Architecture Diagram" width="90%">
</div>

### 🔄 6-Phase Audit Workflow

| Phase | Work and Output |
| :--- | :--- |
| 1. **Baseline** | CodeIndex builds a Tree-sitter AST index, SQLite FTS5 search index, and call graph. The Docker sandbox runs offline SAST tools by language (Semgrep, Bandit, Gitleaks, OSV-Scanner, Gosec, Cppcheck, PHPStan) plus optional external rules, Joern CPG, or CodeQL. |
| 2. **Architect** | Maps external entrypoints and defenses (access checks, validators), records the project taint specification, and proposes high-priority slices along cross-file call chains. |
| 3. **Parallel Hunt** | Coalesces slices by risk to cover 100% of identified security-relevant files and SAST signals in scope. Parallel Hunters submit evidence via `submit_candidate_finding` and `complete_slice`, validated by HardGate, and sweep variants with custom rules. |
| 4. **Critic** | Reviews candidates in a fresh context, eliminates false positives, and calibrates severity. Candidates in the same file are reviewed sequentially to prevent conflicting duplicate rejections. |
| 5. **Verifier** | Independently runs a sandbox regression test (Tier B) or substantiates a traceable cross-file static evidence chain (Tier C), producing remediation guidance and a minimal fix diff. |
| 6. **Report** | Summarizes security score, slice coverage, and token cost, exporting Markdown / JSON / HTML (escaped) / PDF (WeasyPrint). |

### 🛡️ Supported Vulnerability Types

<table>
<tr>
<td>

| Vulnerability Type | Description |
|---------|------|
| `sql_injection` | SQL injection |
| `xss` | Cross-site scripting |
| `command_injection` | Command injection |
| `path_traversal` | Path traversal |
| `ssrf` | Server-side request forgery |
| `xxe` | XML external entity injection |

</td>
<td>

| Vulnerability Type | Description |
|---------|------|
| `insecure_deserialization` | Insecure deserialization |
| `hardcoded_secret` | Hardcoded secrets |
| `weak_crypto` | Weak cryptography |
| `authentication_bypass` | Authentication bypass |
| `authorization_bypass` | Authorization bypass |
| `idor` | Insecure direct object reference |

</td>
</tr>
</table>

### 📂 Project Structure

```text
ShadowLens/
├── NOTICE                           # AGPL-3.0 Section 5(a) modification notice & attribution
├── LICENSE                          # Verbatim GNU AGPL-3.0 license
├── backend/app/services/
│   ├── audit_engine/
│   │   ├── agents/                  # Roles and slice planning
│   │   ├── blackboard/              # Shared state and HardGate validation
│   │   ├── extensions/              # Optional Data Plane pack loader & Control Plane Protocol v1 client
│   │   ├── intelligence/            # Code index, LSP, and Layer B
│   │   ├── runtime/                 # Model calls, tool protocol, and events
│   │   ├── sandbox/                 # Task containers and image routing
│   │   ├── sast/                    # Offline scanners and signal normalization
│   │   └── tools/                   # Role-scoped audit tools
│   └── llm/                         # 20+ provider adapters, routing, and caching
├── frontend/src/
│   ├── assets/brand/                # ShadowLens optical aperture SVG mark & wordmark
│   ├── assets/styles/               # 4-theme semantic CSS token architecture
│   └── pages/AgentAudit/            # Optical Launchpad & V3 terminal workbench
├── docker/sandbox/                  # Modular sandbox images
├── examples/                        # Public sample extension pack & sidecar engine stub
└── docs/
    └── architecture/
        └── extension-protocol.md    # Dual-layer AGPL-3.0 isolation & Protocol v1 spec
```

Further reading: [Extension Protocol & Isolation Architecture](docs/architecture/extension-protocol.md) · [System Architecture](docs/ARCHITECTURE.md) · [Audit Engine Internals](docs/AGENT_AUDIT_ARCHITECTURE.md) · [Agent Audit Guide](docs/AGENT_AUDIT.md)

---

## 📊 Upstream Engine Benchmark & Track Record

ShadowLens inherits the deterministic v4.0.x audit engine developed by upstream **[lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)**. The following benchmark evaluation and CVE disclosures were published by the upstream DeepAudit team:

### OWASP BenchmarkJava v1.2 (Upstream DeepAudit v4.0.0)

**274 stratified cases (Macro Youden's J: 93.0% · TPR: 93.0% · FPR: 0.0% · Precision: 100.0% · F1: 96.4% · 8/11 CWE categories at 100.0%)**

| Category | CWE | TP | FN | FP | TN | TPR | FPR | Score |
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
| **Overall (macro / micro)** | | **132** | **10** | **0** | **132** | **93.0%** | **0.0%** | **93.0%** |

> *Upstream benchmark run by DeepAudit v4.0.0 (`standard` engine, `max_concurrency=12`, Critic + Verifier enabled, 35m 49s, ~US$2.44 via OpenRouter `deepseek/deepseek-v4.1-flash-1017`). Upstream DeepAudit also reported 55 CVE disclosures across 17 open-source projects by [@lintsinghua](https://github.com/lintsinghua) and [@ez-lbz](https://github.com/ez-lbz); see [CVEList.md](CVEList.md).*

---

## 🔌 Supported LLM Platforms

<table>
<tr>
<td align="center" valign="top" width="33%">
<strong>International &amp; Aggregators</strong>
<p>
OpenAI · Anthropic Claude · Google Gemini<br/>
xAI · Mistral AI · Azure OpenAI<br/>
OpenRouter (multi-model &amp; Auto Router)<br/>
SiliconFlow · Groq · Together AI · Fireworks AI
</p>
</td>
<td align="center" valign="top" width="33%">
<strong>China Platforms</strong>
<p>
DeepSeek (V4-Pro / V4.1-Flash)<br/>
Tongyi Qwen (Qwen4-Max / Qwen3.8)<br/>
Zhipu GLM (GLM-5.4 / GLM-5.3)<br/>
Moonshot Kimi · Baidu Wenxin · MiniMax · Doubao
</p>
</td>
<td align="center" valign="top" width="33%">
<strong>Local &amp; Custom Relays</strong>
<p>
<strong>Ollama</strong> (DeepSeek / Qwen / GLM / Llama)<br/>
<em>Source code stays on-premises</em><br/>
<strong>OpenAI-Compatible Relays</strong><br/>
<em>Public HTTPS with DNS/IP SSRF protection</em>
</p>
</td>
</tr>
</table>

See [LLM Provider Configuration](docs/LLM_PROVIDERS.md) for model routing, reasoning effort, and prompt caching configuration.

---

## 🚀 Quick Start

### Option 1: Clone and Deploy with Docker Compose (Recommended)

```bash
# 1. Clone ShadowLens
git clone https://github.com/XavierJu007/DeepAudit.git ShadowLens && cd ShadowLens

# 2. Configure environment variables
cp backend/env.example backend/.env
# Set SECRET_KEY (openssl rand -hex 32), BOOTSTRAP_ADMIN_EMAIL,
# BOOTSTRAP_ADMIN_PASSWORD (12–72 UTF-8 bytes), and your LLM API key.
# Optional: set SHADOWLENS_SOURCE_REPO_URL, SHADOWLENS_PACK_DIR, or SHADOWLENS_REMOTE_ENGINE_URL.

# 3. Start all services (first start builds the sandbox image and may take a few minutes)
docker compose up -d
```

> Once started, open **http://localhost:3000** to sign in.

> 🪟 **Windows users**: see [Windows Quick Deployment Guide](docs/WINDOWS_DEPLOY.md) (Docker Desktop + PowerShell steps and troubleshooting).

### Option 2: Local Source Development

Requirements: **Python 3.11+**, **Node.js 20+**, **PostgreSQL 15+**, and **Docker** (for the sandbox).

```bash
# 1. Start infrastructure services
docker compose up -d redis db adminer

# 2. Start the backend
cd backend
cp env.example .env   # Configure SECRET_KEY and BOOTSTRAP_ADMIN_*
uv sync && source .venv/bin/activate
alembic upgrade head
uvicorn app.main:app --reload

# 3. Start the frontend (in a new terminal)
cd frontend
cp .env.example .env
pnpm install && pnpm dev

# 4. Build the base sandbox image (from repository root; language extensions optional)
bash docker/sandbox/build.sh base
```

For optional external packs, remote/sidecar audit engines, and private Compose overrides (`docker-compose.private.yml`), see [docs/architecture/extension-protocol.md](docs/architecture/extension-protocol.md).

---

## 📄 License, Notice & Upstream Attribution

- **License:** ShadowLens is open-sourced under the **[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE)**.
- **Modification Notice:** See **[NOTICE](NOTICE)** for the prominent modification notice dated `2026-12-23` pursuant to AGPL-3.0 Section 5(a).
- **Corresponding Source (AGPL-3.0 Section 13):** [https://github.com/XavierJu007/DeepAudit](https://github.com/XavierJu007/DeepAudit) (configurable per deployment via `SHADOWLENS_SOURCE_REPO_URL`).
- **Upstream Project:** Derived from **[lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)** (v4.0.5), originally created by [@lintsinghua](https://github.com/lintsinghua) and DeepAudit contributors.

## Acknowledgements

- **Upstream Foundation** — [lintsinghua/DeepAudit](https://github.com/lintsinghua/DeepAudit)
- **Backend & Models** — [FastAPI](https://fastapi.tiangolo.com/), [LiteLLM](https://litellm.ai/)
- **Code Analysis** — [Tree-sitter](https://tree-sitter.github.io/tree-sitter/), [Semgrep](https://semgrep.dev/), [Bandit](https://bandit.readthedocs.io/), [Gitleaks](https://github.com/gitleaks/gitleaks), [OSV-Scanner](https://google.github.io/osv-scanner/), [ast-grep](https://ast-grep.github.io/), [Joern](https://joern.io/), [CodeQL](https://codeql.github.io/)
- **Reporting & Frontend** — [WeasyPrint](https://weasyprint.org/), [React](https://react.dev/), [Vite](https://vite.dev/), [Radix UI](https://www.radix-ui.com/), [TailwindCSS](https://tailwindcss.com/), [shadcn/ui](https://ui.shadcn.com/)

---

## ⚠️ Security, Compliance & Disclaimer

- **Authorized Use Only:** ShadowLens is intended strictly for cybersecurity research, education, and authorized security assessments. Unauthorized vulnerability testing, penetration testing, or illegal use is strictly prohibited.
- **Code Privacy:** When using cloud LLM providers or relays, analyzed code snippets are sent to the configured provider endpoint. Use local models (such as Ollama) for sensitive or proprietary codebases, and comply with applicable data-protection laws.
- **Responsible Disclosure:** Report any discovered security vulnerabilities responsibly through legitimate channels and never exploit them unlawfully.
- **Disclaimer:** Users bear full legal responsibility for their actions; the maintainers and upstream authors assume no liability for any direct or indirect damages arising from use of this project. For full policies, see [DISCLAIMER.md](DISCLAIMER.md) and [SECURITY.md](SECURITY.md).
