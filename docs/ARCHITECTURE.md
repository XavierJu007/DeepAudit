# ShadowLens v27 系统架构

> 引擎调度细节见 [AGENT_AUDIT_ARCHITECTURE.md](AGENT_AUDIT_ARCHITECTURE.md)，CLI / 报告格式 / CI 门禁 / 抑制生命周期与告警配置见 [DELIVERABLES_AND_CI_GUIDE.md](DELIVERABLES_AND_CI_GUIDE.md)。历史全景导读保留于 [SHADOWLENS_ARCHITECTURE_OVERVIEW.md](architecture/SHADOWLENS_ARCHITECTURE_OVERVIEW.md)。

**ShadowLens v27** 基于 FastAPI + React + PostgreSQL/Redis 构建统一的多维度代码审计与 DevSecOps 治理平台，同时支持 `security`、`quality`、`performance` 与 `all` 四种审计域。新任务在数据库标记为 `engine_version="v2"`，v24–v27 **零 Alembic 迁移**（单头 `017_system_settings`，共 18 个迁移文件）。

## 总体架构与数据流

```mermaid
flowchart TD
    subgraph Entry["入口层 (Web / CLI / CI / MCP)"]
        UI["React 工作台 (Agent 审计 / 即时分析 / 治理总览)"]
        CLI["shadowlens_cli.py (audit / diff / sarif / pr-review / doctor / mcp-serve)"]
        MCP["MCP Server (stdio / HTTP JSON-RPC 2.0)"]
    end

    subgraph API["FastAPI 控制面 (backend/app/api/v1)"]
        TasksAPI["agent_tasks.py (/agent-tasks: 任务 / findings / diff / SARIF / 报告)"]
        ScanAPI["scan.py (/scan/instant: 3 域即时分析 + PDF)"]
        GovAPI["governance.py (/projects: suppressions / health-trend / reachable-sca / overview)"]
        AutoAPI["automation.py (webhooks / schedules / alert-channels / pr-review)"]
        LabAPI["observability_lab.py (telemetry-heatmap / benchmark-lab)"]
    end

    subgraph Core["审计与治理核心 (backend/app/services)"]
        Engine["Audit Engine v2 (audit_engine/: Phase 0-6 + Phase 4.5 隔离实境栈)"]
        VulnDB["vuln_db (iac_secrets 45 / semantic_rules 64 / v26 知识卡 14)"]
        SCA["reachable_sca.py + sbom_service.py (CycloneDX 1.5 VEX)"]
        SupStore["suppression_store.py (原子 JSON 抑制基线 + UTC 过期)"]
        Reports["报告引擎 (HTML v2 / PDF v2 / 16:9 Slides / CSV / Deliverable ZIP)"]
        Alerts["outbound_notify.py (DNS-pinned SSRF 防护告警)"]
        PRBot["pr_review_service.py (dry_run 默认 + Trusted API 白名单)"]
        Bench["benchmark_lab.py (v26 对抗语料 + delta_vs_prior)"]
    end

    subgraph Store["持久化与执行隔离"]
        PG["PostgreSQL (Alembic head: 017_system_settings)"]
        Redis["Redis (会话与协调)"]
        Docker["离线 Docker 沙箱 (base / jvm-go / native / deep / internal=True)"]
        JSON["原子 Sidecar (suppressions / alert_channels / automation_meta)"]
    end

    UI --> TasksAPI
    UI --> ScanAPI
    UI --> GovAPI
    UI --> LabAPI
    CLI --> TasksAPI
    CLI --> AutoAPI
    MCP --> TasksAPI
    TasksAPI --> Engine
    ScanAPI --> Engine
    Engine --> VulnDB
    Engine --> SCA
    Engine --> Docker
    TasksAPI --> Reports
    GovAPI --> SupStore
    GovAPI --> SCA
    TasksAPI --> SupStore
    AutoAPI --> Alerts
    AutoAPI --> PRBot
    LabAPI --> Bench
    TasksAPI --> PG
    API --> Redis
    SupStore --> JSON
    Alerts --> JSON
```

## 核心组件与职责

| 组件 | 核心能力 | 实现入口 |
| :--- | :--- | :--- |
| Audit Engine v2 | Phase 0 多维度侦察（`security`/`quality`/`performance`/`all`）、AST `quality_analyzer`（11 规则/7 类）与 `performance_analyzer`（11 规则/6 类）、Micro-repo 快速路径、自适应 Dual-Critic 与小仓跨切片合审（`should_use_adaptive_dual_critic` + `batch_across_slices`）、非安全/低危 Verifier Fast-Path、共享实境 HTTP 验证会话（`SharedVerifierAppSession` + cURL/Burp 证据升级 `tier_a_live_verified`）、自动 Red+Blue 补丁验证（`allow_script_red_blue=True`）、Phase 4.5 Docker 隔离实境复现与协议探针 | [pipeline.py](../backend/app/services/audit_engine/pipeline.py)、[agents/orchestrator.py](../backend/app/services/audit_engine/agents/orchestrator.py) |
| 规则与离线知识库 | `iac_secrets.py` 45 个规则 ID（35 `iac-*` + 10 `secret-*`，v26 新增 16 条 IaC）、`semantic_rules.py` 64 个 `sem-*` ID（含 C#/.NET 10、GraphQL 5、MCP/LLM/Agent/RAG 10、Rust 2 等；v26 新增 36 条）、`store.py` 14 张 `v26-*` 离线知识卡 | [vuln_db/](../backend/app/services/audit_engine/vuln_db/) |
| Reachable SCA 与 SBOM VEX | 离线优先解析依赖与源码 AST/import/符号调用，划分 `reachable_confirmed`、`imported_only`、`unreachable_dependency`，导出确定性 CycloneDX 1.5 JSON VEX（`exploitable` / `in_triage` / `not_affected` + `code_not_reachable`） | [reachable_sca.py](../backend/app/services/reachable_sca.py)、[sbom_service.py](../backend/app/services/sbom_service.py) |
| 3 域即时分析 | `POST /api/v1/scan/instant` 接收 `audit_domain`（`security`/`quality`/`performance`/`all`），并行叠加确定性 AST 规则与 LLM 指导，并将 `audit_domain` 透传给即时报告 PDF | [scan.py](../backend/app/api/v1/endpoints/scan.py) |
| 治理抑制与全局总览 | 原子 JSON 抑制基线（`false_positive`/`accepted_risk`/`wont_fix` + UTC `expires_at`），实时投影到 `findings`、`diff`、SARIF `suppressions`、报告、`health-trend` 与 `GET /api/v1/projects/overview/governance` | [suppression_store.py](../backend/app/services/suppression_store.py)、[governance.py](../backend/app/api/v1/endpoints/governance.py) |
| 出站告警与 PR 评审 | 5 类渠道（`feishu`/`dingtalk`/`slack`/`wecom`/`generic`），`validate_outbound_webhook_url` + `build_pinned_public_transport`（DNS 单次解析并固定 IP，屏蔽私网/回环/保留/CGNAT `100.64.0.0/10`）；GitHub/GitLab `suggestion` 行内评审默认 `dry_run=True` 与 `only_new=True`，强制校验 `SHADOWLENS_TRUSTED_PR_API_BASES` | [outbound_notify.py](../backend/app/services/outbound_notify.py)、[pr_review_service.py](../backend/app/services/pr_review_service.py) |
| 出版级多格式报告 | Markdown、JSON、交互式离线 HTML v2（双主题、SVG 矩阵/评分环、Pygments diff、补丁验证徽章、严格 CSP）、WeasyPrint PDF v2（`_PUBLICATION_TEMPLATE` + 补丁验证标签）、16:9 离线管理层幻灯片、UTF-8 BOM 防公式注入 CSV（含 `patch_status` 列）、确定性 Deliverable ZIP（`07_fixes.patch` 标注已验证/未验证补丁及 SHA-256 `README.txt`） | [html_report_generator.py](../backend/app/services/html_report_generator.py)、[report_generator.py](../backend/app/services/report_generator.py)、[executive_slide_generator.py](../backend/app/services/executive_slide_generator.py)、[deliverable_bundle.py](../backend/app/services/deliverable_bundle.py) |
| 对抗式 BenchmarkLab | `corpus_v26_adversarial.py` 跨 5 语言驱动 7 个真实分析器（`tp=51, fn=0, tn=20, fp=0, f1=1.0`），输出 `BenchmarkRunResponse.v26_adversarial` 与 `delta_vs_prior`；含 8 文件 `build_v26_live_redteam_zip` | [benchmark_lab.py](../backend/app/services/audit_engine/benchmark_lab.py)、[observability_lab.py](../backend/app/api/v1/endpoints/observability_lab.py) |

> **报告端点接线说明**：在基线提交 `785bd90` 上，`GET /api/v1/agent-tasks/{task_id}/report` 已暴露 `markdown`、`json`、`pdf`、`html`；`slides`、`csv`、`bundle` 三个生成服务已就绪于 `backend/app/services/`，正由 Wave 2 报告接线任务统一接入该端点。

## 数据模型与零迁移演进

- **PostgreSQL（单头 `017_system_settings`）**：`agent_tasks`、`audit_slices`、`audit_sast_signals`、`audit_blackboard_notes`、`agent_findings`、`agent_events`、`agent_tree_nodes`、`agent_checkpoints` 等核心表在 v24–v26 期间保持 **zero Alembic migrations**。
- **原子 JSON Sidecar**：项目抑制基线（`SHADOWLENS_SUPPRESSION_DIR`）、告警渠道（`SHADOWLENS_ALERT_CHANNELS_DIR`）与自动化元数据（`SHADOWLENS_AUTOMATION_META_DIR`）采用临时文件 + `fsync` + `os.replace` 原子写入与密钥加密/脱敏。
- **Modular Docker Sandbox**：标准引擎按语言路由至 `base`、`jvm-go` 或 `native` 镜像，`deep_joern`/`deep_codeql` 路由至 `deep` 镜像；Phase 4.5 实境复现使用独立 `internal=True` 桥接网络，无公网出站与宿主机挂载。

## 关键安全边界

- **SSRF 与出站传输**：所有告警 Webhook 与 PR API 回调仅允许 `https://`，禁用内嵌凭据、`localhost`/`.local`/`.internal` 及私有/回环/链路本地/保留/未指定/CGNAT（`100.64.0.0/10`）地址，并使用 `build_pinned_public_transport`（`trust_env=False`）防 DNS rebinding。
- **报告内容安全**：HTML v2 与 Slides 强制 `HTML_REPORT_CSP`（`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;`）与 `X-Content-Type-Options: nosniff`，零外链、全字段 XSS 转义与密钥脱敏；PDF 模板转义 CSS `@page` running string；CSV 写入 UTF-8 BOM 并对 `= + - @ \t \r` 开头单元格加 `'` 前缀防公式注入。
- **租户与 RBAC**：所有项目任务、抑制规则、报告导出、告警渠道与 PR 评审均按项目归属授权；LLM / Sidecar 出站经过 [services/masking/](../backend/app/services/masking/)。

## 文档索引

| 场景 | 文档 |
| :--- | :--- |
| CLI、7 种交付物格式、CI 门禁、抑制生命周期与告警配置 | [DELIVERABLES_AND_CI_GUIDE.md](DELIVERABLES_AND_CI_GUIDE.md) |
| Agent 引擎多域调度、快速路径、Critic 分层与基准数据 | [AGENT_AUDIT_ARCHITECTURE.md](AGENT_AUDIT_ARCHITECTURE.md) |
| 创建、观察与恢复审计 | [AGENT_AUDIT.md](AGENT_AUDIT.md) |
| AGPL-3.0 扩展隔离协议 | [extension-protocol.md](architecture/extension-protocol.md) |
| 历史架构全景导读（v14 基线） | [SHADOWLENS_ARCHITECTURE_OVERVIEW.md](architecture/SHADOWLENS_ARCHITECTURE_OVERVIEW.md) |
| 部署、配置、工具与排查 | [DEPLOYMENT.md](DEPLOYMENT.md)、[CONFIGURATION.md](CONFIGURATION.md)、[LLM_PROVIDERS.md](LLM_PROVIDERS.md)、[SECURITY_TOOLS_SETUP.md](SECURITY_TOOLS_SETUP.md)、[AGENT_DEPLOYMENT_CHECKLIST.md](AGENT_DEPLOYMENT_CHECKLIST.md)、[FAQ.md](FAQ.md) |
| 历史论文设计归档 | [PAPER_ARCHITECTURE.md](PAPER_ARCHITECTURE.md) |
