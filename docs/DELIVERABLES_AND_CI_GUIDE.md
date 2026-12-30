# ShadowLens v27 交付物、报告与 CI/CD 集成指南

本指南面向研发与安全工程团队，覆盖 `shadowlens` CLI、全部 7 种报告/交付物格式、治理抑制生命周期、SARIF 2.1.0 `suppressions`、可达性 SCA / CycloneDX 1.5 VEX，以及 SSRF 安全的出站告警与 PR 行内评审配置。

## 1. CLI 快速上手

入口脚本：[scripts/shadowlens_cli.py](../scripts/shadowlens_cli.py)（实现位于 [backend/app/cli/shadowlens_cli.py](../backend/app/cli/shadowlens_cli.py)）。

通用环境变量：
- `SHADOWLENS_URL`（或 `SHADOWLENS_API_URL`）：API 根地址，例如 `https://shadowlens.example.com`
- `SHADOWLENS_TOKEN`（或 `SHADOWLENS_API_TOKEN`）：Bearer 访问令牌

退出码约定：**`0`** 通过 / 成功，**`1`** 参数或运行时错误，**`2`** 安全/回归门禁失败（`diff --fail-on` 与 `sarif`）。

| 子命令 | 典型用法 | 核心参数 |
| :--- | :--- | :--- |
| `audit` | `python scripts/shadowlens_cli.py audit --project-id <id> --audit-domain all --sarif-out out.sarif.json` | `--audit-domain {security,quality,performance,all}`、`--profile {quick,standard,deep,ensemble}`、`--engine-mode {standard,deep_joern,deep_codeql}`、`--branch`、`--diff-base`、`--no-wait`、`--timeout 1800`、`--json` |
| `diff` | `python scripts/shadowlens_cli.py diff --task-id <head> --baseline-task-id <base> --fail-on critical,high --summary-md diff.md` | `--task-type {agent,audit}`、`--fail-on`、`--max-count 0`、`--summary-md`、`--json` |
| `sarif` | `python scripts/shadowlens_cli.py sarif out.sarif.json --fail-on critical,high --max-count 0 --summary-md gate.md` | 离线校验本地 SARIF 2.1.0；自动忽略 `suppressions[].status == "accepted"` 的发现 |
| `pr-review` | `python scripts/shadowlens_cli.py pr-review --task-id <id> --provider github --repo org/app --pr 42 --commit-sha <sha>` | 默认 **dry-run**；加 `--post` 才真实发布评论；`--all-active` 关闭仅新增过滤；`--post-status` 同步提交状态；`--api-base`、`--max-comments 20` |
| `doctor` | `python scripts/shadowlens_cli.py doctor --local --json` | `--local` 本地调用 `collect_runtime_health()`；`--cleanup-sandboxes` 清理孤立沙箱容器/卷/临时目录 |
| `mcp-serve` | `python scripts/shadowlens_cli.py mcp-serve --base-url https://shadowlens.example.com --timeout 60` | 启动 MCP JSON-RPC 2.0 stdio 桥接器（转发至 `/api/v1/mcp`） |

```mermaid
flowchart TD
    CI["CI/CD Runner"] --> CLI1["shadowlens audit --audit-domain all --sarif-out out.sarif.json"]
    CLI1 --> Gate1["shadowlens sarif out.sarif.json --fail-on critical,high"]
    CLI1 --> Diff["shadowlens diff --task-id HEAD --baseline-task-id BASE --fail-on critical,high"]
    Gate1 -->|"exit 0 / 2"| Status["门禁结果 (忽略 accepted suppressions)"]
    Diff -->|"exit 0 / 2"| Status
    CLI1 --> PR["shadowlens pr-review (默认 dry_run=True; --post 发布 suggestion)"]
    PR --> Allow["allowlist: SHADOWLENS_TRUSTED_PR_API_BASES"]
```

## 2. 全部 7 种报告与交付物格式

API 入口：`GET /api/v1/agent-tasks/{task_id}/report?format=<fmt>&locale=zh|en`（基线 `785bd90` 已暴露 `markdown` / `json` / `pdf` / `html`；`slides` / `csv` / `bundle` 服务模块已在 `backend/app/services/` 就绪，由 Wave 2 接线任务接入该端点）。

| `format` | 产物与内容 | 实现模块 |
| :--- | :--- | :--- |
| `markdown` | 结构化文字审计报告，便于归档与贴入 Issue/Wiki | [agent_tasks.py](../backend/app/api/v1/endpoints/agent_tasks.py) / [task_markdown_report.py](../backend/app/services/task_markdown_report.py) |
| `json` | 机器可读的任务摘要、发现列表与元数据 | [agent_tasks.py](../backend/app/api/v1/endpoints/agent_tasks.py) |
| `html` | **交互式离线 HTML v2**：Light Paper / Obsidian Dark 切换（`sessionStorage` + `prefers-color-scheme`）、SVG 评分环与严重度×维度矩阵、OWASP Top 10 / 质量与性能热点柱图、Reachable SCA 降噪条、P0/P1/P2 修复路线图、粘性目录与多维筛选、验证层级与补丁验证状态徽章（`patch_verified` / `patch_failed` / `patch_apply_error` / `inconclusive`）、Pygments `DiffLexer` 着色补丁、一键复制定位/Patch/cURL/Burp、可折叠抑制附录 | [html_report_generator.py](../backend/app/services/html_report_generator.py) |
| `pdf` | **WeasyPrint PDF v2（`_PUBLICATION_TEMPLATE`）**：封面（徽章 + SVG 评分环 + KPI）、`target-counter` 自动目录、SVG 矩阵与 OWASP/热点图、Reachable SCA 表格、P0/P1/P2 路线图、`break-inside: avoid` 发现卡片（含补丁验证状态标签）与抑制附录（宿主需具备 glib/pango/cairo，即 `libgobject-2.0-0`） | [report_generator.py](../backend/app/services/report_generator.py) |
| `slides` | **16:9 离线管理层幻灯片**：默认 5 页（`audit_domain="all"` 且同时含 SCA 与热点数据时 6 页），键盘翻页（`ArrowLeft`/`ArrowRight`/`Space`/`Home`/`End`）、网格总览（`G`/`Esc`）、浅/深主题与 `@page { size: 297mm 167mm; margin: 0; }` 打印样式 | [executive_slide_generator.py](../backend/app/services/executive_slide_generator.py) |
| `csv` | **UTF-8 BOM 修复跟踪表**（`\xef\xbb\xbf`）：含 `active` 与 `suppressed` 记录、优先级、维度、严重度、CWE/OWASP、验证层级、抑制原因、到期时间与末尾 `patch_status` 补丁验证状态列 | [deliverable_bundle.py](../backend/app/services/deliverable_bundle.py) |
| `bundle` | **确定性一键交付 ZIP**（固定时间戳 `(2026, 1, 1, 0, 0, 0)`，含 `SHA-256` 清单） | [deliverable_bundle.py](../backend/app/services/deliverable_bundle.py) |

### Deliverable ZIP 清单

- `01_interactive_report.html` — 交互式离线 HTML v2 报告
- `02_executive_report.pdf` — WeasyPrint PDF v2（可选；环境缺少原生库时省略）
- `03_executive_slides.html` — 16:9 离线管理层幻灯片
- `04_audit_report.md` — Markdown 审计报告
- `05_findings.sarif.json` — SARIF 2.1.0（含 `suppressions`）
- `06_remediation_tracker.csv` — UTF-8 BOM 修复跟踪 CSV
- `07_fixes.patch` — 合并统一补丁（可选；仅在存在非空修复 diff 时生成；存在 `patch_verification` 状态时自动附带已验证/未验证统计头部注释与逐条状态标记）
- `08_sbom.cdx.json` — CycloneDX 1.5 JSON SBOM + VEX（可选；工作区可用时生成）
- `README.txt` — 包内全部文件说明与 `SHA-256` 校验摘要

### 交付物安全保障

- **严格 CSP 与零外链**：HTML v2 与 Slides 响应附加 `X-Content-Type-Options: nosniff` 与 `HTML_REPORT_CSP`（`default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:;`），仅含 2 个 `<script>` 标签（JSON 数据块 + 纯离线交互逻辑），零外部 CDN/字体请求。
- **XSS / CSS 注入与密钥脱敏**：所有报告统一转义不可信文本、对 PDF `@page` running string 执行 CSS 转义，并通过 `redact_secrets` 脱敏凭据与 Token。
- **CSV 公式注入中和**：`build_findings_csv` 在脱敏后对以 `=`、`+`、`-`、`@`、`\t`、`\r` 开头的单元格统一前置单引号 `'`。

## 3. 治理抑制生命周期与 SARIF 2.1.0 `suppressions`

[suppression_store.py](../backend/app/services/suppression_store.py) 按项目将基线规则原子写入 `SHADOWLENS_SUPPRESSION_DIR`（默认 `backend/data/suppressions/<slug>.json`），支持状态：

- `false_positive`（误报）
- `accepted_risk`（风险接受）
- `wont_fix`（暂不修复）
- 可选 `expires_at`：ISO-8601 UTC 时间戳，到期后规则自动失效（`is_suppression_active` 返回 `False`），发现重新出现在活跃视图与 CI 门禁中。

API 端点（挂载于 `/api/v1/projects`）：

- `GET /api/v1/projects/{project_id}/suppressions` — 查看抑制规则（支持筛选活跃项）
- `POST /api/v1/projects/{project_id}/suppressions` — 创建抑制规则（指定指纹、`status`、`reason`、可选 `expires_at`）
- `DELETE /api/v1/projects/{project_id}/suppressions/{rule_id}` — 撤销抑制规则
- `GET /api/v1/projects/{project_id}/health-trend` — 项目健康趋势（实时应用抑制基线）
- `GET /api/v1/projects/overview/governance` — 跨项目治理总览（活跃/抑制统计、降噪率、维度/严重度分布、Reachable SCA 摘要、Top 优先级发现）

**SARIF 2.1.0 导出**（`GET /api/v1/agent-tasks/{task_id}/export/sarif`）：命中的活跃抑制规则写入对应 result 的 `suppressions` 字段，同时保留在文件内供审计溯源，`shadowlens sarif` 与 GitHub Code Scanning 均按已接受状态忽略门禁计数：

```json
"suppressions": [
  {
    "kind": "external",
    "status": "accepted",
    "justification": "Accepted internal-only fixture until 2027-01-31"
  }
]
```

## 4. Reachable SCA 与 CycloneDX 1.5 VEX

端点：`GET /api/v1/projects/{project_id}/reachable-sca`；实现：[reachable_sca.py](../backend/app/services/reachable_sca.py)、[sbom_service.py](../backend/app/services/sbom_service.py)。

| ShadowLens 可达性状态 | 判定含义 | CycloneDX 1.5 VEX `analysis.state` | `analysis.justification` |
| :--- | :--- | :--- | :--- |
| `reachable_confirmed` | 生产源码命中漏洞包导入且匹配危险符号调用点 | `exploitable` | — |
| `imported_only` | 生产源码导入了包，但未匹配已知漏洞符号调用 | `in_triage` | — |
| `unreachable_dependency` | 清单存在依赖，但生产源码未导入 | `not_affected` | `code_not_reachable` |

每条漏洞同时附带属性 `shadowlens:reachability` 与 `shadowlens:call_sites_count`，且默认离线运行（无需外部漏洞 API 即可完成规则匹配与 VEX 生成）。

## 5. 出站告警渠道与 PR 评审白名单

### SSRF DNS-pinned 出站告警

[outbound_notify.py](../backend/app/services/outbound_notify.py) 支持 5 种渠道（`feishu`、`dingtalk`、`slack`、`wecom`、`generic`），事件包括 `audit_completed`、`audit_failed`、`new_critical_high`、`pr_review_posted`。Sidecar 存储目录由 `SHADOWLENS_ALERT_CHANNELS_DIR` 控制。

- 端点（挂载于 `/api/v1`）：`GET/POST /api/v1/projects/{project_id}/alert-channels`、`PATCH/DELETE .../alert-channels/{channel_id}`、`POST .../alert-channels/{channel_id}/test`。
- **SSRF 防护**：仅允许 `https://`；拒绝内嵌账号密码、`localhost`/`.local`/`.internal`、私有/回环/链路本地/多播/保留/未指定与 CGNAT（`100.64.0.0/10`）地址；`build_pinned_public_transport` 在 TCP 建连时执行单次 DNS 解析并固定 IP（`trust_env=False`），防止 DNS rebinding。
- **凭据脱敏**：Webhook URL 中的路径密钥（Feishu/Slack/Discord）与 query 参数以及签名 secret 均在日志和响应中被掩码。

### PR/MR 行内 `suggestion` 评审与受信任 API 白名单

端点：`POST /api/v1/agent-tasks/{task_id}/pr-review`；实现：[pr_review_service.py](../backend/app/services/pr_review_service.py)。

- 安全默认值：`dry_run=True`（预览不写入）、`only_new=True`（仅针对新增发现）、`max_inline_comments=20`。
- 仅解析单文件、单 hunk 的统一 diff 为 GitHub/GitLab 行内 `suggestion` 代码块，自动跳过已抑制与 `rejected_fp` 发现。
- **`SHADOWLENS_TRUSTED_PR_API_BASES`**：默认仅允许 `https://api.github.com`（GitHub）与 `https://gitlab.com/api/v4`（GitLab）。若接入自托管 GitHub Enterprise 或 GitLab，必须以逗号分隔显式配置受信任的 `https://` 源站白名单（同样禁用内嵌凭据并走 DNS-pinned 公网传输）：

```bash
export SHADOWLENS_TRUSTED_PR_API_BASES="https://ghe.example.com/api/v3,https://gitlab.example.com/api/v4"
```
