# ShadowLens v27 Agent 审计引擎架构

`backend/app/services/audit_engine/` 是 **ShadowLens v27** 的生产多维度审计引擎，数据库标识保持 `engine_version="v2"`（v24–v27 **零 Alembic 迁移**，单头 `017_system_settings`，共 18 个迁移文件）。[pipeline.py](../backend/app/services/audit_engine/pipeline.py) 定义输入、覆盖率与结果契约，`run_standalone_audit` 可脱离数据库运行；API worker 在 [persistence.py](../backend/app/services/audit_engine/persistence.py) 中接入 PostgreSQL、SSE 事件流、检查点与实时基线抑制映射。

## 端到端多维度流水线

```mermaid
flowchart TD
    P0["Phase 0: 多维度侦察 (audit_domain.py / recon_model.py)"]
    P1["Phase 1: 索引 + 确定性引擎 (Layer A/B / SAST / vuln_db / SCA)"]
    QA["quality_analyzer.py (11 项规则 / 7 类)"]
    PA["performance_analyzer.py (11 项规则 / 6 类)"]
    MR["Micro-repo Fast-Path (quality/perf, <=6 文件跳过 Architect)"]
    P2["Phase 2: Architect (入口 / 防御 / 污点规范 / 热点建模)"]
    P3["Phase 3: Parallel Hunt (RiskWeightedSlicer + 并发分诊)"]
    HG["HardGateValidator (词法 / 行号 / 证据锚定)"]
    P4["Phase 4: 分层 Critic (review_batcher.py, max_batch_size=6)"]
    P4D["Security 自适应 Dual-Critic (should_use_adaptive_dual_critic)"]
    P4B["小仓跨切片合审 / Med-Low-Info 与 Quality-Perf 批量 (_packet 24KB)"]
    P45["Phase 4.5: Docker 隔离实境复现 (live_stack_deployer / 协议探针)"]
    P5["Phase 5: Verifier (SharedVerifierAppSession + 输出限额快交守卫)"]
    P5P["自动补丁验证 (managed_stack / Red+Blue allow_script_red_blue=True)"]
    P6["Phase 6: 抑制投影 + 多格式出版级报告 (HTML v2 / PDF v2 / Slides / CSV / ZIP)"]

    P0 --> P1
    P1 --> QA
    P1 --> PA
    P1 --> MR
    MR --> P3
    P1 --> P2
    P2 --> P3
    P3 --> HG
    HG --> P4
    P4 --> P4D
    P4 --> P4B
    P4D --> P45
    P4B --> P5
    P45 --> P5
    P5 --> P5P
    P5P --> P6
```

## Phase 0 多维度侦察与确定性分析器

通过 `--audit-domain` / API 参数 `audit_domain`（`security` | `quality` | `performance` | `all`，默认 `security`），[audit_domain.py](../backend/app/services/audit_engine/audit_domain.py) 与 [recon_model.py](../backend/app/services/audit_engine/recon_model.py) 在 Phase 0 统一调度语言检测、目录风险建模与确定性信号源：

| 领域 / 模块 | 覆盖范围与核心规则 | 实现入口 |
| :--- | :--- | :--- |
| Layer A 代码智能（标准） | Tree-sitter 解析多语言源码，SQLite 保存文件、符号、导入、调用边与 FTS5 索引；按需 LSP 与沙箱 `ripgrep`/`ast-grep` | [indexer.py](../backend/app/services/audit_engine/intelligence/indexer.py)、[service.py](../backend/app/services/audit_engine/intelligence/service.py)、[lsp_bridge.py](../backend/app/services/audit_engine/intelligence/lsp_bridge.py) |
| Layer B 深度图引擎（可选） | `deep_joern` 构建 Joern CPG、`deep_codeql` 构建 CodeQL DB，构建失败自动降级回 Layer A 并记录诊断 | [intelligence/backends/](../backend/app/services/audit_engine/intelligence/backends/) |
| AST 代码质量分析 | 11 项规则 / 7 类：`architecture`（`qual-circular-dependency`）、`complexity`（`qual-high-cyclomatic` >=12、`qual-high-cognitive` >=15）、`dead_code`（`qual-unreachable-code`）、`duplication`（`qual-duplicate-code` >=12 行）、`error_handling`（`qual-swallowed-exception`）、`resource_leak`（`qual-unclosed-resource`）、`structure`（`qual-oversized-function`、`qual-god-class`、`qual-long-param-list`、`qual-deep-nesting`） | [quality_analyzer.py](../backend/app/services/audit_engine/quality_analyzer.py) |
| AST 性能瓶颈分析 | 11 项规则 / 6 类：`algorithmic`（`perf-quadratic-lookup`、`perf-loop-string-concat`）、`concurrency`（`perf-blocking-in-async`、`perf-io-under-lock`）、`database`（`perf-n-plus-one`、`perf-unbounded-query`）、`io`（`perf-io-in-loop`）、`memory`（`perf-listener-leak`、`perf-unbounded-cache`）、`regex`（`perf-redos-pattern`、`perf-regex-in-loop`） | [performance_analyzer.py](../backend/app/services/audit_engine/performance_analyzer.py) |
| 离线优先可达性 SCA | 解析清单与源码 AST/import/符号调用，区分 `reachable_confirmed`、`imported_only`、`unreachable_dependency`；配合 CycloneDX 1.5 VEX 导出（`exploitable` / `in_triage` / `not_affected` + `code_not_reachable`） | [reachable_sca.py](../backend/app/services/reachable_sca.py)、[sbom_service.py](../backend/app/services/sbom_service.py) |
| v26 云原生 IaC 与密钥规则 | 共 **45** 个唯一规则 ID：35 条 `iac-*`（Kubernetes 10、Terraform 10、Dockerfile 7、Compose 3、GitHub Actions 5；v26 新增 16 条：K8s 5、TF 7、Docker 2、GHA 2）+ 10 条 `secret-*` 检测模式 | [iac_secrets.py](../backend/app/services/audit_engine/vuln_db/iac_secrets.py) |
| v26 语义规则与知识卡 | [semantic_rules.py](../backend/app/services/audit_engine/vuln_db/semantic_rules.py) 共 **64** 个唯一 `sem-*` ID（C#/.NET 10、GraphQL 5、MCP 3 / LLM 5 / RAG 1 / Agent 1、Rust 2、Go 3、Java 7、JS/TS 5、Python 3、JWT 6、OAuth 2、SAML 2、跨框架 9；v26 新增 36 条并加入 `csharp` / `rust` 语义分析支持）；[store.py](../backend/app/services/audit_engine/vuln_db/store.py) 内置 **14** 张 `v26-*` 离线知识卡（IaC 4、GraphQL 2、MCP/LLM/Agent 4、C#/.NET 4，作用域限定于 `DEFAULT_BUILTIN_DIR`） | [vuln_db/](../backend/app/services/audit_engine/vuln_db/) |

## 快速路径、分层 Critic 与上下文分页

| 机制 | 触发条件与精确行为 | 实现入口 |
| :--- | :--- | :--- |
| Micro-repo Fast-Path（切片合并） | 非安全域（`quality` / `performance`）且文件数 `1..6`：若 **`<= 4` 文件且 `<= 1000` LOC**，`_coalesce_micro_repo` 合并为 **1 个切片**；`5–6` 文件按优先级或均分拆为最多 2 个切片 | [slicer.py](../backend/app/services/audit_engine/agents/slicer.py) |
| Micro-repo Fast-Path（跳过 Architect） | `audit_domain` 属于 `{"quality", "performance"}`、`indexed_files <= 6` 且无外部 Pack 覆盖 Architect 提示词时，直接记录 `architect_fast_path.reason="micro_repo_non_security"` 并跳过 Architect LLM 调用 | [orchestrator.py](../backend/app/services/audit_engine/agents/orchestrator.py) |
| 分层 Critic 批量合审 | `group_findings_for_critic(..., max_batch_size=6)`：`security` 的 `critical`/`high`（或缺失切片/文件键）隔离为单条；`should_use_adaptive_dual_critic` 对具有确定性 Phase-0 锚点的直达污点 Sink 跳过冗余 Skeptic LLM，而对 Authz/IDOR/业务逻辑/加密/竞态及未锚定高危保留 Dual-Critic；小型安全仓库（`indexed_files<=12` 或 `1..2` 切片）启用 `batch_across_slices=True` 跨切片合并 `medium`/`low`/`info`，大仓保持默认切片隔离 | [review_batcher.py](../backend/app/services/audit_engine/review_batcher.py)、[orchestrator.py](../backend/app/services/audit_engine/agents/orchestrator.py) |
| 共享实境 Verifier 会话 | 安全任务在 `PersistentSandbox` 启动时通过 `detect_runnable_http_app` 探测一次轻量 HTTP 应用并启动 `SharedVerifierAppSession`（非致命降级，状态写入 `repo_stats["shared_live_app"]`）；通过任务载荷注入 `SHARED_TARGET_URL`、`framework`、`routes_hint` 与输出限额快交提示（`verifier_output_limit_guard`），经 `build_burp_and_curl_evidence` 输出脱敏 cURL/Burp 证据并将真实 HTTP 复现升级为 `tier_a_live_verified`；沙箱释放与 `finally` 确保 `session.stop()` 执行 | [verifier_live_session.py](../backend/app/services/audit_engine/verifier_live_session.py)、[orchestrator.py](../backend/app/services/audit_engine/agents/orchestrator.py) |
| 自动 Red+Blue 补丁验证 | 当未手动配置 `managed_stack` 实境栈时，`_run_auto_patch_verification` 自动对最多 3 条同时具备 `fix_diff` 与可执行 Python/Shell `poc_script` 的 `tier_a_live_verified` / `tier_b_script` 安全发现调用 `auto_verify_top_patches(..., allow_script_red_blue=True)`；结果写入 `repo_stats["patch_verification"]` 与 `verification_artifact["patch_status"]`，并透出至 HTML/PDF/CSV/ZIP 报告 | [patch_auto_verifier.py](../backend/app/services/audit_engine/patch_auto_verifier.py)、[orchestrator.py](../backend/app/services/audit_engine/agents/orchestrator.py) |
| `_packet` 内联阈值与溢出分页 | Critic 任务通过 `_packet(batch, max_inline_chars=24000)` 序列化：紧凑 JSON `<= 24,000` 字符时直接内联；超限时落盘为 Artifact 并交给 `_ReadArtifact` 分页读取 | [orchestrator.py](../backend/app/services/audit_engine/agents/orchestrator.py) |
| `_ReadArtifact` 截断续读 | 单次读取上限 `max_inline_chars=6000`、`max_inline_lines=120`；超出时附加 `[truncated after 120 lines at char offset <next_offset>; call read_artifact(...)]` 明确续读提示；越过 EOF 返回 `[end of artifact — offset is at or beyond EOF]` | [context.py](../backend/app/services/audit_engine/runtime/context.py) |
| 非安全 / 低危 Verifier Fast-Path | `_should_fast_path_verifier` 对 Critic 已裁决为 `accepted`/`downgraded` 的 `quality` / `performance` 发现以及 `security` 的 `low`/`info` 发现跳过动态 Verifier 循环，避免无意义的 PoC 执行 | [orchestrator.py](../backend/app/services/audit_engine/agents/orchestrator.py) |

## Phase 4.5 实境动态验证与现代协议探针

受 `config.live_verification` 门控时，[orchestrator.py](../backend/app/services/audit_engine/agents/orchestrator.py) 在 Critic 之后、Verifier 收口前触发 **Phase 4.5 零源码盲测实境复现**：

- **受控实境栈部署**（[live_stack_deployer.py](../backend/app/services/audit_engine/sandbox/live_stack_deployer.py)）：在专属 Docker `internal=True` 桥接网络内构建隔离目标栈（零公网出站、零宿主机端口映射、零宿主机 bind mount、零 Docker Socket 暴露），源码仅通过受控 tar 流进入容器，绝不解析或执行不可信仓库 `docker-compose.yml` / `Dockerfile` 指令。
- **现代协议建模与同源探针**（[protocol_modeling.py](../backend/app/services/audit_engine/protocol_modeling.py)、[protocol_probes.py](../backend/app/services/audit_engine/protocol_probes.py)）：覆盖 **GraphQL**、**WebSocket**、**gRPC** 与 **MCP** 协议的隔离同源探测；动态确认等级记为 `tier_a_live_verified`。

## 工具、共享黑板与治理抑制投影

- **角色注册与任务约束**：[tools/registry.py](../backend/app/services/audit_engine/tools/registry.py) 与 [agents/assignments.py](../backend/app/services/audit_engine/agents/assignments.py) 将写入操作限定于当前分配的切片或发现。
- **HardGate 与共享黑板**：[hard_gate.py](../backend/app/services/audit_engine/blackboard/hard_gate.py) 校验证据路径、行号与源码片段匹配；[blackboard/store.py](../backend/app/services/audit_engine/blackboard/store.py) 维护入口、防御、污点规范、信号、切片与发现指纹。
- **实时抑制投影**：[suppression_store.py](../backend/app/services/suppression_store.py) 按项目原子存储 JSON 基线抑制规则（`SHADOWLENS_SUPPRESSION_DIR`，状态 `false_positive` / `accepted_risk` / `wont_fix`，支持 UTC `expires_at` 过期）。[persistence.py](../backend/app/services/audit_engine/persistence.py)、`agent_tasks.py` 与 [governance.py](../backend/app/api/v1/endpoints/governance.py) 在读取侧实时投影到 `findings`、`diff`、SARIF 2.1.0 `suppressions`、健康趋势（`health-trend`）、全局总览（`/projects/overview/governance`）与报告生成，避免写入不可逆的历史篡改。

## 检查点、两级恢复与执行隔离

阶段、切片与评审边界形成编排器快照，写操作的 `blackboard_delta` 仅携带增量变化。子智能体与任务 worker 各有一次可恢复异常自动重试额度；用户点击「断点续跑」后复用同一任务 ID，重放快照与差量并将被取代的旧尝试标记为 `superseded`。SSE 事件支持按 `after_sequence` 补读 PostgreSQL 历史。标准沙箱容器断网、非 root、移除 Linux capabilities 并限制 CPU/内存/PID（[sandbox/manager.py](../backend/app/services/audit_engine/sandbox/manager.py)）。

## v24+v25 真实基准对照与 v26 对抗语料

### v24+v25 引擎提速实测（真实运行记录）

| 审计域 | 优化前 Tokens | 优化后 Tokens | Token 变化 | 优化前耗时 | 优化后耗时 | 耗时变化 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `quality` | `311,967` | `51,006` | `-83.7%` | `1,129s` | `260.7s` | `-76.9%`（`4.33×`） |
| `performance` | `575,325+` | `101,643` | `-82.3%+` | `1,325s+` | `471s` | `-64.5%+`（`2.81×+`） |

核心收益来自：非安全域 Micro-repo 单切片合并 + 跳过 Architect LLM、Critic 分层批量合审（`max_batch_size=6`）+ `_packet` 24KB 内联避免多余工具往返、`_ReadArtifact` 截断续读提示、以及非安全域 / 低危 Verifier Fast-Path。

### v26 对抗式多维度基准（BenchmarkLab）

[corpus_v26_adversarial.py](../backend/tests/benchmarks/corpus_v26_adversarial.py) 调用 7 个真实分析器（`scan_semantic_rules`、`scan_iac_and_secrets`、`model_modern_protocols`、`analyze_function_taint`、`classify_cve_reachability`、`analyze_code_quality`、`analyze_performance_hotspots`），覆盖 5 种语言/格式（`java` / `python` / `typescript` / `go` / `iac`）：

- 实测指标：`tp=51`、`fn=0`、`tn=20`、`fp=0`、`recall=1.0`、`precision=1.0`、`f1=1.0`、`fp_decoy_rejection_rate=1.0`（`security`: 38 TP / 13 decoy；`quality`: 6 TP / 3 decoy；`performance`: 7 TP / 4 decoy）。
- [benchmark_lab.py](../backend/app/services/audit_engine/benchmark_lab.py) 在 `BenchmarkRunResponse.v26_adversarial` 中记录指标与相对上一轮持久化运行的 `delta_vs_prior` 差量，已接入 `suite=offline` 与 `suite=all`；另导出确定性 8 文件 `build_v26_live_redteam_zip` 与 `V26_LIVE_REDTEAM_MANIFEST` 供多跳 LLM 实境红队复测。
- 数据库迁移：**zero Alembic migrations**，保持 `017_system_settings` 单头。
