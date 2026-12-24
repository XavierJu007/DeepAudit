# ShadowLens 系统架构与技术全景导读

本文是 **ShadowLens**（基于 AGPL-3.0 协议二开自 DeepAudit）的当前架构梳理与源码阅读指南，覆盖双仓隔离边界、Agent v2 端到端审计流水线、企业级多跳调用链图谱、两级自动续跑状态机、SSE 实时流自愈时序，以及核心模块索引与 30 分钟导读路线。

> 扩展协议字段与 Sidecar 契约细节请参见 [extension-protocol.md](extension-protocol.md)；上游 DeepAudit v4.0.0 基线文档见 [ARCHITECTURE.md](../ARCHITECTURE.md)。

---

## 1. 系统全景架构与 AGPL-3.0 双仓隔离

ShadowLens 将 **AGPL-3.0 开源核心仓库（`core`）** 与 **私有扩展仓库（`ShadowLens`）** 通过插件/Sidecar 契约严格隔离：核心引擎独立可运行，私有 Prompt 编排、规则库与研判流程通过 `extensions/` 接口按需挂载，避免触发核心仓库污染。

```mermaid
flowchart TD
    subgraph Client["前端工作台 (React + Vite)"]
        UI["AgentAudit V3 工作台 (LiveTrace / Findings / Surface / Signals)"]
        Cfg["任务配置弹窗 (CreateAgentTaskDialog / CreateTaskDialog)"]
        Themes["4 套主题系统 (nixie / tactical / arcade / daylight)"]
        UI --- Themes
    end

    subgraph ControlPlane["FastAPI 控制面 (backend/app/api/v1/endpoints)"]
        API["REST 与 SSE 网关 (agent_tasks.py / projects.py / config.py)"]
        Auth["认证与项目 RBAC (auth.py / members.py / audit_logs.py)"]
        Mask["脱敏策略层 (services/masking: engine / policy / rules / scope)"]
        Auto["自动化与调度 (automation.py / schedule_service.py / webhook_service.py)"]
        API --> Auth
        API --> Mask
        Auto --> API
    end

    subgraph Engine["Audit Engine v2 核心引擎 (backend/app/services/audit_engine)"]
        Orch["编排器 (agents/orchestrator.py + pipeline.py)"]
        Index["索引与多跳图谱 (intelligence/ + call_chain_engine.py)"]
        Recon["Phase 0 侦察与离线漏洞库 (recon_model.py + vuln_db/)"]
        Runtime["运行时与工具 (runtime/: loop / context / gateway / events)"]
        Board["共享黑板与证据门禁 (blackboard/: store / artifacts / hard_gate)"]
        Sandbox["模块化 Docker 沙箱 (sandbox/ + sast/)"]
        Orch --> Index
        Orch --> Recon
        Orch --> Runtime
        Orch --> Board
        Orch --> Sandbox
    end

    subgraph Isolation["AGPL-3.0 扩展隔离层 (extensions/)"]
        ExtProv["provider.py / schemas.py (egress_policy)"]
        ExtPack["pack_loader.py (本地私有 Pack)"]
        ExtRemote["remote_client.py (远程 Sidecar HTTP)"]
        ExtProv --> ExtPack
        ExtProv --> ExtRemote
    end

    subgraph PrivateRepo["私有仓库 XavierJu007/ShadowLens"]
        Packs["packs/ (私有规则与 Prompt 编排)"]
        Sidecar["sidecar/ (私有研判服务)"]
    end

    subgraph Storage["持久化与缓存"]
        PG["PostgreSQL (Alembic head: 017_system_settings)"]
        Redis["Redis (会话与协调)"]
        SCache["semantic_cache.sqlite (AST 与 LLM 摘要缓存)"]
    end

    UI <-->|"REST / SSE (单调递增 sequence)"| API
    Cfg --> API
    API --> Orch
    Orch --> ExtProv
    ExtPack -.->|"只读挂载"| Packs
    ExtRemote -.->|"脱敏后 egress_policy 调用"| Sidecar
    Orch <--> PG
    Index <--> SCache
    ControlPlane <--> PG
    ControlPlane <--> Redis
    Runtime -->|"LLMService (OpenAI Compatible / 多模型路由)"| LLM["外部或本地 LLM Provider"]
```

### 关键隔离与安全边界
- **代码边界**：`scripts/check_upstream_sync.py` 强制校验 4 项不变量——`AGPL-3.0 LICENSE` 完整、Alembic 单头（`017_system_settings`）、禁止跟踪 `.env` / `*.pem` / `*.key` / `packs/private`、扩展契约模块可正常导入。
- **出站脱敏**：所有发往 LLM Provider 与远程 Sidecar 的请求经过 `services/masking/` 与 `egress_policy`（`allow` / `mask_metadata` / `strict_block`）处理。
- **沙箱隔离**：Docker 任务容器默认禁用网络、非 root 运行、收敛 Linux capabilities；当本地无沙箱镜像时，自动回退到源码索引 + `_seed_offline_signals()` 离线规则与内置 Sink 信号注入，不中断主流程。

---

## 2. Agent v2 端到端审计执行流水线

默认创建参数面向本地/低并发大模型与长耗时仓库审计优化：**`token_budget=None`（不限）**、**`timeout_seconds=None`（不限）**、**`max_concurrency=2`**、**`auto_resume=True`**。

```mermaid
flowchart TD
    Start["创建审计任务 (audit_profile: quick / standard / deep)"]
    Diff{"是否指定 diff_base?"}
    Cone["Impact Cone 增量范围扩展 (impact_cone.py)"]
    P0["Phase 0 侦察建模 (recon_model.py)"]
    Idx["CodeIndex (Tree-sitter 符号表 / FTS5 / 调用边)"]
    Graph["CallSupergraph (DI / 多态 / AOP / Quartz / 事件桥)"]
    Sinks["discover_builtin_sinks + OfflineVulnDbStore (AST / IaC / CVE)"]
    Chains["trace_multi_hop_chains (最多 8 跳跨模块链)"]

    P1["Phase 1 Baseline 与信号入池"]
    SB{"Docker 沙箱可用?"}
    SAST["沙箱 SAST 扫描 + Layer B (Joern / CodeQL)"]
    Offline["无沙箱降级: _seed_offline_signals (offline_vuln_db + builtin_sink)"]

    P2["Phase 2 Architect 与确定性切片 (slicer.py)"]
    Slices["切片规划 (call_chain / sast_cluster / sink_family / entrypoint_module / variant_expansion)"]

    P3["Phase 3 Parallel Hunting (Semaphore max_concurrency=2)"]
    Prefetch["证据预取 (evidence_prefetch.py) + SemanticCache 复用"]
    Loop["工具循环 (ArtifactStore 字符与行分页 + ContextManager 压缩)"]
    HG["HardGate 原文词法锚定校验 (grounding.py + hard_gate.py)"]

    P4["Phase 4 & 5 流式 Critic / Arbiter / Verifier"]
    Critic["_critic_worker (同文件串行防互杀)"]
    Arb{"被拒且命中高危链/信号?"}
    Arbiter["_arbitrate_finding 二次仲裁 + FP Memory 校准"]
    Verify["_verifier_worker (含可选 Dual-Proof 双证验证)"]

    P6["Phase 6 Reporting 与资产导出"]
    Localize["中文/英文描述本地化 + remediation 与 fix_diff 补齐"]
    Export["CoverageLedger / AttackPathGraph / HTML / SARIF / MD / PDF / Patch / CycloneDX SBOM"]

    Start --> Diff
    Diff -->|"是"| Cone --> P0
    Diff -->|"否"| P0
    P0 --> Idx --> Graph --> Chains
    Idx --> Sinks --> Chains
    Chains --> P1
    P1 --> SB
    SB -->|"是"| SAST --> P2
    SB -->|"否"| Offline --> P2
    P2 --> Slices --> P3
    P3 --> Prefetch --> Loop --> HG
    HG -->|"通过且为 standard/deep"| Critic
    Critic --> Arb
    Arb -->|"是"| Arbiter --> Verify
    Arb -->|"否"| Verify
    Verify --> P6
    HG -->|"quick 模式静态确证"| P6
    P6 --> Localize --> Export
```

### 三档审计深度差异
| 模式 (`audit_profile`) | 执行阶段 | 特点与适用场景 |
| :--- | :--- | :--- |
| `quick` | `baseline -> hunting` | 全模式共享 Phase 0 侦察；单轮逐行通读范围内源码，跳过 Architect/Critic/Verifier |
| `standard`（默认推荐） | `baseline -> architect -> hunting -> critic -> verification` | 聚焦 P0/P1 关键路径与跨模块调用链，开启流式 Critic/Verifier 协同 |
| `deep` | 同 `standard` + `variant_expansion` | 覆盖全仓非测试文件，在首轮 Hunting 后追加变体扩扫切片 |

---

## 3. 企业级多跳调用链图谱与防误报闭环

针对企业级 Java/Spring/Quartz/MyBatis 等复杂工程（如 `RuoYi v4.6.1 / v4.8.4`），纯 AST 直接调用图会在依赖注入、切面增强与定时调度处断链。`CallSupergraph` 在纯 Python 层补齐了 7 类边并串联防误报闭环：

```mermaid
flowchart LR
    Src["Tree-sitter CodeIndex (多语言源码与 XML)"] --> SG["CallSupergraph 内存超图"]

    subgraph Edges["核心边类型与企业级桥接 (call_chain_engine.py)"]
        E1["direct (直接函数/方法调用)"]
        E2["di_binding (字段/构造注入/Autowired/Resource)"]
        E3["polymorphic_impl (接口到实现 / 抽象 execute 到 doExecute)"]
        E4["middleware (Filter / Interceptor / Spring AOP Aspect)"]
        E5["async_task (Spring Async / Quartz JobBuilder / Runnable)"]
        E6["event_topic (publishEvent 到 EventListener)"]
        E7["ambiguous_candidate (高权重候选边，成本 1.6)"]
    end

    SG --> Edges
    Edges --> Trace["trace_multi_hop_chains (<=8 跳跨模块最短高危链)"]
    Sinks["危险 Sink 族 (cmd_exec / code_eval / ssti / deser / jndi / sql_exec / ssrf / path_io)"] --> Trace

    Trace --> Slice["call_chain 优先切片 + evidence_prefetch 预取"]
    Slice --> Gate["HardGate 行号与原文校验"]
    Gate --> Critic["Critic 独立语义复核 (结合防御标注与上下文)"]
    Critic --> Arb["Arbiter 冲突仲裁 (防高危链误杀)"]
    Arb --> FPM["FP Memory 历史误报记忆 (fp_memory_service.py)"]
    FPM --> Out["可溯源证据链 + 定位 + 修复建议"]
```

### 3 个关键企业级 Java 增强点
1. **`path_io` 文件 IO / 穿越 Sink 扩充**：覆盖 `FileInputStream`、`FileOutputStream`、`FileReader`、`FileWriter`、`RandomAccessFile`、`Files.readAllBytes/readString/copy/move/delete...`、`FileCopyUtils.copy`、`FileUtils.writeBytes/deleteFile/...`、`FileSystemResource`、`PathResource`、`ResourceUtils.getFile`、`.transferTo(`。
2. **Spring AOP `@Aspect` 切面边（`middleware`）**：同时支持 `@Pointcut("@annotation(pkg.Ann)")` + `@Before("pointcut()")` 与参数绑定形式 `@Before("@annotation(controllerDataScope)")`，将标注了 `@DataScope` 等注解的 Service 方法自动连到切面 Advice。
3. **Quartz / JVM 异步任务桥（`async_task`）**：解析 `JobBuilder.newJob(jobClass)`（含同文件辅助方法中的 `.class` 字面量追踪）、`scheduler.scheduleJob(...)`、抽象 `AbstractQuartzJob.execute -> 子类 doExecute` 兜底边及 `submit(new MyRunnable())` / `new Thread(...)`。

---

## 4. 任务状态机、检查点持久化与两级自动续跑

为避免长耗时审计因单次模型流超时或后端重启而“误报已完成”或“丢进度”，系统以 `AgentTaskStatus.PARTIAL = "partial"` 表达未完整收口状态，并在 **Agent 单切片**、**Worker 任务循环** 与 **后端进程启动** 三个层面实现受控自动续跑。

```mermaid
stateDiagram-v2
    [*] --> pending: "POST /agent-tasks (默认不限 Token/超时, c=2, auto_resume=true)"
    pending --> running: "worker _claim_run 抢占 run_id"

    running --> completed: "全部切片完成且无未恢复异常"
    running --> partial: "存在失败/跳过切片或 budget_exhausted"
    running --> failed: "不可恢复异常 / 后端进程中断"
    running --> cancelled: "POST /cancel"
    running --> paused: "SteeringBar 暂停"

    partial --> running: "Worker 自动续跑 (可恢复 + 轮次<3 + 2轮无进展熔断)"
    failed --> running: "服务重启启动自动续跑 (仅原 running 任务, 串行恢复)"
    partial --> running: "手动 POST /resume (预算耗尽/超时自动清零为 None)"
    failed --> running: "手动 POST /resume (重置 auto_retry 与 auto_resume 计数)"
    cancelled --> running: "手动 POST /resume"
    paused --> running: "手动 POST /resume"

    completed --> [*]
```

### 防死循环与所有权保护
- **单切片内重试（`orchestrator.py`）**：遇到可恢复错误（如流超时、`max_iterations`）且无 in-flight 写入时，带可中断退避从最近检查点自动断点重试 1 次；自动续跑轮次会为之前失败的切片重置当轮重试机会。
- **Worker 级自动续跑（`persistence.py`）**：
  - 仅在 `status == "partial"`、`auto_resume=True`、未取消、`auto_resume_rounds < AGENT_AUTO_RESUME_MAX_ROUNDS`（默认 `3`）且所有失败节点均通过 `is_recoverable_error()` 校验时触发；遇 `401`/`403`/取消/`budget_exhausted` 立即停止。
  - 若连续 2 轮未完成切片签名完全一致且完成数未增加，主动熔断为 `partial`。
  - 原子锁使用 `locked_run_task(..., statuses=(RUNNING, PARTIAL))` 校验 `run_id` 所有权，同时更新 `run_started_at` 供前端重连 SSE。
- **启动自动续跑（`main.py`）**：`recover_interrupted_v2_tasks()` 仍将孤儿任务标记为 `failed`（保持历史语义），同时返回原本处于 `running` 且 `auto_resume=True` 的任务 ID 列表，由 `lifespan()` 在后台**串行**调用 `_auto_resume_recovered_tasks()` 恢复，避免启动瞬间压垮本地模型。
- **历史脏数据兼容**：`AgentTaskResponse._normalize_legacy_partial` 在读取时自动将带 `error_message`、`interruption_reasons` 或 `slices_completed < slices_total` 的旧 `completed` 记录归一展示为 `partial`。

---

## 5. 前端工作台 SSE 实时流、断线补齐与状态自愈时序

`frontend/src/pages/AgentAudit/hooks/useAgentAuditState.ts` 与 `index.tsx` 配合后端单调递增的 `sequence` 游标，处理刷新、断流、自动续跑切段以及并发点击 `POST /resume` 返回 `409` 的场景。

```mermaid
sequenceDiagram
    participant U as 用户浏览器
    participant UI as AgentAudit 页面 (index.tsx)
    participant Hook as useAgentAuditState
    participant API as FastAPI (/agent-tasks)
    participant DB as PostgreSQL (agent_events)

    UI->>API: GET /agent-tasks/{id}
    API-->>UI: task (status, run_started_at, slices)
    Hook->>API: GET /events?after_sequence=0&limit=500
    API->>DB: 读取历史事件分页
    DB-->>Hook: 历史事件 (更新 cursor)
    Hook->>API: GET /events SSE (after_sequence=cursor)
    API-->>Hook: 实时事件流 (48ms 节流刷入 TraceJournal)

    Note over Hook,API: 场景 A：SSE 序号跳号或网络中断
    Hook->>API: GET /events?after_sequence=cursor (补齐缺失序号)
    API-->>Hook: 补齐记录后重新衔接 SSE

    Note over Hook,API: 场景 B：后端重启/自动续跑导致短暂终态
    API-->>Hook: task_end (连接切为 history)
    Hook->>API: window focus / visibilitychange / 每 10s 可见轮询
    API-->>Hook: status=running 且 run_started_at 前进
    Hook->>Hook: 触发 trace.retry() 自动重连 SSE

    Note over U,API: 场景 C：旧画面上点击断点续跑遇到后端已恢复
    U->>UI: 点击 断点续跑
    UI->>API: POST /agent-tasks/{id}/resume
    API-->>UI: HTTP 409 (任务已在运行中或已提交恢复请求)
    UI->>API: 立即刷新 task / tree / slices
    UI-->>U: toast.info("任务已在运行中，已同步最新进度")
```

---

## 6. 代码仓库分层导读与核心模块索引

### 后端核心模块（`backend/app/`）
| 层级 | 文件 / 目录 | 职责说明 |
| :--- | :--- | :--- |
| 启动与恢复 | [main.py](../../backend/app/main.py) | `lifespan` 初始化、`recover_interrupted_v2_tasks` 与 `_auto_resume_recovered_tasks` 串行续跑 |
| 核心配置 | [config.py](../../backend/app/core/config.py) | `AGENT_TIMEOUT_SECONDS=0`、`AGENT_AUTO_RESUME_*`、脱敏与重试默认参数 |
| 数据模型 | [models/agent_task.py](../../backend/app/models/agent_task.py) | `AgentTask`（默认 `token_budget=None`、`timeout_seconds=None`、`max_concurrency=2`）、切片/信号/发现/事件/检查点 |
| 任务 API | [endpoints/agent_tasks.py](../../backend/app/api/v1/endpoints/agent_tasks.py) | 创建/启动/取消/续跑（`409` 防并发、预算/超时清零）、SSE/分页事件、`_normalize_legacy_partial` |
| 持久化与 Worker | [audit_engine/persistence.py](../../backend/app/services/audit_engine/persistence.py) | `run_v2_task_worker`、检查点增量落库、`_should_auto_resume_partial` 与 2 轮无进展熔断 |
| 流水线配置 | [audit_engine/pipeline.py](../../backend/app/services/audit_engine/pipeline.py) | `AuditPipelineConfig` / `AuditPipelineResult` 数据契约 |
| 编排与切片 | [agents/orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py)、[slicer.py](../../backend/app/services/audit_engine/agents/slicer.py)、[assignments.py](../../backend/app/services/audit_engine/agents/assignments.py) | 六阶段调度、流式 Critic/Verifier、切片优先级、`_ArtifactReader` 字符/行双模式分页 |
| 运行时 | [runtime/loop.py](../../backend/app/services/audit_engine/runtime/loop.py)、[context.py](../../backend/app/services/audit_engine/runtime/context.py)、[gateway.py](../../backend/app/services/audit_engine/runtime/gateway.py)、[events.py](../../backend/app/services/audit_engine/runtime/events.py) | 工具调用循环、上下文裁剪压缩、Token 预算与可恢复错误判定、事件总线 |
| 黑板与门禁 | [blackboard/store.py](../../backend/app/services/audit_engine/blackboard/store.py)、[artifacts.py](../../backend/app/services/audit_engine/blackboard/artifacts.py)、[hard_gate.py](../../backend/app/services/audit_engine/blackboard/hard_gate.py) | 共享笔记/发现状态机、大输出分页工件存储、原文词法锚定校验 |
| 索引与图谱 | [intelligence/indexer.py](../../backend/app/services/audit_engine/intelligence/indexer.py)、[call_chain_engine.py](../../backend/app/services/audit_engine/call_chain_engine.py)、[evidence_prefetch.py](../../backend/app/services/audit_engine/evidence_prefetch.py) | Tree-sitter SQLite 索引、跨模块超图（DI/多态/AOP/Quartz/事件）、Hunter 证据预取 |
| 侦察与漏洞库 | [recon_model.py](../../backend/app/services/audit_engine/recon_model.py)、[vuln_db/](../../backend/app/services/audit_engine/vuln_db/)、[semantic_cache.py](../../backend/app/services/audit_engine/semantic_cache.py) | 入口/路由/防御/CVE 建模、离线 AST/IaC/Secret 规则扫描、SQLite 语义缓存 |
| 质量与平台能力 | [finding_localization_service.py](../../backend/app/services/finding_localization_service.py)、[fp_memory_service.py](../../backend/app/services/fp_memory_service.py)、[patch_verification_service.py](../../backend/app/services/patch_verification_service.py)、[impact_cone.py](../../backend/app/services/audit_engine/impact_cone.py)、[sbom_service.py](../../backend/app/services/sbom_service.py) | 漏洞中英文定位、误报记忆、Dual-Proof 补丁验证、PR 影响锥增量分析、CycloneDX SBOM |
| 隔离与脱敏 | [extensions/](../../backend/app/services/audit_engine/extensions/)、[masking/](../../backend/app/services/masking/) | 私有 Pack 加载、Sidecar HTTP 客户端、`egress_policy`、正则/PII/凭据脱敏 |
| 自动化 | [automation.py](../../backend/app/api/v1/endpoints/automation.py)、[schedule_service.py](../../backend/app/services/schedule_service.py)、[webhook_service.py](../../backend/app/services/webhook_service.py) | HMAC Webhook、定时任务扫描与调度循环 |

### 前端核心模块（`frontend/src/`）
| 层级 | 文件 / 目录 | 职责说明 |
| :--- | :--- | :--- |
| 审计工作台入口 | [pages/AgentAudit/index.tsx](../../frontend/src/pages/AgentAudit/index.tsx) | 面板切换、中断原因展开、`resume()` `409` 状态同步与错误详情透传 |
| 状态与流同步 | [hooks/useAgentAuditState.ts](../../frontend/src/pages/AgentAudit/hooks/useAgentAuditState.ts) | REST 分页拉取、SSE 订阅补齐、focus/visibility 与 10s 轮询自愈、`run_started_at` 重连 |
| 核心视图组件 | [components/](../../frontend/src/pages/AgentAudit/components/) | `LiveTrace`、`FindingsPanel`、`AttackPathGraph`、`SurfacePanel`、`SignalsPanel`、`AuditSidebar`、`SteeringBar`、`ReportExportDialog` |
| 新建任务表单 | [CreateAgentTaskDialog.tsx](../../frontend/src/components/agent/CreateAgentTaskDialog.tsx)、[AgentEngineOptions.tsx](../../frontend/src/components/agent/AgentEngineOptions.tsx) | 审计深度、预设提示词模板、默认 `concurrency=2` / `budget=0` / `timeout=0` / `autoResume=true` |
| 多主题样式 | [assets/styles/themes.css](../../frontend/src/assets/styles/themes.css)、[hover-worlds.css](../../frontend/src/assets/styles/hover-worlds.css) | 4 套独立主题（`nixie` / `tactical` / `arcade` / `daylight`）与交互微效 |
| API 与国际化 | [shared/api/agentTasks.ts](../../frontend/src/shared/api/agentTasks.ts)、[i18n/locales/](../../frontend/src/i18n/locales/) | 类型契约、SSE 流解析、中英文双语资源 |

---

## 7. 新人 30 分钟源码阅读路线

1. **第 1–5 分钟（数据模型与默认策略）**：读 `backend/app/models/agent_task.py` 与 `backend/app/core/config.py`，理解 `AgentTask`、`AuditSlice`、`SastSignal`、`AgentFinding` 与默认无上限/低并发配置。
2. **第 6–12 分钟（入口与持久化生命周期）**：读 `backend/app/api/v1/endpoints/agent_tasks.py` 的创建/续跑路由与 `persistence.py` 的 `run_v2_task_worker`，掌握 `run_id` 所有权锁、检查点增量写与自动续跑条件。
3. **第 13–20 分钟（引擎主干与多跳图谱）**：读 `agents/orchestrator.py` 的 `_drive` / `_phases` / `_hunters` / `_agent`，再看 `call_chain_engine.py` 的 `_build_di_middleware_and_events` 与 `trace_multi_hop_chains`。
4. **第 21–26 分钟（前端流同步与工作台）**：读 `frontend/src/pages/AgentAudit/hooks/useAgentAuditState.ts` 与 `index.tsx`，理解游标补齐、终端状态自愈与 `409` 处理。
5. **第 27–30 分钟（隔离边界与验证）**：读 `scripts/check_upstream_sync.py` 与 `extensions/schemas.py`，再跑一次核心测试套件熟悉回归入口。

---

## 8. 关键默认配置与常用验证命令

| 配置项 | 默认值 | 位置 / 说明 |
| :--- | :--- | :--- |
| `token_budget` | `None`（不限） | `AgentTask` ORM、`AgentTaskCreate`、前端表单填 `0` 同样存为 `None` |
| `timeout_seconds` | `None`（不限） | `AGENT_TIMEOUT_SECONDS=0`、`SUB_AGENT_TIMEOUT_SECONDS=0` |
| `max_concurrency` | `2` | 兼顾本地/单上游模型稳定性（如 Qwen4），避免流超时 |
| `auto_resume` | `True` | `AGENT_AUTO_RESUME_MAX_ROUNDS=3`、`COOLDOWN=5.0s`、`ON_STARTUP=True` |
| `SHADOWLENS_DEFAULT_MAX_RETRIES` | `1` | 单次异常/切片内自动断点重试上限 |
| Alembic Head | `017_system_settings` | 由 `scripts/check_upstream_sync.py` 强制校验单头 |

常用校验命令（在仓库根目录执行）：

```bash
# 1. 上游同步与隔离不变量检查
python3 scripts/check_upstream_sync.py

# 2. 后端核心回归测试
cd backend && ./.venv/bin/pytest \
  tests/audit_engine/test_java_enterprise_bridges_and_autoresume.py \
  tests/audit_engine/test_realrun_audit_fixes.py \
  tests/audit_engine/test_api_v2.py \
  tests/test_partial_interruption_reasons.py \
  tests/test_ruff_ci.py -q

# 3. 前端类型检查、关键单测与生产构建
cd frontend && npx tsgo -p tsconfig.check.json && \
  npx vitest run src/pages/AgentAudit/__tests__/workbench.test.tsx \
    src/pages/AgentAudit/__tests__/configuration.test.tsx \
    src/pages/AgentAudit/__tests__/interruptionReasons.test.tsx && \
  npm run build
```
