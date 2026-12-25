# ShadowLens v14 系统架构与技术全景导读

本文是 **ShadowLens v14（基于 AGPL-3.0 协议二开自 DeepAudit，含 Wave 11A–11D、Wave 12A–12C、Wave 13A–13C 与 Wave 14A–14D 全套演进）** 的当前架构梳理与源码阅读指南，覆盖 AGPL-3.0 双仓隔离与私仓扩展/发现毕业闭环、Agent v2 六阶段流水线与 `skipped_scope`/`slice_audit_memory` 切片调度、7 角色多模型路由（含 `reproducer` 盲测角色）与自适应分层路由（`tier_llms`）、高危双 Critic 共识、`ProjectSecurityMemory` 跨版本函数/切片/`triage_memories` 安全记忆与同文件 Critic 批量合审、交互式安全研判工作台、确定性框架真值层（`framework_truth.py`）、零容忍确认门禁与 `static_hypothesis` 复合链、Turn-1 稠密预取与基线差分对比、二阶存储桥接/深度业务逻辑/Gadget 可达性 SCA/全栈分析、3 层防代码提示词投毒与沙箱防逃逸硬化、带标签全生命周期 Docker 沙箱/网络 GC、`Hybrid Joern` CPG 混合深挖与跨服务/2-Step 鉴权 PoC 合成、受控隔离实境应用栈（`ManagedLiveStack`，含非侵入多角色会话预置）与零源码/多角色会话感知盲测复现预言机（`BlindReproducer` + 复合链动态验证 + `live_authz_prober.py` + `patch_auto_verifier.py`）、四栈 CVE 语料基准（`v14_cve_corpus`）与私有规则蒸馏（`rule_distiller.py` -> `packs/private/distilled_rules/`）、零迁移成本遥测热力图与双模 Benchmark Lab、MCP 11 工具白名单 / `shadowlens_cli` / PR Audit Bot，以及真实 Wave 11D / 12C / 13A–13C 端到端实测对照成绩单。

> 扩展协议字段与 Sidecar 契约细节请参见 [extension-protocol.md](extension-protocol.md)；Docker 沙箱镜像构建、Joern `deep-latest` 与隔离说明请参见 [docker/sandbox/README.md](../../docker/sandbox/README.md)；最小权限 Docker Socket 代理硬化部署见 [docker-compose.hardened.yml](../../docker-compose.hardened.yml)；上游 DeepAudit v4.0.0 基线文档见 [ARCHITECTURE.md](../ARCHITECTURE.md)。

---

## 1. 系统全景架构与 AGPL-3.0 双仓隔离

ShadowLens 将 **AGPL-3.0 开源核心仓库（`core`）** 与 **私有扩展仓库（`XavierJu007/ShadowLens`）** 通过数据面 Pack 与控制面 Protocol v1 Sidecar 严格隔离：开源核心独立可运行且零私有依赖，私仓仅通过标准扩展契约按需挂载或以独立进程协作，避免触发核心仓库污染。

```mermaid
flowchart TD
    subgraph Client["前端工作台 (React + Vite)"]
        StageUI["原生 6-Stage 工作台 (StagePipelineHeader / Baseline / Architect / ExecutionViews / LiveActivityRail)"]
        DebugUI["工程师调试视图 (?view=debug: LiveTrace / Surface / Signals / SteeringBar)"]
        VerifyUI["VerificationPacketCard + AttackPathGraph"]
        Cfg["任务配置弹窗 (CreateAgentTaskDialog / AgentEngineOptions)"]
        Themes["4 套主题系统 (nixie / tactical / arcade / daylight)"]
        StageUI --- DebugUI
        StageUI --- VerifyUI
        StageUI --- Themes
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
        Orch["六阶段编排与自适应护栏 (agents/orchestrator.py + pipeline.py)"]
        Recon["Phase 0 侦察建模 (recon_model.py: scan_breakdown / baseline_project_map / vuln_db)"]
        Index["索引与五语言无循环超图 (intelligence/ + call_chain_engine.py + call_chain_bridges/)"]
        Runtime["运行时与自愈网关 (runtime/: loop / context / gateway / events + litellm_adapter.py)"]
        Board["共享黑板与验证后处理 (blackboard/ + poc_template_synthesizer.py + attack_chain_composer.py)"]
        Sandbox["离线 Docker 沙箱与只读回退 (sandbox/manager.py + router.py + sast/local_fallback.py)"]
        Orch --> Recon
        Orch --> Index
        Orch --> Runtime
        Orch --> Board
        Orch --> Sandbox
    end

    subgraph Isolation["AGPL-3.0 扩展隔离层 (extensions/)"]
        ExtProv["provider.py / schemas.py (egress_policy)"]
        ExtPack["pack_loader.py (外部只读 Pack 加载与 4 项防泄漏不变量)"]
        ExtRemote["remote_client.py (Protocol v1 HTTP+SSE 客户端 + 本地 HardGate 复核)"]
        ExtProv --> ExtPack
        ExtProv --> ExtRemote
    end

    subgraph PrivateRepo["私有仓库 (XavierJu007/ShadowLens)"]
        Packs["packs/default-private-pack/ v1.1.0 (pack.yaml: 7角色 append + 30 Semgrep / 23 ast-grep 规则)"]
        Grad["scripts/graduate_finding_to_pack.py (已确认发现 -> 脱敏规则与提示词闭环)"]
        Sidecar["sidecar/ v1.1.0 (零核心依赖 Protocol v1 + Reachable SCA/BizLogic 只读注释)"]
        PrivCompose["docker-compose.private.yml (只读卷挂载 + 内部网络无宿主机端口)"]
        Grad -.-> Packs
        PrivCompose -.-> Packs
        PrivCompose -.-> Sidecar
    end

    subgraph Storage["持久化与缓存"]
        PG["PostgreSQL (Alembic head: 017_system_settings)"]
        Redis["Redis (会话与协调)"]
        SCache["semantic_cache.sqlite (AST 与 LLM 摘要缓存)"]
        PMem["project_security_memory.sqlite (跨轮次项目函数安全记忆 WAL)"]
    end

    StageUI <-->|"REST / SSE (单调递增 sequence)"| API
    Cfg --> API
    API --> Orch
    Orch --> ExtProv
    ExtPack -.->|"SHADOWLENS_PACK_DIR 只读挂载"| Packs
    ExtRemote -.->|"脱敏后 egress_policy + Bearer 鉴权调用"| Sidecar
    Orch <--> PG
    Orch <--> PMem
    Index <--> SCache
    ControlPlane <--> PG
    ControlPlane <--> Redis
    Runtime -->|"LLMService (6角色模型路由 / Dual-Critic)"| LLM["外部或本地 LLM Provider"]
```

### 关键隔离与安全边界
- **仓库不变量校验**：[scripts/check_upstream_sync.py](../../scripts/check_upstream_sync.py) 强制校验 4 项不变量——`AGPL-3.0 LICENSE` 完整、Alembic 单头（`017_system_settings`）、禁止跟踪 `.env` / `*.pem` / `*.key` / `packs/private`、扩展契约模块可正常导入。
- **数据面私有 Pack 隔离（`SHADOWLENS_PACK_DIR`）**：私仓 `packs/default-private-pack/` 通过 `pack.yaml` 以 `mode: append` 叠加角色提示词、以 `mask_rule_ids: true` 挂载外部 Semgrep / `ast-grep` 规则目录；核心加载器强制 4 项防泄漏约束——目录路径逃逸拦截、`repr`/状态摘要屏蔽提示词原文、检查点历史脱敏为 `[EXTERNAL_PROMPT_REDACTED]`、以及将私有规则 ID 映射为不透明句柄 `ext:<engine>:<hash>`（仅保留 `cwe_id`）。
- **控制面 Protocol v1 Sidecar 隔离（`SHADOWLENS_REMOTE_ENGINE_URL`）**：私仓 `sidecar/` 保持**零核心代码导入（不依赖 `app.*` / `core`）**，仅实现标准 HTTP + SSE 协议（`GET /v1/health`、`POST /v1/audits`、`GET /v1/audits/{run_id}/events`、`POST /v1/audits/{run_id}/cancel`、`GET /v1/audits/{run_id}/result`）以及不篡改原结论的只读注释端点 `POST /v1/review`，强制 Bearer 鉴权与工作区路径/符号链接约束；私仓通过 `docker-compose.private.yml` 以 `:ro` 只读卷挂载私有 Pack 与共享工作区，且 Sidecar 仅在内部网络暴露，不映射宿主机 `ports:`。所有远程结果均需回经核心侧本地 `HardGateValidator` 复核。
- **出站脱敏**：所有发往 LLM Provider 与远程 Sidecar 的请求均经过 `services/masking/` 与 `egress_policy`（`allow` / `mask_metadata` / `strict_block`）处理。

---

## 2. Agent v2 六阶段执行流水线、验证契约与攻击链合成

默认创建参数面向本地/低并发大模型与长耗时仓库审计优化：**`token_budget=None`（不限）**、**`timeout_seconds=None`（不限）**、**`max_concurrency=2`**、**`auto_resume=True`**。

```mermaid
flowchart TD
    Start["创建审计任务 (audit_profile: quick / standard / deep)"]
    Diff{"是否指定 diff_base?"}
    Cone["Impact Cone 增量范围扩展 (impact_cone.py)"]

    P0["Phase 0 侦察建模 (recon_model.py: scan_breakdown + baseline_project_map)"]
    Idx["CodeIndex (Tree-sitter 符号表 / FTS5 / 调用边)"]
    Graph["CallSupergraph + call_chain_bridges (Go/Py/TS/PHP/Java 零循环超图)"]
    Sinks["discover_builtin_sinks + OfflineVulnDbStore (AST / IaC / CVE)"]
    Chains["trace_multi_hop_chains (最多 8 跳跨模块高危链)"]

    P1["Phase 1 Baseline 基线扫描与信号入池"]
    SB{"Docker 沙箱可用?"}
    SAST["离线 Docker 沙箱 SAST + Layer B (记录 sandbox_provenance)"]
    HostFB{"已显式开启 SHADOWLENS_ALLOW_HOST_SAST_FALLBACK?"}
    LocalSAST["只读宿主机静态回退 (sast/local_fallback.py, 零动态执行)"]
    Offline["无沙箱降级: _seed_offline_signals (offline_vuln_db + builtin_sink)"]

    P2["Phase 2 Architect 架构建模与切片 (slicer.py)"]
    ArchOut["产出 project_map / entrypoint_reconciliation / high_risk_flows + 确定性切片"]

    P3["Phase 3 Parallel Hunting (Semaphore max_concurrency=2)"]
    Prefetch["evidence_prefetch.py 证据预取 + SemanticCache 复用"]
    Loop["自适应工具循环 (动态迭代预算 + 冗余只读调用熔断 + Context 压缩)"]
    HG["HardGate 原文词法锚定校验 (grounding.py + hard_gate.py)"]

    P4["Phase 4 & 5 流式 Critic / Arbiter / Verifier"]
    Critic["_critic_worker (同文件串行防互杀)"]
    Arb{"被拒或大幅降级且命中高危链/信号?"}
    Arbiter["_arbitrate_finding 二次仲裁 (上限 3 次) + FP Memory 校准"]
    Verify["_verifier_worker (动态 Tier A/B 带 sandbox_provenance 或静态 tier_c_static)"]

    P6["Phase 6 Reporting 后处理、攻击链合成与导出"]
    Synth["poc_template_synthesizer.py (静态 curl/Burp 模板, not_executed=True, 零伪造 poc_output)"]
    Compose["dataflow_path 结构化 + attack_chain_composer.py (确定性 2-3 跳链)"]
    DualProof["Dual-Proof 自动补丁验证门禁 (仅限动态已验证 Tier A/B)"]
    Export["中英本地化 + stage_telemetry + HTML / SARIF / MD / PDF / Patch / CycloneDX SBOM"]

    Start --> Diff
    Diff -->|"是"| Cone --> P0
    Diff -->|"否"| P0
    P0 --> Idx --> Graph --> Chains
    Idx --> Sinks --> Chains
    Chains --> P1
    P1 --> SB
    SB -->|"是"| SAST --> P2
    SB -->|"否"| HostFB
    HostFB -->|"是"| LocalSAST --> P2
    HostFB -->|"否"| Offline --> P2
    P2 --> ArchOut --> P3
    P3 --> Prefetch --> Loop --> HG
    HG -->|"通过且为 standard/deep"| P4 --> Critic
    Critic --> Arb
    Arb -->|"是"| Arbiter --> Verify
    Arb -->|"否"| Verify
    Verify --> P6
    HG -->|"quick 模式静态确证"| P6
    P6 --> Synth --> Compose --> DualProof --> Export
```

### 三档审计深度与阶段映射
| 模式 (`audit_profile`) | 执行阶段 | 特点与 6-Stage 工作台表现 |
| :--- | :--- | :--- |
| `quick` | `baseline -> hunting -> reporting` | 共享 Phase 0 侦察与 `scan_breakdown`；单轮通读范围内源码，跳过 Architect/Critic/Verification，前端 6-Stage 头部将跳过阶段软化标注 |
| `standard`（默认推荐） | `baseline -> architect -> hunting -> critic -> verification -> reporting` | 聚焦 P0/P1 关键路径与跨模块调用链，产出完整 `project_map`、入口对账与流式 Critic/Arbiter/Verifier 协同 |
| `deep` | 同 `standard` + `variant_expansion` | 覆盖全仓非测试文件，首轮 Hunting 后追加变体扩扫切片并提升自适应迭代上限 |

### v10 验证诚实性契约、攻击链合成与自适应护栏
1. **静态验证模板合成（[poc_template_synthesizer.py](../../backend/app/services/audit_engine/poc_template_synthesizer.py)）**：
   - 当发现处于 `tier_c_static`（或未执行动态验证）时，严格依据已落盘的源码片段与 Phase 0 路由矩阵提取真实 HTTP 方法、路径与参数，合成可复制的 `curl` 与原始 `HTTP/1.1` Burp Repeater 请求模板及 `expected_observation`。
   - 强制写入 `verification_artifact.kind = "static_request_template"` 与 `not_executed = True`；提交校验与持久化层双重保证 **`tier_c_static` 的 `poc_output` 恒为 `None`**（严禁伪造执行输出、路由或凭据）。
   - 对非 HTTP 生命周期/底层漏洞（如 `@Scheduled` / `@PostConstruct` / CLI / 内部定时任务），仅生成代码级 `poc_steps` 验证步骤，绝不编造虚假 HTTP 请求。
2. **结构化数据流路径（`dataflow_path`）**：
   - 持久化层（[persistence.py](../../backend/app/services/audit_engine/persistence.py)）将通过 HardGate 词法锚定的 `evidence_chain` 同步结构化写入 `dataflow_path`（`[{step, role, file_path, line_start, line_end, symbol, explanation}]`），经 `AgentFindingResponse` 透传至前端与报告导出链路。
3. **确定性攻击链合成（[attack_chain_composer.py](../../backend/app/services/audit_engine/attack_chain_composer.py)）**：
   - 零 LLM 调用的纯确定性后处理，基于严格的能力原语转移规则（`auth_bypass` / `file_read_ssrf` / `info_leak` / `db_write_sqli` / `file_write` -> 消费端原语）与共享资产/上下文提取，将非误报发现组合为 2–3 跳跨漏洞风险链并存入 `repo_stats["composed_attack_chains"]`。
   - 依据链路成员证据与动态验证状态客观分级为 `confirmed` / `supported` / `candidate`，且**绝不篡改单条漏洞的原始严重度**。
4. **Dual-Proof 自动补丁验证安全门禁（`_run_auto_dual_proof`）**：
   - 自动 Dual-Proof 仅对 `critic_verdict != "rejected_fp"`、`verification_status == "confirmed"`、属于动态验证层级（`tier_a_poc` / `tier_b_script`）、`verification_artifact.kind != "static_request_template"` 且 `not_executed is not True`、同时存在 `poc_script` 与 `fix_diff` 的漏洞触发，防止把静态请求模板错误送入沙箱执行。
5. **自适应循环护栏（[runtime/loop.py](../../backend/app/services/audit_engine/runtime/loop.py) + [agents/orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py)）**：
   - 按切片文件数与命中调用链数动态扩展 Hunter 迭代预算（`standard` 10–18 轮，`deep` 15–22 轮；跨文件链额外配额最多 +6 轮）。
   - 追踪成功执行的只读工具规范化调用键（`seen_read_calls`，滑动上限 512）；当连续 3 轮仅重复只读同一批代码时注入收敛提示，达到 `3 + stall_limit` 轮主动熔断以消除无效 Token 消耗。

---

## 3. 五语言企业级多跳调用链图谱与防误报闭环

针对 Go、Python、TypeScript/Node.js、PHP 与 Java/Kotlin 等复杂企业工程，纯 AST 直接调用图容易在路由分组、DI 容器、AOP 切面、消息事件与异步调度处断链。v10 将框架桥接拆分为零循环的模块化包 [call_chain_bridges/](../../backend/app/services/audit_engine/call_chain_bridges/)（仅依赖 Python 标准库，通过鸭子类型调用 `CallSupergraph.add_bridge_edge` / `add_bridge_guard`，严禁导入 `call_chain_engine.py`），并由 [test_module_architecture_invariants.py](../../backend/tests/audit_engine/test_module_architecture_invariants.py) 的 Tarjan SCC AST 测试强制守护全包零循环依赖与公开 API 向后兼容。

```mermaid
flowchart LR
    Src["Tree-sitter CodeIndex (多语言源码与 XML)"] --> SG["CallSupergraph 内存超图 (call_chain_engine.py)"]

    subgraph Bridges["模块化五语言无循环桥接 (call_chain_bridges/)"]
        BGo["go_bridges.py (Echo/Chi/Fiber/Gin + gRPC + goroutine/errgroup)"]
        BPy["python_bridges.py (FastAPI/Flask + Django Signal + DRF CBV + asyncio/Celery)"]
        BNodePhp["node_php_bridges.py (Next.js Server Actions / NestJS / BullMQ + ThinkPHP / Laravel)"]
        BJava["java_bridges.py (Spring AOP @Aspect + Quartz JobBuilder + Runnable/path_io)"]
    end

    subgraph Edges["超图边类型与框架守卫传播"]
        E1["direct / di_binding / polymorphic_impl"]
        E2["middleware / async_task / event_topic (间接边标 approximate=True)"]
        E3["ambiguous_candidate (高成本候选边) + _bridge_guards 鉴权/净化传播"]
    end

    SG --> Bridges --> Edges
    Edges --> Trace["trace_multi_hop_chains (<=8 跳跨模块最短高危链)"]
    Sinks["危险 Sink 族 (cmd_exec / code_eval / ssti / deser / jndi / sql_exec / ssrf / path_io)"] --> Trace

    Trace --> Slice["call_chain 优先切片 + evidence_prefetch 预取"]
    Slice --> Gate["HardGate 行号与原文词法锚定"]
    Gate --> Critic["Critic 独立语义复核 (结合防御守卫标注与上下文)"]
    Critic --> Arb["Arbiter 冲突仲裁 (防高危链误杀/过度降级)"]
    Arb --> FPM["FP Memory 历史误报记忆 (fp_memory_service.py)"]
    FPM --> Out["可溯源 dataflow_path + 攻击链 + 验证包"]
```

### 五大企业生态桥接要点与 25 用例离线基准
| 语言生态 | 模块文件 | 核心桥接与防误报守卫 | v10 离线基准用例 |
| :--- | :--- | :--- | :--- |
| Go | [go_bridges.py](../../backend/app/services/audit_engine/call_chain_bridges/go_bridges.py) | Echo/Chi/Fiber/Gin 路由与中间件组、gRPC `Register*Server` + `UnaryInterceptor`/`StreamInterceptor`、匿名 `go func()` 与 `errgroup.Go`（`async_task`）；补齐 `db.Raw`/`os.Open`/`http.ServeFile` 等 Sink，排除参数化 `QueryContext` 与 `filepath.Clean` | 6 例（5 脆 + 1 守卫负对照） |
| Python | [python_bridges.py](../../backend/app/services/audit_engine/call_chain_bridges/python_bridges.py) | FastAPI `include_router(..., dependencies=[Depends(...)])` 与 HTTP 中间件、Flask `@before_request`、Django Signals（`@receiver`/`.connect`）、DRF CBV/ViewSet 与 `permission_classes`（正确豁免 `AllowAny`）、`asyncio.create_task`/线程池/Celery/`BackgroundTasks` | 5 例（4 脆 + 1 守卫负对照） |
| TypeScript / Node.js | [node_php_bridges.py](../../backend/app/services/audit_engine/call_chain_bridges/node_php_bridges.py) | Next.js `"use server"` Server Actions 入口与 JSX `action`/`formAction`/`useActionState`、NestJS 构造/属性 DI + `@UseGuards`/`@UsePipes` + `EventEmitter2` + Bull/BullMQ 队列；识别 Zod 与参数化 Prisma/SQL 守卫 | 5 例（4 脆 + 1 守卫负对照） |
| PHP | [node_php_bridges.py](../../backend/app/services/audit_engine/call_chain_bridges/node_php_bridges.py) | ThinkPHP `Route::*` -> 控制器动作与 `Db::query`/`whereRaw` 动态 SQL（拒绝参数化绑定误报）、Laravel `Job::dispatch` -> `handle`、`Event::listen` -> Listener、`$this->middleware`（`only`/`except`）与 `basename` 白名单守卫 | 5 例（4 脆 + 1 守卫负对照） |
| Java / Kotlin | [java_bridges.py](../../backend/app/services/audit_engine/call_chain_bridges/java_bridges.py) | Spring AOP `@Aspect` / `@Pointcut` / `@Before` / `@Around`（含参数绑定与跨切面点）、Quartz `JobBuilder.newJob` -> `AbstractQuartzJob.execute` -> `doExecute`、JVM `Runnable`/`Callable` 及扩充 `path_io` 文件穿越 Sink | 4 例（3 脆 + 1 守卫负对照） |

- **v10 离线基准验证结果**（[test_v10_enterprise_multilang_benchmark.py](../../backend/tests/benchmarks/test_v10_enterprise_multilang_benchmark.py)）：25 用例（20 脆弱多跳链 + 5 安全守卫负对照）离线实测 **`tp=20 / fn=0 / tn=5 / fp=0`**，**`recall=1.0`、`precision=1.0`、`guard_precision=1.0`**（运行耗时约 `0.38s`）。

---

## 4. Docker 离线沙箱体系、动态溯源与受控只读回退

ShadowLens 在隔离、离线、非 root 的 Docker 容器中运行静态分析与动态 PoC/补丁验证，通过 [SandboxImageRouter](../../backend/app/services/audit_engine/sandbox/router.py) 按目标仓库语言与模式自动选择镜像，并将容器溯源信息完整附着在验证工件中。

### 多档 GHCR 沙箱镜像与镜像源构建
- **官方预构建多架构镜像（GHCR）**：
  - `base`：`deepaudit/sandbox-base:latest`（同时兼容旧标签 `deepaudit/sandbox:latest`，对应 `ghcr.io/lintsinghua/deepaudit-sandbox:latest`），内置 Python 3.12、Node 20、Semgrep（含 `/opt/rules/semgrep` 离线规则）、`ast-grep`、Bandit、Gitleaks、OSV-Scanner、`basedpyright`、TypeScript LS、PHP CLI 等。
  - `jvm-go`：`deepaudit/sandbox-jvm-go:latest`（对应 `ghcr.io/lintsinghua/deepaudit-sandbox:jvm-go-latest`），在 `base` 之上集成 OpenJDK 17、Go、`gosec`、`gopls` 与 Eclipse `jdtls`。
  - 可选扩展档位：`native`（`clangd`/`cppcheck`/`flawfinder`/`rust-analyzer`）与 `deep`（Zulu JDK 21 + Joern，可选 `--with-codeql`）。
- **受限网络镜像构建支持**：[docker/sandbox/Dockerfile.base](../../docker/sandbox/Dockerfile.base) 暴露 `PYTHON_BASE_IMAGE`、`NODE_BASE_IMAGE`、`ALPINE_BASE_IMAGE` 构建参数；[docker/sandbox/build.sh](../../docker/sandbox/build.sh) 支持 `--mirror <prefix>` 统一前缀与单独基镜像覆写（详见 [docker/sandbox/README.md](../../docker/sandbox/README.md)）。

### 容器隔离边界与动态 `sandbox_provenance`
- **零特权离线运行**：[sandbox/manager.py](../../backend/app/services/audit_engine/sandbox/manager.py) 以 `user="1000:1000"`、`network_mode="none"`、`cap_drop=["ALL"]`、`security_opt=["no-new-privileges:true"]`、`init=True` 启动容器；目标源码 `/workspace` 只读挂载，仅开放 `nosuid,nodev` 的 tmpfs 临时目录，并限定内存、CPU 与 PID 配额。
- **动态溯源契约（`sandbox_provenance`）**：`PersistentSandbox` 暴露只读属性 `image`、`image_digest`（优先取镜像 `RepoDigests`，回退短镜像 ID）与 `network_mode`；Verifier 在执行 `sandbox_exec` / `sandbox_http` 后，经 `_SandboxEvidence.provenance_summary()` 将 `{"image", "image_digest", "exit_code", "network_mode": "none", "commands_run"}`（命令条数与长度均有界截断）写入 `verification_artifact.sandbox_provenance`。静态 `tier_c_static` 严格保持 `sandbox_provenance = None`、`not_executed = True`、`poc_output = None`。

### 显式启用的宿主机只读静态回退（`sast/local_fallback.py`）
- 当运行环境未安装 Docker 时，ShadowLens 默认仅使用内置源码索引与 `_seed_offline_signals()`，不调用宿主机任何外部二进制工具。
- 仅当运维人员显式设置 **`SHADOWLENS_ALLOW_HOST_SAST_FALLBACK=true`**（或 `1`/`yes`）时，[sast/local_fallback.py](../../backend/app/services/audit_engine/sast/local_fallback.py) 才会按严格白名单探测 PATH 中的 4 个只读静态扫描器（`semgrep`、`ast-grep`/`sg`、`gitleaks`、`bandit`），以 `shell=False`、严格超时与进程组强杀、工作区 `cwd` 锁定、越界符号链接跳过与宿主机绝对路径脱敏方式执行扫描，结果标记 `source="host_static_fallback"` 与 `host_static_fallback:` 聚类前缀。
- **硬安全不变量**：开启宿主机只读 SAST 回退后 `self.sandbox` 仍严格保持为 `None`，**绝不启用 `sandbox_exec`、`sandbox_http`、`tier_a_poc` 或 `tier_b_script`**，确保宿主机零动态代码执行。

---

## 5. 任务状态机、脏检查点去毒与两级自动续跑

为避免长耗时审计因单次模型流超时、推理复读死循环或后端重启而“误报已完成”或“丢进度”，系统以 `AgentTaskStatus.PARTIAL = "partial"` 表达未完整收口状态，并在 **Agent 单节点**、**Worker 任务循环** 与 **后端进程启动** 三个层面实现受控自动续跑与上下文去毒。

```mermaid
stateDiagram-v2
    [*] --> pending: "POST /agent-tasks (默认不限 Token/超时, c=2, auto_resume=true)"
    pending --> running: "worker _claim_run 抢占 run_id"

    running --> completed: "全部切片与复核/验证完成且无未恢复异常"
    running --> partial: "存在失败/跳过切片、未完复核项或 budget_exhausted"
    running --> failed: "不可恢复异常 / 后端进程中断"
    running --> cancelled: "POST /cancel"
    running --> paused: "SteeringBar 暂停"

    partial --> running: "Worker 自动续跑 (含 slice/critic/verifier 签名, 轮次<3, 2轮无进展熔断)"
    failed --> running: "服务重启启动自动续跑 (仅原 running 任务, 串行恢复)"
    partial --> running: "手动 POST /resume (预算耗尽/超时自动清零为 None)"
    failed --> running: "手动 POST /resume (重置 auto_retry 与 auto_resume 计数)"
    cancelled --> running: "手动 POST /resume"
    paused --> running: "手动 POST /resume"

    completed --> [*]
```

### 防死循环、推理循环去毒（`c047256`）与所有权保护
- **推理循环与空回复显式分类（[litellm_adapter.py](../../backend/app/services/llm/adapters/litellm_adapter.py)）**：流式异常捕获层识别网关中止的复读推理循环（`reasoning_loop`）与输出全耗在推理过程导致的空回复（`empty_reasoning_reply`），剥离 LiteLLM 模板尾注并脱敏内联密钥（`Bearer` / `sk-*`），向前端与日志透出清晰摘要而非笼统的 `unknown`。
- **脏检查点去毒重跑（[runtime/gateway.py](../../backend/app/services/audit_engine/runtime/gateway.py) + [agents/orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py)）**：`is_context_poisoning_error()` 识别推理复读、空回复与长度截断类上下文中毒错误；在单节点自动重试与恢复上次失败检查点时，只要无 `in_flight_write` 且尚未提交工件，编排器会丢弃中毒的历史对话上下文并微调采样温度干净重跑（`execute_fresh_depoisoned`），避免回放同一段脏上下文再次卡死。
- **Worker 级自动续跑覆盖切片与复核/验证阶段（[persistence.py](../../backend/app/services/audit_engine/persistence.py)）**：
  - 仅在 `status == "partial"`、`auto_resume=True`、未取消、`auto_resume_rounds < AGENT_AUTO_RESUME_MAX_ROUNDS`（默认 `3`）且所有失败节点均通过 `is_recoverable_error()` 校验时触发；遇 `401`/`403`/取消/`budget_exhausted` 立即停止。
  - `_should_auto_resume_partial()` 将未完成签名扩展为 `slice:<id>` + `critic:<finding_id>` + `verifier:<finding_id>`，并把 Critic 判决数与 Verifier 收口数一并纳入进展计数；若连续 2 轮未完成签名一致且进展未增加，主动熔断为 `partial`。
  - 原子锁使用 `locked_run_task(..., statuses=(RUNNING, PARTIAL))` 校验 `run_id` 所有权，同时推进 `run_started_at` 供前端重连 SSE。
- **启动自动续跑与历史兼容**：[main.py](../../backend/app/main.py) 的 `recover_interrupted_v2_tasks()` 将进程重启前孤儿任务标为 `failed` 并在后台**串行**调用 `_auto_resume_recovered_tasks()` 恢复；`AgentTaskResponse._normalize_legacy_partial` 自动将带中断记录的旧 `completed` 历史数据归一展示为 `partial`。

---

## 6. 原生 6-Stage 前端工作台与 SSE 实时流自愈时序

v10 前端审计页（[pages/AgentAudit/index.tsx](../../frontend/src/pages/AgentAudit/index.tsx)）默认面向审计流程升级为 **原生 6-Stage 工作台**，同时保留完整的 **Engineer Debug View（`?view=debug`）**，并与后端单调递增的 `sequence` 游标协同实现断线补齐与状态自愈。

### 原生 6-Stage 工作台信息架构
- **阶段流水线头部（[StagePipelineHeader.tsx](../../frontend/src/pages/AgentAudit/components/StagePipelineHeader.tsx)）**：围绕 `baseline` / `architect` / `hunting` / `critic` / `verification` / `reporting` 六阶段消费 `repo_stats.stage_telemetry`，支持阶段直达切换、`quick` 深度跳过阶段软化提示，以及一键切换 `?view=debug` 工程师调试视图（非 v2 历史任务自动使用调试视图）。
- **Phase 0 基线视图（[StageBaselineView.tsx](../../frontend/src/pages/AgentAudit/components/StageBaselineView.tsx)）**：结构化展示 `scan_breakdown`（扫描文件数、入口目录分布、危险操作统计、SAST/离线规则命中与分诊覆盖），对缺少 `scan_breakdown` 的 v9 历史任务提供基于 `slice.target_files` 的安全目录回退。
- **Phase 2 架构视图（[StageArchitectView.tsx](../../frontend/src/pages/AgentAudit/components/StageArchitectView.tsx)）**：展示 Architect 产出的 `project_map`（模块、角色、信任边界、关键资产、安全控制）、`entrypoint_reconciliation`（基线入口与代码复核对账）及 `high_risk_flows` 高危流切片映射。
- **Phase 3–6 执行与验证视图（[StageExecutionViews.tsx](../../frontend/src/pages/AgentAudit/components/StageExecutionViews.tsx) + [VerificationPacketCard.tsx](../../frontend/src/pages/AgentAudit/components/VerificationPacketCard.tsx)）**：串联狩猎进度、对抗复核/仲裁明细、验证包（明确区分“沙箱已执行 + `sandbox_provenance`”与“未执行静态请求模板 + `expected_observation`”）以及组合攻击链图谱 `AttackPathGraph`。
- **实时活动侧栏（[LiveActivityRail.tsx](../../frontend/src/pages/AgentAudit/components/LiveActivityRail.tsx)）**：按 `orchestrator` / `architect` / `hunter` / `critic` / `arbiter` / `verifier` 角色实时分组展示当前活动与耗时，不离开当前阶段视图即可掌控全局进展。

### SSE 实时流、断线补齐与状态自愈时序
`frontend/src/pages/AgentAudit/hooks/useAgentAuditState.ts` 与 `index.tsx` 处理刷新、断流、自动续跑切段以及并发点击 `POST /resume` 返回 `409` 的场景：

```mermaid
sequenceDiagram
    participant U as 用户浏览器
    participant UI as AgentAudit 6-Stage 工作台 (index.tsx)
    participant Hook as useAgentAuditState
    participant API as FastAPI (/agent-tasks)
    participant DB as PostgreSQL (agent_events)

    UI->>API: GET /agent-tasks/{id}
    API-->>UI: task (status, run_started_at, slices, repo_stats.stage_telemetry)
    Hook->>API: GET /events?after_sequence=0&limit=500
    API->>DB: 读取历史事件分页
    DB-->>Hook: 历史事件 (更新 cursor)
    Hook->>API: GET /events SSE (after_sequence=cursor)
    API-->>Hook: 实时事件流 (48ms 节流刷入 TraceJournal 与 LiveActivityRail)

    Note over Hook,API: 场景 A：SSE 序号跳号或网络中断
    Hook->>API: GET /events?after_sequence=cursor (补齐缺失序号)
    API-->>Hook: 补齐记录后重新衔接 SSE

    Note over Hook,API: 场景 B：后端重启或自动续跑导致短暂终态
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

## 6.5 ShadowLens v11 核心演进架构（Wave 11A–11D）

ShadowLens v11 在保持 AGPL-3.0 单头数据库（`017_system_settings`，零新建 Alembic 迁移）与双仓严格隔离的前提下，从**精准控制与跨轮记忆（Wave 11A）**、**交互式安全研判工作台（Wave 11B）**、**深层逻辑/可达性/离线沙箱硬化（Wave 11C）** 到 **生态开放与私仓发现毕业闭环（Wave 11D）** 完成了四大体系升级。

### 6.5.1 `skipped_scope` 切片语义、6 角色多模型路由、高危双 Critic 共识与 `ProjectSecurityMemory`（Wave 11A）

```mermaid
flowchart TD
    Plan["Phase 2 切片规划 (slicer.py)"]
    Active["活跃范围切片 P0/P1 (pending -> completed)"]
    ScopeSkip["档位范围外 P2 切片 (status=skipped_scope)"]
    BudgetSkip["超容量/预算裁剪切片 (status=skipped_budget)"]

    Expand["POST /agent-tasks/{id}/expand-slices (StageHuntingView 多选追加深挖)"]
    Complete["全部活跃切片完成且 skipped_budget=0 -> status=completed"]

    MemLoad["Phase 0/3 _hydrate_project_security_memory (project_security_memory.sqlite)"]
    MemKey["主键: (project_id, file_sha256, symbol_key) WAL SQLite"]
    Force{"force_full_reaudit=true?"}
    MemReuse["复用已验证 CompositionalSummaryRecord + 防御原语 (memory_cache_hits)"]
    MemPersist["任务收口 _persist_project_security_memory (memory_persisted_entries)"]

    Route["6 角色模型路由 (architect / hunter / critic / critic_secondary / verifier / copilot)"]
    SevCheck{"dual_critic_high_severity 且 severity in high/critical?"}
    PrimaryC["Primary Critic (ModelRole.CRITIC)"]
    SecondaryC["Secondary Critic (ModelRole.CRITIC_SECONDARY + CRITIC_SKEPTIC_ADDENDUM)"]
    Agree{"主/副 Critic 裁决一致?"}
    Consensus["达成共识 -> 写入 dual_critic_decisions 并入 Verifier"]
    Escalate["产生分歧 -> 升级 Arbiter 冲突仲裁 (escalated_to_arbiter=true)"]

    Plan --> Active
    Plan --> ScopeSkip
    Plan --> BudgetSkip
    ScopeSkip -->|"按需勾选追加"| Expand --> Active
    Active --> Complete

    Force -->|"否"| MemLoad --> MemKey --> MemReuse
    Force -->|"是"| Active
    Complete --> MemPersist

    Route --> Active
    Active --> SevCheck
    SevCheck -->|"是"| PrimaryC
    SevCheck -->|"是"| SecondaryC
    PrimaryC --> Agree
    SecondaryC --> Agree
    Agree -->|"一致"| Consensus
    Agree -->|"分歧"| Escalate
```

- **`skipped_scope` 语义与按需切片扩展**：
  - [blackboard/models.py](../../backend/app/services/audit_engine/blackboard/models.py) 为 `AuditSlice.status` 新增 `"skipped_scope"`，[slicer.py](../../backend/app/services/audit_engine/agents/slicer.py) 在 `standard` 档位下将非核心 P2 切片标记为 `skipped_scope` 而非 `skipped_budget`；[orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py) 统计 `repo_stats["slices_skipped_scope"]` 且在 `_restore_resume_slices` 中绝不误促回 `pending`，从而使 `standard` 审计在全部 P0/P1 切片与复核/验证收口后准确进入 **`completed`**（彻底消除 v10 的误标 `partial`）。
  - 研究员可在 [StageExecutionViews.tsx](../../frontend/src/pages/AgentAudit/components/StageExecutionViews.tsx)（`StageHuntingView`）的“档位跳过 / 预算跳过”分组中勾选目标切片并触发 `POST /api/v1/agent-tasks/{id}/expand-slices` 按需追加深挖。
- **6 角色模型路由矩阵与高危双 Critic 共识**：
  - [pipeline.py](../../backend/app/services/audit_engine/pipeline.py) 定义 `ROLE_MODEL_KEYS = ("architect", "hunter", "critic", "critic_secondary", "verifier", "copilot")`，前端 [RoleModelRoutingCard.tsx](../../frontend/src/components/settings/RoleModelRoutingCard.tsx) 默认所有角色继承主模型，同时支持按角色独立覆写 `provider` / `model` / `baseUrl` / 掩码 `apiKey` 及开关 `dualCriticHighSeverity`、`enableProjectSecurityMemory`。
  - 当开启 `dual_critic_high_severity` 且候选漏洞严重度为 `high` / `critical` 时，[orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py) 并发调用 Primary Critic 与注入了 [prompts.py](../../backend/app/services/audit_engine/agents/prompts.py) 中 `CRITIC_SKEPTIC_ADDENDUM` 的 Secondary Critic；裁决一致则直接达成共识，若在 `verdict` 或严重度上出现分歧则自动升级至 Arbiter 仲裁，并将全量裁决轨迹写入 `repo_stats["dual_critic_decisions"]`。
- **`ProjectSecurityMemory` 跨轮次安全记忆**：
  - [project_security_memory.py](../../backend/app/services/audit_engine/project_security_memory.py) 基于线程安全的 WAL 模式 SQLite（`project_security_memory.sqlite`），以 `(project_id, file_sha256, symbol_key)` 为主键缓存已验证函数安全摘要与防御原语。
  - 下次对同一项目运行审计（且未勾选 `force_full_reaudit`）时，`_hydrate_project_security_memory` 按文件 SHA-256 精确命中未变更文件并记录 `memory_cache_hits` / `memory_reused_files`；任务收口后 `_persist_project_security_memory` 仅持久化已完成切片对应文件的摘要并记录 `memory_persisted_entries`。

### 6.5.2 交互式安全研判工作台（Wave 11B）

Wave 11B 在 [research_workbench.py](../../backend/app/api/v1/endpoints/research_workbench.py) 中交付 6 个受项目 RBAC 与路径越界隔离保护的交互式端点，并在 6-Stage 前端工作台无缝联动：

```mermaid
flowchart LR
    UI["6-Stage / Debug 前端工作台"]

    subgraph Drawers["交互式抽屉与工坊组件"]
        SrcD["SourceCodeDrawer.tsx (行号高亮 + 关联漏洞 + 追问 Copilot)"]
        CopD["AuditCopilotDrawer.tsx (多轮研判 + 工具调用轨迹 + 引用跳转)"]
        RepW["PocReplayWorkshop.tsx (沙箱隔离重放 / 授权 HTTP 目标重放)"]
        VarD["VariantSweepDialog.tsx (ast-grep / 正则全仓与同权兄弟项目变体狩猎)"]
    end

    subgraph API["research_workbench.py REST API"]
        E1["GET /agent-tasks/{id}/source-file (严格路径边界隔离)"]
        E2["POST /copilot/ask + GET /copilot/history (copilot_service.py)"]
        E3["POST /findings/{fid}/variant-sweep (variant_sweeper.py)"]
        E4["POST /findings/{fid}/replay (poc_replay_service.py)"]
        E5["POST /findings/{fid}/regression-pack (回归测试 + fix_diff + PR Markdown)"]
    end

    subgraph Guards["安全与诚实性护栏"]
        G1["normalize_repo_rel_path 阻断 ../ 与符号链接逃逸 (400)"]
        G2["CodeIndex + CallSupergraph + HardGate 自动晋升校验"]
        G3["沙箱重放强制 --network none + sandbox_provenance + 审计日志"]
        G4["tier_c_static 严格阻断自动 Dual-Proof (dual_proof_skipped_reason)"]
    end

    UI --> Drawers
    SrcD --> E1 --> G1
    CopD --> E2 --> G2
    VarD --> E3 --> G1
    RepW --> E4 --> G3
    RepW --> E5 --> G4
```

- **源码预览抽屉（[SourceCodeDrawer.tsx](../../frontend/src/pages/AgentAudit/components/SourceCodeDrawer.tsx)）**：在 [StageArchitectView.tsx](../../frontend/src/pages/AgentAudit/components/StageArchitectView.tsx) 与 `FindingsPanel` 中点击任意 `file:line` 引用直接弹出侧栏源码窗口，高亮关联漏洞行，并支持一键将上下文带入 Audit Copilot。
- **接地气的 Audit Copilot（[copilot_service.py](../../backend/app/services/audit_engine/copilot_service.py) + [AuditCopilotDrawer.tsx](../../frontend/src/pages/AgentAudit/components/AuditCopilotDrawer.tsx)）**：复用 `ModelRole.COPILOT` 路由，绑定当前任务的 `CodeIndex`、`CallSupergraph` 与可选隔离沙箱，持久化会话线程（`GET /copilot/history`），并在 `promote_findings=True` 时经 HardGate 词法锚定后方可将新发现晋升落库。
- **全仓/跨项目变体狩猎（[variant_sweeper.py](../../backend/app/services/audit_engine/variant_sweeper.py) + [VariantSweepDialog.tsx](../../frontend/src/pages/AgentAudit/components/VariantSweepDialog.tsx)）**：根据已有漏洞自动派生 `ast-grep` 或正则表达式模式，扫描当前仓库及用户拥有 `VIEW` 权限的兄弟项目（自动去重原发现位点）。
- **PoC 重放验证工坊与回归 PR 包（[poc_replay_service.py](../../backend/app/services/audit_engine/poc_replay_service.py) + [PocReplayWorkshop.tsx](../../frontend/src/pages/AgentAudit/components/PocReplayWorkshop.tsx)）**：支持 `--network none` Docker 隔离脚本重放与带请求头脱敏/审计日志的授权 HTTP 目标重放；一键生成语言适配的回归单测、Unified `fix_diff` 与 PR 说明文档，且对 `tier_c_static` 静态模板严格阻断 Dual-Proof 执行并返回明确 `dual_proof_skipped_reason`。

### 6.5.3 业务逻辑/IDOR 差分分析、可达性 SCA、攻击面漂移与深层沙箱/gosec 硬化（Wave 11C）

- **零 LLM 业务逻辑与 IDOR 差分分析（[business_logic_analyzer.py](../../backend/app/services/audit_engine/business_logic_analyzer.py)）**：基于 Phase 0 `Route x Authz Matrix` 与局部控制器源码，确定性识别三类高价值逻辑缺陷并写入 `repo_stats.recon_model.business_logic_anomalies`：
  1. `sibling_missing_authz`（同控制器/同文件路由组高鉴权比例下的单点漏鉴权，CWE-862）；
  2. `horizontal_idor_candidate`（携带对象 ID 参数却缺少归属/租户校验的横向越权候选，CWE-639）；
  3. `workflow_guard_missing`（导出/审批/退款等敏感业务动作缺少角色或状态机守卫，CWE-841）。
- **可达性 SCA 分类器（[reachable_sca.py](../../backend/app/services/audit_engine/reachable_sca.py)）**：跨 PyPI / npm / Maven / Go / Packagist / crates.io 将依赖 CVE 包坐标映射至源码导入前缀，结合 `CodeIndex` 导入边与 `CallSupergraph` 调用链把每条依赖 CVE 确定性分级为 `reachable`（可达）/ `imported_only`（仅导入）/ `unreachable`（未调用），并在 [StageBaselineView.tsx](../../frontend/src/pages/AgentAudit/components/StageBaselineView.tsx) 与 [attack_chain_composer.py](../../backend/app/services/audit_engine/attack_chain_composer.py) 中高亮展示与攻击链关联。
- **跨轮次攻击面漂移面板（[AttackSurfaceDriftPanel.tsx](../../frontend/src/pages/AgentAudit/components/AttackSurfaceDriftPanel.tsx)）**：嵌入 `StageReportingView`，对比同项目历史基线任务与当前任务（联动 `GET /api/v1/agent-tasks/{id}/diff`），可视化呈现新增暴露路由、被移除的鉴权保护以及新增/已修复/回归漏洞。
- **`deepaudit/sandbox-deep:latest`（Joern `4.0.583`）与离线 Go `gosec` 根因修复**：
  - **Joern 深层沙箱硬化（[joern.py](../../backend/app/services/audit_engine/intelligence/backends/joern.py)）**：针对 `PersistentSandbox` 将 `/tmp` 挂载为 `noexec` tmpfs 导致 `flatgraph`/`zstd-jni` 崩溃的问题，通过 `JAVA_TOOL_OPTIONS=-Djava.io.tmpdir=/var/tmp` 与 `TMPDIR=/var/tmp` 在 `arm64`/`amd64` 离线容器中稳定运行 Joern `4.0.583`（Zulu JDK 21）；同步过滤 Joern stdout 中的 Log4j `[INFO ]` 行，并通过读取 `io.joern.joern-cli-*.jar` 在 ~50ms 内准确探测版本。
  - **离线 Go `gosec` 120s 超时/OOM 根因修复（[sast/runner.py](../../backend/app/services/audit_engine/sast/runner.py)）**：Wave 5 在 1 GiB cgroup 离线容器中 `gosec` 默认 `-concurrency=12` 与 `semgrep` 并发触发内存峰值撞顶（1 GiB OOM/颠簸 → `131.9s` 超时）。v11 通过 `_GOSEC_ENV`（`GOCACHE=/tmp/gocache`、`GOMODCACHE=/tmp/gomodcache`、`GOPROXY=off`、`GOSUMDB=off`、`GOTOOLCHAIN=local`、`GOMAXPROCS=2`、`GOFLAGS='-gcflags=all=-N -l'`）、`-concurrency=1 -no-fail -exclude-generated -tests=false` 与 `self._heavy_scan` 重型扫描器互斥串行，将 `v10-go-enterprise` 全量基线 SAST 耗时从 **`131,949ms`（超时 0 命中）** 降至 **`8,605ms`（0 超时、5 条真实 `gosec` 命中）**。

### 6.5.4 MCP 11 工具白名单、`shadowlens_cli`、PR Audit Bot 与私仓发现毕业闭环（Wave 11D）

```mermaid
flowchart LR
    IDE["IDE / Agent 客户端"] -->|"MCP HTTP / stdio (11 只读/白名单工具)"| MCP["backend/app/mcp/tools.py (RBAC VIEW + 路径脱敏 + UNTRUSTED_DATA_NOTICE)"]
    Dev["开发者 / CI Runner"] --> CLI["shadowlens_cli (audit / diff / sarif / doctor / mcp-serve)"]
    GH["GitHub Pull Request"] --> Bot[".github/workflows/shadowlens-pr-audit.example.yml (Diff + SARIF Gate + Sticky Comment)"]
    Bot --> CLI
    CLI --> API["ShadowLens FastAPI 控制面"]
    MCP --> API

    API -->|"已确认漏洞 JSON (脱敏导出)"| Grad["私仓 scripts/graduate_finding_to_pack.py (零 core 导入)"]
    Grad -->|"Semgrep / ast-grep YAML + 7角色 Prompt 教训"| Pack["私仓 packs/default-private-pack v1.1.0"]
    Pack -.->|"SHADOWLENS_PACK_DIR 只读挂载"| API
```

- **MCP 11 工具安全白名单（[backend/app/mcp/tools.py](../../backend/app/mcp/tools.py)）**：在 v10 既有 7 工具（`list_projects`、`get_project_findings`、`get_finding_evidence`、`get_route_matrix`、`get_task_diff`、`get_engine_health`、`submit_finding_review`）基础上，新增 4 个纯只读工具——`shadowlens_project_map`、`shadowlens_trace_call_chain`、`shadowlens_reachable_sca`、`shadowlens_variant_sweep`，全部强制 `ProjectPermission.VIEW` 鉴权、宿主机路径/密钥脱敏、`UNTRUSTED_DATA_NOTICE` 标注，且严格零命中 `FORBIDDEN_TOOL_TERMS`。
- **开发者 CLI 与 PR Audit Bot（[backend/app/cli/shadowlens_cli.py](../../backend/app/cli/shadowlens_cli.py) + [scripts/shadowlens_cli.py](../../scripts/shadowlens_cli.py) + [shadowlens-pr-audit.example.yml](../../.github/workflows/shadowlens-pr-audit.example.yml)）**：提供 `audit`、`diff`、`sarif`（退出码 `0` 通过 / `2` 门禁阻断 / `1` 错误）、`doctor`（API 与 `--local`）与 `mcp-serve` 五大子命令，并配套可复用的 GitHub Actions PR Audit Bot 工作流模板（自动发布/更新包含严重度、Reachable SCA、攻击链与门禁状态的粘性 PR 评论并上传 SARIF 至 Code Scanning）。
- **私仓发现毕业闭环（`XavierJu007/ShadowLens`）**：私仓保持**零 `core/` 代码导入**；新增 `scripts/graduate_finding_to_pack.py` 将已确认漏洞自动转化为脱敏的 Semgrep YAML、ast-grep YAML 与受限于 7 个 `ALLOWED_PROMPT_ROLES` 的 Markdown 教训片段；私仓 `packs/default-private-pack` 升级至 `v1.1.0`（30 条离线校验通过的 Semgrep 规则 + 23 条 ast-grep 规则），`sidecar/chain_annotator.py`（`v1.1.0`）新增 Protocol v1 只读 Reachable SCA 与业务逻辑/IDOR 攻击链注释。

---

## 6.6 ShadowLens v12 核心演进架构（Wave 12A–12C）

ShadowLens v12 在维持 AGPL-3.0 零私有耦合、Alembic 单头（`017_system_settings`，零新建数据库迁移）与全包零 Tarjan AST 循环依赖不变量的前提下，从**沙箱稳定性与跨轮切片级加速（Wave 12A）**、**对抗投毒/逃逸硬化与深层跨服务分析（Wave 12B）** 到 **成本性能遥测热力图与双模基准评测实验室（Wave 12C）** 完成了三轮生产级演进。

### 6.6.1 全生命周期托管沙箱 GC、超时自愈、切片级安全记忆与 Critic 批量合审（Wave 12A）

```mermaid
flowchart TD
    Create["PersistentSandbox._create (sandbox/manager.py)"]
    Vol["显式带标签临时卷 deepaudit-ws-{task}-{uuid} (deepaudit.managed=true, deepaudit.ephemeral=true)"]
    Tmpfs["有界 tmpfs (/work=256m, /tmp=256m, /home/sandbox=64m, nosuid,nodev)"]
    PhaseSB["分阶段沙箱生命周期 (Baseline 后关闭, Verification 按需重建, _close 强删容器+卷)"]

    GC["cleanup_managed_sandboxes 3层回收 (FastAPI lifespan 启动 + 600s 后台定时 + Admin API/CLI)"]
    Exempt["仅操作带 deepaudit.managed / shadowlens.managed 标签资源; 豁免运行中 AgentTask; 零触碰非托管容器"]

    SliceMem["slice_audit_memory (WAL SQLite + slice_memory.py)"]
    FP["确定性切片指纹: target_files SHA-256 + callee_summaries + auth_route_cfg_v1 + rule_version=v12"]
    Reuse{"指纹命中且全部缓存发现校验通过?"}
    SkipMem["0ms / 0 Token 复用已验证切片发现 (slices_skipped_memory += 1)"]
    Hunt["Hunter 正常深挖 + _record_slice_to_memory (fail-closed: 任意发现校验失败即中止写入)"]
    Batch["review_batcher.py (同文件 medium/low 批量合审; high/critical 保持独立双 Critic)"]

    Create --> Vol --> Tmpfs --> PhaseSB
    PhaseSB --> GC --> Exempt
    SliceMem --> FP --> Reuse
    Reuse -->|"命中"| SkipMem --> Batch
    Reuse -->|"未命中"| Hunt --> Batch
```

- **`sandbox_exec` 超时与断点续跑死循环根因修复（[runtime/tool_protocol.py](../../backend/app/services/audit_engine/runtime/tool_protocol.py)、[runtime/loop.py](../../backend/app/services/audit_engine/runtime/loop.py)、[tools/sandbox.py](../../backend/app/services/audit_engine/tools/sandbox.py)）**：
  - 将 `sandbox_exec` / `sandbox_http` 内部命令超时严格钳制在外层工具预算之下，超时后返回可恢复的结构化 JSON（`timed_out=true`）而非阻塞检查点写入屏障；连续 2 次超时自动注入静态验证引导提示，并修复历史卡死 `sandbox_exec` 检查点的自动/手动续跑路径。
  - 自有沙箱采用分阶段生命周期管理：Baseline 阶段完成后即释放容器，进入 Verification 阶段时按需拉起，显著缩短空置容器存活窗口。
- **全生命周期托管沙箱 GC（[sandbox/manager.py](../../backend/app/services/audit_engine/sandbox/manager.py)、[main.py](../../backend/app/main.py)、[system_health.py](../../backend/app/api/v1/endpoints/system_health.py)、[shadowlens_cli.py](../../backend/app/cli/shadowlens_cli.py)）**：
  - 淘汰未加标签的匿名 `/workspace` 卷，改用显式带标签临时卷 `deepaudit-ws-{task_key}-{short_uuid}`（标签 `deepaudit.managed=true`、`deepaudit.ephemeral=true`、`deepaudit.task_id`），限制全部 tmpfs 容量，并在 `_create()` 异常与 `_close()` 中强制级联销毁容器与临时卷；同步覆盖 [patch_verification_service.py](../../backend/app/services/patch_verification_service.py) 全部容器运行点（`shadowlens.managed=true`）。
  - `cleanup_managed_sandboxes()` 通过 FastAPI 启动回收、每 `600s` 可取消后台定时回收、管理员端点 `POST /api/v1/system/sandboxes/cleanup` 与 `shadowlens_cli.py doctor --cleanup-sandboxes` 四通道生效；**严格标签隔离**，绝不触碰未标记的宿主机/数据库/其他项目容器，并豁免当前 `status="running"` 的活跃 `AgentTask`。
- **切片级安全记忆与同文件 Critic 批量合审（[project_security_memory.py](../../backend/app/services/audit_engine/project_security_memory.py)、[slice_memory.py](../../backend/app/services/audit_engine/slice_memory.py)、[review_batcher.py](../../backend/app/services/audit_engine/review_batcher.py)）**：
  - 在 `project_security_memory.sqlite` 中新增 `slice_audit_memory` 表，按 `(project_id, slice_key, slice_fingerprint)` 缓存已验证切片发现；指纹涵盖目标文件 SHA-256、关联被调函数摘要哈希、仓库鉴权/路由/清单文件结构指纹（`auth_route_cfg_v1`）与规则版本 `v12`。
  - **写读双向 Fail-Closed 校验**：`validate_cached_slice_findings()` 使用区分大小写且带词边界约束的宿主机路径正则（避免将 `/api/admin/users/search` 等 HTTP 路由误判为 macOS `/Users/` 路径）；若写入阶段任一发现未通过校验，`_record_slice_to_memory()` 立即中止写入而不落盘残缺/空列表，杜绝温启动误跳漏报。
  - `review_batcher.py` 将同文件 `medium`/`low` 候选发现安全打包提交 Critic 合审，同时严格隔离 `high`/`critical` 发现走独立双 Critic 共识通道。

### 6.6.2 3 层防代码投毒、沙箱防逃逸硬化、Hybrid Joern 与跨服务/2-Step 鉴权 PoC（Wave 12B）

```mermaid
flowchart LR
    Repo["不可信目标仓库代码"] --> L2["Layer 2 静态投毒扫描 (prompt_defense.py: BiDi / 零宽 / 覆写 / 伪造标签)"]
    Repo --> L1["Layer 1 随机 Nonce 围栏 (UNTRUSTED_CODE_{nonce} + 控制令牌中和)"]
    L2 -->|"recon_model.poisoning_alerts"| BaseUI["StageBaselineView 投毒告警条"]
    L1 --> Agents["Architect / Hunter / Critic / Verifier / Copilot"]
    Agents --> L3["Layer 3 Critic 非注释反证门禁 (submissions.py: 阻断纯注释 WAF 误报洗白)"]

    Repo --> XSvc["cross_service_bridges.py (Proto/gRPC + Feign/HTTP + Kafka/RMQ/Redis/SQS + IaC 清单)"]
    XSvc --> Super["CallSupergraph (零循环 stdlib 模块)"]
    Super --> HJ["hybrid_joern.py (Top-N P0/P1 切片 -> sandbox-deep:latest CPG 污点流)"]
    HJ --> Agents

    Repo --> AuthH["auth_poc_harness.py (仓库级 Spring/FastAPI/Express/Laravel/Gin 鉴权探测)"]
    AuthH --> PoC["poc_template_synthesizer.py (2-Step 鉴权 PoC, 保持 tier_c_static 诚实契约)"]

    Repo --> SBHard["沙箱防逃逸硬化 (_workspace.py 符号链接/FIFO/炸弹拦截 + env 白名单 + docker-compose.hardened.yml)"]
```

- **3 层防代码提示词投毒体系（[prompt_defense.py](../../backend/app/services/audit_engine/prompt_defense.py)、[tools/source.py](../../backend/app/services/audit_engine/tools/source.py)、[tools/submissions.py](../../backend/app/services/audit_engine/tools/submissions.py)、[recon_model.py](../../backend/app/services/audit_engine/recon_model.py)、[copilot_service.py](../../backend/app/services/audit_engine/copilot_service.py)）**：
  - **Layer 1（随机 Nonce 围栏与令牌中和）**：所有源码读取与工具输出包裹在 `secrets.token_hex(6)` 随机围栏 `<UNTRUSTED_CODE_{nonce}>` 中，中和伪造闭合标签与 LLM 控制令牌（`<|im_start|>`、`<|system|>` 等），且绝不破坏原始代码逻辑。
  - **Layer 2（静态投毒扫描）**：Phase 0 确定性检测 8 类投毒特征（`trojan_source_bidi`、`hidden_zero_width`、`delimiter_spoofing`、`llm_control_token`、`prompt_injection_override`、`verdict_manipulation`、`waf_fp_laundering`、`spoofed_tool_call`），脱敏写入 `repo_stats.recon_model.poisoning_alerts` 并在 `StageBaselineView` 直观警示。
  - **Layer 3（Critic 非注释代码反证门禁）**：`has_non_comment_code_evidence()` 在 `submissions.py` 中强制拦截仅引用注释宣称“上游 WAF 保护/误报”的 `rejected_fp` 裁决，要求必须锚定真实可执行防御代码行。
- **沙箱防逃逸与最小权限硬化（[sandbox/_workspace.py](../../backend/app/services/audit_engine/sandbox/_workspace.py)、[sandbox/manager.py](../../backend/app/services/audit_engine/sandbox/manager.py)、[docker-compose.hardened.yml](../../docker-compose.hardened.yml)）**：
  - 打包工作区与写入 `/work` 时严格拦截符号链接逃逸、FIFO 管道、硬链接以及文件数量/总字节炸弹；容器执行环境变量采用白名单过滤，在进入 Docker 前阻断宿主机 `*_API_KEY`/`*_TOKEN`/`*_SECRET` 等敏感环境变量泄露。
  - 新增生产硬化编排文件 [docker-compose.hardened.yml](../../docker-compose.hardened.yml)，通过 `tecnativa/docker-socket-proxy` 对后端暴露最小权限 Docker API（关闭 `PRIVILEGED`/`NETWORKS`/`SYSTEM`/`SWARM` 等高危端点，不直接挂载宿主机 `/var/run/docker.sock` 至应用容器）。
- **Hybrid Joern CPG 混合深挖（[intelligence/hybrid_joern.py](../../backend/app/services/audit_engine/intelligence/hybrid_joern.py) + [pipeline.py](../../backend/app/services/audit_engine/pipeline.py)）**：
  - 架构规划完成后，`select_hybrid_joern_slices()` 选取 Top-N（默认 `hybrid_joern_top_n=3`）P0/P1 高危切片，在受控预算内拉起带标签 `deepaudit/sandbox-deep:latest` 临时容器运行 Joern CPG 数据流查询，将命中结果以 `repo_stats["hybrid_joern"]` 记录并注入对应切片 Hunter 上下文；若镜像不可用或超时则优雅降级记录 `fallback_reason`，绝不阻塞主流程。
- **跨服务调用桥与 2-Step 鉴权 PoC 引导（[cross_service_bridges.py](../../backend/app/services/audit_engine/call_chain_bridges/cross_service_bridges.py)、[auth_poc_harness.py](../../backend/app/services/audit_engine/auth_poc_harness.py)、[poc_template_synthesizer.py](../../backend/app/services/audit_engine/poc_template_synthesizer.py)）**：
  - `cross_service_bridges.py` 保持纯标准库零循环实现，为 `CallSupergraph` 补齐 Protobuf/gRPC、OpenFeign/HTTP 客户端到跨服务控制器、Kafka/RabbitMQ/Redis/SQS 消息队列发布订阅桥接边，并扫描 Dockerfile / Docker Compose / Kubernetes / Terraform 基础设施高危配置。
  - `auth_poc_harness.py` 自动识别仓库内独立的鉴权配置（如 Spring Security `SecurityConfig.java`、FastAPI `Depends`、Express/Laravel/Gin 认证路由），驱动 `poc_template_synthesizer.py` 为受保护端点生成 2-Step 鉴权登录 + 漏洞触发请求模板，同时严守 `tier_c_static` 诚实性契约（`not_executed=True`、`poc_output=None`）。

### 6.6.3 零迁移成本遥测热力图与双模基准评测实验室（Wave 12C）

- **零迁移成本与性能遥测热力图（[telemetry_analytics.py](../../backend/app/services/audit_engine/telemetry_analytics.py)、[observability_lab.py](../../backend/app/api/v1/endpoints/observability_lab.py)、[TelemetryHeatmapPanel.tsx](../../frontend/src/pages/AgentAudit/components/TelemetryHeatmapPanel.tsx)）**：
  - `GET /api/v1/agent-tasks/{task_id}/telemetry-heatmap`（强制 `ProjectPermission.VIEW` 鉴权）直接聚合既有 `AgentTask` / `AgentTreeNode` / `AuditSlice` / `AgentEvent` / `AgentFinding` 行数据，零数据库迁移输出脱敏的效率 KPI（`tokens_per_active_finding`、`cache_hit_ratio`、`slices_skipped_memory`、`estimated_tokens_saved`）、阶段与角色 Token/耗时柱状分布、高耗切片热力榜（区分 `skipped_memory` / `skipped_scope` / `high_burn`）以及慢工具 `avg`/`p95`/`max`/超时诊断表。
  - 前端 `TelemetryHeatmapPanel` 以默认折叠的懒加载方式嵌入 `StageReportingView`（零首屏额外请求噪声），4 套主题（`nixie`/`tactical`/`arcade`/`daylight`）全语义令牌适配。
- **双模基准评测实验室（[benchmark_lab.py](../../backend/app/services/audit_engine/benchmark_lab.py)、[BenchmarkLab.tsx](../../frontend/src/pages/BenchmarkLab.tsx)）**：
  - **Mode A 离线确定性基准**（`POST /api/v1/benchmark-lab/run-offline` + `GET /api/v1/benchmark-lab/runs`）：在进程内单飞 `asyncio.Lock` 保护下（并发触发返回 HTTP `409`）一键运行 25 例五语言企业调用链基准 + 4 项专项防御冒烟校验（BizLogic/IDOR、Reachable SCA、Cross-Service & IaC、Anti-Poisoning），并将脱敏结果原子写入 `benchmark_lab_runs.json`（上限保留最近 30 次）。
  - **Mode B 模型 / Prompt A/B 历史对比**（`GET /api/v1/benchmark-lab/compare`）：严格经 `accessible_projects_filter(current_user)` 与可选 `project_id` 的 `ProjectPermission.VIEW` 过滤历史任务，按 `(model, prompt_template_name, audit_profile, engine_mode)` 聚合统计任务完成数、有效漏洞、误报拦截率、Tier A/B 动态实测率、Token/漏洞、平均耗时与记忆跳过切片数。
- **前端可观测性与运维增强**：
  - [StageBaselineView.tsx](../../frontend/src/pages/AgentAudit/components/StageBaselineView.tsx) 新增提示词投毒与 Trojan Source 告警条（历史干净任务自动隐藏零噪音）。
  - [EngineDoctorPanel.tsx](../../frontend/src/components/system/EngineDoctorPanel.tsx) 展示 `managed_containers` / `managed_volumes` / `managed_networks` 实时计数，并为管理员提供一键“清理托管沙箱与临时缓存”操作按钮（调用 `POST /api/v1/system/sandboxes/cleanup` 并刷新体检结果）。

---

## 6.7 ShadowLens v13：受控实境应用栈、零源码盲测复现预言机与误报根因消除（Wave 13A–13C）

ShadowLens v13 针对“离线单元/mock 验证（`tier_b_script`）绕过真实框架过滤器与配置、报告缺少鉴权/验证码前置条件导致无法端到端复现、以及卫生配置项被高估为 `tier_a_poc`”三大根因，在维持 AGPL-3.0 零私有依赖与 Alembic 单头（`017_system_settings`，零新建迁移）不变量下，构建了 **受控隔离实境应用栈（`ManagedLiveStack`）**、**零源码盲测复现预言机（`BlindReproducer`）** 与 **误报/诚实分层治理门禁**。

```mermaid
flowchart TD
    Finding["Phase 4 验证后候选发现 / 单条按需盲测 POST /findings/{id}/blind-reproduce"]

    subgraph Stack["受控实境目标栈 (ManagedLiveStack 或 ExternalStaging)"]
        Net["单次运行 internal=True 隔离网桥 (零公网出站 / 零宿主机端口 / 零 Bind Mount / 忽略仓内 compose)"]
        Hard["容器防逃逸硬化 (cap_drop=ALL / no-new-privileges / read_only=True / 非 root / ulimits)"]
        RuoYi["RuoYi / Spring 适配 (MySQL 8.0.46 + /home/ruoyi/logs 有界 tmpfs + 按任务隔离 shadowlens-m2-cache)"]
        Probe["锁定同源 probe_http (锁死 http://app:port, 禁跨源 302 跳转, 禁代理)"]
        Ext["ExternalStagingHttpTransport (validate_staging_url 强拦截云元数据 169.254.169.254 + Fernet 加密凭据)"]
        Net --> Hard --> RuoYi --> Probe
    end

    Brief["build_blind_finding_brief (严格零源码: 剥离宿主机路径 / 仓内文件路径 / 行号 / 代码证据片段)"]

    subgraph Loop["零源码盲测 2-Tool 循环 (blind_reproducer.py)"]
        Req["blind_http_request (携带随机 Canary 探针 + UNTRUSTED_CODE_nonce 响应围栏)"]
        Sub["submit_blind_verdict (提交观测证据与缺失前置条件)"]
        Req --> Sub
    end

    Guard["validate_live_repro_verdict 确定性可观测效应门禁 (拒绝裸 HTTP 200 / 无实证自述)"]
    Enrich["单次源码补全重试 enrich_finding_report_for_repro (prompt_defense 围栏, 绝不自晋升)"]

    LiveOK["live_reproduced -> tier_a_live_verified (status=verified, is_verified=True)"]
    Inc["report_incomplete -> needs_review (is_verified=False, 保留缺失前置条件)"]
    Unrep["unreproducible_likely_fp -> unreproducible + needs_review (is_verified=False)"]
    GC["asyncio.shield(stack.close) 级联销毁容器/卷/网络 + cleanup_managed_sandboxes 网络级 GC"]

    Finding --> Brief
    Finding --> Stack
    Brief --> Loop
    Probe <-->|"锁定同源 HTTP"| Req
    Ext <-->|"锁定同源 HTTP"| Req
    Sub --> Guard
    Guard -->|"可观测实证成立"| LiveOK
    Guard -->|"report_incomplete 且首次允许补全"| Enrich
    Enrich -->|"仅补全 PoC/步骤, 强制二次干净盲测"| Brief
    Guard -->|"补全后仍缺前置条件 / 关闭补全"| Inc
    Guard -->|"明确无法复现"| Unrep
    LiveOK --> GC
    Inc --> GC
    Unrep --> GC
```

### 6.7.1 受控隔离实境应用栈与网络级托管 GC（Wave 13B `live_stack_deployer.py`）
- **完全忽略不可信仓库编排文件**：[live_stack_deployer.py](../../backend/app/services/audit_engine/sandbox/live_stack_deployer.py) 的 `detect_stack_blueprint()` 仅依据受信任语言清单（`pom.xml`、`go.mod`、`requirements.txt`/`pyproject.toml`、`package.json` 与只读配置探测）推导受控部署蓝图（覆盖 Java/Spring Boot/RuoYi、Go、Python、Node），**绝不解析或执行仓库内的 `docker-compose.yml` / `Dockerfile`**。
- **零出站与防容器逃逸硬化**：`ManagedLiveStack` 为每次运行创建带 `shadowlens.managed=true` 标签的独立 `internal=True` Docker 桥接网络，容器创建后先断开默认 `bridge` 再接入内部网络别名（规避 `docker-py` 同时传 `network` + `networking_config` 丢弃 DNS 别名的缺陷）；全部源码通过 `project_archive` tar 流写入显式带标签临时卷（零 `HostConfig.Binds`、零宿主机端口暴露、零 `docker.sock`）；运行态容器统一强制 `cap_drop=["ALL"]`、`security_opt=["no-new-privileges:true"]`、`privileged=False`、`devices=[]`、`ipc_mode="private"`、`mem_limit == memswap_limit`、`pids_limit`、`ulimits`（`core=0`/`nofile=1024`/`fsize=256MiB`）、非 root 用户（`65534:65534`/`999:999`/`70:70`）及 `read_only=True` 根文件系统配额（针对 RuoYi `logback.xml` 硬编码日志目录，专门挂载有界 `64m` `/home/ruoyi/logs` tmpfs；MySQL `8.0.46` 以 `999:999` 与无废弃认证标志参数安全启动）。
- **锁定同源 `probe_http` 与网络级托管 GC**：探针容器仅允许访问 `http://app:<app_port>`，在请求前与规范化后双重阻断离源 URL/控制字符/userinfo 欺骗，并禁用跨源 `302` 跳转（`_NoRedirectHandler`）；[sandbox/manager.py](../../backend/app/services/audit_engine/sandbox/manager.py)、[runtime_doctor.py](../../backend/app/services/runtime_doctor.py) 与 [system_health.py](../../backend/app/api/v1/endpoints/system_health.py) 同步将托管统计与清理扩展至网络层（`managed_networks` / `networks_removed`），严格豁免内置网络、未标记资源、活跃任务与仍在挂载容器的网络。

### 6.7.2 零源码盲测复现预言机、Phase 4.5 集成与按需复现 API（Wave 13B `blind_reproducer.py`）
- **严格零源码与 URL/凭据安全边界**：[blind_reproducer.py](../../backend/app/services/audit_engine/blind_reproducer.py) 通过 `build_blind_finding_brief()` 剥离全部宿主机路径、仓库源码路径、行号、`evidence_chain` 代码片段与内部黑板笔记，盲测器仅持有报告级漏洞描述及两个受限工具（`blind_http_request` + `submit_blind_verdict`）。对 `external_staging` 模式，`validate_staging_url()` 强制仅允许 `http://`/`https://`、拒绝 userinfo 欺骗、DNS 解析 Fail-Closed、默认拦截私有/回环网段（仅当显式 `allow_private_staging=True` 或 `SHADOWLENS_ALLOW_PRIVATE_STAGING` 为真时放行），并**无条件封禁云元数据/链路本地地址（如 `169.254.169.254`、`metadata.google.internal`，即使开启 `allow_private_staging=True` 仍返回 HTTP `400`）**。用户提交的 `staging_credentials` 经 `encrypt_sensitive_data()`（Fernet）加密落库，所有列表/详情/报告接口均剥离密文仅返回 `has_staging_credentials`，交互记录经 `redact_transcript_entry()` 全量脱敏。
- **确定性可观测效应门禁与 1-Shot 源码补全闭环**：`validate_live_repro_verdict()` 阻止盲测模型凭裸 HTTP `200` 或无交互佐证的幻觉声明晋升发现；当首次盲测判为 `report_incomplete` 且开启 `enable_enrichment_retry` 时，`enrich_finding_report_for_repro()` 在 `prompt_defense.py` 随机 Nonce 围栏下执行至多 1 次源码级报告步骤补全，但**绝不直接晋升漏洞**——必须将补全后的报告重新送入干净的零源码二次盲测并由真实 HTTP 响应实证通过后，方可晋升至 `tier_a_live_verified`。
- **Phase 4.5 编排与 3 态持久化**：[pipeline.py](../../backend/app/services/audit_engine/pipeline.py) 新增第 7 模型角色 `reproducer`；[orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py) 在 Verification 与 Reporting 之间嵌入 Phase 4.5 `_run_blind_live_reproduction()`（默认 `mode="disabled"` 零开销直通，开启后在 `asyncio.shield(stack.close())` 保障下完成栈销毁）；[models/agent_task.py](../../backend/app/models/agent_task.py) 与 [persistence.py](../../backend/app/services/audit_engine/persistence.py) 新增 `VerificationTier.TIER_A_LIVE_VERIFIED` 与 `VerificationTier.UNREPRODUCIBLE`，严格落地三态转移（`live_reproduced` → `tier_a_live_verified` / `verified` / `is_verified=True`；`report_incomplete` → `needs_review` / `is_verified=False`；`unreproducible_likely_fp` → `unreproducible` / `needs_review` / `is_verified=False`）；[agent_tasks.py](../../backend/app/api/v1/endpoints/agent_tasks.py) 暴露单条按需端点 `POST /api/v1/agent-tasks/{task_id}/findings/{finding_id}/blind-reproduce`（受 `require_task_mutation_permission` 保护，跨源覆写 `staging_url` 时自动剥离原库凭据）。

### 6.7.3 基于实弹盲测根因的误报与诚实分层治理（Wave 13A-2）
- **根因驱动的 Critic/Verifier 契约收紧（[agents/prompts.py](../../backend/app/services/audit_engine/agents/prompts.py)）**：结合 Wave 13A 在 `v10-python-fastapi`、`v10-go-enterprise` 与 `RuoYi-v4.8.4` 真实运行栈上暴露的四类根因，要求 Critic 在确认“未认证访问”前核查全局捕获型过滤器链（如 Shiro `/** = user`、`FilterChainDefinitionMap`、Spring Security/Express/FastAPI 全局中间件）、逐字引用 `application*.yml`/`.env.example` 真实默认凭据与开关值（避免幻觉默认值）并核验控制器白名单（如 `ScheduleUtils.whiteList`）；要求 Verifier 禁止对无实际利用/拒绝服务后果的卫生配置项（`CWE-319`、`CWE-400`、`CWE-614` 等）授予 `tier_a_poc`，并强制在 HTTP 复现步骤中写明鉴权/验证码/CSRF 前置条件与明确可观测效应预言机。
- **诚实分层与 `framework_caveat` 标记（[tools/submissions.py](../../backend/app/services/audit_engine/tools/submissions.py) + [grounding.py](../../backend/app/services/audit_engine/grounding.py)）**：`SubmitArtifactTool` 对 `tier_b_script` 自动写入 `verification_artifact["framework_caveat"] = True` 及默认说明（切换离 `tier_b_script` 时清除陈旧标记）；`grounding.py` 新增 `is_hygiene_config_cwe()`，扩展 `evaluate_balanced_fp_gate()` 对未经 Critic 采信的高/严重卫生配置类 CWE（`CWE-319`/`400`/`614`/`693`/`1004`）自动限级至 `medium` 并标记 `needs_review`，并在 `_DEFENSE_PATTERNS["auth"]` 中补充 Shiro / Spring Security 过滤链与注解模式索引。

### 6.7.4 前端实境盲测工作台与 4 主题可观测性（Wave 13C）
- **新建任务实境配置（[CreateAgentTaskDialog.tsx](../../frontend/src/components/agent/CreateAgentTaskDialog.tsx)）**：新增默认折叠、默认为 `disabled`（零侵入现有流程）的“实境盲测验证”面板，支持在 `managed_stack`（含依赖缓存开关）与 `external_staging`（URL 校验、内网/回环授权开关、提交后即清空且永不回显的密码掩码键值对凭据）间切换并配置触发严重度范围。
- **诚实分层标识、脱敏 HTTP 交互回放与按需盲测（[VerificationPacketCard.tsx](../../frontend/src/pages/AgentAudit/components/VerificationPacketCard.tsx) + [StageExecutionViews.tsx](../../frontend/src/pages/AgentAudit/components/StageExecutionViews.tsx) + [workbench.ts](../../frontend/src/pages/AgentAudit/workbench.ts)）**：
  - 区分呈现 `tier_a_live_verified`（实弹盲测已复现）、`unreproducible`（盲测无法复现，归入待复核）、`report_incomplete`（报告信息不足，展示缺失前置条件与单次补全重测标识）与 `tier_b_script` 的诚实 `framework_caveat` 警示条；
  - 嵌入可折叠的脱敏 HTTP 交互记录查看器（展示每步方法、路径、状态码、耗时与脱敏请求/响应摘要），并在每条发现验证卡片上提供一键“盲测复现 / Blind Reproduce”弹窗就地升级验证层级；
  - `StageVerificationView` 分层统计扩展 7 栏（纳入 `tier_a_live_verified` 与 `unreproducible` 计数及筛选页签），[EngineDoctorPanel.tsx](../../frontend/src/components/system/EngineDoctorPanel.tsx) 同步展示 `managed_networks` 与清理反馈。

---

## 6.8 ShadowLens v14：框架真值层、零容忍确认门禁、深度静态/全栈分析、多角色实弹验证与规则蒸馏闭环（Wave 14A–14D）

v14 围绕“**确定性框架真值约束、零虚报确认状态机、全栈/二阶/深层业务逻辑覆盖、非侵入多角色实弹验证与人机闭环进化**”推进四个波次（零新增 Alembic 迁移，延续 `017_system_settings` 单头）：

```mermaid
flowchart TD
    subgraph W14A["Wave 14A: 真值层、零容忍门禁与调度"]
        FT["framework_truth.py (配置/过滤链/MyBatis SQL/HMAC 摘要)"]
        PF["evidence_prefetch.py (Turn-1 稠密预取 + 惰性脱敏)"]
        TR["pipeline.py (build_adaptive_tier_llms / select_adaptive_role_llm)"]
        DIFF["impact_cone.py (compare_findings_to_baseline)"]
        GATE["零容忍确认门禁 (HardGate + _refresh_live_confirmation_gate + static_hypothesis 链)"]
        FT --> PF
        FT --> GATE
        TR --> GATE
        DIFF --> GATE
    end

    subgraph W14B["Wave 14B: 确定性深度分析器"]
        SO["second_order_bridge.py (SQL/Redis/文件二阶链 + ServerOnlyStorageFact)"]
        BL["business_logic_analyzer.py (批量赋值/竞态/状态机/数值篡改)"]
        GS["reachable_sca.py (多生态依赖解析 + Gadget 入口可达性)"]
        FS["fullstack_analyzer.py (React/Vue/TS/JS 鉴权缺口与客户端 Sink)"]
    end

    subgraph W14C["Wave 14C: 多角色实弹验证与自动补丁门禁"]
        MS["live_stack_deployer.py (非侵入容器覆写 + provision_multirole_sessions)"]
        AZ["live_authz_prober.py (MultiRoleSessionJar + probe_live_authz_matrix)"]
        BR["blind_reproducer.py (会话感知盲测 + run_composite_chain_live_verification)"]
        PV["patch_auto_verifier.py (隔离 Docker 补丁前后对比验证)"]
        MS --> AZ
        MS --> BR
        BR --> PV
    end

    subgraph W14D["Wave 14D: 基准语料、记忆进化与 UI"]
        CORP["v14_cve_corpus (4 栈 / 20 TP / 14 负对照 / 5 真值探针)"]
        MEM["ProjectSecurityMemory (triage_memories 表与摘要注入)"]
        DIST["rule_distiller.py (packs/private/distilled_rules/*.yml)"]
        UI["前端 v14 视图 (StageBaseline / Execution / Verification / Findings / BenchmarkLab)"]
        CORP --> UI
        MEM --> UI
        DIST --> UI
    end

    W14A --> W14B --> W14C --> W14D
```

### 6.8.1 框架真值层、零容忍确认门禁、稠密预取与自适应路由（Wave 14A）
- **确定性框架真值层（[framework_truth.py](../../backend/app/services/audit_engine/framework_truth.py)）**：纯标准库 + PyYAML 零内部依赖模块（守护 `audit_engine` 零循环导入不变量），跨 Java/Python/Go/Node-TS 提取 `ConfigFact`、全局鉴权 `FilterRule`、`anonymous_paths`、功能/防御开关与 MyBatis `SqlBindingSite`（区分 `interpolated` `${}` 与 `parameterized` `#{}`）。敏感凭据绝不明文落盘或回显，凭据对比使用单事实加盐 HMAC-SHA256 摘要。`HardGateValidator`（[hard_gate.py](../../backend/app/services/audit_engine/blackboard/hard_gate.py)）注入 `framework_truth` 后自动执行 `check_finding_against_truth()`，拦截 `credential_mismatch`、`catch_all_auth_contradiction`、`default_disabled_high_claim` 与 `config_value_mismatch` 冲突；`format_truth_prompt_digest()` 生成有界提示词摘要。
- **零容忍确认门禁与 `static_hypothesis` 复合链（[orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py) + [persistence.py](../../backend/app/services/audit_engine/persistence.py) + [attack_chain_composer.py](../../backend/app/services/audit_engine/attack_chain_composer.py)）**：`_refresh_live_confirmation_gate()` 维护 `repo_stats["live_confirmation_gate"]`（含 `live_confirmed_count`、`high_critical_needs_review_count`、`live_confirmed_chains_count`、`static_hypothesis_chains_count` 及逐条 `finding_states` / `finding_is_verified`），并由 `persistence.py` 在落库时同步写入 `is_verified` 与 `confirmation_state`。`compose_attack_chains()` 自动剔除 `unreproducible` 与真值冲突发现、拦截由 `low`/`info` 成员抬升为 `high`/`critical` 的复合链，并将未经实弹验证的复合链统一标注为 `verification_status="static_hypothesis"`；`is_chain_live_confirmed()` 仅当 `live_verified is True` 且 `verification_status == "confirmed"` 时返回真。
- **Turn-1 稠密预取与循环依赖修复（[evidence_prefetch.py](../../backend/app/services/audit_engine/evidence_prefetch.py)）**：`build_slice_prefetch_packet()` 在既有调用链/摘要/信号提示之外，增量注入脱敏后的 `relevant_config_facts`、`active_guards`、`route_authz_rows` 与 `direct_callee_snippets`（含目标 Java Mapper 关联的 MyBatis XML 语句块，优先置顶含 `${` 的片段并严格限制路径越界与大小）。针对冷启动循环依赖（`orchestrator -> evidence_prefetch -> vuln_db -> extensions -> pipeline -> runtime.loop -> evidence_prefetch`），已移除顶层 `redact_secret_text` 导入并收口为函数内惰性导入辅助函数 `_redact_text()`，恢复 `import app.services.audit_engine.agents.orchestrator` 冷启动零报错。
- **自适应 LLM 分层路由与基线差分对比（[pipeline.py](../../backend/app/services/audit_engine/pipeline.py) + [impact_cone.py](../../backend/app/services/audit_engine/impact_cone.py)）**：`build_adaptive_tier_llms()` 与 `select_adaptive_role_llm()` 按切片优先级/类型、调用跳数、严重度与 Critic 分歧度在分层模型实例间自适应路由（未配置时安全回退默认网关，兼容既有角色覆盖）；`compare_findings_to_baseline()` 将当前发现与历史基线归类为差分桶，支撑跨轮次回归追踪。

### 6.8.2 二阶存储桥接、深度业务逻辑、Gadget 可达性 SCA 与全栈分析（Wave 14B）
- **二阶存储桥接（[second_order_bridge.py](../../backend/app/services/audit_engine/second_order_bridge.py)）**：零内部依赖纯标准库分析器，`build_second_order_bridges()` 覆盖 SQL（Java MyBatis XML / JPA / JdbcTemplate、Python SQLAlchemy / Django ORM / 原始 SQL、Go GORM / `database/sql`、Node/TS Prisma / Knex / TypeORM / Sequelize / 原始 SQL）、Redis 与本地文件/上传存储，仅当写入端外部可达且 `(storage_kind, target_name)` 归一化匹配危险读取 Sink 时构建 `SecondOrderChain`；若敏感存储仅存在服务端内部写入端，则输出 `ServerOnlyStorageFact` 并回灌提示词抑制二阶误报。
- **深度业务逻辑分析（[business_logic_analyzer.py](../../backend/app/services/audit_engine/business_logic_analyzer.py)）**：在既有 IDOR/权限差分基础上扩展四类确定性检测——批量赋值（`_detect_mass_assignment`）、竞态/TOCTOU（`_detect_race_condition_toctou`）、状态机跃迁跳过（`_detect_state_machine_skip`，识别 Mongo 过滤守卫）与数值篡改（`_detect_numeric_tampering`，结合模型校验与边界检查），并通过 `build_business_logic_slice_seeds()` 生成高优先级审计切片种子。
- **Gadget 可达性 SCA（[reachable_sca.py](../../backend/app/services/audit_engine/reachable_sca.py)）**：`analyze_gadget_reachability()` 统一解析 `pom.xml`、Gradle lockfile、`go.mod`/`go.sum`、`package.json`/`package-lock.json`/`pnpm-lock.yaml`/`yarn.lock` 与 `requirements.txt`/TOML lockfile 依赖清单，结合导入前缀/别名与入口可达范围匹配源码中的高危反序列化/表达式/命令执行 Gadget Sink 与 SAST 信号。
- **全栈缺口分析（[fullstack_analyzer.py](../../backend/app/services/audit_engine/fullstack_analyzer.py)）**：零内部依赖纯标准库分析器，`analyze_fullstack_gaps()` 安全扫描 React/Vue/TS/JS 前端源码，交叉比对 `route_matrix` 识别“仅前端守卫（`frontend_only_authz_gaps`）”及 DOM/原型链客户端 Sink，`build_fullstack_slice_seeds()` 输出待深挖切片种子。

### 6.8.3 多角色实弹鉴权、非侵入容器会话与自动补丁验证（Wave 14C）
- **非侵入容器覆写与多角色会话预置（[sandbox/live_stack_deployer.py](../../backend/app/services/audit_engine/sandbox/live_stack_deployer.py)）**：`_extract_framework_runtime_overrides()` 依据 `framework_truth` 派生仅作用于一次性 `ManagedLiveStack` 容器内的 JVM/环境变量测试覆写（**绝不修改宿主机仓库文件，也不作用于 `external_staging`**）；`provision_multirole_sessions()` 面向隔离栈执行 HTTP 登录/注册与受控 MySQL 测试账号预置，构建多角色会话。
- **实时多角色鉴权探测器（[live_authz_prober.py](../../backend/app/services/audit_engine/live_authz_prober.py)）**：`MultiRoleSessionJar` 隔离管理 `STANDARD_ROLES`（`unauth` / `user_a` / `user_b` / `admin`）内存态凭据并在 `to_public_dict()` 中全量脱敏；`probe_live_authz_matrix()` 对 `route_matrix` 路由执行差分探测并输出 `findings`、`guarded_routes`、`skipped_routes` 与 `inconclusive_routes`。
- **会话感知盲测与复合攻击链实弹验证（[blind_reproducer.py](../../backend/app/services/audit_engine/blind_reproducer.py)）**：零源码盲测工具链支持向指定会话角色注入鉴权头/Cookie 且全链路擦除会话秘密；新增 `run_composite_chain_live_verification()` 与 `_ChainStateTransport`，按步骤提取/代换运行时 JSON 状态并在所有必需步骤均实弹正证成功后将副本晋升为 `verification_status="confirmed"`、`live_verified=True`（否则维持 `"static_hypothesis"`，不篡改入参）。对应按需 API：`POST /api/v1/agent-tasks/{task_id}/chains/{chain_id}/verify-live`（[agent_tasks.py](../../backend/app/api/v1/endpoints/agent_tasks.py)）。
- **高危实弹发现自动补丁验证（[patch_auto_verifier.py](../../backend/app/services/audit_engine/patch_auto_verifier.py)）**：复用 [patch_verification_service.py](../../backend/app/services/patch_verification_service.py) 的 hardened 补丁解析、路径隔离、日志脱敏与无网非 root（`uid=65534`、`cap_drop=["ALL"]`、`no-new-privileges:true`）容器原语，`verify_single_finding_patch()` / `auto_verify_top_patches()` 针对 `tier_a_live_verified` / `tier_a_poc` 的 `critical`/`high` 发现输出 `patch_verified`、`still_vulnerable`、`tests_failed`、`patch_apply_error`、`patch_failed` 或 `skipped`。对应按需 API：`POST /api/v1/agent-tasks/{task_id}/findings/{finding_id}/verify-patch`。

### 6.8.4 四栈 CVE 语料基准、HITL 安全记忆、规则蒸馏与前端 v14 视图（Wave 14D）
- **四栈合成 CVE 与负对照语料基准（[benchmark_lab.py](../../backend/app/services/audit_engine/benchmark_lab.py) + [ground_truth.json](../../backend/tests/fixtures/v14_cve_corpus/ground_truth.json)）**：内置 `v14_cve_corpus`（`go_gin_gorm`、`java_spring_shiro`、`node_express_vue`、`python_fastapi_sqla` 四栈，共 **20 个正样本**、**14 个负对照**与 **5 个真值探针**，零真实凭据）；`run_v14_cve_corpus_benchmark()` 计算精确率/召回率/F1/高危召回率/负对照误报率/真值冲突捕获率及各专项召回率，[observability_lab.py](../../backend/app/api/v1/endpoints/observability_lab.py) 为 `/api/v1/benchmark-lab/run-offline` 与 `/runs` 扩展 `suite`（`offline` / `v14_cve_corpus` / `all`）查询参数与 `BenchmarkV14CorpusMetrics` 响应结构。
- **HITL 研判记忆 `triage_memories`（[project_security_memory.py](../../backend/app/services/audit_engine/project_security_memory.py)）**：在既有函数/切片记忆库中新增 `triage_memories` 表，提供 `record_triage_feedback()`、`list_project_triage_memories()`、`match_triage_memory()` 与 `format_triage_memory_digest()`，并在 [agent_tasks.py](../../backend/app/api/v1/endpoints/agent_tasks.py) 暴露 `GET /api/v1/agent-tasks/{task_id}/security-memory` 只读查询接口。
- **私有包规则蒸馏（[rule_distiller.py](../../backend/app/services/audit_engine/rule_distiller.py)）**：`distill_finding_to_private_pack()` 将人工研判发现蒸馏为隔离 YAML 规则（`confirmed` -> `ast_grep` 规则；`false_positive` -> `defense_suppression` 规则），强制路径穿越拦截、无符号链接跟随写入（`_write_no_follow`）与文本脱敏，落盘至 `.gitignore` 已排除的 `packs/private/distilled_rules/<rule_id>.yml`；对应 API：`POST /api/v1/agent-tasks/{task_id}/findings/{finding_id}/distill-rule`。
- **前端 v14 可视化工作台**：
  - [StageBaselineView.tsx](../../frontend/src/pages/AgentAudit/components/StageBaselineView.tsx)：增量渲染 `live_confirmation_gate`、`framework_truth`、`live_authz_probe`、`second_order_bridges`、`gadget_reachability` 与 `fullstack_gaps` 可折叠面板（旧任务缺字段时优雅隐藏）；
  - [StageExecutionViews.tsx](../../frontend/src/pages/AgentAudit/components/StageExecutionViews.tsx)：增加复合攻击链实时验证状态面板（`live_verified` / `static_hypothesis`）与触发按钮；
  - [VerificationPacketCard.tsx](../../frontend/src/pages/AgentAudit/components/VerificationPacketCard.tsx)：展示 `data-confirmation-state` 确认态及自动补丁验证条（`patch_verified` / `still_vulnerable` / `tests_failed` / `patch_apply_error` / `patch_failed` / `skipped`）；
  - [FindingsPanel.tsx](../../frontend/src/pages/AgentAudit/components/FindingsPanel.tsx)：支持结构化研判原因（误报/确证分组）、备注与一键“蒸馏至私有包”；
  - [BenchmarkLab.tsx](../../frontend/src/pages/BenchmarkLab.tsx)：新增 `offline` / `v14_cve_corpus` / `all` 套件切换器与四栈 CVE 评分卡。

---

## 7. 代码仓库分层导读与核心模块索引

### 后端核心模块（`backend/app/` 与 `docker/sandbox/`）
| 层级 | 文件 / 目录 | 职责说明 |
| :--- | :--- | :--- |
| 启动与恢复 | [main.py](../../backend/app/main.py) | `lifespan` 初始化、`recover_interrupted_v2_tasks` 与 `_auto_resume_recovered_tasks` 串行续跑 |
| 核心配置 | [config.py](../../backend/app/core/config.py) | `AGENT_TIMEOUT_SECONDS=0`、`AGENT_AUTO_RESUME_*`、脱敏与重试默认参数 |
| 数据模型 | [models/agent_task.py](../../backend/app/models/agent_task.py) | `AgentTask`（默认 `token_budget=None`、`timeout_seconds=None`、`max_concurrency=2`）、`VerificationTier`（含 `tier_a_live_verified`/`unreproducible`）、切片/信号/发现/事件/检查点 |
| 任务 API | [endpoints/agent_tasks.py](../../backend/app/api/v1/endpoints/agent_tasks.py) | 创建/启动/取消/续跑（`409` 防并发、预算/超时清零）、SSE/分页事件、Fernet 加密 `live_verification` 与脱敏回显、单条按需 `POST /findings/{id}/blind-reproduce` 端点 |
| 持久化与 Worker | [audit_engine/persistence.py](../../backend/app/services/audit_engine/persistence.py) | `run_v2_task_worker`、检查点增量落库、`tier_c_static` 强制 `poc_output=None`、三态盲测结果持久化与 `verification_breakdown` 汇总、覆盖 `slice/critic/verifier` 签名的自动续跑 |
| 流水线配置 | [audit_engine/pipeline.py](../../backend/app/services/audit_engine/pipeline.py) | `AuditPipelineConfig`（含 `live_verification` 与 7 角色路由 `reproducer`）/ `AuditPipelineResult` 数据契约 |
| 编排与切片 | [agents/orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py)、[slicer.py](../../backend/app/services/audit_engine/agents/slicer.py)、[assignments.py](../../backend/app/services/audit_engine/agents/assignments.py) | 六阶段调度 + Phase 4.5 实境盲测编排、自适应迭代预算、脏检查点去毒重跑、Dual-Proof 动态门禁、`stage_telemetry` 与 `project_map` 合并、`_SandboxEvidence` 溯源采集 |
| 运行时与 LLM 适配 | [runtime/loop.py](../../backend/app/services/audit_engine/runtime/loop.py)、[context.py](../../backend/app/services/audit_engine/runtime/context.py)、[gateway.py](../../backend/app/services/audit_engine/runtime/gateway.py)、[events.py](../../backend/app/services/audit_engine/runtime/events.py)、[litellm_adapter.py](../../backend/app/services/llm/adapters/litellm_adapter.py) | 冗余只读调用护栏、上下文压缩、`is_context_poisoning_error`、`reasoning_loop`/`empty_reasoning_reply` 流错误识别与脱敏 |
| 黑板、验证与攻击链 | [blackboard/store.py](../../backend/app/services/audit_engine/blackboard/store.py)、[artifacts.py](../../backend/app/services/audit_engine/blackboard/artifacts.py)、[hard_gate.py](../../backend/app/services/audit_engine/blackboard/hard_gate.py)、[poc_template_synthesizer.py](../../backend/app/services/audit_engine/poc_template_synthesizer.py)、[attack_chain_composer.py](../../backend/app/services/audit_engine/attack_chain_composer.py) | 黑板状态机、大输出分页、原文词法锚定、静态 `curl`/Burp 请求模板合成、确定性 2–3 跳攻击链组合 |
| 索引与五语言超图 | [intelligence/indexer.py](../../backend/app/services/audit_engine/intelligence/indexer.py)、[call_chain_engine.py](../../backend/app/services/audit_engine/call_chain_engine.py)、[call_chain_bridges/](../../backend/app/services/audit_engine/call_chain_bridges/)、[evidence_prefetch.py](../../backend/app/services/audit_engine/evidence_prefetch.py) | Tree-sitter SQLite 索引、跨模块超图、stdlib 无循环五语言企业桥接、Hunter 证据预取 |
| 侦察与漏洞库 | [recon_model.py](../../backend/app/services/audit_engine/recon_model.py)、[vuln_db/](../../backend/app/services/audit_engine/vuln_db/)、[semantic_cache.py](../../backend/app/services/audit_engine/semantic_cache.py) | Phase 0 `scan_breakdown` / `baseline_project_map` / 入口与防御建模、离线 AST/IaC/Secret 扫描、SQLite 语义缓存 |
| 沙箱与只读回退 | [sandbox/manager.py](../../backend/app/services/audit_engine/sandbox/manager.py)、[sandbox/router.py](../../backend/app/services/audit_engine/sandbox/router.py)、[sast/runner.py](../../backend/app/services/audit_engine/sast/runner.py)、[sast/local_fallback.py](../../backend/app/services/audit_engine/sast/local_fallback.py)、[docker/sandbox/build.sh](../../docker/sandbox/build.sh) | 非 root 离线容器与 `image_digest` 溯源、托管容器/卷/网络三层 GC、GHCR 镜像路由与 `--mirror` 构建、显式只读宿主机 SAST 回退 |
| 质量与平台能力 | [finding_localization_service.py](../../backend/app/services/finding_localization_service.py)、[fp_memory_service.py](../../backend/app/services/fp_memory_service.py)、[patch_verification_service.py](../../backend/app/services/patch_verification_service.py)、[impact_cone.py](../../backend/app/services/audit_engine/impact_cone.py)、[sbom_service.py](../../backend/app/services/sbom_service.py) | 中英文漏洞本地化、误报记忆、Dual-Proof 补丁验证、PR 影响锥增量分析、CycloneDX SBOM |
| 隔离、脱敏与基准 | [extensions/](../../backend/app/services/audit_engine/extensions/)、[masking/](../../backend/app/services/masking/)、[test_v10_enterprise_multilang_benchmark.py](../../backend/tests/benchmarks/test_v10_enterprise_multilang_benchmark.py)、[test_module_architecture_invariants.py](../../backend/tests/audit_engine/test_module_architecture_invariants.py) | 外部 Pack 加载与防泄漏、Sidecar Protocol v1 客户端、出站脱敏、25 用例企业基准与零循环架构守卫 |
| v11 路由、记忆与逻辑分析 | [project_security_memory.py](../../backend/app/services/audit_engine/project_security_memory.py)、[business_logic_analyzer.py](../../backend/app/services/audit_engine/business_logic_analyzer.py)、[reachable_sca.py](../../backend/app/services/audit_engine/reachable_sca.py)、[joern.py](../../backend/app/services/audit_engine/intelligence/backends/joern.py) | 跨版本函数安全记忆 SQLite WAL、业务逻辑/IDOR 三类差分检测、6 生态可达性 SCA、Joern `4.0.583` 离线沙箱适配 |
| v11 交互研判工作台 | [research_workbench.py](../../backend/app/api/v1/endpoints/research_workbench.py)、[copilot_service.py](../../backend/app/services/audit_engine/copilot_service.py)、[poc_replay_service.py](../../backend/app/services/audit_engine/poc_replay_service.py)、[variant_sweeper.py](../../backend/app/services/audit_engine/variant_sweeper.py) | 源码边界预览、接地 Audit Copilot、隔离沙箱/授权 HTTP PoC 重放、回归 PR 包生成（含 `tier_c` 门禁）与跨项目变体狩猎 |
| v11 MCP、CLI 与 PR Bot | [mcp/tools.py](../../backend/app/mcp/tools.py)、[cli/shadowlens_cli.py](../../backend/app/cli/shadowlens_cli.py)、[scripts/shadowlens_cli.py](../../scripts/shadowlens_cli.py)、[shadowlens-pr-audit.example.yml](../../.github/workflows/shadowlens-pr-audit.example.yml) | 11 工具 MCP 白名单、开发者 CLI（`audit`/`diff`/`sarif`/`doctor`/`mcp-serve`）与 GitHub Actions PR Audit Bot 模板 |
| v12 GC、切片记忆与合审 | [slice_memory.py](../../backend/app/services/audit_engine/slice_memory.py)、[review_batcher.py](../../backend/app/services/audit_engine/review_batcher.py)、[system_health.py](../../backend/app/api/v1/endpoints/system_health.py)、[runtime_doctor.py](../../backend/app/services/runtime_doctor.py) | 切片指纹与 Fail-Closed 复用校验、同文件低/中危 Critic 批量合审、托管沙箱/网络计数与管理员 GC API/CLI |
| v12 防投毒、硬化与深挖 | [prompt_defense.py](../../backend/app/services/audit_engine/prompt_defense.py)、[sandbox/_workspace.py](../../backend/app/services/audit_engine/sandbox/_workspace.py)、[hybrid_joern.py](../../backend/app/services/audit_engine/intelligence/hybrid_joern.py)、[cross_service_bridges.py](../../backend/app/services/audit_engine/call_chain_bridges/cross_service_bridges.py)、[auth_poc_harness.py](../../backend/app/services/audit_engine/auth_poc_harness.py)、[docker-compose.hardened.yml](../../docker-compose.hardened.yml) | 3 层防投毒、符号链接/密钥防泄漏与 Socket 代理硬化、Hybrid Joern CPG 混合深挖、微服务/IaC 桥接与 2-Step 鉴权 PoC |
| v12 遥测与基准实验室 | [telemetry_analytics.py](../../backend/app/services/audit_engine/telemetry_analytics.py)、[benchmark_lab.py](../../backend/app/services/audit_engine/benchmark_lab.py)、[observability_lab.py](../../backend/app/api/v1/endpoints/observability_lab.py) | 零迁移任务成本/慢工具遥测热力图 API、单飞离线基准套件与严格 RBAC 历史 A/B 对比 API |
| v13 实境栈与盲测预言机 | [sandbox/live_stack_deployer.py](../../backend/app/services/audit_engine/sandbox/live_stack_deployer.py)、[blind_reproducer.py](../../backend/app/services/audit_engine/blind_reproducer.py)、[test_v13_live_stack_deployer.py](../../backend/tests/audit_engine/test_v13_live_stack_deployer.py)、[test_v13_blind_reproducer.py](../../backend/tests/audit_engine/test_v13_blind_reproducer.py) | 隔离 `internal=True` 多栈部署器、锁定同源 `probe_http`、零源码 2-Tool 盲测循环、Fernet 凭据加密、可观测效应门禁与单次补全重试 |
| v13 误报根因消除门禁 | [agents/prompts.py](../../backend/app/services/audit_engine/agents/prompts.py)、[tools/submissions.py](../../backend/app/services/audit_engine/tools/submissions.py)、[grounding.py](../../backend/app/services/audit_engine/grounding.py)、[test_v13_fp_root_cause_gates.py](../../backend/tests/audit_engine/test_v13_fp_root_cause_gates.py) | 全局过滤链/配置实值 Critic 约束、`tier_b_script` 自动 `framework_caveat` 标注、卫生配置 CWE 限级（`is_hygiene_config_cwe`）与 Shiro/Spring 鉴权模式索引 |
| v14A 真值层、门禁与路由 | [framework_truth.py](../../backend/app/services/audit_engine/framework_truth.py)、[blackboard/hard_gate.py](../../backend/app/services/audit_engine/blackboard/hard_gate.py)、[evidence_prefetch.py](../../backend/app/services/audit_engine/evidence_prefetch.py)、[pipeline.py](../../backend/app/services/audit_engine/pipeline.py)、[impact_cone.py](../../backend/app/services/audit_engine/impact_cone.py) | 零依赖框架真值与 HMAC 凭据摘要、零容忍确认门禁与 `static_hypothesis` 链、Turn-1 稠密预取与惰性脱敏修复循环导入、自适应 `tier_llms` 路由与基线差分 |
| v14B 确定性深度分析器 | [second_order_bridge.py](../../backend/app/services/audit_engine/second_order_bridge.py)、[business_logic_analyzer.py](../../backend/app/services/audit_engine/business_logic_analyzer.py)、[reachable_sca.py](../../backend/app/services/audit_engine/reachable_sca.py)、[fullstack_analyzer.py](../../backend/app/services/audit_engine/fullstack_analyzer.py) | SQL/Redis/文件二阶存储桥接与 `ServerOnlyStorageFact`、批量赋值/TOCTOU/状态机/数值篡改、多生态 Gadget 可达性 SCA、React/Vue/TS/JS 全栈缺口与切片种子 |
| v14C 多角色实弹与补丁验证 | [live_authz_prober.py](../../backend/app/services/audit_engine/live_authz_prober.py)、[sandbox/live_stack_deployer.py](../../backend/app/services/audit_engine/sandbox/live_stack_deployer.py)、[blind_reproducer.py](../../backend/app/services/audit_engine/blind_reproducer.py)、[patch_auto_verifier.py](../../backend/app/services/audit_engine/patch_auto_verifier.py) | `MultiRoleSessionJar` 4 角色鉴权差分探测、非侵入容器覆写与会话预置、会话感知盲测与复合链状态传递实弹验证、隔离 Docker 高危补丁自动验证 |
| v14D 语料基准、记忆与蒸馏 | [benchmark_lab.py](../../backend/app/services/audit_engine/benchmark_lab.py)、[ground_truth.json](../../backend/tests/fixtures/v14_cve_corpus/ground_truth.json)、[project_security_memory.py](../../backend/app/services/audit_engine/project_security_memory.py)、[rule_distiller.py](../../backend/app/services/audit_engine/rule_distiller.py) | 4 栈/20 TP/14 负对照/5 探针 `v14_cve_corpus`、`triage_memories` HITL 记忆与查询 API、隔离私有包 YAML 规则蒸馏（`packs/private/distilled_rules/`） |
| 自动化 | [automation.py](../../backend/app/api/v1/endpoints/automation.py)、[schedule_service.py](../../backend/app/services/schedule_service.py)、[webhook_service.py](../../backend/app/services/webhook_service.py) | HMAC Webhook、定时任务扫描与调度循环 |

### 前端核心模块（`frontend/src/`）
| 层级 | 文件 / 目录 | 职责说明 |
| :--- | :--- | :--- |
| 审计工作台入口 | [pages/AgentAudit/index.tsx](../../frontend/src/pages/AgentAudit/index.tsx) | 默认 6-Stage 工作台与 `?view=debug` 切换、Copilot/源码抽屉编排、中断原因展开、`resume()` `409` 状态同步 |
| 6-Stage 核心视图 | [StagePipelineHeader.tsx](../../frontend/src/pages/AgentAudit/components/StagePipelineHeader.tsx)、[StageBaselineView.tsx](../../frontend/src/pages/AgentAudit/components/StageBaselineView.tsx)、[StageArchitectView.tsx](../../frontend/src/pages/AgentAudit/components/StageArchitectView.tsx)、[StageExecutionViews.tsx](../../frontend/src/pages/AgentAudit/components/StageExecutionViews.tsx)、[LiveActivityRail.tsx](../../frontend/src/pages/AgentAudit/components/LiveActivityRail.tsx) | 六阶段导航、Phase 0 `scan_breakdown` / Reachable SCA / BizLogic 异常 / 提示词投毒告警条、Architect `project_map` 可点源码引用、`skipped_scope` 切片勾选扩展、7 栏验证分层统计与实时活动流 |
| v11 研判工坊与漂移 | [SourceCodeDrawer.tsx](../../frontend/src/pages/AgentAudit/components/SourceCodeDrawer.tsx)、[AuditCopilotDrawer.tsx](../../frontend/src/pages/AgentAudit/components/AuditCopilotDrawer.tsx)、[PocReplayWorkshop.tsx](../../frontend/src/pages/AgentAudit/components/PocReplayWorkshop.tsx)、[VariantSweepDialog.tsx](../../frontend/src/pages/AgentAudit/components/VariantSweepDialog.tsx)、[AttackSurfaceDriftPanel.tsx](../../frontend/src/pages/AgentAudit/components/AttackSurfaceDriftPanel.tsx)、[RoleModelRoutingCard.tsx](../../frontend/src/components/settings/RoleModelRoutingCard.tsx) | 源码高亮抽屉、多轮 Copilot 抽屉、沙箱/HTTP 重放与回归 PR 包工坊、变体狩猎弹窗、跨轮次攻击面漂移面板与多角色模型路由配置 |
| v12 遥测、基准与运维 | [TelemetryHeatmapPanel.tsx](../../frontend/src/pages/AgentAudit/components/TelemetryHeatmapPanel.tsx)、[BenchmarkLab.tsx](../../frontend/src/pages/BenchmarkLab.tsx)、[EngineDoctorPanel.tsx](../../frontend/src/components/system/EngineDoctorPanel.tsx)、[shared/api/observabilityLab.ts](../../frontend/src/shared/api/observabilityLab.ts) | 懒加载成本/慢工具热力图面板、`/benchmark-lab` 双模实验室页面、托管容器/卷/网络计数与一键 GC 清理 CTA |
| v13 实境盲测与诚实分层 | [CreateAgentTaskDialog.tsx](../../frontend/src/components/agent/CreateAgentTaskDialog.tsx)、[VerificationPacketCard.tsx](../../frontend/src/pages/AgentAudit/components/VerificationPacketCard.tsx)、[workbench.ts](../../frontend/src/pages/AgentAudit/workbench.ts)、[shared/api/systemHealth.ts](../../frontend/src/shared/api/systemHealth.ts)、[v13BlindRepro.test.tsx](../../frontend/src/pages/AgentAudit/__tests__/v13BlindRepro.test.tsx) | 任务级实境盲测折叠配置、`tier_a_live_verified`/`unreproducible`/`report_incomplete` 状态条、`tier_b_script` `framework_caveat` 提示、脱敏 HTTP 交互回放器与按需盲测弹窗 |
| v14 真值、复合链、蒸馏与语料评分卡 | [StageBaselineView.tsx](../../frontend/src/pages/AgentAudit/components/StageBaselineView.tsx)、[StageExecutionViews.tsx](../../frontend/src/pages/AgentAudit/components/StageExecutionViews.tsx)、[VerificationPacketCard.tsx](../../frontend/src/pages/AgentAudit/components/VerificationPacketCard.tsx)、[FindingsPanel.tsx](../../frontend/src/pages/AgentAudit/components/FindingsPanel.tsx)、[BenchmarkLab.tsx](../../frontend/src/pages/BenchmarkLab.tsx)、[v14Capabilities.test.tsx](../../frontend/src/pages/AgentAudit/__tests__/v14Capabilities.test.tsx) | v14 确定性基线面板、复合链实时验证状态、确认态与自动补丁验证条、结构化研判原因与私有规则蒸馏、`v14_cve_corpus` 套件切换与评分卡 |
| 验证与调试视图 | [VerificationPacketCard.tsx](../../frontend/src/pages/AgentAudit/components/VerificationPacketCard.tsx)、[components/](../../frontend/src/pages/AgentAudit/components/) | 实弹盲测/沙箱实证/静态模板分流展示与 `sandbox_provenance`、`AttackPathGraph`、`LiveTrace`、`FindingsPanel`、`SurfacePanel`、`SignalsPanel`、`SteeringBar`、`ReportExportDialog` |
| 状态与流同步 | [hooks/useAgentAuditState.ts](../../frontend/src/pages/AgentAudit/hooks/useAgentAuditState.ts) | REST 分页拉取、SSE 订阅补齐、focus/visibility 与 10s 轮询自愈、`run_started_at` 重连 |
| 新建任务表单 | [CreateAgentTaskDialog.tsx](../../frontend/src/components/agent/CreateAgentTaskDialog.tsx)、[AgentEngineOptions.tsx](../../frontend/src/components/agent/AgentEngineOptions.tsx) | 审计深度、预设提示词模板、实境盲测配置、默认 `concurrency=2` / `budget=0` / `timeout=0` / `autoResume=true` |
| 多主题与国际化 | [assets/styles/themes.css](../../frontend/src/assets/styles/themes.css)、[hover-worlds.css](../../frontend/src/assets/styles/hover-worlds.css)、[shared/api/agentTasks.ts](../../frontend/src/shared/api/agentTasks.ts)、[i18n/locales/](../../frontend/src/i18n/locales/) | 4 套主题（`nixie` / `tactical` / `arcade` / `daylight`）、API 类型契约与中英文双语资源 |

---

## 8. 新人 30 分钟源码阅读路线

1. **第 1–5 分钟（数据模型与默认策略）**：读 [models/agent_task.py](../../backend/app/models/agent_task.py) 与 [core/config.py](../../backend/app/core/config.py)，理解 `AgentTask`、`AuditSlice`、`SastSignal`、`AgentFinding`（含 `dataflow_path`）及默认无上限/低并发参数。
2. **第 6–11 分钟（任务入口、去毒与自动续跑）**：读 [endpoints/agent_tasks.py](../../backend/app/api/v1/endpoints/agent_tasks.py)、[persistence.py](../../backend/app/services/audit_engine/persistence.py) 的 `_should_auto_resume_partial`，以及 [litellm_adapter.py](../../backend/app/services/llm/adapters/litellm_adapter.py) 与 [runtime/gateway.py](../../backend/app/services/audit_engine/runtime/gateway.py) 的推理循环识别与去毒逻辑。
3. **第 12–18 分钟（引擎主干、验证契约与五语言超图）**：读 [agents/orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py) 的六阶段流转与 `_postprocess_findings`，配合 [poc_template_synthesizer.py](../../backend/app/services/audit_engine/poc_template_synthesizer.py)、[attack_chain_composer.py](../../backend/app/services/audit_engine/attack_chain_composer.py) 及 [call_chain_bridges/](../../backend/app/services/audit_engine/call_chain_bridges/)。
4. **第 19–24 分钟（沙箱隔离与前端 6-Stage 工作台）**：读 [sandbox/manager.py](../../backend/app/services/audit_engine/sandbox/manager.py)、[sast/local_fallback.py](../../backend/app/services/audit_engine/sast/local_fallback.py)，再看 [pages/AgentAudit/index.tsx](../../frontend/src/pages/AgentAudit/index.tsx)、`StagePipelineHeader.tsx` 与 `useAgentAuditState.ts`。
5. **第 25–30 分钟（AGPL 隔离边界与回归验证）**：读 [scripts/check_upstream_sync.py](../../scripts/check_upstream_sync.py)、[extension-protocol.md](extension-protocol.md) 与 [test_module_architecture_invariants.py](../../backend/tests/audit_engine/test_module_architecture_invariants.py)，并跑一次核心回归与 25 用例多语言基准。

---

## 9. 关键默认配置与常用验证命令

| 配置项 / 环境变量 | 默认值 | 位置 / 说明 |
| :--- | :--- | :--- |
| `token_budget` | `None`（不限） | `AgentTask` ORM、`AgentTaskCreate`、前端表单填 `0` 同样存为 `None` |
| `timeout_seconds` | `None`（不限） | `AGENT_TIMEOUT_SECONDS=0`、`SUB_AGENT_TIMEOUT_SECONDS=0` |
| `max_concurrency` | `2` | 兼顾本地/单上游模型稳定性，避免高并发流超时 |
| `auto_resume` | `True` | `AGENT_AUTO_RESUME_MAX_ROUNDS=3`、`COOLDOWN=5.0s`、`ON_STARTUP=True`；签名覆盖 `slice`/`critic`/`verifier` |
| `SHADOWLENS_DEFAULT_MAX_RETRIES` | `1` | 单节点断点重试上限（上下文中毒错误自动去毒并微调温度重跑） |
| `SHADOWLENS_ALLOW_HOST_SAST_FALLBACK` | `false` | 显式启用无 Docker 时的宿主机只读静态扫描（白名单 4 工具，绝不启用动态执行） |
| `SHADOWLENS_ALLOW_PRIVATE_STAGING` | `false` | 是否允许 `external_staging` 访问私有/回环网段（云元数据 `169.254.169.254` 等始终无条件阻断） |
| `live_verification.mode` | `"disabled"` | v13 实境盲测模式（`disabled` / `managed_stack` / `external_staging`）；开启后启用第 7 模型角色 `reproducer` |
| `SHADOWLENS_PACK_DIR` / `SHADOWLENS_PACK_FAIL_CLOSED` | `""` / `false` | 外部私有 Pack 只读挂载路径与严格失败关闭开关 |
| `SHADOWLENS_REMOTE_ENGINE_URL` | `""` | 远程 Protocol v1 Sidecar 端点（未设置时走内置引擎） |
| 沙箱离线镜像与网络模式 | `deepaudit/sandbox-base:latest` / `jvm-go`、`network_mode="none"` | 非 root（`uid=1000`），记录 `image`/`image_digest`/`exit_code` 溯源；实境托管栈使用单次运行 `internal=True` 内部网桥 |
| Alembic Head | `017_system_settings` | 由 `scripts/check_upstream_sync.py` 强制校验单头 |

常用校验命令（在仓库根目录执行）：

```bash
# 1. 上游同步与 AGPL 隔离不变量检查
python3 scripts/check_upstream_sync.py

# 2. v10 25 用例五语言企业级调用链离线基准
cd backend && ./.venv/bin/python -m tests.benchmarks.test_v10_enterprise_multilang_benchmark

# 3. 后端 v10 核心回归测试（验证包、攻击链、五语言桥接、6-Stage 遥测、沙箱溯源与去毒恢复）
cd backend && ./.venv/bin/pytest \
  tests/audit_engine/test_static_poc_and_dataflow.py \
  tests/audit_engine/test_attack_chain_composer.py \
  tests/audit_engine/test_module_architecture_invariants.py \
  tests/audit_engine/test_ux_project_map_and_telemetry.py \
  tests/audit_engine/test_sandbox_provenance_and_fallback.py \
  tests/audit_engine/test_reasoning_loop_recovery.py \
  tests/audit_engine/test_java_enterprise_bridges_and_autoresume.py \
  tests/audit_engine/test_realrun_audit_fixes.py \
  tests/audit_engine/test_api_v2.py \
  tests/test_partial_interruption_reasons.py \
  tests/test_ruff_ci.py -q

# 4. 前端类型检查、全量 Vitest（含 v13 实境盲测 UI 套件）与生产构建
cd frontend && ./node_modules/.bin/tsgo -p tsconfig.check.json --noEmit && \
  ./node_modules/.bin/vitest run && \
  ./node_modules/.bin/vite build

# 5. 后端 v11 核心回归测试（Wave 11A–11D，含真实离线 Docker 沙箱测试）
cd backend && DOCKER_HOST=unix:///Users/6wyndoiin/.docker/run/docker.sock ./.venv/bin/pytest \
  tests/audit_engine/test_v11_dual_critic_and_slicer.py \
  tests/audit_engine/test_v11_role_routing_and_memory.py \
  tests/audit_engine/test_v11_interactive_workbench.py \
  tests/audit_engine/test_v11_bizlogic_and_reachable_sca.py \
  tests/audit_engine/test_v11_deep_sandbox_and_gosec.py \
  tests/test_v11_cli_and_mcp.py \
  tests/test_route_matrix_and_mcp.py -q

# 6. 后端 v12 核心回归测试（Wave 12A–12C，含真实离线 Docker GC / 硬化 / Hybrid Joern / 遥测与基准）
cd backend && DOCKER_HOST=unix:///Users/6wyndoiin/.docker/run/docker.sock ./.venv/bin/pytest -v -rs \
  tests/test_v12_telemetry_and_benchmark_lab.py \
  tests/audit_engine/test_v12_sandbox_timeout_and_resume.py \
  tests/audit_engine/test_v12_slice_memory_and_batching.py \
  tests/audit_engine/test_v12_sandbox_gc.py \
  tests/audit_engine/test_v12_sandbox_hardening.py \
  tests/audit_engine/test_v12_prompt_poisoning_defense.py \
  tests/audit_engine/test_v12_cross_service_and_auth_poc.py \
  tests/audit_engine/test_v12_hybrid_joern.py \
  tests/test_ruff_ci.py

# 7. 后端 v13 核心回归测试（Wave 13A–13B：实境托管栈 + 网络 GC、零源码盲测预言机、误报根因门禁）
cd backend && DOCKER_HOST=unix:///Users/6wyndoiin/.docker/run/docker.sock ./.venv/bin/pytest -v -rs \
  tests/audit_engine/test_v13_live_stack_deployer.py \
  tests/audit_engine/test_v13_blind_reproducer.py \
  tests/audit_engine/test_v13_fp_root_cause_gates.py \
  tests/audit_engine/test_v12_sandbox_gc.py \
  tests/audit_engine/test_v12_sandbox_hardening.py \
  tests/audit_engine/test_module_architecture_invariants.py \
  tests/test_ruff_ci.py

# 8. 手动体检并回收孤儿托管沙箱容器/卷/网络（严格跳过未标记资源与活跃任务）
python3 scripts/shadowlens_cli.py doctor --local --cleanup-sandboxes

# 9. v14 冷启动无循环检查与 Wave 14A–14D 核心回归测试
cd backend && ./.venv/bin/python -c "import app.services.audit_engine.agents.orchestrator; print('COLD IMPORT OK')" && \
  ./.venv/bin/pytest -v \
    tests/audit_engine/test_v14_framework_truth.py \
    tests/audit_engine/test_v14_zero_tolerance_gates.py \
    tests/audit_engine/test_v14_prefetch_router_and_diff.py \
    tests/audit_engine/test_v14_second_order_bridge.py \
    tests/audit_engine/test_v14_bizlogic_deep.py \
    tests/audit_engine/test_v14_gadget_sca.py \
    tests/audit_engine/test_v14_fullstack_analyzer.py \
    tests/audit_engine/test_v14_live_multirole_prober.py \
    tests/audit_engine/test_v14_chain_and_patch_verifier.py \
    tests/audit_engine/test_v14_cve_benchmark.py \
    tests/audit_engine/test_v14_hitl_memory_and_distill.py \
    tests/audit_engine/test_v14_wave14a_integration.py \
    tests/audit_engine/test_v14_wave14b_integration.py \
    tests/audit_engine/test_v14_wave14cd_integration.py \
    tests/audit_engine/test_module_architecture_invariants.py
```

---

## 10. v10 vs v11 vs v12 vs v13 实测对照成绩单（Wave 5 / 11D / 12C / 13A–13C）

以下数据全部来自真实 Docker 离线沙箱（`deepaudit/sandbox-base:latest` / `deepaudit/sandbox-jvm-go:latest` / `deepaudit/sandbox-deep:latest`，`network_mode="none"`）与本地实时 LLM（`nvidia-spark/qwen4-35b-a3b`，`max_concurrency=2`）端到端实测记录，无任何推算或虚构数值：

### 10.1 端到端审计实测对照（v10 基线 vs v11 Wave 11D vs v12 Wave 12C）

| 靶场 / 版本 | Task ID | 状态 / 切片 (`skipped_scope` / `skipped_memory`) | 有效发现 (活跃/总行) | PoC / 步骤 / `dataflow_path` | 动态验证 / 静态模板 | `tier_c` 伪造 `poc_output` | 双 Critic 共识 / 仲裁 | 安全记忆命中 / 持久化 | 基线 SAST / Hybrid Joern | 投毒告警 / 托管残留 | 耗时 / Token 消耗 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `v10-python-fastapi` (**v10**) | `aad9fc1f` | `partial` (`5/6`, `1 skipped_budget`) | `3/3` (C:1, H:2; 0 FP) | `3/3` / `3/3` / `3/3` | `3 tier_a_poc` / `0` | `0` | N/A | N/A | `2,487ms` / N/A | N/A / N/A | `672.9s` / `739,095` |
| `v10-python-fastapi` (**v11 Run 1 冷启动**) | `41c6559f` | **`completed`** (`5/6`, `1 scope / 0 mem`) | `3/3` (C:1, H:2; 0 FP) | `3/3` / `3/3` / `3/3` | `3 tier_a_poc` / `0` | `0` | **`3/3` 共识** / `0` | `0` 命中 / **`15` 写入** | `1,880ms` / N/A | N/A / N/A | `586.8s` / `724,402` |
| `v10-python-fastapi` (**v11 Run 2 函数记忆**) | `99d6cf9c` | **`completed`** (`5/6`, `1 scope / 0 mem`) | `3/3` (C:1, H:2; 0 FP) | `3/3` / `3/3` / `3/3` | `2 tier_a_poc + 1 tier_b_script` / `0` | `0` | **`3/3` 共识** / `0` | **`15` 命中 (`5` 文件)** / `15` 写入 | `2,144ms` / N/A | N/A / N/A | **`535.8s` (`-51.0s`)** / `741,472` |
| `v10-python-fastapi` (**v12 Run 1 真冷启动**) | `56626157` | **`completed`** (`5/6`, `1 scope / 0 mem`) | **`3/3`** (C:1, H:2; 0 FP) | `3/3` / `3/3` / `3/3` | **`3 tier_a_poc`** / `0` | `0` | **`4` 评估**（滤除 1 候选） | `0` 命中 / **`18` 函数 + `5` 切片写入** | SAST 0 错 / **Joern `3` 切片 `11,996ms`** | **`0` / `0` 容 `0` 卷** | `868.2s` / `992,818` |
| `v10-python-fastapi` (**v12 Run 2 切片记忆复用**) | `8842b927` | **`completed`** (`5/6`, `1 scope` / **`1 mem`**) | **`3/3`** (C:1, H:2; 0 FP) | `3/3` / `3/3` / `3/3` | **`3 tier_a_poc`** / `0` | `0` | **`3/3` 共识** / `0` | **`18` 函数 (`7` 文件) + `1` 切片 (`0ms` 还原 `CWE-22`)** | SAST 0 错 / **Joern `3` 切片 `11,136ms`** | **`0` / `0` 容 `0` 卷** | `936.0s` (注²) / **`695,172` (`-30.0%`)** |
| `v10-go-enterprise` (**v10**) | `f0ea8e58` | `completed` (`3/3`, `0`) | `4/4` (H:1, M:2, L:1; 0 FP) | `4/4` / `4/4` / `4/4` | `3 tier_a_poc + 1 tier_b_script` / `0` | `0` | N/A | N/A | `131,949ms` / **`gosec timed out`** (`0` gosec) | N/A / N/A | `1,194.2s` / `1,610,397` |
| `v10-go-enterprise` (**v11**) | `c088add0` | **`completed`** (`4/4`, `0`) | **`5/5`** (H:3, M:2; 漏斗拒 2 FP) | `5/5` / `5/5` / `5/5` | `4 tier_a_poc + 1 tier_b_script` / `0` | `0` | **`4` 评估 (`3` 共识, `1` 升级仲裁)** | `0` 命中 / **`13` 写入** | **`8,605ms` (`15.3x` 提速)** / **`0` 错误 (`5` gosec)** | N/A / N/A | `1,392.5s` / `1,824,865` |
| `RuoYi v4.8.4` (**v9 基线**) | `7176001c` | `partial` (`58/58`) | `16/18` (M:4, L:12; 2 FP) | `0/18` / `0/18` / `0/18` | `0` / `0` | `0` | N/A | N/A | `30` 沙箱 404 | N/A / N/A | — / `20,447,355` |
| `RuoYi v4.8.4` (**v10 Round 0 快照**) | `e084a7c6` | Round 0 P0/P1 完成 (`31/56`, 注¹) | `11/11` (M:4, L:7; 0 FP) | `11/11` / `11/11` / `11/11` | `9 tier_b_script` / `2 tier_c_static` | `0` | N/A | N/A | `0` 沙箱 404 | N/A / N/A | — / `14,370,278` |

> **注¹**：Wave 5 `RuoYi v4.8.4` v10（`e084a7c6`）Round 0 已跑通 31 个 P0/P1 切片与 9 条 Java 动态验证，随后因 P2 裁剪误标 `skipped_budget` 触发续跑而手动取消；Wave 11A 的 `skipped_scope` 修复已在 `v10-python-fastapi` v11/v12 实测任务中完整闭环（均准确收口为 `completed`）。所有 v11/v12 实测任务 `sandbox_404_count` 均为 `0`，Reachable SCA 摘要字段均正常落盘。
>
> **注²**：v12 实测中，Run 2（`8842b927`）较真冷启动 Run 1（`56626157`）在保持 **`3/3` 全召回**（`CWE-78` Critical、`CWE-22` High、`CWE-89` High，全部 `tier_a_poc` 动态验证）的前提下，**总 Token 下降 `297,646`（`-30.0%`，单漏洞成本由 `330.9k` 降至 `231.7k`）**，Hunting 阶段耗时由 `572.8s` 降至 `525.8s`，Critic 阶段耗时由 `833.0s` 降至 `633.5s`（`slice-traversal-download` 以 `0ms`/`0 tok` 从 `slice_audit_memory` 直接还原 `CWE-22`）。Run 2 总墙钟 `936.0s` 略高于 Run 1，系外部历史任务 `7176001c`（`RuoYi v4.8.4`）在 Run 2 Verification 阶段后台自动续跑并发争抢本地 `qwen4` 推理带宽所致；同时，Wave 12C 实测阶段成功捕获并根因修复了 `slice_memory.py` 的 `/Users` 大小写正则误伤 HTTP 路由 `/users/search` 与 `_record_slice_to_memory` 非 Fail-Closed 持久化缺陷，确保温启动零召回退化。

### 10.2 Wave 11B 交互式工作台端点实测验证（基于 `41c6559f` 与 `e084a7c6`）

| 端点 | 测试场景 | 实测 HTTP | 关键实测结果 |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/agent-tasks/{id}/source-file` | 合法相对路径 `app/services/report.py` | `200` | 返回 `43` 行源码（`python`）及 `2` 条 `finding_refs` |
| `GET /api/v1/agent-tasks/{id}/source-file` | 路径穿越 `../../etc/passwd` | `400` | 明确拦截：`Path traversal is not permitted` |
| `POST /api/v1/agent-tasks/{id}/copilot/ask` | 绑定漏洞与源码提问（`qwen4`） | `200` | `5.02s` 返回 `579` 字研判回答，`1` 条引用位点，生成持久化 `thread_id` |
| `GET /api/v1/agent-tasks/{id}/copilot/history` | 拉取当前任务 Copilot 对话历史 | `200` | 返回完整持久化线程（`messages_count=2`） |
| `POST /api/v1/agent-tasks/{id}/findings/{fid}/variant-sweep` | 对 `f5293fba` 执行仓内变体狩猎 | `200` | `engine="regex_index"`，自动派生 `\bsubprocess\.check_output\s*\(` |
| `POST /api/v1/agent-tasks/{id}/findings/{fid}/replay` | `mode="sandbox"` 隔离脚本重放 | `200` | `0.95s`，`exit_code=0`，`sandbox_provenance.network_mode="none"` |
| `POST /api/v1/agent-tasks/{id}/findings/{fid}/regression-pack` | 生成回归测试 + `fix_diff` + PR Markdown | `200` | 产出 `1,577B` 单测、`891B` 补丁、`3,700B` PR 描述 |
| `POST /api/v1/agent-tasks/e084a7c6/.../regression-pack` | `tier_c_static` 发现开启 `verify_in_sandbox=true` | `200` | `dual_proof_result=null`，安全阻断并说明 `tier_c_static` 不可送入沙箱执行 |

### 10.3 Wave 12C 可观测性、双模基准实验室、Docker GC 与四主题真机 QA 实测验证

| 验证项 / 端点 | 实测 HTTP / 状态 | 关键实测结果 |
| :--- | :--- | :--- |
| `POST /api/v1/benchmark-lab/run-offline` | `200` (`passed`) | **`753ms`** 完成 **`29/29`** 校验：25 例五语言调用链基准 `tp=20/fn=0/tn=5/fp=0`（`recall=1.0` / `precision=1.0` / `guard_precision=1.0`）+ 4/4 专项防御冒烟（`bizlogic_idor` `3ms`、`reachable_sca` `2ms`、`cross_service_bridges` `31ms`、`prompt_poisoning_defense` `1ms`） |
| `GET /api/v1/benchmark-lab/runs` | `200` | 返回脱敏持久化历史列表（`max_history=30`，`running=false`，零宿主机路径/密钥泄露） |
| `GET /api/v1/benchmark-lab/compare` | `200` | 严格 RBAC 聚合 `10` 个历史任务（`nvidia-spark/qwen4-35b-a3b`，`94` 有效发现、`7` 误报拦截、`dynamic_proof_rate=28.7%`） |
| `GET /api/v1/agent-tasks/8842b927.../telemetry-heatmap` | `200` | 返回 `6` 阶段、`4` 角色、`6` 切片（标记 `slice-traversal-download` `reused_memory=true` / `0 tok`）、慢工具统计（`sandbox_exec` `p95=3,183ms`，`sandbox_http` `timeout_count=2`）与效率指标（`231.7k tok/finding`、`cache_hit_ratio=71.4%`、`estimated_tokens_saved=64,433`） |
| `POST /api/v1/system/sandboxes/cleanup` + 任务残留核验 | `200` | `56626157` 与 `8842b927` 任务结束后自有托管容器/卷均 **`0/0`**；GC 清理接口在 `10` 个宿主机无关容器与运行中活跃任务 `7176001c` 共存时准确返回 `containers_removed=0, volumes_removed=0`，实现零误杀与活跃任务豁免 |
| 真实 Chromium 4 主题 × 2 分辨率 QA | **`8/8 PASS`** | 覆盖 `nixie` / `tactical` / `arcade` / `daylight` × `1440x900` & `1280x800` 的 `TelemetryHeatmapPanel`、`StageBaselineView`（无告警隐藏 + 3 条投毒告警展示）、`/benchmark-lab`（Mode A/B）与 `/settings`（`EngineDoctorPanel` 托管计数 + 清理按钮），**`0` Console 错误、`0` Page 错误、`0` 水平溢出** |

### 10.4 Wave 13A–13C 实境盲测基准、质量门禁、实时 E2E 与四主题真机 QA 实测

#### 10.4.1 Wave 13A 零源码实境盲测基准（`nvidia-spark/qwen4-35b-a3b`，隔离 Docker 栈，残留 `0/0/0`）

| 实境靶场 | 评测发现数 | 实弹盲测裁决分布 | 典型实测观测与根因映射 | 托管残留（容/卷/网） |
| :--- | :--- | :--- | :--- | :--- |
| `v10-python-fastapi` | `3` | **`3/3` `live_reproduced`** | `CWE-78` Critical（`2` 步、`52,985ms`，回显 `uid=65534(nobody)`）、`CWE-89` High（`2` 步、`57,177ms`，提取 `BENCHMARK_SQLI_FLAG_9941`）、`CWE-22` High（`2` 步、`79,387ms`，读取 `/etc/passwd` + 对照路由 `403`） | `0 / 0 / 0` |
| `v10-go-enterprise` | `5` | `3` `live_reproduced` + `2` `report_incomplete` | `CWE-22` `/files/download`（`1` 步、`23,870ms`）与 `/files/preview`（`1` 步、`12,792ms`）实弹读出 `/etc/passwd`；`CWE-319`（`4` 步、`56,387ms`）明文 `:8080` 鉴权差分；`CWE-89`（`tier_b_script` mock 驱动，`5` 步、`215,088ms`）与 `CWE-400`（裸 TCP Slowloris，`5` 步、`214,807ms`）实测判为 `report_incomplete`，直接驱动 Wave 13A-2 `framework_caveat` 与卫生类 CWE 门禁 | `0 / 0 / 0` |
| `RuoYi-v4.8.4`（`Spring Boot 4.1.2` + `Shiro 3.0.1` + `MySQL 8.0.46`） | `4`（代表项） | `4/4` `report_incomplete` | `CWE-1188` `/druid/index.html`（`5` 步、`340,500ms`）实测被 Shiro `/** = user` 拦截返回 `302 /login`；`CWE-614`（`4` 步、`203,877ms`）仅写非敏感 `nav-style` Cookie；`CWE-348`（`5` 步、`436,898ms`）与 `CWE-502`（`2` 步、`158,903ms`）均暴露缺失登录与数学验证码前置条件 | `0 / 0 / 0` |

#### 10.4.2 Wave 13B–13C 自动化门禁、实时 REST 盲测 E2E 与四主题真机 QA

| 验证项 / 端点 | 实测 HTTP / 状态 | 关键实测结果 |
| :--- | :--- | :--- |
| Wave 13B 实境栈与网络 GC 套件（真机 Docker） | **`112/112 PASS`** | `53.99s`（`0` 失败/`0` 跳过）：`test_v13_live_stack_deployer.py` **`25/25`**（启动 `v10-python-fastapi` + `v10-go-enterprise`、13 项离源/302 跨源拦截、零出站、网络级 GC）+ 5 组沙箱硬化/架构不变量套件；托管资源零泄漏 |
| Wave 13B 零源码盲测预言机与 API 套件 | **`133/133 PASS`** | `34.03s`（`0` 失败/`0` 跳过）：`test_v13_blind_reproducer.py` **`10/10`**（零源码摘要剥离、SSRF/云元数据阻断、Fernet 加密脱敏、裸 `200` 拒判、本地回环 E2E + 单次 `prompt_defense` 围栏补全重测、3 态落库与 RBAC）+ 7 组核心回归套件 |
| Wave 13A-2 误报根因消除门禁套件 | **`241/241 PASS`** | `test_v13_fp_root_cause_gates.py` **`6/6`**（`tier_b_script` 自动 `framework_caveat=True` 与切换清理、`is_hygiene_config_cwe` 限级、Shiro/Spring 过滤链索引与提示词契约）+ 16 组回归套件；Alembic 单头保持 `017_system_settings` |
| Wave 13C 前端类型、Vitest 与构建门禁 | **`805/805 PASS`** | `tsgo -p tsconfig.check.json --noEmit` **`0`** 错误、`vitest run` **`72/72` 文件 / `805/805` 用例**（含 `v13BlindRepro.test.tsx` `14/14`）、`vite build` **`✓ built in 8.19s`** |
| 实时 `GET /api/v1/system/runtime-health` & `POST /api/v1/system/sandboxes/cleanup` | `200` / `200` | 盲测 E2E 前后均返回 **`managed_containers=0, managed_volumes=0, managed_networks=0`** 与 **`containers_removed=0, volumes_removed=0, networks_removed=0, errors=[]`**，宿主机 **`10/10` 无关容器零触碰** |
| 实时 SSRF 云元数据负对照 (`staging_url="http://169.254.169.254/latest/meta-data/"`) | **`400`** | 默认配置与显式开启 `allow_private_staging=true` 时均被 `LiveVerificationConfig` 无条件拦截返回 HTTP **`400`** |
| 实时 `POST /api/v1/agent-tasks/459bcc0e.../findings/81905868.../blind-reproduce` (`CWE-78`, `managed_stack`) | **`200`** | 真实隔离栈盲测 **`verdict="live_reproduced"`**、**`verification_tier="tier_a_live_verified"`**、`status="verified"`、`is_verified=true`、`framework_caveat=false`、`attempts=1`、`enrichment_used=false`、脱敏 **`http_transcript=4` 步**（实弹回显 `uid=65534(nobody)` + 随机 Canary + 命令替换）、预言机耗时 **`20,575ms`**（墙钟 `22,845ms`）、事后托管残留 **`0/0/0`**、脱敏汇总 **`0`** 原始密钥/令牌命中 |
| 真实 Chromium 4 主题 × 2 分辨率 QA（v13 实境验证全链路） | **`8/8 PASS`** | 覆盖 `nixie` / `tactical` / `arcade` / `daylight` × `1440x900` & `1280x800`：`CreateAgentTaskDialog`（展开实境盲测面板、切换 `managed_stack` / `external_staging`）、`AgentAudit` 独立验证页（`459bcc0e` `tier_a_live_verified=1` + `unreproducible=0` + 4 步可折叠 HTTP 交互记录 + 按需盲测弹窗；`e084a7c6` RuoYi `tier_b_script=9` + `framework_caveat` 警示条）与 `/settings` `EngineDoctorPanel`（`managed_containers=0` / `managed_volumes=0` / `managed_networks=0`），**`0` Console 错误、`0` Page 错误、`0` 水平溢出** |
