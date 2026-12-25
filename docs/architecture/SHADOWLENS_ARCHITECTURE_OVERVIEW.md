# ShadowLens v10 系统架构与技术全景导读

本文是 **ShadowLens v10（`c047256`+，基于 AGPL-3.0 协议二开自 DeepAudit）** 的当前架构梳理与源码阅读指南，覆盖 AGPL-3.0 双仓隔离与私仓扩展接口、Agent v2 六阶段端到端流水线、验证契约与确定性攻击链合成、五语言无循环企业级调用链图谱、Docker 离线沙箱与溯源治理、两级自动续跑与脏检查点去毒状态机、原生 6-Stage 工作台与 SSE 自愈时序，以及核心模块索引与 30 分钟源码导读路线。

> 扩展协议字段与 Sidecar 契约细节请参见 [extension-protocol.md](extension-protocol.md)；Docker 沙箱镜像构建与隔离说明请参见 [docker/sandbox/README.md](../../docker/sandbox/README.md)；上游 DeepAudit v4.0.0 基线文档见 [ARCHITECTURE.md](../ARCHITECTURE.md)。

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
        Packs["packs/default-private-pack/ (pack.yaml: mode=append 提示词 + mask_rule_ids 规则目录)"]
        Sidecar["sidecar/ (零核心依赖 Protocol v1 服务 + /v1/review 只读注释)"]
        PrivCompose["docker-compose.private.yml (只读卷挂载 + 内部网络无宿主机端口)"]
        PrivCompose -.-> Packs
        PrivCompose -.-> Sidecar
    end

    subgraph Storage["持久化与缓存"]
        PG["PostgreSQL (Alembic head: 017_system_settings)"]
        Redis["Redis (会话与协调)"]
        SCache["semantic_cache.sqlite (AST 与 LLM 摘要缓存)"]
    end

    StageUI <-->|"REST / SSE (单调递增 sequence)"| API
    Cfg --> API
    API --> Orch
    Orch --> ExtProv
    ExtPack -.->|"SHADOWLENS_PACK_DIR 只读挂载"| Packs
    ExtRemote -.->|"脱敏后 egress_policy + Bearer 鉴权调用"| Sidecar
    Orch <--> PG
    Index <--> SCache
    ControlPlane <--> PG
    ControlPlane <--> Redis
    Runtime -->|"LLMService (OpenAI Compatible / 多模型路由)"| LLM["外部或本地 LLM Provider"]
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

## 7. 代码仓库分层导读与核心模块索引

### 后端核心模块（`backend/app/` 与 `docker/sandbox/`）
| 层级 | 文件 / 目录 | 职责说明 |
| :--- | :--- | :--- |
| 启动与恢复 | [main.py](../../backend/app/main.py) | `lifespan` 初始化、`recover_interrupted_v2_tasks` 与 `_auto_resume_recovered_tasks` 串行续跑 |
| 核心配置 | [config.py](../../backend/app/core/config.py) | `AGENT_TIMEOUT_SECONDS=0`、`AGENT_AUTO_RESUME_*`、脱敏与重试默认参数 |
| 数据模型 | [models/agent_task.py](../../backend/app/models/agent_task.py) | `AgentTask`（默认 `token_budget=None`、`timeout_seconds=None`、`max_concurrency=2`）、切片/信号/发现（含 `dataflow_path`）/事件/检查点 |
| 任务 API | [endpoints/agent_tasks.py](../../backend/app/api/v1/endpoints/agent_tasks.py) | 创建/启动/取消/续跑（`409` 防并发、预算/超时清零）、SSE/分页事件、序列化 `verification_artifact`/`expected_observation`/`dataflow_path`、`_normalize_legacy_partial` |
| 持久化与 Worker | [audit_engine/persistence.py](../../backend/app/services/audit_engine/persistence.py) | `run_v2_task_worker`、检查点增量落库、`tier_c_static` 强制 `poc_output=None`、覆盖 `slice/critic/verifier` 签名的 `_should_auto_resume_partial` 与 2 轮无进展熔断 |
| 流水线配置 | [audit_engine/pipeline.py](../../backend/app/services/audit_engine/pipeline.py) | `AuditPipelineConfig` / `AuditPipelineResult` 数据契约 |
| 编排与切片 | [agents/orchestrator.py](../../backend/app/services/audit_engine/agents/orchestrator.py)、[slicer.py](../../backend/app/services/audit_engine/agents/slicer.py)、[assignments.py](../../backend/app/services/audit_engine/agents/assignments.py) | 六阶段调度、自适应迭代预算、脏检查点去毒重跑、Dual-Proof 动态门禁、`stage_telemetry` 与 `project_map` 合并、`_SandboxEvidence` 溯源采集 |
| 运行时与 LLM 适配 | [runtime/loop.py](../../backend/app/services/audit_engine/runtime/loop.py)、[context.py](../../backend/app/services/audit_engine/runtime/context.py)、[gateway.py](../../backend/app/services/audit_engine/runtime/gateway.py)、[events.py](../../backend/app/services/audit_engine/runtime/events.py)、[litellm_adapter.py](../../backend/app/services/llm/adapters/litellm_adapter.py) | 冗余只读调用护栏、上下文压缩、`is_context_poisoning_error`、`reasoning_loop`/`empty_reasoning_reply` 流错误识别与脱敏 |
| 黑板、验证与攻击链 | [blackboard/store.py](../../backend/app/services/audit_engine/blackboard/store.py)、[artifacts.py](../../backend/app/services/audit_engine/blackboard/artifacts.py)、[hard_gate.py](../../backend/app/services/audit_engine/blackboard/hard_gate.py)、[poc_template_synthesizer.py](../../backend/app/services/audit_engine/poc_template_synthesizer.py)、[attack_chain_composer.py](../../backend/app/services/audit_engine/attack_chain_composer.py) | 黑板状态机、大输出分页、原文词法锚定、静态 `curl`/Burp 请求模板合成、确定性 2–3 跳攻击链组合 |
| 索引与五语言超图 | [intelligence/indexer.py](../../backend/app/services/audit_engine/intelligence/indexer.py)、[call_chain_engine.py](../../backend/app/services/audit_engine/call_chain_engine.py)、[call_chain_bridges/](../../backend/app/services/audit_engine/call_chain_bridges/)、[evidence_prefetch.py](../../backend/app/services/audit_engine/evidence_prefetch.py) | Tree-sitter SQLite 索引、跨模块超图、stdlib 无循环五语言企业桥接、Hunter 证据预取 |
| 侦察与漏洞库 | [recon_model.py](../../backend/app/services/audit_engine/recon_model.py)、[vuln_db/](../../backend/app/services/audit_engine/vuln_db/)、[semantic_cache.py](../../backend/app/services/audit_engine/semantic_cache.py) | Phase 0 `scan_breakdown` / `baseline_project_map` / 入口与防御建模、离线 AST/IaC/Secret 扫描、SQLite 语义缓存 |
| 沙箱与只读回退 | [sandbox/manager.py](../../backend/app/services/audit_engine/sandbox/manager.py)、[sandbox/router.py](../../backend/app/services/audit_engine/sandbox/router.py)、[sast/runner.py](../../backend/app/services/audit_engine/sast/runner.py)、[sast/local_fallback.py](../../backend/app/services/audit_engine/sast/local_fallback.py)、[docker/sandbox/build.sh](../../docker/sandbox/build.sh) | 非 root 离线容器与 `image_digest` 溯源、GHCR 镜像路由与 `--mirror` 构建、显式只读宿主机 SAST 回退 |
| 质量与平台能力 | [finding_localization_service.py](../../backend/app/services/finding_localization_service.py)、[fp_memory_service.py](../../backend/app/services/fp_memory_service.py)、[patch_verification_service.py](../../backend/app/services/patch_verification_service.py)、[impact_cone.py](../../backend/app/services/audit_engine/impact_cone.py)、[sbom_service.py](../../backend/app/services/sbom_service.py) | 中英文漏洞本地化、误报记忆、Dual-Proof 补丁验证、PR 影响锥增量分析、CycloneDX SBOM |
| 隔离、脱敏与基准 | [extensions/](../../backend/app/services/audit_engine/extensions/)、[masking/](../../backend/app/services/masking/)、[test_v10_enterprise_multilang_benchmark.py](../../backend/tests/benchmarks/test_v10_enterprise_multilang_benchmark.py)、[test_module_architecture_invariants.py](../../backend/tests/audit_engine/test_module_architecture_invariants.py) | 外部 Pack 加载与防泄漏、Sidecar Protocol v1 客户端、出站脱敏、25 用例企业基准与零循环架构守卫 |
| 自动化 | [automation.py](../../backend/app/api/v1/endpoints/automation.py)、[schedule_service.py](../../backend/app/services/schedule_service.py)、[webhook_service.py](../../backend/app/services/webhook_service.py) | HMAC Webhook、定时任务扫描与调度循环 |

### 前端核心模块（`frontend/src/`）
| 层级 | 文件 / 目录 | 职责说明 |
| :--- | :--- | :--- |
| 审计工作台入口 | [pages/AgentAudit/index.tsx](../../frontend/src/pages/AgentAudit/index.tsx) | 默认 6-Stage 工作台与 `?view=debug` 切换、中断原因展开、`resume()` `409` 状态同步 |
| 6-Stage 核心视图 | [StagePipelineHeader.tsx](../../frontend/src/pages/AgentAudit/components/StagePipelineHeader.tsx)、[StageBaselineView.tsx](../../frontend/src/pages/AgentAudit/components/StageBaselineView.tsx)、[StageArchitectView.tsx](../../frontend/src/pages/AgentAudit/components/StageArchitectView.tsx)、[StageExecutionViews.tsx](../../frontend/src/pages/AgentAudit/components/StageExecutionViews.tsx)、[LiveActivityRail.tsx](../../frontend/src/pages/AgentAudit/components/LiveActivityRail.tsx) | 六阶段导航、Phase 0 `scan_breakdown`、Architect `project_map`/入口对账、狩猎/复核/验证/报告视图与右侧实时活动流 |
| 验证与调试视图 | [VerificationPacketCard.tsx](../../frontend/src/pages/AgentAudit/components/VerificationPacketCard.tsx)、[components/](../../frontend/src/pages/AgentAudit/components/) | 静态模板/沙箱实证分流展示与 `sandbox_provenance`、`AttackPathGraph`、`LiveTrace`、`FindingsPanel`、`SurfacePanel`、`SignalsPanel`、`SteeringBar`、`ReportExportDialog` |
| 状态与流同步 | [hooks/useAgentAuditState.ts](../../frontend/src/pages/AgentAudit/hooks/useAgentAuditState.ts) | REST 分页拉取、SSE 订阅补齐、focus/visibility 与 10s 轮询自愈、`run_started_at` 重连 |
| 新建任务表单 | [CreateAgentTaskDialog.tsx](../../frontend/src/components/agent/CreateAgentTaskDialog.tsx)、[AgentEngineOptions.tsx](../../frontend/src/components/agent/AgentEngineOptions.tsx) | 审计深度、预设提示词模板、默认 `concurrency=2` / `budget=0` / `timeout=0` / `autoResume=true` |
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
| `SHADOWLENS_PACK_DIR` / `SHADOWLENS_PACK_FAIL_CLOSED` | `""` / `false` | 外部私有 Pack 只读挂载路径与严格失败关闭开关 |
| `SHADOWLENS_REMOTE_ENGINE_URL` | `""` | 远程 Protocol v1 Sidecar 端点（未设置时走内置引擎） |
| 沙箱离线镜像与网络模式 | `deepaudit/sandbox-base:latest` / `jvm-go`、`network_mode="none"` | 非 root（`uid=1000`），记录 `image`/`image_digest`/`exit_code` 溯源 |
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

# 4. 前端类型检查、关键单测（含 6-Stage 工作台与验证包）与生产构建
cd frontend && npx tsgo -p tsconfig.check.json && \
  npx vitest run \
    src/pages/AgentAudit/__tests__/stageWorkbench.test.tsx \
    src/pages/AgentAudit/__tests__/verificationPacket.test.tsx \
    src/pages/AgentAudit/__tests__/workbench.test.tsx \
    src/pages/AgentAudit/__tests__/configuration.test.tsx \
    src/pages/AgentAudit/__tests__/interruptionReasons.test.tsx && \
  npm run build
```

---

## 10. v10 实测对照摘要

以下为 Wave 5 在真实 Docker 离线沙箱（`deepaudit/sandbox-base:latest` / `deepaudit/sandbox-jvm-go:latest`，`network_mode="none"`）与实时 LLM 环境下对多语言靶场及 `RuoYi v4.8.4` 端到端实测得到的对照结果（全部为实测记录，无推算数值）：

| 靶场 / 版本 | Task ID | 状态 / 切片 | 有效发现 (活跃/总行) | PoC/模板覆盖 | 复现步骤 | `dataflow_path` | 动态实测 / 静态模板 | `tier_c` 伪造 `poc_output` | 组合攻击链 | `scan_breakdown` / `project_map` | 沙箱 404 警告 | Token 消耗 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `v10-python-fastapi` (v10) | `aad9fc1f` | `partial` (`5/6`, P2 裁剪误标) | `3/3` (C:1, H:2; 0 FP) | `3/3` | `3/3` | `3/3` | `3 tier_a_poc` / `0` | `0` | `1` (`confirmed`) | `True` / `True` | `0` | `739,095` |
| `v10-go-enterprise` (v10) | `f0ea8e58` | `completed` (`3/3`) | `4/4` (H:1, M:2, L:1; 0 FP) | `4/4` | `4/4` | `4/4` | `3 tier_a_poc + 1 tier_b_script` / `0` | `0` | `2` | `True` / `True` | `0` | `1,610,397` |
| `RuoYi v4.8.4` (**v9 基线**) | `7176001c` | `partial` (`58/58`) | `16/18` (M:4, L:12; 2 FP) | `0/18` | `0/18` | `0/18` | `0` / `0` | `0` | `0` | `False` / `False` | `30` | `20,447,355` |
| `RuoYi v4.8.4` (**v10 Round 0 快照**) | `e084a7c6` | Round 0 P0/P1 完成 (`31/56`, 注¹) | `11/11` (M:4, L:7; 0 FP) | `11/11` | `11/11` | `11/11` | `9 tier_b_script` / `2 tier_c_static` | `0` | `9` | `True` / `True` | `0` | `14,370,278` |

> **注¹**：`RuoYi v4.8.4` v10（`e084a7c6`）Round 0 已完整跑通全部 31 个 P0/P1 切片、Critic、Docker `jvm-go` 真实 Java `tier_b_script` 动态验证（9/11）及 Reporting（9 条组合攻击链、`0` 条沙箱 404、`0` 次流超时）；随后因 `slicer.py` 将 `standard` 档位跳过的 22 个 P2 切片误标为 `skipped_budget` 触发了 Round 1 自动续跑，已手动取消保留 Round 0 实测快照，该根因将在 v11 Wave 11A（区分 `skipped_scope`）彻底修复。
