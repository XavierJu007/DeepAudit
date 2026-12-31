# Nornelle 双向联动集成指南（v7.2 / v7.3 交接契约）

本文档定义了 **ShadowLens** 与 **Nornelle**（参考分支 `origin/feat/v700-wave1b-whitebox`）之间的实时流式桥接、白盒按需分析、VerifyPack 回写及 MCP 工具契约。

可在前端 **个人设置 → Nornelle 联动**（`Settings → Nornelle Bridge`）查看本机实时端点、遥测指标、活跃流会话、白盒缓存命中率与子系统自检结果。

---

## 1. 整体交互时序

```mermaid
sequenceDiagram
    participant N as "Nornelle (Go StreamClient / REST / MCP)"
    participant API as "ShadowLens API & ASGI Stream"
    participant WB as "Whitebox Engine (LRU+TTL Cache)"
    participant DB as "PostgreSQL & Patch Verifier"

    N->>API: "POST /api/v1/auth/login (OAuth2 form)"
    API-->>N: "200 { access_token (JWT + tv) }"

    par "全双工实时通道 (NDJSON 或 gRPC-JSON)"
        N->>API: "POST /api/v1/stream (Bearer JWT)"
        API-->>N: "200 event: stream_ready (立即刷出)"
        N->>API: "heartbeat"
        API-->>N: "heartbeat"
        N->>API: "reverse_slice_request (id, project_id, method, path)"
        API->>WB: "compute_project_reverse_slice_with_meta"
        WB-->>API: "ReverseSliceResult + cache_hit"
        API-->>N: "reverse_slice_response (关联 id)"
        N->>API: "diff_cone_request (id, project_id, unified_diff)"
        API->>WB: "compute_project_diff_cone_with_meta"
        WB-->>API: "DiffConeResult + cache_hit"
        API-->>N: "diff_cone_response (关联 id)"
    and "按需 REST / MCP 白盒调用"
        N->>API: "POST /api/v1/projects/{id}/reverse-slice | /diff-cone"
        N->>API: "GET /api/v1/projects/{id}/call-graph"
        N->>API: "POST /api/v1/mcp (JSON-RPC 2.0)"
        API->>WB: "复用同一内存索引缓存"
        WB-->>API: "脱敏白盒上下文"
        API-->>N: "JSON 响应 (MCP 附加 UNTRUSTED_DATA_NOTICE)"
    end

    N->>API: "PATCH /api/v1/agent-tasks/{tid}/findings/{fid} (VerifyPack 回写)"
    API->>DB: "持久化 tier_a_live_verified / PoC / external_verification"
    API-->>N: "200 Finding 响应"
    API-->>N: "Stream push: finding_feedback"
    opt "trigger_patch_verify = true 且存在 fix_code"
        API->>DB: "后台执行 Red+Blue 补丁复验"
        API-->>N: "Stream push: patch_verification_completed"
    end
```

---

## 2. 端点与协议契约

所有受保护端点均要求请求头 `Authorization: Bearer <TOKEN>`（通过 `/api/v1/auth/login` 获取的 JWT）。

### 2.1 全双工流式通道

| 传输方式 | 路径 | Content-Type（请求 / 响应） | 附加响应头 / Trailer |
| --- | --- | --- | --- |
| NDJSON Full-Duplex | `POST /api/v1/stream` | `application/x-ndjson`（兼容 `application/ndjson`、`application/json`） / `application/x-ndjson` | `x-shadowlens-protocol: mcp-ndjson-v1`, `cache-control: no-store` |
| gRPC-JSON HTTP/2 | `POST /shadowlens.v1.StreamService/LiveStream` | `application/grpc+json`（或 `application/grpc` 前缀） / `application/grpc+json` | `cache-control: no-store`; Trailer `grpc-status: 0`（鉴权失败返回 HTTP `401` + `grpc-status: 16`） |

**gRPC-JSON 帧格式**（与 Nornelle `WriteGRPCFrame` / `ReadGRPCFrame` 1:1 对齐）：
- 5 字节帧头：`1B 压缩标志 (必须为 0x00)` + `4B 大端序 uint32 载荷长度` + `UTF-8 JSON 载荷`。
- 非零压缩标志或超限长度在分配缓冲区前立即拒绝。

**连接建立握手**：服务端在读取请求体之前立即刷出首帧：
```json
{
  "kind": "event",
  "timestamp": "2026-12-31T08:00:00Z",
  "payload": {
    "event_type": "stream_ready",
    "protocol": "mcp-ndjson-v1",
    "capabilities": ["heartbeat", "reverse_slice", "diff_cone", "events"]
  }
}
```

**通用信封 `StreamMessage`**：
```json
{
  "id": "req-1",
  "kind": "heartbeat | reverse_slice_request | reverse_slice_response | diff_cone_request | diff_cone_response | event | error",
  "project_id": "<PROJECT_ID>",
  "timestamp": "2026-12-31T08:00:01Z",
  "payload": {},
  "error": ""
}
```

- 单帧错误（如未知 `kind`、权限不足、参数错误）会回发带相同 `id` 的 `kind: "error"` 帧，不中断长连接。
- 半关闭（`more_body=false`）时服务端会等待在途 RPC 完成并刷完待发帧后正常 EOF。
- 服务端推送事件类型：`stream_ready`、`finding_feedback`、`finding_discovered`、`task_status_changed`、`patch_verification_completed`。

---

### 2.2 白盒 REST 端点

#### `POST /api/v1/projects/{project_id}/reverse-slice`
权限：`ProjectPermission.VIEW`

请求体 `ReverseSliceRequestModel`：
```json
{
  "request_id": "dast-403-1",
  "project_id": "<PROJECT_ID>",
  "method": "POST",
  "path": "/api/orders/12345/export?format=csv",
  "status_code": 403,
  "block_reason": "waf_blocked",
  "waf_matched": true,
  "param_names": ["order_id", "format"],
  "headers": {},
  "max_depth": 6,
  "branch": null
}
```

响应体 `ReverseSliceResult`：
```json
{
  "request_id": "dast-403-1",
  "project_id": "<PROJECT_ID>",
  "source": "shadowlens_rest",
  "route": "POST /api/orders/{id}/export",
  "handler": "export_order",
  "guards": ["require_auth", "require_owner"],
  "sinks": ["sql_exec"],
  "nodes": [
    {
      "file_path": "app/api/orders.py",
      "line_start": 42,
      "line_end": 78,
      "symbol": "export_order",
      "role": "handler",
      "snippet": "..."
    }
  ],
  "summary": "...",
  "snippet": "...",
  "confidence": 0.92
}
```
注：经由流式通道调用时 `source` 为 `"shadowlens_stream"`；经由 MCP 调用时为 `"shadowlens_mcp"`。`nodes` 上限 64 个，`snippet` 上限 1600 字符，所有路径均为仓库相对 POSIX 路径并经过 `redact_secrets()` 脱敏。

#### `POST /api/v1/projects/{project_id}/diff-cone`
权限：`ProjectPermission.VIEW`

请求体 `DiffConeRequestModel`（`unified_diff` 硬上限 `16 MiB`）：
```json
{
  "project_id": "<PROJECT_ID>",
  "unified_diff": "diff --git a/app/orders.py b/app/orders.py\n...",
  "branch": null,
  "max_reverse_hops": 8,
  "max_forward_hops": 8,
  "max_nodes": 2048
}
```

响应体 `DiffConeResult`：
```json
{
  "changed_files": ["app/orders.py"],
  "hunks": [
    {
      "old_path": "app/orders.py",
      "new_path": "app/orders.py",
      "path": "app/orders.py",
      "deleted": false,
      "added": false,
      "hunks": [
        {
          "old_start": 10,
          "old_count": 4,
          "new_start": 10,
          "new_count": 6,
          "added_lines": [12, 13],
          "removed_lines": [],
          "anchor_lines": [12, 13]
        }
      ]
    }
  ],
  "impacted_files": ["app/orders.py", "app/routes.py"],
  "direct_symbols": ["sym:orders.py:export_order"],
  "impacted_symbols": [
    {
      "id": "sym:orders.py:export_order",
      "name": "export_order",
      "file_path": "app/orders.py",
      "start_line": 10,
      "end_line": 48,
      "kind": "function",
      "relation": "direct",
      "hops": 0
    }
  ],
  "impacted_routes": [
    {
      "method": "POST",
      "path": "/api/orders/{id}/export",
      "symbol_id": "sym:orders.py:export_order",
      "guards": ["require_auth"],
      "hops": 1
    }
  ],
  "impacted_sinks": [
    {
      "symbol_id": "sym:db.py:run_query",
      "sink_kind": "sql_exec",
      "file_path": "app/db.py",
      "line": 88,
      "severity": "high",
      "hops": 2
    }
  ],
  "truncated": false,
  "max_reverse_hops": 8,
  "max_forward_hops": 8
}
```
`impacted_symbols[].relation` 取值为 `"direct" | "upstream_caller" | "downstream_callee" | "both"`。

#### `GET /api/v1/projects/{project_id}/call-graph`
权限：`ProjectPermission.VIEW`
查询参数：`branch`（可选）、`max_symbols`（默认 `4000`，范围 `1..20000`）、`max_edges`（默认 `12000`，范围 `1..60000`）。

响应体 `DiffCallGraph`：
```json
{
  "symbols": [{ "id": "...", "name": "...", "file_path": "...", "start_line": 1, "end_line": 10, "kind": "function" }],
  "edges": [{ "caller": "...", "callee": "...", "kind": "call" }],
  "routes": [{ "method": "GET", "path": "/api/health", "symbol_id": "...", "guards": [] }],
  "sinks": [{ "symbol_id": "...", "sink_kind": "sql_exec", "file_path": "...", "line": 42, "severity": "high" }]
}
```

---

### 2.3 任务启动与 VerifyPack 发现回写

- **幂等启动** `POST /api/v1/agent-tasks/{task_id}/start`：当任务已处于 `initializing` 或 `running`（或内存中任务协程仍在执行）时直接返回 HTTP `200` `{"message": "任务已在运行中", "task_id": "<TASK_ID>"}`，不再返回 `400`。
- **发现评审 / VerifyPack 回写** `PATCH /api/v1/agent-tasks/{task_id}/findings/{finding_id}`（权限：`ProjectPermission.TRIAGE`）：

完整请求体（新增字段全部可选，100% 兼容既有调用）：
```json
{
  "status": "confirmed",
  "note": "Live exploit verified by Nornelle VerifyPack",
  "triage_reason": "live_poc_reproduced",
  "triage_note": "Confirmed on staging",
  "remember_fp": false,
  "memory_days": null,
  "apply_to_project_baseline": false,
  "suppression_reason": null,
  "suppression_expires_at": null,
  "external_source": "nornelle",
  "verification_tier": "tier_a_live_verified",
  "poc_code": "curl -sS https://staging.example.invalid/...",
  "poc_output": "HTTP/1.1 200 OK ...",
  "verifypack_id": "vp-2026-0001",
  "verifypack_summary": "SQLi reproduced against /api/orders/{id}/export",
  "trigger_patch_verify": true
}
```
关键行为：
- 当 `status` 为 `confirmed` / `verified` 且 `verification_tier == "tier_a_live_verified"`（或 `external_source == "nornelle"` 且未显式指定 `verification_tier`）时，自动晋升 `finding.verification_tier = "tier_a_live_verified"`、`finding.verification_status = "live_confirmed"`。
- `poc_code` / `poc_output`（上限 `32000` 字符）与 `verifypack_summary`（上限 `2000` 字符）在落库前经 `redact_secrets()` 脱敏；写入 `finding_metadata.external_verification`。
- 提交成功后更新遥测计数 `verifypack_writebacks` 并异步广播 `finding_feedback` 事件。
- 若 `trigger_patch_verify: true` 且发现存在非空 `fix_code`，则通过 `BackgroundTasks` 触发异步补丁验证，完成后推送 `patch_verification_completed` 事件。

---

### 2.4 MCP Streamable HTTP（`POST /api/v1/mcp`）

协议：JSON-RPC 2.0，鉴权头 `Authorization: Bearer <TOKEN>`。

在既有 15 个 MCP 工具基础上新增 3 个白盒工具（共 18 个）：
- `shadowlens_reverse_slice`（`ProjectPermission.VIEW`，`source="shadowlens_mcp"`）
- `shadowlens_diff_cone`（`ProjectPermission.VIEW`）
- `shadowlens_get_call_graph`（`ProjectPermission.VIEW`）

此外，既有写工具 `submit_finding_review`（`ProjectPermission.TRIAGE`）现已向后兼容支持以下可选字段：
- `external_source`、`verifypack_id`、`poc_output`、`verification_tier`（同步记录 `external_verification`、计数 `verifypack_writebacks` 并广播 `finding_feedback` 事件）。

所有白盒与发现 MCP 响应均附加 `UNTRUSTED_DATA_NOTICE`。

---

### 2.5 桥接状态、自检与缓存管理

| 方法与路径 | 权限 | 响应 Schema |
| --- | --- | --- |
| `GET /api/v1/integrations/nornelle/status` | 已登录用户 | `{ protocol_version, endpoints: { stream_ndjson, stream_grpc, mcp_http, reverse_slice, diff_cone, call_graph }, capabilities: string[], stream: { active_connections, sessions: [{ session_id, user_id, transport, connected_at, frames_in, frames_out, heartbeats_in, heartbeats_out }], frames_in, frames_out, heartbeats_in, heartbeats_out, reverse_slice_count, reverse_slice_avg_ms, reverse_slice_cache_hits, diff_cone_count, verifypack_writebacks, recent_events: [{ event_type, project_id, timestamp, summary }] }, cache: { entries, max_entries, ttl_seconds, hits, misses, hit_rate, evictions } }` |
| `POST /api/v1/integrations/nornelle/self-check` | 已登录用户 | `{ ok: boolean, checked_at: string, checks: [{ name: string, status: string, detail: string }] }` |
| `POST /api/v1/integrations/nornelle/cache/clear` | 传 `project_id` 需 `ProjectPermission.SCAN`；省略 `project_id`（全局清空）需系统管理员 (`is_system_admin`) | `{ cleared: number, cache: { entries, max_entries, ttl_seconds, hits, misses, hit_rate, evictions } }` |

---

## 3. Nornelle v7.2 / v7.3 渐进采纳清单

无需破坏既有兼容性，Nornelle 可在后续 PR 中按需启用以下可选字段：

1. **流式 `diff_cone_request`**：复用现有长连接直接发送 `kind: "diff_cone_request"`，减少 REST 建连开销并共享服务端 LRU+TTL 缓存。
2. **VerifyPack 自动晋升与证据归档**：在 `PATCH /api/v1/agent-tasks/{tid}/findings/{fid}` 中附加：
   - `external_source: "nornelle"`
   - `poc_code` / `poc_output`
   - `verifypack_id` / `verifypack_summary`
   - `verification_tier: "tier_a_live_verified"`
3. **自动补丁复验闭环**：对已存在 `fix_code` 的已确认漏洞传入 `trigger_patch_verify: true`，通过现有流式通道订阅 `patch_verification_completed` 事件。
4. **MCP 评审回写对齐**：在 `submit_finding_review` 工具调用中传入可选字段 `external_source`、`verifypack_id`、`poc_output`、`verification_tier`。

---

## 4. 安全与 RBAC 边界

- **JWT 与吊销校验**：`app.api.deps.get_current_user` 强制校验 JWT `tv`（`token_version`，`0..2^31-1`）与数据库 `User.token_version` 一致。流式端点在返回 `200 OK` 前完成鉴权，失败返回 HTTP `401`（gRPC 传输附带 `grpc-status: 16`）。
- **细粒度 RBAC**：
  - `ProjectPermission.VIEW`：反向切片、Diff-Cone、调用图、流式事件订阅隔离。
  - `ProjectPermission.TRIAGE`：发现状态回写（REST `PATCH` 与 MCP `submit_finding_review`）。
  - `ProjectPermission.SCAN`：按项目清空缓存（`POST /integrations/nornelle/cache/clear` 带 `project_id`）。
  - `is_system_admin`：全局清空缓存（省略 `project_id`）。
- **跨租户流事件隔离**：`publish_project_event` 对每个在线会话独立校验 `ProjectPermission.VIEW`，私有项目事件绝不跨用户广播。
- **帧与输入上限**：流式消息默认上限 `1 MiB`、硬上限 `4 MiB`；gRPC 压缩标志非 `0` 或超限声明长度在分配内存前拒绝；`unified_diff` 硬上限 `16 MiB`。
- **零宿主机路径泄露与密钥脱敏**：白盒输出仅包含仓库相对 POSIX 路径，不暴露宿主机绝对路径；PoC、摘要、节点片段与遥测 `recent_events` 均经 `redact_secrets()` 脱敏，MCP 白盒载荷统一附加 `UNTRUSTED_DATA_NOTICE`。

---

## 5. 快速验证示例

### 5.1 `curl` 示例

```bash
export SHADOWLENS_URL="http://127.0.0.1:8000"
export TOKEN="<YOUR_SHADOWLENS_TOKEN>"
export PROJECT_ID="<PROJECT_ID>"
export TASK_ID="<TASK_ID>"
export FINDING_ID="<FINDING_ID>"

# 1. 查询桥接状态
curl -sS -H "Authorization: Bearer ${TOKEN}" \
  "${SHADOWLENS_URL}/api/v1/integrations/nornelle/status" | jq .

# 2. 执行子系统自检
curl -sS -X POST -H "Authorization: Bearer ${TOKEN}" \
  "${SHADOWLENS_URL}/api/v1/integrations/nornelle/self-check" | jq .

# 3. 反向切片查询
curl -sS -X POST \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "request_id": "req-1",
    "project_id": "'"${PROJECT_ID}"'",
    "method": "POST",
    "path": "/api/orders/12345/export",
    "status_code": 403,
    "waf_matched": true,
    "param_names": ["order_id"],
    "max_depth": 6
  }' \
  "${SHADOWLENS_URL}/api/v1/projects/${PROJECT_ID}/reverse-slice" | jq .

# 4. Diff-Cone 影响面分析
curl -sS -X POST \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "project_id": "'"${PROJECT_ID}"'",
    "unified_diff": "diff --git a/app/orders.py b/app/orders.py\n--- a/app/orders.py\n+++ b/app/orders.py\n@@ -10,1 +10,2 @@\n+execute_sql(user_input)\n",
    "max_reverse_hops": 8,
    "max_forward_hops": 8
  }' \
  "${SHADOWLENS_URL}/api/v1/projects/${PROJECT_ID}/diff-cone" | jq .

# 5. VerifyPack 回写并触发可选异步补丁验证
curl -sS -X PATCH \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{
    "status": "confirmed",
    "external_source": "nornelle",
    "verification_tier": "tier_a_live_verified",
    "verifypack_id": "vp-2026-0001",
    "verifypack_summary": "Live exploit reproduced",
    "poc_code": "<REDACTED_POC>",
    "poc_output": "HTTP/1.1 200 OK",
    "trigger_patch_verify": true
  }' \
  "${SHADOWLENS_URL}/api/v1/agent-tasks/${TASK_ID}/findings/${FINDING_ID}" | jq .

# 6. 清空指定项目白盒缓存（省略 project_id 时需系统管理员权限）
curl -sS -X POST \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"project_id": "'"${PROJECT_ID}"'"}' \
  "${SHADOWLENS_URL}/api/v1/integrations/nornelle/cache/clear" | jq .
```

### 5.2 Go `StreamClient` 示例（匹配 Nornelle `internal/shadowlens`）

```go
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"time"

	"github.com/XavierJu007/Nornelle/internal/shadowlens"
)

func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	client, err := shadowlens.NewStreamClient(shadowlens.StreamConfig{
		BaseURL:       "http://127.0.0.1:8000",
		StreamPath:    shadowlens.DefaultStreamPathNDJSON, // 或 DefaultStreamPathGRPC
		Transport:     shadowlens.StreamTransportNDJSON,   // 或 StreamTransportGRPC
		AuthMode:      shadowlens.AuthModeBearer,
		Secret:        "<YOUR_SHADOWLENS_TOKEN>",
		AllowLoopback: true,
		MaxFrameBytes: shadowlens.DefaultMaxFrameBytes,
	})
	if err != nil {
		log.Fatal(err)
	}

	sess, err := client.Connect(ctx)
	if err != nil {
		log.Fatal(err)
	}
	defer sess.Close()

	// 1. 反向切片 RPC
	slice, err := sess.RequestReverseSlice(ctx, shadowlens.ReverseSliceRequest{
		RequestID:  "req-1",
		ProjectID:  "<PROJECT_ID>",
		Method:     "POST",
		Path:       "/api/orders/12345/export",
		StatusCode: 403,
		WAFMatched: true,
		ParamNames: []string{"order_id"},
		MaxDepth:   6,
	})
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("route=%s handler=%s guards=%v sinks=%v\n",
		slice.Route, slice.Handler, slice.Guards, slice.Sinks)

	// 2. 通过 Send/Recv 发送 diff_cone_request
	payload, err := json.Marshal(map[string]any{
		"project_id":       "<PROJECT_ID>",
		"unified_diff":     "diff --git a/app/orders.py b/app/orders.py\n...",
		"max_reverse_hops": 8,
		"max_forward_hops": 8,
	})
	if err != nil {
		log.Fatal(err)
	}
	if err := sess.Send(ctx, shadowlens.StreamMessage{
		ID:        "diff-1",
		Kind:      shadowlens.StreamKindDiffConeRequest,
		ProjectID: "<PROJECT_ID>",
		Payload:   payload,
	}); err != nil {
		log.Fatal(err)
	}
	msg, err := sess.Recv(ctx)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("recv kind=%s id=%s payload=%s\n", msg.Kind, msg.ID, string(msg.Payload))

	// 3. 优雅半关闭
	if err := sess.CloseSend(); err != nil {
		log.Fatal(err)
	}
}
```
