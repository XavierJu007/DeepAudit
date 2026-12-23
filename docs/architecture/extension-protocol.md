# ShadowLens Extension & Architectural Isolation Protocol (v1)

ShadowLens provides two clean, opt-in extension interfaces for customizing security audit capabilities without modifying core ShadowLens source code:

1. **Data Plane Isolation (`SHADOWLENS_PACK_DIR`)**: Mount external prompt templates and Semgrep / ast-grep rule YAML packs into the built-in ShadowLens audit engine at runtime, protected by four strict anti-leak invariants.
2. **Control Plane Isolation (`ShadowLens Engine Protocol v1`)**: Delegate audit execution at arm's length to an independent HTTP + Server-Sent Events (SSE) sidecar or remote service via `AuditEngineProvider`, while ShadowLens continues to own authentication, RBAC, workspace materialization, local HardGate verification, persistence, reporting, and the web UI.

When neither `SHADOWLENS_PACK_DIR` nor `SHADOWLENS_REMOTE_ENGINE_URL` is configured, ShadowLens runs its built-in audit engine with zero behavior change.

---

## Architecture Overview

```mermaid
flowchart LR
    UI["ShadowLens Web UI & API"] --> Worker["v2 Audit Worker (persistence.py)"]
    Worker --> Factory["get_audit_engine_provider()"]

    Factory -- "default (URL unset)" --> Builtin["BuiltinAuditEngineProvider"]
    Builtin --> Orchestrator["AuditOrchestrator & BaselineSastRunner"]
    Pack[("External Pack Dir<br/>SHADOWLENS_PACK_DIR<br/>(read-only mount)")] -. "Data Plane<br/>in-memory prompts &<br/>ephemeral sandbox rules" .-> Orchestrator

    Factory -- "SHADOWLENS_REMOTE_ENGINE_URL set" --> Remote["RemoteAuditEngineProvider"]
    Remote -- "HTTP/JSON + SSE<br/>Bearer Auth (Protocol v1)" --> Sidecar["External Sidecar / Remote Engine<br/>(Separate Process / Container)"]
    Sidecar -. "read-only workspace mount<br/>/tmp/deepaudit:ro" .-> Workspace[("Prepared Workspace")]
    Remote --> HardGate["Local HardGateValidator<br/>(SHADOWLENS_REMOTE_VERIFY_HARDGATE)"]
    HardGate --> DB[("PostgreSQL & TaskEventBus")]
    Orchestrator --> DB
```

---

## Layer 1: Data Plane Isolation (External Prompt & SAST Rule Packs)

The Data Plane loader (`backend/app/services/audit_engine/extensions/pack_loader.py`) lets operators supply organization-specific prompt guidance and deterministic SAST rules from an external read-only directory without committing them to the ShadowLens repository.

### Environment Variables

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `SHADOWLENS_PACK_DIR` | `str` | `""` | Absolute path to the external pack root containing `pack.yaml`. Empty/unset disables pack loading cleanly. |
| `SHADOWLENS_PACK_FAIL_CLOSED` | `bool` | `false` | When `true`, an invalid manifest, missing referenced file, malformed YAML, or path-traversal error aborts task initialization instead of falling back to built-in defaults. |

### Directory Layout & `pack.yaml` Schema

```text
<SHADOWLENS_PACK_DIR>/
├── pack.yaml
├── prompts/
│   ├── architect.md
│   └── critic.md
└── rules/
    ├── semgrep/
    │   └── custom-sinks.yml
    └── ast_grep/
        └── custom-patterns.yml
```

Example `pack.yaml` (see `examples/extension-pack-sample/` for a complete public example):

```yaml
pack_id: org-security-pack
version: "1.0.0"
enabled: true

prompts:
  architect:
    file: prompts/architect.md
    mode: append      # "append" | "replace"
  critic:
    file: prompts/critic.md
    mode: replace

rules:
  semgrep_dirs:
    - rules/semgrep
  ast_grep_dirs:
    - rules/ast_grep
  mask_rule_ids: true # default: true
```

#### Supported Prompt Role Keys

- `architect`
- `hunter.sast_cluster`
- `hunter.entrypoint_module`
- `hunter.sink_family`
- `hunter.variant_expansion`
- `critic`
- `verifier`

#### Prompt Resolution Modes

- `append`: Concatenates the external Markdown content after ShadowLens's built-in system prompt separated by a blank line (`<builtin>\n\n<external>`).
- `replace`: Replaces the role's built-in system prompt with the external Markdown content.

### Four Anti-Leak Invariants

External packs are treated as sensitive operator assets. ShadowLens enforces four invariants across runtime execution, checkpoints, events, logs, and sandboxes:

1. **Strict Path Confinement**: Every `prompts.<role>.file`, `rules.semgrep_dirs[]`, and `rules.ast_grep_dirs[]` entry must resolve inside `SHADOWLENS_PACK_DIR`. Absolute paths, `..` traversal segments, and symlinks escaping the pack root are rejected.
2. **Zero Persistence of External Prompts**: External system prompt text lives strictly in memory (`PromptOverride.content` and `ResolvedPrompt.content` are excluded from `repr`). Whenever `is_external=True`, `redact_checkpoint_history` replaces `history[0]["content"]` and any stored `system_prompt` field with `[EXTERNAL_PROMPT_REDACTED]` before writing checkpoints or syncing state to PostgreSQL. On task resume, the live system prompt is re-injected from memory so checkpoint resume remains seamless without ever storing external prompt text in the database, events, logs, or warnings.
3. **Ephemeral Sandbox Rule Staging with Guaranteed Cleanup**: External Semgrep and ast-grep YAML files are staged into the task sandbox under `/work/.ext-rules/<sha256>.yml` (using content hashes, never host filenames) and unconditionally deleted inside a `finally` block—even if a scan times out or raises an exception.
4. **Opaque Rule Identifiers & Sanitized Status Metadata**: When `rules.mask_rule_ids: true` (the default), external rule IDs in normalized `SastSignal` records are rewritten to opaque `ext:<engine>:<sha256[:12]>` identifiers, stripping host paths and raw YAML definitions. `ExternalPack.status_summary()` exposes only `{pack_loaded, pack_id, prompt_override_count, external_rule_count}`, and `ExternalPackError` never includes host paths or raw pack contents.

---

## Layer 2: Control Plane Isolation (ShadowLens Engine Protocol v1)

The Control Plane layer (`backend/app/services/audit_engine/extensions/`) decouples ShadowLens's platform worker (`persistence.py`) from the audit execution engine via `AuditEngineProvider`:

- `BuiltinAuditEngineProvider` (default): Delegates directly to `run_standalone_audit`.
- `RemoteAuditEngineProvider`: Selected automatically by `get_audit_engine_provider()` whenever `SHADOWLENS_REMOTE_ENGINE_URL` is set. Communicates with an external service exclusively over **ShadowLens Engine Protocol v1** (HTTP/JSON + SSE).

### Environment Variables

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `SHADOWLENS_REMOTE_ENGINE_URL` | `str` | `""` | Base `http://` or `https://` URL of the remote/sidecar engine (no query string or fragment). Empty/unset uses the built-in engine. |
| `SHADOWLENS_REMOTE_ENGINE_TOKEN` | `str` | `""` | Shared Bearer token sent via `Authorization: Bearer <token>` on every Protocol v1 request. |
| `SHADOWLENS_REMOTE_ENGINE_TIMEOUT_SECONDS` | `float` | `3600.0` | Default maximum wall-clock duration for a remote audit run when the task itself has no shorter timeout. |
| `SHADOWLENS_REMOTE_VERIFY_HARDGATE` | `bool` | `true` | When `true`, ShadowLens independently re-verifies every returned finding against local `config.project_root` via `HardGateValidator`. |

### Security & SSRF Boundaries

- **Operator-Only Endpoint Configuration**: `SHADOWLENS_REMOTE_ENGINE_URL` is read strictly from server environment variables. End-user API requests, project settings, and `RemoteAuditSubmitRequest` (`extra="forbid"`) can never specify or override the engine URL.
- **Scheme & Redirect Hardening**: Only `http://` and `https://` URLs with an explicit host and without query strings or fragments are accepted. `RemoteEngineClient` disables HTTP redirects (`follow_redirects=False`) so a misconfigured or compromised remote endpoint cannot bounce requests or Bearer tokens to internal metadata endpoints.
- **Canonical Path Construction**: Even though `POST /v1/audits` may return informational `events_url` / `result_url` hints, ShadowLens validates `run_id` (rejecting `/`, `\`, `..`, and control characters) and always constructs `/v1/audits/{run_id}/...` against the operator-configured base URL.
- **Credential Isolation**: ShadowLens does not transmit user LLM API keys or database secrets over Protocol v1. The external engine manages its own model/tool credentials inside its own process boundary.
- **Independent Local Verification**: With `SHADOWLENS_REMOTE_VERIFY_HARDGATE=true` (default), ShadowLens runs `HardGateValidator(config.project_root)` on every finding returned by `GET /v1/audits/{run_id}/result`. Findings with hallucinated files, out-of-range lines, mismatched code snippets, or path escapes are marked `hard_gate_passed=false` with explicit `hard_gate_errors` and a warning attached to the audit result.

### Authentication

Every endpoint under `/v1/*` accepts Bearer authentication when `SHADOWLENS_REMOTE_ENGINE_TOKEN` is configured:

```http
Authorization: Bearer <SHADOWLENS_REMOTE_ENGINE_TOKEN>
```

- `401 Unauthorized` and `403 Forbidden` raise `RemoteEngineAuthError` immediately and are treated as non-recoverable (no automatic task retry).

---

### Protocol v1 Endpoints & Schemas

#### 1. `GET /v1/health`

Liveness and capability check.

**Response (`200 OK`, `application/json`)**:

```json
{
  "status": "ok",
  "protocol_version": "v1",
  "engine_name": "shadowlens-sidecar-stub",
  "engine_version": "0.1.0",
  "capabilities": ["sse", "cancel"]
}
```

#### 2. `POST /v1/audits`

Submits an audit run for a workspace already materialized by ShadowLens.

**Request (`application/json`)** (`RemoteAuditSubmitRequest`):

```json
{
  "protocol_version": "v1",
  "task_id": "2c5f0b9e-1d24-4a30-9f4b-8f1d2e3a4b5c",
  "run_id": "9f6b8e30-6a72-4d3d-8f8a-1b2c3d4e5f6a",
  "workspace_path": "/tmp/deepaudit/9f6b8e30-6a72-4d3d-8f8a-1b2c3d4e5f6a",
  "audit_profile": "deep",
  "engine_mode": "standard",
  "exclude_patterns": ["node_modules/**", "dist/**"],
  "target_files": null,
  "target_vulnerabilities": null,
  "use_sandbox": true,
  "enable_verifier": true,
  "verification_level": "sandbox",
  "max_concurrency": 6,
  "token_budget": 200000,
  "timeout_seconds": 1800.0,
  "tool_timeout_seconds": 60.0,
  "agent_timeout_seconds": 1800.0,
  "metadata": {
    "automatic_resume": false
  }
}
```

**Response (`200 OK`, `201 Created`, or `202 Accepted`, `application/json`)** (`RemoteAuditSubmitResponse`):

```json
{
  "run_id": "stub-run-a1b2c3d4e5f6",
  "status": "running",
  "events_url": "/v1/audits/stub-run-a1b2c3d4e5f6/events",
  "result_url": "/v1/audits/stub-run-a1b2c3d4e5f6/result"
}
```

#### 3. `GET /v1/audits/{run_id}/events`

Streams live audit progress over Server-Sent Events (`Content-Type: text/event-stream`).

**Frame Format**:

```text
: keepalive comment (ignored)

event: phase_start
data: {"event_type":"phase_start","phase":"hunting","agent_id":"remote-engine","agent_role":"orchestrator","message":"hunting","payload":{},"sequence":2,"timestamp":"2026-12-23T08:00:00Z"}

event: finding_new
data: {"event_type":"finding_new","phase":"hunting","agent_id":"remote-hunter-1","agent_role":"hunter","message":"SQL injection in query builder","payload":{"finding_id":"f-001","severity":"high"},"sequence":3,"timestamp":"2026-12-23T08:00:05Z"}

event: task_complete
data: {"event_type":"task_complete","phase":"reporting","agent_id":"remote-engine","agent_role":"orchestrator","message":"Completed","payload":{"status":"completed"},"sequence":4,"timestamp":"2026-12-23T08:00:10Z"}
```

**Event Mapping into ShadowLens `TaskEventBus` (`RuntimeEvent`)**:

| Remote `event_type` | ShadowLens Mapping |
| --- | --- |
| Standard `RuntimeEvent` types (`agent_start`, `agent_complete`, `agent_error`, `thinking`, `thinking_delta`, `reasoning_delta`, `tool_batch_start`, `tool_call`, `tool_result`, `artifact_submitted`, `note_recorded`, `slice_update`, `progress`, `warning`, `error`) | Forwarded 1:1 with `task_id` bound to ShadowLens's task ID. |
| `phase_start` | Mapped to `event_type="progress"` with `message=<phase>` (serialized to frontend `phase_start`). |
| `finding_new` | Mapped to `event_type="artifact_submitted"` with `payload.artifact_type="candidate_finding"`. |
| `heartbeat`, `keepalive`, `ping`, or `: comment` | Ignored (keeps connections alive without DB noise). |
| `task_complete`, `task_cancel`, `task_error`, `task_end`, `completed`, `done` | Ends SSE stream consumption so ShadowLens fetches `GET /v1/audits/{run_id}/result`, persists the terminal snapshot first, and then emits the canonical `task_complete` event. |
| Any unrecognized event type | Normalized to `event_type="progress"` with `payload.remote_event_type=<raw>` for forward compatibility. |

**Concurrent Cancellation**: While streaming `/events`, ShadowLens concurrently monitors its task `cancel_event` (and wall-clock timeout). If cancellation triggers, ShadowLens immediately sends `POST /v1/audits/{run_id}/cancel` and aborts the stream.

#### 4. `POST /v1/audits/{run_id}/cancel`

Requests cooperative cancellation of an in-flight audit run.

**Response (`200 OK`, `202 Accepted`, `204 No Content`, or `404`/`409` if already finished)**:

```json
{
  "run_id": "stub-run-a1b2c3d4e5f6",
  "status": "cancelled",
  "cancelled": true
}
```

#### 5. `GET /v1/audits/{run_id}/result`

Returns the final structured audit result (`RemoteAuditResultPayload`), strictly validated by ShadowLens into `AuditPipelineResult` with `task_id` forcibly bound to the originating ShadowLens task.

**Response (`200 OK`, `application/json`)**:

```json
{
  "run_id": "stub-run-a1b2c3d4e5f6",
  "task_id": "2c5f0b9e-1d24-4a30-9f4b-8f1d2e3a4b5c",
  "phase": "reporting",
  "status": "completed",
  "repo_stats": {
    "total_files": 42
  },
  "blackboard_notes": {},
  "slices": [
    {
      "slice_id": "slice-1",
      "slice_type": "entrypoint_module",
      "title": "API routes",
      "priority": "P0",
      "target_files": ["app/views.py"],
      "entry_points": ["app/views.py:12"],
      "signal_ids": [],
      "status": "completed",
      "assigned_agent_id": "hunter-1",
      "findings_count": 1,
      "duration_ms": 1200
    }
  ],
  "signals": [],
  "findings": [
    {
      "finding_id": "f-001",
      "slice_id": "slice-1",
      "author_agent_id": "hunter-1",
      "title": "Code injection via eval()",
      "vulnerability_type": "code_injection",
      "cwe_id": "CWE-95",
      "severity": "high",
      "original_severity": "high",
      "file_path": "app/views.py",
      "line_start": 18,
      "line_end": 18,
      "summary": "Unsanitized user input flows into eval().",
      "evidence_chain": [
        {
          "step": 1,
          "role": "sink",
          "file_path": "app/views.py",
          "line_start": 18,
          "line_end": 18,
          "code_snippet": "return eval(expr)",
          "explanation": "Direct eval() call on untrusted parameter."
        }
      ],
      "hard_gate_passed": true,
      "critic_verdict": "accepted",
      "critic_confidence": 0.9,
      "verification_tier": "tier_c_static",
      "verification_status": "unverified"
    }
  ],
  "agent_nodes": [],
  "coverage": {
    "slices_total": 1,
    "slices_completed": 1,
    "slices_skipped_budget": 0,
    "signals_total": 0,
    "signals_triaged": 0,
    "findings_confirmed": 1,
    "findings_rejected_fp": 0
  },
  "usage": {
    "prompt_tokens": 1200,
    "cached_tokens": 0,
    "completion_tokens": 350,
    "reasoning_tokens": 0,
    "total_tokens": 1550,
    "cost_usd": 0.012
  },
  "security_score": 82.0,
  "warnings": [],
  "error": null
}
```

If `coverage` is omitted by a minimal engine, ShadowLens derives `AuditCoverage` automatically from `slices`, `signals`, and `findings`.

---

## Deployment Example (Docker Compose Override)

ShadowLens supports layering an untracked `docker-compose.private.yml` (listed in `.gitignore`) on top of the root `docker-compose.yml`. A complete working reference using the public FastAPI stub is included in `examples/sidecar-engine-stub/docker-compose.sidecar.example.yml`:

```bash
export SHADOWLENS_REMOTE_ENGINE_TOKEN="$(openssl rand -hex 32)"
docker compose \
  -f docker-compose.yml \
  -f examples/sidecar-engine-stub/docker-compose.sidecar.example.yml \
  up -d --build
```

Key deployment practices:

- **Internal Network Only**: Attach the sidecar to `deepaudit-network` without publishing host ports (`ports:` omitted).
- **Read-Only Workspace Sharing**: Share `/tmp/deepaudit` via a named volume mounted read-write on `backend` and **read-only** (`:ro`) on `sidecar-engine`.
- **Keep Private Overrides Out of Git**: Place private pack mounts, sidecar image references, and tokens in `.shadowlens-local/`, `docker-compose.private.yml`, or `*.private.env` (all gitignored).

---

## AGPL-3.0 Arm's-Length Architectural Isolation Guidance

> **Disclaimer**: This section explains the engineering boundary design of ShadowLens for informational purposes only and **does not constitute formal legal advice**. Organizations deploying custom packs or external engines alongside AGPL-3.0 software should consult qualified open-source legal counsel regarding their specific compliance obligations.

ShadowLens is a derivative work of `lintsinghua/DeepAudit` licensed under **GNU AGPL-3.0**:

- **Core Platform Obligations**: Any modifications made to ShadowLens itself (backend, frontend, built-in audit engine, or this extension adapter layer) remain licensed under GNU AGPL-3.0, and network users must be offered access to the complete Corresponding Source of the running ShadowLens version in accordance with AGPL-3.0 Section 13.
- **Data Plane Boundary**: External prompt Markdown files and SAST rule YAML files mounted via `SHADOWLENS_PACK_DIR` are treated as operator-supplied configuration/data inputs rather than source modifications to ShadowLens, and are never persisted into ShadowLens's repository or checkpoints.
- **Control Plane Arm's-Length Boundary**: An external audit engine implementing ShadowLens Engine Protocol v1 runs in a separate OS process / container, shares no memory space, links against zero ShadowLens/DeepAudit Python modules, and communicates exclusively over a documented, general-purpose HTTP + JSON/SSE wire protocol. The reference implementation in `examples/sidecar-engine-stub/` demonstrates that a compliant Protocol v1 server requires zero dependency on ShadowLens code.
