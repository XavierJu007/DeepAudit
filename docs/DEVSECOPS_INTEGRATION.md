# ShadowLens DevSecOps Integration Guide (v32)

Operator reference for **ShadowLens CLI v2**, **GitHub Actions**, **GitLab CI**, **VS Code / LSP Diagnostics with Quickfix CodeActions**, and the **Nornelle v7 bidirectional bridge**.

## 1. Environment & Exit Codes

Entrypoint: [`scripts/shadowlens_cli.py`](../scripts/shadowlens_cli.py) (implementation: [`backend/app/cli/shadowlens_cli.py`](../backend/app/cli/shadowlens_cli.py)).

- `SHADOWLENS_URL` (or `SHADOWLENS_API_URL`): API base URL (e.g. `https://shadowlens.example.com`).
- `SHADOWLENS_TOKEN` (or `SHADOWLENS_API_TOKEN`): Bearer token injected via secret manager. Never hardcode or echo tokens.
- Exit codes: **`0`** pass/success, **`1`** CLI/runtime/API error, **`2`** severity or regression gate failure.

All CLI outputs and exported artifacts redact credentials via `app.utils.redaction.redact_secrets` and write files atomically while refusing symlinks.

## 2. CLI v2 Subcommands

| Subcommand | Purpose | Example |
| :--- | :--- | :--- |
| `scan` | Scan a local file (`--file`, optional `--local`) or start & poll an Agent v2 audit (`--project-id` / `--task-id`) | `python3 scripts/shadowlens_cli.py scan --project-id "$PROJECT_ID" --sarif-out shadowlens.sarif --json` |
| `diff` | Compare head vs baseline findings via `GET /api/v1/agent-tasks/{id}/diff` (or `audit` tasks) with `--fail-on` | `python3 scripts/shadowlens_cli.py diff --task-id HEAD --baseline-task-id BASE --fail-on critical,high` |
| `compare` | Full regression snapshot compare via `GET /api/v1/agent-tasks/{id}/compare/{baseline}` (gates on `new` + `reopened`) | `python3 scripts/shadowlens_cli.py compare --task-id HEAD --baseline-task-id BASE --fail-on critical,high --summary-md compare.md` |
| `benchmark` | Query offline run history (`runs`), trigger offline suite (`run`), or compare model/prompt configs (`compare`) | `python3 scripts/shadowlens_cli.py benchmark --action run --suite offline --json` |
| `doctor` | Inspect Engine Doctor health (`--local` or remote API) and clean orphaned sandboxes (`--cleanup-sandboxes`) | `python3 scripts/shadowlens_cli.py doctor --local --json` |
| `export-sarif` | Export redacted SARIF 2.1.0 from API (`--task-id`) or local JSON (`--findings-json`) | `python3 scripts/shadowlens_cli.py export-sarif --task-id "$TASK_ID" -o shadowlens.sarif` |
| `export-patch` | Export unified diff patches (`--verified-only` restricts to `patch_verified` diffs) | `python3 scripts/shadowlens_cli.py export-patch --task-id "$TASK_ID" --verified-only -o fixes.patch` |
| `export-ide-diagnostics` | Export LSP Diagnostics + Quickfix CodeActions (`--format lsp`) or VS Code Problem Matcher (`--format vscode_matcher`) | `python3 scripts/shadowlens_cli.py export-ide-diagnostics --task-id "$TASK_ID" --format lsp -o diagnostics.lsp.json` |
| `sarif` | Offline SARIF 2.1.0 gate (ignores `suppressions[].status == "accepted"`) | `python3 scripts/shadowlens_cli.py sarif shadowlens.sarif --fail-on critical,high` |
| `audit` / `instant` / `export` / `governance` / `patches` / `pr-audit` / `pr-review` / `mcp-serve` | Existing v11/v27 subcommands (100% preserved) | See [`DELIVERABLES_AND_CI_GUIDE.md`](DELIVERABLES_AND_CI_GUIDE.md) |

## 3. GitHub Actions

Opt-in workflow template: [`.github/workflows/shadowlens-audit.yml`](../.github/workflows/shadowlens-audit.yml).

- **Triggers**: `workflow_dispatch` (always available) and `pull_request` (guarded by `vars.SHADOWLENS_ENABLED == 'true'`).
- **Least-privilege permissions**: `contents: read` and `security-events: write` only.
- **Checkout safety**: `actions/checkout@v4` with `persist-credentials: false`.
- **Required repo settings**:
  - Variables: `SHADOWLENS_ENABLED=true` (for PR runs), `SHADOWLENS_URL`, `SHADOWLENS_PROJECT_ID`
  - Secret: `SHADOWLENS_TOKEN`
- **Artifacts produced**:
  - SARIF 2.1.0 uploaded to GitHub Code Scanning via `github/codeql-action/upload-sarif@v3`
  - `shadowlens-diagnostics.lsp.json`, `shadowlens-vscode.json`, `shadowlens-verified.patch`, `shadowlens-compare.md`, and `shadowlens-sarif-summary.md` uploaded via `actions/upload-artifact@v4`.

For sticky PR comments and inline annotations, see the separate example workflow [`.github/workflows/shadowlens-pr-audit.example.yml`](../.github/workflows/shadowlens-pr-audit.example.yml).

## 4. GitLab CI

Add masked CI/CD variables `SHADOWLENS_URL`, `SHADOWLENS_PROJECT_ID`, and `SHADOWLENS_TOKEN` (protected/masked, never printed in job logs):

```yaml
shadowlens_audit:
  image: python:3.12-slim
  stage: test
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event" && $SHADOWLENS_ENABLED == "true"
    - if: $CI_PIPELINE_SOURCE == "web"
  script:
    - python3 -m pip install --no-cache-dir -e backend
    - |
      python3 scripts/shadowlens_cli.py scan \
        --project-id "$SHADOWLENS_PROJECT_ID" \
        --branch "${CI_COMMIT_REF_NAME}" \
        --diff-base "${CI_MERGE_REQUEST_TARGET_BRANCH_NAME:-main}" \
        --sarif-out shadowlens.sarif \
        --json > shadowlens-task.json
    - TASK_ID="$(python3 -c 'import json; print(json.load(open("shadowlens-task.json"))["id"])')"
    - python3 scripts/shadowlens_cli.py export-ide-diagnostics --task-id "$TASK_ID" --format lsp -o shadowlens-diagnostics.lsp.json
    - python3 scripts/shadowlens_cli.py export-patch --task-id "$TASK_ID" --verified-only -o shadowlens-verified.patch
    - |
      if [ -n "${SHADOWLENS_BASELINE_TASK_ID:-}" ]; then
        python3 scripts/shadowlens_cli.py compare \
          --task-id "$TASK_ID" \
          --baseline-task-id "$SHADOWLENS_BASELINE_TASK_ID" \
          --fail-on critical,high \
          --summary-md shadowlens-compare.md
      fi
    - python3 scripts/shadowlens_cli.py sarif shadowlens.sarif --fail-on critical,high --summary-md shadowlens-sarif-summary.md
  artifacts:
    when: always
    paths:
      - shadowlens.sarif
      - shadowlens-diagnostics.lsp.json
      - shadowlens-verified.patch
      - shadowlens-compare.md
      - shadowlens-sarif-summary.md
```

Note: exit code `2` fails the merge-request job cleanly on gate violations.

## 5. VS Code & LSP Diagnostics + Quickfix CodeActions

Exporter module: [`backend/app/services/ide_diagnostics_exporter.py`](../backend/app/services/ide_diagnostics_exporter.py).

### 5.1 LSP Diagnostics (`--format lsp`)

Outputs `schema: "shadowlens.lsp_diagnostics.v1"` containing:

- `diagnostics`: flat list with `uri` (`file:///...`), 0-indexed `range` (`start`/`end`), `severity` (`1`=Error, `2`=Warning, `3`=Info, `4`=Hint), `code` (`CWE-*` or `shadowlens/<rule>`), `source`, `message`, `relatedInformation`, and `data` (`severity_label`, `issue_domain`, optional `finding_id`, `proof_tier`, `cwe_id`, `patch_status`).
- `diagnostics_by_uri`: map keyed by `file:///` URI ready for `textDocument/publishDiagnostics`.
- `relatedInformation`: mapped from taint hops (`step_locations`, with fallback to `evidence_chain` / `dataflow_path` / `hops`), preserving 0-indexed positions, hop role, symbol, `access_path`, and `dispatch_kind`.
- `code_actions`: LSP `CodeAction` entries with `kind: "quickfix"`, `isPreferred: true`, `title`, `diagnostics`, and `edit.changes` parsed from **verified** unified patch diffs (`patch_status == "patch_verified"` only; failed or unverified diffs never generate auto-applicable quickfixes).

Suppressed and `rejected_fp` findings are omitted. Path traversal segments (`..`) and Windows drive prefixes are rejected before URI encoding.

### 5.2 VS Code Problem Matcher (`--format vscode_matcher`)

Outputs `schema: "shadowlens.vscode_matcher.v1"` with 1-indexed `entries`: `{file, line, col, severity, code, message, proof_tier}` (`severity` is `"error"`, `"warning"`, or `"info"`). Without `--json`, stdout prints lines matching the embedded `problem_matcher` regex directly:

```json
{
  "version": "2.0.0",
  "tasks": [
    {
      "label": "ShadowLens: Export IDE Diagnostics",
      "type": "shell",
      "command": "python3 scripts/shadowlens_cli.py export-ide-diagnostics --findings-json shadowlens-findings.json --format vscode_matcher",
      "problemMatcher": {
        "owner": "shadowlens",
        "fileLocation": ["relative", "${workspaceFolder}"],
        "pattern": {
          "regexp": "^(.+):(\\d+):(\\d+):\\s+(error|warning|info)\\s+\\[([^\\]]+)\\]\\s+(.*)$",
          "file": 1,
          "line": 2,
          "column": 3,
          "severity": 4,
          "code": 5,
          "message": 6
        }
      }
    }
  ]
}
```

## 6. Nornelle v7 Bidirectional Bridge

Full wire contract and Go `StreamClient` example: [`docs/nornelle-integration.md`](nornelle-integration.md).

- **Auth**: `Authorization: Bearer <TOKEN>` from `POST /api/v1/auth/login`.
- **Full-duplex real-time channels**:
  - NDJSON: `POST /api/v1/stream` (`application/x-ndjson`, header `x-shadowlens-protocol: mcp-ndjson-v1`).
  - gRPC-JSON HTTP/2: `POST /shadowlens.v1.StreamService/LiveStream` (`application/grpc+json`, 5-byte length-prefixed framing).
  - Supports `heartbeat`, `reverse_slice_request/response`, `diff_cone_request/response`, and pushed events (`stream_ready`, `finding_feedback`, `finding_discovered`, `task_status_changed`, `patch_verification_completed`).
- **On-demand whitebox REST & MCP**:
  - `POST /api/v1/projects/{project_id}/reverse-slice`
  - `POST /api/v1/projects/{project_id}/diff-cone`
  - `GET /api/v1/projects/{project_id}/call-graph`
  - `POST /api/v1/mcp` (JSON-RPC 2.0; bridgeable via `shadowlens_cli.py mcp-serve`)
- **Task start & VerifyPack writeback**:
  - Idempotent `POST /api/v1/agent-tasks/{task_id}/start`
  - `PATCH /api/v1/agent-tasks/{task_id}/findings/{finding_id}` persists `tier_a_live_verified`, PoC, and external verification evidence, broadcasting `finding_feedback` (and optionally triggering Red+Blue patch re-verification).

## 7. Security Checklist

- Keep CI permissions minimal (`contents: read`, `security-events: write`).
- Set `persist-credentials: false` on checkout steps.
- Inject `SHADOWLENS_TOKEN` through GitHub Secrets or masked GitLab CI variables; never pass tokens inline in committed YAML or shell output.
- Verify runtime readiness periodically with `python3 scripts/shadowlens_cli.py doctor --local --json`.
