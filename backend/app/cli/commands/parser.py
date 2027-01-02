"""Argparse CLI specification for all ShadowLens subcommands."""

from __future__ import annotations

from .constants import VALID_AUDIT_DOMAINS, VALID_EXPORT_FORMATS
from .http_io import _CliParser


def _build_parser() -> _CliParser:
    parser = _CliParser(
        prog="shadowlens",
        description=(
            "ShadowLens developer CLI (scan, audit, diff, compare, benchmark, sarif, "
            "pr-review, pr-audit, export, export-sarif, export-patch, export-ide-diagnostics, "
            "instant, governance, patches, doctor, mcp-serve)."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # audit
    p_audit = sub.add_parser("audit", help="Start and poll an Agent v2 audit task via API.")
    p_audit.add_argument("--project-id", help="Project ID to start a new audit task.")
    p_audit.add_argument("--task-id", help="Existing Agent task ID to poll.")
    p_audit.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_audit.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_audit.add_argument("--name", help="Optional task name.")
    p_audit.add_argument(
        "--profile",
        choices=("quick", "standard", "deep", "ensemble"),
        default="standard",
        help="Audit depth profile (default: standard).",
    )
    p_audit.add_argument(
        "--engine-mode",
        choices=("standard", "deep_joern", "deep_codeql"),
        default="standard",
        help="Audit engine mode (default: standard).",
    )
    p_audit.add_argument(
        "--audit-domain",
        choices=VALID_AUDIT_DOMAINS,
        default="security",
        help="Audit domain scope (default: security).",
    )
    p_audit.add_argument("--branch", help="Repository branch name.")
    p_audit.add_argument("--diff-base", help="Base git ref for diff-scoped audit.")
    p_audit.add_argument(
        "--no-wait",
        action="store_true",
        help="Return immediately after starting the audit without polling.",
    )
    p_audit.add_argument(
        "--poll-interval",
        type=float,
        default=2.0,
        help="Polling interval in seconds (default: 2.0).",
    )
    p_audit.add_argument(
        "--timeout",
        type=float,
        default=1800.0,
        help="Maximum polling timeout in seconds (default: 1800).",
    )
    p_audit.add_argument("--sarif-out", help="Write exported SARIF 2.1.0 report to path.")
    p_audit.add_argument("--json", action="store_true", help="Output JSON.")

    # diff
    p_diff = sub.add_parser("diff", help="Compare baseline vs head task findings via API.")
    p_diff.add_argument("--task-id", required=True, help="Head task ID.")
    p_diff.add_argument("--baseline-task-id", help="Baseline task ID (optional).")
    p_diff.add_argument(
        "--task-type",
        choices=("agent", "audit"),
        default="agent",
        help="Task type (default: agent).",
    )
    p_diff.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_diff.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_diff.add_argument(
        "--fail-on",
        help="Optional comma-separated severities that fail the regression gate on new findings.",
    )
    p_diff.add_argument(
        "--max-count",
        type=int,
        default=0,
        help="Maximum allowed matching new findings when --fail-on is set (default: 0).",
    )
    p_diff.add_argument("--summary-md", help="Write Markdown diff summary to path.")
    p_diff.add_argument("--json", action="store_true", help="Output JSON.")

    # sarif
    p_sarif = sub.add_parser("sarif", help="Run a local offline SARIF 2.1.0 severity gate.")
    p_sarif.add_argument("path", nargs="?", help="Path to local SARIF 2.1.0 file.")
    p_sarif.add_argument("--sarif", dest="sarif_flag", help="Path to local SARIF 2.1.0 file.")
    p_sarif.add_argument(
        "--fail-on",
        default="critical,high",
        help="Comma-separated severities that fail the gate (default: critical,high).",
    )
    p_sarif.add_argument(
        "--max-count",
        type=int,
        default=0,
        help="Maximum allowed matching findings before failing (default: 0).",
    )
    p_sarif.add_argument("--summary-md", help="Write Markdown gate summary to path.")
    p_sarif.add_argument("--json", action="store_true", help="Output JSON.")

    # doctor
    p_doctor = sub.add_parser("doctor", help="Inspect ShadowLens Engine Doctor runtime health.")
    p_doctor.add_argument(
        "--local",
        action="store_true",
        help="Collect runtime health locally via collect_runtime_health() without calling the API.",
    )
    p_doctor.add_argument(
        "--cleanup-sandboxes",
        action="store_true",
        help="Clean up orphaned managed sandbox containers, volumes, and temp dirs.",
    )
    p_doctor.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_doctor.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_doctor.add_argument("--json", action="store_true", help="Output JSON.")

    # pr-review
    p_pr = sub.add_parser(
        "pr-review",
        help="Preview (dry-run by default) or post PR/MR inline review comments via API.",
    )
    p_pr.add_argument("--task-id", required=True, help="Agent task ID.")
    p_pr.add_argument(
        "--provider",
        choices=("github", "gitlab"),
        required=True,
        help="Code host provider.",
    )
    p_pr.add_argument("--repo", required=True, help="Repository path (owner/repo or group/repo).")
    p_pr.add_argument("--pr", type=int, required=True, help="Pull/merge request number.")
    p_pr.add_argument("--commit-sha", help="Head commit SHA for inline reviews and status.")
    p_pr.add_argument("--api-base", help="Optional HTTPS API base URL override.")
    p_pr.add_argument("--baseline-task-id", help="Optional baseline task ID for new-only filter.")
    p_pr.add_argument(
        "--post",
        action="store_true",
        help="Publish comments to the PR/MR instead of returning a dry-run preview.",
    )
    p_pr.add_argument(
        "--all-active",
        action="store_true",
        help="Include all active findings instead of only new findings.",
    )
    p_pr.add_argument(
        "--post-status",
        action="store_true",
        help="Also post commit status check when --commit-sha is set.",
    )
    p_pr.add_argument(
        "--max-comments",
        type=int,
        default=20,
        help="Maximum inline comments to emit (default: 20).",
    )
    p_pr.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_pr.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_pr.add_argument("--json", action="store_true", help="Output JSON.")

    # pr-audit
    p_pr_audit = sub.add_parser(
        "pr-audit",
        help="Render redacted PR review Markdown, inline annotations, optional SARIF, and enforce severity gate.",
    )
    p_pr_audit.add_argument("--base-ref", help="Base git ref for changed-file diff.")
    p_pr_audit.add_argument("--head-ref", help="Head git ref for changed-file diff.")
    p_pr_audit.add_argument("--repo", default=".", help="Path to local git repository (default: .).")
    p_pr_audit.add_argument(
        "--findings-json",
        required=True,
        help="Path to findings JSON (list, dict with findings/new_findings/items, or SARIF 2.1.0).",
    )
    p_pr_audit.add_argument("--markdown-out", help="Write rendered PR Markdown comment to path.")
    p_pr_audit.add_argument(
        "--annotations-out", help="Write GitHub Checks inline annotation JSON array to path."
    )
    p_pr_audit.add_argument(
        "--max-annotations",
        type=int,
        default=50,
        help="Maximum inline annotations to emit (default: 50).",
    )
    p_pr_audit.add_argument(
        "--fail-on",
        default="high",
        help="Severity gate threshold (critical, high, medium, low, info, none, or comma-separated list; default: high).",
    )
    p_pr_audit.add_argument(
        "--max-count",
        type=int,
        default=0,
        help="Maximum allowed blocking findings before failing the gate (default: 0).",
    )
    p_pr_audit.add_argument("--sarif-out", help="Optionally write redacted SARIF 2.1.0 report to path.")
    p_pr_audit.add_argument("--json", action="store_true", help="Output JSON verdict summary.")

    # export
    p_export = sub.add_parser("export", help="Export an Agent audit task report via API.")
    p_export.add_argument("--task-id", required=True, help="Agent task ID.")
    p_export.add_argument(
        "--format",
        required=True,
        choices=VALID_EXPORT_FORMATS,
        help="Report export format.",
    )
    p_export.add_argument("--locale", default="zh-CN", help="Report locale (default: zh-CN).")
    p_export.add_argument("-o", "--output", help="Write exported report bytes to path.")
    p_export.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_export.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")

    # instant
    p_instant = sub.add_parser(
        "instant",
        help="Analyze a local source file via API or offline deterministic rules (--local).",
    )
    p_instant.add_argument("--file", required=True, help="Path to source file.")
    p_instant.add_argument("--language", help="Language override (auto-detected from extension).")
    p_instant.add_argument(
        "--domain",
        choices=VALID_AUDIT_DOMAINS,
        default="security",
        help="Audit domain scope (default: security).",
    )
    p_instant.add_argument(
        "--local",
        action="store_true",
        help="Run deterministic AST/semantic analysis locally without calling the API or LLM.",
    )
    p_instant.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_instant.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_instant.add_argument("--json", action="store_true", help="Output JSON.")

    # governance
    p_gov = sub.add_parser(
        "governance", help="Show global security/quality/performance governance posture."
    )
    p_gov.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_gov.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_gov.add_argument("--json", action="store_true", help="Output JSON.")

    # patches
    p_patches = sub.add_parser(
        "patches", help="Fetch unified diff patches and verification status for an Agent task."
    )
    p_patches.add_argument("--task-id", required=True, help="Agent task ID.")
    p_patches.add_argument("-o", "--output", help="Write patches (or JSON with --json) to path.")
    p_patches.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_patches.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_patches.add_argument("--json", action="store_true", help="Output JSON.")

    # scan
    p_scan = sub.add_parser(
        "scan",
        help="Scan a local file (--file) or start and poll an Agent v2 audit (--project-id/--task-id).",
    )
    p_scan.add_argument("--file", help="Path to local source file to scan.")
    p_scan.add_argument("--language", help="Language override for --file.")
    p_scan.add_argument(
        "--domain",
        choices=VALID_AUDIT_DOMAINS,
        default="security",
        help="Audit domain scope for --file (default: security).",
    )
    p_scan.add_argument(
        "--local",
        action="store_true",
        help="Run deterministic analysis locally without calling the API (with --file).",
    )
    p_scan.add_argument("--project-id", help="Project ID to start a new Agent v2 audit.")
    p_scan.add_argument("--task-id", help="Existing Agent task ID to poll.")
    p_scan.add_argument("--name", help="Optional task name.")
    p_scan.add_argument(
        "--profile",
        choices=("quick", "standard", "deep", "ensemble"),
        default="standard",
        help="Audit depth profile (default: standard).",
    )
    p_scan.add_argument(
        "--engine-mode",
        choices=("standard", "deep_joern", "deep_codeql"),
        default="standard",
        help="Audit engine mode (default: standard).",
    )
    p_scan.add_argument(
        "--audit-domain",
        choices=VALID_AUDIT_DOMAINS,
        default="security",
        help="Audit domain scope for project audits (default: security).",
    )
    p_scan.add_argument("--branch", help="Repository branch name.")
    p_scan.add_argument("--diff-base", help="Base git ref for diff-scoped audit.")
    p_scan.add_argument("--no-wait", action="store_true", help="Return immediately after starting audit.")
    p_scan.add_argument("--poll-interval", type=float, default=2.0, help="Polling interval in seconds.")
    p_scan.add_argument("--timeout", type=float, default=1800.0, help="Maximum polling timeout in seconds.")
    p_scan.add_argument("--sarif-out", help="Write exported SARIF 2.1.0 report to path.")
    p_scan.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_scan.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_scan.add_argument("--json", action="store_true", help="Output JSON.")

    # compare
    p_compare = sub.add_parser(
        "compare",
        help="Compare target vs baseline Agent task findings via regression snapshot API.",
    )
    p_compare.add_argument("--task-id", required=True, help="Target/head Agent task ID.")
    p_compare.add_argument("--baseline-task-id", required=True, help="Baseline Agent task ID.")
    p_compare.add_argument(
        "--no-persist",
        action="store_true",
        help="Do not persist a regression snapshot on the server.",
    )
    p_compare.add_argument(
        "--fail-on",
        help="Optional comma-separated severities failing the gate on new/reopened findings.",
    )
    p_compare.add_argument(
        "--max-count",
        type=int,
        default=0,
        help="Maximum allowed matching new/reopened findings when --fail-on is set (default: 0).",
    )
    p_compare.add_argument("--summary-md", help="Write Markdown comparison summary to path.")
    p_compare.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_compare.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_compare.add_argument("--json", action="store_true", help="Output JSON.")

    # benchmark
    p_bench = sub.add_parser(
        "benchmark",
        help="Inspect offline benchmark runs, trigger offline suite, or compare model/prompt configs.",
    )
    p_bench.add_argument(
        "--action",
        choices=("runs", "run", "compare"),
        default="runs",
        help="Benchmark action (default: runs).",
    )
    p_bench.add_argument(
        "--suite",
        choices=("offline", "v14_cve_corpus", "all"),
        help="Benchmark suite for runs/run actions.",
    )
    p_bench.add_argument("--project-id", help="Optional project ID filter for compare action.")
    p_bench.add_argument("--limit", type=int, help="Optional max runs to include for compare action.")
    p_bench.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_bench.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_bench.add_argument("--json", action="store_true", help="Output JSON.")

    # export-sarif
    p_exp_sarif = sub.add_parser(
        "export-sarif",
        help="Export redacted SARIF 2.1.0 from an Agent task or local findings JSON.",
    )
    p_exp_sarif.add_argument("--task-id", help="Agent task ID (remote API mode).")
    p_exp_sarif.add_argument("--findings-json", help="Path to local findings JSON (offline mode).")
    p_exp_sarif.add_argument("-o", "--output", help="Write SARIF JSON to path.")
    p_exp_sarif.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_exp_sarif.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_exp_sarif.add_argument("--json", action="store_true", help="Output SARIF JSON.")

    # export-patch
    p_exp_patch = sub.add_parser(
        "export-patch",
        help="Export unified diff patches (optionally restricted to verified fixes).",
    )
    p_exp_patch.add_argument("--task-id", required=True, help="Agent task ID.")
    p_exp_patch.add_argument(
        "--verified-only",
        action="store_true",
        help="Only export patches with patch_status == 'patch_verified'.",
    )
    p_exp_patch.add_argument("-o", "--output", help="Write patches (or JSON with --json) to path.")
    p_exp_patch.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_exp_patch.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_exp_patch.add_argument("--json", action="store_true", help="Output JSON.")

    # export-ide-diagnostics
    p_ide = sub.add_parser(
        "export-ide-diagnostics",
        help="Export LSP Diagnostics/CodeActions or VS Code Problem Matcher entries.",
    )
    p_ide.add_argument("--task-id", help="Agent task ID (remote API mode).")
    p_ide.add_argument("--findings-json", help="Path to local findings JSON (offline mode).")
    p_ide.add_argument(
        "--format",
        choices=("lsp", "vscode_matcher"),
        default="lsp",
        help="Diagnostics output format (default: lsp).",
    )
    p_ide.add_argument("--source", default="ShadowLens", help="Diagnostic source name.")
    p_ide.add_argument("-o", "--output", help="Write diagnostics JSON to path.")
    p_ide.add_argument("--base-url", help="ShadowLens base URL (env: SHADOWLENS_URL).")
    p_ide.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_ide.add_argument("--json", action="store_true", help="Output JSON.")

    # mcp-serve
    p_mcp = sub.add_parser("mcp-serve", help="Run the ShadowLens MCP JSON-RPC 2.0 stdio bridge.")
    p_mcp.add_argument("--base-url", help="ShadowLens API/MCP URL (env: SHADOWLENS_URL).")
    p_mcp.add_argument("--token", help="Bearer token (env: SHADOWLENS_TOKEN).")
    p_mcp.add_argument(
        "--timeout",
        type=float,
        default=60.0,
        help="HTTP forwarding timeout in seconds (default: 60).",
    )

    return parser
