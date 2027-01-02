"""Shared constants for the ShadowLens developer CLI."""

from __future__ import annotations

import re

VALID_SEVERITIES = ("critical", "high", "medium", "low", "info")
VALID_AUDIT_DOMAINS = ("security", "quality", "performance", "all")
VALID_EXPORT_FORMATS = ("markdown", "json", "html", "slides", "csv", "pdf", "bundle")
_BINARY_EXPORT_FORMATS = frozenset({"pdf", "bundle"})
_SUPPRESSED_STATUSES = frozenset({"false_positive", "accepted_risk", "wont_fix"})
_EXCLUDED_AGENT_STATUSES = frozenset({"false_positive", "rejected_fp"})
_EXT_TO_LANGUAGE = {
    ".py": "python",
    ".pyw": "python",
    ".js": "javascript",
    ".jsx": "jsx",
    ".mjs": "mjs",
    ".cjs": "cjs",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".go": "go",
    ".php": "php",
    ".cs": "csharp",
    ".rb": "ruby",
    ".rs": "rust",
}
_LEVEL_TO_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
}
_TERMINAL_TASK_STATUSES = frozenset({"completed", "partial", "failed", "cancelled"})
_SUCCESS_TASK_STATUSES = frozenset({"completed", "partial"})
_GIT_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~^-]*$")
