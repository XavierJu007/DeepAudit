"""Shared constants, compiled patterns, and facade monkeypatch lookup for recon modeling."""

from __future__ import annotations

import re
import sys
from typing import TypeVar

_FACADE_MODULE = "app.services.audit_engine.recon_model"
_T = TypeVar("_T")


def _rm_attr(name: str, default: _T) -> _T:  # noqa: UP047  # mypy targets Python 3.11 (PEP 695 requires 3.12+)
    """Resolve *name* via the facade module so monkeypatches propagate."""
    facade = sys.modules.get(_FACADE_MODULE)
    if facade is not None and hasattr(facade, name):
        value: _T = getattr(facade, name)
        return value
    return default


MAX_ENTRYPOINTS = 100
MAX_ROUTE_ANOMALIES = 50
MAX_BUSINESS_LOGIC_ANOMALIES = 40
MAX_OFFLINE_HITS = 100
MAX_DEPENDENCY_CVES = 50
MAX_DEFENSES = 40
MAX_CANDIDATE_PATHS = 60
MAX_KNOWLEDGE_CARDS = 12
MAX_IAC_FINDINGS = 80
MAX_SECRET_FINDINGS = 80
MAX_POISONING_ALERTS = 50
_MAX_POISONING_FILE_BYTES = 512 * 1024
_MAX_HOPS = 8
_REACHABILITY_ORDER = {"reachable": 3, "imported_only": 2, "unreachable": 1}
_IAC_SECRET_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

_SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
_PROTECTED_GUARD_STATUSES = frozenset({"explicit_authz", "authenticated_only", "router_inherited"})
_MAX_ENTRYPOINT_DIRS = 30
_MAX_DANGEROUS_OPS = 40
_MAX_SIGNAL_RULES = 50
_ADMIN_HINT_RE = re.compile(r"(?:admin|superuser|root|staff|operator|system_manage)", re.I)
_RBAC_HINT_RE = re.compile(
    r"(?:role|permission|authority|preauthorize|secured|rolesallowed|policy|rbac|acl|scope|authz)",
    re.I,
)
_DATA_FILE_RE = re.compile(
    r"(?:^|/)(?:db|database|models?|schema|migrations?|repositories?|dao|mappers?|storage|prisma)(?:/|[._-])|\.sql$",
    re.I,
)
_CRED_FILE_RE = re.compile(
    r"(?:^|/)(?:auth|oauth|jwt|token|session|credential|secret|kms|vault)[a-z0-9_.-]*\.[a-z]+$",
    re.I,
)
_SQL_HIT_RE = re.compile(r"(?:sql|db|database|nosql|orm|query)", re.I)
_FILE_HIT_RE = re.compile(r"(?:path|file|traversal|upload|storage)", re.I)
_IAC_STORAGE_RE = re.compile(r"(?:storage|encrypt|acl|s3|rds|db|bucket)", re.I)
