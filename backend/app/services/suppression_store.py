"""Atomic per-project JSON store for finding suppressions."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
import types
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.services.audit_engine.audit_domain import normalize_issue_domain
from app.utils.redaction import redact_secrets

_fcntl: types.ModuleType | None
try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - non-POSIX fallback
    _fcntl = None
fcntl = _fcntl

VALID_SUPPRESSION_STATUSES: frozenset[str] = frozenset(
    {"false_positive", "accepted_risk", "wont_fix"}
)
MAX_REASON_CHARS = 1000
MAX_TITLE_CHARS = 500

_DEFAULT_SUPPRESSION_DIR = Path(__file__).resolve().parents[2] / "data" / "suppressions"
_SIMPLE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_SLUG_STRIP_RE = re.compile(r"[^A-Za-z0-9_-]+")

_LOCKS_GUARD = threading.Lock()
_PROJECT_LOCKS: dict[str, list[Any]] = {}


def _get_suppression_dir() -> Path:
    configured = os.getenv("SHADOWLENS_SUPPRESSION_DIR", "").strip()
    return Path(configured) if configured else _DEFAULT_SUPPRESSION_DIR


def _safe_project_slug(project_id: str) -> str:
    if not isinstance(project_id, str) or "\x00" in project_id:
        raise ValueError("Invalid project_id")
    cleaned = project_id.strip()
    if not cleaned:
        raise ValueError("project_id is required")
    if _SIMPLE_ID_RE.fullmatch(cleaned) and cleaned == cleaned.lower():
        return cleaned
    slug = _SLUG_STRIP_RE.sub("_", cleaned).strip("_-")[:64] or "project"
    digest = hashlib.sha256(cleaned.encode("utf-8")).hexdigest()[:12]
    return f"{slug}-{digest}"


def _store_path(project_id: str) -> Path:
    base_dir = _get_suppression_dir().resolve(strict=False)
    slug = _safe_project_slug(project_id)
    target = (base_dir / f"{slug}.json").resolve(strict=False)
    if not target.is_relative_to(base_dir):
        raise ValueError("Resolved suppression path escapes store directory")
    return target


@contextmanager
def _project_lock(path: Path, *, shared: bool = False) -> Iterator[None]:
    key = str(path).casefold()
    with _LOCKS_GUARD:
        entry = _PROJECT_LOCKS.get(key)
        if entry is None:
            entry = [threading.Lock(), 0]
            _PROJECT_LOCKS[key] = entry
        entry[1] += 1
        tlock: threading.Lock = entry[0]
    try:
        with tlock:
            lock_path = path.with_suffix(".lock")
            lock_path.parent.mkdir(parents=True, exist_ok=True)
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            lock_fd = os.open(str(lock_path), flags, 0o600)
            try:
                if fcntl is not None:
                    fcntl.flock(lock_fd, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
                try:
                    yield
                finally:
                    if fcntl is not None:
                        fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)
    finally:
        with _LOCKS_GUARD:
            entry[1] -= 1
            if entry[1] == 0 and _PROJECT_LOCKS.get(key) is entry:
                del _PROJECT_LOCKS[key]


def _utc_now(now: datetime | None = None) -> datetime:
    if now is None:
        return datetime.now(UTC)
    if now.tzinfo is None:
        return now.replace(tzinfo=UTC)
    return now.astimezone(UTC)


def _format_utc(dt: datetime) -> str:
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(value: str) -> datetime:
    text = value.strip()
    if not text:
        raise ValueError("Timestamp must not be empty")
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _normalize_expires_at(expires_at: str | None) -> str | None:
    if expires_at is None:
        return None
    text = str(expires_at).strip()
    if not text:
        return None
    return _format_utc(_parse_utc_iso(text))


def _load_records_unlocked(path: Path) -> list[dict[str, Any]]:
    if not path.is_file() or path.is_symlink():
        return []
    raw = path.read_text(encoding="utf-8")
    data = json.loads(raw)
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if isinstance(data, dict) and isinstance(data.get("rules"), list):
        return [item for item in data["rules"] if isinstance(item, dict)]
    return []


def _write_records_atomic_unlocked(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.stem}-",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(records, fh, ensure_ascii=False, indent=2)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def is_suppression_active(rule: dict[str, Any], *, now: datetime | None = None) -> bool:
    """Return True when a suppression rule has not expired."""
    if rule.get("status") not in VALID_SUPPRESSION_STATUSES:
        return False
    expires_at = rule.get("expires_at")
    if not expires_at:
        return True
    try:
        exp_dt = _parse_utc_iso(str(expires_at))
    except ValueError:
        return False
    return exp_dt > _utc_now(now)


def list_suppressions(
    project_id: str,
    *,
    active_only: bool = False,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """List suppression rules for a project, optionally excluding expired ones."""
    path = _store_path(project_id)
    clean_project_id = project_id.strip()
    if not path.parent.is_dir():
        return []
    with _project_lock(path, shared=True):
        records = [
            r for r in _load_records_unlocked(path) if r.get("project_id") == clean_project_id
        ]
    if active_only:
        records = [r for r in records if is_suppression_active(r, now=now)]
    records.sort(
        key=lambda r: (str(r.get("updated_at") or ""), str(r.get("id") or "")), reverse=True
    )
    return records


def upsert_suppression(
    project_id: str,
    *,
    fingerprint: str,
    status: str,
    reason: str = "",
    expires_at: str | None = None,
    created_by: str | None = None,
    finding_title: str = "",
    file_path: str = "",
    rule_type: str = "",
    issue_domain: str = "security",
) -> dict[str, Any]:
    """Create or update a project suppression rule keyed by finding fingerprint."""
    fp = str(fingerprint or "").strip()
    if not fp:
        raise ValueError("fingerprint is required")
    norm_status = str(status or "").strip().lower()
    if norm_status not in VALID_SUPPRESSION_STATUSES:
        allowed = ", ".join(sorted(VALID_SUPPRESSION_STATUSES))
        raise ValueError(f"Invalid suppression status '{status}'; expected one of: {allowed}")

    norm_expires = _normalize_expires_at(expires_at)
    clean_reason = redact_secrets(str(reason or "")).strip()[:MAX_REASON_CHARS]
    clean_title = redact_secrets(str(finding_title or "")).strip()[:MAX_TITLE_CHARS]
    clean_file = str(file_path or "").strip()
    clean_rule_type = str(rule_type or "").strip()
    clean_domain = normalize_issue_domain(issue_domain)
    now_iso = _format_utc(_utc_now())

    path = _store_path(project_id)
    clean_project_id = project_id.strip()
    with _project_lock(path):
        records = _load_records_unlocked(path)
        existing = next(
            (
                r
                for r in records
                if r.get("project_id") == clean_project_id and r.get("fingerprint") == fp
            ),
            None,
        )
        if existing is not None:
            existing["status"] = norm_status
            existing["reason"] = clean_reason
            existing["expires_at"] = norm_expires
            existing["updated_at"] = now_iso
            if created_by is not None:
                existing["created_by"] = created_by
            if clean_title:
                existing["finding_title"] = clean_title
            if clean_file:
                existing["file_path"] = clean_file
            if clean_rule_type:
                existing["rule_type"] = clean_rule_type
            existing["issue_domain"] = clean_domain
            saved = dict(existing)
        else:
            saved = {
                "id": str(uuid.uuid4()),
                "project_id": clean_project_id,
                "fingerprint": fp,
                "status": norm_status,
                "reason": clean_reason,
                "expires_at": norm_expires,
                "created_by": created_by,
                "created_at": now_iso,
                "updated_at": now_iso,
                "finding_title": clean_title,
                "file_path": clean_file,
                "rule_type": clean_rule_type,
                "issue_domain": clean_domain,
            }
            records.append(saved)
        _write_records_atomic_unlocked(path, records)
    return saved


def delete_suppression(project_id: str, rule_id: str) -> bool:
    """Delete a suppression rule by ID. Returns True when a rule was removed."""
    target_id = str(rule_id or "").strip()
    if not target_id:
        return False
    path = _store_path(project_id)
    clean_project_id = project_id.strip()
    if not path.parent.is_dir():
        return False
    with _project_lock(path):
        records = _load_records_unlocked(path)
        remaining = [
            r
            for r in records
            if not (r.get("id") == target_id and r.get("project_id") == clean_project_id)
        ]
        if len(remaining) == len(records):
            return False
        _write_records_atomic_unlocked(path, remaining)
    return True


def delete_project_suppressions(project_id: str) -> bool:
    """Remove all suppression rules and the JSON store file for a purged project."""
    try:
        path = _store_path(project_id)
    except ValueError:
        return False
    if not path.parent.is_dir():
        return False
    clean_project_id = project_id.strip()
    with _project_lock(path):
        if not path.exists() and not path.is_symlink():
            return False
        if path.is_symlink():
            return False
        records = _load_records_unlocked(path)
        remaining = [r for r in records if r.get("project_id") != clean_project_id]
        if remaining:
            _write_records_atomic_unlocked(path, remaining)
            return len(remaining) < len(records)
        path.unlink(missing_ok=True)
        return True


def get_active_suppression_map(
    project_id: str,
    *,
    now: datetime | None = None,
) -> dict[str, dict[str, Any]]:
    """Return active suppression rules indexed by finding fingerprint."""
    active = list_suppressions(project_id, active_only=True, now=now)
    return {str(r["fingerprint"]): r for r in active if r.get("fingerprint")}
