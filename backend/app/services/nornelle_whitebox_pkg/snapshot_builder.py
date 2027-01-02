"""Snapshot construction, sink extraction, archive unwrapping, and cached project loading."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import tempfile
import uuid
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.encryption import SENSITIVE_OTHER_FIELDS, decrypt_config, decrypt_sensitive_data
from app.core.permissions import is_system_admin
from app.models.project import Project
from app.models.user import User
from app.models.user_config import UserConfig
from app.services.archive import extract_zip
from app.services.audit_engine.call_chain_engine import (
    _SAFE_SINK_LINE_RE,
    CallSupergraph,
)
from app.services.audit_engine.intelligence.indexer import CodeIndex
from app.services.audit_engine.route_matrix import extract_route_matrix
from app.services.audit_engine.workspace_loader import (
    cleanup_workspace,
    load_project_workspace,
    validate_branch_name,
    workspace_fingerprint,
)
from app.services.zip_storage import open_project_zip
from app.utils.git_transport import validate_git_url
from app.utils.repo_utils import repository_token

from . import _wb_attr
from .models_and_cache import (
    _HASH_CHUNK_BYTES,
    _MAX_CACHED_FILE_BYTES,
    _MAX_CACHED_FILES,
    _MAX_GUARDS,
    _MAX_SINKS_PER_SNAPSHOT,
    _MAX_TOTAL_CACHED_BYTES,
    _PRESERVED_SOURCE_ROOTS,
    _SEVERITY_RANK,
    WhiteboxIndexCache,
    WhiteboxSnapshot,
    _whitebox_cache,
)
from .sanitization import (
    _dedupe_scrubbed,
    _normalize_http_path,
    _normalize_interproc_chain_hint,
    _root_variants,
    _to_repo_rel_posix,
)

_COMMENT_PREFIXES = ("#", "//", "/*", "*")
_SINK_KIND_MAP: dict[str, str] = {
    "cmd_exec": "cmd_exec",
    "code_eval": "code_eval",
    "ssti": "template_eval",
    "deser": "deserialization",
    "sql_exec": "sql_exec",
    "ssrf": "ssrf",
    "path_io": "path_traversal",
    "archive_extract": "path_traversal",
    "xxe": "xxe",
    "jndi": "code_eval",
}
_FILE_WRITE_RE = re.compile(
    r"""(?:\bopen\s*\([^)]*,\s*['"][^'"]*[wax+][^'"]*['"]"""
    r"""|\.(?:write_text|write_bytes|writelines)\s*\("""
    r"""|\b(?:fs\.|fsp\.)?(?:writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream)\s*\("""
    r"""|\bos\.(?:WriteFile|Create|OpenFile)\s*\("""
    r"""|\bFiles\.(?:write|writeString|newOutputStream|newBufferedWriter|copy|move)\s*\("""
    r"""|\bnew\s+(?:FileOutputStream|FileWriter)\s*\("""
    r"""|\bFile\.WriteAll(?:Text|TextAsync|Bytes|Lines)\s*\("""
    r"""|\bfile_put_contents\s*\(|\bmove_uploaded_file\s*\("""
    r"""|\bshutil\.(?:copy|copy2|copyfile|move)\s*\("""
    r"""|\bFileUtils\.(?:writeBytes|writeByteArrayToFile|writeStringToFile|copyFile)\s*\("""
    r"""|\.transferTo\s*\()"""
)
_EXTRA_SINK_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "file_write",
        "high",
        _FILE_WRITE_RE,
    ),
    (
        "xxe",
        "high",
        re.compile(
            r"\b(?:xml\.etree\.ElementTree|ET|etree)\.(?:parse|fromstring|XMLParser)\s*\("
            r"|\bminidom\.(?:parse|parseString)\s*\("
            r"|\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.newInstance\s*\("
            r"|\b(?:simplexml_load_string|simplexml_load_file|libxmljs\.parseXml)\s*\("
            r"|\bDOMDocument\b.*->loadXML\s*\("
        ),
    ),
    (
        "ldap_exec",
        "high",
        re.compile(
            r"\b(?:ldap_search|search_s|search_ext_s|search_ext|search_st)\s*\("
            r"|\b(?:ldap|ldap3|conn|ldap_conn|DirContext|InitialDirContext|ldapTemplate)\."
            r"search(?:_s|_ext_s|_ext)?\s*\("
        ),
    ),
    (
        "auth_bypass",
        "critical",
        re.compile(
            r"""(?:verify_signature['"]?\s*[:=]\s*False"""
            r"""|\bjwt\.decode\s*\([^)]*verify\s*=\s*False"""
            r"""|\balgorithms\s*=\s*\[\s*['"]none['"]"""
            r"""|\bInsecureSkipVerify\s*:\s*true"""
            r"""|\brejectUnauthorized\s*:\s*false"""
            r"""|\b(?:skip_auth|bypass_auth|disable_auth|allow_anonymous)\s*[:=]\s*(?:True|true)"""
            r"""|\bNoopPasswordEncoder\b"""
            r"""|\bverify\s*=\s*False\b)"""
        ),
    ),
    (
        "template_eval",
        "critical",
        re.compile(
            r"\b(?:Template\s*\([^)]*\)\.render|render_template_string|"
            r"ejs\.render|pug\.render|handlebars\.compile|nunjucks\.renderString)\s*\("
        ),
    ),
    (
        "deserialization",
        "critical",
        re.compile(
            r"\b(?:pickle\.loads?|marshal\.loads?|yaml\.(?:load|unsafe_load)|"
            r"jsonpickle\.decode|ObjectInputStream|readObject|unserialize|XMLDecoder)\s*\("
        ),
    ),
)


def _str_field(value: object) -> str:
    """Extract a required string scalar from a SQLAlchemy 1.x ORM attribute."""
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _opt_str_field(value: object) -> str | None:
    """Extract an optional string scalar from a SQLAlchemy 1.x ORM attribute."""
    if value is None:
        return None
    return value if isinstance(value, str) else str(value)


def _empty_snapshot(project_id: str, fingerprint: str = "empty") -> WhiteboxSnapshot:
    supergraph_cls = _wb_attr("CallSupergraph", CallSupergraph)
    return WhiteboxSnapshot(
        project_id=project_id,
        workspace_fingerprint=fingerprint,
        routes=[],
        supergraph=supergraph_cls(Path(".")),
        file_lines={},
        sinks={},
        route_bindings=[],
        _workspace_roots=(),
    )


def _load_bounded_file_lines(
    workspace_dir: Path,
    rel_paths: list[str],
    roots: tuple[str, ...],
) -> dict[str, list[str]]:
    resolved_root = workspace_dir.resolve(strict=False)
    cache: dict[str, list[str]] = {}
    total_bytes = 0
    for raw_rel in rel_paths:
        if len(cache) >= _MAX_CACHED_FILES or total_bytes >= _MAX_TOTAL_CACHED_BYTES:
            break
        rel = _to_repo_rel_posix(raw_rel, roots)
        if not rel or rel in cache:
            continue
        target = resolved_root / rel
        try:
            if target.is_symlink():
                continue
            resolved = target.resolve(strict=False)
            if not resolved.is_relative_to(resolved_root) or not resolved.is_file():
                continue
            size = resolved.stat().st_size
            if size > _MAX_CACHED_FILE_BYTES:
                continue
            data = resolved.read_bytes()
        except OSError:
            continue
        if len(data) > _MAX_CACHED_FILE_BYTES or b"\x00" in data:
            continue
        total_bytes += len(data)
        cache[rel] = data.decode("utf-8", errors="replace").splitlines()
    return cache


def _extract_sinks(
    supergraph: CallSupergraph,
    file_lines: dict[str, list[str]],
    roots: tuple[str, ...],
) -> dict[str, list[dict[str, Any]]]:
    by_symbol: dict[str, list[dict[str, Any]]] = {}
    seen: set[tuple[str, str, str, int]] = set()
    total = 0

    def _record(symbol_id: str, sink_kind: str, file_path: str, line: int, severity: str) -> None:
        nonlocal total
        if total >= _MAX_SINKS_PER_SNAPSHOT:
            return
        rel = _to_repo_rel_posix(file_path, roots)
        if not rel or not symbol_id:
            return
        key = (symbol_id, sink_kind, rel, line)
        if key in seen:
            return
        seen.add(key)
        by_symbol.setdefault(symbol_id, []).append(
            {
                "symbol_id": symbol_id,
                "sink_kind": sink_kind,
                "file_path": rel,
                "line": int(line or 1),
                "severity": severity,
            }
        )
        total += 1

    # 1. Reuse CallSupergraph's multi-language builtin sink detector.
    for hit in supergraph.discover_builtin_sinks(max_sinks=_MAX_SINKS_PER_SNAPSHOT):
        rel = _to_repo_rel_posix(hit.get("file_path"), roots)
        lineno = int(hit.get("line") or 1)
        pattern_id = str(hit.get("pattern_id") or "")
        family = pattern_id.removeprefix("ast-")
        sink_kind = _SINK_KIND_MAP.get(family)
        if not sink_kind or not rel:
            continue
        if family == "path_io":
            lines = file_lines.get(rel)
            if lines and 1 <= lineno <= len(lines) and _FILE_WRITE_RE.search(lines[lineno - 1]):
                sink_kind = "file_write"
        enc = supergraph._enclosing_symbol(rel, lineno)
        if enc is None:
            continue
        _record(enc.symbol_id, sink_kind, rel, lineno, str(hit.get("severity") or "high"))

    # 2. Supplement with additional deterministic sink kinds (file_write, xxe, ldap_exec, auth_bypass, etc.).
    for sym in supergraph.symbols.values():
        if total >= _MAX_SINKS_PER_SNAPSHOT:
            break
        if sym.kind not in {"function", "method", "route"}:
            continue
        rel = _to_repo_rel_posix(sym.file_path, roots)
        lines = file_lines.get(rel)
        if not lines:
            continue
        start = max(1, sym.line_start)
        end = min(len(lines), max(start, sym.line_end))
        for lineno in range(start, end + 1):
            text = lines[lineno - 1]
            stripped = text.strip()
            if not stripped or stripped.startswith(_COMMENT_PREFIXES):
                continue
            for sink_kind, severity, pattern in _EXTRA_SINK_PATTERNS:
                if not pattern.search(text):
                    continue
                if sink_kind == "deserialization" and _SAFE_SINK_LINE_RE.search(text):
                    continue
                _record(sym.symbol_id, sink_kind, rel, lineno, severity)
                if total >= _MAX_SINKS_PER_SNAPSHOT:
                    break

    for items in by_symbol.values():
        items.sort(
            key=lambda s: (
                -_SEVERITY_RANK.get(str(s["severity"]), 0),
                str(s["file_path"]),
                int(s["line"]),
                str(s["sink_kind"]),
            )
        )
    return by_symbol


def _resolve_route_symbol_id(
    route: dict[str, Any],
    supergraph: CallSupergraph,
    roots: tuple[str, ...],
) -> str:
    rel = _to_repo_rel_posix(route.get("file_path"), roots)
    line = int(route.get("line") or 0)
    handler = str(route.get("handler") or "").strip()
    handler_tail = handler.rsplit(".", 1)[-1] if handler else ""
    candidates = [
        supergraph.symbols[sid]
        for sid in supergraph.by_file.get(rel, ())
        if supergraph.symbols[sid].kind in {"function", "method", "route"}
    ]
    if not candidates:
        return ""

    if handler and not handler.startswith("<"):
        named = [
            sym
            for sym in candidates
            if sym.name == handler
            or sym.name == handler_tail
            or sym.qualified_name == handler
            or sym.qualified_name.endswith(f".{handler}")
        ]
        if named:
            named.sort(key=lambda s: (abs(s.line_start - line) if line > 0 else 0, s.line_start))
            return named[0].symbol_id

    if line > 0:
        enclosing = [sym for sym in candidates if sym.line_start <= line <= sym.line_end]
        if enclosing:
            enclosing.sort(key=lambda s: (s.line_end - s.line_start, s.line_start))
            return enclosing[0].symbol_id
        nearby = [sym for sym in candidates if 0 <= sym.line_start - line <= 8]
        if nearby:
            nearby.sort(key=lambda s: (s.line_start - line, s.line_start))
            return nearby[0].symbol_id
    return ""


def _collect_interproc_taint_hints(
    root: Path,
    supergraph: CallSupergraph,
    roots: tuple[str, ...],
) -> list[dict[str, Any]]:
    try:
        from app.services.audit_engine.interproc_taint import (
            build_interprocedural_taint_report,
        )
    except ImportError:
        return []
    try:
        report: object = build_interprocedural_taint_report(root, supergraph)
    except Exception:
        return []
    if not isinstance(report, Mapping):
        return []
    hints: list[dict[str, Any]] = []
    for raw_chain in (report.get("chains") or ())[:80]:
        if not isinstance(raw_chain, Mapping):
            continue
        if raw_chain.get("sanitized") is True or raw_chain.get("is_sanitized") is True:
            continue
        hint = _normalize_interproc_chain_hint(raw_chain, roots)
        if hint["sink_file"] or hint["symbols"]:
            hints.append(hint)
    return hints


def build_snapshot_from_directory(
    project_id: str,
    workspace_dir: Path,
    *,
    fingerprint: str | None = None,
) -> WhiteboxSnapshot:
    root = Path(workspace_dir).resolve(strict=True)
    roots = tuple(_root_variants([Path(workspace_dir), root]))
    fp = fingerprint or _wb_attr("workspace_fingerprint", workspace_fingerprint)(root)

    matrix = _wb_attr("extract_route_matrix", extract_route_matrix)(root)
    routes: list[dict[str, Any]] = []
    for raw_route in matrix.get("routes") or []:
        rel = _to_repo_rel_posix(raw_route.get("file_path"), roots)
        route = dict(raw_route)
        route["file_path"] = rel
        routes.append(route)

    code_index_cls = _wb_attr("CodeIndex", CodeIndex)
    supergraph_cls = _wb_attr("CallSupergraph", CallSupergraph)
    with code_index_cls(root) as code_index:
        code_index.build()
        supergraph = supergraph_cls.from_code_index(code_index)

    # Normalize supergraph file paths in place so downstream exports never hold host prefixes.
    ordered_files = sorted(
        {
            *(sym.file_path for sym in supergraph.symbols.values()),
            *(r["file_path"] for r in routes if r.get("file_path")),
        }
    )
    file_lines = _load_bounded_file_lines(root, ordered_files, roots)
    sinks = _extract_sinks(supergraph, file_lines, roots)

    route_bindings: list[dict[str, Any]] = []
    for route in routes:
        sid = _resolve_route_symbol_id(route, supergraph, roots)
        guards = _dedupe_scrubbed(
            [str(g) for g in (route.get("guards") or [])], roots=roots, limit=_MAX_GUARDS
        )
        route_bindings.append(
            {
                "method": str(route.get("method") or "ANY").upper(),
                "path": _normalize_http_path(str(route.get("path") or "/")),
                "symbol_id": sid,
                "guards": guards,
            }
        )
    route_bindings.sort(key=lambda r: (r["method"], r["path"], r["symbol_id"]))

    interproc_chains = _wb_attr("_collect_interproc_taint_hints", _collect_interproc_taint_hints)(
        root, supergraph, roots
    )

    return WhiteboxSnapshot(
        project_id=project_id,
        workspace_fingerprint=fp,
        routes=routes,
        supergraph=supergraph,
        file_lines=file_lines,
        sinks=sinks,
        route_bindings=route_bindings,
        interproc_chains=interproc_chains,
        _workspace_roots=roots,
    )


def _unwrap_single_root(base_dir: str) -> Path:
    base = Path(base_dir)
    items = os.listdir(base)
    real_items = [item for item in items if item not in {"__MACOSX", ".DS_Store"}]
    preserved_roots = _wb_attr("_PRESERVED_SOURCE_ROOTS", _PRESERVED_SOURCE_ROOTS)
    if ".git" not in items and len(real_items) == 1:
        single_item = base / real_items[0]
        if (
            not single_item.is_symlink()
            and single_item.is_dir()
            and single_item.name.lower() not in preserved_roots
        ):
            return single_item
    return base


def _hash_stream_sha256(stream: Any) -> str:
    stream.seek(0)
    digest = hashlib.sha256()
    while chunk := stream.read(_HASH_CHUNK_BYTES):
        digest.update(chunk)
    stream.seek(0)
    return digest.hexdigest()


def _build_zip_snapshot_sync(
    project_id: str,
    archive: Any,
    fingerprint: str,
) -> WhiteboxSnapshot:
    extract_zip_fn = _wb_attr("extract_zip", extract_zip)
    unwrap_fn = _wb_attr("_unwrap_single_root", _unwrap_single_root)
    build_snap_fn = _wb_attr("build_snapshot_from_directory", build_snapshot_from_directory)
    with tempfile.TemporaryDirectory(prefix="shadowlens-whitebox-") as tmp_dir:
        archive.seek(0)
        with zipfile.ZipFile(archive, "r") as zf:
            extract_zip_fn(zf, tmp_dir)
        workspace_dir = unwrap_fn(tmp_dir)
        snapshot: WhiteboxSnapshot = build_snap_fn(
            project_id, workspace_dir, fingerprint=fingerprint
        )
        return snapshot


async def _load_user_repo_credentials(
    db: AsyncSession,
    project: Project,
    current_user: User,
) -> tuple[dict[str, str | None], str | None]:
    result = await db.execute(select(UserConfig).where(UserConfig.user_id == current_user.id))
    config = result.scalar_one_or_none()
    other_config: dict[str, Any] = {}
    ssh_private_key: str | None = None
    raw_other_config = _opt_str_field(config.other_config) if config is not None else None
    if raw_other_config:
        decrypt_cfg_fn = _wb_attr("decrypt_config", decrypt_config)
        decrypt_secret_fn = _wb_attr("decrypt_sensitive_data", decrypt_sensitive_data)
        other_config = decrypt_cfg_fn(json.loads(raw_other_config), SENSITIVE_OTHER_FIELDS)
        if other_config.get("sshPrivateKey"):
            ssh_private_key = decrypt_secret_fn(other_config["sshPrivateKey"])

    repo_type = _opt_str_field(project.repository_type) or "other"
    is_super = _wb_attr("is_system_admin", is_system_admin)(current_user)
    repo_token_fn = _wb_attr("repository_token", repository_token)
    tokens: dict[str, str | None] = {
        "github_token": repo_token_fn("github", other_config, is_superuser=is_super)
        if repo_type == "github"
        else None,
        "gitlab_token": repo_token_fn("gitlab", other_config, is_superuser=is_super)
        if repo_type == "gitlab"
        else None,
        "gitea_token": repo_token_fn("gitea", other_config, is_superuser=is_super)
        if repo_type == "gitea"
        else None,
        "bitbucket_token": repo_token_fn("bitbucket", other_config, is_superuser=is_super)
        if repo_type == "bitbucket"
        else None,
        "gitblit_token": repo_token_fn("gitblit", other_config, is_superuser=is_super)
        if repo_type == "gitblit"
        else None,
    }
    return tokens, ssh_private_key


async def _get_or_build_project_snapshot(
    db: AsyncSession,
    project: Project,
    current_user: User,
    *,
    branch: str | None = None,
) -> tuple[WhiteboxSnapshot, bool]:
    cache: WhiteboxIndexCache = _wb_attr("_whitebox_cache", _whitebox_cache)
    project_id = _str_field(project.id)
    owner_id = _str_field(project.owner_id)
    source_type = _opt_str_field(project.source_type)

    if source_type == "zip":
        open_zip_fn = _wb_attr("open_project_zip", open_project_zip)
        hash_fn = _wb_attr("_hash_stream_sha256", _hash_stream_sha256)
        build_zip_fn = _wb_attr("_build_zip_snapshot_sync", _build_zip_snapshot_sync)
        try:
            async with open_zip_fn(project_id, owner_id) as archive:
                zip_fp = f"zip:{await asyncio.to_thread(hash_fn, archive)}"
                cached = cache.get(project_id, zip_fp)
                if cached is not None:
                    return cached, True
                snapshot: WhiteboxSnapshot = await asyncio.to_thread(
                    build_zip_fn, project_id, archive, zip_fp
                )
        except FileNotFoundError:
            return _empty_snapshot(project_id, "missing_zip"), False
        cache.put(project_id, zip_fp, snapshot)
        return snapshot, False

    if source_type == "repository":
        repo_url = _opt_str_field(project.repository_url)
        if not repo_url:
            return _empty_snapshot(project_id, "missing_repo_url"), False
        validate_branch_fn = _wb_attr("validate_branch_name", validate_branch_name)
        if branch is not None and not validate_branch_fn(branch):
            raise ValueError("Invalid branch name")
        repo_type = _opt_str_field(project.repository_type)
        validate_url_fn = _wb_attr("validate_git_url", validate_git_url)
        if not await asyncio.to_thread(validate_url_fn, repo_url, repo_type):
            raise ValueError("Invalid or unauthorized repository URL")

        default_branch = _opt_str_field(project.default_branch)
        effective_branch = branch or default_branch or ""
        repo_key_raw = f"{repo_url}\0{effective_branch}"
        repo_fp = f"repo:{hashlib.sha256(repo_key_raw.encode('utf-8')).hexdigest()}"
        cached = cache.get(project_id, repo_fp)
        if cached is not None:
            return cached, True

        load_creds_fn = _wb_attr("_load_user_repo_credentials", _load_user_repo_credentials)
        load_ws_fn = _wb_attr("load_project_workspace", load_project_workspace)
        build_snap_fn = _wb_attr("build_snapshot_from_directory", build_snapshot_from_directory)
        cleanup_fn = _wb_attr("cleanup_workspace", cleanup_workspace)

        tokens, ssh_private_key = await load_creds_fn(db, project, current_user)
        workspace_id = f"whitebox-{uuid.uuid4().hex}"
        try:
            loaded = await load_ws_fn(
                project,
                workspace_id,
                branch_name=branch,
                github_token=tokens["github_token"],
                gitlab_token=tokens["gitlab_token"],
                gitea_token=tokens["gitea_token"],
                bitbucket_token=tokens["bitbucket_token"],
                gitblit_token=tokens["gitblit_token"],
                ssh_private_key=ssh_private_key,
                with_fingerprint=True,
                workspace_id=workspace_id,
            )
            if isinstance(loaded, tuple):
                workspace_path, resolved_fp = loaded
            else:
                workspace_path, resolved_fp = loaded, None
            snapshot = await asyncio.to_thread(
                build_snap_fn,
                project_id,
                Path(workspace_path),
                fingerprint=resolved_fp,
            )
        finally:
            await asyncio.to_thread(cleanup_fn, workspace_id)

        cache.put(project_id, repo_fp, snapshot)
        return snapshot, False

    return _empty_snapshot(project_id, f"unsupported:{source_type}"), False
