"""Thread-safe OfflineVulnDbStore implementation over built-in, imported, and pack KB data."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from app.services.audit_engine.extensions.pack_loader import ExternalPack, load_external_pack

from . import _store_attr
from .bundle_io import _parse_bundle_payload, _safe_bundle_filename
from .constants import (
    _BUNDLE_ID_RE,
    _BUNDLE_LOCK,
    _SEVERITY_RANK,
    DEFAULT_BUILTIN_DIR,
    default_vuln_db_dir,
    logger,
)
from .knowledge_cards import _V26_KNOWLEDGE_CARDS
from .normalizer import (
    _extract_raw_advisories_from_json,
    _load_pattern_list,
    normalize_advisory_entry,
)
from .queries import (
    compute_stats,
)
from .queries import (
    match_knowledge_cards as _match_knowledge_cards_impl,
)
from .queries import (
    search_cves as _search_cves_impl,
)
from .queries import (
    search_patterns as _search_patterns_impl,
)


class OfflineVulnDbStore:
    """Thread-safe reader/manager over built-in, imported, and pack-provided vuln KB data."""

    def __init__(
        self,
        data_dir: Path | str | None = None,
        builtin_dir: Path | str | None = None,
        pack: ExternalPack | None = None,
    ):
        default_dir_fn = _store_attr("default_vuln_db_dir", default_vuln_db_dir)
        default_builtin = _store_attr("DEFAULT_BUILTIN_DIR", DEFAULT_BUILTIN_DIR)
        self.data_dir = Path(data_dir) if data_dir is not None else default_dir_fn()
        self.builtin_dir = Path(builtin_dir) if builtin_dir is not None else default_builtin
        self._explicit_pack = pack
        self._patterns: list[dict[str, Any]] = []
        self._cves: list[dict[str, Any]] = []
        self._bundles: list[dict[str, Any]] = []
        self._reload()

    @property
    def _bundles_dir(self) -> Path:
        return self.data_dir / "bundles"

    def _reload(self) -> None:
        default_builtin = _store_attr("DEFAULT_BUILTIN_DIR", DEFAULT_BUILTIN_DIR)
        v26_cards = _store_attr("_V26_KNOWLEDGE_CARDS", _V26_KNOWLEDGE_CARDS)
        load_patterns = _store_attr("_load_pattern_list", _load_pattern_list)
        extract_raw = _store_attr(
            "_extract_raw_advisories_from_json", _extract_raw_advisories_from_json
        )
        normalize_entry = _store_attr("normalize_advisory_entry", normalize_advisory_entry)
        bundle_lock = _store_attr("_BUNDLE_LOCK", _BUNDLE_LOCK)
        bundle_id_re = _store_attr("_BUNDLE_ID_RE", _BUNDLE_ID_RE)
        load_pack_fn = _store_attr("load_external_pack", load_external_pack)
        sev_rank = _store_attr("_SEVERITY_RANK", _SEVERITY_RANK)

        patterns_by_id: dict[str, dict[str, Any]] = {}
        cves_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}

        # 1. Built-in code patterns YAML
        patterns_path = self.builtin_dir / "code_patterns.yaml"
        if patterns_path.is_file():
            try:
                doc = yaml.safe_load(patterns_path.read_text(encoding="utf-8"))
                raw_patterns = doc.get("patterns", []) if isinstance(doc, dict) else []
                if isinstance(raw_patterns, list):
                    for rec in load_patterns(raw_patterns, source="builtin"):
                        patterns_by_id[rec["id"]] = rec
            except (OSError, yaml.YAMLError) as exc:
                logger.warning("Failed to load built-in code patterns: %s", type(exc).__name__)

        # 1b. Built-in v26 offline knowledge cards (IaC, GraphQL, MCP/LLM, C#/.NET)
        # Kept in store.all_patterns() / match_knowledge_cards() for retrieval only;
        # executable detection lives in semantic_rules.py and iac_secrets.py.
        if self.builtin_dir.resolve(strict=False) == default_builtin.resolve(strict=False):
            for rec in load_patterns(list(v26_cards), source="builtin"):
                rec["knowledge_only"] = True
                patterns_by_id[rec["id"]] = rec

        # 2. Built-in CVE seed JSON (accepts list or {"advisories": [...]})
        cve_seed_path = self.builtin_dir / "cve_seed.json"
        if cve_seed_path.is_file():
            try:
                doc = json.loads(cve_seed_path.read_text(encoding="utf-8"))
                raw_cves = extract_raw(doc)
                for item in raw_cves:
                    normalized_list, _ = normalize_entry(item, source="builtin")
                    for rec in normalized_list:
                        key = (
                            rec["id"].upper(),
                            rec["ecosystem"].lower(),
                            rec["package"].lower(),
                        )
                        cves_by_key[key] = rec
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                logger.warning("Failed to load built-in CVE seed: %s", type(exc).__name__)

        # 3. User-imported OSV bundles
        bundles: list[dict[str, Any]] = []
        bundles_dir = self._bundles_dir
        with bundle_lock:
            if bundles_dir.is_dir() and not bundles_dir.is_symlink():
                try:
                    resolved_bundles = bundles_dir.resolve(strict=True)
                    entries = sorted(bundles_dir.iterdir(), key=lambda p: p.name)
                except OSError as exc:
                    logger.warning(
                        "Failed to inspect imported vuln_db bundles: %s", type(exc).__name__
                    )
                    entries = []
                for entry in entries:
                    try:
                        if not entry.is_dir() or entry.is_symlink():
                            continue
                        if not bundle_id_re.fullmatch(entry.name):
                            continue
                        resolved_entry = entry.resolve(strict=True)
                        if not resolved_entry.is_relative_to(resolved_bundles):
                            continue
                        manifest_path = resolved_entry / "manifest.json"
                        advisories_path = resolved_entry / "advisories.json"
                        if not manifest_path.is_file() or not advisories_path.is_file():
                            continue
                        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                        advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        continue
                    if not isinstance(manifest, dict) or not isinstance(advisories, list):
                        continue
                    bundles.append(
                        {
                            "id": str(manifest.get("id") or entry.name),
                            "filename": str(manifest.get("filename") or "bundle.json"),
                            "sha256": str(manifest.get("sha256") or ""),
                            "entry_count": int(manifest.get("entry_count") or len(advisories)),
                            "imported_at": str(manifest.get("imported_at") or ""),
                        }
                    )
                    for item in advisories:
                        normalized_list, _ = normalize_entry(item, source="imported")
                        for rec in normalized_list:
                            key = (
                                rec["id"].upper(),
                                rec["ecosystem"].lower(),
                                rec["package"].lower(),
                            )
                            cves_by_key[key] = rec

        # 4. Optional private pack overlay (never exposes pack filesystem path)
        active_pack = self._explicit_pack if self._explicit_pack is not None else load_pack_fn()
        if active_pack.loaded:
            for rec in load_patterns(active_pack.external_vuln_patterns(), source="pack"):
                patterns_by_id[rec["id"]] = rec
            for item in active_pack.external_vuln_cves():
                normalized_list, _ = normalize_entry(item, source="pack")
                for rec in normalized_list:
                    key = (
                        rec["id"].upper(),
                        rec["ecosystem"].lower(),
                        rec["package"].lower(),
                    )
                    cves_by_key[key] = rec

        self._patterns = sorted(
            patterns_by_id.values(),
            key=lambda p: (-sev_rank.get(p["severity"], 0), p["id"]),
        )
        self._cves = sorted(
            cves_by_key.values(),
            key=lambda c: (
                -sev_rank.get(c["severity"], 0),
                -(c["cvss"] if c.get("cvss") is not None else -1.0),
                c["id"],
            ),
        )
        self._bundles = sorted(bundles, key=lambda b: b.get("imported_at", ""), reverse=True)

    def all_patterns(self) -> list[dict[str, Any]]:
        return list(self._patterns)

    def all_cves(self) -> list[dict[str, Any]]:
        return list(self._cves)

    def import_osv_bundle(self, payload: bytes, filename: str) -> dict[str, Any]:
        """Validate, stage atomically, and persist an OSV/CVE JSON or ZIP bundle."""
        safe_name_fn = _store_attr("_safe_bundle_filename", _safe_bundle_filename)
        parse_payload_fn = _store_attr("_parse_bundle_payload", _parse_bundle_payload)
        bundle_lock = _store_attr("_BUNDLE_LOCK", _BUNDLE_LOCK)

        safe_name = safe_name_fn(filename)
        advisories, skipped_count = parse_payload_fn(payload, safe_name)
        digest = hashlib.sha256(payload).hexdigest()
        bundle_id = f"b-{digest[:16]}"
        imported_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        manifest = {
            "id": bundle_id,
            "filename": safe_name,
            "sha256": digest,
            "entry_count": len(advisories),
            "imported_at": imported_at,
        }

        with bundle_lock:
            bundles_dir = self._bundles_dir
            bundles_dir.mkdir(parents=True, exist_ok=True)
            staging_dir = Path(tempfile.mkdtemp(prefix=".tmp-", dir=bundles_dir))
            backup_dir: Path | None = None
            target_dir = bundles_dir / bundle_id
            try:
                (staging_dir / "advisories.json").write_text(
                    json.dumps(advisories, ensure_ascii=False), encoding="utf-8"
                )
                (staging_dir / "manifest.json").write_text(
                    json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
                )
                if target_dir.exists():
                    backup_dir = (
                        bundles_dir / f".bak-{bundle_id}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
                    )
                    os.replace(target_dir, backup_dir)
                os.replace(staging_dir, target_dir)
                if backup_dir is not None:
                    shutil.rmtree(backup_dir, ignore_errors=True)
            except Exception:
                if backup_dir is not None and backup_dir.exists() and not target_dir.exists():
                    os.replace(backup_dir, target_dir)
                if staging_dir.exists():
                    shutil.rmtree(staging_dir, ignore_errors=True)
                raise

            self._reload()
        return {
            "bundle": manifest,
            "imported_count": len(advisories),
            "skipped_count": skipped_count,
        }

    def delete_bundle(self, bundle_id: str) -> bool:
        """Delete a user-imported bundle by validated ID (path-traversal safe)."""
        bundle_id_re = _store_attr("_BUNDLE_ID_RE", _BUNDLE_ID_RE)
        bundle_lock = _store_attr("_BUNDLE_LOCK", _BUNDLE_LOCK)

        if not isinstance(bundle_id, str) or not bundle_id_re.fullmatch(bundle_id):
            return False
        with bundle_lock:
            bundles_dir = self._bundles_dir
            if not bundles_dir.is_dir() or bundles_dir.is_symlink():
                return False
            target = bundles_dir / bundle_id
            if not target.exists() or target.is_symlink():
                return False
            try:
                resolved_root = bundles_dir.resolve(strict=True)
                resolved_target = target.resolve(strict=True)
            except OSError:
                return False
            if not resolved_target.is_relative_to(resolved_root) or not resolved_target.is_dir():
                return False
            shutil.rmtree(resolved_target)
            self._reload()
            return True

    def stats(self) -> dict[str, Any]:
        """Return sanitized aggregate DB stats with zero host filesystem paths."""
        return compute_stats(self._patterns, self._cves, self._bundles)

    def search_patterns(
        self,
        q: str = "",
        language: str = "",
        cwe: str = "",
        severity: str = "",
        category: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        return _search_patterns_impl(
            self._patterns,
            q=q,
            language=language,
            cwe=cwe,
            severity=severity,
            category=category,
            limit=limit,
            offset=offset,
        )

    def search_cves(
        self,
        q: str = "",
        ecosystem: str = "",
        package: str = "",
        severity: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        return _search_cves_impl(
            self._cves,
            q=q,
            ecosystem=ecosystem,
            package=package,
            severity=severity,
            limit=limit,
            offset=offset,
        )

    def match_knowledge_cards(
        self,
        languages: tuple[str, ...] | list[str] = (),
        frameworks: tuple[str, ...] | list[str] = (),
        cwes: tuple[str, ...] | list[str] = (),
        limit: int = 12,
    ) -> list[dict[str, Any]]:
        """Return compact vulnerability KB cards prioritized for prompts and recon modeling."""
        return _match_knowledge_cards_impl(
            self._patterns,
            languages=languages,
            frameworks=frameworks,
            cwes=cwes,
            limit=limit,
        )
