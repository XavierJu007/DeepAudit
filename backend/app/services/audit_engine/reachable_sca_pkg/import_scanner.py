"""Ecosystem coordinate mapping and import/call extraction (CodeIndex + regex fallback)."""

from __future__ import annotations

import os
import re
from collections import defaultdict
from pathlib import Path, PurePosixPath
from typing import Any

from app.services.audit_engine.scale_scheduler import prioritize_repo_files

from .constants_and_models import (
    _EXT_TO_LANG,
    _GO_BLOCK_ENTRY_RE,
    _GO_BLOCK_START_RE,
    _GO_SINGLE_IMPORT_RE,
    _JAVA_IMPORT_RE,
    _JS_BARE_IMPORT_RE,
    _JS_DYN_IMPORT_RE,
    _JS_IMPORT_FROM_RE,
    _JS_REQUIRE_RE,
    _MAVEN_IMPORT_ALIASES,
    _MAX_SOURCE_FILES,
    _PACKAGIST_IMPORT_ALIASES,
    _PHP_USE_RE,
    _PY_FROM_RE,
    _PY_IMPORT_RE,
    _PYPI_IMPORT_ALIASES,
    _RUST_EXTERN_RE,
    _RUST_USE_RE,
    _SKIP_DIRS,
    _CallSite,
    _ImportHit,
    _is_comment_line,
    _is_test_path,
    _read_lines_safe,
    _safe_rel,
)


def _infer_ecosystem(cve: dict[str, Any]) -> str:
    raw = str(cve.get("ecosystem") or "").strip().lower()
    if raw in {"pypi", "python"}:
        return "pypi"
    if raw in {"npm", "node", "javascript", "typescript"}:
        return "npm"
    if raw in {"maven", "java", "gradle"}:
        return "maven"
    if raw in {"go", "golang"}:
        return "go"
    if raw in {"packagist", "composer", "php"}:
        return "packagist"
    if raw in {"crates.io", "cargo", "rust"}:
        return "crates.io"

    manifest = PurePosixPath(str(cve.get("manifest_path") or "")).name.lower()
    if manifest in {"requirements.txt", "pyproject.toml", "pipfile", "poetry.lock"}:
        return "pypi"
    if manifest in {"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml"}:
        return "npm"
    if manifest in {"pom.xml", "build.gradle", "build.gradle.kts"}:
        return "maven"
    if manifest in {"go.mod", "go.sum"}:
        return "go"
    if manifest in {"composer.json", "composer.lock"}:
        return "packagist"
    if manifest in {"cargo.toml", "cargo.lock"}:
        return "crates.io"

    pkg = str(cve.get("package") or "").strip()
    if ":" in pkg:
        return "maven"
    if pkg.startswith(("github.com/", "golang.org/", "gopkg.in/", "google.golang.org/", "go.")):
        return "go"
    if pkg.startswith("@"):
        return "npm"
    return "pypi"


def _package_import_prefixes(ecosystem: str, package: str) -> tuple[str, ...]:
    """Map ecosystem + package coordinate to candidate source import prefixes."""
    pkg = package.strip()
    if not pkg:
        return ()

    if ecosystem == "pypi":
        norm = re.sub(r"[-_.]+", "-", pkg).lower()
        if norm in _PYPI_IMPORT_ALIASES:
            return _PYPI_IMPORT_ALIASES[norm]
        underscored = re.sub(r"[-.]+", "_", pkg.lower())
        candidates = [underscored]
        if "." in pkg:
            candidates.append(pkg.lower())
        return tuple(dict.fromkeys(candidates))

    if ecosystem == "maven":
        key = pkg.lower()
        if key in _MAVEN_IMPORT_ALIASES:
            return _MAVEN_IMPORT_ALIASES[key]
        if ":" in pkg:
            group_id, artifact_id = (p.strip() for p in pkg.split(":", 1))
        else:
            group_id, artifact_id = pkg, ""
        prefixes: list[str] = []
        art_clean = re.sub(r"[-_]+", ".", artifact_id.lower()).strip(".")
        if group_id and artifact_id:
            if group_id.lower() == "org.springframework" and artifact_id.lower().startswith(
                "spring-"
            ):
                sub = artifact_id.lower()[len("spring-") :].replace("-", ".")
                prefixes.append(f"org.springframework.{sub}")
            group_parts = [p for p in group_id.split(".") if p]
            art_tokens = [t for t in re.split(r"[-_.]+", artifact_id.lower()) if t]
            if art_tokens and art_tokens[0] == group_parts[-1].lower():
                prefixes.append(group_id)
                if len(art_tokens) > 1:
                    prefixes.append(f"{group_id}.{'.'.join(art_tokens[1:])}")
            else:
                if art_clean:
                    prefixes.append(f"{group_id}.{art_clean}")
                if len(group_parts) >= 3:
                    prefixes.append(group_id)
        elif group_id:
            prefixes.append(group_id)
        return tuple(dict.fromkeys(prefixes))

    if ecosystem == "npm":
        return (pkg,)

    if ecosystem == "go":
        return (pkg,)

    if ecosystem == "packagist":
        key = pkg.lower()
        if key in _PACKAGIST_IMPORT_ALIASES:
            return _PACKAGIST_IMPORT_ALIASES[key]
        if "/" in pkg:
            vendor, name = pkg.split("/", 1)
            v_clean = "".join(part.capitalize() for part in re.split(r"[-_]+", vendor) if part)
            n_clean = "".join(part.capitalize() for part in re.split(r"[-_]+", name) if part)
            out = [f"{v_clean}\\{n_clean}"]
            if vendor.lower() == name.lower():
                out.append(v_clean)
            return tuple(dict.fromkeys(out))
        return (pkg,)

    if ecosystem == "crates.io":
        return (pkg.replace("-", "_"),)

    return (pkg,)


def _import_matches_prefix(ecosystem: str, imported_module: str, prefixes: tuple[str, ...]) -> bool:
    mod = imported_module.strip()
    if not mod or not prefixes:
        return False

    if ecosystem == "pypi":
        mod_l = mod.lower()
        for pref in prefixes:
            p = pref.lower()
            if mod_l == p or mod_l.startswith(p + "."):
                return True
        return False

    if ecosystem == "maven":
        mod_clean = mod.removesuffix(".*")
        for pref in prefixes:
            if mod_clean == pref or mod_clean.startswith(pref + "."):
                return True
        return False

    if ecosystem == "npm":
        for pref in prefixes:
            if mod == pref or mod.startswith(pref + "/"):
                return True
        return False

    if ecosystem == "go":
        for pref in prefixes:
            if mod == pref or mod.startswith(pref + "/"):
                return True
        return False

    if ecosystem == "packagist":
        mod_norm = mod.lstrip("\\").replace("/", "\\").lower()
        for pref in prefixes:
            p = pref.lstrip("\\").replace("/", "\\").lower()
            if mod_norm == p or mod_norm.startswith(p + "\\"):
                return True
        return False

    if ecosystem == "crates.io":
        mod_norm = mod.lstrip(":")
        for pref in prefixes:
            if mod_norm == pref or mod_norm.startswith(pref + "::"):
                return True
        return False

    return False


def _go_default_ident(import_path: str) -> list[str]:
    clean = re.sub(r"/v\d+$", "", import_path.strip().rstrip("/"))
    tail = clean.rsplit("/", 1)[-1]
    tail = re.sub(r"\.v\d+$", "", tail)
    if not tail:
        return []
    candidates = [tail]
    if "-" in tail:
        parts = [p for p in tail.split("-") if p and p.lower() != "go"]
        if parts:
            candidates.append(parts[-1])
            candidates.append(parts[0])
    return [c for c in dict.fromkeys(candidates) if re.match(r"^[A-Za-z_]\w*$", c)]


def _local_identifiers_for_import(hit: _ImportHit, ecosystem: str) -> tuple[list[str], bool]:
    """Return ``(local_identifiers, is_wildcard)`` bound by an import record."""
    if ecosystem == "go":
        if hit.alias == "_":
            return [], False
        if hit.alias == ".":
            return [], True
        if hit.alias and re.match(r"^[A-Za-z_]\w*$", hit.alias):
            return [hit.alias], False
        return _go_default_ident(hit.imported_module), False

    if hit.imported_name == "*" and not hit.alias:
        return [], True

    if hit.alias and re.match(r"^[A-Za-z_$][\w$]*$", hit.alias):
        return [hit.alias], False

    if hit.imported_name and hit.imported_name not in {"*", "default"}:
        tail = hit.imported_name.rsplit(".", 1)[-1].rsplit("\\", 1)[-1].rsplit("::", 1)[-1]
        if re.match(r"^[A-Za-z_$][\w$]*$", tail):
            return [tail], False

    if ecosystem == "pypi" and hit.imported_module:
        # `import foo.bar` binds `foo` in Python; also allow `foo.bar`.
        root_ident = hit.imported_module.split(".", 1)[0]
        if re.match(r"^[A-Za-z_]\w*$", root_ident):
            return [root_ident], False

    if ecosystem == "crates.io" and hit.imported_module:
        tail = hit.imported_module.rsplit("::", 1)[-1]
        if tail == "*":
            return [], True
        if re.match(r"^[A-Za-z_]\w*$", tail):
            return [tail], False

    return [], False


def _extract_imports_regex(rel_path: str, language: str, lines: list[str]) -> list[_ImportHit]:
    hits: list[_ImportHit] = []
    in_go_import_block = False

    for idx, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or _is_comment_line(language, line):
            continue

        if language == "python":
            if m := _PY_FROM_RE.match(line):
                mod = m.group(1)
                raw_names = m.group(2).split("#", 1)[0].strip().strip("()")
                if raw_names == "*":
                    hits.append(_ImportHit(rel_path, language, mod, "*", None, idx))
                else:
                    for part in raw_names.split(","):
                        item = part.strip()
                        if not item:
                            continue
                        if " as " in item:
                            name, alias = (p.strip() for p in item.split(" as ", 1))
                        else:
                            name, alias = item, None
                        hits.append(_ImportHit(rel_path, language, mod, name, alias, idx))
            elif m := _PY_IMPORT_RE.match(line):
                raw_mods = m.group(1).split("#", 1)[0].strip()
                for part in raw_mods.split(","):
                    item = part.strip()
                    if not item:
                        continue
                    if " as " in item:
                        mod, alias = (p.strip() for p in item.split(" as ", 1))
                    else:
                        mod, alias = item, None
                    hits.append(_ImportHit(rel_path, language, mod, None, alias, idx))

        elif language in {"javascript", "typescript"}:
            if m := _JS_IMPORT_FROM_RE.match(line):
                clause, mod = m.group(1).strip(), m.group(2).strip()
                if clause.startswith("* as "):
                    hits.append(_ImportHit(rel_path, language, mod, "*", clause[5:].strip(), idx))
                elif "{" in clause and "}" in clause:
                    before = clause.split("{", 1)[0].strip().rstrip(",").strip()
                    if before and re.match(r"^[A-Za-z_$][\w$]*$", before):
                        hits.append(_ImportHit(rel_path, language, mod, "default", before, idx))
                    inside = clause.split("{", 1)[1].split("}", 1)[0]
                    for part in inside.split(","):
                        item = part.strip()
                        if not item:
                            continue
                        if " as " in item:
                            name, alias = (p.strip() for p in item.split(" as ", 1))
                        else:
                            name, alias = item, None
                        hits.append(_ImportHit(rel_path, language, mod, name, alias, idx))
                elif re.match(r"^[A-Za-z_$][\w$]*$", clause):
                    hits.append(_ImportHit(rel_path, language, mod, "default", clause, idx))
                else:
                    hits.append(_ImportHit(rel_path, language, mod, None, None, idx))
            elif m := _JS_BARE_IMPORT_RE.match(line):
                hits.append(_ImportHit(rel_path, language, m.group(1).strip(), None, None, idx))
            for m in _JS_REQUIRE_RE.finditer(line):
                binding, mod = (m.group(1) or "").strip(), m.group(2).strip()
                if binding.startswith("{") and binding.endswith("}"):
                    for part in binding[1:-1].split(","):
                        item = part.strip()
                        if not item:
                            continue
                        if ":" in item:
                            name, alias = (p.strip() for p in item.split(":", 1))
                        else:
                            name, alias = item, None
                        hits.append(_ImportHit(rel_path, language, mod, name, alias, idx))
                elif binding:
                    hits.append(_ImportHit(rel_path, language, mod, None, binding, idx))
                else:
                    hits.append(_ImportHit(rel_path, language, mod, None, None, idx))
            for m in _JS_DYN_IMPORT_RE.finditer(line):
                hits.append(_ImportHit(rel_path, language, m.group(1).strip(), None, None, idx))

        elif language in {"java", "kotlin"}:
            if m := _JAVA_IMPORT_RE.match(line):
                path = m.group(1)
                if path.endswith(".*"):
                    hits.append(_ImportHit(rel_path, language, path, "*", None, idx))
                else:
                    tail = path.rsplit(".", 1)[-1]
                    hits.append(_ImportHit(rel_path, language, path, tail, None, idx))

        elif language == "go":
            if in_go_import_block:
                if stripped.startswith(")"):
                    in_go_import_block = False
                    continue
                if m := _GO_BLOCK_ENTRY_RE.match(line):
                    hits.append(_ImportHit(rel_path, language, m.group(2), None, m.group(1), idx))
            elif _GO_BLOCK_START_RE.match(line):
                in_go_import_block = True
            elif m := _GO_SINGLE_IMPORT_RE.match(line):
                hits.append(_ImportHit(rel_path, language, m.group(2), None, m.group(1), idx))

        elif language == "php":
            if m := _PHP_USE_RE.match(line):
                path = m.group(1)
                alias = m.group(2)
                tail = path.rsplit("\\", 1)[-1]
                hits.append(_ImportHit(rel_path, language, path, tail, alias, idx))

        elif language == "rust":
            if m := _RUST_EXTERN_RE.match(line):
                crate = m.group(1)
                alias = m.group(2)
                hits.append(_ImportHit(rel_path, language, crate, crate, alias, idx))
            elif m := _RUST_USE_RE.match(line):
                expr = m.group(1).strip()
                if "{" in expr and "}" in expr:
                    prefix = expr.split("{", 1)[0].rstrip(":")
                    inside = expr.split("{", 1)[1].split("}", 1)[0]
                    for part in inside.split(","):
                        item = part.strip()
                        if not item:
                            continue
                        if " as " in item:
                            name, alias = (p.strip() for p in item.split(" as ", 1))
                        else:
                            name, alias = item, None
                        full = f"{prefix}::{name}" if prefix else name
                        hits.append(_ImportHit(rel_path, language, full, name, alias, idx))
                else:
                    if " as " in expr:
                        path, alias = (p.strip() for p in expr.split(" as ", 1))
                    else:
                        path, alias = expr, None
                    tail = path.rsplit("::", 1)[-1]
                    hits.append(_ImportHit(rel_path, language, path, tail, alias, idx))

    return hits


def _load_imports_and_calls_from_code_index(
    code_index: Any,
    root: Path,
) -> tuple[list[_ImportHit], dict[str, list[_CallSite]]] | None:
    db = getattr(code_index, "_db", None)
    if db is None:
        return None
    try:
        import_rows = db.execute(
            """
            SELECT i.file_path, f.language, i.imported_module, i.imported_name, i.alias, i.line
            FROM imports i
            JOIN files f ON f.file_path = i.file_path
            WHERE f.is_test = 0 AND f.language IS NOT NULL
            """
        ).fetchall()
        call_rows = db.execute(
            """
            SELECT e.caller_file, e.callee_name, e.callee_qualifier, e.line, e.caller_symbol_id
            FROM call_edges e
            JOIN files f ON f.file_path = e.caller_file
            WHERE f.is_test = 0 AND f.language IS NOT NULL
            """
        ).fetchall()
    except Exception:
        return None

    imports: list[_ImportHit] = []
    for row in import_rows:
        rel = _safe_rel(row["file_path"], root)
        if not rel or _is_test_path(rel):
            continue
        mod = str(row["imported_module"] or "").strip()
        if not mod:
            continue
        imports.append(
            _ImportHit(
                file_path=rel,
                language=str(row["language"] or "").lower(),
                imported_module=mod,
                imported_name=str(row["imported_name"]) if row["imported_name"] else None,
                alias=str(row["alias"]) if row["alias"] else None,
                line=max(1, int(row["line"] or 1)),
            )
        )

    calls_by_file: dict[str, list[_CallSite]] = defaultdict(list)
    for row in call_rows:
        rel = _safe_rel(row["caller_file"], root)
        if not rel or _is_test_path(rel):
            continue
        cname = str(row["callee_name"] or "").strip()
        if not cname:
            continue
        calls_by_file[rel].append(
            _CallSite(
                callee_name=cname,
                callee_qualifier=str(row["callee_qualifier"]) if row["callee_qualifier"] else None,
                line=max(1, int(row["line"] or 1)),
                caller_symbol_id=str(row["caller_symbol_id"]) if row["caller_symbol_id"] else None,
            )
        )
    return imports, calls_by_file


def _scan_imports_from_disk(
    root: Path,
    root_resolved: Path,
    needed_langs: set[str],
    file_cache: dict[str, list[str] | None],
) -> list[_ImportHit]:
    if not root_resolved.is_dir():
        return []
    candidates: list[tuple[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for fname in sorted(filenames):
            lang = _EXT_TO_LANG.get(PurePosixPath(fname).suffix.lower())
            if not lang or (needed_langs and lang not in needed_langs):
                continue
            fpath = current / fname
            try:
                rel = fpath.relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            if _is_test_path(rel):
                continue
            candidates.append((rel, lang))

    imports: list[_ImportHit] = []
    for rel, lang in prioritize_repo_files(candidates, max_files=_MAX_SOURCE_FILES):
        lines = _read_lines_safe(root, root_resolved, rel, file_cache)
        if lines is None:
            continue
        imports.extend(_extract_imports_regex(rel, lang, lines))
    return imports
