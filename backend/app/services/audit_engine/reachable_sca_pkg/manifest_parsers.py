"""Dependency manifest and lockfile parsers (Maven, Gradle, Go, npm, pnpm, Yarn, PyPI)."""

from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from xml.parsers import expat

from .constants_and_models import (
    _MAX_MANIFEST_BYTES,
    _MAX_MANIFEST_FILES,
    _SKIP_DIRS,
    _is_test_path,
    _read_text_safe,
)

_MAVEN_PROP_RE = re.compile(r"\$\{([^}]+)\}")
_REQ_SPEC_RE = re.compile(
    r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?(?:\s*(?:===|==|>=|<=|~=|!=|>|<)\s*([A-Za-z0-9.*+!_-]+))?"
)
_GO_MOD_REQ_RE = re.compile(r"^([^\s/]+(?:/[^\s]+)*)\s+(v[^\s]+)")
_GO_SUM_LINE_RE = re.compile(r"^(\S+)\s+(\S+)\s+\S+$")
_GRADLE_LOCK_RE = re.compile(r"^([^#=\s:]+):([^#=\s:]+):([^#=\s=]+)=")
_YARN_VERSION_RE = re.compile(r"""^\s+version(?::\s*|\s+)(?:"([^"]+)"|'([^']+)'|(\S+))\s*$""")


@dataclass(frozen=True)
class _DependencyRecord:
    ecosystem: str
    name: str
    version: str
    manifest_path: str
    is_transitive: bool


def _normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _strip_xml_tag(tag: str) -> str:
    if "}" in tag:
        tag = tag.split("}", 1)[1]
    if ":" in tag:
        tag = tag.rsplit(":", 1)[1]
    return tag


def _parse_pom_xml_raw(text: str) -> tuple[dict[str, str], list[tuple[str, str, str, bool]]]:
    """Parse Maven pom.xml via stdlib expat with DTD/entity declarations rejected."""
    props: dict[str, str] = {}
    raw_deps: list[tuple[str, str, str, bool]] = []
    stack: list[str] = []
    text_buf: list[str] = []
    dep_fields: dict[str, str] | None = None
    dep_is_managed = False

    def _reject_dtd(*_args: Any) -> None:
        raise ValueError("DTD/entity declarations are disallowed")

    def _start(tag: str, _attrs: dict[str, str]) -> None:
        nonlocal dep_fields, dep_is_managed
        if len(stack) >= 64:
            raise ValueError("XML nesting limit exceeded")
        clean = _strip_xml_tag(tag)
        stack.append(clean)
        text_buf.clear()
        if clean == "dependency":
            dep_fields = {}
            dep_is_managed = "dependencyManagement" in stack

    def _chars(data: str) -> None:
        text_buf.append(data)

    def _end(tag: str) -> None:
        nonlocal dep_fields, dep_is_managed
        clean = _strip_xml_tag(tag)
        value = "".join(text_buf).strip()
        text_buf.clear()
        parent = stack[-2] if len(stack) >= 2 else ""

        if value:
            if parent == "properties" and len(stack) == 3 and stack[0] == "project":
                props[clean] = value
            elif parent == "project" and len(stack) == 2 and clean in {"groupId", "version"}:
                props.setdefault(f"project.{clean}", value)
            elif (
                dep_fields is not None
                and parent == "dependency"
                and clean
                in {
                    "groupId",
                    "artifactId",
                    "version",
                    "scope",
                }
            ):
                dep_fields[clean] = value

        if clean == "dependency" and dep_fields is not None:
            scope = dep_fields.get("scope", "").lower()
            if scope != "test":
                gid = dep_fields.get("groupId", "")
                aid = dep_fields.get("artifactId", "")
                ver = dep_fields.get("version", "")
                if gid and aid:
                    raw_deps.append((gid, aid, ver, dep_is_managed))
            dep_fields = None
            dep_is_managed = False

        if stack:
            stack.pop()

    parser = expat.ParserCreate()
    parser.StartDoctypeDeclHandler = _reject_dtd
    parser.EntityDeclHandler = _reject_dtd
    parser.UnparsedEntityDeclHandler = _reject_dtd
    parser.ExternalEntityRefHandler = lambda *_args: 0
    parser.StartElementHandler = _start
    parser.CharacterDataHandler = _chars
    parser.EndElementHandler = _end
    try:
        parser.Parse(text, True)
    except (expat.ExpatError, ValueError):
        return {}, []
    return props, raw_deps


def _resolve_maven_prop(value: str, props: dict[str, str]) -> str:
    resolved = value.strip()
    for _ in range(2):
        if "${" not in resolved:
            break
        nxt = _MAVEN_PROP_RE.sub(lambda m: props.get(m.group(1), m.group(0)), resolved).strip()
        if nxt == resolved:
            break
        resolved = nxt
    return "" if "${" in resolved else resolved


def _parse_gradle_lockfile(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith("empty="):
            continue
        match = _GRADLE_LOCK_RE.match(line)
        if match:
            coord = f"{match.group(1)}:{match.group(2)}"
            deps.append(_DependencyRecord("maven", coord, match.group(3), rel_path, True))
    return deps


def _parse_go_mod(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    in_require = False
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("//"):
            continue
        is_indirect = "// indirect" in stripped
        code = stripped.split("//", 1)[0].strip()
        if not code:
            continue
        if code.startswith("require ("):
            in_require = True
            continue
        if in_require:
            if code == ")":
                in_require = False
                continue
            match = _GO_MOD_REQ_RE.match(code)
            if match:
                deps.append(
                    _DependencyRecord("go", match.group(1), match.group(2), rel_path, is_indirect)
                )
        elif code.startswith("require "):
            rest = code[len("require ") :].strip()
            match = _GO_MOD_REQ_RE.match(rest)
            if match:
                deps.append(
                    _DependencyRecord("go", match.group(1), match.group(2), rel_path, is_indirect)
                )
    return deps


def _parse_go_sum(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _GO_SUM_LINE_RE.match(line)
        if match:
            ver = match.group(2).removesuffix("/go.mod")
            deps.append(_DependencyRecord("go", match.group(1), ver, rel_path, True))
    return deps


def _parse_package_json(text: str, rel_path: str) -> list[_DependencyRecord]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(doc, dict):
        return []
    deps: list[_DependencyRecord] = []
    for section in ("dependencies", "optionalDependencies", "peerDependencies"):
        entries = doc.get(section)
        if not isinstance(entries, dict):
            continue
        for name, ver in entries.items():
            if isinstance(name, str) and name.strip():
                ver_s = ver.strip() if isinstance(ver, str) else ""
                deps.append(_DependencyRecord("npm", name.strip(), ver_s, rel_path, False))
    return deps


def _parse_package_lock_json(text: str, rel_path: str) -> list[_DependencyRecord]:
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(doc, dict):
        return []
    deps: list[_DependencyRecord] = []
    packages = doc.get("packages")
    if isinstance(packages, dict):
        raw_root_meta = packages.get("")
        root_meta = raw_root_meta if isinstance(raw_root_meta, dict) else {}
        direct_names: set[str] = set()
        for section in ("dependencies", "optionalDependencies", "peerDependencies"):
            entries = root_meta.get(section)
            if isinstance(entries, dict):
                direct_names.update(k for k in entries if isinstance(k, str))
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            idx = pkg_path.rfind("node_modules/")
            if idx == -1:
                continue
            pkg_name = pkg_path[idx + len("node_modules/") :].strip()
            ver = meta.get("version")
            ver_s = ver.strip() if isinstance(ver, str) else ""
            if pkg_name:
                is_direct = pkg_path == f"node_modules/{pkg_name}" and pkg_name in direct_names
                deps.append(_DependencyRecord("npm", pkg_name, ver_s, rel_path, not is_direct))
        return deps

    def _walk_v1(node: dict[str, Any]) -> None:
        raw_deps = node.get("dependencies")
        if not isinstance(raw_deps, dict):
            return
        for pkg_name, meta in raw_deps.items():
            if not isinstance(meta, dict):
                continue
            ver = meta.get("version")
            ver_s = (
                ver.strip()
                if isinstance(ver, str) and not ver.startswith(("file:", "git+", "http"))
                else ""
            )
            deps.append(_DependencyRecord("npm", str(pkg_name).strip(), ver_s, rel_path, True))
            _walk_v1(meta)

    _walk_v1(doc)
    return deps


def _parse_pnpm_pkg_key(raw_key: str) -> tuple[str, str] | None:
    key = raw_key.strip().rstrip(":").strip().strip("'\"")
    if not key:
        return None
    key = key.lstrip("/")
    if not key:
        return None
    # Strip peer dependency suffixes such as '(react@18.2.0)' or '_peer@1.0'.
    key = key.split("(", 1)[0]
    # pnpm v6/v9 format: pkg@ver or @scope/pkg@ver (distinguish from v5 pkg/ver_peer@ver)
    at_idx = key.find("@", 1 if key.startswith("@") else 0)
    if at_idx > 0:
        name = key[:at_idx].strip()
        is_valid_v6_name = "/" not in name if not name.startswith("@") else name.count("/") == 1
        if is_valid_v6_name:
            ver = key[at_idx + 1 :].split("_", 1)[0].strip()
            if name and ver:
                return name, ver
            return None
    # pnpm v5 format: pkg/ver or @scope/pkg/ver
    parts = key.split("/")
    if key.startswith("@") and len(parts) >= 3:
        return f"{parts[0]}/{parts[1]}", parts[2].split("_", 1)[0].strip()
    if not key.startswith("@") and len(parts) >= 2:
        return parts[0], parts[1].split("_", 1)[0].strip()
    return None


def _parse_pnpm_lock_yaml(text: str, rel_path: str) -> list[_DependencyRecord]:
    """Parse pnpm-lock.yaml (v5/v6/v9) using stdlib regex scanning (no YAML loader)."""
    deps: list[_DependencyRecord] = []
    in_packages = False
    entry_indent: int | None = None
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        if indent == 0:
            in_packages = stripped == "packages:"
            entry_indent = None
            continue
        if not in_packages:
            continue
        if entry_indent is None:
            entry_indent = indent
        if indent != entry_indent or not stripped.endswith(":"):
            continue
        parsed = _parse_pnpm_pkg_key(stripped)
        if parsed:
            deps.append(_DependencyRecord("npm", parsed[0], parsed[1], rel_path, True))
    return deps


def _parse_yarn_lock(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    current_pkg: str | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line[0].isspace():
            header_first = raw_line.split(",", 1)[0].strip().rstrip(":").strip("'\"")
            if header_first == "__metadata":
                current_pkg = None
                continue
            if header_first.startswith("@"):
                at_idx = header_first.find("@", 1)
                current_pkg = header_first[:at_idx] if at_idx > 1 else None
            elif "@" in header_first:
                current_pkg = header_first.split("@", 1)[0].strip() or None
            else:
                current_pkg = None
            continue
        if current_pkg:
            vm = _YARN_VERSION_RE.match(raw_line)
            if vm:
                ver = (vm.group(1) or vm.group(2) or vm.group(3) or "").strip()
                if ver:
                    deps.append(_DependencyRecord("npm", current_pkg, ver, rel_path, True))
                current_pkg = None
    return deps


def _parse_requirements_txt(text: str, rel_path: str) -> list[_DependencyRecord]:
    deps: list[_DependencyRecord] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQ_SPEC_RE.match(line)
        if match:
            name = _normalize_pypi_name(match.group(1))
            ver = (match.group(2) or "").strip()
            deps.append(_DependencyRecord("pypi", name, ver, rel_path, False))
    return deps


def _parse_toml_lock(text: str, rel_path: str, *, skip_virtual: bool) -> list[_DependencyRecord]:
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    packages = doc.get("package")
    if not isinstance(packages, list):
        return []
    deps: list[_DependencyRecord] = []
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        if skip_virtual and isinstance(pkg.get("source"), dict) and pkg["source"].get("virtual"):
            continue
        name = pkg.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        ver = pkg.get("version")
        ver_s = ver.strip() if isinstance(ver, str) else ""
        deps.append(_DependencyRecord("pypi", _normalize_pypi_name(name), ver_s, rel_path, True))
    return deps


def _is_supported_manifest(fname: str) -> bool:
    low = fname.lower()
    if low in {
        "pom.xml",
        "gradle.lockfile",
        "go.mod",
        "go.sum",
        "package.json",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "poetry.lock",
        "uv.lock",
    }:
        return True
    return low.startswith("requirements") and low.endswith(".txt")


def _scan_dependency_manifests(root: Path, root_resolved: Path) -> list[_DependencyRecord]:
    if not root_resolved.is_dir():
        return []

    records: list[_DependencyRecord] = []
    pom_entries: list[tuple[str, dict[str, str], list[tuple[str, str, str, bool]]]] = []
    shared_maven_props: dict[str, str] = {}
    scanned = 0

    for dirpath, dirnames, filenames in os.walk(root_resolved, topdown=True, followlinks=False):
        current = Path(dirpath)
        dirnames[:] = [
            d for d in sorted(dirnames) if d not in _SKIP_DIRS and not (current / d).is_symlink()
        ]
        for fname in sorted(filenames):
            if scanned >= _MAX_MANIFEST_FILES:
                break
            if not _is_supported_manifest(fname):
                continue
            fpath = current / fname
            try:
                rel = fpath.relative_to(root_resolved).as_posix()
            except ValueError:
                continue
            if _is_test_path(rel):
                continue
            text = _read_text_safe(root, root_resolved, rel, _MAX_MANIFEST_BYTES)
            if text is None:
                continue
            scanned += 1
            low = fname.lower()
            if low == "pom.xml":
                props, raw_deps = _parse_pom_xml_raw(text)
                pom_entries.append((rel, props, raw_deps))
                if rel == "pom.xml":
                    shared_maven_props = {**props, **shared_maven_props}
                else:
                    for k, v in props.items():
                        shared_maven_props.setdefault(k, v)
            elif low == "gradle.lockfile":
                records.extend(_parse_gradle_lockfile(text, rel))
            elif low == "go.mod":
                records.extend(_parse_go_mod(text, rel))
            elif low == "go.sum":
                records.extend(_parse_go_sum(text, rel))
            elif low == "package.json":
                records.extend(_parse_package_json(text, rel))
            elif low == "package-lock.json":
                records.extend(_parse_package_lock_json(text, rel))
            elif low == "pnpm-lock.yaml":
                records.extend(_parse_pnpm_lock_yaml(text, rel))
            elif low == "yarn.lock":
                records.extend(_parse_yarn_lock(text, rel))
            elif low == "poetry.lock":
                records.extend(_parse_toml_lock(text, rel, skip_virtual=False))
            elif low == "uv.lock":
                records.extend(_parse_toml_lock(text, rel, skip_virtual=True))
            elif low.startswith("requirements") and low.endswith(".txt"):
                records.extend(_parse_requirements_txt(text, rel))
        if scanned >= _MAX_MANIFEST_FILES:
            break

    # Resolve Maven properties after collecting parent/root pom.xml properties.
    for rel, props, raw_deps in pom_entries:
        merged_props = {**shared_maven_props, **props}
        for gid, aid, ver, is_managed in raw_deps:
            r_gid = _resolve_maven_prop(gid, merged_props) or gid
            r_aid = _resolve_maven_prop(aid, merged_props) or aid
            r_ver = _resolve_maven_prop(ver, merged_props)
            records.append(_DependencyRecord("maven", f"{r_gid}:{r_aid}", r_ver, rel, is_managed))

    # Deduplicate deterministically while preserving direct (is_transitive=False) precedence.
    dedup: dict[tuple[str, str, str, str], _DependencyRecord] = {}
    for rec in records:
        key = (rec.ecosystem, rec.name, rec.version, rec.manifest_path)
        prev = dedup.get(key)
        if prev is None or (prev.is_transitive and not rec.is_transitive):
            dedup[key] = rec
    return sorted(
        dedup.values(),
        key=lambda r: (r.ecosystem, r.name, r.version, r.manifest_path, r.is_transitive),
    )
