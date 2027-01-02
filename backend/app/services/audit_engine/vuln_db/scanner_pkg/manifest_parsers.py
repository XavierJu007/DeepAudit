"""Manifest and lockfile parsers for offline dependency CVE scanning."""

from __future__ import annotations

import json
import re
import tomllib
from collections.abc import Callable
from typing import Any

import yaml
from defusedxml import ElementTree as _SafeET

from .common import _scan_attr
from .versions import _parse_version, _ParsedVersion

SafeET: Any = _SafeET

_REQ_PIN_RE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]+\])?\s*==\s*([A-Za-z0-9._+!-]+)"
)
_GO_MOD_REQ_RE = re.compile(r"^\s*([^\s]+)\s+(v?[0-9][^\s]*)\s*(?://.*)?$")
_MAVEN_PROP_RE = re.compile(r"\$\{([^}]+)\}")
_YARN_HEADER_RE = re.compile(r'^"?([^"\s@][^"]*?)@[^":,]+')
_YARN_VERSION_RE = re.compile(r'^\s+version(?:\s+"([^"]+)"|:\s*"?([^"\s]+)"?)')
_PNPM_KEY_RE = re.compile(r"^/?((?:@[^/]+/)?[^@(]+)@([^(:]+)")


def _parse_requirements_txt(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].split(";", 1)[0].strip()
        if not line or line.startswith("-"):
            continue
        match = _REQ_PIN_RE.match(line)
        if match:
            deps.append(("PyPI", match.group(1), match.group(2)))
    return deps


def _parse_pyproject_toml(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps
    raw_project = doc.get("project")
    project: dict[str, Any] = raw_project if isinstance(raw_project, dict) else {}
    raw_specs: list[Any] = []
    if isinstance(project.get("dependencies"), list):
        raw_specs.extend(project["dependencies"])
    opt = project.get("optional-dependencies")
    if isinstance(opt, dict):
        for group_list in opt.values():
            if isinstance(group_list, list):
                raw_specs.extend(group_list)
    for spec in raw_specs:
        if isinstance(spec, str):
            line = spec.split(";", 1)[0].strip()
            match = _REQ_PIN_RE.match(line)
            if match:
                deps.append(("PyPI", match.group(1), match.group(2)))

    poetry_deps = (
        doc.get("tool", {}).get("poetry", {}).get("dependencies")
        if isinstance(doc.get("tool"), dict)
        else None
    )
    if isinstance(poetry_deps, dict):
        parse_fn: Callable[[str], _ParsedVersion | None] = _scan_attr(
            "_parse_version", _parse_version
        )
        for pkg, spec in poetry_deps.items():
            if pkg.lower() == "python":
                continue
            ver = ""
            if isinstance(spec, str):
                ver = spec.strip()
            elif isinstance(spec, dict) and isinstance(spec.get("version"), str):
                ver = spec["version"].strip()
            if ver.startswith("=="):
                ver = ver[2:].strip()
            elif ver.startswith("="):
                ver = ver[1:].strip()
            if parse_fn(ver) is None:
                continue
            deps.append(("PyPI", pkg, ver))
    return deps


def _parse_package_lock_json(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return deps
    if not isinstance(doc, dict):
        return deps

    packages = doc.get("packages")
    if isinstance(packages, dict):
        for pkg_path, meta in packages.items():
            if not pkg_path or not isinstance(meta, dict):
                continue
            ver = meta.get("version")
            if not isinstance(ver, str) or not ver.strip():
                continue
            idx = pkg_path.rfind("node_modules/")
            if idx == -1:
                continue
            pkg_name = pkg_path[idx + len("node_modules/") :].strip()
            if pkg_name:
                deps.append(("npm", pkg_name, ver.strip()))

    def walk_v1(node: dict[str, Any]) -> None:
        raw_deps = node.get("dependencies")
        if not isinstance(raw_deps, dict):
            return
        for pkg_name, meta in raw_deps.items():
            if not isinstance(meta, dict):
                continue
            ver = meta.get("version")
            if (
                isinstance(ver, str)
                and ver.strip()
                and not ver.startswith(("file:", "git+", "http"))
            ):
                deps.append(("npm", pkg_name, ver.strip()))
            walk_v1(meta)

    if not packages:
        walk_v1(doc)
    return deps


def _parse_pnpm_lock_yaml(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return deps
    if not isinstance(doc, dict):
        return deps
    packages = doc.get("packages")
    if not isinstance(packages, dict):
        return deps
    for raw_key in packages:
        if not isinstance(raw_key, str):
            continue
        match = _PNPM_KEY_RE.match(raw_key.strip())
        if match:
            deps.append(("npm", match.group(1), match.group(2)))
    return deps


def _parse_yarn_lock(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    current_pkg: str | None = None
    for raw_line in text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        if not raw_line[0].isspace():
            header_first = raw_line.split(",", 1)[0].strip()
            # Handle Yarn Berry '@scope/pkg@npm:^1.0.0:' and classic '"pkg@^1.0.0":'
            header_first = header_first.rstrip(":").strip('"')
            if header_first.startswith("@"):
                at_idx = header_first.find("@", 1)
                current_pkg = header_first[:at_idx] if at_idx > 1 else None
            else:
                match = _YARN_HEADER_RE.match(header_first)
                current_pkg = match.group(1) if match else header_first.split("@", 1)[0]
            continue
        if current_pkg:
            vm = _YARN_VERSION_RE.match(raw_line)
            if vm:
                ver = (vm.group(1) or vm.group(2) or "").strip()
                if ver:
                    deps.append(("npm", current_pkg, ver))
                current_pkg = None
    return deps


def _parse_go_mod(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    in_require = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if in_require:
            if line == ")":
                in_require = False
                continue
            match = _GO_MOD_REQ_RE.match(line)
            if match:
                deps.append(("Go", match.group(1), match.group(2)))
        elif line.startswith("require "):
            rest = line[len("require ") :].strip()
            match = _GO_MOD_REQ_RE.match(rest)
            if match:
                deps.append(("Go", match.group(1), match.group(2)))
    return deps


def _strip_xml_ns(tag: str) -> str:
    return tag.split("}", 1)[1] if "}" in tag else tag


def _parse_pom_xml(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        safe_et = _scan_attr("SafeET", SafeET)
        root = safe_et.fromstring(text)
    except Exception:
        return deps

    strip_ns: Callable[[str], str] = _scan_attr("_strip_xml_ns", _strip_xml_ns)
    props: dict[str, str] = {}
    for elem in root.iter():
        if strip_ns(elem.tag) == "properties":
            for child in elem:
                val = (child.text or "").strip()
                if val:
                    props[strip_ns(child.tag)] = val

    def resolve_prop(val: str) -> str:
        return _MAVEN_PROP_RE.sub(lambda m: props.get(m.group(1), m.group(0)), val).strip()

    for elem in root.iter():
        if strip_ns(elem.tag) != "dependency":
            continue
        fields: dict[str, str] = {}
        for child in elem:
            fields[strip_ns(child.tag)] = (child.text or "").strip()
        group_id = resolve_prop(fields.get("groupId", ""))
        artifact_id = resolve_prop(fields.get("artifactId", ""))
        version = resolve_prop(fields.get("version", ""))
        if group_id and artifact_id and version and "${" not in version:
            deps.append(("Maven", f"{group_id}:{artifact_id}", version))
    return deps


def _parse_cargo_lock(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return deps
    packages = doc.get("package")
    if isinstance(packages, list):
        for pkg in packages:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            ver = pkg.get("version")
            if isinstance(name, str) and isinstance(ver, str) and name.strip() and ver.strip():
                deps.append(("crates.io", name.strip(), ver.strip()))
    return deps


def _parse_composer_lock(text: str) -> list[tuple[str, str, str]]:
    deps: list[tuple[str, str, str]] = []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return deps
    if not isinstance(doc, dict):
        return deps
    for section in ("packages", "packages-dev"):
        entries = doc.get(section)
        if not isinstance(entries, list):
            continue
        for pkg in entries:
            if not isinstance(pkg, dict):
                continue
            name = pkg.get("name")
            ver = pkg.get("version")
            if isinstance(name, str) and isinstance(ver, str) and name.strip() and ver.strip():
                deps.append(("Packagist", name.strip(), ver.strip()))
    return deps


_MANIFEST_PARSERS: dict[str, Callable[[str], list[tuple[str, str, str]]]] = {
    "requirements.txt": _parse_requirements_txt,
    "pyproject.toml": _parse_pyproject_toml,
    "package-lock.json": _parse_package_lock_json,
    "pnpm-lock.yaml": _parse_pnpm_lock_yaml,
    "yarn.lock": _parse_yarn_lock,
    "go.mod": _parse_go_mod,
    "pom.xml": _parse_pom_xml,
    "Cargo.lock": _parse_cargo_lock,
    "composer.lock": _parse_composer_lock,
}
