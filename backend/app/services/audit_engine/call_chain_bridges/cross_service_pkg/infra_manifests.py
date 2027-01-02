"""Docker Compose and Kubernetes manifest security scanner."""

from __future__ import annotations

import posixpath
import re
from pathlib import Path
from typing import Any

from . import _csb_attr
from .constants import (
    _COMPOSE_FILE_RE,
    _COMPOSE_HOST_NET_RE,
    _COMPOSE_PRIV_RE,
    _K8S_API_VERSION_RE,
    _K8S_CLUSTER_ADMIN_RE,
    _K8S_HOST_NET_RE,
    _K8S_HOST_PORT_RE,
    _K8S_INLINE_WILDCARD_VERBS_RE,
    _K8S_KIND_RE,
    _K8S_PATH_RE,
    _K8S_PRIV_RE,
    _K8S_SVC_PORT_RE,
    _K8S_SVC_TYPE_RE,
    _K8S_VERBS_HEADER_RE,
    _K8S_WILDCARD_ITEM_RE,
    _LOOPBACK_HOSTS,
    _SENSITIVE_INTERNAL_PORTS,
    MAX_INFRA_FINDINGS,
    MAX_MANIFEST_FILES,
    MAX_WALK_FILES,
)
from .repo_graph import _read_bounded_text, _walk_repo_files
from .text_utils import strip_comments_preserve_lines

_ASCII_PORT_RE = re.compile(r"^[0-9]{1,5}$")


def _parse_port_token(raw: str) -> int | None:
    """Parse a bounded ASCII decimal port token (1..65535), returning None otherwise."""
    if not _ASCII_PORT_RE.fullmatch(raw):
        return None
    port = int(raw)
    return port if 1 <= port <= 65535 else None


def _extract_exposed_compose_port(line_text: str) -> int | None:
    """Parse a Docker Compose short-form ``ports:`` list item; return sensitive exposed port or None."""
    sensitive_ports = _csb_attr("_SENSITIVE_INTERNAL_PORTS", _SENSITIVE_INTERNAL_PORTS)
    loopback_hosts = _csb_attr("_LOOPBACK_HOSTS", _LOOPBACK_HOSTS)

    m = re.match(r"""^\s*-\s*["']?([^"'\s#]+)["']?\s*$""", line_text)
    if not m:
        return None
    spec = m.group(1).strip()
    spec = re.sub(r"/(?:tcp|udp|sctp)$", "", spec, flags=re.I)

    # Check IPv6 bracket notation: [::1]:6379:6379 or [::]:6379:6379
    host_ip = ""
    rest = spec
    if spec.startswith("["):
        end_br = spec.find("]")
        if end_br > 0:
            host_ip = spec[: end_br + 1].lower()
            rest = spec[end_br + 1 :].lstrip(":")
    else:
        parts = spec.split(":")
        if len(parts) == 3:
            host_ip = parts[0].lower()
            rest = ":".join(parts[1:])
        elif len(parts) == 2 and not _ASCII_PORT_RE.fullmatch(parts[0]):
            # e.g. 127.0.0.1:6379 or 0.0.0.0:6379
            host_ip = parts[0].lower()
            rest = parts[1]

    if host_ip in loopback_hosts:
        return None

    port_nums: list[int] = []
    for token in rest.split(":"):
        base_tok = token.split("-", 1)[0].strip()
        port = _parse_port_token(base_tok)
        if port is not None:
            port_nums.append(port)
    for p in port_nums:
        if p in sensitive_ports:
            return p
    return None


def _scan_compose_manifest(
    rel: str, raw_lines: list[str], clean_lines: list[str]
) -> list[dict[str, Any]]:
    sensitive_ports = _csb_attr("_SENSITIVE_INTERNAL_PORTS", _SENSITIVE_INTERNAL_PORTS)
    loopback_hosts = _csb_attr("_LOOPBACK_HOSTS", _LOOPBACK_HOSTS)
    extract_exposed = _csb_attr("_extract_exposed_compose_port", _extract_exposed_compose_port)

    findings: list[dict[str, Any]] = []
    in_ports = False
    ports_indent = -1
    long_host_ip = ""
    long_port: int | None = None
    long_port_line = 0

    def _flush_long_port() -> None:
        nonlocal long_host_ip, long_port, long_port_line
        if (
            long_port is not None
            and long_port in sensitive_ports
            and long_host_ip.lower() not in loopback_hosts
        ):
            findings.append(
                {
                    "rule_id": "infra-exposed-sensitive-port",
                    "family": "docker_compose",
                    "severity": "high",
                    "cwe_id": "CWE-284",
                    "file_path": rel,
                    "line": long_port_line,
                    "title": f"Docker Compose exposes sensitive internal port {long_port}",
                    "snippet": raw_lines[long_port_line - 1].strip()[:160],
                    "detail": f"port={long_port}",
                }
            )
        long_host_ip = ""
        long_port = None
        long_port_line = 0

    for idx, clean in enumerate(clean_lines, 1):
        stripped = clean.strip()
        if not stripped:
            continue
        indent = len(clean) - len(clean.lstrip(" "))

        if in_ports and indent <= ports_indent and not stripped.startswith("-"):
            _flush_long_port()
            in_ports = False

        if re.match(r"^\s*ports\s*:\s*$", clean):
            _flush_long_port()
            in_ports = True
            ports_indent = indent
            continue

        if in_ports:
            if stripped.startswith("-"):
                _flush_long_port()
                short_port = extract_exposed(clean)
                if short_port is not None:
                    findings.append(
                        {
                            "rule_id": "infra-exposed-sensitive-port",
                            "family": "docker_compose",
                            "severity": "high",
                            "cwe_id": "CWE-284",
                            "file_path": rel,
                            "line": idx,
                            "title": f"Docker Compose exposes sensitive internal port {short_port}",
                            "snippet": raw_lines[idx - 1].strip()[:160],
                            "detail": f"port={short_port}",
                        }
                    )
                    continue
            hip_m = re.match(r"""^\s*-?\s*host_ip\s*:\s*["']?([^"'\s]+)["']?\s*$""", clean)
            if hip_m:
                long_host_ip = hip_m.group(1).strip()
            pub_m = re.match(
                r"""^\s*-?\s*(?:published|target)\s*:\s*["']?([0-9]{1,5})["']?\s*$""", clean
            )
            if pub_m:
                cand_port = _parse_port_token(pub_m.group(1))
                if cand_port is not None and cand_port in sensitive_ports:
                    long_port = cand_port
                    long_port_line = idx

        if _COMPOSE_PRIV_RE.match(clean):
            findings.append(
                {
                    "rule_id": "infra-privileged-container",
                    "family": "docker_compose",
                    "severity": "critical",
                    "cwe_id": "CWE-250",
                    "file_path": rel,
                    "line": idx,
                    "title": "Docker Compose container runs in privileged mode",
                    "snippet": raw_lines[idx - 1].strip()[:160],
                    "detail": "privileged=true",
                }
            )
        elif _COMPOSE_HOST_NET_RE.match(clean):
            findings.append(
                {
                    "rule_id": "infra-host-network",
                    "family": "docker_compose",
                    "severity": "high",
                    "cwe_id": "CWE-284",
                    "file_path": rel,
                    "line": idx,
                    "title": "Docker Compose service shares host network namespace",
                    "snippet": raw_lines[idx - 1].strip()[:160],
                    "detail": "network_mode=host",
                }
            )

    _flush_long_port()
    return findings


def _scan_k8s_manifest(
    rel: str, raw_lines: list[str], clean_lines: list[str]
) -> list[dict[str, Any]]:
    sensitive_ports = _csb_attr("_SENSITIVE_INTERNAL_PORTS", _SENSITIVE_INTERNAL_PORTS)
    findings: list[dict[str, Any]] = []
    # Split into multi-document YAML blocks preserving 1-based line numbers.
    docs: list[list[tuple[int, str, str]]] = []
    cur_doc: list[tuple[int, str, str]] = []
    for idx, (raw, clean) in enumerate(zip(raw_lines, clean_lines, strict=False), 1):
        if re.match(r"^\s*---\s*$", clean):
            if cur_doc:
                docs.append(cur_doc)
                cur_doc = []
            continue
        cur_doc.append((idx, raw, clean))
    if cur_doc:
        docs.append(cur_doc)

    for doc in docs:
        doc_kind = ""
        svc_exposed_type = ""
        for _ln, _raw, clean in doc:
            if not doc_kind:
                km = _K8S_KIND_RE.match(clean)
                if km:
                    doc_kind = km.group(1)
            tm = _K8S_SVC_TYPE_RE.match(clean)
            if tm:
                svc_exposed_type = tm.group(1)

        in_verbs = False
        verbs_indent = -1
        in_role_ref = False
        role_ref_indent = -1

        for ln, raw, clean in doc:
            stripped = clean.strip()
            if not stripped:
                continue
            indent = len(clean) - len(clean.lstrip(" "))

            if in_verbs and indent <= verbs_indent and not stripped.startswith("-"):
                in_verbs = False
            if in_role_ref and indent <= role_ref_indent:
                in_role_ref = False

            if _K8S_PRIV_RE.match(clean):
                findings.append(
                    {
                        "rule_id": "infra-privileged-container",
                        "family": "kubernetes",
                        "severity": "critical",
                        "cwe_id": "CWE-250",
                        "file_path": rel,
                        "line": ln,
                        "title": "Kubernetes container runs in privileged mode",
                        "snippet": raw.strip()[:160],
                        "detail": f"kind={doc_kind or 'Workload'}, privileged=true",
                    }
                )
            elif _K8S_HOST_NET_RE.match(clean):
                findings.append(
                    {
                        "rule_id": "infra-host-network",
                        "family": "kubernetes",
                        "severity": "high",
                        "cwe_id": "CWE-284",
                        "file_path": rel,
                        "line": ln,
                        "title": "Kubernetes pod enables hostNetwork: true",
                        "snippet": raw.strip()[:160],
                        "detail": f"kind={doc_kind or 'Workload'}, hostNetwork=true",
                    }
                )
            elif hp_m := _K8S_HOST_PORT_RE.match(clean):
                port = _parse_port_token(hp_m.group(1))
                if port is not None and port in sensitive_ports:
                    findings.append(
                        {
                            "rule_id": "infra-exposed-sensitive-port",
                            "family": "kubernetes",
                            "severity": "high",
                            "cwe_id": "CWE-284",
                            "file_path": rel,
                            "line": ln,
                            "title": f"Kubernetes hostPort exposes sensitive internal port {port}",
                            "snippet": raw.strip()[:160],
                            "detail": f"kind={doc_kind or 'Workload'}, hostPort={port}",
                        }
                    )
            elif doc_kind == "Service" and svc_exposed_type:
                sp_m = _K8S_SVC_PORT_RE.match(clean)
                if sp_m:
                    port = _parse_port_token(sp_m.group(1))
                    if port is not None and port in sensitive_ports:
                        findings.append(
                            {
                                "rule_id": "infra-exposed-sensitive-port",
                                "family": "kubernetes",
                                "severity": "high",
                                "cwe_id": "CWE-284",
                                "file_path": rel,
                                "line": ln,
                                "title": f"Kubernetes {svc_exposed_type} Service exposes sensitive internal port {port}",
                                "snippet": raw.strip()[:160],
                                "detail": f"kind=Service, type={svc_exposed_type}, port={port}",
                            }
                        )

            if doc_kind in {"Role", "ClusterRole", ""}:
                if _K8S_INLINE_WILDCARD_VERBS_RE.match(clean):
                    findings.append(
                        {
                            "rule_id": "infra-k8s-wildcard-rbac",
                            "family": "kubernetes",
                            "severity": "critical",
                            "cwe_id": "CWE-269",
                            "file_path": rel,
                            "line": ln,
                            "title": "Kubernetes RBAC grants wildcard verbs: ['*']",
                            "snippet": raw.strip()[:160],
                            "detail": f"kind={doc_kind or 'Role'}, verbs=*",
                        }
                    )
                elif _K8S_VERBS_HEADER_RE.match(clean):
                    in_verbs = True
                    verbs_indent = indent
                elif in_verbs and _K8S_WILDCARD_ITEM_RE.match(clean):
                    findings.append(
                        {
                            "rule_id": "infra-k8s-wildcard-rbac",
                            "family": "kubernetes",
                            "severity": "critical",
                            "cwe_id": "CWE-269",
                            "file_path": rel,
                            "line": ln,
                            "title": "Kubernetes RBAC grants wildcard verbs: ['*']",
                            "snippet": raw.strip()[:160],
                            "detail": f"kind={doc_kind or 'Role'}, verbs=*",
                        }
                    )

            if doc_kind in {"ClusterRoleBinding", "RoleBinding", ""}:
                if re.match(r"^\s*roleRef\s*:\s*$", clean):
                    in_role_ref = True
                    role_ref_indent = indent
                elif in_role_ref and _K8S_CLUSTER_ADMIN_RE.match(clean):
                    findings.append(
                        {
                            "rule_id": "infra-k8s-cluster-admin-binding",
                            "family": "kubernetes",
                            "severity": "critical",
                            "cwe_id": "CWE-269",
                            "file_path": rel,
                            "line": ln,
                            "title": "Kubernetes RBAC binds cluster-admin ClusterRole",
                            "snippet": raw.strip()[:160],
                            "detail": f"kind={doc_kind or 'ClusterRoleBinding'}, roleRef=cluster-admin",
                        }
                    )
    return findings


def scan_infra_manifests(
    repo_root: Path,
    *,
    max_files: int | None = None,
    max_findings: int | None = None,
) -> list[dict[str, Any]]:
    """Scan Docker Compose and Kubernetes YAML manifests for high-risk container/RBAC settings."""
    file_limit = (
        _csb_attr("MAX_MANIFEST_FILES", MAX_MANIFEST_FILES) if max_files is None else max_files
    )
    findings_limit = (
        _csb_attr("MAX_INFRA_FINDINGS", MAX_INFRA_FINDINGS)
        if max_findings is None
        else max_findings
    )
    walk_limit = _csb_attr("MAX_WALK_FILES", MAX_WALK_FILES)
    walk_repo_files = _csb_attr("_walk_repo_files", _walk_repo_files)
    read_bounded_text = _csb_attr("_read_bounded_text", _read_bounded_text)
    strip_comments = _csb_attr("strip_comments_preserve_lines", strip_comments_preserve_lines)
    scan_compose = _csb_attr("_scan_compose_manifest", _scan_compose_manifest)
    scan_k8s = _csb_attr("_scan_k8s_manifest", _scan_k8s_manifest)

    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, int, str]] = set()
    scanned = 0

    for rel, fpath in walk_repo_files(repo_root, max_files=walk_limit, skip_tests=True):
        lower_rel = rel.lower()
        if not lower_rel.endswith((".yml", ".yaml")):
            continue
        basename = posixpath.basename(lower_rel)
        is_compose = bool(_COMPOSE_FILE_RE.match(basename))
        is_k8s_path = bool(_K8S_PATH_RE.search(lower_rel))

        raw = read_bounded_text(fpath)
        if not raw:
            continue
        clean = strip_comments(raw, style="yaml")
        raw_lines = raw.splitlines()
        clean_lines = clean.splitlines()

        is_k8s_content = (
            not is_compose
            and any(_K8S_API_VERSION_RE.match(ln) for ln in clean_lines[:40])
            and any(_K8S_KIND_RE.match(ln) for ln in clean_lines[:40])
        )
        if not (is_compose or is_k8s_path or is_k8s_content):
            continue

        scanned += 1
        if scanned > file_limit:
            break

        file_hits = (
            scan_compose(rel, raw_lines, clean_lines)
            if is_compose
            else scan_k8s(rel, raw_lines, clean_lines)
        )
        for hit in file_hits:
            dedup = (hit["file_path"], hit["line"], hit["rule_id"])
            if dedup in seen_keys:
                continue
            seen_keys.add(dedup)
            findings.append(hit)
            if len(findings) >= findings_limit:
                return findings
    return findings
