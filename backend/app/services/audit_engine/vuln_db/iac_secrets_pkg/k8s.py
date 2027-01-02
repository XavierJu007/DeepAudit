"""Kubernetes YAML manifest IaC misconfiguration scanner."""

from __future__ import annotations

import re
from typing import Any

from .common import _add_iac, _iac_attr, _strip_yaml_comment

_K8S_RULES: tuple[tuple[str, str, str, str, re.Pattern[str], str], ...] = (
    (
        "iac-k8s-privileged",
        "Kubernetes container runs in privileged mode",
        "CWE-250",
        "critical",
        re.compile(r"(?i)\bprivileged\s*:\s*true\b"),
        "Set securityContext.privileged to false.",
    ),
    (
        "iac-k8s-host-network",
        "Kubernetes pod shares host network namespace",
        "CWE-284",
        "high",
        re.compile(r"(?i)\bhostNetwork\s*:\s*true\b"),
        "Set hostNetwork to false unless strictly required.",
    ),
    (
        "iac-k8s-host-pid",
        "Kubernetes pod shares host PID namespace",
        "CWE-284",
        "high",
        re.compile(r"(?i)\bhostPID\s*:\s*true\b"),
        "Set hostPID to false to maintain container isolation.",
    ),
    (
        "iac-k8s-run-as-root",
        "Kubernetes container configured to run as UID 0 (root)",
        "CWE-250",
        "high",
        re.compile(r"(?i)\brunAsUser\s*:\s*0\b"),
        "Set runAsNonRoot: true and a non-zero runAsUser.",
    ),
    (
        "iac-k8s-privilege-escalation",
        "Kubernetes container allows privilege escalation",
        "CWE-250",
        "high",
        re.compile(r"(?i)\ballowPrivilegeEscalation\s*:\s*true\b"),
        "Set securityContext.allowPrivilegeEscalation to false.",
    ),
)

_K8S_WORKLOAD_KINDS: frozenset[str] = frozenset(
    {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}
)
_K8S_RBAC_KINDS: frozenset[str] = frozenset({"ClusterRole", "Role"})
_K8S_DANGEROUS_CAPS: frozenset[str] = frozenset({"SYS_ADMIN", "NET_ADMIN", "ALL"})
_K8S_YAML_DOC_SEP_RE = re.compile(r"^\s*---\s*$")
_K8S_KIND_RE = re.compile(r"""^kind\s*:\s*["']?([A-Za-z0-9_]+)["']?\s*$""")
_K8S_AUTOMOUNT_TRUE_RE = re.compile(r"(?i)\bautomountServiceAccountToken\s*:\s*true\b")
_K8S_AUTOMOUNT_FALSE_RE = re.compile(r"(?i)\bautomountServiceAccountToken\s*:\s*false\b")
_K8S_SA_NAME_RE = re.compile(r"""\bserviceAccount(?:Name)?\s*:\s*["']?([^"'\s#]+)["']?""")
_K8S_RO_ROOTFS_TRUE_RE = re.compile(r"(?i)\breadOnlyRootFilesystem\s*:\s*true\b")
_K8S_RO_ROOTFS_FALSE_RE = re.compile(r"(?i)\breadOnlyRootFilesystem\s*:\s*false\b")
_K8S_HOSTPATH_VAL_RE = re.compile(r"""^\s*path\s*:\s*["']?([^"'\s#]+)["']?\s*$""")
_K8S_WILDCARD_INLINE_RE = re.compile(r"""^\s*(resources|verbs)\s*:\s*\[([^\]]*)\]""")
_K8S_WILDCARD_KEY_RE = re.compile(r"^\s*(resources|verbs)\s*:\s*$")
_K8S_LIST_ITEM_RE = re.compile(r"""^\s*-\s*["']?([^"'\s#]+)["']?\s*$""")
_K8S_CAP_ADD_INLINE_RE = re.compile(r"^\s*add\s*:\s*\[([^\]]*)\]")
_K8S_CAP_ADD_KEY_RE = re.compile(r"^\s*add\s*:\s*$")
_K8S_CAP_DROP_KEY_RE = re.compile(r"^\s*drop\s*:")


def _is_sensitive_hostpath(raw_path: str) -> bool:
    cleaned = raw_path.strip().rstrip("/")
    if raw_path.strip() == "/":
        return True
    if cleaned in {"/var/run/docker.sock", "/etc", "/proc"}:
        return True
    return cleaned.startswith(("/etc/", "/proc/"))


def _scan_k8s_doc(
    rel_posix: str,
    doc_lines: list[tuple[int, str]],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    add_iac = _iac_attr("_add_iac", _add_iac)
    strip_yaml = _iac_attr("_strip_yaml_comment", _strip_yaml_comment)
    is_sensitive_hp = _iac_attr("_is_sensitive_hostpath", _is_sensitive_hostpath)
    k8s_rules: tuple[tuple[str, str, str, str, re.Pattern[str], str], ...] = _iac_attr(
        "_K8S_RULES", _K8S_RULES
    )
    workload_kinds: frozenset[str] = _iac_attr("_K8S_WORKLOAD_KINDS", _K8S_WORKLOAD_KINDS)
    rbac_kinds: frozenset[str] = _iac_attr("_K8S_RBAC_KINDS", _K8S_RBAC_KINDS)
    dangerous_caps: frozenset[str] = _iac_attr("_K8S_DANGEROUS_CAPS", _K8S_DANGEROUS_CAPS)
    kind_re: re.Pattern[str] = _iac_attr("_K8S_KIND_RE", _K8S_KIND_RE)
    automount_true_re: re.Pattern[str] = _iac_attr("_K8S_AUTOMOUNT_TRUE_RE", _K8S_AUTOMOUNT_TRUE_RE)
    automount_false_re: re.Pattern[str] = _iac_attr(
        "_K8S_AUTOMOUNT_FALSE_RE", _K8S_AUTOMOUNT_FALSE_RE
    )
    sa_name_re: re.Pattern[str] = _iac_attr("_K8S_SA_NAME_RE", _K8S_SA_NAME_RE)
    ro_true_re: re.Pattern[str] = _iac_attr("_K8S_RO_ROOTFS_TRUE_RE", _K8S_RO_ROOTFS_TRUE_RE)
    ro_false_re: re.Pattern[str] = _iac_attr("_K8S_RO_ROOTFS_FALSE_RE", _K8S_RO_ROOTFS_FALSE_RE)
    hostpath_val_re: re.Pattern[str] = _iac_attr("_K8S_HOSTPATH_VAL_RE", _K8S_HOSTPATH_VAL_RE)
    wildcard_inline_re: re.Pattern[str] = _iac_attr(
        "_K8S_WILDCARD_INLINE_RE", _K8S_WILDCARD_INLINE_RE
    )
    wildcard_key_re: re.Pattern[str] = _iac_attr("_K8S_WILDCARD_KEY_RE", _K8S_WILDCARD_KEY_RE)
    list_item_re: re.Pattern[str] = _iac_attr("_K8S_LIST_ITEM_RE", _K8S_LIST_ITEM_RE)
    cap_add_inline_re: re.Pattern[str] = _iac_attr("_K8S_CAP_ADD_INLINE_RE", _K8S_CAP_ADD_INLINE_RE)
    cap_add_key_re: re.Pattern[str] = _iac_attr("_K8S_CAP_ADD_KEY_RE", _K8S_CAP_ADD_KEY_RE)
    cap_drop_key_re: re.Pattern[str] = _iac_attr("_K8S_CAP_DROP_KEY_RE", _K8S_CAP_DROP_KEY_RE)

    kind = ""
    kind_line = 0
    has_automount_false = False
    sa_name: str | None = None
    in_hostpath_indent: int | None = None
    in_caps_indent: int | None = None
    in_caps_add_indent: int | None = None
    in_rbac_list: tuple[str, int] | None = None
    in_containers_indent: int | None = None
    containers: list[dict[str, Any]] = []
    cur_container: dict[str, Any] | None = None

    def flush_container() -> None:
        nonlocal cur_container
        if cur_container is not None:
            containers.append(cur_container)
            cur_container = None

    for lineno, raw_line in doc_lines:
        uncommented = str(strip_yaml(raw_line))
        stripped = uncommented.strip()
        if not stripped:
            continue
        indent = len(uncommented) - len(uncommented.lstrip(" "))

        for rule_id, title, cwe_id, severity, pattern, remediation in k8s_rules:
            if pattern.search(uncommented):
                add_iac(
                    out,
                    seen,
                    rule_id=rule_id,
                    title=title,
                    cwe_id=cwe_id,
                    severity=severity,
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation=remediation,
                )

        if indent == 0:
            km = kind_re.match(stripped)
            if km and not kind:
                kind = km.group(1)
                kind_line = lineno

        # automountServiceAccountToken tracking
        if automount_true_re.search(uncommented):
            add_iac(
                out,
                seen,
                rule_id="iac-k8s-automount-sa-token",
                title="Kubernetes explicitly enables automountServiceAccountToken",
                cwe_id="CWE-284",
                severity="medium",
                category="iac_kubernetes",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Set automountServiceAccountToken: false unless the workload calls the Kubernetes API.",
            )
        if automount_false_re.search(uncommented):
            has_automount_false = True
        sa_match = sa_name_re.search(uncommented)
        if sa_match and sa_name is None:
            sa_name = sa_match.group(1)

        # hostPath sensitive mount check
        if in_hostpath_indent is not None and indent <= in_hostpath_indent:
            in_hostpath_indent = None
        if re.match(r"^\s*hostPath\s*:\s*$", uncommented):
            in_hostpath_indent = indent
        elif in_hostpath_indent is not None:
            hp_m = hostpath_val_re.match(uncommented)
            if hp_m and is_sensitive_hp(hp_m.group(1)):
                add_iac(
                    out,
                    seen,
                    rule_id="iac-k8s-hostpath-sensitive",
                    title="Kubernetes mounts sensitive host filesystem path",
                    cwe_id="CWE-284",
                    severity="critical",
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Avoid mounting /, /etc, /proc, or /var/run/docker.sock via hostPath; use narrow volumes or CSI drivers.",
                )

        # capabilities.add dangerous Linux capabilities (ignore capabilities.drop!)
        if in_caps_add_indent is not None and (
            indent < in_caps_add_indent
            or (indent == in_caps_add_indent and not stripped.startswith("-"))
        ):
            in_caps_add_indent = None
        if in_caps_indent is not None and indent <= in_caps_indent:
            in_caps_indent = None
            in_caps_add_indent = None
        if re.match(r"^\s*capabilities\s*:\s*$", uncommented):
            in_caps_indent = indent
        elif in_caps_indent is not None:
            if cap_drop_key_re.match(uncommented):
                in_caps_add_indent = None
            else:
                add_inline = cap_add_inline_re.match(uncommented)
                if add_inline:
                    items = [
                        tok.strip().strip("\"'").upper()
                        for tok in add_inline.group(1).split(",")
                        if tok.strip()
                    ]
                    if any(cap in dangerous_caps for cap in items):
                        add_iac(
                            out,
                            seen,
                            rule_id="iac-k8s-dangerous-capability",
                            title="Kubernetes container adds dangerous Linux capability",
                            cwe_id="CWE-250",
                            severity="high",
                            category="iac_kubernetes",
                            file_path=rel_posix,
                            line=lineno,
                            snippet=stripped,
                            remediation="Drop ALL capabilities and avoid adding SYS_ADMIN, NET_ADMIN, or ALL.",
                        )
                elif cap_add_key_re.match(uncommented):
                    in_caps_add_indent = indent
                elif in_caps_add_indent is not None:
                    item_m = list_item_re.match(uncommented)
                    if item_m and item_m.group(1).upper() in dangerous_caps:
                        add_iac(
                            out,
                            seen,
                            rule_id="iac-k8s-dangerous-capability",
                            title="Kubernetes container adds dangerous Linux capability",
                            cwe_id="CWE-250",
                            severity="high",
                            category="iac_kubernetes",
                            file_path=rel_posix,
                            line=lineno,
                            snippet=stripped,
                            remediation="Drop ALL capabilities and avoid adding SYS_ADMIN, NET_ADMIN, or ALL.",
                        )

        # RBAC wildcard rules inside Role / ClusterRole
        if in_rbac_list is not None:
            _, list_indent = in_rbac_list
            if indent < list_indent or (indent == list_indent and not stripped.startswith("-")):
                in_rbac_list = None
            else:
                item_m = list_item_re.match(uncommented)
                if item_m and item_m.group(1) == "*":
                    add_iac(
                        out,
                        seen,
                        rule_id="iac-k8s-rbac-wildcard",
                        title="Kubernetes RBAC grants wildcard resources or verbs",
                        cwe_id="CWE-250",
                        severity="critical",
                        category="iac_kubernetes",
                        file_path=rel_posix,
                        line=lineno,
                        snippet=stripped,
                        remediation="Scope Role/ClusterRole resources and verbs explicitly to least-privilege operations.",
                    )
        inline_rbac = wildcard_inline_re.match(uncommented)
        if inline_rbac:
            vals = [tok.strip().strip("\"'") for tok in inline_rbac.group(2).split(",")]
            if "*" in vals:
                add_iac(
                    out,
                    seen,
                    rule_id="iac-k8s-rbac-wildcard",
                    title="Kubernetes RBAC grants wildcard resources or verbs",
                    cwe_id="CWE-250",
                    severity="critical",
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Scope Role/ClusterRole resources and verbs explicitly to least-privilege operations.",
                )
        elif wildcard_key := wildcard_key_re.match(uncommented):
            in_rbac_list = (wildcard_key.group(1), indent)

        # Workload container tracking for readOnlyRootFilesystem
        if (
            in_containers_indent is not None
            and indent <= in_containers_indent
            and not (indent == in_containers_indent and stripped.startswith("-"))
        ):
            flush_container()
            in_containers_indent = None
        if re.match(r"^\s*containers\s*:\s*$", uncommented):
            flush_container()
            in_containers_indent = indent
            continue
        if in_containers_indent is not None:
            if cur_container is None and stripped.startswith("-"):
                cur_container = {
                    "indent": indent,
                    "line": lineno,
                    "snippet": stripped,
                    "ro_true": bool(ro_true_re.search(uncommented)),
                    "ro_false_line": lineno if ro_false_re.search(uncommented) else 0,
                    "ro_false_snippet": stripped,
                }
            elif cur_container is not None:
                if indent == cur_container["indent"] and stripped.startswith("-"):
                    flush_container()
                    cur_container = {
                        "indent": indent,
                        "line": lineno,
                        "snippet": stripped,
                        "ro_true": bool(ro_true_re.search(uncommented)),
                        "ro_false_line": lineno if ro_false_re.search(uncommented) else 0,
                        "ro_false_snippet": stripped,
                    }
                else:
                    if ro_true_re.search(uncommented):
                        cur_container["ro_true"] = True
                    if ro_false_re.search(uncommented) and not cur_container["ro_false_line"]:
                        cur_container["ro_false_line"] = lineno
                        cur_container["ro_false_snippet"] = stripped

    flush_container()

    # Keep RBAC findings strictly scoped to Role / ClusterRole documents
    if kind not in rbac_kinds:
        doc_line_set = {ln for ln, _ in doc_lines}
        out[:] = [
            item
            for item in out
            if not (
                item["file_path"] == rel_posix
                and item["rule_id"] == "iac-k8s-rbac-wildcard"
                and item["line"] in doc_line_set
            )
        ]

    if kind in workload_kinds:
        if not has_automount_false and (sa_name is None or sa_name == "default"):
            add_iac(
                out,
                seen,
                rule_id="iac-k8s-automount-sa-token",
                title="Kubernetes workload uses default service account without disabling token automount",
                cwe_id="CWE-284",
                severity="medium",
                category="iac_kubernetes",
                file_path=rel_posix,
                line=kind_line or doc_lines[0][0],
                snippet=f"kind: {kind} (default serviceAccount without automountServiceAccountToken: false)",
                remediation="Set automountServiceAccountToken: false or assign a dedicated least-privilege ServiceAccount.",
            )
        for container in containers:
            if container["ro_false_line"]:
                add_iac(
                    out,
                    seen,
                    rule_id="iac-k8s-readonly-root-fs",
                    title="Kubernetes workload container explicitly disables readOnlyRootFilesystem",
                    cwe_id="CWE-250",
                    severity="medium",
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=container["ro_false_line"],
                    snippet=container["ro_false_snippet"],
                    remediation="Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for writable paths.",
                )
            elif not container["ro_true"]:
                add_iac(
                    out,
                    seen,
                    rule_id="iac-k8s-readonly-root-fs",
                    title="Kubernetes workload container omits readOnlyRootFilesystem: true",
                    cwe_id="CWE-250",
                    severity="medium",
                    category="iac_kubernetes",
                    file_path=rel_posix,
                    line=container["line"],
                    snippet=container["snippet"],
                    remediation="Set securityContext.readOnlyRootFilesystem: true and mount emptyDir for writable paths.",
                )


def _scan_k8s(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    doc_sep_re: re.Pattern[str] = _iac_attr("_K8S_YAML_DOC_SEP_RE", _K8S_YAML_DOC_SEP_RE)
    scan_doc = _iac_attr("_scan_k8s_doc", _scan_k8s_doc)
    doc_lines: list[tuple[int, str]] = []
    for lineno, line in enumerate(lines, start=1):
        if doc_sep_re.match(line):
            if doc_lines:
                scan_doc(rel_posix, doc_lines, out, seen)
                doc_lines = []
            continue
        doc_lines.append((lineno, line))
    if doc_lines:
        scan_doc(rel_posix, doc_lines, out, seen)
