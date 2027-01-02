"""GitHub Actions workflow and Terraform HCL IaC misconfiguration scanners."""

from __future__ import annotations

import re
from typing import Any

from .common import _SENSITIVE_PORTS, _add_iac, _iac_attr

_GHA_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits|workflow_run)\.[A-Za-z0-9_.\[\]]+)\s*\}\}"
)
_GHA_PR_TARGET_RE = re.compile(r"\bpull_request_target\b")
_GHA_CHECKOUT_REF_RE = re.compile(r"ref\s*:.*github\.event\.pull_request\.head")
_GHA_PERMS_WRITE_ALL_RE = re.compile(
    r"""(?i)^\s*permissions\s*:\s*["']?write-all["']?\s*(?:#.*)?$"""
)
_GHA_USES_RE = re.compile(r"""^\s*(?:-\s*)?uses\s*:\s*["']?([^"'\s#]+)["']?""")
_GHA_SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")

_TF_PUBLIC_ACL_RE = re.compile(r"""(?i)\bacl\s*=\s*["']public-read(?:-write)?["']""")
_TF_UNENCRYPTED_RE = re.compile(
    r"""(?i)\b(?:storage_encrypted|encrypted|enable_encryption)\s*=\s*false\b"""
)
_TF_CIDR_OPEN_RE = re.compile(r"""(?:0\.0\.0\.0/0|::/0)""")
_TF_PORT_RE = re.compile(r"""(?i)\b(from_port|to_port)\s*=\s*(\d+)""")
_TF_RESOURCE_HEADER_RE = re.compile(
    r"""^\s*(?:resource|data)\s+["']([^"']+)["']\s+["'][^"']+["']\s*\{"""
)
_TF_RDS_PUBLIC_RE = re.compile(r"""(?i)\bpublicly_accessible\s*=\s*true\b""")
_TF_IMDSV2_OPTIONAL_RE = re.compile(r"""(?i)\bhttp_tokens\s*=\s*["']optional["']""")
_TF_EBS_BLOCK_RE = re.compile(r"""^\s*(?:ebs_block_device|root_block_device)\s*\{""")
_TF_KMS_DISABLED_RE = re.compile(r"""(?i)\b(?:enable_key_rotation|is_enabled)\s*=\s*false\b""")
_TF_GCS_PUBLIC_RE = re.compile(r"""["'](?:allUsers|allAuthenticatedUsers)["']""")
_TF_AZURE_PUBLIC_BLOB_RE = re.compile(
    r"""(?i)\bcontainer_access_type\s*=\s*["'](?:blob|container)["']"""
)
_TF_IAM_WILDCARD_HCL_RE = re.compile(
    r"""(?i)\b(?:actions?|resources?)\s*=\s*(?:\[\s*["']\*["']\s*\]|["']\*["']|\[[^\]]*["']\*["'][^\]]*\])"""
)
_TF_IAM_WILDCARD_JSON_RE = re.compile(
    r"""(?i)["'](?:Action|Resource)["']\s*:\s*(?:\[\s*["']\*["']\s*\]|["']\*["']|\[[^\]]*["']\*["'][^\]]*\])"""
)
_TF_IAM_DENY_HCL_RE = re.compile(r"""(?i)\beffect\s*=\s*["']Deny["']""")
_TF_IAM_DENY_JSON_RE = re.compile(r"""(?i)["']Effect["']\s*:\s*["']Deny["']""")
_TF_IAM_POLICY_TYPES: frozenset[str] = frozenset(
    {
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
        "aws_iam_policy_document",
    }
)
_TF_GCS_IAM_TYPES: frozenset[str] = frozenset(
    {
        "google_storage_bucket_iam_binding",
        "google_storage_bucket_iam_member",
        "google_storage_bucket_iam_policy",
    }
)
_TF_RDS_TYPES: frozenset[str] = frozenset({"aws_db_instance", "aws_rds_cluster_instance"})


def _scan_gha(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    add_iac = _iac_attr("_add_iac", _add_iac)
    pr_target_re: re.Pattern[str] = _iac_attr("_GHA_PR_TARGET_RE", _GHA_PR_TARGET_RE)
    checkout_ref_re: re.Pattern[str] = _iac_attr("_GHA_CHECKOUT_REF_RE", _GHA_CHECKOUT_REF_RE)
    untrusted_expr_re: re.Pattern[str] = _iac_attr("_GHA_UNTRUSTED_EXPR_RE", _GHA_UNTRUSTED_EXPR_RE)
    perms_write_all_re: re.Pattern[str] = _iac_attr(
        "_GHA_PERMS_WRITE_ALL_RE", _GHA_PERMS_WRITE_ALL_RE
    )
    uses_re: re.Pattern[str] = _iac_attr("_GHA_USES_RE", _GHA_USES_RE)
    sha40_re: re.Pattern[str] = _iac_attr("_GHA_SHA40_RE", _GHA_SHA40_RE)

    has_pr_target = False
    pr_target_line = 0
    checkout_ref_line = 0
    run_block_indent = -1
    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if run_block_indent >= 0 and indent <= run_block_indent:
            run_block_indent = -1
        run_m = re.match(r"^\s*(?:-\s+)?(?:run|script)\s*:(.*)$", line)
        if run_m:
            in_run = True
            rhs = run_m.group(1).strip()
            if not rhs or rhs.startswith(("|", ">")):
                run_block_indent = indent
        else:
            in_run = run_block_indent >= 0 and indent > run_block_indent
        if pr_target_re.search(line) and not has_pr_target:
            has_pr_target = True
            pr_target_line = lineno
        if checkout_ref_re.search(line) and checkout_ref_line == 0:
            checkout_ref_line = lineno
        if in_run and untrusted_expr_re.search(line):
            add_iac(
                out,
                seen,
                rule_id="iac-gha-script-injection",
                title="GitHub Actions workflow interpolates untrusted event expression into shell",
                cwe_id="CWE-78",
                severity="high",
                category="iac_ci",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Pass untrusted ${{ github.event.* }} values through env: variables instead of direct shell interpolation.",
            )
        if perms_write_all_re.match(line):
            add_iac(
                out,
                seen,
                rule_id="iac-gha-permissions-write-all",
                title="GitHub Actions workflow grants permissions: write-all",
                cwe_id="CWE-250",
                severity="high",
                category="iac_ci",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Set top-level permissions: contents: read and grant minimal write scopes only per job.",
            )
        uses_match = uses_re.match(line)
        if uses_match:
            target = uses_match.group(1)
            if not target.startswith(("./", "docker://")) and "@" in target:
                _, ref = target.rsplit("@", 1)
                if not sha40_re.match(ref):
                    add_iac(
                        out,
                        seen,
                        rule_id="iac-gha-unpinned-action",
                        title="GitHub Actions third-party action is not pinned to a 40-char commit SHA",
                        cwe_id="CWE-829",
                        severity="medium",
                        category="iac_ci",
                        file_path=rel_posix,
                        line=lineno,
                        snippet=stripped,
                        remediation="Pin third-party actions to an immutable 40-character commit SHA with a version comment.",
                    )

    if has_pr_target and checkout_ref_line > 0:
        add_iac(
            out,
            seen,
            rule_id="iac-gha-pull-request-target-checkout",
            title="GitHub Actions pull_request_target checks out untrusted PR head ref",
            cwe_id="CWE-829",
            severity="critical",
            category="iac_ci",
            file_path=rel_posix,
            line=checkout_ref_line,
            snippet=lines[checkout_ref_line - 1],
            remediation="Do not check out PR head code inside pull_request_target workflows; use pull_request without secrets.",
        )
    elif has_pr_target and pr_target_line > 0:
        add_iac(
            out,
            seen,
            rule_id="iac-gha-pull-request-target",
            title="GitHub Actions workflow uses privileged pull_request_target trigger",
            cwe_id="CWE-250",
            severity="medium",
            category="iac_ci",
            file_path=rel_posix,
            line=pr_target_line,
            snippet=lines[pr_target_line - 1],
            remediation="Prefer pull_request unless elevated repository permissions are strictly necessary and no untrusted code runs.",
        )


def _scan_terraform(
    rel_posix: str,
    lines: list[str],
    out: list[dict[str, Any]],
    seen: set[tuple[str, int, str]],
) -> None:
    add_iac = _iac_attr("_add_iac", _add_iac)
    sensitive_ports: frozenset[int] = _iac_attr("_SENSITIVE_PORTS", _SENSITIVE_PORTS)
    public_acl_re: re.Pattern[str] = _iac_attr("_TF_PUBLIC_ACL_RE", _TF_PUBLIC_ACL_RE)
    unencrypted_re: re.Pattern[str] = _iac_attr("_TF_UNENCRYPTED_RE", _TF_UNENCRYPTED_RE)
    cidr_open_re: re.Pattern[str] = _iac_attr("_TF_CIDR_OPEN_RE", _TF_CIDR_OPEN_RE)
    port_re: re.Pattern[str] = _iac_attr("_TF_PORT_RE", _TF_PORT_RE)
    resource_header_re: re.Pattern[str] = _iac_attr(
        "_TF_RESOURCE_HEADER_RE", _TF_RESOURCE_HEADER_RE
    )
    rds_public_re: re.Pattern[str] = _iac_attr("_TF_RDS_PUBLIC_RE", _TF_RDS_PUBLIC_RE)
    imdsv2_optional_re: re.Pattern[str] = _iac_attr(
        "_TF_IMDSV2_OPTIONAL_RE", _TF_IMDSV2_OPTIONAL_RE
    )
    ebs_block_re: re.Pattern[str] = _iac_attr("_TF_EBS_BLOCK_RE", _TF_EBS_BLOCK_RE)
    kms_disabled_re: re.Pattern[str] = _iac_attr("_TF_KMS_DISABLED_RE", _TF_KMS_DISABLED_RE)
    gcs_public_re: re.Pattern[str] = _iac_attr("_TF_GCS_PUBLIC_RE", _TF_GCS_PUBLIC_RE)
    azure_public_blob_re: re.Pattern[str] = _iac_attr(
        "_TF_AZURE_PUBLIC_BLOB_RE", _TF_AZURE_PUBLIC_BLOB_RE
    )
    iam_wildcard_hcl_re: re.Pattern[str] = _iac_attr(
        "_TF_IAM_WILDCARD_HCL_RE", _TF_IAM_WILDCARD_HCL_RE
    )
    iam_wildcard_json_re: re.Pattern[str] = _iac_attr(
        "_TF_IAM_WILDCARD_JSON_RE", _TF_IAM_WILDCARD_JSON_RE
    )
    iam_deny_hcl_re: re.Pattern[str] = _iac_attr("_TF_IAM_DENY_HCL_RE", _TF_IAM_DENY_HCL_RE)
    iam_deny_json_re: re.Pattern[str] = _iac_attr("_TF_IAM_DENY_JSON_RE", _TF_IAM_DENY_JSON_RE)
    iam_policy_types: frozenset[str] = _iac_attr("_TF_IAM_POLICY_TYPES", _TF_IAM_POLICY_TYPES)
    gcs_iam_types: frozenset[str] = _iac_attr("_TF_GCS_IAM_TYPES", _TF_GCS_IAM_TYPES)
    rds_types: frozenset[str] = _iac_attr("_TF_RDS_TYPES", _TF_RDS_TYPES)

    in_ingress = False
    brace_depth = 0
    ingress_ports: list[int] = []
    ingress_open_line: tuple[int, str] | None = None

    cur_resource_type = ""
    resource_depth = 0
    ebs_block_depth: int | None = None
    in_json_statement_array = False
    iam_stmt_lines: list[tuple[int, str]] | None = None
    iam_stmt_depth = 0

    def flush_iam_statement() -> None:
        nonlocal iam_stmt_lines
        if not iam_stmt_lines:
            return
        joined = "\n".join(txt for _, txt in iam_stmt_lines)
        if iam_deny_hcl_re.search(joined) or iam_deny_json_re.search(joined):
            iam_stmt_lines = None
            return
        for s_line, s_txt in iam_stmt_lines:
            if iam_wildcard_hcl_re.search(s_txt) or iam_wildcard_json_re.search(s_txt):
                add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-iam-wildcard",
                    title="Terraform IAM policy allows wildcard Action or Resource",
                    cwe_id="CWE-250",
                    severity="high",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=s_line,
                    snippet=s_txt,
                    remediation="Restrict IAM Allow statements to explicit least-privilege actions and resource ARNs.",
                )
        iam_stmt_lines = None

    def flush_ingress() -> None:
        if ingress_open_line is None:
            return
        sensitive = False
        if not ingress_ports:
            sensitive = True
        elif len(ingress_ports) >= 2:
            lo, hi = min(ingress_ports), max(ingress_ports)
            sensitive = any(lo <= p <= hi for p in sensitive_ports)
        else:
            sensitive = ingress_ports[0] in sensitive_ports
        if sensitive:
            add_iac(
                out,
                seen,
                rule_id="iac-tf-open-ingress",
                title="Terraform ingress rule exposes sensitive port to 0.0.0.0/0",
                cwe_id="CWE-284",
                severity="high",
                category="iac_terraform",
                file_path=rel_posix,
                line=ingress_open_line[0],
                snippet=ingress_open_line[1],
                remediation="Restrict ingress cidr_blocks to trusted corporate or VPC CIDR ranges.",
            )

    for lineno, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//")):
            continue

        # Resource / data block tracking
        if not cur_resource_type:
            rm = resource_header_re.match(line)
            if rm:
                cur_resource_type = rm.group(1)
                resource_depth = line.count("{") - line.count("}")
                ebs_block_depth = None
                if resource_depth <= 0:
                    cur_resource_type = ""
                    resource_depth = 0
                continue
        else:
            if ebs_block_re.match(line) and ebs_block_depth is None:
                ebs_block_depth = resource_depth + 1
            if cur_resource_type in iam_policy_types:
                if re.search(r"""(?i)["']?Statement["']?\s*[:=]\s*\[""", line):
                    in_json_statement_array = "]" not in line
                if iam_stmt_lines is None:
                    if re.match(r"^\s*statement\s*\{", line):
                        iam_stmt_lines = [(lineno, stripped)]
                        iam_stmt_depth = resource_depth + line.count("{") - line.count("}")
                    elif in_json_statement_array and "{" in line:
                        iam_stmt_lines = [(lineno, stripped)]
                        iam_stmt_depth = resource_depth + line.count("{") - line.count("}")
                    elif iam_wildcard_json_re.search(line) and "{" in line:
                        iam_stmt_lines = [(lineno, stripped)]
                        iam_stmt_depth = resource_depth + line.count("{") - line.count("}")
                else:
                    iam_stmt_lines.append((lineno, stripped))
                if in_json_statement_array and iam_stmt_lines is None and "]" in line:
                    in_json_statement_array = False

            if cur_resource_type in rds_types and rds_public_re.search(line):
                add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-rds-public",
                    title="Terraform RDS instance is publicly accessible",
                    cwe_id="CWE-284",
                    severity="high",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Set publicly_accessible = false and place RDS instances in private VPC subnets.",
                )
            if (cur_resource_type == "aws_ebs_volume" or ebs_block_depth is not None) and re.search(
                r"(?i)\bencrypted\s*=\s*false\b", line
            ):
                add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-ebs-unencrypted",
                    title="Terraform EBS volume disables encryption at rest",
                    cwe_id="CWE-311",
                    severity="medium",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Set encrypted = true and specify a KMS key on EBS volumes and block devices.",
                )
            if cur_resource_type == "aws_kms_key" and kms_disabled_re.search(line):
                add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-kms-disabled",
                    title="Terraform KMS key is disabled or disables automatic rotation",
                    cwe_id="CWE-320",
                    severity="medium",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Keep KMS keys enabled and set enable_key_rotation = true.",
                )
            if cur_resource_type in gcs_iam_types and gcs_public_re.search(line):
                add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-public-gcs",
                    title="Terraform GCS bucket grants public access to allUsers/allAuthenticatedUsers",
                    cwe_id="CWE-284",
                    severity="high",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation="Remove allUsers/allAuthenticatedUsers bindings and enforce uniform bucket-level access.",
                )
            if cur_resource_type == "azurerm_storage_container" and azure_public_blob_re.search(
                line
            ):
                add_iac(
                    out,
                    seen,
                    rule_id="iac-tf-public-azure-blob",
                    title="Terraform Azure Storage container permits anonymous public read access",
                    cwe_id="CWE-284",
                    severity="high",
                    category="iac_terraform",
                    file_path=rel_posix,
                    line=lineno,
                    snippet=stripped,
                    remediation='Set container_access_type = "private" and disable public blob access at the account level.',
                )

            next_depth = resource_depth + line.count("{") - line.count("}")
            if iam_stmt_lines is not None and next_depth < iam_stmt_depth:
                flush_iam_statement()
            if ebs_block_depth is not None and next_depth < ebs_block_depth:
                ebs_block_depth = None
            resource_depth = next_depth
            if resource_depth <= 0:
                flush_iam_statement()
                cur_resource_type = ""
                resource_depth = 0
                ebs_block_depth = None
                in_json_statement_array = False

        if imdsv2_optional_re.search(line):
            add_iac(
                out,
                seen,
                rule_id="iac-tf-imdsv2-disabled",
                title='Terraform EC2 metadata allows IMDSv1 (http_tokens = "optional")',
                cwe_id="CWE-918",
                severity="high",
                category="iac_terraform",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation='Enforce IMDSv2 by setting http_tokens = "required" in metadata_options.',
            )
        if public_acl_re.search(line):
            add_iac(
                out,
                seen,
                rule_id="iac-tf-public-s3-acl",
                title="Terraform configures public S3 bucket ACL",
                cwe_id="CWE-284",
                severity="high",
                category="iac_terraform",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Use private ACLs and enable aws_s3_bucket_public_access_block.",
            )
        if unencrypted_re.search(line):
            add_iac(
                out,
                seen,
                rule_id="iac-tf-unencrypted-storage",
                title="Terraform explicitly disables storage encryption",
                cwe_id="CWE-311",
                severity="medium",
                category="iac_terraform",
                file_path=rel_posix,
                line=lineno,
                snippet=stripped,
                remediation="Enable encryption at rest (encrypted = true / storage_encrypted = true).",
            )

        if not in_ingress and re.match(r"^\s*ingress\s*\{", line):
            in_ingress = True
            brace_depth = line.count("{") - line.count("}")
            ingress_ports = []
            ingress_open_line = None
            if brace_depth <= 0:
                in_ingress = False
            continue

        if in_ingress:
            pm = port_re.search(line)
            if pm:
                ingress_ports.append(int(pm.group(2)))
            if cidr_open_re.search(line) and ingress_open_line is None:
                ingress_open_line = (lineno, stripped)
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                flush_ingress()
                in_ingress = False
                ingress_ports = []
                ingress_open_line = None

    flush_iam_statement()
    if in_ingress:
        flush_ingress()
