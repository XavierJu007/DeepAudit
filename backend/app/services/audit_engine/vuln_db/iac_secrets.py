"""Deterministic IaC misconfiguration and redacted secret scanner.

Thin backward-compatible facade over ``app.services.audit_engine.vuln_db.iac_secrets_pkg``.
"""

from __future__ import annotations

import math as math
import re as re
from collections import Counter as Counter
from collections.abc import Iterable as Iterable
from pathlib import Path as Path
from pathlib import PurePosixPath as PurePosixPath
from pathlib import PureWindowsPath as PureWindowsPath
from typing import Any as Any

from .iac_secrets_pkg.ci_and_terraform import (
    _GHA_CHECKOUT_REF_RE as _GHA_CHECKOUT_REF_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _GHA_PERMS_WRITE_ALL_RE as _GHA_PERMS_WRITE_ALL_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _GHA_PR_TARGET_RE as _GHA_PR_TARGET_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _GHA_SHA40_RE as _GHA_SHA40_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _GHA_UNTRUSTED_EXPR_RE as _GHA_UNTRUSTED_EXPR_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _GHA_USES_RE as _GHA_USES_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_AZURE_PUBLIC_BLOB_RE as _TF_AZURE_PUBLIC_BLOB_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_CIDR_OPEN_RE as _TF_CIDR_OPEN_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_EBS_BLOCK_RE as _TF_EBS_BLOCK_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_GCS_IAM_TYPES as _TF_GCS_IAM_TYPES,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_GCS_PUBLIC_RE as _TF_GCS_PUBLIC_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_IAM_DENY_HCL_RE as _TF_IAM_DENY_HCL_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_IAM_DENY_JSON_RE as _TF_IAM_DENY_JSON_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_IAM_POLICY_TYPES as _TF_IAM_POLICY_TYPES,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_IAM_WILDCARD_HCL_RE as _TF_IAM_WILDCARD_HCL_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_IAM_WILDCARD_JSON_RE as _TF_IAM_WILDCARD_JSON_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_IMDSV2_OPTIONAL_RE as _TF_IMDSV2_OPTIONAL_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_KMS_DISABLED_RE as _TF_KMS_DISABLED_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_PORT_RE as _TF_PORT_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_PUBLIC_ACL_RE as _TF_PUBLIC_ACL_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_RDS_PUBLIC_RE as _TF_RDS_PUBLIC_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_RDS_TYPES as _TF_RDS_TYPES,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_RESOURCE_HEADER_RE as _TF_RESOURCE_HEADER_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _TF_UNENCRYPTED_RE as _TF_UNENCRYPTED_RE,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _scan_gha as _scan_gha,
)
from .iac_secrets_pkg.ci_and_terraform import (
    _scan_terraform as _scan_terraform,
)
from .iac_secrets_pkg.common import (
    _LOCKFILES as _LOCKFILES,
)
from .iac_secrets_pkg.common import (
    _MAX_FILE_BYTES as _MAX_FILE_BYTES,
)
from .iac_secrets_pkg.common import (
    _MAX_SNIPPET_CHARS as _MAX_SNIPPET_CHARS,
)
from .iac_secrets_pkg.common import (
    _SENSITIVE_PORTS as _SENSITIVE_PORTS,
)
from .iac_secrets_pkg.common import (
    _SEVERITY_RANK as _SEVERITY_RANK,
)
from .iac_secrets_pkg.common import (
    _SKIP_DIRS as _SKIP_DIRS,
)
from .iac_secrets_pkg.common import (
    _add_iac as _add_iac,
)
from .iac_secrets_pkg.common import (
    _iac_attr as _iac_attr,
)
from .iac_secrets_pkg.common import (
    _safe_rel_path as _safe_rel_path,
)
from .iac_secrets_pkg.common import (
    _strip_yaml_comment as _strip_yaml_comment,
)
from .iac_secrets_pkg.containers_and_env import (
    _COMPOSE_EXPOSED_DB_PORT_RE as _COMPOSE_EXPOSED_DB_PORT_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _COMPOSE_HOST_NET_RE as _COMPOSE_HOST_NET_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _COMPOSE_PRIV_RE as _COMPOSE_PRIV_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _COMPOSE_SOCK_RE as _COMPOSE_SOCK_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOCKER_ADD_HTTP_RE as _DOCKER_ADD_HTTP_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOCKER_CHMOD_777_RE as _DOCKER_CHMOD_777_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOCKER_CURL_PIPE_RE as _DOCKER_CURL_PIPE_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOCKER_ENV_ARG_SECRET_RE as _DOCKER_ENV_ARG_SECRET_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOCKER_FROM_LATEST_RE as _DOCKER_FROM_LATEST_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOCKER_SECRET_PLACEHOLDER_RE as _DOCKER_SECRET_PLACEHOLDER_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOCKER_USER_RE as _DOCKER_USER_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOTENV_ASSIGN_RE as _DOTENV_ASSIGN_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOTENV_DSN_KEY_RE as _DOTENV_DSN_KEY_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOTENV_EXTRA_PLACEHOLDER_RE as _DOTENV_EXTRA_PLACEHOLDER_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOTENV_SECRET_KEY_RE as _DOTENV_SECRET_KEY_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _DOTENV_SKIP_KEY_RE as _DOTENV_SKIP_KEY_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _HELM_PLACEHOLDER_RE as _HELM_PLACEHOLDER_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _HELM_SECRET_KEY_RE as _HELM_SECRET_KEY_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _HELM_SKIP_KEY_RE as _HELM_SKIP_KEY_RE,
)
from .iac_secrets_pkg.containers_and_env import (
    _scan_compose as _scan_compose,
)
from .iac_secrets_pkg.containers_and_env import (
    _scan_dockerfile as _scan_dockerfile,
)
from .iac_secrets_pkg.containers_and_env import (
    _scan_dotenv as _scan_dotenv,
)
from .iac_secrets_pkg.containers_and_env import (
    _scan_helm_values as _scan_helm_values,
)
from .iac_secrets_pkg.containers_and_env import (
    _strip_env_value as _strip_env_value,
)
from .iac_secrets_pkg.k8s import (
    _K8S_AUTOMOUNT_FALSE_RE as _K8S_AUTOMOUNT_FALSE_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_AUTOMOUNT_TRUE_RE as _K8S_AUTOMOUNT_TRUE_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_CAP_ADD_INLINE_RE as _K8S_CAP_ADD_INLINE_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_CAP_ADD_KEY_RE as _K8S_CAP_ADD_KEY_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_CAP_DROP_KEY_RE as _K8S_CAP_DROP_KEY_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_DANGEROUS_CAPS as _K8S_DANGEROUS_CAPS,
)
from .iac_secrets_pkg.k8s import (
    _K8S_HOSTPATH_VAL_RE as _K8S_HOSTPATH_VAL_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_KIND_RE as _K8S_KIND_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_LIST_ITEM_RE as _K8S_LIST_ITEM_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_RBAC_KINDS as _K8S_RBAC_KINDS,
)
from .iac_secrets_pkg.k8s import (
    _K8S_RO_ROOTFS_FALSE_RE as _K8S_RO_ROOTFS_FALSE_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_RO_ROOTFS_TRUE_RE as _K8S_RO_ROOTFS_TRUE_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_RULES as _K8S_RULES,
)
from .iac_secrets_pkg.k8s import (
    _K8S_SA_NAME_RE as _K8S_SA_NAME_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_WILDCARD_INLINE_RE as _K8S_WILDCARD_INLINE_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_WILDCARD_KEY_RE as _K8S_WILDCARD_KEY_RE,
)
from .iac_secrets_pkg.k8s import (
    _K8S_WORKLOAD_KINDS as _K8S_WORKLOAD_KINDS,
)
from .iac_secrets_pkg.k8s import (
    _K8S_YAML_DOC_SEP_RE as _K8S_YAML_DOC_SEP_RE,
)
from .iac_secrets_pkg.k8s import (
    _is_sensitive_hostpath as _is_sensitive_hostpath,
)
from .iac_secrets_pkg.k8s import (
    _scan_k8s as _scan_k8s,
)
from .iac_secrets_pkg.k8s import (
    _scan_k8s_doc as _scan_k8s_doc,
)
from .iac_secrets_pkg.scanner import (
    _classify_iac as _classify_iac,
)
from .iac_secrets_pkg.scanner import (
    scan_iac_and_secrets as scan_iac_and_secrets,
)
from .iac_secrets_pkg.secrets import (
    _DB_DSN_PASSWORD_RE as _DB_DSN_PASSWORD_RE,
)
from .iac_secrets_pkg.secrets import (
    _ENTROPY_ASSIGN_RE as _ENTROPY_ASSIGN_RE,
)
from .iac_secrets_pkg.secrets import (
    _NEW_SECRET_TOKEN_PREFIXES as _NEW_SECRET_TOKEN_PREFIXES,
)
from .iac_secrets_pkg.secrets import (
    _PLACEHOLDER_RE as _PLACEHOLDER_RE,
)
from .iac_secrets_pkg.secrets import (
    _SECRET_PATTERNS as _SECRET_PATTERNS,
)
from .iac_secrets_pkg.secrets import (
    _SIMPLE_WEAK_PW_RE as _SIMPLE_WEAK_PW_RE,
)
from .iac_secrets_pkg.secrets import (
    _UUID_RE as _UUID_RE,
)
from .iac_secrets_pkg.secrets import (
    _WEAK_DSN_PASSWORDS as _WEAK_DSN_PASSWORDS,
)
from .iac_secrets_pkg.secrets import (
    _redact_secret as _redact_secret,
)
from .iac_secrets_pkg.secrets import (
    _sanitize_secret_snippet as _sanitize_secret_snippet,
)
from .iac_secrets_pkg.secrets import (
    _scan_secrets_in_text as _scan_secrets_in_text,
)
from .iac_secrets_pkg.secrets import (
    _shannon_entropy as _shannon_entropy,
)
from .iac_secrets_pkg.secrets import (
    _should_skip_secret_match as _should_skip_secret_match,
)
from .iac_secrets_pkg.secrets import (
    redact_secret_text as redact_secret_text,
)

__all__ = ["redact_secret_text", "scan_iac_and_secrets"]
