"""Productized, container-escape-hardened Managed Live Stack Deployer.

Builds and launches isolated per-run target application stacks (with optional
ephemeral MySQL, PostgreSQL, and Redis sidecars) strictly inside a dedicated
Docker ``internal=True`` bridge network (zero public egress, zero host port
publishing, zero host bind mounts, zero Docker socket exposure) and exposes a
locked same-origin HTTP probe for dynamic security verification.

Security invariants:
- NEVER reads, parses, or executes untrusted repository ``docker-compose.yml``
  or ``Dockerfile`` directives (volumes, privileged flags, caps, commands).
- Source code is transferred exclusively via ``project_archive`` tar streams
  (preserving 512 MiB / 50,000-file caps and skipping symlinks/FIFOs).
- Every runtime container enforces ``cap_drop=["ALL"]``,
  ``security_opt=["no-new-privileges:true"]``, ``privileged=False``,
  ``devices=[]``, ``ipc_mode="private"``, bounded memory/swap/PIDs/ulimits,
  and non-root execution.
- Runtime app, DB, Redis, and probe containers attach ONLY to the per-run
  ``internal=True`` network (working around the docker-py quirk where passing
  ``network`` + ``networking_config`` together to ``containers.create()``
  silently drops DNS aliases).
- ``probe_http()`` locks scheme/host/port strictly to ``http://app:<app_port>``
  and disables cross-origin redirects so zero pivoting is possible.
"""

from __future__ import annotations

import ast as ast
import asyncio as asyncio
import base64 as base64
import concurrent.futures
import hashlib as hashlib
import inspect as inspect
import io as io
import json as json
import logging as logging
import math as math
import os as os
import re as re
import secrets as secrets
import shutil as shutil
import sqlite3 as sqlite3
import stat as stat
import sys as sys
import tarfile as tarfile
import tempfile as tempfile
import time as time
import urllib.parse
from collections.abc import Mapping as Mapping
from collections.abc import Sequence as Sequence
from contextlib import suppress as suppress
from copy import deepcopy as deepcopy
from pathlib import Path as Path
from pathlib import PurePosixPath as PurePosixPath
from typing import Any as Any
from typing import Self as Self
from xml.sax.saxutils import escape as xml_escape

import docker as docker  # type: ignore[import-untyped]
from docker.errors import DockerException as DockerException  # type: ignore[import-untyped]
from docker.errors import NotFound as NotFound
from docker.types import Mount as Mount  # type: ignore[import-untyped]
from docker.types import Ulimit as Ulimit
from pydantic import BaseModel as BaseModel
from pydantic import Field as Field

from ..live_authz_prober import _SQL_ADMIN_ROLE_RE as _SQL_ADMIN_ROLE_RE
from ..live_authz_prober import _SQL_SESSION_CREATED_COLS as _SQL_SESSION_CREATED_COLS
from ..live_authz_prober import _SQL_SESSION_EXPIRES_COLS as _SQL_SESSION_EXPIRES_COLS
from ..live_authz_prober import _SQL_SESSION_TABLE_RE as _SQL_SESSION_TABLE_RE
from ..live_authz_prober import _SQL_SESSION_TOKEN_COLS as _SQL_SESSION_TOKEN_COLS
from ..live_authz_prober import _SQL_SESSION_USER_FK_COLS as _SQL_SESSION_USER_FK_COLS
from ..live_authz_prober import _SQL_USER_TABLE_RE as _SQL_USER_TABLE_RE
from ..live_authz_prober import MultiRoleSessionJar as MultiRoleSessionJar
from ..live_authz_prober import _classify_response_guard as _classify_response_guard
from ..live_authz_prober import _detect_session_transport_names as _detect_session_transport_names
from ..live_authz_prober import _format_sql_user_fk_literal as _format_sql_user_fk_literal
from ..live_authz_prober import _strip_sql_comments as _strip_sql_comments
from ._workspace import MAX_ARCHIVE_FILES as MAX_ARCHIVE_FILES
from ._workspace import MAX_ARCHIVE_TOTAL_BYTES as MAX_ARCHIVE_TOTAL_BYTES
from ._workspace import project_archive as project_archive
from .client import create_docker_client as create_docker_client
from .live_stack import _ls_attr as _ls_attr
from .live_stack.canary_and_probes import _CANARY_SERVER_SCRIPT as _CANARY_SERVER_SCRIPT
from .live_stack.canary_and_probes import _PROBE_SCRIPT as _PROBE_SCRIPT
from .live_stack.canary_and_probes import _probe_error_dict as _probe_error_dict
from .live_stack.canary_and_probes import _run_stack_coro_sync as _run_stack_coro_sync
from .live_stack.canary_and_probes import _stack_probe_sync as _stack_probe_sync
from .live_stack.canary_and_probes import (
    _validate_and_lock_probe_url as _validate_and_lock_probe_url,
)
from .live_stack.container_lifecycle import ManagedLiveStack as ManagedLiveStack
from .live_stack.language_blueprints import _PY_CLI_SERVER_LIBS as _PY_CLI_SERVER_LIBS
from .live_stack.language_blueprints import (
    _PY_DECORATOR_ROUTE_METHODS as _PY_DECORATOR_ROUTE_METHODS,
)
from .live_stack.language_blueprints import _PY_NON_HTTP_RUN_RECEIVERS as _PY_NON_HTTP_RUN_RECEIVERS
from .live_stack.language_blueprints import _PY_ROUTE_METHODS as _PY_ROUTE_METHODS
from .live_stack.language_blueprints import _SAFE_PY_SCRIPT_RE as _SAFE_PY_SCRIPT_RE
from .live_stack.language_blueprints import (
    _build_python_import_aliases as _build_python_import_aliases,
)
from .live_stack.language_blueprints import (
    _call_registers_python_route as _call_registers_python_route,
)
from .live_stack.language_blueprints import (
    _collect_unconditional_python_imports as _collect_unconditional_python_imports,
)
from .live_stack.language_blueprints import (
    _decorator_registers_python_route as _decorator_registers_python_route,
)
from .live_stack.language_blueprints import _detect_go_blueprint as _detect_go_blueprint
from .live_stack.language_blueprints import _detect_java_blueprint as _detect_java_blueprint
from .live_stack.language_blueprints import _detect_node_blueprint as _detect_node_blueprint
from .live_stack.language_blueprints import _detect_php_blueprint as _detect_php_blueprint
from .live_stack.language_blueprints import _detect_python_blueprint as _detect_python_blueprint
from .live_stack.language_blueprints import _extract_go_viper_env as _extract_go_viper_env
from .live_stack.language_blueprints import (
    _extract_unconditional_imports_from_stmts as _extract_unconditional_imports_from_stmts,
)
from .live_stack.language_blueprints import _find_go_main_package as _find_go_main_package
from .live_stack.language_blueprints import (
    _find_python_cli_server_entrypoint as _find_python_cli_server_entrypoint,
)
from .live_stack.language_blueprints import _find_python_entrypoint as _find_python_entrypoint
from .live_stack.language_blueprints import (
    _find_python_entrypoint_scored as _find_python_entrypoint_scored,
)
from .live_stack.language_blueprints import (
    _go_mod_has_external_requires as _go_mod_has_external_requires,
)
from .live_stack.language_blueprints import _go_mod_requires_cgo as _go_mod_requires_cgo
from .live_stack.language_blueprints import _has_top_level_main_def as _has_top_level_main_def
from .live_stack.language_blueprints import _infer_python_framework as _infer_python_framework
from .live_stack.language_blueprints import _inspect_python_cli_server as _inspect_python_cli_server
from .live_stack.language_blueprints import _is_import_error_try as _is_import_error_try
from .live_stack.language_blueprints import _is_type_checking_if as _is_type_checking_if
from .live_stack.language_blueprints import _iter_module_level_calls as _iter_module_level_calls
from .live_stack.language_blueprints import (
    _iter_python_entrypoint_candidates as _iter_python_entrypoint_candidates,
)
from .live_stack.language_blueprints import (
    _match_python_file_entrypoint as _match_python_file_entrypoint,
)
from .live_stack.language_blueprints import _parse_getopt_shortopts as _parse_getopt_shortopts
from .live_stack.language_blueprints import (
    _parse_go_mod_requires_and_replaces as _parse_go_mod_requires_and_replaces,
)
from .live_stack.language_blueprints import (
    _parse_python_requirement_modules as _parse_python_requirement_modules,
)
from .live_stack.language_blueprints import (
    _python_app_has_deferred_routes as _python_app_has_deferred_routes,
)
from .live_stack.language_blueprints import (
    _read_bounded_node_orm_hint as _read_bounded_node_orm_hint,
)
from .live_stack.language_blueprints import _resolve_dotted_call as _resolve_dotted_call
from .live_stack.language_blueprints import (
    _stmts_register_python_route as _stmts_register_python_route,
)
from .live_stack.language_blueprints import detect_stack_blueprint as detect_stack_blueprint
from .live_stack.models_and_helpers import _ALLOWED_HTTP_METHODS as _ALLOWED_HTTP_METHODS
from .live_stack.models_and_helpers import (
    _BUILD_RETRY_BACKOFF_SECONDS as _BUILD_RETRY_BACKOFF_SECONDS,
)
from .live_stack.models_and_helpers import _BUILD_RETRY_MAX_ATTEMPTS as _BUILD_RETRY_MAX_ATTEMPTS
from .live_stack.models_and_helpers import _DRUID_PASS_RE as _DRUID_PASS_RE
from .live_stack.models_and_helpers import _DRUID_USER_RE as _DRUID_USER_RE
from .live_stack.models_and_helpers import _GO_CGO_CANDIDATE_IMAGES as _GO_CGO_CANDIDATE_IMAGES
from .live_stack.models_and_helpers import _GO_IMPORT_C_RE as _GO_IMPORT_C_RE
from .live_stack.models_and_helpers import _GO_VIPER_ENV_PREFIX_RE as _GO_VIPER_ENV_PREFIX_RE
from .live_stack.models_and_helpers import _GO_VIPER_KEY_PATTERNS as _GO_VIPER_KEY_PATTERNS
from .live_stack.models_and_helpers import _IGNORED_UNTRUSTED_FILES as _IGNORED_UNTRUSTED_FILES
from .live_stack.models_and_helpers import _JDBC_MYSQL_DB_RE as _JDBC_MYSQL_DB_RE
from .live_stack.models_and_helpers import _JDBC_PG_DB_RE as _JDBC_PG_DB_RE
from .live_stack.models_and_helpers import _MAX_BODY_PREVIEW_CHARS as _MAX_BODY_PREVIEW_CHARS
from .live_stack.models_and_helpers import _MAX_MANIFEST_BYTES as _MAX_MANIFEST_BYTES
from .live_stack.models_and_helpers import _MAX_PREBUILT_JAR_BYTES as _MAX_PREBUILT_JAR_BYTES
from .live_stack.models_and_helpers import _MAX_PROBE_READ_BYTES as _MAX_PROBE_READ_BYTES
from .live_stack.models_and_helpers import _MAX_SQL_INIT_BYTES as _MAX_SQL_INIT_BYTES
from .live_stack.models_and_helpers import _MAX_SQL_SEED_FILE_BYTES as _MAX_SQL_SEED_FILE_BYTES
from .live_stack.models_and_helpers import _MAX_SQL_SEED_FILES as _MAX_SQL_SEED_FILES
from .live_stack.models_and_helpers import _NODE_NPM_CANDIDATE_IMAGES as _NODE_NPM_CANDIDATE_IMAGES
from .live_stack.models_and_helpers import _NODE_ORM_HINT_FILES as _NODE_ORM_HINT_FILES
from .live_stack.models_and_helpers import _NODE_ORM_MYSQL_RE as _NODE_ORM_MYSQL_RE
from .live_stack.models_and_helpers import _NODE_ORM_PG_RE as _NODE_ORM_PG_RE
from .live_stack.models_and_helpers import _PREWARM_BASE_LABEL_KEY as _PREWARM_BASE_LABEL_KEY
from .live_stack.models_and_helpers import _PY_APP_RUN_RE as _PY_APP_RUN_RE
from .live_stack.models_and_helpers import _PY_CREATE_APP_RE as _PY_CREATE_APP_RE
from .live_stack.models_and_helpers import _PY_DIST_TO_IMPORT as _PY_DIST_TO_IMPORT
from .live_stack.models_and_helpers import _PY_FACTORY_RUN_RE as _PY_FACTORY_RUN_RE
from .live_stack.models_and_helpers import _PY_MISSING_MOD_TO_PACKAGE as _PY_MISSING_MOD_TO_PACKAGE
from .live_stack.models_and_helpers import _PY_MODULE_NAME_RE as _PY_MODULE_NAME_RE
from .live_stack.models_and_helpers import _PY_MYSQL_DEP_RE as _PY_MYSQL_DEP_RE
from .live_stack.models_and_helpers import _PY_PG_DEP_RE as _PY_PG_DEP_RE
from .live_stack.models_and_helpers import _PY_REDIS_DEP_RE as _PY_REDIS_DEP_RE
from .live_stack.models_and_helpers import _PY_REQ_NAME_RE as _PY_REQ_NAME_RE
from .live_stack.models_and_helpers import _PY_SKIP_FILES as _PY_SKIP_FILES
from .live_stack.models_and_helpers import _PY_SKIP_SCAN_DIRS as _PY_SKIP_SCAN_DIRS
from .live_stack.models_and_helpers import _PY_TOPLEVEL_APP_RE as _PY_TOPLEVEL_APP_RE
from .live_stack.models_and_helpers import (
    _PY_TOPLEVEL_FACTORY_ASSIGN_RE as _PY_TOPLEVEL_FACTORY_ASSIGN_RE,
)
from .live_stack.models_and_helpers import _PY_TOPLEVEL_FW_RE as _PY_TOPLEVEL_FW_RE
from .live_stack.models_and_helpers import _PY_UVICORN_RUN_RE as _PY_UVICORN_RUN_RE
from .live_stack.models_and_helpers import _PY_UVICORN_RUN_TARGET_RE as _PY_UVICORN_RUN_TARGET_RE
from .live_stack.models_and_helpers import _SAFE_DB_NAME_RE as _SAFE_DB_NAME_RE
from .live_stack.models_and_helpers import _SAFE_GO_PKG_RE as _SAFE_GO_PKG_RE
from .live_stack.models_and_helpers import _SAFE_JVM_PROP_RE as _SAFE_JVM_PROP_RE
from .live_stack.models_and_helpers import _SAFE_NODE_ENTRY_RE as _SAFE_NODE_ENTRY_RE
from .live_stack.models_and_helpers import _SAFE_PY_ENTRYPOINT_RE as _SAFE_PY_ENTRYPOINT_RE
from .live_stack.models_and_helpers import _SAFE_SQL_SEED_DIRS as _SAFE_SQL_SEED_DIRS
from .live_stack.models_and_helpers import _SAFE_SQL_SEED_ROOT_RE as _SAFE_SQL_SEED_ROOT_RE
from .live_stack.models_and_helpers import _SAFE_VIPER_PREFIX_RE as _SAFE_VIPER_PREFIX_RE
from .live_stack.models_and_helpers import _SKIP_SCAN_DIRS as _SKIP_SCAN_DIRS
from .live_stack.models_and_helpers import _STACK_MAX_FSIZE_BYTES as _STACK_MAX_FSIZE_BYTES
from .live_stack.models_and_helpers import _STACK_MAX_NOFILE as _STACK_MAX_NOFILE
from .live_stack.models_and_helpers import (
    _TRANSIENT_BUILD_ERROR_MARKERS as _TRANSIENT_BUILD_ERROR_MARKERS,
)
from .live_stack.models_and_helpers import _UNSAFE_MIRROR_CHAR_RE as _UNSAFE_MIRROR_CHAR_RE
from .live_stack.models_and_helpers import _URI_SCHEME_RE as _URI_SCHEME_RE
from .live_stack.models_and_helpers import DEFAULT_APP_PORT as DEFAULT_APP_PORT
from .live_stack.models_and_helpers import DEFAULT_BASE_SANDBOX_IMAGE as DEFAULT_BASE_SANDBOX_IMAGE
from .live_stack.models_and_helpers import (
    DEFAULT_BUILDER_SANDBOX_IMAGE as DEFAULT_BUILDER_SANDBOX_IMAGE,
)
from .live_stack.models_and_helpers import DEFAULT_CANARY_PORT as DEFAULT_CANARY_PORT
from .live_stack.models_and_helpers import (
    DEFAULT_JVM_GO_SANDBOX_IMAGE as DEFAULT_JVM_GO_SANDBOX_IMAGE,
)
from .live_stack.models_and_helpers import DEFAULT_MAVEN_BUILD_IMAGE as DEFAULT_MAVEN_BUILD_IMAGE
from .live_stack.models_and_helpers import DEFAULT_MYSQL_IMAGE as DEFAULT_MYSQL_IMAGE
from .live_stack.models_and_helpers import DEFAULT_POSTGRES_IMAGE as DEFAULT_POSTGRES_IMAGE
from .live_stack.models_and_helpers import DEFAULT_REDIS_IMAGE as DEFAULT_REDIS_IMAGE
from .live_stack.models_and_helpers import MANAGED_GO_DEPS_VOLUME as MANAGED_GO_DEPS_VOLUME
from .live_stack.models_and_helpers import MANAGED_M2_CACHE_VOLUME as MANAGED_M2_CACHE_VOLUME
from .live_stack.models_and_helpers import MANAGED_NODE_DEPS_VOLUME as MANAGED_NODE_DEPS_VOLUME
from .live_stack.models_and_helpers import MANAGED_PY_DEPS_VOLUME as MANAGED_PY_DEPS_VOLUME
from .live_stack.models_and_helpers import PREFERRED_POSTGRES_IMAGES as PREFERRED_POSTGRES_IMAGES
from .live_stack.models_and_helpers import PREWARM_BASE_GO_VOLUME as PREWARM_BASE_GO_VOLUME
from .live_stack.models_and_helpers import PREWARM_BASE_M2_VOLUME as PREWARM_BASE_M2_VOLUME
from .live_stack.models_and_helpers import PREWARM_BASE_NPM_VOLUME as PREWARM_BASE_NPM_VOLUME
from .live_stack.models_and_helpers import PREWARM_BASE_PIP_VOLUME as PREWARM_BASE_PIP_VOLUME
from .live_stack.models_and_helpers import StackBlueprint as StackBlueprint
from .live_stack.models_and_helpers import StackDependencyError as StackDependencyError
from .live_stack.models_and_helpers import _build_maven_settings_xml as _build_maven_settings_xml
from .live_stack.models_and_helpers import _collect_spring_configs as _collect_spring_configs
from .live_stack.models_and_helpers import _collect_sql_init_files as _collect_sql_init_files
from .live_stack.models_and_helpers import (
    _extract_framework_runtime_overrides as _extract_framework_runtime_overrides,
)
from .live_stack.models_and_helpers import _fact_is_enabled as _fact_is_enabled
from .live_stack.models_and_helpers import _find_prewarm_base_volume as _find_prewarm_base_volume
from .live_stack.models_and_helpers import _has_symlink_component as _has_symlink_component
from .live_stack.models_and_helpers import _is_transient_build_error as _is_transient_build_error
from .live_stack.models_and_helpers import _make_tar_from_bytes as _make_tar_from_bytes
from .live_stack.models_and_helpers import _make_writable_subdir_tar as _make_writable_subdir_tar
from .live_stack.models_and_helpers import _norm_truth_key as _norm_truth_key
from .live_stack.models_and_helpers import _read_goproxy_env as _read_goproxy_env
from .live_stack.models_and_helpers import _read_mirror_url_env as _read_mirror_url_env
from .live_stack.models_and_helpers import _safe_read_text as _safe_read_text
from .live_stack.models_and_helpers import _safe_rel_posix as _safe_rel_posix
from .live_stack.models_and_helpers import _sql_seed_sort_key as _sql_seed_sort_key
from .live_stack.models_and_helpers import _stack_ulimits as _stack_ulimits
from .live_stack.models_and_helpers import _truth_table_views as _truth_table_views
from .live_stack.models_and_helpers import _validate_goproxy as _validate_goproxy
from .live_stack.models_and_helpers import (
    _validate_header_or_cookie_map as _validate_header_or_cookie_map,
)
from .live_stack.models_and_helpers import _validate_mirror_url as _validate_mirror_url
from .live_stack.models_and_helpers import discover_safe_sql_seeds as discover_safe_sql_seeds
from .live_stack.models_and_helpers import logger as logger
from .live_stack.models_and_helpers import (
    resolve_local_postgres_image as resolve_local_postgres_image,
)
from .live_stack.sql_and_session_seed import _COOKIE_ATTR_SKIP as _COOKIE_ATTR_SKIP
from .live_stack.sql_and_session_seed import _DEFAULT_LOGIN_PATHS as _DEFAULT_LOGIN_PATHS
from .live_stack.sql_and_session_seed import _DEFAULT_REGISTER_PATHS as _DEFAULT_REGISTER_PATHS
from .live_stack.sql_and_session_seed import _SAFE_EPHEMERAL_USER_RE as _SAFE_EPHEMERAL_USER_RE
from .live_stack.sql_and_session_seed import _SAFE_HEX_RE as _SAFE_HEX_RE
from .live_stack.sql_and_session_seed import (
    _SESSION_SEED_DATA_FILE_RE as _SESSION_SEED_DATA_FILE_RE,
)
from .live_stack.sql_and_session_seed import _SESSION_SQL_FILE_RE as _SESSION_SQL_FILE_RE
from .live_stack.sql_and_session_seed import _SESSION_SQL_MAX_FILES as _SESSION_SQL_MAX_FILES
from .live_stack.sql_and_session_seed import _SQL_AUTO_ID_RE as _SQL_AUTO_ID_RE
from .live_stack.sql_and_session_seed import _SQL_CONSTRAINT_START_RE as _SQL_CONSTRAINT_START_RE
from .live_stack.sql_and_session_seed import _SQL_CREATE_TABLE_RE as _SQL_CREATE_TABLE_RE
from .live_stack.sql_and_session_seed import _SQL_HAS_DEFAULT_RE as _SQL_HAS_DEFAULT_RE
from .live_stack.sql_and_session_seed import _SQL_IDENT_RE as _SQL_IDENT_RE
from .live_stack.sql_and_session_seed import _SQL_INSERT_INTO_RE as _SQL_INSERT_INTO_RE
from .live_stack.sql_and_session_seed import _SQL_NOT_NULL_RE as _SQL_NOT_NULL_RE
from .live_stack.sql_and_session_seed import _SQLITE_COOKIE_LOOKUP_RE as _SQLITE_COOKIE_LOOKUP_RE
from .live_stack.sql_and_session_seed import _SQLITE_DB_SUFFIXES as _SQLITE_DB_SUFFIXES
from .live_stack.sql_and_session_seed import _SQLITE_DDL_HINT_RE as _SQLITE_DDL_HINT_RE
from .live_stack.sql_and_session_seed import _SQLITE_EPOCH_2099 as _SQLITE_EPOCH_2099
from .live_stack.sql_and_session_seed import _SQLITE_HDR_LOOKUP_RE as _SQLITE_HDR_LOOKUP_RE
from .live_stack.sql_and_session_seed import _SQLITE_IGNORED_HEADERS as _SQLITE_IGNORED_HEADERS
from .live_stack.sql_and_session_seed import _SQLITE_INT_TYPE_RE as _SQLITE_INT_TYPE_RE
from .live_stack.sql_and_session_seed import _SQLITE_MAX_DB_BYTES as _SQLITE_MAX_DB_BYTES
from .live_stack.sql_and_session_seed import _SQLITE_MAX_DB_FILES as _SQLITE_MAX_DB_FILES
from .live_stack.sql_and_session_seed import (
    _SQLITE_SESSION_NAME_HINT_RE as _SQLITE_SESSION_NAME_HINT_RE,
)
from .live_stack.sql_and_session_seed import (
    _SQLITE_TRANSPORT_SCAN_EXTS as _SQLITE_TRANSPORT_SCAN_EXTS,
)
from .live_stack.sql_and_session_seed import _attempt_http_login as _attempt_http_login
from .live_stack.sql_and_session_seed import _attempt_http_register as _attempt_http_register
from .live_stack.sql_and_session_seed import (
    _collect_bounded_sql_seed_files as _collect_bounded_sql_seed_files,
)
from .live_stack.sql_and_session_seed import (
    _detect_generic_session_transport_names as _detect_generic_session_transport_names,
)
from .live_stack.sql_and_session_seed import _detect_sqlite_db_files as _detect_sqlite_db_files
from .live_stack.sql_and_session_seed import _exec_mysql_sql_b64 as _exec_mysql_sql_b64
from .live_stack.sql_and_session_seed import _extract_auth_paths as _extract_auth_paths
from .live_stack.sql_and_session_seed import (
    _extract_login_credentials as _extract_login_credentials,
)
from .live_stack.sql_and_session_seed import _extract_paren_block as _extract_paren_block
from .live_stack.sql_and_session_seed import (
    _find_managed_db_container as _find_managed_db_container,
)
from .live_stack.sql_and_session_seed import (
    _inspect_sqlite_db_tables_and_users as _inspect_sqlite_db_tables_and_users,
)
from .live_stack.sql_and_session_seed import (
    _materialize_sql_session_seed as _materialize_sql_session_seed,
)
from .live_stack.sql_and_session_seed import (
    _materialize_sqlite_session_seed as _materialize_sqlite_session_seed,
)
from .live_stack.sql_and_session_seed import _parse_create_tables as _parse_create_tables
from .live_stack.sql_and_session_seed import _parse_set_cookies as _parse_set_cookies
from .live_stack.sql_and_session_seed import _parse_sql_tuples as _parse_sql_tuples
from .live_stack.sql_and_session_seed import _pick_session_table_spec as _pick_session_table_spec
from .live_stack.sql_and_session_seed import _plan_sql_session_seed as _plan_sql_session_seed
from .live_stack.sql_and_session_seed import _plan_sqlite_session_seed as _plan_sqlite_session_seed
from .live_stack.sql_and_session_seed import (
    _seed_ruoyi_mysql_accounts as _seed_ruoyi_mysql_accounts,
)
from .live_stack.sql_and_session_seed import _seed_sqlite_db_copy as _seed_sqlite_db_copy
from .live_stack.sql_and_session_seed import (
    _select_session_seed_users as _select_session_seed_users,
)
from .live_stack.sql_and_session_seed import _split_top_level_commas as _split_top_level_commas
from .live_stack.sql_and_session_seed import _unquote_sql_ident as _unquote_sql_ident
from .live_stack.sql_and_session_seed import (
    provision_multirole_sessions as provision_multirole_sessions,
)
from .manager import _validate_exec_env as _validate_exec_env

__all__ = [
    "ast", "asyncio", "base64", "concurrent", "hashlib", "inspect", "io", "json", "logging",
    "math", "os", "re", "secrets", "shutil", "sqlite3", "stat", "sys", "tarfile", "tempfile",
    "time", "urllib", "Mapping", "Sequence", "suppress", "deepcopy", "Path", "PurePosixPath",
    "Any", "Self", "xml_escape", "docker", "DockerException", "NotFound", "Mount", "Ulimit",
    "BaseModel", "Field", "_SQL_ADMIN_ROLE_RE", "_SQL_SESSION_CREATED_COLS",
    "_SQL_SESSION_EXPIRES_COLS", "_SQL_SESSION_TABLE_RE", "_SQL_SESSION_TOKEN_COLS",
    "_SQL_SESSION_USER_FK_COLS", "_SQL_USER_TABLE_RE", "MultiRoleSessionJar",
    "_classify_response_guard", "_detect_session_transport_names",
    "_format_sql_user_fk_literal", "_strip_sql_comments", "MAX_ARCHIVE_FILES",
    "MAX_ARCHIVE_TOTAL_BYTES", "project_archive", "create_docker_client", "_validate_exec_env",
    "logger", "DEFAULT_APP_PORT", "DEFAULT_CANARY_PORT", "DEFAULT_BASE_SANDBOX_IMAGE",
    "DEFAULT_JVM_GO_SANDBOX_IMAGE", "DEFAULT_BUILDER_SANDBOX_IMAGE",
    "DEFAULT_MAVEN_BUILD_IMAGE", "DEFAULT_MYSQL_IMAGE", "DEFAULT_POSTGRES_IMAGE",
    "PREFERRED_POSTGRES_IMAGES", "DEFAULT_REDIS_IMAGE", "MANAGED_M2_CACHE_VOLUME",
    "MANAGED_PY_DEPS_VOLUME", "MANAGED_GO_DEPS_VOLUME", "MANAGED_NODE_DEPS_VOLUME",
    "PREWARM_BASE_M2_VOLUME", "PREWARM_BASE_PIP_VOLUME", "PREWARM_BASE_GO_VOLUME",
    "PREWARM_BASE_NPM_VOLUME", "_PREWARM_BASE_LABEL_KEY", "_BUILD_RETRY_MAX_ATTEMPTS",
    "_BUILD_RETRY_BACKOFF_SECONDS", "_TRANSIENT_BUILD_ERROR_MARKERS", "_UNSAFE_MIRROR_CHAR_RE",
    "_NODE_NPM_CANDIDATE_IMAGES", "_GO_CGO_CANDIDATE_IMAGES", "_PY_SKIP_SCAN_DIRS",
    "_PY_SKIP_FILES", "_PY_DIST_TO_IMPORT", "_PY_MISSING_MOD_TO_PACKAGE", "_PY_MODULE_NAME_RE",
    "_PY_REQ_NAME_RE", "_PY_TOPLEVEL_FW_RE", "_PY_CREATE_APP_RE",
    "_PY_TOPLEVEL_FACTORY_ASSIGN_RE", "_PY_UVICORN_RUN_TARGET_RE", "_PY_UVICORN_RUN_RE",
    "_PY_APP_RUN_RE", "_PY_FACTORY_RUN_RE", "_PY_TOPLEVEL_APP_RE", "_GO_IMPORT_C_RE",
    "_SAFE_VIPER_PREFIX_RE", "_GO_VIPER_ENV_PREFIX_RE", "_GO_VIPER_KEY_PATTERNS",
    "_MAX_MANIFEST_BYTES", "_MAX_SQL_SEED_FILE_BYTES", "_MAX_SQL_SEED_FILES",
    "_MAX_SQL_INIT_BYTES", "_SAFE_SQL_SEED_ROOT_RE", "_SAFE_SQL_SEED_DIRS", "_PY_PG_DEP_RE",
    "_PY_MYSQL_DEP_RE", "_PY_REDIS_DEP_RE", "_NODE_ORM_HINT_FILES", "_NODE_ORM_MYSQL_RE",
    "_NODE_ORM_PG_RE", "_MAX_PREBUILT_JAR_BYTES", "_STACK_MAX_FSIZE_BYTES",
    "_STACK_MAX_NOFILE", "_MAX_BODY_PREVIEW_CHARS", "_MAX_PROBE_READ_BYTES", "_SKIP_SCAN_DIRS",
    "_IGNORED_UNTRUSTED_FILES", "_ALLOWED_HTTP_METHODS", "_SAFE_DB_NAME_RE",
    "_SAFE_JVM_PROP_RE", "_SAFE_GO_PKG_RE", "_SAFE_PY_ENTRYPOINT_RE", "_SAFE_NODE_ENTRY_RE",
    "_JDBC_MYSQL_DB_RE", "_JDBC_PG_DB_RE", "_URI_SCHEME_RE", "_DRUID_USER_RE",
    "_DRUID_PASS_RE", "StackDependencyError", "StackBlueprint", "_norm_truth_key",
    "_truth_table_views", "_fact_is_enabled", "_extract_framework_runtime_overrides",
    "_stack_ulimits", "_safe_read_text", "_safe_rel_posix", "_has_symlink_component",
    "_sql_seed_sort_key", "resolve_local_postgres_image", "discover_safe_sql_seeds",
    "_collect_sql_init_files", "_collect_spring_configs", "_make_tar_from_bytes",
    "_make_writable_subdir_tar", "_validate_header_or_cookie_map", "_validate_mirror_url",
    "_read_mirror_url_env", "_validate_goproxy", "_read_goproxy_env",
    "_build_maven_settings_xml", "_find_prewarm_base_volume", "_is_transient_build_error",
    "_PROBE_SCRIPT", "_CANARY_SERVER_SCRIPT", "_validate_and_lock_probe_url",
    "_probe_error_dict", "_run_stack_coro_sync", "_stack_probe_sync", "_SQL_IDENT_RE",
    "_SESSION_SQL_FILE_RE", "_SESSION_SEED_DATA_FILE_RE", "_SQL_CREATE_TABLE_RE",
    "_SQL_INSERT_INTO_RE", "_SQL_CONSTRAINT_START_RE", "_SQL_NOT_NULL_RE", "_SQL_AUTO_ID_RE",
    "_SQL_HAS_DEFAULT_RE", "_SESSION_SQL_MAX_FILES", "_SQLITE_DB_SUFFIXES",
    "_SQLITE_MAX_DB_BYTES", "_SQLITE_MAX_DB_FILES", "_SQLITE_EPOCH_2099",
    "_SQLITE_TRANSPORT_SCAN_EXTS", "_SQLITE_HDR_LOOKUP_RE", "_SQLITE_COOKIE_LOOKUP_RE",
    "_SQLITE_IGNORED_HEADERS", "_SQLITE_SESSION_NAME_HINT_RE", "_SQLITE_DDL_HINT_RE",
    "_SQLITE_INT_TYPE_RE", "_detect_sqlite_db_files",
    "_detect_generic_session_transport_names", "_select_session_seed_users",
    "_pick_session_table_spec", "_inspect_sqlite_db_tables_and_users",
    "_plan_sqlite_session_seed", "_materialize_sqlite_session_seed", "_seed_sqlite_db_copy",
    "_collect_bounded_sql_seed_files", "_unquote_sql_ident", "_extract_paren_block",
    "_split_top_level_commas", "_parse_sql_tuples", "_parse_create_tables",
    "_plan_sql_session_seed", "_materialize_sql_session_seed", "_SAFE_EPHEMERAL_USER_RE",
    "_SAFE_HEX_RE", "_DEFAULT_LOGIN_PATHS", "_DEFAULT_REGISTER_PATHS", "_COOKIE_ATTR_SKIP",
    "_extract_auth_paths", "_find_managed_db_container", "_exec_mysql_sql_b64",
    "_seed_ruoyi_mysql_accounts", "_parse_set_cookies", "_extract_login_credentials",
    "_attempt_http_login", "_attempt_http_register", "provision_multirole_sessions",
    "_detect_java_blueprint", "_find_go_main_package", "_parse_go_mod_requires_and_replaces",
    "_go_mod_has_external_requires", "_go_mod_requires_cgo", "_extract_go_viper_env",
    "_detect_go_blueprint", "_PY_DECORATOR_ROUTE_METHODS", "_PY_ROUTE_METHODS",
    "_PY_CLI_SERVER_LIBS", "_PY_NON_HTTP_RUN_RECEIVERS", "_SAFE_PY_SCRIPT_RE",
    "_infer_python_framework", "_call_registers_python_route",
    "_decorator_registers_python_route", "_stmts_register_python_route",
    "_python_app_has_deferred_routes", "_match_python_file_entrypoint",
    "_iter_python_entrypoint_candidates", "_find_python_entrypoint_scored",
    "_find_python_entrypoint", "_build_python_import_aliases", "_resolve_dotted_call",
    "_parse_getopt_shortopts", "_iter_module_level_calls", "_inspect_python_cli_server",
    "_has_top_level_main_def", "_find_python_cli_server_entrypoint", "_is_import_error_try",
    "_is_type_checking_if", "_extract_unconditional_imports_from_stmts",
    "_collect_unconditional_python_imports", "_parse_python_requirement_modules",
    "_detect_python_blueprint", "_read_bounded_node_orm_hint", "_detect_node_blueprint",
    "_detect_php_blueprint", "detect_stack_blueprint", "ManagedLiveStack", "_ls_attr",
]
