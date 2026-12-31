"""Deterministic storage-mediated 2nd-order flow bridge analyzer.

Detects write sites and dangerous read sinks across SQL (Java MyBatis XML / JPA /
JdbcTemplate, Python SQLAlchemy / Django ORM / raw SQL, Go GORM / database/sql,
Node/TS Prisma / Knex / TypeORM / Sequelize / raw SQL), Redis, and local file /
upload storage. Links writes to reads on normalized ``(storage_kind, target_name)``
only when the writer is externally reachable, and emits ``ServerOnlyStorageFact``
records when sensitive storage has solely server-internal writers.

Self-contained (stdlib only; zero internal ``audit_engine`` imports) to preserve
the zero-cycle import invariant.
"""

from __future__ import annotations

import ast as ast
import hashlib as hashlib
import os as os
import re as re
from collections import defaultdict as defaultdict
from collections import deque as deque
from dataclasses import dataclass as dataclass
from dataclasses import field as field
from pathlib import Path as Path
from typing import Any as Any

from .second_order import _so_attr as _so_attr
from .second_order.ast_detectors import _GO_FUNC_SIG_RE as _GO_FUNC_SIG_RE
from .second_order.ast_detectors import _GO_STRUCT_RE as _GO_STRUCT_RE
from .second_order.ast_detectors import _GO_TABLE_NAME_RE as _GO_TABLE_NAME_RE
from .second_order.ast_detectors import _JAVA_CLASS_DECL_RE as _JAVA_CLASS_DECL_RE
from .second_order.ast_detectors import _JAVA_COLUMN_ANN_RE as _JAVA_COLUMN_ANN_RE
from .second_order.ast_detectors import _JAVA_ENTITY_ANN_RE as _JAVA_ENTITY_ANN_RE
from .second_order.ast_detectors import _JAVA_ENTITY_NAME_RE as _JAVA_ENTITY_NAME_RE
from .second_order.ast_detectors import _JAVA_FIELD_DECL_RE as _JAVA_FIELD_DECL_RE
from .second_order.ast_detectors import _JAVA_METHOD_SIG_RE as _JAVA_METHOD_SIG_RE
from .second_order.ast_detectors import _JAVA_REPO_VAR_RE as _JAVA_REPO_VAR_RE
from .second_order.ast_detectors import _JAVA_RESERVED_NAMES as _JAVA_RESERVED_NAMES
from .second_order.ast_detectors import _JAVA_STR_CONCAT_RE as _JAVA_STR_CONCAT_RE
from .second_order.ast_detectors import _JAVA_TABLE_ANN_RE as _JAVA_TABLE_ANN_RE
from .second_order.ast_detectors import _JS_FUNC_SIG_RE as _JS_FUNC_SIG_RE
from .second_order.ast_detectors import _JS_RESERVED_NAMES as _JS_RESERVED_NAMES
from .second_order.ast_detectors import _MYBATIS_INCLUDE_RE as _MYBATIS_INCLUDE_RE
from .second_order.ast_detectors import _MYBATIS_INTERP_RE as _MYBATIS_INTERP_RE
from .second_order.ast_detectors import _MYBATIS_NAMESPACE_RE as _MYBATIS_NAMESPACE_RE
from .second_order.ast_detectors import _MYBATIS_PARAM_RE as _MYBATIS_PARAM_RE
from .second_order.ast_detectors import _MYBATIS_RESULT_PROP_RE as _MYBATIS_RESULT_PROP_RE
from .second_order.ast_detectors import _MYBATIS_SELECT_RE as _MYBATIS_SELECT_RE
from .second_order.ast_detectors import _MYBATIS_SQL_FRAG_RE as _MYBATIS_SQL_FRAG_RE
from .second_order.ast_detectors import _MYBATIS_STMT_RE as _MYBATIS_STMT_RE
from .second_order.ast_detectors import _PRISMA_MAP_RE as _PRISMA_MAP_RE
from .second_order.ast_detectors import _PRISMA_MODEL_RE as _PRISMA_MODEL_RE
from .second_order.ast_detectors import _SEQUELIZE_DEFINE_RE as _SEQUELIZE_DEFINE_RE
from .second_order.ast_detectors import _SEQUELIZE_TABLE_NAME_RE as _SEQUELIZE_TABLE_NAME_RE
from .second_order.ast_detectors import _SQL_COL_TOKEN_RE as _SQL_COL_TOKEN_RE
from .second_order.ast_detectors import _SQL_INSERT_RE as _SQL_INSERT_RE
from .second_order.ast_detectors import _SQL_SELECT_RE as _SQL_SELECT_RE
from .second_order.ast_detectors import _SQL_SET_COL_RE as _SQL_SET_COL_RE
from .second_order.ast_detectors import _SQL_UPDATE_RE as _SQL_UPDATE_RE
from .second_order.ast_detectors import _STR_CONST_RE as _STR_CONST_RE
from .second_order.ast_detectors import _TYPEORM_ENTITY_RE as _TYPEORM_ENTITY_RE
from .second_order.ast_detectors import _build_model_index as _build_model_index
from .second_order.ast_detectors import (
    _count_braces_outside_strings as _count_braces_outside_strings,
)
from .second_order.ast_detectors import _expand_mybatis_includes as _expand_mybatis_includes
from .second_order.ast_detectors import _extract_brace_spans as _extract_brace_spans
from .second_order.ast_detectors import _extract_go_spans as _extract_go_spans
from .second_order.ast_detectors import _extract_python_spans as _extract_python_spans
from .second_order.ast_detectors import _extract_select_columns as _extract_select_columns
from .second_order.ast_detectors import (
    _extract_sql_write_table_and_cols as _extract_sql_write_table_and_cols,
)
from .second_order.ast_detectors import _extract_string_constants as _extract_string_constants
from .second_order.ast_detectors import _extract_symbol_spans as _extract_symbol_spans
from .second_order.ast_detectors import _index_go_models as _index_go_models
from .second_order.ast_detectors import _index_java_entity as _index_java_entity
from .second_order.ast_detectors import _index_mybatis_xml as _index_mybatis_xml
from .second_order.ast_detectors import _index_node_models as _index_node_models
from .second_order.ast_detectors import _index_prisma_models as _index_prisma_models
from .second_order.ast_detectors import _index_python_models as _index_python_models
from .second_order.ast_detectors import _pick_matching_mybatis_stmt as _pick_matching_mybatis_stmt
from .second_order.ast_detectors import _resolve_cols_for_target as _resolve_cols_for_target
from .second_order.ast_detectors import _resolve_model_table as _resolve_model_table
from .second_order.ast_detectors import _symbol_at_line as _symbol_at_line
from .second_order.bridge_matcher import _CONST_LITERAL_RE as _CONST_LITERAL_RE
from .second_order.bridge_matcher import _ENUM_CONST_RE as _ENUM_CONST_RE
from .second_order.bridge_matcher import _GO_DIRECT_READ_RE as _GO_DIRECT_READ_RE
from .second_order.bridge_matcher import _LOCAL_VAR_DECL_RE as _LOCAL_VAR_DECL_RE
from .second_order.bridge_matcher import _READ_LOOKUP_METHOD_RE as _READ_LOOKUP_METHOD_RE
from .second_order.bridge_matcher import _SAFE_GET_METHOD_RE as _SAFE_GET_METHOD_RE
from .second_order.bridge_matcher import _SAFE_GET_RECV_RE as _SAFE_GET_RECV_RE
from .second_order.bridge_matcher import _SAFE_UTIL_CALL_RE as _SAFE_UTIL_CALL_RE
from .second_order.bridge_matcher import _UNSAFE_READ_METHOD_RE as _UNSAFE_READ_METHOD_RE
from .second_order.bridge_matcher import _UNSAFE_READ_RECV_RE as _UNSAFE_READ_RECV_RE
from .second_order.bridge_matcher import _bfs_supergraph_routes as _bfs_supergraph_routes
from .second_order.bridge_matcher import _build_lightweight_callers as _build_lightweight_callers
from .second_order.bridge_matcher import _build_route_index as _build_route_index
from .second_order.bridge_matcher import _call_args_from_paren as _call_args_from_paren
from .second_order.bridge_matcher import _chain_id as _chain_id
from .second_order.bridge_matcher import _classify_writes as _classify_writes
from .second_order.bridge_matcher import _extract_param_names as _extract_param_names
from .second_order.bridge_matcher import _is_constant_expr as _is_constant_expr
from .second_order.bridge_matcher import (
    _is_constant_only_caller_edge as _is_constant_only_caller_edge,
)
from .second_order.bridge_matcher import (
    _is_constant_only_direct_write as _is_constant_only_direct_write,
)
from .second_order.bridge_matcher import (
    _is_constant_only_entity_save_call as _is_constant_only_entity_save_call,
)
from .second_order.bridge_matcher import _is_db_lookup_rhs as _is_db_lookup_rhs
from .second_order.bridge_matcher import _link_chains_and_facts as _link_chains_and_facts
from .second_order.bridge_matcher import _match_routes_direct as _match_routes_direct
from .second_order.bridge_matcher import _strip_comments_and_strings as _strip_comments_and_strings
from .second_order.bridge_matcher import (
    _trace_supergraph_mapper_routes as _trace_supergraph_mapper_routes,
)
from .second_order.bridge_matcher import _trace_supergraph_routes as _trace_supergraph_routes
from .second_order.bridge_matcher import build_second_order_bridges as build_second_order_bridges
from .second_order.models import _CONFIDENCE_RANK as _CONFIDENCE_RANK
from .second_order.models import _CONTROLLER_FILE_RE as _CONTROLLER_FILE_RE
from .second_order.models import _DANGEROUS_SINKS as _DANGEROUS_SINKS
from .second_order.models import _GENERIC_CALLER_NAMES as _GENERIC_CALLER_NAMES
from .second_order.models import _GO_CTX_ARG_RE as _GO_CTX_ARG_RE
from .second_order.models import _INTERNAL_ANNOT_RE as _INTERNAL_ANNOT_RE
from .second_order.models import _INTERNAL_WRITER_RE as _INTERNAL_WRITER_RE
from .second_order.models import _MAX_CALL_HOPS as _MAX_CALL_HOPS
from .second_order.models import _MAX_CHAINS as _MAX_CHAINS
from .second_order.models import _MAX_FILE_BYTES as _MAX_FILE_BYTES
from .second_order.models import _MAX_SCAN_FILES as _MAX_SCAN_FILES
from .second_order.models import _MAX_SNIPPET_CHARS as _MAX_SNIPPET_CHARS
from .second_order.models import _ROUTE_ANNOT_RE as _ROUTE_ANNOT_RE
from .second_order.models import _SENSITIVE_COL_RE as _SENSITIVE_COL_RE
from .second_order.models import _SENSITIVE_KEY_RE as _SENSITIVE_KEY_RE
from .second_order.models import _SKIP_DIRS as _SKIP_DIRS
from .second_order.models import _SOURCE_SUFFIXES as _SOURCE_SUFFIXES
from .second_order.models import _SQL_NOISE_TABLES as _SQL_NOISE_TABLES
from .second_order.models import _TABLE_NAME_RE as _TABLE_NAME_RE
from .second_order.models import _TEST_FILE_RE as _TEST_FILE_RE
from .second_order.models import SecondOrderChain as SecondOrderChain
from .second_order.models import SecondOrderReport as SecondOrderReport
from .second_order.models import ServerOnlyStorageFact as ServerOnlyStorageFact
from .second_order.models import StorageReadSink as StorageReadSink
from .second_order.models import StorageWriteSite as StorageWriteSite
from .second_order.models import _camel_to_snake as _camel_to_snake
from .second_order.models import _clip_snippet as _clip_snippet
from .second_order.models import _extract_static_prefix as _extract_static_prefix
from .second_order.models import _iter_safe_files as _iter_safe_files
from .second_order.models import _MyBatisStmt as _MyBatisStmt
from .second_order.models import _normalize_column as _normalize_column
from .second_order.models import _normalize_file_target as _normalize_file_target
from .second_order.models import _normalize_redis_key as _normalize_redis_key
from .second_order.models import _normalize_rel_path as _normalize_rel_path
from .second_order.models import _normalize_table_name as _normalize_table_name
from .second_order.models import _RawWrite as _RawWrite
from .second_order.models import _redis_key_and_field_args as _redis_key_and_field_args
from .second_order.models import _RepoModelIndex as _RepoModelIndex
from .second_order.models import _RouteIndex as _RouteIndex
from .second_order.models import _short_symbol as _short_symbol
from .second_order.models import _split_first_arg as _split_first_arg
from .second_order.models import _split_top_level_args as _split_top_level_args
from .second_order.models import _SymbolSpan as _SymbolSpan
from .second_order.storage_and_mq import _FILE_READ_RE as _FILE_READ_RE
from .second_order.storage_and_mq import _FILE_UPLOAD_HINT_RE as _FILE_UPLOAD_HINT_RE
from .second_order.storage_and_mq import _FILE_WRITE_MODE_RE as _FILE_WRITE_MODE_RE
from .second_order.storage_and_mq import _FILE_WRITE_RE as _FILE_WRITE_RE
from .second_order.storage_and_mq import _GO_GORM_DIRECT_WRITE_RE as _GO_GORM_DIRECT_WRITE_RE
from .second_order.storage_and_mq import _GO_GORM_MODEL_WRITE_RE as _GO_GORM_MODEL_WRITE_RE
from .second_order.storage_and_mq import _GO_GORM_READ_RE as _GO_GORM_READ_RE
from .second_order.storage_and_mq import _GO_GORM_TABLE_WRITE_RE as _GO_GORM_TABLE_WRITE_RE
from .second_order.storage_and_mq import _GO_STRUCT_VAR_RE as _GO_STRUCT_VAR_RE
from .second_order.storage_and_mq import _JAVA_FIELD_TYPE_RE as _JAVA_FIELD_TYPE_RE
from .second_order.storage_and_mq import _JAVA_JPA_SAVE_RE as _JAVA_JPA_SAVE_RE
from .second_order.storage_and_mq import _JAVA_MAPPER_CALL_RE as _JAVA_MAPPER_CALL_RE
from .second_order.storage_and_mq import _NODE_DATA_KEY_RE as _NODE_DATA_KEY_RE
from .second_order.storage_and_mq import _NODE_KNEX_READ_RE as _NODE_KNEX_READ_RE
from .second_order.storage_and_mq import _NODE_KNEX_WRITE_RE as _NODE_KNEX_WRITE_RE
from .second_order.storage_and_mq import _NODE_PRISMA_READ_RE as _NODE_PRISMA_READ_RE
from .second_order.storage_and_mq import _NODE_PRISMA_WRITE_RE as _NODE_PRISMA_WRITE_RE
from .second_order.storage_and_mq import _NODE_REPO_READ_RE as _NODE_REPO_READ_RE
from .second_order.storage_and_mq import _NODE_REPO_WRITE_RE as _NODE_REPO_WRITE_RE
from .second_order.storage_and_mq import _NODE_TYPEORM_QB_WRITE_RE as _NODE_TYPEORM_QB_WRITE_RE
from .second_order.storage_and_mq import _PY_DJANGO_WRITE_RE as _PY_DJANGO_WRITE_RE
from .second_order.storage_and_mq import _PY_INSTANCE_SAVE_RE as _PY_INSTANCE_SAVE_RE
from .second_order.storage_and_mq import _PY_KWARG_RE as _PY_KWARG_RE
from .second_order.storage_and_mq import _PY_MODEL_ASSIGN_RE as _PY_MODEL_ASSIGN_RE
from .second_order.storage_and_mq import _PY_ORM_READ_RE as _PY_ORM_READ_RE
from .second_order.storage_and_mq import _PY_SA_CORE_WRITE_RE as _PY_SA_CORE_WRITE_RE
from .second_order.storage_and_mq import _PY_SA_SESSION_WRITE_RE as _PY_SA_SESSION_WRITE_RE
from .second_order.storage_and_mq import _REDIS_DO_READ_RE as _REDIS_DO_READ_RE
from .second_order.storage_and_mq import _REDIS_DO_WRITE_RE as _REDIS_DO_WRITE_RE
from .second_order.storage_and_mq import _REDIS_IMPORT_RE as _REDIS_IMPORT_RE
from .second_order.storage_and_mq import _REDIS_READ_RE as _REDIS_READ_RE
from .second_order.storage_and_mq import _REDIS_RECEIVER_RE as _REDIS_RECEIVER_RE
from .second_order.storage_and_mq import _REDIS_VAR_ASSIGN_RE as _REDIS_VAR_ASSIGN_RE
from .second_order.storage_and_mq import _REDIS_WRITE_RE as _REDIS_WRITE_RE
from .second_order.storage_and_mq import _extract_file_writes as _extract_file_writes
from .second_order.storage_and_mq import _extract_go_gorm_cols as _extract_go_gorm_cols
from .second_order.storage_and_mq import _extract_go_writes as _extract_go_writes
from .second_order.storage_and_mq import _extract_java_writes as _extract_java_writes
from .second_order.storage_and_mq import _extract_mybatis_xml_sites as _extract_mybatis_xml_sites
from .second_order.storage_and_mq import _extract_node_data_cols as _extract_node_data_cols
from .second_order.storage_and_mq import _extract_node_writes as _extract_node_writes
from .second_order.storage_and_mq import _extract_python_writes as _extract_python_writes
from .second_order.storage_and_mq import _extract_raw_sql_writes as _extract_raw_sql_writes
from .second_order.storage_and_mq import _extract_read_sinks as _extract_read_sinks
from .second_order.storage_and_mq import _extract_redis_writes as _extract_redis_writes
from .second_order.storage_and_mq import _extract_writes_and_reads as _extract_writes_and_reads
from .second_order.storage_and_mq import (
    _find_dangerous_sink_in_window as _find_dangerous_sink_in_window,
)
from .second_order.storage_and_mq import _write_meta as _write_meta

__all__ = [
    "SecondOrderChain",
    "SecondOrderReport",
    "ServerOnlyStorageFact",
    "StorageReadSink",
    "StorageWriteSite",
    "build_second_order_bridges",
]
