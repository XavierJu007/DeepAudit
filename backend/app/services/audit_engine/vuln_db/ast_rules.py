"""Zero-Docker Tree-sitter structural AST security rule engine.

Implementation lives in ``ast_rules_pkg/``; this module is a thin
backward-compatible facade re-exporting the public API and internal helpers.
"""

from __future__ import annotations

import re as re
import threading as threading
from collections.abc import Iterator as Iterator
from pathlib import PurePosixPath as PurePosixPath
from pathlib import PureWindowsPath as PureWindowsPath
from typing import Any as Any
from typing import Literal as Literal

from tree_sitter import Node as Node
from tree_sitter import Parser as Parser
from tree_sitter_language_pack import get_parser as get_parser

from .ast_rules_pkg import _ar_attr as _ar_attr
from .ast_rules_pkg.common import (
    _canonical_lang as _canonical_lang,
)
from .ast_rules_pkg.common import (
    _collect_dynamic_vars as _collect_dynamic_vars,
)
from .ast_rules_pkg.common import (
    _cs_unwrap_args as _cs_unwrap_args,
)
from .ast_rules_pkg.common import (
    _emit as _emit,
)
from .ast_rules_pkg.common import (
    _get_thread_parser as _get_thread_parser,
)
from .ast_rules_pkg.common import (
    _is_const_expr as _is_const_expr,
)
from .ast_rules_pkg.common import (
    _is_dynamic_format_call as _is_dynamic_format_call,
)
from .ast_rules_pkg.common import (
    _is_dynamic_string_expr as _is_dynamic_string_expr,
)
from .ast_rules_pkg.common import (
    _is_plain_string_literal as _is_plain_string_literal,
)
from .ast_rules_pkg.common import (
    _node_text as _node_text,
)
from .ast_rules_pkg.common import (
    _parser_name_for as _parser_name_for,
)
from .ast_rules_pkg.common import (
    _safe_rel_path as _safe_rel_path,
)
from .ast_rules_pkg.common import (
    _strip_quotes as _strip_quotes,
)
from .ast_rules_pkg.common import (
    _walk as _walk,
)
from .ast_rules_pkg.constants import (
    _AST_PARSER_NAMES as _AST_PARSER_NAMES,
)
from .ast_rules_pkg.constants import (
    _C_CMD_FUNCS as _C_CMD_FUNCS,
)
from .ast_rules_pkg.constants import (
    _C_FORMAT_FUNCS as _C_FORMAT_FUNCS,
)
from .ast_rules_pkg.constants import (
    _C_UNSAFE_COPY_FUNCS as _C_UNSAFE_COPY_FUNCS,
)
from .ast_rules_pkg.constants import (
    _CS_SHELL_BINARIES as _CS_SHELL_BINARIES,
)
from .ast_rules_pkg.constants import (
    _CS_SQL_RAW_METHODS as _CS_SQL_RAW_METHODS,
)
from .ast_rules_pkg.constants import (
    _CS_UNSAFE_DESER_TYPES as _CS_UNSAFE_DESER_TYPES,
)
from .ast_rules_pkg.constants import (
    _GO_HTML_SANITIZE_RE as _GO_HTML_SANITIZE_RE,
)
from .ast_rules_pkg.constants import (
    _INTERP_CHILD_TYPES as _INTERP_CHILD_TYPES,
)
from .ast_rules_pkg.constants import (
    _JS_CHILD_PROCESS_IMPORT_RE as _JS_CHILD_PROCESS_IMPORT_RE,
)
from .ast_rules_pkg.constants import (
    _JS_HTML_SANITIZE_RE as _JS_HTML_SANITIZE_RE,
)
from .ast_rules_pkg.constants import (
    _JS_VM_IMPORT_RE as _JS_VM_IMPORT_RE,
)
from .ast_rules_pkg.constants import (
    _JS_VM_RUN_METHODS as _JS_VM_RUN_METHODS,
)
from .ast_rules_pkg.constants import (
    _JVM_JNDI_CTX_RE as _JVM_JNDI_CTX_RE,
)
from .ast_rules_pkg.constants import (
    _JVM_OIS_RE as _JVM_OIS_RE,
)
from .ast_rules_pkg.constants import (
    _JVM_SPEL_CTX_RE as _JVM_SPEL_CTX_RE,
)
from .ast_rules_pkg.constants import (
    _LANG_ALIASES as _LANG_ALIASES,
)
from .ast_rules_pkg.constants import (
    _MAX_SNIPPET_CHARS as _MAX_SNIPPET_CHARS,
)
from .ast_rules_pkg.constants import (
    _PARSER_LOCAL as _PARSER_LOCAL,
)
from .ast_rules_pkg.constants import (
    _PHP_ALLOWED_CLASSES_FALSE_RE as _PHP_ALLOWED_CLASSES_FALSE_RE,
)
from .ast_rules_pkg.constants import (
    _PHP_CMD_FUNCS as _PHP_CMD_FUNCS,
)
from .ast_rules_pkg.constants import (
    _PY_JINJA2_IMPORT_RE as _PY_JINJA2_IMPORT_RE,
)
from .ast_rules_pkg.constants import (
    _PY_SAFE_LOADERS as _PY_SAFE_LOADERS,
)
from .ast_rules_pkg.constants import (
    _PY_SUBPROCESS_FUNCS as _PY_SUBPROCESS_FUNCS,
)
from .ast_rules_pkg.constants import (
    _PY_UNSAFE_DESER as _PY_UNSAFE_DESER,
)
from .ast_rules_pkg.constants import (
    _RB_DESER_RECEIVERS as _RB_DESER_RECEIVERS,
)
from .ast_rules_pkg.constants import (
    _RB_EVAL_METHODS as _RB_EVAL_METHODS,
)
from .ast_rules_pkg.constants import (
    _RS_SQLX_CALLS as _RS_SQLX_CALLS,
)
from .ast_rules_pkg.constants import (
    _RS_UNSAFE_CALLS as _RS_UNSAFE_CALLS,
)
from .ast_rules_pkg.constants import (
    _SHELL_BINARIES as _SHELL_BINARIES,
)
from .ast_rules_pkg.constants import (
    _SHELL_FLAGS as _SHELL_FLAGS,
)
from .ast_rules_pkg.constants import (
    _SIMPLE_CONST_TYPES as _SIMPLE_CONST_TYPES,
)
from .ast_rules_pkg.constants import (
    _SQL_METHODS_GO as _SQL_METHODS_GO,
)
from .ast_rules_pkg.constants import (
    _SQL_METHODS_GO_CTX as _SQL_METHODS_GO_CTX,
)
from .ast_rules_pkg.constants import (
    _SQL_METHODS_JS as _SQL_METHODS_JS,
)
from .ast_rules_pkg.constants import (
    _SQL_METHODS_JVM as _SQL_METHODS_JVM,
)
from .ast_rules_pkg.constants import (
    _SQL_METHODS_PY as _SQL_METHODS_PY,
)
from .ast_rules_pkg.constants import (
    _STRING_NODE_TYPES as _STRING_NODE_TYPES,
)
from .ast_rules_pkg.constants import (
    AST_SUPPORTED_LANGUAGES as AST_SUPPORTED_LANGUAGES,
)
from .ast_rules_pkg.constants import (
    _AstParserName as _AstParserName,
)
from .ast_rules_pkg.csharp_scanner import (
    _cs_psi_is_unsafe as _cs_psi_is_unsafe,
)
from .ast_rules_pkg.csharp_scanner import (
    _cs_xml_reader_hardened as _cs_xml_reader_hardened,
)
from .ast_rules_pkg.csharp_scanner import (
    _scan_csharp as _scan_csharp,
)
from .ast_rules_pkg.jvm_scanners import (
    _collect_jvm_context as _collect_jvm_context,
)
from .ast_rules_pkg.jvm_scanners import (
    _extract_jvm_exec_array_elems as _extract_jvm_exec_array_elems,
)
from .ast_rules_pkg.jvm_scanners import (
    _has_safe_spel_get_value_chain as _has_safe_spel_get_value_chain,
)
from .ast_rules_pkg.jvm_scanners import (
    _scan_java_kotlin as _scan_java_kotlin,
)
from .ast_rules_pkg.php_ruby_scanners import (
    _rb_array_is_shell_cmd as _rb_array_is_shell_cmd,
)
from .ast_rules_pkg.php_ruby_scanners import (
    _scan_php as _scan_php,
)
from .ast_rules_pkg.php_ruby_scanners import (
    _scan_ruby as _scan_ruby,
)
from .ast_rules_pkg.python_js_scanners import (
    _scan_js_ts as _scan_js_ts,
)
from .ast_rules_pkg.python_js_scanners import (
    _scan_python as _scan_python,
)
from .ast_rules_pkg.runner import (
    scan_file_with_ast_rules as scan_file_with_ast_rules,
)
from .ast_rules_pkg.systems_scanners import (
    _scan_c_cpp as _scan_c_cpp,
)
from .ast_rules_pkg.systems_scanners import (
    _scan_go as _scan_go,
)
from .ast_rules_pkg.systems_scanners import (
    _scan_rust as _scan_rust,
)

__all__ = ["AST_SUPPORTED_LANGUAGES", "scan_file_with_ast_rules"]
