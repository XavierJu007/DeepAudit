"""Core analyzer state, field-sensitive variable environment, sanitizers, and guard checks."""

from __future__ import annotations

import re
from typing import Any

from tree_sitter import Node

from ..interproc_dispatch import extract_field_literals
from ..sanitizer_semantics import SanitizerAssessment, assess_sanitizer
from . import _tm_attr
from .ast_helpers import _node_text
from .models import (
    _AUTH_CHECK_RE,
    _BOUNDS_CHECK_RE,
    _COMMENT_TYPES,
    _EARLY_EXIT_TYPES,
    _IF_NODE_TYPES,
    _PATH_CHECK_RE,
    _SANITIZER_CALLS,
    _SANITIZER_METHOD_SUFFIXES,
)
from .sink_tables import (
    _CS_TRYPARSE_RE,
    _PHP_SUPERGLOBALS,
    _RUST_ARRAY_ALLOWLIST_RE,
)


class _TaintAnalyzerBase:
    """Base state and environment/guard primitives for intra-procedural taint analysis."""

    def __init__(
        self,
        lang: str,
        param_names: list[str],
        line_offset: int,
        callee_summaries: dict[str, Any] | None,
    ) -> None:
        self.lang = lang
        self.line_offset = line_offset
        self.callee_summaries = callee_summaries or {}
        # Map lookup key (including bare name without $ for PHP) -> canonical param name.
        self.param_lookup: dict[str, str] = {}
        self.env: dict[str, set[str]] = {}
        self.clean_fields: set[str] = set()
        for raw in param_names:
            p = raw.strip()
            if not p:
                continue
            self.param_lookup[p] = p
            self.env[p] = {p}
            if lang == "php":
                alt = p[1:] if p.startswith("$") else f"${p}"
                self.param_lookup[alt] = p
                self.env[alt] = {p}

        self.prepared_vars: set[str] = set()
        self.php_bound_stmt_vars: set[str] = set()
        self.php_tainted_stmt_vars: set[str] = set()
        self.safe_context_markers: set[str] = set()
        self.xml_unsafe_resolver_vars: set[str] = set()
        self.binary_formatter_vars: set[str] = set()
        self.http_client_vars: set[str] = set()
        self.php_request_vars: set[str] = set()
        self.rust_cmd_vars: dict[str, tuple[str, bool]] = {}
        self.rust_canonicalized_vars: set[str] = set()
        self.in_unsafe = False
        self.to_sink: dict[str, set[str]] = {}
        self.to_return: set[str] = set()
        self.sanitizers: list[str] = []
        self.bypassable_guards: list[dict[str, Any]] = []
        self.unsafe_constructs: list[str] = []
        self.sinks_reached: list[str] = []
        self.auth_checks: list[str] = []

    def _eval_expr(self, node: Node | None) -> set[str]:
        raise NotImplementedError

    def _line(self, node: Node) -> int:
        return max(1, node.start_point.row + 1 - self.line_offset)

    def _add_unique(self, target: list[str], value: str) -> None:
        if value and value not in target:
            target.append(value)

    def _record_bypassable_guard(
        self, line: int, assessment: SanitizerAssessment, snippet: str
    ) -> None:
        if any(
            g["line"] == line and g["matched_pattern"] == assessment.matched_pattern
            for g in self.bypassable_guards
        ):
            return
        self.bypassable_guards.append(
            {
                "line": line,
                "matched_pattern": assessment.matched_pattern,
                "bypass_reason": assessment.bypass_reason,
                "recommended_fix": assessment.recommended_fix,
                "snippet": snippet.strip()[:160],
            }
        )

    def _record_sink(self, line: int, label: str, origins: set[str]) -> None:
        sink_ref = f"{line}:{label}"
        self._add_unique(self.sinks_reached, sink_ref)
        for origin in origins:
            self.to_sink.setdefault(origin, set()).add(sink_ref)

    def _assign(self, lhs_key: str | None, origins: set[str]) -> None:
        if not lhs_key:
            return
        prefix = f"{lhs_key}."
        if origins:
            self.env[lhs_key] = set(origins)
            self.clean_fields.discard(lhs_key)
            for c in [x for x in self.clean_fields if x.startswith(prefix)]:
                self.clean_fields.discard(c)
        else:
            self.env.pop(lhs_key, None)
            for k in [x for x in self.env if x.startswith(prefix)]:
                self.env.pop(k, None)
            if "." in lhs_key:
                self.clean_fields.add(lhs_key)
        if self.lang == "php" and lhs_key.startswith("$"):
            bare = lhs_key[1:]
            if origins:
                self.env[bare] = set(origins)
                self.clean_fields.discard(bare)
            else:
                self.env.pop(bare, None)
                if "." in bare:
                    self.clean_fields.add(bare)

    def _clear_object_root(self, lhs_key: str) -> None:
        prefix = f"{lhs_key}."
        self.env.pop(lhs_key, None)
        for k in [x for x in self.env if x.startswith(prefix)]:
            self.env.pop(k, None)
        for c in [x for x in self.clean_fields if x == lhs_key or x.startswith(prefix)]:
            self.clean_fields.discard(c)

    def _assign_literal_fields(self, base_key: str, rhs: Node) -> bool:
        if rhs.type in {
            "dictionary",
            "object",
            "composite_literal",
            "struct_expression",
            "array_creation_expression",
        }:
            pairs = extract_field_literals(rhs, self.lang)
            if pairs or rhs.type in {"dictionary", "object"}:
                self._clear_object_root(base_key)
                for field_name, val_node in pairs:
                    child_key = f"{base_key}.{field_name}"
                    if not self._assign_literal_fields(child_key, val_node):
                        self._assign(child_key, self._eval_expr(val_node))
                return True
        return False

    def _is_field_cleaned(self, key: str) -> bool:
        if key in self.clean_fields:
            return True
        parts = key.split(".")
        for i in range(len(parts) - 1, 0, -1):
            if ".".join(parts[:i]) in self.clean_fields:
                return True
        return False

    def _lookup_field_access(self, canon_key: str) -> set[str] | None:
        """Look up a dotted access path strictly, isolating sibling fields."""
        if canon_key in self.env:
            return set(self.env[canon_key])
        if self._is_field_cleaned(canon_key):
            return set()
        parts = canon_key.split(".")
        for i in range(len(parts) - 1, 0, -1):
            parent = ".".join(parts[:i])
            if parent in self.env:
                return set(self.env[parent])
        prefix = f"{parts[0]}."
        if any(k.startswith(prefix) for k in self.env) or any(
            c.startswith(prefix) for c in self.clean_fields
        ):
            return set()
        return None

    def _lookup_var(self, key: str) -> set[str]:
        if key in self.env:
            return set(self.env[key])
        if "." in key:
            field_hit = self._lookup_field_access(key)
            if field_hit is not None:
                return field_hit
        else:
            prefix = f"{key}."
            nested: set[str] = set()
            for k, vals in self.env.items():
                if k.startswith(prefix):
                    nested.update(vals)
            if nested:
                return nested
        if self.lang == "php":
            if key in _PHP_SUPERGLOBALS:
                return {key}
            if not key.startswith("$"):
                if f"${key}" in self.env:
                    return set(self.env[f"${key}"])
                if f"${key}" in _PHP_SUPERGLOBALS:
                    return {f"${key}"}
        return set()

    def _find_callee_summary(self, callee: str) -> Any | None:
        if not self.callee_summaries or not callee:
            return None
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        for candidate in (callee, callee.replace("->", "."), bare):
            if candidate in self.callee_summaries:
                return self.callee_summaries[candidate]
        for key, val in self.callee_summaries.items():
            if key.endswith((f"::{bare}", f".{bare}")):
                return val
        return None

    def _match_sanitizer(self, callee: str, receiver: Node | None) -> str | None:
        bare = callee.rsplit(".", 1)[-1].rsplit("::", 1)[-1].rsplit("->", 1)[-1]
        if callee in _SANITIZER_CALLS:
            return _SANITIZER_CALLS[callee][1]
        if bare in _SANITIZER_CALLS and bare not in {"escape", "parse"}:
            return _SANITIZER_CALLS[bare][1]
        if self.lang in {"javascript", "typescript"} and bare in _SANITIZER_METHOD_SUFFIXES:
            recv_txt = _node_text(receiver).lower()
            if bare in {"parse", "safeParse"}:
                if any(tok in recv_txt for tok in ("z.", "zod", "schema")):
                    return "zod"
                return None
            if bare == "normalize":
                return None
            return _SANITIZER_METHOD_SUFFIXES[bare]
        if self.lang in {"java", "kotlin"} and bare == "normalize":
            recv_txt = _node_text(receiver)
            if (
                "Path" in recv_txt
                or "Paths" in recv_txt
                or "path" in recv_txt.lower()
                or ".resolve(" in recv_txt
            ):
                return "path_normalize"
        if self.lang == "python" and bare in {"quote", "split"} and "shlex" in callee:
            return f"shlex.{bare}"
        if (
            self.lang == "python"
            and bare == "escape"
            and ("html" in callee or "markupsafe" in callee)
        ):
            return "html_escape"
        if self.lang == "go" and bare == "Clean" and "filepath" in callee:
            return "filepath.Clean"
        if self.lang == "go" and bare == "Atoi" and "strconv" in callee:
            return "strconv.Atoi()"
        if self.lang == "csharp":
            if bare == "GetFileName" and ("Path" in callee or "path" in callee.lower()):
                return "Path.GetFileName"
            if (
                bare == "Encode"
                and receiver is not None
                and "htmlencoder" in _node_text(receiver).lower()
            ):
                return "HtmlEncoder"
            if bare == "HtmlEncode" and "HttpUtility" in callee:
                return "HttpUtility.HtmlEncode"
            if bare == "TryParse" and receiver is not None:
                recv_txt = _node_text(receiver).strip()
                if recv_txt in {"int", "Int32", "System.Int32"}:
                    return "int.TryParse"
                if recv_txt in {"Guid", "System.Guid"}:
                    return "Guid.TryParse"
        return None

    def _check_auth_text(self, text: str) -> None:
        m = _AUTH_CHECK_RE.search(text)
        if m:
            self._add_unique(self.auth_checks, text.strip()[:120])

    def _check_guard_condition(
        self, cond_text: str, cond_node: Node | None
    ) -> tuple[list[str], set[str]]:
        """Inspect an ``if`` condition for sanitizer/allowlist/path/bounds checks."""
        found_sanitizers: list[str] = []
        checked_vars: set[str] = set()
        line = self._line(cond_node) if cond_node is not None else 0
        self._check_auth_text(cond_text)
        assess_fn = _tm_attr("assess_sanitizer", assess_sanitizer)
        semantic = assess_fn(cond_text, lang=self.lang)
        java_normalized_path = (
            self.lang in {"java", "kotlin"}
            and "path_normalize" in self.sanitizers
            and ".startsWith(" in cond_text
        )
        if semantic.classification == "weak_bypassable":
            if java_normalized_path and semantic.matched_pattern == "prefix_check_no_trailing_sep":
                found_sanitizers.append("realpath/commonpath")
            else:
                self._record_bypassable_guard(line, semantic, cond_text)
        elif _PATH_CHECK_RE.search(cond_text):
            path_eval = assess_fn(cond_text, sink_kind="path", lang=self.lang)
            if path_eval.classification == "weak_bypassable" and not java_normalized_path:
                self._record_bypassable_guard(line, path_eval, cond_text)
            else:
                found_sanitizers.append("realpath/commonpath")
        elif semantic.classification == "strong":
            if semantic.matched_pattern in {"commonpath/is_relative_to", "basename"}:
                found_sanitizers.append("realpath/commonpath")
            elif semantic.matched_pattern in {
                "re.fullmatch_allowlist",
                "regex_strict_anchored_allowlist",
                "regex_anchored_allowlist",
            }:
                found_sanitizers.append("allowlist")
            elif semantic.matched_pattern == "constant_time_compare":
                # Timing-safety property only; never treat equality checks as input sanitization.
                self._add_unique(self.sanitizers, "constant_time_compare")
        allowlist_match = re.search(
            r"\b(?:ALLOWED|ALLOWLIST|WHITELIST|VALID_)\w*\b", cond_text, re.I
        ) or (self.lang == "python" and re.search(r"\b(?:in|not\s+in)\s*[\(\[\{]", cond_text))
        if allowlist_match and (semantic.classification != "weak_bypassable" or java_normalized_path):
            found_sanitizers.append("allowlist")
        if self.lang == "python" and re.search(r"\bisinstance\s*\(", cond_text):
            found_sanitizers.append("isinstance")
        if (
            self.lang in {"c", "cpp"}
            and _BOUNDS_CHECK_RE.search(cond_text)
            and re.search(r"[<>]=?", cond_text)
        ):
            found_sanitizers.append("bounds_check")
        if self.lang == "csharp" and _CS_TRYPARSE_RE.search(cond_text):
            found_sanitizers.append(
                "Guid.TryParse" if "Guid.TryParse" in cond_text else "int.TryParse"
            )
        if self.lang == "rust":
            if "starts_with(" in cond_text and (
                ".canonicalize(" in cond_text
                or (
                    cond_node is not None
                    and any(
                        v in self.rust_canonicalized_vars for v in self._iter_identifiers(cond_node)
                    )
                )
            ):
                found_sanitizers.append("canonicalize")
            if _RUST_ARRAY_ALLOWLIST_RE.search(cond_text):
                found_sanitizers.append("allowlist")
        if found_sanitizers and cond_node is not None:
            for sub in self._iter_identifiers(cond_node):
                if sub in self.env or sub in self.param_lookup:
                    checked_vars.add(sub)
        return found_sanitizers, checked_vars

    def _iter_identifiers(self, node: Node) -> list[str]:
        out: list[str] = []
        stack = [node]
        while stack:
            cur = stack.pop()
            if cur.type in _COMMENT_TYPES:
                continue
            if cur.type == "pair_pattern":
                val = cur.child_by_field_name("value")
                if val is not None:
                    stack.append(val)
                continue
            if cur.type in {
                "identifier",
                "simple_identifier",
                "variable_name",
                "shorthand_property_identifier_pattern",
            }:
                out.append(_node_text(cur).strip())
            else:
                stack.extend(cur.named_children)
        return out

    def _has_early_exit(self, block: Node | None) -> bool:
        if block is None:
            return False
        stack = [block]
        while stack:
            cur = stack.pop()
            if cur.type in _EARLY_EXIT_TYPES:
                return True
            if cur.type == "call_expression":
                txt = _node_text(cur)
                if re.search(r"\b(?:abort|exit|panic!|Err)\s*\(", txt):
                    return True
            if cur.type not in _IF_NODE_TYPES:
                stack.extend(cur.named_children)
        return False

    def _is_negative_guard(self, cond_text: str) -> bool:
        norm = cond_text.strip()
        while norm.startswith("(") and norm.endswith(")"):
            norm = norm[1:-1].strip()
        return bool(
            re.search(
                r"(?:^\s*(?:not\b|!)|\bnot\s+in\b|!=|>=|>|==\s*(?:NULL|null|None))",
                norm,
            )
        )
