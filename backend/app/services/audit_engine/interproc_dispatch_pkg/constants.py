"""Constants, regex patterns, and dispatch limits for interproc_dispatch_pkg."""

from __future__ import annotations

import re

_COMMENT_TYPES = frozenset(
    {"comment", "line_comment", "block_comment", "multiline_comment", "doc_comment"}
)
_IDENT_RE = re.compile(r"^[A-Za-z_$][\w$]*$")
_QUOTED_STR_RE = re.compile(r"""^['"`]([^'"`]+)['"`]$""")
_GETTER_RE = re.compile(r"^get([A-Z]\w*)$")
_IS_GETTER_RE = re.compile(r"^is([A-Z]\w*)$")
_KEY_LOOKUP_METHODS = frozenset(
    {
        "get",
        "Get",
        "Query",
        "DefaultQuery",
        "PostForm",
        "DefaultPostForm",
        "Param",
        "FormValue",
        "PostFormValue",
        "Header",
        "GetHeader",
        "header",
        "query",
        "param",
        "input",
        "cookie",
        "Cookie",
        "GetParameter",
        "getParameter",
        "getHeader",
        "getAttribute",
        "getProperty",
        "optString",
        "getString",
    }
)
_TRANSPARENT_CHAIN_METHODS = frozenset({"URL", "Query", "Form", "Values", "Headers", "Cookies"})

_GO_INTERFACE_RE = re.compile(
    r"\btype\s+([A-Za-z_]\w*)\s+interface\s*\{([^}]*)\}",
    re.S,
)
_GO_IFACE_METHOD_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s*\(", re.M)
_GO_METHOD_RE = re.compile(
    r"\bfunc\s*\(\s*[A-Za-z_]\w*\s+\*?([A-Za-z_]\w*)\s*\)\s*([A-Za-z_]\w*)\s*\(",
)
_GO_FIELD_RE = re.compile(r"^\s*([A-Za-z_]\w*)\s+\*?([A-Za-z_][\w.]*)", re.M)
_GO_STRUCT_RE = re.compile(r"\btype\s+([A-Za-z_]\w*)\s+struct\s*\{([^}]*)\}", re.S)

_JAVA_CLASS_DECL_RE = re.compile(
    r"((?:@\w+(?:\([^)]*\))?\s*)*)"
    r"(?:public|protected|private|\s)*(?:abstract|final|\s)*"
    r"(class|interface|record)\s+([A-Za-z_]\w*)"
    r"(?:\s*<[^>]+>)?"
    r"(?:\s+extends\s+([A-Za-z_][\w.<>,\s]*))?"
    r"(?:\s+implements\s+([A-Za-z_][\w.<>,\s]*))?"
    r"\s*\{",
)
_JAVA_SPRING_BEAN_RE = re.compile(r"@(?:Service|Component|Repository|Controller|RestController)\b")
_JAVA_AUTOWIRED_FIELD_RE = re.compile(
    r"@(?:Autowired|Inject|Resource)\b(?:\([^)]*\))?\s*"
    r"(?:(?:private|protected|public|final)\s+)*"
    r"([A-Za-z_]\w*)(?:<[^>]+>)?\s+([A-Za-z_]\w*)\s*[;=]",
)
_JAVA_FIELD_DECL_RE = re.compile(
    r"^\s*(?:private|protected|public)\s+(?:final\s+)?([A-Za-z_]\w*)(?:<[^>]+>)?\s+([A-Za-z_]\w*)\s*[;=]",
    re.M,
)
_JAVA_METHOD_RE = re.compile(
    r"(?:public|protected|private|abstract|default|static|\s)*"
    r"(?:<[^>]+>\s+)?[A-Za-z_][\w.<>\[\]?]*\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*"
    r"(?:throws\s+[^{;]+)?([;{])",
)

_TS_CLASS_DECL_RE = re.compile(
    r"((?:@\w+(?:\([^)]*\))?\s*)*)"
    r"(?:export\s+)?(?:default\s+)?(?:abstract\s+)?"
    r"(class|interface)\s+([A-Za-z_$][\w$]*)"
    r"(?:\s*<[^>]+>)?"
    r"(?:\s+extends\s+([A-Za-z_$][\w$.<>,\s]*))?"
    r"(?:\s+implements\s+([A-Za-z_$][\w$.<>,\s]*))?"
    r"\s*\{",
)
_TS_INJECTABLE_RE = re.compile(r"@Injectable\s*(?:\([^)]*\))?")
_TS_CTOR_PARAM_RE = re.compile(
    r"(?:@Inject\s*\(\s*(['\"]?[\w$]+['\"]?)\s*\)\s*)?"
    r"(?:(?:private|protected|public|readonly)\s+)+"
    r"([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)",
)
_TS_NEST_PROVIDER_RE = re.compile(
    r"provide\s*:\s*['\"]?([A-Za-z_$][\w$]*)['\"]?\s*,\s*useClass\s*:\s*([A-Za-z_$][\w$]*)",
)
_TS_PROP_DECL_RE = re.compile(
    r"^\s*(?:private|protected|public|readonly|\s)*([A-Za-z_$][\w$]*)\s*[!?]?\s*:\s*([A-Za-z_$][\w$]*)\s*[;=]",
    re.M,
)

_PY_CLASS_DECL_RE = re.compile(
    r"^\s*class\s+([A-Za-z_]\w*)(?:\s*\(([^)]*)\))?\s*:",
    re.M,
)
_PY_FASTAPI_DEPENDS_RE = re.compile(
    r"([A-Za-z_]\w*)\s*(?::\s*([A-Za-z_][\w.\[\],\s]*))?\s*=\s*Depends\s*\(\s*([A-Za-z_][\w.]*)\s*\)"
    r"|([A-Za-z_]\w*)\s*:\s*Annotated\s*\[\s*([A-Za-z_][\w.]*)\s*,\s*Depends\s*\(\s*([A-Za-z_][\w.]*)\s*\)\s*\]",
)
_PY_RETURN_NEW_RE = re.compile(r"\b(?:return|yield)\s+([A-Za-z_]\w*)\s*\(")
_PY_DEF_RE = re.compile(r"^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(", re.M)

_CS_CLASS_DECL_RE = re.compile(
    r"(?:public|internal|private|protected|\s)*(?:sealed|abstract|partial|\s)*"
    r"(class|interface|record)\s+([A-Za-z_]\w*)(?:\s*<[^>]+>)?"
    r"(?:\s*:\s*([^{;]+))?",
)
_CS_DI_GENERIC_RE = re.compile(
    r"\bAdd(?:Scoped|Singleton|Transient)\s*<\s*([A-Za-z_][\w.]*)\s*,\s*([A-Za-z_][\w.]*)\s*>",
)
_CS_DI_TYPEOF_RE = re.compile(
    r"\bAdd(?:Scoped|Singleton|Transient)\s*\(\s*typeof\s*\(\s*([A-Za-z_][\w.]*)\s*\)\s*,\s*typeof\s*\(\s*([A-Za-z_][\w.]*)\s*\)\s*\)",
)
_CS_FIELD_ASSIGN_RE = re.compile(
    r"\b(?:this\.)?([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*;",
)
_CS_FIELD_DECL_RE = re.compile(
    r"^\s*(?:private|protected|public|internal|\s)*(?:readonly\s+)?([A-Za-z_]\w*)(?:<[^>]+>)?\s+([A-Za-z_]\w*)\s*[;=]",
    re.M,
)

_PHP_CLASS_DECL_RE = re.compile(
    r"\b(class|interface)\s+([A-Za-z_]\w*)"
    r"(?:\s+extends\s+([A-Za-z_\\,\s]+))?"
    r"(?:\s+implements\s+([A-Za-z_\\,\s]+))?",
)
_RUST_IMPL_FOR_RE = re.compile(
    r"\bimpl(?:<[^>]*>)?\s+([A-Za-z_][\w:]*)(?:<[^>]*>)?\s+for\s+([A-Za-z_]\w*)",
)
_RUST_TRAIT_RE = re.compile(r"\btrait\s+([A-Za-z_]\w*)(?:<[^>]*>)?\s*\{")

_JAVA_SKIP_BASES = frozenset({"Object", "Serializable", "Cloneable", "Comparable", "AutoCloseable"})
_MAX_DISPATCH_IMPLS = 6
