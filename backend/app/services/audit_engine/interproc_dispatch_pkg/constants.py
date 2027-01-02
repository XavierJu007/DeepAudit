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
_GO_IFACE_METHOD_RE = re.compile(r"^[ \t]*([A-Za-z_]\w*)[ \t]*\(", re.M)
_GO_METHOD_RE = re.compile(
    r"\bfunc\s*\(\s*[A-Za-z_]\w*\s+\*?([A-Za-z_]\w*)\s*\)\s*([A-Za-z_]\w*)\s*\(",
)
_GO_FIELD_RE = re.compile(r"^[ \t]*([A-Za-z_]\w*)[ \t]+\*?([A-Za-z_][\w.]*)", re.M)
_GO_STRUCT_RE = re.compile(r"\btype\s+([A-Za-z_]\w*)\s+struct\s*\{([^}]*)\}", re.S)

_JAVA_CLASS_DECL_RE = re.compile(
    r"()"
    r"\b(class|interface|record)\s+([A-Za-z_]\w*)"
    r"(?:\s*<[^>\n]{1,120}>)?"
    r"(?:\s+extends\s+([A-Za-z_](?:(?!(?:class|interface|record|implements)\b)[\w.<>,](?:[ \t]+(?!(?:class|interface|record|implements)\b)[\w.<>,])*)*))?"
    r"(?:\s+implements\s+([A-Za-z_](?:(?!(?:class|interface|record)\b)[\w.<>,](?:[ \t]+(?!(?:class|interface|record)\b)[\w.<>,])*)*))?"
    r"\s*\{",
)
_JAVA_SPRING_BEAN_RE = re.compile(r"@(?:Service|Component|Repository|Controller|RestController)\b")
_JAVA_AUTOWIRED_FIELD_RE = re.compile(
    r"@(?:Autowired|Inject|Resource)\b(?:\([^)]*\))?\s*"
    r"(?>(?:(?:private|protected|public|final)\s+)*)"
    r"([A-Za-z_]\w*)(?:<[^>\n]+>)?\s+([A-Za-z_]\w*)\s*[;=]",
)
_JAVA_FIELD_DECL_RE = re.compile(
    r"^[ \t]*(?:private|protected|public)[ \t]+(?:final[ \t]+)?([A-Za-z_]\w*)(?:<[^>\n]+>)?[ \t]+([A-Za-z_]\w*)[ \t]*[;=]",
    re.M,
)
_JAVA_METHOD_RE = re.compile(
    r"^[ \t]*(?>(?:(?:public|protected|private|abstract|default|static)[ \t]+)*)"
    r"(?:<[^>\n]+>[ \t]+)?[A-Za-z_][\w.<>\[\]?]*[ \t]+([A-Za-z_]\w*)[ \t]*\([^)]*\)[ \t]*"
    r"(?:throws[ \t]+[^{;\n]+)?([;{])",
    re.M,
)

_TS_CLASS_DECL_RE = re.compile(
    r"()"
    r"\b(class|interface)\s+([A-Za-z_$][\w$]*)"
    r"(?:\s*<[^>\n]{1,120}>)?"
    r"(?:\s+extends\s+([A-Za-z_$](?:(?!(?:class|interface|implements)\b)[\w$.<>,](?:[ \t]+(?!(?:class|interface|implements)\b)[\w$.<>,])*)*))?"
    r"(?:\s+implements\s+([A-Za-z_$](?:(?!(?:class|interface)\b)[\w$.<>,](?:[ \t]+(?!(?:class|interface)\b)[\w$.<>,])*)*))?"
    r"\s*\{",
)
_TS_INJECTABLE_RE = re.compile(r"@Injectable\s*(?:\([^)]*\))?")
_TS_CTOR_PARAM_RE = re.compile(
    r"(?:@Inject\s*\(\s*(['\"]?[\w$]+['\"]?)\s*\)\s*)?"
    r"(?>(?:\b(?:private|protected|public|readonly)\s+){1,4})"
    r"([A-Za-z_$][\w$]*)\s*:\s*([A-Za-z_$][\w$]*)",
)
_TS_NEST_PROVIDER_RE = re.compile(
    r"provide\s*:\s*['\"]?([A-Za-z_$][\w$]*)['\"]?\s*,\s*useClass\s*:\s*([A-Za-z_$][\w$]*)",
)
_TS_PROP_DECL_RE = re.compile(
    r"^[ \t]*(?>(?:(?:private|protected|public|readonly)[ \t]+)*)([A-Za-z_$][\w$]*)[ \t]*[!?]?[ \t]*:[ \t]*([A-Za-z_$][\w$]*)[ \t]*[;=]",
    re.M,
)

_PY_CLASS_DECL_RE = re.compile(
    r"^[ \t]*class[ \t]+([A-Za-z_]\w*)(?:[ \t]*\(([^)]*)\))?[ \t]*:",
    re.M,
)
_PY_FASTAPI_DEPENDS_RE = re.compile(
    r"\b([A-Za-z_]\w*)(?:[ \t]*:[ \t]*([A-Za-z_][\w.\[\],]*(?:[ \t]+[\w.\[\],]+)*))?[ \t]*=[ \t]*Depends[ \t]*\([ \t]*([A-Za-z_][\w.]*)[ \t]*\)"
    r"|\b([A-Za-z_]\w*)[ \t]*:[ \t]*Annotated[ \t]*\[[ \t]*([A-Za-z_][\w.]*)[ \t]*,[ \t]*Depends[ \t]*\([ \t]*([A-Za-z_][\w.]*)[ \t]*\)[ \t]*\]",
)
_PY_RETURN_NEW_RE = re.compile(r"\b(?:return|yield)\s+([A-Za-z_]\w*)\s*\(")
_PY_DEF_RE = re.compile(r"^[ \t]*(?:async[ \t]+)?def[ \t]+([A-Za-z_]\w*)[ \t]*\(", re.M)

_CS_CLASS_DECL_RE = re.compile(
    r"\b(class|interface|record)[ \t]+([A-Za-z_]\w*)(?:[ \t]*<[^>\n]{1,120}>)?"
    r"(?:[ \t]*:[ \t]*([^{;\n]+))?",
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
    r"^[ \t]*(?>(?:(?:private|protected|public|internal|static|readonly)[ \t]+)*)([A-Za-z_]\w*)(?:<[^>\n]+>)?[ \t]+([A-Za-z_]\w*)[ \t]*[;=]",
    re.M,
)

_PHP_CLASS_DECL_RE = re.compile(
    r"\b(class|interface)[ \t]+([A-Za-z_]\w*)"
    r"(?:[ \t]+extends[ \t]+([A-Za-z_\\,]+(?:[ \t]+(?!(?:class|interface|implements)\b)[A-Za-z_\\,]+)*))?"
    r"(?:[ \t]+implements[ \t]+([A-Za-z_\\,]+(?:[ \t]+(?!(?:class|interface)\b)[A-Za-z_\\,]+)*))?",
)
_RUST_IMPL_FOR_RE = re.compile(
    r"\bimpl(?:<[^>]*>)?\s+([A-Za-z_][\w:]*)(?:<[^>]*>)?\s+for\s+([A-Za-z_]\w*)",
)
_RUST_TRAIT_RE = re.compile(r"\btrait\s+([A-Za-z_]\w*)(?:<[^>]*>)?\s*\{")

_JAVA_SKIP_BASES = frozenset({"Object", "Serializable", "Cloneable", "Comparable", "AutoCloseable"})
_MAX_DISPATCH_IMPLS = 6
