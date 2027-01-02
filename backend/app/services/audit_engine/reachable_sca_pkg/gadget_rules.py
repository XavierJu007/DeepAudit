"""Deterministic gadget-chain rules, safe-usage patterns, and sink hit records."""

from __future__ import annotations

import re
from dataclasses import dataclass

_PY_SAFE_LOADER_RE = re.compile(r"\b(?:C?SafeLoader|safe_load(?:_all)?)\b")
_JAVA_SAFE_YAML_RE = re.compile(r"\bSafeConstructor\b")
_JAVA_UNSAFE_YAML_CTOR_RE = re.compile(r"\bnew\s+(?:Yaml\s*\(\s*\)|Constructor\s*\()")
_JAVA_SIMPLE_EVAL_CTX_RE = re.compile(r"\bSimpleEvaluationContext\b")
_JAVA_STD_EVAL_CTX_RE = re.compile(r"\bStandardEvaluationContext\b")

_CLASSIFICATION_ORDER: dict[str, int] = {
    "gadget_chain_reachable": 0,
    "sink_without_known_gadget": 1,
    "unused_transitive_dep": 2,
}


@dataclass(frozen=True)
class _GadgetRule:
    gadget_id: str
    ecosystem: str
    canonical_package: str
    sink_family: str
    cwe_id: str
    languages: frozenset[str]
    is_stdlib: bool
    dep_matches: tuple[str, ...]
    # Inherently dangerous sink patterns (can emit sink_without_known_gadget).
    sink_patterns: tuple[re.Pattern[str], ...]
    # Patterns that are only dangerous when this specific gadget dep is present.
    gadget_only_patterns: tuple[re.Pattern[str], ...] = ()
    # File import prefixes required for gadget_only_patterns (empty = no import gate).
    gadget_import_prefixes: tuple[str, ...] = ()
    # Explicit SAST rule/message keywords (all lowercase).
    signal_keywords: tuple[str, ...] = ()


@dataclass(frozen=True)
class _SinkHit:
    file_path: str
    line: int
    signal_id: str | None = None
    via_gadget_only: bool = False


_JAVA_DESER_SINKS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bObjectInputStream\s*\("),
    re.compile(r"\.readObject\s*\("),
    re.compile(r"\bXMLDecoder\s*\("),
    re.compile(r"\.fromXML\s*\("),
    re.compile(r"\bHessian(?:2)?Input\s*\("),
    re.compile(r"\bKryo\s*\("),
)

_GADGET_RULES: tuple[_GadgetRule, ...] = (
    # --- Java (Maven / Gradle) ---
    _GadgetRule(
        gadget_id="maven:commons-collections:commons-collections",
        ecosystem="maven",
        canonical_package="commons-collections:commons-collections",
        sink_family="java_deserialization",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("commons-collections:commons-collections", ":commons-collections"),
        sink_patterns=_JAVA_DESER_SINKS,
        signal_keywords=("commons-collections", "invokertransformer", "chainedtransformer"),
    ),
    _GadgetRule(
        gadget_id="maven:org.apache.commons:commons-collections4",
        ecosystem="maven",
        canonical_package="org.apache.commons:commons-collections4",
        sink_family="java_deserialization",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.apache.commons:commons-collections4", ":commons-collections4"),
        sink_patterns=_JAVA_DESER_SINKS,
        signal_keywords=("commons-collections4",),
    ),
    _GadgetRule(
        gadget_id="maven:commons-beanutils:commons-beanutils",
        ecosystem="maven",
        canonical_package="commons-beanutils:commons-beanutils",
        sink_family="java_deserialization",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("commons-beanutils:commons-beanutils", ":commons-beanutils"),
        sink_patterns=_JAVA_DESER_SINKS,
        gadget_only_patterns=(
            re.compile(r"\b(?:BeanUtils|PropertyUtils)\.(?:populate|setProperty)\s*\("),
        ),
        gadget_import_prefixes=("org.apache.commons.beanutils",),
        signal_keywords=("commons-beanutils", "beancomparator"),
    ),
    _GadgetRule(
        gadget_id="maven:com.alibaba:fastjson",
        ecosystem="maven",
        canonical_package="com.alibaba:fastjson",
        sink_family="fastjson_autotype",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("com.alibaba:fastjson", ":fastjson"),
        sink_patterns=(
            re.compile(r"\bJSON\.parse(?:Object|Array)?\s*\("),
            re.compile(r"\.setAutoTypeSupport\s*\(\s*true"),
            re.compile(r"\bFeature\.SupportAutoType\b"),
        ),
        signal_keywords=("fastjson", "autotype"),
    ),
    _GadgetRule(
        gadget_id="maven:com.fasterxml.jackson.core:jackson-databind",
        ecosystem="maven",
        canonical_package="com.fasterxml.jackson.core:jackson-databind",
        sink_family="jackson_polymorphic",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("com.fasterxml.jackson.core:jackson-databind", ":jackson-databind"),
        sink_patterns=(
            re.compile(r"\.(?:enable|activate)DefaultTyping(?:AsProperty)?\s*\("),
            re.compile(r"\bJsonTypeInfo\.Id\.(?:CLASS|MINIMAL_CLASS)\b"),
            re.compile(
                r"@JsonTypeInfo\s*\([^)]*\b(?:use\s*=\s*)?(?:JsonTypeInfo\.)?Id\.(?:CLASS|MINIMAL_CLASS)\b"
            ),
            re.compile(
                r"\bDefaultTyping\.(?:NON_FINAL|JAVA_LANG_OBJECT|OBJECT_AND_NON_CONCRETE)\b"
            ),
        ),
        signal_keywords=(
            "defaulttyping",
            "default-typing",
            "default_typing",
            "jackson-polymorphic",
        ),
    ),
    _GadgetRule(
        gadget_id="maven:org.yaml:snakeyaml",
        ecosystem="maven",
        canonical_package="org.yaml:snakeyaml",
        sink_family="snakeyaml",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.yaml:snakeyaml", ":snakeyaml"),
        sink_patterns=(
            re.compile(r"\bnew\s+Yaml\s*\("),
            re.compile(r"\byaml\.load(?:All|As)?\s*\("),
            re.compile(r"\bnew\s+Constructor\s*\("),
        ),
        signal_keywords=("snakeyaml",),
    ),
    _GadgetRule(
        gadget_id="maven:org.codehaus.groovy:groovy",
        ecosystem="maven",
        canonical_package="org.codehaus.groovy:groovy",
        sink_family="groovy_eval",
        cwe_id="CWE-94",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=(
            "org.codehaus.groovy:groovy",
            "org.apache.groovy:groovy",
            ":groovy",
            ":groovy-all",
        ),
        sink_patterns=(
            re.compile(r"\bnew\s+GroovyShell\s*\("),
            re.compile(r"\bGroovyShell\b.*\.(?:evaluate|parse)\s*\("),
            re.compile(r"\bnew\s+GroovyClassLoader\s*\("),
            re.compile(r"\bnew\s+GroovyScriptEngine\s*\("),
            re.compile(r"\bEval\.me\s*\("),
            re.compile(r"""\bgetEngineByName\s*\(\s*["']groovy["']\s*\)"""),
        ),
        signal_keywords=("groovyshell", "groovyclassloader", "groovyscriptengine"),
    ),
    _GadgetRule(
        gadget_id="maven:org.springframework:spring-expression",
        ecosystem="maven",
        canonical_package="org.springframework:spring-expression",
        sink_family="spel",
        cwe_id="CWE-917",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.springframework:spring-expression", ":spring-expression"),
        sink_patterns=(
            re.compile(r"\bnew\s+SpelExpressionParser\s*\("),
            re.compile(r"\.parseExpression\s*\("),
        ),
        signal_keywords=("spel", "spelexpressionparser", "spring-expression"),
    ),
    _GadgetRule(
        gadget_id="maven:org.apache.logging.log4j:log4j-core",
        ecosystem="maven",
        canonical_package="org.apache.logging.log4j:log4j-core",
        sink_family="log4j_jndi",
        cwe_id="CWE-917",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.apache.logging.log4j:log4j-core", ":log4j-core"),
        sink_patterns=(
            re.compile(r"\bInitialContext\s*\([^)]*\)\s*\.lookup\s*\("),
            re.compile(r"""\.lookup\s*\(\s*["'](?:ldaps?|rmi|dns|iiop)://"""),
            re.compile(r"\bJndiLookup\b"),
            re.compile(r"\bJndiManager\b"),
        ),
        gadget_only_patterns=(
            re.compile(r"\bLogManager\.getLogger\s*\("),
            re.compile(
                r"\b(?:logger|log|LOG|LOGGER)\.(?:trace|debug|info|warn|error|fatal|log)\s*\("
            ),
        ),
        gadget_import_prefixes=("org.apache.logging.log4j",),
        signal_keywords=("log4j", "log4shell", "jndilookup", "cve-2021-44228"),
    ),
    _GadgetRule(
        gadget_id="maven:org.apache.shiro:shiro-core",
        ecosystem="maven",
        canonical_package="org.apache.shiro:shiro-core",
        sink_family="shiro_rememberme",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.apache.shiro:shiro-core", ":shiro-core"),
        sink_patterns=(
            re.compile(r"\bCookieRememberMeManager\b"),
            re.compile(r"\bAbstractRememberMeManager\b"),
            re.compile(r"\.setCipherKey\s*\("),
        ),
        signal_keywords=("shiro", "rememberme", "cookieremembermemanager"),
    ),
    _GadgetRule(
        gadget_id="maven:org.apache.shiro:shiro-web",
        ecosystem="maven",
        canonical_package="org.apache.shiro:shiro-web",
        sink_family="shiro_rememberme",
        cwe_id="CWE-502",
        languages=frozenset({"java", "kotlin"}),
        is_stdlib=False,
        dep_matches=("org.apache.shiro:shiro-web", ":shiro-web"),
        sink_patterns=(
            re.compile(r"\bCookieRememberMeManager\b"),
            re.compile(r"\bAbstractRememberMeManager\b"),
            re.compile(r"\.setCipherKey\s*\("),
        ),
        signal_keywords=("shiro", "rememberme", "cookieremembermemanager"),
    ),
    # --- Python (PyPI / stdlib) ---
    _GadgetRule(
        gadget_id="pypi:pickle",
        ecosystem="pypi",
        canonical_package="pickle",
        sink_family="python_pickle",
        cwe_id="CWE-502",
        languages=frozenset({"python"}),
        is_stdlib=True,
        dep_matches=(),
        sink_patterns=(re.compile(r"\b(?:c?[Pp]ickle|_pickle)\.(?:loads?|Unpickler)\s*\("),),
        signal_keywords=("pickle", "cpickle"),
    ),
    _GadgetRule(
        gadget_id="pypi:pyyaml",
        ecosystem="pypi",
        canonical_package="pyyaml",
        sink_family="pyyaml",
        cwe_id="CWE-502",
        languages=frozenset({"python"}),
        is_stdlib=False,
        dep_matches=("pyyaml",),
        sink_patterns=(re.compile(r"\byaml\.(?:load|load_all|unsafe_load|full_load)\s*\("),),
        signal_keywords=("pyyaml", "yaml.load", "unsafe_load"),
    ),
    _GadgetRule(
        gadget_id="pypi:jsonpickle",
        ecosystem="pypi",
        canonical_package="jsonpickle",
        sink_family="jsonpickle",
        cwe_id="CWE-502",
        languages=frozenset({"python"}),
        is_stdlib=False,
        dep_matches=("jsonpickle",),
        sink_patterns=(re.compile(r"\bjsonpickle\.(?:decode|loads)\s*\("),),
        signal_keywords=("jsonpickle",),
    ),
    _GadgetRule(
        gadget_id="pypi:jinja2",
        ecosystem="pypi",
        canonical_package="jinja2",
        sink_family="jinja2_ssti",
        cwe_id="CWE-1336",
        languages=frozenset({"python"}),
        is_stdlib=False,
        dep_matches=("jinja2",),
        sink_patterns=(
            re.compile(r"\brender_template_string\s*\("),
            re.compile(r"\bEnvironment\s*\([^)]*autoescape\s*=\s*False"),
        ),
        gadget_only_patterns=(re.compile(r"\b(?:Template|from_string)\s*\("),),
        gadget_import_prefixes=("jinja2", "flask"),
        signal_keywords=("jinja2", "render_template_string", "ssti"),
    ),
    # --- Node / TypeScript (npm) ---
    _GadgetRule(
        gadget_id="npm:vm2",
        ecosystem="npm",
        canonical_package="vm2",
        sink_family="node_vm2",
        cwe_id="CWE-94",
        languages=frozenset({"javascript", "typescript"}),
        is_stdlib=False,
        dep_matches=("vm2",),
        sink_patterns=(re.compile(r"\bnew\s+(?:Node)?VM\s*\("),),
        gadget_only_patterns=(re.compile(r"\.(?:run|runFile)\s*\("),),
        gadget_import_prefixes=("vm2",),
        signal_keywords=("vm2", "nodevm"),
    ),
    _GadgetRule(
        gadget_id="npm:node-serialize",
        ecosystem="npm",
        canonical_package="node-serialize",
        sink_family="node_serialize",
        cwe_id="CWE-502",
        languages=frozenset({"javascript", "typescript"}),
        is_stdlib=False,
        dep_matches=("node-serialize",),
        sink_patterns=(re.compile(r"\.unserialize\s*\("),),
        signal_keywords=("node-serialize", "unserialize"),
    ),
    _GadgetRule(
        gadget_id="npm:lodash",
        ecosystem="npm",
        canonical_package="lodash",
        sink_family="lodash_pollution",
        cwe_id="CWE-1321",
        languages=frozenset({"javascript", "typescript"}),
        is_stdlib=False,
        dep_matches=("lodash",),
        sink_patterns=(
            re.compile(
                r"\blodash\.(?:merge|mergeWith|defaultsDeep|set|setWith|zipObjectDeep|template)\s*\("
            ),
            re.compile(r"\b_\.(?:defaultsDeep|zipObjectDeep)\s*\("),
        ),
        signal_keywords=("lodash", "prototype-pollution", "prototype pollution"),
    ),
    # --- Go (Go modules / stdlib) ---
    _GadgetRule(
        gadget_id="go:text/template",
        ecosystem="go",
        canonical_package="text/template",
        sink_family="go_text_template",
        cwe_id="CWE-1336",
        languages=frozenset({"go"}),
        is_stdlib=True,
        dep_matches=(),
        sink_patterns=(),
        gadget_only_patterns=(re.compile(r"\.(?:New|ParseFiles|ParseGlob|Must)\s*\("),),
        gadget_import_prefixes=("text/template",),
        signal_keywords=("text/template",),
    ),
    _GadgetRule(
        gadget_id="go:gopkg.in/yaml.v2",
        ecosystem="go",
        canonical_package="gopkg.in/yaml.v2",
        sink_family="go_yaml",
        cwe_id="CWE-502",
        languages=frozenset({"go"}),
        is_stdlib=False,
        dep_matches=("gopkg.in/yaml.v2",),
        sink_patterns=(),
        gadget_only_patterns=(re.compile(r"\.(?:Unmarshal|NewDecoder)\s*\("),),
        gadget_import_prefixes=("gopkg.in/yaml.v2",),
        signal_keywords=("gopkg.in/yaml.v2",),
    ),
    _GadgetRule(
        gadget_id="go:gopkg.in/yaml.v3",
        ecosystem="go",
        canonical_package="gopkg.in/yaml.v3",
        sink_family="go_yaml",
        cwe_id="CWE-502",
        languages=frozenset({"go"}),
        is_stdlib=False,
        dep_matches=("gopkg.in/yaml.v3",),
        sink_patterns=(),
        gadget_only_patterns=(re.compile(r"\.(?:Unmarshal|NewDecoder)\s*\("),),
        gadget_import_prefixes=("gopkg.in/yaml.v3",),
        signal_keywords=("gopkg.in/yaml.v3",),
    ),
    _GadgetRule(
        gadget_id="go:os/exec",
        ecosystem="go",
        canonical_package="os/exec",
        sink_family="go_exec",
        cwe_id="CWE-78",
        languages=frozenset({"go"}),
        is_stdlib=True,
        dep_matches=(),
        sink_patterns=(),
        gadget_only_patterns=(re.compile(r"\.(?:Command|CommandContext)\s*\("),),
        gadget_import_prefixes=("os/exec",),
        signal_keywords=("os/exec", "exec.command"),
    ),
)
