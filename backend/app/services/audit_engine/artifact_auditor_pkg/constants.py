"""Safety limits, binary format constants, and detection rules for artifact auditing."""

from __future__ import annotations

import re

# Archive and file safety limits.
MAX_ARCHIVE_BYTES = 32 * 1024 * 1024  # 32 MB
MAX_ENTRIES = 4096
MAX_ENTRY_BYTES = 4 * 1024 * 1024  # 4 MB
MAX_TOTAL_UNCOMPRESSED = 64 * 1024 * 1024  # 64 MB
MAX_COMPRESSION_RATIO = 100.0
_MIN_RATIO_CHECK_BYTES = 1024
_READ_CHUNK_BYTES = 64 * 1024

_SKIP_DIRS = frozenset({".git", ".hg", ".svn", "node_modules"})
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_JVM_ARCHIVE_EXTS = frozenset({".jar", ".war", ".ear"})
_JVM_MAGIC = b"\xca\xfe\xba\xbe"
_WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"

# JVMS §4.4 constant pool entry byte lengths after the 1-byte tag (excluding variable tag 1).
_CP_FIXED_SIZES: dict[int, tuple[int, int]] = {
    3: (4, 1),  # CONSTANT_Integer
    4: (4, 1),  # CONSTANT_Float
    5: (8, 2),  # CONSTANT_Long (occupies 2 constant pool slots)
    6: (8, 2),  # CONSTANT_Double (occupies 2 constant pool slots)
    7: (2, 1),  # CONSTANT_Class
    8: (2, 1),  # CONSTANT_String
    9: (4, 1),  # CONSTANT_Fieldref
    10: (4, 1),  # CONSTANT_Methodref
    11: (4, 1),  # CONSTANT_InterfaceMethodref
    12: (4, 1),  # CONSTANT_NameAndType
    15: (3, 1),  # CONSTANT_MethodHandle
    16: (2, 1),  # CONSTANT_MethodType
    17: (4, 1),  # CONSTANT_Dynamic
    18: (4, 1),  # CONSTANT_InvokeDynamic
    19: (2, 1),  # CONSTANT_Module
    20: (2, 1),  # CONSTANT_Package
}

# JVM classfile sink and gadget rules evaluated against UTF-8 pool strings and resolved methodrefs.
_JVM_UTF8_RULES: tuple[tuple[str, str, str, str, str, str], ...] = (
    (
        "ObjectInputStream",
        "JVM-DESER-001",
        "high",
        "CWE-502",
        "Unsafe Java deserialization API reference",
        "Class references ObjectInputStream.",
    ),
    (
        "InitialContext",
        "JVM-JNDI-001",
        "critical",
        "CWE-917",
        "JNDI InitialContext reference",
        "Class references InitialContext, which may enable JNDI injection.",
    ),
    (
        "ProcessBuilder",
        "JVM-CMD-001",
        "high",
        "CWE-78",
        "OS command execution API reference",
        "Class references ProcessBuilder.",
    ),
    (
        "Runtime.getRuntime",
        "JVM-CMD-002",
        "high",
        "CWE-78",
        "Runtime.getRuntime execution reference",
        "Class references Runtime.getRuntime.",
    ),
    (
        "ScriptEngineManager",
        "JVM-EXEC-001",
        "high",
        "CWE-94",
        "Dynamic script engine reference",
        "Class references ScriptEngineManager.",
    ),
    (
        "SpelExpressionParser",
        "JVM-EL-001",
        "high",
        "CWE-917",
        "Spring EL expression parser reference",
        "Class references SpelExpressionParser.",
    ),
    (
        "ExpressionParser",
        "JVM-EL-001",
        "high",
        "CWE-917",
        "Expression parser reference",
        "Class references ExpressionParser.",
    ),
    (
        "TemplatesImpl",
        "JVM-GADGET-001",
        "high",
        "CWE-502",
        "Deserialization gadget class reference",
        "Class references TemplatesImpl.",
    ),
    (
        "JSON.parseObject",
        "JVM-DESER-002",
        "high",
        "CWE-502",
        "Fastjson parseObject reference",
        "Class references JSON.parseObject.",
    ),
    (
        "org/apache/commons/collections",
        "JVM-GADGET-002",
        "medium",
        "CWE-502",
        "Commons Collections class reference",
        "Class references org/apache/commons/collections.",
    ),
    (
        "org/apache/logging/log4j",
        "JVM-GADGET-003",
        "medium",
        "CWE-917",
        "Log4j class reference",
        "Class references org/apache/logging/log4j.",
    ),
)

# Resolved (class_suffix_or_substring, method_name) -> rule tuple.
_JVM_METHODREF_RULES: tuple[tuple[str, str, str, str, str, str, str, str], ...] = (
    (
        "ObjectInputStream",
        "readObject",
        "readObject",
        "JVM-DESER-001",
        "high",
        "CWE-502",
        "Java ObjectInputStream.readObject call",
        "Invokes ObjectInputStream.readObject.",
    ),
    (
        "InitialContext",
        "lookup",
        "InitialContext.lookup",
        "JVM-JNDI-001",
        "critical",
        "CWE-917",
        "JNDI InitialContext.lookup call",
        "Invokes JNDI lookup on InitialContext.",
    ),
    (
        "InitialDirContext",
        "lookup",
        "InitialDirContext.lookup",
        "JVM-JNDI-001",
        "critical",
        "CWE-917",
        "JNDI InitialDirContext.lookup call",
        "Invokes JNDI lookup on InitialDirContext.",
    ),
    (
        "javax/naming/Context",
        "lookup",
        "Context.lookup",
        "JVM-JNDI-001",
        "critical",
        "CWE-917",
        "JNDI Context.lookup call",
        "Invokes javax/naming/Context.lookup.",
    ),
    (
        "java/lang/Runtime",
        "getRuntime",
        "Runtime.getRuntime",
        "JVM-CMD-002",
        "high",
        "CWE-78",
        "Runtime.getRuntime invocation",
        "Invokes java/lang/Runtime.getRuntime.",
    ),
    (
        "fastjson/JSON",
        "parseObject",
        "JSON.parseObject",
        "JVM-DESER-002",
        "high",
        "CWE-502",
        "Fastjson JSON.parseObject invocation",
        "Invokes Fastjson JSON.parseObject.",
    ),
)

_PYC_TOKEN_RE = re.compile(rb"[A-Za-z_][A-Za-z0-9_.]*")
_PYC_KNOWN_MAGICS: dict[int, str] = {
    3394: "3.7",
    3413: "3.8",
    3425: "3.9",
    3439: "3.10",
    3495: "3.11",
    3531: "3.12",
    3571: "3.13",
    3627: "3.14",
}

_PY_PTH_EXEC_RE = re.compile(r"^\s*import(?:\s+|\t)", re.IGNORECASE)
_PY_SUSPICIOUS_HOOK_RE = re.compile(
    r"\b(?:os\.system|subprocess\.(?:Popen|run|call|check_output|check_call)|"
    r"subprocess|eval\s*\(|exec\s*\(|__import__\s*\(|pickle\.loads|yaml\.load|"
    r"base64\.b64decode|urllib\.request\.urlopen|curl|wget)\b"
)
_PY_SETUP_HOOK_RE = re.compile(
    r"\b(?:cmdclass|os\.system|subprocess|eval\s*\(|exec\s*\(|__import__\s*\(|"
    r"pickle\.loads|yaml\.load|base64\.b64decode|urllib\.request\.urlopen)\b"
)

_WASM_EXEC_IMPORTS = frozenset(
    {
        "eval",
        "exec",
        "system",
        "popen",
        "spawn",
        "execve",
        "shell",
        "dlopen",
        "run_command",
        "child_process",
    }
)
_WASM_WASI_FS_IMPORTS = frozenset(
    {
        "path_open",
        "path_create_directory",
        "path_unlink_file",
        "path_remove_directory",
        "path_rename",
        "path_symlink",
    }
)
_WASM_WASI_NET_IMPORTS = frozenset(
    {"sock_accept", "sock_recv", "sock_send", "sock_open", "sock_connect"}
)
_WASM_WASI_CAP_IMPORTS = frozenset(
    {"fd_write", "fd_read", "proc_exit", "environ_get", "environ_sizes_get", "args_get"}
)

_DOCKER_SENSITIVE_PORTS: dict[int, str] = {
    22: "high",
    2375: "critical",
    2376: "high",
    3306: "medium",
    5432: "medium",
    6379: "medium",
    9200: "medium",
    27017: "medium",
}
_DOCKER_ADD_URL_RE = re.compile(r"^ADD\s+(?:--\S+\s+)*[\"']?https?://", re.IGNORECASE)
_DOCKER_PIPE_SH_RE = re.compile(
    r"\b(?:curl|wget)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:/usr/bin/|/bin/)?(?:ba|a|da|z)?sh\b",
    re.IGNORECASE,
)
_DOCKER_PRIVILEGED_RE = re.compile(r"(?:^|\s)--privileged(?:\s|=|$)", re.IGNORECASE)
_DOCKER_SECRET_KEY_RE = re.compile(
    r"(?:SECRET|PASSWORD|PASSWD|TOKEN|API[_-]?KEY|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CREDENTIAL|AUTH[_-]?KEY)",
    re.IGNORECASE,
)
_DOCKER_VAR_REF_RE = re.compile(r"^\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)$")
_VERSION_CORE_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?")
_SEVERITIES = ("critical", "high", "medium", "low")
