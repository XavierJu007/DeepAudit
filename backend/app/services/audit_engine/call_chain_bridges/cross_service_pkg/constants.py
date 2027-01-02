"""Bounded limits, patterns, and protocol tables for cross-service bridges."""

from __future__ import annotations

import re

MAX_WALK_FILES = 6000
MAX_PROTO_FILES = 200
MAX_MANIFEST_FILES = 200
MAX_FILE_BYTES = 512 * 1024
MAX_EDGES_PER_FAMILY = 200
MAX_INFRA_FINDINGS = 100

_SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "dist",
        "build",
        "target",
        "vendor",
        "coverage",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".next",
        ".nuxt",
    }
)

_TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|specs?|testdata|fixtures)(?:/|$)"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_test\.(?:py|go)$"
    r"|Tests?\.(?:java|kt)$"
    r"|\.(?:test|spec)\.[cm]?[jt]sx?$",
    re.I,
)

_WALK_TOKEN_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|[^a-zA-Z0-9]+")
_WALK_ENTRYPOINT_STEMS = frozenset(
    {"main", "app", "server", "index", "routes", "router", "application", "program", "handler"}
)
_WALK_CRITICAL_TOKENS = frozenset(
    {"auth", "authz", "oauth", "jwt", "session", "rbac", "admin", "security", "crypto", "token"}
)
_WALK_SURFACE_TOKENS = frozenset(
    {
        "controller",
        "controllers",
        "route",
        "routes",
        "router",
        "api",
        "handler",
        "handlers",
        "service",
        "services",
        "gateway",
        "grpc",
        "rpc",
        "feign",
        "dubbo",
        "consumer",
        "producer",
        "listener",
        "k8s",
        "kubernetes",
        "manifests",
        "deploy",
    }
)

_SENSITIVE_INTERNAL_PORTS = frozenset(
    {
        22,
        23,
        2375,
        2376,
        3306,
        3389,
        5432,
        5672,
        6379,
        6443,
        9092,
        9200,
        9300,
        10250,
        11211,
        15672,
        27017,
    }
)

_SPRING_METHOD_MAP = {
    "GetMapping": "GET",
    "PostMapping": "POST",
    "PutMapping": "PUT",
    "DeleteMapping": "DELETE",
    "PatchMapping": "PATCH",
}

_FEIGN_CLIENT_RE = re.compile(r"@FeignClient\b(?:\s*\((?P<args>[^)]*)\))?", re.S)
_SPRING_CTRL_RE = re.compile(r"@(?:RestController|Controller)\b")
_SPRING_REQ_MAP_RE = re.compile(r"@RequestMapping\b(?:\s*\((?P<args>[^)]*)\))?", re.S)
_SPRING_METHOD_MAP_RE = re.compile(
    r"@(?P<ann>GetMapping|PostMapping|PutMapping|DeleteMapping|PatchMapping)\b(?:\s*\((?P<args>[^)]*)\))?",
    re.S,
)
_SPRING_REQ_VERB_RE = re.compile(r"RequestMethod\.(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)")
_PATH_VAR_RE = re.compile(r"\{[^}]+\}")

_DUBBO_SERVICE_RE = re.compile(
    r"@(?:[a-z_][\w.]*\.)?(?P<ann>DubboService|Service)\b(?:\s*\((?P<args>[^)]*)\))?", re.S
)
_DUBBO_REF_RE = re.compile(
    r"@(?:[a-z_][\w.]*\.)?(?P<ann>DubboReference|Reference)\b(?:\s*\((?P<args>[^)]*)\))?\s*"
    r"(?:(?:private|protected|public|final|volatile|transient)\s+)*"
    r"(?P<type>[A-Z][A-Za-z0-9_]*)(?:<[^>]*>)?\s+(?P<field>[A-Za-z_][A-Za-z0-9_]*)\s*[;=]",
    re.S,
)
_DUBBO_IMPORT_RE = re.compile(r"\b(?:org\.apache\.dubbo|com\.alibaba\.dubbo)\b")
_JAVA_IMPLEMENTS_RE = re.compile(r"\bimplements\s+([^{]+)")

_PROTO_PACKAGE_RE = re.compile(r"\bpackage\s+([A-Za-z_][\w.]*)\s*;")
_PROTO_SERVICE_RE = re.compile(r"\bservice\s+([A-Za-z_]\w*)\s*\{")
_PROTO_RPC_RE = re.compile(
    r"\brpc\s+([A-Za-z_]\w*)\s*\(\s*(?:stream\s+)?([A-Za-z_][\w.]*)\s*\)\s*"
    r"returns\s*\(\s*(?:stream\s+)?([A-Za-z_][\w.]*)\s*\)"
)

_KAFKA_LISTENER_RE = re.compile(r"@KafkaListener\s*\((?P<args>[^)]*)\)", re.S)
_RABBIT_LISTENER_RE = re.compile(r"@RabbitListener\s*\((?P<args>[^)]*)\)", re.S)
_JAVA_CONST_STR_RE = re.compile(
    r"""(?:static\s+final|final\s+static|const|val)\s+(?:String\s+)?([A-Za-z_]\w*)\s*=\s*["']([^"'\n]{1,120})["']"""
)
_PY_CONST_STR_RE = re.compile(
    r"""^\s*([A-Z][A-Z0-9_]{1,60})\s*(?::\s*str)?\s*=\s*["']([^"'\n]{1,120})["']""",
    re.M,
)
_GO_CONST_STR_RE = re.compile(
    r"""^\s*(?:const\s+)?([A-Za-z_]\w*)\s*(?:string\s*)?=\s*["'`]([^"'`\n]{1,120})["'`]""",
    re.M,
)
_JS_CONST_STR_RE = re.compile(
    r"""\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*["'`]([^"'`\n]{1,120})["'`]"""
)

_NON_MQ_SEND_RECEIVERS = frozenset(
    {
        "res",
        "resp",
        "response",
        "reply",
        "ws",
        "socket",
        "sock",
        "conn",
        "http",
        "mail",
        "mailer",
        "email",
        "sms",
        "notifier",
    }
)

_COMPOSE_FILE_RE = re.compile(r"^(?:docker-)?compose[^/]*\.ya?ml$", re.I)
_K8S_PATH_RE = re.compile(
    r"(?:^|/)(?:k8s|kubernetes|manifests|deploy(?:ment)?s?)/[^/].*\.ya?ml$|\.k8s\.ya?ml$",
    re.I,
)
_COMPOSE_PRIV_RE = re.compile(r"(?i)^\s*privileged\s*:\s*true\s*$")
_COMPOSE_HOST_NET_RE = re.compile(r"""(?i)^\s*network_mode\s*:\s*["']?host["']?\s*$""")
_K8S_PRIV_RE = re.compile(r"(?i)^\s*privileged\s*:\s*true\s*$")
_K8S_HOST_NET_RE = re.compile(r"(?i)^\s*hostNetwork\s*:\s*true\s*$")
_K8S_HOST_PORT_RE = re.compile(r"(?i)^\s*-?\s*hostPort\s*:\s*(\d+)\s*$")
_K8S_KIND_RE = re.compile(r"""^\s*kind\s*:\s*["']?([A-Za-z_]\w*)["']?\s*$""")
_K8S_API_VERSION_RE = re.compile(r"""^\s*apiVersion\s*:\s*\S+""")
_K8S_SVC_TYPE_RE = re.compile(r"""(?i)^\s*type\s*:\s*["']?(NodePort|LoadBalancer)["']?\s*$""")
_K8S_SVC_PORT_RE = re.compile(r"""(?i)^\s*-?\s*(?:port|targetPort)\s*:\s*(\d+)\s*$""")
_K8S_INLINE_WILDCARD_VERBS_RE = re.compile(
    r"""(?i)^\s*-?\s*verbs\s*:\s*\[[^\]]*(?:["']\*["']|[\s,\[]\*(?=[\s,\]]))"""
)
_K8S_VERBS_HEADER_RE = re.compile(r"(?i)^\s*-?\s*verbs\s*:\s*$")
_K8S_WILDCARD_ITEM_RE = re.compile(r"""^\s*-\s*["']?\*["']?\s*$""")
_K8S_CLUSTER_ADMIN_RE = re.compile(r"""(?i)^\s*name\s*:\s*["']?cluster-admin["']?\s*$""")
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
