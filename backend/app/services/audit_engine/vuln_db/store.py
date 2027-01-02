"""Offline vulnerability DB store: built-in YAML/JSON, OSV bundles, and optional pack overlay."""

from __future__ import annotations

import hashlib
import io
import json
import logging
import os
import re
import shutil
import stat
import tempfile
import threading
import uuid
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from app.services.audit_engine.extensions.pack_loader import ExternalPack, load_external_pack

from .schemas import (
    AffectedRange,
    CodePatternRecord,
    CveAdvisoryRecord,
    RecordSource,
    SeverityLevel,
)

logger = logging.getLogger(__name__)

DEFAULT_BUILTIN_DIR = Path(__file__).resolve().parents[3] / "data" / "vuln_db"
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_ZIP_ENTRIES = 10_000
MAX_ZIP_ENTRY_BYTES = 16 * 1024 * 1024
MAX_ZIP_TOTAL_BYTES = 128 * 1024 * 1024
MAX_ZIP_RATIO = 200
_MIN_RATIO_CHECK_BYTES = 4096

_BUNDLE_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$")
_SEVERITY_RANK: dict[str, int] = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_ECOSYSTEM_CANONICAL: dict[str, str] = {
    "pypi": "PyPI",
    "npm": "npm",
    "go": "Go",
    "golang": "Go",
    "maven": "Maven",
    "crates.io": "crates.io",
    "cargo": "crates.io",
    "rust": "crates.io",
    "packagist": "Packagist",
    "rubygems": "RubyGems",
    "ruby": "RubyGems",
    "gem": "RubyGems",
    "nuget": "NuGet",
    "dotnet": "NuGet",
}
_VALID_SEVERITIES = frozenset(_SEVERITY_RANK)
_SEVERITY_MAP: dict[str, SeverityLevel] = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "moderate": "medium",
    "important": "high",
}
_BUNDLE_LOCK = threading.RLock()

_V26_KNOWLEDGE_CARDS: tuple[dict[str, Any], ...] = (
    {
        "id": "v26-iac-k8s-rbac-hostpath-caps",
        "title": "Kubernetes wildcard RBAC, sensitive hostPath, and dangerous capabilities",
        "title_zh": "Kubernetes 通配 RBAC 权限、敏感 hostPath 挂载与危险 Linux 能力",
        "cwe_id": "CWE-250",
        "owasp": "A05:2021",
        "severity": "critical",
        "languages": ["yaml", "kubernetes"],
        "frameworks": ["kubernetes", "helm"],
        "category": "cloud_native_iac",
        "sinks": [
            r"""(?:resources|verbs)\s*:\s*\[\s*["']\*["']\s*\]""",
            r"""hostPath\s*:\s*\{?\s*path\s*:\s*["']?(?:/|/etc|/proc|/var/run/docker\.sock)""",
            r"""\b(?:SYS_ADMIN|NET_ADMIN)\b""",
        ],
        "sources": ["cluster_role_manifest", "pod_spec", "helm_values"],
        "bypass_techniques": [
            "Over-broad ClusterRole wildcards granting indirect secret reads or pod exec",
            "Host escape via writable hostPath mounts such as docker.sock or /etc",
        ],
        "effective_defenses": [
            "Explicitly enumerate RBAC apiGroups, resources, and verbs",
            "Drop ALL capabilities and enforce Pod Security Standards restricted profile",
        ],
        "remediation": "Eliminate wildcard RBAC rules, remove sensitive hostPath mounts, and drop ALL Linux capabilities.",
        "fix_example": 'capabilities:\n  drop: ["ALL"]\n',
        "references": ["https://kubernetes.io/docs/concepts/security/pod-security-standards/"],
    },
    {
        "id": "v26-iac-k8s-workload-hardening",
        "title": "Kubernetes workload token automount and writable root filesystem",
        "title_zh": "Kubernetes 工作负载默认挂载 SA Token 与根文件系统可写",
        "cwe_id": "CWE-284",
        "owasp": "A05:2021",
        "severity": "medium",
        "languages": ["yaml", "kubernetes"],
        "frameworks": ["kubernetes", "helm"],
        "category": "cloud_native_iac",
        "sinks": [
            r"""\bautomountServiceAccountToken\s*:\s*true\b""",
            r"""\breadOnlyRootFilesystem\s*:\s*false\b""",
        ],
        "sources": ["pod_spec", "deployment_manifest"],
        "bypass_techniques": [
            "Lateral movement using automatically mounted default ServiceAccount tokens",
            "Persistence by writing binaries or scripts into a writable container rootfs",
        ],
        "effective_defenses": [
            "Set automountServiceAccountToken: false and assign dedicated ServiceAccounts",
            "Enable readOnlyRootFilesystem: true with explicit emptyDir scratch mounts",
        ],
        "remediation": "Disable unnecessary ServiceAccount token automounting and enforce readOnlyRootFilesystem: true on workload containers.",
        "fix_example": "automountServiceAccountToken: false\nsecurityContext:\n  readOnlyRootFilesystem: true\n",
        "references": [
            "https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/"
        ],
    },
    {
        "id": "v26-iac-terraform-exposure",
        "title": "Terraform IAM wildcards, public data stores, IMDSv1, and disabled encryption",
        "title_zh": "Terraform IAM 通配策略、公网存储/RDS、IMDSv1 与加密关闭",
        "cwe_id": "CWE-284",
        "owasp": "A05:2021",
        "severity": "high",
        "languages": ["hcl", "terraform"],
        "frameworks": ["terraform", "aws", "gcp", "azure"],
        "category": "cloud_native_iac",
        "sinks": [
            r"""\bpublicly_accessible\s*=\s*true\b""",
            r"""\bhttp_tokens\s*=\s*["']optional["']""",
            r"""\bcontainer_access_type\s*=\s*["'](?:blob|container)["']""",
            r"""["'](?:allUsers|allAuthenticatedUsers)["']""",
        ],
        "sources": ["terraform_module", "iam_policy_document"],
        "bypass_techniques": [
            "SSRF credential theft via EC2 IMDSv1 when http_tokens is optional",
            "Privilege escalation through wildcard IAM Action/Resource policies",
        ],
        "effective_defenses": [
            "Enforce http_tokens = 'required' (IMDSv2) and private RDS/GCS/Azure containers",
            "Enable EBS/KMS encryption with rotation and scope IAM ARNs explicitly",
        ],
        "remediation": "Remove public bindings and wildcard IAM statements, enforce IMDSv2, and enable encryption and key rotation.",
        "fix_example": 'metadata_options {\n  http_tokens = "required"\n}\n',
        "references": ["https://cwe.mitre.org/data/definitions/284.html"],
    },
    {
        "id": "v26-iac-docker-gha-supply-chain",
        "title": "Dockerfile secret/permission leakage and GitHub Actions supply-chain risk",
        "title_zh": "Dockerfile 密钥泄露/777 权限与 GitHub Actions 供应链风险",
        "cwe_id": "CWE-829",
        "owasp": "A08:2021",
        "severity": "high",
        "languages": ["dockerfile", "yaml", "github-actions"],
        "frameworks": ["docker", "github-actions"],
        "category": "cloud_native_iac",
        "sinks": [
            r"""(?i)^\s*permissions\s*:\s*write-all\b""",
            r"""(?i)^\s*RUN\b.*\bchmod\s+(?:-R\s+)?0?777\b""",
        ],
        "sources": ["dockerfile", "workflow_yaml"],
        "bypass_techniques": [
            "Extracting baked build-time ARG/ENV credentials from image layers",
            "Tag hijacking on unpinned third-party GitHub Actions with write-all tokens",
        ],
        "effective_defenses": [
            "Use BuildKit secret mounts and minimal file permissions",
            "Pin third-party actions to 40-char commit SHAs and default permissions to contents: read",
        ],
        "remediation": "Move secrets out of ENV/ARG, replace chmod 777 with least-privilege modes, set minimal workflow permissions, and SHA-pin actions.",
        "fix_example": "permissions:\n  contents: read\nuses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683\n",
        "references": ["https://docs.github.com/en/actions/security-for-github-actions"],
    },
    {
        "id": "v26-graphql-introspection-dos",
        "title": "GraphQL production introspection, playground, and missing query limits",
        "title_zh": "GraphQL 生产内省/调试台开启及缺少查询深度/复杂度限制",
        "cwe_id": "CWE-400",
        "owasp": "API4:2023",
        "severity": "medium",
        "languages": ["python", "javascript", "typescript", "go", "java", "csharp"],
        "frameworks": ["apollo", "strawberry", "graphene", "yoga", "hotchocolate"],
        "category": "graphql",
        "sinks": [
            r"""(?i)\bintrospection\s*[:=]\s*(?:true|True)\b""",
            r"""(?i)\b(?:playground|graphiql)\s*[:=]\s*(?:true|True)\b""",
        ],
        "sources": ["graphql_query", "graphql_server_config"],
        "bypass_techniques": [
            "Deeply nested cyclic queries and alias batching causing resolver amplification",
            "Schema discovery via introspection left active in production",
        ],
        "effective_defenses": [
            "Disable introspection and GraphiQL/Playground outside development mode",
            "Enforce query depth, cost/complexity, and persisted-query allowlists",
        ],
        "remediation": "Gate introspection/playground behind non-production flags and attach depth and cost validation rules.",
        "fix_example": "validationRules: [depthLimit(5)]\n",
        "references": ["https://cheatsheetseries.owasp.org/cheatsheets/GraphQL_Cheat_Sheet.html"],
    },
    {
        "id": "v26-graphql-resolver-authz-sqli",
        "title": "GraphQL unauthenticated mutation resolvers and resolver SQL injection",
        "title_zh": "GraphQL Mutation 鉴权缺失与解析器 SQL 注入",
        "cwe_id": "CWE-306",
        "owasp": "API2:2023",
        "severity": "high",
        "languages": ["python", "javascript", "typescript", "go", "java", "csharp"],
        "frameworks": ["apollo", "strawberry", "graphene", "graphql-java", "hotchocolate"],
        "category": "graphql",
        "sinks": [
            r"""@strawberry\.mutation\s*\([^)]*\)\s*def\s+(?:delete|remove|grant|promote)""",
            r"""@MutationMapping.*\b(?:delete|remove|grant|promote)\w*""",
        ],
        "sources": ["graphql_args", "graphql_context"],
        "bypass_techniques": [
            "Invoking privileged mutations directly when auth is only enforced at the UI or gateway",
            "SQL injection through untyped resolver arguments concatenated into raw SQL",
        ],
        "effective_defenses": [
            "Enforce per-resolver authentication and object-level ownership checks",
            "Use parameterized queries or ORM filters in every resolver",
        ],
        "remediation": "Require verified identity and authorization inside mutation resolvers and bind all SQL arguments as parameters.",
        "fix_example": "if not info.context.user: raise PermissionError('unauthorized')\n",
        "references": ["https://cwe.mitre.org/data/definitions/306.html"],
    },
    {
        "id": "v26-mcp-tool-rce-traversal",
        "title": "MCP tool command/code injection and resource URI path traversal",
        "title_zh": "MCP 工具命令/代码注入与资源 URI 目录遍历",
        "cwe_id": "CWE-78",
        "owasp": "LLM06:2025",
        "severity": "critical",
        "languages": ["python", "javascript", "typescript", "go", "csharp", "rust"],
        "frameworks": ["mcp", "fastmcp"],
        "category": "ai_mcp",
        "sinks": [
            r"""\b(?:mcp|server|fastmcp)\.tool\b.*\b(?:os\.system|subprocess\.run|exec|eval)\s*\(""",
            r"""\b(?:mcp|server|fastmcp)\.resource\b.*\b(?:open|readFileSync)\s*\(""",
        ],
        "sources": ["mcp_tool_args", "mcp_resource_uri"],
        "bypass_techniques": [
            "Indirect prompt injection steering an agent to pass metacharacters into MCP tool arguments",
            "Relative traversal segments in MCP resource URIs escaping intended workspace directories",
        ],
        "effective_defenses": [
            "Reject shell execution in MCP tools; use allowlisted APIs and argv arrays with shell=False",
            "Canonicalize paths and enforce is_relative_to / commonpath containment checks",
        ],
        "remediation": "Avoid eval/exec and shell calls in MCP handlers, and validate every resource path against a canonical base directory.",
        "fix_example": "if not target.resolve().is_relative_to(BASE_DIR): raise ValueError('blocked')\n",
        "references": ["https://cwe.mitre.org/data/definitions/78.html"],
    },
    {
        "id": "v26-llm-prompt-injection",
        "title": "LLM system prompt injection via untrusted input interpolation",
        "title_zh": "LLM system prompt 直接拼接不可信输入 (Prompt Injection)",
        "cwe_id": "CWE-77",
        "owasp": "LLM01:2025",
        "severity": "high",
        "languages": ["python", "javascript", "typescript", "go", "csharp"],
        "frameworks": ["openai", "anthropic", "langchain", "llamaindex"],
        "category": "ai_llm",
        "sinks": [
            r"""(?i)["']role["']\s*:\s*["']system["'].*(?:user_input|user_message|user_prompt)""",
        ],
        "sources": ["user_message", "retrieved_document", "tool_output"],
        "bypass_techniques": [
            "Untrusted instructions embedded in user text overriding developer/system directives",
            "Indirect injection via retrieved web pages or RAG documents",
        ],
        "effective_defenses": [
            "Keep system prompts immutable and place untrusted input strictly in user/data messages",
            "Delimit external context explicitly and apply least-privilege tool gating",
        ],
        "remediation": "Separate system instructions from untrusted content and require explicit confirmation for high-impact tool calls.",
        "fix_example": '[{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": user_input}]\n',
        "references": ["https://genai.owasp.org/llmrisk/llm01-prompt-injection/"],
    },
    {
        "id": "v26-llm-insecure-output-handling",
        "title": "LLM insecure output handling into code, shell, SQL, or HTML sinks",
        "title_zh": "LLM 输出未校验流入 eval/shell/SQL/HTML 危险汇聚点",
        "cwe_id": "CWE-94",
        "owasp": "LLM05:2025",
        "severity": "critical",
        "languages": ["python", "javascript", "typescript", "go", "csharp"],
        "frameworks": ["openai", "anthropic", "langchain"],
        "category": "ai_llm",
        "sinks": [
            r"""\b(?:eval|exec)\s*\(\s*(?:llm_output|llm_response|model_output|generated_code)\b""",
            r"""\bsubprocess\.(?:run|Popen|call)\s*\(\s*(?:llm_output|llm_response|model_output)""",
        ],
        "sources": ["llm_output", "completion", "tool_response"],
        "bypass_techniques": [
            "Coercing a model to emit executable script, shell commands, or unsafe SQL statements",
            "Stored XSS via unescaped model-generated markdown or HTML",
        ],
        "effective_defenses": [
            "Treat LLM output as untrusted input and validate against strict JSON schemas",
            "Sanitize rendered HTML via DOMPurify/bleach and parameterize database queries",
        ],
        "remediation": "Never pass raw LLM output directly to eval/exec, shells, raw SQL, or unescaped HTML sinks.",
        "fix_example": "safe_html = DOMPurify.sanitize(llm_output)\n",
        "references": ["https://genai.owasp.org/llmrisk/llm05-improper-output-handling/"],
    },
    {
        "id": "v26-agent-ssrf-rag-tenant",
        "title": "AI Agent web-fetch SSRF and RAG cross-tenant retrieval leakage",
        "title_zh": "AI Agent 网页抓取 SSRF 与 RAG 跨租户向量检索泄露",
        "cwe_id": "CWE-918",
        "owasp": "LLM02:2025",
        "severity": "high",
        "languages": ["python", "javascript", "typescript", "go", "csharp"],
        "frameworks": ["mcp", "langchain", "qdrant", "pinecone", "chroma", "weaviate"],
        "category": "ai_mcp",
        "sinks": [
            r"""\bsimilarity_search(?:_with_score)?\s*\((?![^)\n]*(?:filter|where|namespace)\s*=)[^)\n]*\)""",
        ],
        "sources": ["agent_url_arg", "rag_query", "tenant_context"],
        "bypass_techniques": [
            "Steering agent fetch tools toward loopback, RFC1918, or cloud metadata endpoints",
            "Omitting tenant_id metadata filters in shared vector indexes",
        ],
        "effective_defenses": [
            "Resolve DNS and block non-public IP ranges prior to agent HTTP requests",
            "Enforce mandatory tenant_id metadata filters or isolated vector namespaces",
        ],
        "remediation": "Add scheme and public-IP SSRF guards to agent fetch tools and always scope RAG queries by authenticated tenant_id.",
        "fix_example": 'store.similarity_search(query, filter={"tenant_id": tenant_id})\n',
        "references": ["https://cwe.mitre.org/data/definitions/918.html"],
    },
    {
        "id": "v26-csharp-insecure-deserialization",
        "title": "C# / .NET insecure deserialization (BinaryFormatter, TypeNameHandling)",
        "title_zh": "C# / .NET 不安全反序列化 (BinaryFormatter / TypeNameHandling)",
        "cwe_id": "CWE-502",
        "owasp": "A08:2021",
        "severity": "critical",
        "languages": ["csharp"],
        "frameworks": ["dotnet", "aspnet", "newtonsoft-json"],
        "category": "deserialization",
        "sinks": [
            r"""\bnew\s+(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|SoapFormatter)\s*\(""",
            r"""\bTypeNameHandling\.(?:All|Auto|Objects|Arrays)\b""",
        ],
        "sources": ["http_body", "cookie", "message_queue"],
        "bypass_techniques": [
            "Polymorphic type-name gadgets instantiated prior to casting to an expected DTO",
            "Custom serialization callbacks triggered during Deserialize()",
        ],
        "effective_defenses": [
            "Migrate to System.Text.Json.JsonSerializer with concrete target types",
            "Set TypeNameHandling.None or enforce a strict allowlisting ISerializationBinder",
        ],
        "remediation": "Remove BinaryFormatter/LosFormatter/NetDataContractSerializer and keep Newtonsoft TypeNameHandling set to None.",
        "fix_example": "var dto = System.Text.Json.JsonSerializer.Deserialize<OrderDto>(json);\n",
        "references": [
            "https://learn.microsoft.com/en-us/dotnet/standard/serialization/binaryformatter-security-guide"
        ],
    },
    {
        "id": "v26-csharp-sqli-xxe",
        "title": "C# / .NET SQL injection and XML external entity (XXE) parsing",
        "title_zh": "C# / .NET SqlCommand/FromSqlRaw SQL 注入与 XXE",
        "cwe_id": "CWE-89",
        "owasp": "A03:2021",
        "severity": "critical",
        "languages": ["csharp"],
        "frameworks": ["dotnet", "aspnet", "ef-core", "ado-net"],
        "category": "sqli",
        "sinks": [
            r"""\bnew\s+SqlCommand\s*\(\s*\$""",
            r"""\.(?:FromSqlRaw|ExecuteSqlRaw)\s*\(\s*\$""",
            r"""\bDtdProcessing\.Parse\b""",
        ],
        "sources": ["http_query", "route_param", "xml_payload"],
        "bypass_techniques": [
            "String interpolation directly inside FromSqlRaw bypassing EF parameterization",
            "DTD/entity expansion via XmlTextReader without DtdProcessing.Prohibit",
        ],
        "effective_defenses": [
            "Use FromSqlInterpolated/FromSql or SqlParameter bindings",
            "Configure XmlReaderSettings with DtdProcessing.Prohibit and XmlResolver = null",
        ],
        "remediation": "Parameterize all SQL commands and prohibit DTD processing with XmlResolver = null when parsing XML.",
        "fix_example": 'db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Id = {id}");\n',
        "references": ["https://cwe.mitre.org/data/definitions/89.html"],
    },
    {
        "id": "v26-csharp-cmdi-xss",
        "title": "C# / .NET Process.Start shell injection and Razor Html.Raw XSS",
        "title_zh": "C# / .NET Process.Start 命令注入与 Html.Raw XSS",
        "cwe_id": "CWE-78",
        "owasp": "A03:2021",
        "severity": "critical",
        "languages": ["csharp"],
        "frameworks": ["dotnet", "aspnet", "razor"],
        "category": "command_injection",
        "sinks": [
            r"""\bProcess\.Start\s*\(\s*["'](?:cmd|powershell|pwsh|bash|sh)""",
            r"""\bHtml\.Raw\s*\(\s*(?!["']|HtmlEncoder|WebUtility)""",
        ],
        "sources": ["controller_param", "model_property", "form_input"],
        "bypass_techniques": [
            "Command separator injection through cmd.exe /c or powershell arguments",
            "XSS bypassing Razor default encoding via @Html.Raw()",
        ],
        "effective_defenses": [
            "Set UseShellExecute = false and populate ProcessStartInfo.ArgumentList",
            "Use standard Razor @Model encoding or strict HTML sanitization",
        ],
        "remediation": "Invoke executables directly without a shell via ArgumentList and avoid Html.Raw on untrusted data.",
        "fix_example": "psi.UseShellExecute = false; psi.ArgumentList.Add(arg);\n",
        "references": ["https://cwe.mitre.org/data/definitions/78.html"],
    },
    {
        "id": "v26-csharp-tls-authz",
        "title": "C# / .NET TLS certificate validation bypass and sensitive AllowAnonymous",
        "title_zh": "C# / .NET TLS 证书校验绕过与敏感接口 AllowAnonymous",
        "cwe_id": "CWE-295",
        "owasp": "A07:2021",
        "severity": "high",
        "languages": ["csharp"],
        "frameworks": ["dotnet", "aspnet"],
        "category": "auth",
        "sinks": [
            r"""\bServerCertificateCustomValidationCallback\s*=.*=>\s*true\b""",
            r"""\bDangerousAcceptAnyServerCertificateValidator\b""",
            r"""\[AllowAnonymous\].*(?:Admin|Delete|Remove|Grant|Promote)""",
        ],
        "sources": ["httpclient_handler", "mvc_controller_attribute"],
        "bypass_techniques": [
            "Intercepting upstream TLS traffic when certificate callbacks unconditionally return true",
            "Accessing admin/delete endpoints accidentally marked [AllowAnonymous]",
        ],
        "effective_defenses": [
            "Validate certificates using OS trust store or explicit certificate pinning",
            "Apply fallback authorization policies and audit every [AllowAnonymous] usage",
        ],
        "remediation": "Enforce strict TLS certificate verification and replace [AllowAnonymous] on privileged actions with [Authorize].",
        "fix_example": '[Authorize(Roles = "Admin")]\n',
        "references": ["https://cwe.mitre.org/data/definitions/295.html"],
    },
)


def default_vuln_db_dir() -> Path:
    """Return user-imported offline vulnerability bundle directory without hardcoded usernames."""
    configured = os.environ.get("SHADOWLENS_VULN_DB_DIR", "").strip()
    if configured:
        return Path(configured)
    return Path.home() / ".cache" / "shadowlens" / "vuln-db"


def _canonical_ecosystem(raw: str) -> str:
    cleaned = raw.strip()
    return _ECOSYSTEM_CANONICAL.get(cleaned.lower(), cleaned)


def _normalize_severity(raw: Any) -> SeverityLevel:
    if isinstance(raw, str):
        mapped = _SEVERITY_MAP.get(raw.strip().lower())
        if mapped is not None:
            return mapped
    return "medium"


def _extract_cvss(raw: dict[str, Any]) -> float | None:
    candidate = raw.get("cvss")
    if isinstance(candidate, (int, float)) and not isinstance(candidate, bool):
        val = float(candidate)
        if 0.0 <= val <= 10.0:
            return round(val, 1)
    return None


def _extract_cwe_ids(raw: dict[str, Any]) -> list[str]:
    found: list[str] = []
    sources: list[Any] = [raw.get("cwe_ids")]
    db_specific = raw.get("database_specific")
    if isinstance(db_specific, dict):
        sources.append(db_specific.get("cwe_ids"))
    for src in sources:
        if isinstance(src, list):
            for item in src:
                text = str(item).strip()
                if text and text not in found:
                    found.append(text)
        elif isinstance(src, str) and src.strip():
            text = src.strip()
            if text not in found:
                found.append(text)
    return found


def _safe_bundle_filename(filename: str) -> str:
    if not isinstance(filename, str) or "\x00" in filename:
        raise ValueError("Invalid bundle filename")
    name = Path(filename.replace("\\", "/")).name.strip()
    if not name or name in {".", ".."}:
        raise ValueError("Invalid bundle filename")
    return name[:128]


def _validate_zip_member_name(name: str) -> None:
    if not name or "\x00" in name or "\\" in name:
        raise ValueError("Bundle archive contains an invalid entry path")
    if name.startswith("/") or (len(name) >= 2 and name[1] == ":"):
        raise ValueError("Bundle archive contains an absolute entry path")
    parts = [part for part in name.split("/") if part]
    if any(part == ".." for part in parts):
        raise ValueError("Bundle archive contains a path traversal entry")


def _parse_osv_ranges(raw_ranges: Any) -> tuple[list[AffectedRange], str]:
    ranges: list[AffectedRange] = []
    fixed_version = ""
    if not isinstance(raw_ranges, list):
        return ranges, fixed_version
    for item in raw_ranges:
        if not isinstance(item, dict):
            continue
        if "events" in item and isinstance(item["events"], list):
            introduced = "0"
            has_open_intro = False
            for event in item["events"]:
                if not isinstance(event, dict):
                    continue
                if "introduced" in event and event["introduced"] is not None:
                    introduced = str(event["introduced"]).strip() or "0"
                    has_open_intro = True
                elif "fixed" in event and event["fixed"] is not None:
                    fixed = str(event["fixed"]).strip()
                    if fixed:
                        ranges.append(AffectedRange(introduced=introduced, fixed=fixed))
                        if not fixed_version:
                            fixed_version = fixed
                    has_open_intro = False
                elif "last_affected" in event and event["last_affected"] is not None:
                    last_aff = str(event["last_affected"]).strip()
                    if last_aff:
                        ranges.append(AffectedRange(introduced=introduced, last_affected=last_aff))
                    has_open_intro = False
            if has_open_intro:
                ranges.append(AffectedRange(introduced=introduced))
        elif "introduced" in item or "fixed" in item or "last_affected" in item:
            introduced = str(item.get("introduced") or "0").strip() or "0"
            fixed_opt = str(item["fixed"]).strip() if item.get("fixed") else None
            last_aff_opt = str(item["last_affected"]).strip() if item.get("last_affected") else None
            ranges.append(
                AffectedRange(introduced=introduced, fixed=fixed_opt, last_affected=last_aff_opt)
            )
            if fixed_opt and not fixed_version:
                fixed_version = fixed_opt
    return ranges, fixed_version


def normalize_advisory_entry(
    raw: Any,
    *,
    source: RecordSource,
) -> tuple[list[dict[str, Any]], int]:
    """Normalize either a ShadowLens seed record or a native OSV JSON advisory."""
    if not isinstance(raw, dict):
        return [], 1
    vuln_id = str(raw.get("id") or "").strip()
    if not vuln_id:
        return [], 1

    aliases = [str(a).strip() for a in (raw.get("aliases") or []) if str(a).strip()]
    raw_db_specific = raw.get("database_specific")
    db_specific: dict[str, Any] = raw_db_specific if isinstance(raw_db_specific, dict) else {}
    severity = _normalize_severity(
        raw.get("severity") if isinstance(raw.get("severity"), str) else db_specific.get("severity")
    )
    cvss = _extract_cvss(raw)
    cwe_ids = _extract_cwe_ids(raw)
    summary = str(raw.get("summary") or raw.get("details") or "").strip()[:1000]
    remediation = str(raw.get("remediation") or "").strip()[:1000]

    # Simplified ShadowLens record format
    if raw.get("ecosystem") and raw.get("package"):
        ecosystem = _canonical_ecosystem(str(raw["ecosystem"]))
        package = str(raw["package"]).strip()
        ranges, inferred_fixed = _parse_osv_ranges(raw.get("affected_ranges"))
        fixed_version = str(raw.get("fixed_version") or inferred_fixed or "").strip()
        if not ranges and fixed_version:
            ranges = [AffectedRange(introduced="0", fixed=fixed_version)]
        try:
            record = CveAdvisoryRecord(
                id=vuln_id,
                aliases=aliases,
                ecosystem=ecosystem,
                package=package,
                affected_ranges=ranges,
                fixed_version=fixed_version,
                severity=severity,
                cvss=cvss,
                cwe_ids=cwe_ids,
                summary=summary,
                remediation=remediation
                or (f"Upgrade {package} to {fixed_version} or later." if fixed_version else ""),
                source=source,
            )
        except ValidationError:
            return [], 1
        return [record.model_dump()], 0

    # Native OSV JSON format with affected[]
    affected = raw.get("affected")
    if not isinstance(affected, list) or not affected:
        return [], 1

    results: list[dict[str, Any]] = []
    skipped = 0
    for aff in affected:
        if not isinstance(aff, dict):
            skipped += 1
            continue
        pkg = aff.get("package")
        if not isinstance(pkg, dict):
            skipped += 1
            continue
        eco_raw = str(pkg.get("ecosystem") or "").strip()
        pkg_name = str(pkg.get("name") or "").strip()
        if not eco_raw or not pkg_name:
            skipped += 1
            continue
        eco = _canonical_ecosystem(eco_raw)
        ranges, inferred_fixed = _parse_osv_ranges(aff.get("ranges"))
        eco_specific = aff.get("ecosystem_specific")
        aff_severity = severity
        if isinstance(eco_specific, dict) and eco_specific.get("severity"):
            aff_severity = _normalize_severity(eco_specific["severity"])
        fixed_version = inferred_fixed
        if not ranges and isinstance(aff.get("versions"), list) and aff["versions"]:
            # Represent explicit version list entries safely as closed single-point ranges
            for ver in aff["versions"][:50]:
                ver_s = str(ver).strip()
                if ver_s:
                    ranges.append(AffectedRange(introduced=ver_s, last_affected=ver_s))
        try:
            record = CveAdvisoryRecord(
                id=vuln_id,
                aliases=aliases,
                ecosystem=eco,
                package=pkg_name,
                affected_ranges=ranges,
                fixed_version=fixed_version,
                severity=aff_severity,
                cvss=cvss,
                cwe_ids=cwe_ids,
                summary=summary,
                remediation=remediation
                or (f"Upgrade {pkg_name} to {fixed_version} or later." if fixed_version else ""),
                source=source,
            )
        except ValidationError:
            skipped += 1
            continue
        results.append(record.model_dump())

    return results, skipped


def _extract_raw_advisories_from_json(doc: Any) -> list[Any]:
    if isinstance(doc, list):
        return doc
    if isinstance(doc, dict):
        for key in ("advisories", "vulns", "items"):
            candidate = doc.get(key)
            if isinstance(candidate, list):
                return candidate
        if doc.get("id"):
            return [doc]
    raise ValueError("Unsupported JSON advisory structure")


def _parse_bundle_payload(payload: bytes, filename: str) -> tuple[list[dict[str, Any]], int]:
    if not payload:
        raise ValueError("Bundle payload is empty")
    if len(payload) > MAX_BUNDLE_BYTES:
        raise ValueError("Bundle payload exceeds maximum allowed size (64MB)")

    suffix = Path(filename).suffix.lower()
    raw_items: list[Any] = []

    if suffix == ".zip":
        try:
            zf = zipfile.ZipFile(io.BytesIO(payload))
        except zipfile.BadZipFile as exc:
            raise ValueError("Bundle archive is not a valid ZIP file") from exc

        with zf:
            infos = zf.infolist()
            if len(infos) > MAX_ZIP_ENTRIES:
                raise ValueError("Bundle archive exceeds maximum entry count")
            total_uncompressed = 0
            json_files_seen = 0
            for info in infos:
                _validate_zip_member_name(info.filename)
                mode = info.external_attr >> 16
                if stat.S_ISLNK(mode):
                    raise ValueError("Bundle archive must not contain symbolic links")
                if info.is_dir():
                    continue
                if info.filename.startswith("__MACOSX/"):
                    continue
                if info.file_size > MAX_ZIP_ENTRY_BYTES:
                    raise ValueError("Bundle archive entry exceeds maximum file size")
                if (
                    info.file_size >= _MIN_RATIO_CHECK_BYTES
                    and info.compress_size > 0
                    and (info.file_size / info.compress_size) > MAX_ZIP_RATIO
                ):
                    raise ValueError("Bundle archive compression ratio exceeds safety limit")
                if not info.filename.lower().endswith(".json"):
                    continue
                json_files_seen += 1
                with zf.open(info, "r") as member:
                    data = member.read(MAX_ZIP_ENTRY_BYTES + 1)
                if len(data) > MAX_ZIP_ENTRY_BYTES:
                    raise ValueError("Bundle archive entry exceeds maximum decompressed size")
                total_uncompressed += len(data)
                if total_uncompressed > MAX_ZIP_TOTAL_BYTES:
                    raise ValueError("Bundle archive total decompressed size exceeds safety limit")
                try:
                    parsed = json.loads(data.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise ValueError("Bundle archive contains malformed JSON") from exc
                raw_items.extend(_extract_raw_advisories_from_json(parsed))
            if json_files_seen == 0:
                raise ValueError("Bundle archive contains no JSON advisory files")
    elif suffix == ".json":
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Bundle file is not valid UTF-8 JSON") from exc
        raw_items = _extract_raw_advisories_from_json(parsed)
    else:
        raise ValueError("Unsupported bundle format; expected .json or .zip")

    deduped: dict[tuple[str, str, str], dict[str, Any]] = {}
    skipped = 0
    for item in raw_items:
        normalized_list, item_skipped = normalize_advisory_entry(item, source="imported")
        skipped += item_skipped
        for record in normalized_list:
            key = (record["id"].upper(), record["ecosystem"].lower(), record["package"].lower())
            deduped[key] = record

    if not deduped:
        raise ValueError("No valid OSV/CVE advisories found in bundle")
    return list(deduped.values()), skipped


def _load_pattern_list(raw_items: list[Any], *, source: RecordSource) -> list[dict[str, Any]]:
    loaded: list[dict[str, Any]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        candidate = {**item, "source": source}
        try:
            record = CodePatternRecord.model_validate(candidate)
        except ValidationError as exc:
            logger.warning("Skipping invalid %s vuln_db pattern: %s", source, exc.error_count())
            continue
        valid_sinks: list[str] = []
        for sink in record.sinks:
            try:
                re.compile(sink)
                valid_sinks.append(sink)
            except re.error:
                logger.warning("Skipping invalid regex in pattern %s", record.id)
        if not valid_sinks and record.sinks:
            continue
        dumped = record.model_dump()
        dumped["sinks"] = valid_sinks
        loaded.append(dumped)
    return loaded


class OfflineVulnDbStore:
    """Thread-safe reader/manager over built-in, imported, and pack-provided vuln KB data."""

    def __init__(
        self,
        data_dir: Path | str | None = None,
        builtin_dir: Path | str | None = None,
        pack: ExternalPack | None = None,
    ):
        self.data_dir = Path(data_dir) if data_dir is not None else default_vuln_db_dir()
        self.builtin_dir = Path(builtin_dir) if builtin_dir is not None else DEFAULT_BUILTIN_DIR
        self._explicit_pack = pack
        self._patterns: list[dict[str, Any]] = []
        self._cves: list[dict[str, Any]] = []
        self._bundles: list[dict[str, Any]] = []
        self._reload()

    @property
    def _bundles_dir(self) -> Path:
        return self.data_dir / "bundles"

    def _reload(self) -> None:
        patterns_by_id: dict[str, dict[str, Any]] = {}
        cves_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}

        # 1. Built-in code patterns YAML
        patterns_path = self.builtin_dir / "code_patterns.yaml"
        if patterns_path.is_file():
            try:
                doc = yaml.safe_load(patterns_path.read_text(encoding="utf-8"))
                raw_patterns = doc.get("patterns", []) if isinstance(doc, dict) else []
                if isinstance(raw_patterns, list):
                    for rec in _load_pattern_list(raw_patterns, source="builtin"):
                        patterns_by_id[rec["id"]] = rec
            except (OSError, yaml.YAMLError) as exc:
                logger.warning("Failed to load built-in code patterns: %s", type(exc).__name__)

        # 1b. Built-in v26 offline knowledge cards (IaC, GraphQL, MCP/LLM, C#/.NET)
        # Kept in store.all_patterns() / match_knowledge_cards() for retrieval only;
        # executable detection lives in semantic_rules.py and iac_secrets.py.
        if self.builtin_dir.resolve(strict=False) == DEFAULT_BUILTIN_DIR.resolve(strict=False):
            for rec in _load_pattern_list(list(_V26_KNOWLEDGE_CARDS), source="builtin"):
                rec["knowledge_only"] = True
                patterns_by_id[rec["id"]] = rec

        # 2. Built-in CVE seed JSON (accepts list or {"advisories": [...]})
        cve_seed_path = self.builtin_dir / "cve_seed.json"
        if cve_seed_path.is_file():
            try:
                doc = json.loads(cve_seed_path.read_text(encoding="utf-8"))
                raw_cves = _extract_raw_advisories_from_json(doc)
                for item in raw_cves:
                    normalized_list, _ = normalize_advisory_entry(item, source="builtin")
                    for rec in normalized_list:
                        key = (
                            rec["id"].upper(),
                            rec["ecosystem"].lower(),
                            rec["package"].lower(),
                        )
                        cves_by_key[key] = rec
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                logger.warning("Failed to load built-in CVE seed: %s", type(exc).__name__)

        # 3. User-imported OSV bundles
        bundles: list[dict[str, Any]] = []
        bundles_dir = self._bundles_dir
        with _BUNDLE_LOCK:
            if bundles_dir.is_dir() and not bundles_dir.is_symlink():
                try:
                    resolved_bundles = bundles_dir.resolve(strict=True)
                    entries = sorted(bundles_dir.iterdir(), key=lambda p: p.name)
                except OSError as exc:
                    logger.warning(
                        "Failed to inspect imported vuln_db bundles: %s", type(exc).__name__
                    )
                    entries = []
                for entry in entries:
                    try:
                        if not entry.is_dir() or entry.is_symlink():
                            continue
                        if not _BUNDLE_ID_RE.fullmatch(entry.name):
                            continue
                        resolved_entry = entry.resolve(strict=True)
                        if not resolved_entry.is_relative_to(resolved_bundles):
                            continue
                        manifest_path = resolved_entry / "manifest.json"
                        advisories_path = resolved_entry / "advisories.json"
                        if not manifest_path.is_file() or not advisories_path.is_file():
                            continue
                        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                        advisories = json.loads(advisories_path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        continue
                    if not isinstance(manifest, dict) or not isinstance(advisories, list):
                        continue
                    bundles.append(
                        {
                            "id": str(manifest.get("id") or entry.name),
                            "filename": str(manifest.get("filename") or "bundle.json"),
                            "sha256": str(manifest.get("sha256") or ""),
                            "entry_count": int(manifest.get("entry_count") or len(advisories)),
                            "imported_at": str(manifest.get("imported_at") or ""),
                        }
                    )
                    for item in advisories:
                        normalized_list, _ = normalize_advisory_entry(item, source="imported")
                        for rec in normalized_list:
                            key = (
                                rec["id"].upper(),
                                rec["ecosystem"].lower(),
                                rec["package"].lower(),
                            )
                            cves_by_key[key] = rec

        # 4. Optional private pack overlay (never exposes pack filesystem path)
        active_pack = (
            self._explicit_pack if self._explicit_pack is not None else load_external_pack()
        )
        if active_pack.loaded:
            for rec in _load_pattern_list(active_pack.external_vuln_patterns(), source="pack"):
                patterns_by_id[rec["id"]] = rec
            for item in active_pack.external_vuln_cves():
                normalized_list, _ = normalize_advisory_entry(item, source="pack")
                for rec in normalized_list:
                    key = (
                        rec["id"].upper(),
                        rec["ecosystem"].lower(),
                        rec["package"].lower(),
                    )
                    cves_by_key[key] = rec

        self._patterns = sorted(
            patterns_by_id.values(),
            key=lambda p: (-_SEVERITY_RANK.get(p["severity"], 0), p["id"]),
        )
        self._cves = sorted(
            cves_by_key.values(),
            key=lambda c: (
                -_SEVERITY_RANK.get(c["severity"], 0),
                -(c["cvss"] if c.get("cvss") is not None else -1.0),
                c["id"],
            ),
        )
        self._bundles = sorted(bundles, key=lambda b: b.get("imported_at", ""), reverse=True)

    def all_patterns(self) -> list[dict[str, Any]]:
        return list(self._patterns)

    def all_cves(self) -> list[dict[str, Any]]:
        return list(self._cves)

    def import_osv_bundle(self, payload: bytes, filename: str) -> dict[str, Any]:
        """Validate, stage atomically, and persist an OSV/CVE JSON or ZIP bundle."""
        safe_name = _safe_bundle_filename(filename)
        advisories, skipped_count = _parse_bundle_payload(payload, safe_name)
        digest = hashlib.sha256(payload).hexdigest()
        bundle_id = f"b-{digest[:16]}"
        imported_at = datetime.now(UTC).isoformat().replace("+00:00", "Z")
        manifest = {
            "id": bundle_id,
            "filename": safe_name,
            "sha256": digest,
            "entry_count": len(advisories),
            "imported_at": imported_at,
        }

        with _BUNDLE_LOCK:
            bundles_dir = self._bundles_dir
            bundles_dir.mkdir(parents=True, exist_ok=True)
            staging_dir = Path(tempfile.mkdtemp(prefix=".tmp-", dir=bundles_dir))
            backup_dir: Path | None = None
            target_dir = bundles_dir / bundle_id
            try:
                (staging_dir / "advisories.json").write_text(
                    json.dumps(advisories, ensure_ascii=False), encoding="utf-8"
                )
                (staging_dir / "manifest.json").write_text(
                    json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8"
                )
                if target_dir.exists():
                    backup_dir = (
                        bundles_dir / f".bak-{bundle_id}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
                    )
                    os.replace(target_dir, backup_dir)
                os.replace(staging_dir, target_dir)
                if backup_dir is not None:
                    shutil.rmtree(backup_dir, ignore_errors=True)
            except Exception:
                if backup_dir is not None and backup_dir.exists() and not target_dir.exists():
                    os.replace(backup_dir, target_dir)
                if staging_dir.exists():
                    shutil.rmtree(staging_dir, ignore_errors=True)
                raise

            self._reload()
        return {
            "bundle": manifest,
            "imported_count": len(advisories),
            "skipped_count": skipped_count,
        }

    def delete_bundle(self, bundle_id: str) -> bool:
        """Delete a user-imported bundle by validated ID (path-traversal safe)."""
        if not isinstance(bundle_id, str) or not _BUNDLE_ID_RE.fullmatch(bundle_id):
            return False
        with _BUNDLE_LOCK:
            bundles_dir = self._bundles_dir
            if not bundles_dir.is_dir() or bundles_dir.is_symlink():
                return False
            target = bundles_dir / bundle_id
            if not target.exists() or target.is_symlink():
                return False
            try:
                resolved_root = bundles_dir.resolve(strict=True)
                resolved_target = target.resolve(strict=True)
            except OSError:
                return False
            if not resolved_target.is_relative_to(resolved_root) or not resolved_target.is_dir():
                return False
            shutil.rmtree(resolved_target)
            self._reload()
            return True

    def stats(self) -> dict[str, Any]:
        """Return sanitized aggregate DB stats with zero host filesystem paths."""
        languages = sorted(
            {lang for pattern in self._patterns for lang in pattern.get("languages", []) if lang}
        )
        categories = sorted(
            {pattern.get("category", "") for pattern in self._patterns if pattern.get("category")}
        )
        ecosystems = sorted(
            {cve.get("ecosystem", "") for cve in self._cves if cve.get("ecosystem")}
        )
        builtin_patterns = sum(1 for p in self._patterns if p.get("source") == "builtin")
        pack_patterns = sum(1 for p in self._patterns if p.get("source") == "pack")
        builtin_cves = sum(1 for c in self._cves if c.get("source") == "builtin")
        imported_cves = sum(1 for c in self._cves if c.get("source") == "imported")
        return {
            "total_patterns": len(self._patterns),
            "builtin_patterns": builtin_patterns,
            "pack_patterns": pack_patterns,
            "total_cves": len(self._cves),
            "builtin_cves": builtin_cves,
            "imported_cves": imported_cves,
            "languages": languages,
            "ecosystems": ecosystems,
            "categories": categories,
            "bundles": list(self._bundles),
        }

    def search_patterns(
        self,
        q: str = "",
        language: str = "",
        cwe: str = "",
        severity: str = "",
        category: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        ql = q.strip().lower()
        lang_l = language.strip().lower()
        cwe_l = cwe.strip().lower()
        sev_l = severity.strip().lower()
        cat_l = category.strip().lower()

        matched: list[dict[str, Any]] = []
        for pattern in self._patterns:
            if lang_l and lang_l not in {item.lower() for item in pattern.get("languages", [])}:
                continue
            if cwe_l and cwe_l not in pattern.get("cwe_id", "").lower():
                continue
            if sev_l and pattern.get("severity", "").lower() != sev_l:
                continue
            if cat_l and pattern.get("category", "").lower() != cat_l:
                continue
            if ql:
                haystack = " ".join(
                    [
                        pattern.get("id", ""),
                        pattern.get("title", ""),
                        pattern.get("title_zh", ""),
                        pattern.get("cwe_id", ""),
                        pattern.get("category", ""),
                        pattern.get("remediation", ""),
                        " ".join(pattern.get("frameworks", [])),
                        " ".join(pattern.get("languages", [])),
                    ]
                ).lower()
                if ql not in haystack:
                    continue
            matched.append(pattern)

        bounded_limit = max(1, min(limit, 500))
        bounded_offset = max(0, offset)
        return {
            "total": len(matched),
            "items": matched[bounded_offset : bounded_offset + bounded_limit],
        }

    def search_cves(
        self,
        q: str = "",
        ecosystem: str = "",
        package: str = "",
        severity: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        ql = q.strip().lower()
        eco_l = _canonical_ecosystem(ecosystem).lower() if ecosystem.strip() else ""
        pkg_l = package.strip().lower()
        sev_l = severity.strip().lower()

        matched: list[dict[str, Any]] = []
        for cve in self._cves:
            if eco_l and cve.get("ecosystem", "").lower() != eco_l:
                continue
            if pkg_l and pkg_l not in cve.get("package", "").lower():
                continue
            if sev_l and cve.get("severity", "").lower() != sev_l:
                continue
            if ql:
                haystack = " ".join(
                    [
                        cve.get("id", ""),
                        " ".join(cve.get("aliases", [])),
                        cve.get("package", ""),
                        cve.get("summary", ""),
                        cve.get("remediation", ""),
                        " ".join(cve.get("cwe_ids", [])),
                    ]
                ).lower()
                if ql not in haystack:
                    continue
            matched.append(cve)

        bounded_limit = max(1, min(limit, 500))
        bounded_offset = max(0, offset)
        return {
            "total": len(matched),
            "items": matched[bounded_offset : bounded_offset + bounded_limit],
        }

    def match_knowledge_cards(
        self,
        languages: tuple[str, ...] | list[str] = (),
        frameworks: tuple[str, ...] | list[str] = (),
        cwes: tuple[str, ...] | list[str] = (),
        limit: int = 12,
    ) -> list[dict[str, Any]]:
        """Return compact vulnerability KB cards prioritized for prompts and recon modeling."""
        lang_set = {item.strip().lower() for item in languages if item and item.strip()}
        fw_set = {item.strip().lower() for item in frameworks if item and item.strip()}
        cwe_set = {item.strip().upper() for item in cwes if item and item.strip()}
        if not (lang_set or fw_set or cwe_set):
            return []

        scored: list[tuple[tuple[int, int, str], dict[str, Any]]] = []
        for pattern in self._patterns:
            p_langs = {item.lower() for item in pattern.get("languages", [])}
            p_fws = {item.lower() for item in pattern.get("frameworks", [])}
            p_cwe = pattern.get("cwe_id", "").upper()

            score = 0
            if cwe_set and p_cwe in cwe_set:
                score += 6
            if fw_set and (p_fws & fw_set):
                score += 3 * len(p_fws & fw_set)
            if lang_set and (p_langs & lang_set):
                score += 2
            if (lang_set or fw_set or cwe_set) and score == 0:
                continue

            card = {
                "id": pattern["id"],
                "title": pattern["title"],
                "title_zh": pattern.get("title_zh", ""),
                "cwe_id": pattern["cwe_id"],
                "severity": pattern["severity"],
                "category": pattern.get("category", ""),
                "languages": list(pattern.get("languages", [])),
                "frameworks": list(pattern.get("frameworks", [])),
                "sinks": list(pattern.get("sinks", []))[:4],
                "bypass_techniques": list(pattern.get("bypass_techniques", []))[:3],
                "effective_defenses": list(pattern.get("effective_defenses", []))[:3],
                "remediation": pattern.get("remediation", ""),
            }
            scored.append(
                ((score, _SEVERITY_RANK.get(pattern["severity"], 0), pattern["id"]), card)
            )

        scored.sort(key=lambda item: (-item[0][0], -item[0][1], item[0][2]))
        return [card for _, card in scored[: max(1, limit)]]
