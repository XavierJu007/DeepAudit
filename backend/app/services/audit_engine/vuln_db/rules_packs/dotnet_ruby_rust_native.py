"""C#/.NET, Ruby/Rails, and Rust native high-signal security rules (Wave 13)."""

from __future__ import annotations

import re
from bisect import bisect_right
from typing import Any, NamedTuple

from . import (
    _FUNC_DECL_RE,
    _blank_comments,
    _emit,
    _extract_balanced_parens,
    _is_static_literal_expr,
    _is_test_path,
    _split_top_level_args,
)

_MAX_CALL_SCAN = 512

# fmt: off
_NATIVE_LANG_ALIASES: dict[str, str] = {
    "cs": "csharp", "c#": "csharp", "dotnet": "csharp", "csharp": "csharp", "razor": "csharp", "cshtml": "csharp",
    "rb": "ruby", "rails": "ruby", "ruby": "ruby", "erb": "ruby", "rs": "rust", "rust": "rust",
}
_EXT_LANGS: tuple[tuple[str, str], ...] = ((".cs", "csharp"), (".cshtml", "csharp"), (".rb", "ruby"), (".erb", "ruby"), (".rs", "rust"))
# fmt: on


class _RuleSpec(NamedTuple):
    title: str
    title_zh: str
    description: str
    cwe_id: str
    severity: str
    category: str
    confidence: str
    remediation: str


class _ScanCtx(NamedTuple):
    file_path: str
    clean: str
    clean_lines: list[str]
    orig_lines: list[str]
    line_starts: list[int]
    decl_lines: list[int]
    language: str
    out: list[dict[str, Any]]
    seen: set[tuple[str, int, str]]

    def line_at(self, offset: int) -> int:
        return bisect_right(self.line_starts, max(0, offset))

    def seen_cwe(self, line: int, cwe_id: str) -> bool:
        return (self.file_path, line, cwe_id) in self.seen

    def match_line(self, m: re.Match[str]) -> tuple[int, str, int, int]:
        ln = self.line_at(m.start())
        base = self.line_starts[ln - 1]
        return ln, self.clean_lines[ln - 1], m.start() - base, m.end() - base

    def window(self, line: int, before: int = 12, after: int = 2) -> str:
        if not self.clean_lines:
            return ""
        idx = max(0, min(line - 1, len(self.clean_lines) - 1))
        ws, we = max(0, idx - before), min(len(self.clean_lines), idx + after)
        pos = bisect_right(self.decl_lines, idx)
        if pos > 0 and self.decl_lines[pos - 1] > idx - 80:
            ws = self.decl_lines[pos - 1]
        if after > 0 and pos < len(self.decl_lines) and self.decl_lines[pos] < ws + 120:
            we = self.decl_lines[pos]
        return "\n".join(self.clean_lines[ws : (line if after == 0 else we)])

    def pre(self, line: int, before: int = 12) -> str:
        return self.window(line, before, 0)

    def emit(self, rule_id: str, line: int) -> None:
        s = _RULES[rule_id]
        # fmt: off
        _emit(
            self.out, self.seen, rule_id=rule_id, title=s.title, title_zh=s.title_zh,
            description=s.description, cwe_id=s.cwe_id, severity=s.severity, category=s.category,
            language=self.language, confidence=s.confidence, file_path=self.file_path,
            line=line, orig_lines=self.orig_lines, remediation=s.remediation,
        )
        # fmt: on


# fmt: off
_RULES: dict[str, _RuleSpec] = {
    "v34-dotnet-unsafe-deserializer": _RuleSpec("C# unsafe legacy binary/SOAP deserializer", "C# 使用 BinaryFormatter/LosFormatter 等不安全反序列化器", "BinaryFormatter/LosFormatter/NetDataContractSerializer/SoapFormatter allow RCE on untrusted input.", "CWE-502", "critical", "deserialization", "high", "Use System.Text.Json.JsonSerializer with explicit DTO types."),
    "v34-dotnet-newtonsoft-typename-handling": _RuleSpec("Newtonsoft.Json unsafe TypeNameHandling configuration", "Newtonsoft.Json 启用不安全的 TypeNameHandling 配置", "TypeNameHandling.All/Auto/Objects/Arrays permits arbitrary .NET gadget instantiation.", "CWE-502", "critical", "deserialization", "high", "Set TypeNameHandling = TypeNameHandling.None or use an allowlisting ISerializationBinder."),
    "v34-dotnet-ef-raw-sqli": _RuleSpec("EF Core FromSqlRaw/ExecuteSqlRaw dynamic SQL interpolation", "EF Core FromSqlRaw/ExecuteSqlRaw 动态拼接存在 SQL 注入风险", "FromSqlRaw/ExecuteSqlRaw receives interpolated or concatenated SQL instead of bound parameters.", "CWE-89", "critical", "sql_injection", "high", "Use FromSqlInterpolated/ExecuteSqlInterpolated or constant SQL with {0} parameters."),
    "v34-dotnet-process-shell-exec": _RuleSpec("C# Process.Start invokes shell interpreter with dynamic arguments", "C# Process.Start 调用 cmd/sh 并拼接动态参数存在命令注入", "Spawning cmd/sh/powershell with -c or /c and dynamic arguments enables OS command injection.", "CWE-78", "critical", "command_injection", "high", "Invoke binaries directly with UseShellExecute = false and ProcessStartInfo.ArgumentList."),
    "v34-dotnet-xxe-xml-parser": _RuleSpec("C# XmlDocument/XmlTextReader vulnerable to XXE", "C# XmlDocument/XmlTextReader 未禁用外部实体解析 (XXE)", "XML parser enables DTD/external entity resolution without DtdProcessing.Prohibit and XmlResolver = null.", "CWE-611", "high", "xxe", "high", "Set DtdProcessing = DtdProcessing.Prohibit and XmlResolver = null."),
    "v34-dotnet-allow-anonymous-sensitive": _RuleSpec("ASP.NET [AllowAnonymous] exposed on sensitive admin endpoint", "ASP.NET 敏感管理端点误标 [AllowAnonymous]", "A sensitive administrative or privileged controller action bypasses authentication via [AllowAnonymous].", "CWE-306", "high", "auth", "high", "Remove [AllowAnonymous] and enforce [Authorize(Roles = ...)] or a strict policy."),
    "v34-dotnet-missing-antiforgery-token": _RuleSpec("ASP.NET MVC state-changing action missing [ValidateAntiForgeryToken]", "ASP.NET MVC 状态变更接口缺少 [ValidateAntiForgeryToken] 防护", "State-changing MVC action ([HttpPost]/[HttpPut]/[HttpDelete]/[HttpPatch]) lacks antiforgery validation.", "CWE-352", "medium", "csrf", "medium", "Add [ValidateAntiForgeryToken] on the action or [AutoValidateAntiforgeryToken] on the controller."),
    "v34-dotnet-razor-html-raw-xss": _RuleSpec("Razor @Html.Raw renders unencoded dynamic content (XSS)", "Razor @Html.Raw 渲染未编码动态内容存在 XSS 风险", "Html.Raw disables Razor automatic HTML encoding on dynamic content.", "CWE-79", "high", "xss", "high", "Use default Razor encoding (@Model.Field) or sanitize/encode via HtmlEncoder."),
    "v34-dotnet-ldap-injection": _RuleSpec("C# DirectorySearcher builds LDAP filter with dynamic input", "C# DirectorySearcher 动态拼接 LDAP 过滤器存在注入风险", "DirectorySearcher.Filter interpolates or concatenates unescaped input into an LDAP search filter.", "CWE-90", "high", "ldap_injection", "high", "Encode values with Encoder.LdapFilterEncode or RFC 4515 escaping."),
    "v34-ruby-unsafe-deserialization": _RuleSpec("Ruby unsafe Marshal.load or YAML.load deserialization", "Ruby 使用 Marshal.load/YAML.load 不安全反序列化", "Marshal.load/restore and YAML.load/unsafe_load instantiate arbitrary Ruby objects and can cause RCE.", "CWE-502", "critical", "deserialization", "high", "Use JSON.parse or YAML.safe_load with permitted_classes."),
    "v34-ruby-dynamic-code-exec": _RuleSpec("Ruby dynamic eval or reflection send with untrusted input", "Ruby eval/send 动态代码执行或方法分发注入", "eval, instance_eval, class_eval, send, or public_send receives dynamic input without allowlisting.", "CWE-94", "critical", "code_injection", "high", "Avoid eval on untrusted input and restrict dynamic dispatch to a symbol allowlist."),
    "v34-ruby-erb-ssti": _RuleSpec("Ruby ERB.new compiles dynamic template string (SSTI)", "Ruby ERB.new 渲染动态模板存在服务端模板注入 (SSTI)", "Passing dynamic or untrusted strings to ERB.new(...).result allows arbitrary Ruby execution.", "CWE-1336", "critical", "ssti", "high", "Use static templates with bound variables or a sandboxed engine like Liquid."),
    "v34-ruby-activerecord-sqli": _RuleSpec("Rails ActiveRecord SQL injection via interpolation or raw params", "Rails ActiveRecord 动态插值或直接传入参数存在 SQL 注入", "ActiveRecord query method interpolates dynamic input or passes raw params directly into SQL clauses.", "CWE-89", "critical", "sql_injection", "high", "Use hash conditions, '?' placeholders, and allowlisted ORDER BY columns."),
    "v34-ruby-rails-csrf-bypass": _RuleSpec("Rails controller skips verify_authenticity_token CSRF protection", "Rails 控制器跳过 verify_authenticity_token CSRF 防护", "skip_before_action :verify_authenticity_token disables Rails built-in CSRF protection.", "CWE-352", "high", "csrf", "high", "Keep protect_from_forgery enabled or gate skipping strictly on verified HMAC/token auth."),
    "v34-ruby-rails-mass-assignment": _RuleSpec("Rails params.permit! allows unrestricted mass assignment", "Rails params.permit! 允许无限制批量赋值 (Mass Assignment)", "Calling .permit! permits every request parameter, allowing overwrite of privileged attributes.", "CWE-915", "high", "mass_assignment", "high", "Replace .permit! with explicit strong parameters like params.require(:user).permit(:name)."),
    "v34-ruby-command-injection": _RuleSpec("Ruby shell command execution with dynamic input", "Ruby Kernel.open/IO.popen/反引号/system 存在命令注入风险", "Dynamic input reaches a shell-invoking API (Kernel.open pipe, IO.popen, backticks, or system/exec).", "CWE-78", "critical", "command_injection", "high", "Use multi-arg array forms like system('bin', arg) or IO.popen(['bin', arg])."),
    "v34-ruby-xss-raw-html-safe": _RuleSpec("Rails html_safe or raw() renders unescaped dynamic HTML (XSS)", "Rails html_safe 或 raw() 输出未转义动态内容存在 XSS 风险", "Marking dynamic strings as html_safe or passing them to raw() bypasses Rails HTML escaping.", "CWE-79", "high", "xss", "high", "Use default ERB escaping (<%= val %>) or sanitize user HTML via sanitize()."),
    "v34-rust-command-shell-injection": _RuleSpec("Rust Command spawns shell interpreter with dynamic command string", "Rust Command 调用 shell 执行动态命令存在注入风险", "Command::new('sh'|'bash'|'/bin/sh') with '-c' and a dynamic command permits shell injection.", "CWE-78", "critical", "command_injection", "high", "Execute the target binary directly via Command::new(bin).arg(arg)."),
    "v34-rust-sqlx-sqli": _RuleSpec("Rust sqlx::query constructed dynamically with format!", "Rust sqlx::query 使用 format! 动态拼接 SQL 存在注入风险", "Passing format!(...) or concatenated SQL to sqlx::query bypasses parameterized query binding.", "CWE-89", "critical", "sql_injection", "high", "Use a static SQL literal with $1/? placeholders and .bind()."),
    "v34-rust-unsafe-ffi-memory": _RuleSpec("Rust unchecked std::mem::transmute or slice::from_raw_parts in unsafe FFI", "Rust unsafe 块中缺少校验的 transmute 或 from_raw_parts 内存安全风险", "std::mem::transmute or slice::from_raw_parts is invoked in unsafe code without invariant guards.", "CWE-119", "high", "memory_safety", "medium", "Check !ptr.is_null() / NonNull and bounds before from_raw_parts; avoid unchecked transmute."),
    "v34-rust-reqwest-danger-certs": _RuleSpec("Rust reqwest disables TLS certificate validation", "Rust reqwest 配置 danger_accept_invalid_certs(true) 跳过证书校验", "Setting danger_accept_invalid_certs(true) or danger_accept_invalid_hostnames(true) enables MITM.", "CWE-295", "high", "tls", "high", "Remove danger_accept_invalid_certs(true) and trust custom CAs via add_root_certificate()."),
}

# Compiled linear-time regex tables (ZERO nested quantifiers)
_CS_DESER_RE = re.compile(r"\bnew\s+(?:System\.Runtime\.Serialization\.Formatters\.(?:Binary|Soap)\.|System\.Runtime\.Serialization\.|System\.Web\.UI\.)?(?:BinaryFormatter|LosFormatter|NetDataContractSerializer|SoapFormatter|ObjectStateFormatter)\s*(?:\(|\{)")
_CS_TNH_RE = re.compile(r"\bTypeNameHandling\.(?:All|Auto|Objects|Arrays)\b")
_CS_EF_RAW_RE = re.compile(r"\.\s*(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync)\s*\(")
_CS_DYN_STR_RE = re.compile(r'(?:\$@?"|@\$"|string\.Format\s*\(|String\.Format\s*\(|"\s*\+|\+\s*")')
_CS_LOCAL_DYN_RE = re.compile(r'\b(?:var|string)\s+([A-Za-z_]\w*)\s*=\s*(?:\$@?"|@\$"|string\.Format\s*\(|String\.Format\s*\(|[^;\n]{0,120}"\s*\+)')
_CS_SHELL_BIN_RE = re.compile(r"""(?i)["'](?:(?:/usr)?/bin/)?(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|bash|sh)["']""")
_CS_SHELL_FLAG_RE = re.compile(r"""(?i)(?:^|[\s"'\[,(])(?:-c|/c|-command)\b""")
_CS_PROC_START_RE = re.compile(r"\bProcess\.Start\s*\(")
_CS_PSI_RE = re.compile(r"\bnew\s+ProcessStartInfo\b\s*")
_CS_PSI_ARGS_RE = re.compile(r"\bArguments\s*=\s*([^;\n}]{1,240})")
_CS_PSI_FLAG_RE = re.compile(r"""\.ArgumentList\.Add\s*\(\s*["'](?:-c|/c|/C|-Command)["']\s*\)""")
_CS_PSI_DYN_RE = re.compile(r"""\.ArgumentList\.Add\s*\(\s*(?!["'][^"'\n]*["']\s*\))""")
_CS_XML_RE = re.compile(r"\bnew\s+(XmlDocument|XmlTextReader|XmlReaderSettings)\s*(?:\(|(?=\{))")
_CS_XML_PARSE_RE = re.compile(r"\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b")
_CS_XML_PROHIBIT_RE = re.compile(r"\bDtdProcessing\s*=\s*DtdProcessing\.Prohibit\b")
_CS_XML_NULL_RE = re.compile(r"\bXmlResolver\s*=\s*null\b")
_CS_XML_UNSAFE_RE = re.compile(r"\bXmlResolver\s*=\s*(?!null\b)\S")
_CS_ANON_RE = re.compile(r"\[AllowAnonymous(?:Attribute)?\]")
_CS_SENS_EP_RE = re.compile(r"(?:admin|delete|remove|role|permission|grant|promote|privilege|billing|auditlog|manageusers|impersonate|apikey|secret)", re.IGNORECASE)
_CS_PUB_EP_RE = re.compile(r"(?:login|signin|signup|register|health|ping|public|token|refresh|logout|callback|forgot|webhook|status)", re.IGNORECASE)
_CS_SIG_ROUTE_RE = re.compile(r'\b(?:public|internal|private|protected)\s+(?:(?:static|async|virtual|override)\s+){0,2}[\w<>\[\],?.]{1,48}\s+([A-Za-z_]\w*)\s*\(|\bclass\s+([A-Za-z_]\w*)|\[(?:Route|Http\w+)\s*\(\s*"([^"\n]{1,120})"')
_CS_CLASS_RE = re.compile(r"\bclass\s+[A-Za-z_]\w*")
_CS_HTTP_MUT_RE = re.compile(r"\[Http(?:Post|Put|Delete|Patch)\b")
_CS_CSRF_ATTR_RE = re.compile(r"\[(?:ValidateAntiForgeryToken|AutoValidateAntiforgeryToken)\b")
_CS_HTML_RAW_RE = re.compile(r"(?:@|\b)Html\.Raw\s*\(")
_CS_HTML_SAFE_RE = re.compile(r"\b(?:HtmlEncoder|WebUtility\.HtmlEncode|HttpUtility\.HtmlEncode|JavaScriptEncoder|AntiXssEncoder|HtmlSanitizer|Sanitize\w*)\b")
_CS_LDAP_CTOR_RE = re.compile(r"\bnew\s+DirectorySearcher\s*\(")
_CS_LDAP_ASSIGN_RE = re.compile(r"(?:\.|\b)Filter\s*=\s*([^;\n}]{1,240})")
_CS_LDAP_SAFE_RE = re.compile(r"\b(?:LdapFilterEncode|LdapDistinguishedNameEncode|AntiXssEncoder|EscapeLdap\w*|LdapEncode\w*|SanitizeLdap\w*)\b")

_RB_TOK_RE = re.compile(r"""\\.|#\{|["'`#\n]""")
_RB_STATIC_RE = re.compile(r"""^(?::[A-Za-z_]\w*[!?=]?|'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*")$""")
_RB_DEF_RE = re.compile(r"\bdef\s+$")
_RB_DEF_SYM_RE = re.compile(r"\bdef\s+$|:\s*$")
_RB_DESER_RE = re.compile(r"\b(?:Marshal\.(?:load|restore)|(?:YAML|Psych)\.(?:load|unsafe_load|load_file|load_stream))\b")
_RB_EVAL_RE = re.compile(r"\b(?:Kernel\.)?(?:eval|instance_eval|class_eval|module_eval|send|public_send|__send__)\b")
_RB_GUARD_RE = re.compile(r"\b(?:ALLOWED\w*|WHITELIST\w*|PERMITTED\w*)\b|\.(?:include\?|key\?|fetch)\s*\(|%w[\(\[\{<]|%i[\(\[\{<]|\bcase\s+")
_RB_ERB_RE = re.compile(r"\b(?:ERB|Erubi::Engine)\.new\s*\(")
_RB_AR_RE = re.compile(r"\.\s*(?:where|order|reorder|having|group|joins|select|find_by_sql|pluck)\s*\(")
_RB_HASH_RE = re.compile(r"^(?:\{|[A-Za-z_]\w*\s*:(?!:)|:[A-Za-z_]\w*\s*=>)")
_RB_CONCAT_RE = re.compile(r"""["']\s*(?:\+|%)|(?:\+|%)\s*["']""")
_RB_IDENT_RE = re.compile(r"^[A-Za-z_@][\w.()\[\]:]{0,80}$")
_RB_UNTRUSTED_RE = re.compile(r"\b(?:params|request\.params|request\.query_parameters|cookies)\b")
_RB_SKIP_CSRF_RE = re.compile(r"\b(?:skip_before_action|skip_before_filter)\s+:verify_authenticity_token\b")
_RB_CSRF_GATE_RE = re.compile(r"\b(?:verify_webhook\w*|api_token\w*|verify_api_key|bearer_token\w*|hmac\w*)\b", re.IGNORECASE)
_RB_PERMIT_RE = re.compile(r"\.permit!(?!\w)")
_RB_CMD_RE = re.compile(r"(?:(?:\bKernel\.open|\bIO\.popen|\bOpen3\.capture\w*|\bKernel\.(?:system|exec))|(?<![.\w:])(?:open|system|exec))\b")
_RB_BACKTICK_RE = re.compile(r"`[^`\n]{1,240}`|%x\([^)\n]{1,240}\)|%x\{[^}\n]{1,240}\}|%x\[[^\]\n]{1,240}\]")
_RB_HTML_SAFE_RE = re.compile(r"\.html_safe\b")
_RB_RAW_RE = re.compile(r"(?:(?<![.\w:])|\bhelpers\.)raw\s*\(")
_RB_XSS_SAFE_RE = re.compile(r"\b(?:sanitize|strip_tags|html_escape|escapeHTML|ERB::Util\.h|CGI\.escapeHTML|Loofah)\b|\bh\s*\(")

_RS_CMD_RE = re.compile(r"""\bCommand::new\s*\(\s*["'](?:(?:/usr)?/bin/)?(?:sh|bash|zsh|dash|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)["']\s*\)""")
_RS_ARG_RE = re.compile(r"\.arg\s*\(")
_RS_ARGS_RE = re.compile(r"\.args\s*\(")
_RS_LIT_RE = re.compile(r'^(?:&?\s*"(?:\\.|[^"\\])*"|&?\s*r#{0,4}"[^"]{0,500}"#{0,4})$')
_RS_SQLX_RE = re.compile(r"\bsqlx::(?:query(?:_as|_scalar|_with)?|raw_sql)\s*(?:::<[^>\n]{1,80}>)?\s*\(")
_RS_FMT_VAR_RE = re.compile(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=\n]{1,40})?=\s*format!\s*\(")
_RS_UNSAFE_KW_RE = re.compile(r"\bunsafe\b")
_RS_TRANSMUTE_RE = re.compile(r"\b(?:(?:std|core)::)?(?:mem::)?transmute(?:_copy)?\b")
_RS_RAW_PARTS_RE = re.compile(r"\b(?:(?:std|core)::)?(?:slice::)?from_raw_parts(?:_mut)?\s*\(")
_RS_PTR_GUARD_RE = re.compile(r"\.is_null\s*\(\s*\)|\bNonNull\b|\.as_ref\s*\(\s*\)|\.as_mut\s*\(\s*\)")
_RS_SIZE_GUARD_RE = re.compile(r"\bsize_of\s*::\s*<|\bsize_of_val\s*\(")
_RS_CERTS_RE = re.compile(r"\.danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)")
# fmt: on


def _build_line_starts(text: str) -> list[int]:
    starts, pos = [0], text.find("\n")
    while pos != -1:
        starts.append(pos + 1)
        pos = text.find("\n", pos + 1)
    return starts


def _bounded_parens(text: str, open_idx: int) -> str:
    end = min(len(text), open_idx + _MAX_CALL_SCAN)
    close_idx = text.find(")", open_idx + 1, end)
    if close_idx == -1:
        return ""
    inner = text[open_idx + 1 : close_idx]
    if "(" not in inner and '"' not in inner and "'" not in inner and "`" not in inner:
        return inner
    return _extract_balanced_parens(text[open_idx:end], 0)[0]


def _blank_razor_comments(text: str) -> str:
    if "@*" not in text:
        return text
    buf, pos = list(text), text.find("@*")
    while pos != -1:
        end = text.find("*@", pos + 2)
        stop = len(text) if end == -1 else end + 2
        buf[pos:stop] = [ch if ch == "\n" else " " for ch in buf[pos:stop]]
        pos = text.find("@*", stop)
    return "".join(buf)


def _scan_ruby_lex(text: str) -> tuple[str, list[int], list[int]]:
    """Single-pass O(N) Ruby comment blanker and static string span collector."""
    res = text
    if "\n=begin" in res or res.startswith("=begin"):
        out_lines, in_doc = [], False
        for ln in res.splitlines(keepends=True):
            s = ln.rstrip("\r\n")
            in_doc = in_doc or s == "=begin" or s.startswith(("=begin ", "=begin\t"))
            out_lines.append((" " * len(s) + ln[len(s) :]) if in_doc else ln)
            if in_doc and (s == "=end" or s.startswith(("=end ", "=end\t"))):
                in_doc = False
        res = "".join(out_lines)
    quote, s_start, has_interp, c_start = "", 0, False, -1
    comments: list[tuple[int, int]] = []
    str_s: list[int] = []
    str_e: list[int] = []
    for m in _RB_TOK_RE.finditer(res):
        tok = m.group(0)
        if c_start != -1:
            if tok == "\n":
                comments.append((c_start, m.start()))
                c_start = -1
        elif quote:
            if tok == "#{" and quote != "'":
                has_interp = True
            elif tok == quote:
                if not has_interp:
                    str_s.append(s_start)
                    str_e.append(m.end())
                quote = ""
        elif tok[0] == "#":
            c_start = m.start()
        elif tok in {"'", '"', "`"}:
            quote, s_start, has_interp = tok, m.start(), False
    if c_start != -1:
        comments.append((c_start, len(res)))
    if comments:
        buf = list(res)
        for cs, ce in comments:
            buf[cs:ce] = [" "] * (ce - cs)
        res = "".join(buf)
    return res, str_s, str_e


def _is_ruby_static(expr: str) -> bool:
    s = expr.strip()
    return not s or (bool(_RB_STATIC_RE.match(s)) and not (s.startswith('"') and "#{" in s))


def _ruby_call_args(line_tail: str, text: str, after_idx: int) -> list[str] | None:
    stripped = line_tail.lstrip(" \t")
    if not stripped:
        return None
    if stripped.startswith("("):
        return _split_top_level_args(
            _bounded_parens(text, after_idx + len(line_tail) - len(stripped))
        )
    if stripped[0] in "{=.,)];|&?:" or stripped == "do" or stripped.startswith(("do ", "do\t")):
        return None
    stmt = stripped.split(";", 1)[0]
    for stopper in (" do ", " do\t", " {"):
        if (cut := stmt.find(stopper)) != -1:
            stmt = stmt[:cut]
    return _split_top_level_args(stmt)


def _is_cs_dynamic(expr: str, pre_window: str) -> bool:
    s = expr.strip()
    if not s or _is_static_literal_expr(s, "csharp"):
        return False
    return bool(_CS_DYN_STR_RE.search(s)) or s in {
        m.group(1) for m in _CS_LOCAL_DYN_RE.finditer(pre_window)
    }


def _cs_has_shell_cmd(expr: str) -> bool:
    return not _is_static_literal_expr(expr, "csharp") and bool(_CS_SHELL_FLAG_RE.search(expr))


def _cs_action_lacks_antiforgery(lines: list[str], lineno: int) -> bool:
    attrs = [lines[lineno - 1]]
    for idx in range(lineno - 2, max(-1, lineno - 6), -1):
        if any(t in lines[idx] for t in ("{", "}", ";")) or "class " in lines[idx]:
            break
        attrs.append(lines[idx])
    for idx in range(lineno, min(len(lines), lineno + 6)):
        attrs.append(lines[idx])
        if "{" in lines[idx] or ";" in lines[idx]:
            break
    return not _CS_CSRF_ATTR_RE.search("\n".join(attrs))


def _cs_allow_anon_targets(lines: list[str], lineno: int) -> list[str]:
    block: list[str] = []
    if lineno > 1 and lines[lineno - 2].lstrip().startswith("["):
        block.append(lines[lineno - 2])
    for idx in range(lineno - 1, min(len(lines), lineno + 6)):
        ln_txt = lines[idx]
        block.append(ln_txt)
        if idx > lineno - 1 and (
            _CS_CLASS_RE.search(ln_txt)
            or (not ln_txt.lstrip().startswith("[") and "(" in ln_txt)
            or any(tok in ln_txt for tok in ("{", "=>", ";"))
        ):
            break
    return [g for s in _CS_SIG_ROUTE_RE.finditer("\n".join(block)) for g in s.groups() if g]


def _scan_dotnet(ctx: _ScanCtx) -> None:
    clean = ctx.clean
    for m in _CS_DESER_RE.finditer(clean):
        ctx.emit("v34-dotnet-unsafe-deserializer", ctx.line_at(m.start()))

    for m in _CS_TNH_RE.finditer(clean):
        ln = ctx.line_at(m.start())
        if not ("SerializationBinder" in ctx.window(ln, 6, 6) and "BindToType" in clean):
            ctx.emit("v34-dotnet-newtonsoft-typename-handling", ln)

    for m in _CS_EF_RAW_RE.finditer(clean):
        args = _split_top_level_args(_bounded_parens(clean, m.end() - 1))
        if args and _is_cs_dynamic(args[0], ctx.pre(ln := ctx.line_at(m.start()))):
            ctx.emit("v34-dotnet-ef-raw-sqli", ln)

    for m in _CS_PROC_START_RE.finditer(clean):
        args = _split_top_level_args(_bounded_parens(clean, m.end() - 1))
        if len(args) >= 2 and _CS_SHELL_BIN_RE.search(args[0]):
            tail = ", ".join(args[1:])
            if _cs_has_shell_cmd(tail) or not _is_static_literal_expr(args[1], "csharp"):
                if not _is_static_literal_expr(tail, "csharp"):
                    ctx.emit("v34-dotnet-process-shell-exec", ctx.line_at(m.start()))

    for m in _CS_PSI_RE.finditer(clean):
        ln = ctx.line_at(m.start())
        win = ctx.window(ln, 0, 12)
        if not _CS_SHELL_BIN_RE.search(win):
            continue
        ctor = (
            _split_top_level_args(_bounded_parens(clean, m.end()))
            if clean[m.end() : m.end() + 1] == "("
            else []
        )
        arg_m = _CS_PSI_ARGS_RE.search(win)
        if (
            (len(ctor) >= 2 and _cs_has_shell_cmd(ctor[1]))
            or (arg_m is not None and _cs_has_shell_cmd(arg_m.group(1)))
            or (_CS_PSI_FLAG_RE.search(win) and _CS_PSI_DYN_RE.search(win))
        ):
            ctx.emit("v34-dotnet-process-shell-exec", ln)

    for m in _CS_XML_RE.finditer(clean):
        cls, ln = m.group(1), ctx.line_at(m.start())
        win = ctx.window(ln, 2, 12)
        if cls == "XmlDocument" and not _CS_XML_UNSAFE_RE.search(win):
            continue
        if cls == "XmlReaderSettings" and not _CS_XML_PARSE_RE.search(win):
            continue
        safe_reader = (
            cls == "XmlTextReader"
            and _CS_XML_PROHIBIT_RE.search(win)
            and _CS_XML_NULL_RE.search(win)
            and not _CS_XML_PARSE_RE.search(win)
        )
        if not safe_reader:
            ctx.emit("v34-dotnet-xxe-xml-parser", ln)

    class_csrf_protected = False
    for ln, line_txt in enumerate(ctx.clean_lines, start=1):
        if _CS_CLASS_RE.search(line_txt):
            hdr = "\n".join(ctx.clean_lines[max(0, ln - 7) : ln])
            class_csrf_protected = "[ApiController]" in hdr or bool(_CS_CSRF_ATTR_RE.search(hdr))

        if _CS_ANON_RE.search(line_txt):
            targets = _cs_allow_anon_targets(ctx.clean_lines, ln)
            if targets:
                last = targets[-1]
                pub_only = _CS_PUB_EP_RE.search(last) and not _CS_SENS_EP_RE.search(last)
                if _CS_SENS_EP_RE.search(" ".join(targets)) and not pub_only:
                    ctx.emit("v34-dotnet-allow-anonymous-sensitive", ln)

        if (
            not class_csrf_protected
            and _CS_HTTP_MUT_RE.search(line_txt)
            and not (ln > 1 and _CS_HTTP_MUT_RE.search(ctx.clean_lines[ln - 2]))
            and _cs_action_lacks_antiforgery(ctx.clean_lines, ln)
        ):
            ctx.emit("v34-dotnet-missing-antiforgery-token", ln)

    for m in _CS_HTML_RAW_RE.finditer(clean):
        arg = _bounded_parens(clean, m.end() - 1)
        if (
            arg.strip()
            and not _is_static_literal_expr(arg, "csharp")
            and not _CS_HTML_SAFE_RE.search(arg)
        ):
            ctx.emit("v34-dotnet-razor-html-raw-xss", ctx.line_at(m.start()))

    if "DirectorySearcher" in clean:
        for m in _CS_LDAP_CTOR_RE.finditer(clean):
            args = _split_top_level_args(_bounded_parens(clean, m.end() - 1))
            f_arg = args[1] if len(args) >= 2 else (args[0] if len(args) == 1 else "")
            ln = ctx.line_at(m.start())
            pre = ctx.pre(ln)
            if f_arg and not _CS_LDAP_SAFE_RE.search(pre) and _is_cs_dynamic(f_arg, pre):
                ctx.emit("v34-dotnet-ldap-injection", ln)
        for m in _CS_LDAP_ASSIGN_RE.finditer(clean):
            rhs, ln = m.group(1).strip(), ctx.line_at(m.start())
            pre = ctx.pre(ln)
            if not _CS_LDAP_SAFE_RE.search(pre) and not _CS_LDAP_SAFE_RE.search(rhs):
                if _is_cs_dynamic(rhs, pre):
                    ctx.emit("v34-dotnet-ldap-injection", ln)


def _rb_shell_array_vuln(elems: list[str]) -> bool:
    return (
        len(elems) >= 3
        and bool(_CS_SHELL_BIN_RE.search(elems[0]))
        and bool(_CS_SHELL_FLAG_RE.search(elems[1]))
        and not _is_ruby_static(elems[2])
    )


def _in_span(starts: list[int], ends: list[int], pos: int) -> bool:
    idx = bisect_right(starts, pos) - 1
    return idx >= 0 and pos < ends[idx]


def _scan_ruby(ctx: _ScanCtx, str_s: list[int], str_e: list[int]) -> None:
    clean = ctx.clean
    end_to_start = dict(zip(str_e, str_s, strict=True))

    def _skip(ln: int, cwe: str, pos: int) -> bool:
        return ctx.seen_cwe(ln, cwe) or _in_span(str_s, str_e, pos)

    for m in _RB_DESER_RE.finditer(clean):
        ln, line_txt, _, col_e = ctx.match_line(m)
        if _skip(ln, "CWE-502", m.start()):
            continue
        args = _ruby_call_args(line_txt[col_e : col_e + _MAX_CALL_SCAN], clean, m.end())
        if not (args and len(args) == 1 and _is_ruby_static(args[0])):
            ctx.emit("v34-ruby-unsafe-deserialization", ln)

    for m in _RB_EVAL_RE.finditer(clean):
        ln, line_txt, col_s, col_e = ctx.match_line(m)
        if _skip(ln, "CWE-94", m.start()) or _RB_DEF_SYM_RE.search(
            line_txt[max(0, col_s - 24) : col_s]
        ):
            continue
        args = _ruby_call_args(line_txt[col_e : col_e + _MAX_CALL_SCAN], clean, m.end())
        if not args or _is_ruby_static(args[0]):
            continue
        if "send" in m.group(0) and _RB_GUARD_RE.search(ctx.pre(ln, 10)):
            continue
        ctx.emit("v34-ruby-dynamic-code-exec", ln)

    for m in _RB_ERB_RE.finditer(clean):
        ln = ctx.line_at(m.start())
        if _skip(ln, "CWE-1336", m.start()):
            continue
        args = _split_top_level_args(_bounded_parens(clean, m.end() - 1))
        if args and not _is_ruby_static(args[0]):
            if ".result" in "\n".join(ctx.clean_lines[ln - 1 : ln + 8]) or "Erubi" in m.group(0):
                ctx.emit("v34-ruby-erb-ssti", ln)

    for m in _RB_AR_RE.finditer(clean):
        ln = ctx.line_at(m.start())
        if _skip(ln, "CWE-89", m.start()):
            continue
        args = _split_top_level_args(_bounded_parens(clean, m.end() - 1))
        first = args[0].strip() if args else ""
        if (
            not first
            or _RB_HASH_RE.match(first)
            or _is_ruby_static(first)
            or "sanitize_sql" in first
        ):
            continue
        dyn = "#{" in first or bool(_RB_CONCAT_RE.search(first))
        order_var = ("order" in m.group(0) or "find_by_sql" in m.group(0)) and bool(
            _RB_IDENT_RE.match(first)
        )
        if not (dyn or _RB_UNTRUSTED_RE.search(first) or order_var):
            continue
        if not (order_var and not dyn and _RB_GUARD_RE.search(ctx.pre(ln, 10))):
            ctx.emit("v34-ruby-activerecord-sqli", ln)

    for m in _RB_SKIP_CSRF_RE.finditer(clean):
        ln = ctx.line_at(m.start())
        if not _skip(ln, "CWE-352", m.start()) and not _RB_CSRF_GATE_RE.search(
            ctx.clean_lines[ln - 1]
        ):
            ctx.emit("v34-ruby-rails-csrf-bypass", ln)

    for m in _RB_PERMIT_RE.finditer(clean):
        ln = ctx.line_at(m.start())
        if not _skip(ln, "CWE-915", m.start()):
            ctx.emit("v34-ruby-rails-mass-assignment", ln)

    for m in _RB_CMD_RE.finditer(clean):
        ln, line_txt, col_s, col_e = ctx.match_line(m)
        if _skip(ln, "CWE-78", m.start()) or _RB_DEF_RE.search(
            line_txt[max(0, col_s - 24) : col_s]
        ):
            continue
        args = _ruby_call_args(line_txt[col_e : col_e + _MAX_CALL_SCAN], clean, m.end())
        if not args:
            continue
        tok, first = m.group(0), args[0].strip()
        if tok in {"open", "Kernel.open"}:
            vuln = (first.startswith(('"|', "'|")) and not _is_ruby_static(first)) or (
                tok == "Kernel.open" and bool(_RB_UNTRUSTED_RE.search(first))
            )
        elif tok == "IO.popen":
            vuln = (
                _rb_shell_array_vuln(_split_top_level_args(first.strip("[] ")))
                if first.startswith("[")
                else not _is_ruby_static(first)
            )
        else:
            vuln = (
                _rb_shell_array_vuln(args)
                if (len(args) >= 2 and _is_ruby_static(first))
                else not _is_ruby_static(first)
            )
        if vuln:
            ctx.emit("v34-ruby-command-injection", ln)

    for m in _RB_BACKTICK_RE.finditer(clean):
        ln = ctx.line_at(m.start())
        if "#{" in m.group(0) and not _skip(ln, "CWE-78", m.start()):
            ctx.emit("v34-ruby-command-injection", ln)

    for m in _RB_HTML_SAFE_RE.finditer(clean):
        ln, line_txt, col_s, _ = ctx.match_line(m)
        if _skip(ln, "CWE-79", m.start()):
            continue
        prefix = line_txt[max(0, col_s - _MAX_CALL_SCAN) : col_s].rstrip()
        end_pos = ctx.line_starts[ln - 1] + len(line_txt[:col_s].rstrip())
        s_start = end_to_start.get(end_pos)
        is_lit = s_start is not None and not clean[
            max(ctx.line_starts[ln - 1], s_start - 24) : s_start
        ].rstrip().endswith("+")
        if not _RB_XSS_SAFE_RE.search(prefix) and not is_lit:
            ctx.emit("v34-ruby-xss-raw-html-safe", ln)

    for m in _RB_RAW_RE.finditer(clean):
        ln, line_txt, col_s, _ = ctx.match_line(m)
        if _skip(ln, "CWE-79", m.start()) or _RB_DEF_RE.search(
            line_txt[max(0, col_s - 24) : col_s]
        ):
            continue
        arg = _bounded_parens(clean, m.end() - 1)
        if arg.strip() and not _is_ruby_static(arg) and not _RB_XSS_SAFE_RE.search(arg):
            ctx.emit("v34-ruby-xss-raw-html-safe", ln)


def _rs_shell_args_vuln(vals: list[str]) -> bool:
    return any(
        _CS_SHELL_FLAG_RE.search(vals[i])
        and vals[i + 1].strip()
        and not _RS_LIT_RE.match(vals[i + 1].strip())
        for i in range(len(vals) - 1)
    )


def _scan_rust(ctx: _ScanCtx) -> None:
    clean = ctx.clean
    for m in _RS_CMD_RE.finditer(clean):
        tail = clean[m.end() : min(len(clean), m.end() + 320)].split(";", 1)[0]
        arg_vals = [_bounded_parens(tail, am.end() - 1).strip() for am in _RS_ARG_RE.finditer(tail)]
        vuln = _rs_shell_args_vuln(arg_vals) or any(
            _rs_shell_args_vuln(
                _split_top_level_args(
                    _bounded_parens(tail, am.end() - 1).strip().lstrip("&").strip("[] ")
                )
            )
            for am in _RS_ARGS_RE.finditer(tail)
        )
        if vuln:
            ctx.emit("v34-rust-command-shell-injection", ctx.line_at(m.start()))

    for m in _RS_SQLX_RE.finditer(clean):
        args = _split_top_level_args(_bounded_parens(clean, m.end() - 1))
        first = args[0].strip() if args else ""
        if not first or _RS_LIT_RE.match(first):
            continue
        ln = ctx.line_at(m.start())
        var_name = first.lstrip("& ").split(".", 1)[0]
        if (
            "format!" in first
            or "+" in first
            or var_name in {v.group(1) for v in _RS_FMT_VAR_RE.finditer(ctx.pre(ln))}
        ):
            ctx.emit("v34-rust-sqlx-sqli", ln)

    if "transmute" in clean or "from_raw_parts" in clean:
        for pat, guard in (
            (_RS_TRANSMUTE_RE, _RS_SIZE_GUARD_RE),
            (_RS_RAW_PARTS_RE, _RS_PTR_GUARD_RE),
        ):
            for fm in pat.finditer(clean):
                ln = ctx.line_at(fm.start())
                pre_ctx = ctx.pre(ln, 12)
                if _RS_UNSAFE_KW_RE.search(pre_ctx) and not guard.search(pre_ctx):
                    ctx.emit("v34-rust-unsafe-ffi-memory", ln)

    for m in _RS_CERTS_RE.finditer(clean):
        ctx.emit("v34-rust-reqwest-danger-certs", ctx.line_at(m.start()))


def scan_dotnet_ruby_rust_rules(
    rel_posix: str, language: str, source: str, lines: list[str], blanked: str
) -> list[dict[str, Any]]:
    """Run Wave 13 C#/.NET, Ruby/Rails, and Rust native security rules."""
    low = rel_posix.lower()
    if not source or _is_test_path(rel_posix) or low.endswith(("_spec.rb", "_test.rs")):
        return []
    raw_lang = str(language or "").strip().lower()
    norm_lang = _NATIVE_LANG_ALIASES.get(raw_lang, "")
    if not norm_lang and not raw_lang:
        norm_lang = next((lang for ext, lang in _EXT_LANGS if low.endswith(ext)), "")
    if not norm_lang:
        return []

    base_clean = blanked if blanked else _blank_comments(source, norm_lang)
    str_s: list[int] = []
    str_e: list[int] = []
    if norm_lang == "ruby":
        clean, str_s, str_e = _scan_ruby_lex(base_clean)
    else:
        clean = _blank_razor_comments(base_clean) if norm_lang == "csharp" else base_clean
    clean_lines = clean.split("\n")
    decl_lines = [i for i, ln in enumerate(clean_lines) if _FUNC_DECL_RE.match(ln)]
    ctx = _ScanCtx(
        rel_posix,
        clean,
        clean_lines,
        lines if lines else source.splitlines(),
        _build_line_starts(clean),
        decl_lines,
        norm_lang,
        [],
        set(),
    )
    if norm_lang == "ruby":
        _scan_ruby(ctx, str_s, str_e)
    else:
        (_scan_dotnet if norm_lang == "csharp" else _scan_rust)(ctx)
    return ctx.out
