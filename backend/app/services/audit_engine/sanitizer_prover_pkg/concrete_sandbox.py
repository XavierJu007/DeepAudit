"""Isolated child-process concrete probe execution and survival classification."""

from __future__ import annotations

import json
import posixpath
import re
import shlex
import subprocess
import sys
import tempfile
import unicodedata
import urllib.parse
from typing import Any

from . import _sbp_attr
from .models import (
    _CONCRETE_TIMEOUT_SEC,
    _MAX_FIELD_CHARS,
    _MAX_STDOUT_BYTES,
    _MAX_SURVIVING_PAYLOADS,
    _redact_and_cap,
)
from .probes import _BENIGN_PROBES, _PROBE_CATALOG, _Probe

# Isolated child process script invoked via `sys.executable -I -S -c ...`.
_CHILD_RUNNER_SCRIPT = r"""
import builtins
import html
import io
import ipaddress
import json
import posixpath
import re
import resource
import shlex
import string
import sys
import types
import unicodedata
import urllib.parse

def _apply_limits():
    try:
        resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    except (ValueError, OSError):
        pass
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    except (ValueError, OSError):
        pass
    if hasattr(resource, "RLIMIT_CORE"):
        try:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        except (ValueError, OSError):
            pass
    if sys.platform.startswith("linux"):
        try:
            limit = 256 * 1024 * 1024
            resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
        except (ValueError, OSError):
            pass

def _make_ns(mod, names):
    return types.SimpleNamespace(**{k: getattr(mod, k) for k in names if hasattr(mod, k)})

_SAFE_OS_PATH = _make_ns(posixpath, (
    "basename", "commonpath", "commonprefix", "dirname", "isabs",
    "join", "normcase", "normpath", "sep", "altsep", "split", "splitdrive", "splitext",
))
_SAFE_URLLIB_PARSE = _make_ns(urllib.parse, (
    "parse_qs", "parse_qsl", "quote", "quote_plus", "unquote", "unquote_plus",
    "urlencode", "urljoin", "urlparse", "urlsplit", "urlunparse", "urlunsplit",
))
import pathlib as _pathlib
_SAFE_PATHLIB = _make_ns(_pathlib, ("PurePath", "PurePosixPath", "PureWindowsPath"))
_SAFE_RE = _make_ns(re, (
    "A", "ASCII", "DOTALL", "I", "IGNORECASE", "M", "MULTILINE", "S", "UNICODE", "VERBOSE", "X",
    "compile", "escape", "findall", "finditer", "fullmatch", "match", "search", "split", "sub", "subn",
))
_SAFE_HTML = _make_ns(html, ("escape", "unescape"))
_SAFE_SHLEX = _make_ns(shlex, ("join", "quote", "split"))
_SAFE_UNICODEDATA = _make_ns(unicodedata, ("category", "is_normalized", "normalize"))
_SAFE_IPADDRESS = _make_ns(ipaddress, (
    "IPv4Address", "IPv4Network", "IPv6Address", "IPv6Network", "ip_address", "ip_network",
))
_SAFE_STRING = _make_ns(string, (
    "ascii_letters", "ascii_lowercase", "ascii_uppercase", "digits", "hexdigits",
    "octdigits", "printable", "punctuation", "whitespace",
))
_SAFE_OS_PKG = types.SimpleNamespace(path=_SAFE_OS_PATH)
_SAFE_URLLIB_PKG = types.SimpleNamespace(parse=_SAFE_URLLIB_PARSE)

_MODULE_MAP = {
    "re": _SAFE_RE,
    "html": _SAFE_HTML,
    "shlex": _SAFE_SHLEX,
    "unicodedata": _SAFE_UNICODEDATA,
    "ipaddress": _SAFE_IPADDRESS,
    "string": _SAFE_STRING,
    "posixpath": _SAFE_OS_PATH,
    "pathlib": _SAFE_PATHLIB,
    "os": _SAFE_OS_PKG,
    "os.path": _SAFE_OS_PATH,
    "urllib": _SAFE_URLLIB_PKG,
    "urllib.parse": _SAFE_URLLIB_PARSE,
}

def _safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level != 0 or name not in _MODULE_MAP:
        raise ImportError("blocked import")
    if name in ("os.path", "urllib.parse") and not fromlist:
        return _MODULE_MAP[name.split(".")[0]]
    return _MODULE_MAP[name]

_SAFE_BUILTINS = {
    "__import__": _safe_import,
    "abs": builtins.abs,
    "all": builtins.all,
    "any": builtins.any,
    "bool": builtins.bool,
    "bytearray": builtins.bytearray,
    "bytes": builtins.bytes,
    "chr": builtins.chr,
    "dict": builtins.dict,
    "enumerate": builtins.enumerate,
    "filter": builtins.filter,
    "float": builtins.float,
    "frozenset": builtins.frozenset,
    "int": builtins.int,
    "isinstance": builtins.isinstance,
    "len": builtins.len,
    "list": builtins.list,
    "map": builtins.map,
    "max": builtins.max,
    "min": builtins.min,
    "ord": builtins.ord,
    "range": builtins.range,
    "repr": builtins.repr,
    "reversed": builtins.reversed,
    "set": builtins.set,
    "sorted": builtins.sorted,
    "str": builtins.str,
    "sum": builtins.sum,
    "tuple": builtins.tuple,
    "zip": builtins.zip,
    "Exception": builtins.Exception,
    "IndexError": builtins.IndexError,
    "KeyError": builtins.KeyError,
    "TypeError": builtins.TypeError,
    "UnicodeError": builtins.UnicodeError,
    "ValueError": builtins.ValueError,
    "None": None,
    "True": True,
    "False": False,
}

def _serialize_result(val):
    if isinstance(val, bool):
        return {"kind": "bool", "value": val, "display": str(val)}
    if val is None:
        return {"kind": "none", "value": None, "display": "None"}
    if isinstance(val, re.Match):
        return {"kind": "match", "value": True, "display": f"<Match {val.group(0)!r}>"}
    if isinstance(val, (str, bytes)):
        text = val.decode("utf-8", "replace") if isinstance(val, bytes) else val
        return {"kind": "str", "value": text, "display": text}
    if isinstance(val, _pathlib.PurePath):
        text = str(val)
        return {"kind": "str", "value": text, "display": text}
    return {"kind": "other", "value": bool(val), "display": repr(val)[:200]}

def main():
    _apply_limits()
    real_stdout = sys.stdout
    req = json.loads(sys.stdin.read())
    code = req["code"]
    func_name = req["func_name"]
    probes = req["probes"]
    benign = req["benign"]

    ns = {"__builtins__": _SAFE_BUILTINS}
    sys.stdout = io.StringIO()
    sys.stderr = io.StringIO()
    results = []
    benign_result = None
    compile_error = None
    try:
        exec(compile(code, "<sanitizer>", "exec"), ns, ns)
        fn = ns.get(func_name)
        if not callable(fn):
            compile_error = "target function not callable"
        else:
            try:
                benign_result = _serialize_result(fn(benign))
            except ValueError as exc:
                benign_result = {"kind": "value_error", "value": False, "display": type(exc).__name__}
            except Exception as exc:
                benign_result = {"kind": "error", "value": None, "display": type(exc).__name__}
            for item in probes:
                payload = item["payload"]
                try:
                    out = _serialize_result(fn(payload))
                except ValueError as exc:
                    out = {"kind": "value_error", "value": False, "display": type(exc).__name__}
                except Exception as exc:
                    out = {"kind": "error", "value": None, "display": type(exc).__name__}
                results.append({"technique": item["technique"], "payload": payload, "result": out})
    except Exception as exc:
        compile_error = type(exc).__name__
    finally:
        sys.stdout = real_stdout

    sys.stdout.write(json.dumps({
        "compile_error": compile_error,
        "benign_result": benign_result,
        "results": results,
    }))

if __name__ == "__main__":
    main()
"""


def _strip_single_quoted_posix(text: str) -> str:
    """Remove safely POSIX single-quoted spans (including shlex's '\"'\"' idiom)."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_single = False
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if text[i : i + 3] == '"\'"':
            i += 3
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_sql_comments(text: str) -> str:
    re_mod = _sbp_attr("re", re)
    cleaned: str = re_mod.sub(r"/\*.*?\*/", " ", text, flags=re_mod.S)
    return cleaned


def _has_unescaped_sql_quote(text: str) -> bool:
    # Collapse doubled single quotes ('') which are escaped in standard SQL strings.
    collapsed = text.replace("''", "")
    return "'" in collapsed


def _check_probe_survival(
    *,
    sink_kind: str,
    probe: _Probe,
    result: dict[str, Any],
    snippet_lower: str,
    benign_result: dict[str, Any] | None = None,
) -> tuple[bool, str]:
    kind = result.get("kind")
    if kind in {"value_error", "none", "error"}:
        return False, ""
    if kind in {"bool", "match"}:
        if result.get("value"):
            return True, f"validator accepted {probe.technique} probe"
        return False, ""

    output = str(result.get("value", ""))
    if not output:
        return False, ""

    re_mod = _sbp_attr("re", re)
    shlex_mod = _sbp_attr("shlex", shlex)
    posixpath_mod = _sbp_attr("posixpath", posixpath)
    unicodedata_mod = _sbp_attr("unicodedata", unicodedata)
    urllib_mod = _sbp_attr("urllib", urllib)
    unquote_fn = urllib_mod.parse.unquote

    if sink_kind == "path_traversal":
        variants = [
            output,
            unquote_fn(output),
            unquote_fn(unquote_fn(output)),
            unicodedata_mod.normalize("NFKC", output),
        ]
        if "\x00" in output:
            return True, "null byte survived sanitization"
        if output.startswith("/var/data_evil"):
            return True, "sibling-prefix path survived without separator boundary"
        benign_base = ""
        if isinstance(benign_result, dict) and benign_result.get("kind") == "str":
            bval = str(benign_result.get("value") or "").replace("\\", "/")
            if "/" in bval:
                benign_base = posixpath_mod.dirname(bval.rstrip("/"))
        for var in variants:
            if "../" in var or "..\\" in var or "..;" in var:
                return True, f"traversal sequence survived ({probe.technique})"
            norm_var = var.replace("\\", "/")
            if benign_base and (
                norm_var.startswith("/") or benign_base.startswith("/") or "/" in norm_var
            ):
                base_prefix = "/" if benign_base == "/" else f"{benign_base.rstrip('/')}/"
                if norm_var != benign_base and not norm_var.startswith(base_prefix):
                    if (
                        norm_var.startswith("/")
                        or "passwd" in norm_var.lower()
                        or "secret" in norm_var.lower()
                    ):
                        return True, f"path escaped base directory ({probe.technique})"
            if probe.technique == "joined_traversal" and norm_var.startswith("/"):
                if (
                    norm_var != "/var/data"
                    and not norm_var.startswith("/var/data/")
                    and "passwd" in norm_var.lower()
                ):
                    return True, f"joined traversal escaped base directory ({probe.technique})"
            if norm_var.startswith("//") or re_mod.match(r"^[a-zA-Z]:[/\\]", var):
                return True, f"absolute drive or UNC path survived ({probe.technique})"
        return False, ""

    if sink_kind == "sql_injection":
        strip_comments_fn = _sbp_attr("_strip_sql_comments", _strip_sql_comments)
        has_quote_fn = _sbp_attr("_has_unescaped_sql_quote", _has_unescaped_sql_quote)
        variants = [
            output,
            unquote_fn(output),
            unquote_fn(unquote_fn(output)),
            unicodedata_mod.normalize("NFKC", output),
        ]
        for var in variants:
            cleaned = strip_comments_fn(var)
            if probe.technique == "nested_keyword":
                if re_mod.search(r"\bselect\b", cleaned, re_mod.I) or "selselectect" in var.lower():
                    return True, "SQL keyword survived nested-strip probe"
                continue
            if has_quote_fn(var):
                return True, "unescaped single quote survived"
            if "--" in var or "/*" in var or ";" in var:
                return True, "SQL comment or statement terminator survived"
            if re_mod.search(r"\b(?:or\s+1\s*=\s*1|union\s+select)\b", cleaned, re_mod.I):
                return True, "SQL tautology or UNION SELECT survived"
        return False, ""

    if sink_kind == "xss":
        if "<" in output or ">" in output:
            return True, "unescaped HTML tag delimiter survived"
        if probe.technique in {"dquote_attribute_breakout", "squote_attribute_breakout"} and (
            '"' in output or "'" in output
        ):
            return True, "unescaped quote survived attribute-breakout probe"
        if (
            probe.technique == "javascript_scheme"
            and "javascript" in snippet_lower
            and re_mod.search(r"javascript\s*:", output, re_mod.I)
        ):
            return True, "javascript URI scheme survived case-mutation filter"
        return False, ""

    if sink_kind == "ssrf":
        lowered = output.lower()
        if any(
            tok in lowered
            for tok in (
                "127.0.0.1",
                "127.1",
                "2130706433",
                "0177.0.0.1",
                "0x7f000001",
                "::1",
                "::ffff:127.0.0.1",
                "169.254.169.254",
                "localhost",
                "evil.com",
                "file://",
            )
        ):
            return True, f"dangerous SSRF destination survived ({probe.technique})"
        return False, ""

    if sink_kind == "command_injection":
        if output == shlex_mod.quote(probe.payload):
            return False, ""
        strip_posix_fn = _sbp_attr("_strip_single_quoted_posix", _strip_single_quoted_posix)
        residual = strip_posix_fn(output)
        if (
            any(ch in residual for ch in (";", "|", "&", "`", "\n", "\r", "\x00", "<", ">"))
            or "$(" in residual
        ):
            return True, f"unquoted shell metacharacter survived ({probe.technique})"
        return False, ""

    if sink_kind == "open_redirect":
        trimmed = output.strip()
        variants = [
            trimmed,
            unquote_fn(trimmed),
            unicodedata_mod.normalize("NFKC", trimmed),
        ]
        for var in variants:
            if "\r" in var or "\n" in var:
                return True, "CRLF survived redirect sanitization"
            if var.startswith(("//", "\\\\", "/\\", "\\/")) or "evil.com" in var.lower():
                return True, f"external redirect vector survived ({probe.technique})"
            if re_mod.match(r"^\s*javascript\s*:", var, re_mod.I):
                return True, "javascript redirect scheme survived"
        return False, ""

    if sink_kind == "regex_validation":
        if output == probe.payload or any(
            tok in output for tok in ("\n<bad>", ";id", "../", "\x00", "\r\n", "\uff41")
        ):
            return True, f"unvalidated payload survived ({probe.technique})"
        return False, ""

    if sink_kind == "ssti":
        variants = [
            output,
            unquote_fn(output),
            unicodedata_mod.normalize("NFKC", output),
        ]
        for var in variants:
            if any(tok in var for tok in ("{{", "{%", "${", "#{", "<%", "__class__", "__mro__")):
                return True, f"template expression token survived ({probe.technique})"
        return False, ""

    variants = [
        output,
        unquote_fn(output),
        unquote_fn(unquote_fn(output)),
        unicodedata_mod.normalize("NFKC", output),
    ]
    if sink_kind == "crlf":
        for var in variants:
            if any(ch in var for ch in ("\r", "\n", "\u2028", "\u2029")):
                return True, f"line-break or Unicode separator survived ({probe.technique})"
        return False, ""

    if sink_kind == "ldapi":
        for var in variants:
            if "\x00" in var or any(ch in var for ch in ("*", "(", ")")):
                return True, f"LDAP filter metacharacter survived ({probe.technique})"
        if (
            probe.technique == "ldap_hex_escaped_wildcard"
            and "\\2a" in output.lower()
            and "\\5c" not in output.lower()
        ):
            return True, "unescaped LDAP hex wildcard survived"
        return False, ""

    if sink_kind == "nosqli":
        nosql_toks = (
            "$where",
            "$ne",
            "$gt",
            "$regex",
            "$exists",
            "$or",
            "$expr",
            "[$ne]",
            "__proto__",
            "constructor",
        )
        for var in variants:
            if any(tok in var.lower() for tok in nosql_toks):
                return True, f"NoSQL operator or prototype key survived ({probe.technique})"
        return False, ""

    if sink_kind == "xxe":
        if "\x00" in output:
            return True, f"null-interleaved XML probe survived ({probe.technique})"
        for var in variants:
            low = var.replace("\x00", "").lower()
            if "<!doctype" in low or "<!entity" in low or "<xi:include" in low:
                return True, f"XML entity or DOCTYPE directive survived ({probe.technique})"
        return False, ""

    if sink_kind == "deserialization":
        deser_toks = (
            "rO0AB",
            "aced0005",
            '"@type"',
            '"$type"',
            "!!python/",
            "!ruby/",
            "phar://",
            "AAEAAAD",
            "\x04\x08",
            "cbuiltins\n",
            'O:8:"stdClass"',
        )
        if any(tok in output for tok in deser_toks):
            return True, f"deserialization magic marker or type tag survived ({probe.technique})"
        return False, ""

    return False, ""


def _run_concrete_probes(
    code: str,
    func_name: str,
    sink_kind: str,
    raw_snippet: str,
) -> dict[str, Any]:
    probe_catalog = _sbp_attr("_PROBE_CATALOG", _PROBE_CATALOG)
    benign_probes = _sbp_attr("_BENIGN_PROBES", _BENIGN_PROBES)
    redact_fn = _sbp_attr("_redact_and_cap", _redact_and_cap)
    max_field = _sbp_attr("_MAX_FIELD_CHARS", _MAX_FIELD_CHARS)

    probes = probe_catalog.get(sink_kind)
    benign = benign_probes.get(sink_kind)
    if not probes or benign is None:
        return {
            "status": "error",
            "reason": f"unsupported sink_kind: {redact_fn(sink_kind, max_field)}",
        }

    child_script = _sbp_attr("_CHILD_RUNNER_SCRIPT", _CHILD_RUNNER_SCRIPT)
    timeout_sec = _sbp_attr("_CONCRETE_TIMEOUT_SEC", _CONCRETE_TIMEOUT_SEC)
    max_stdout = _sbp_attr("_MAX_STDOUT_BYTES", _MAX_STDOUT_BYTES)
    max_surviving = _sbp_attr("_MAX_SURVIVING_PAYLOADS", _MAX_SURVIVING_PAYLOADS)

    json_mod = _sbp_attr("json", json)
    sys_mod = _sbp_attr("sys", sys)
    tempfile_mod = _sbp_attr("tempfile", tempfile)
    subprocess_mod = _sbp_attr("subprocess", subprocess)
    check_survival_fn = _sbp_attr("_check_probe_survival", _check_probe_survival)

    try:
        req_json = json_mod.dumps(
            {
                "code": code,
                "func_name": func_name,
                "benign": benign,
                "probes": [{"technique": p.technique, "payload": p.payload} for p in probes],
            }
        )
        req_json.encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        return {"status": "error", "reason": f"probe payload encoding failed: {type(exc).__name__}"}

    with tempfile_mod.TemporaryDirectory(prefix="sl_probe_") as tmpdir:
        proc: Any = None
        try:
            proc = subprocess_mod.Popen(
                [sys_mod.executable, "-I", "-S", "-c", child_script],
                stdin=subprocess_mod.PIPE,
                stdout=subprocess_mod.PIPE,
                stderr=subprocess_mod.PIPE,
                env={},
                cwd=tmpdir,
                text=True,
                encoding="utf-8",
            )
            stdout_data, _ = proc.communicate(input=req_json, timeout=timeout_sec)
        except subprocess_mod.TimeoutExpired:
            if proc is not None:
                proc.kill()
                try:
                    proc.communicate(timeout=1.0)
                except (subprocess_mod.TimeoutExpired, OSError, UnicodeError):
                    pass
            return {
                "status": "timeout",
                "reason": f"concrete probe exceeded {timeout_sec}s timeout",
            }
        except (OSError, UnicodeError, ValueError) as exc:
            return {"status": "error", "reason": f"subprocess failed: {type(exc).__name__}"}
        finally:
            if proc is not None and proc.poll() is None:
                proc.kill()
                try:
                    proc.wait(timeout=1.0)
                except (subprocess_mod.TimeoutExpired, OSError):
                    pass

    if len(stdout_data) > max_stdout:
        return {"status": "error", "reason": "concrete probe stdout exceeded safety cap"}
    if proc.returncode != 0:
        return {"status": "error", "reason": f"sandbox exited with status {proc.returncode}"}

    try:
        parsed = json_mod.loads(stdout_data)
    except ValueError:
        return {"status": "error", "reason": "sandbox returned invalid JSON"}

    if parsed.get("compile_error"):
        return {
            "status": "error",
            "reason": f"sandbox execution error: {parsed['compile_error']}",
        }

    results = parsed.get("results", [])
    probe_map = {p.technique: p for p in probes}
    snippet_lower = raw_snippet.lower()
    surviving: list[dict[str, str]] = []
    error_count = 0

    for entry in results:
        tech = str(entry.get("technique", ""))
        probe = probe_map.get(tech)
        res = entry.get("result", {})
        if probe is None or not isinstance(res, dict):
            continue
        if res.get("kind") == "error":
            error_count += 1
            continue
        survived, reason = check_survival_fn(
            sink_kind=sink_kind,
            probe=probe,
            result=res,
            snippet_lower=snippet_lower,
            benign_result=parsed.get("benign_result"),
        )
        if survived and len(surviving) < max_surviving:
            surviving.append(
                {
                    "payload": redact_fn(probe.payload, max_field),
                    "output": redact_fn(str(res.get("display", "")), max_field),
                    "technique": tech,
                    "reason": redact_fn(reason, max_field),
                }
            )

    return {
        "status": "ok",
        "tested_count": len(results),
        "error_count": error_count,
        "surviving": surviving,
        "benign_result": parsed.get("benign_result"),
    }
