"""Per-language sink maps, request source specs, and language-specific regex constants."""

from __future__ import annotations

import re

# Language sink maps: callee_key -> (kind, arg_indices_to_check)
# arg_indices=None means check all args (excluding kwargs like shell=...).
_PY_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "subprocess.Popen": ("cmd_exec", (0,)),
    "subprocess.run": ("cmd_exec", (0,)),
    "subprocess.call": ("cmd_exec", (0,)),
    "subprocess.check_output": ("cmd_exec", (0,)),
    "subprocess.check_call": ("cmd_exec", (0,)),
    "os.system": ("cmd_exec", (0,)),
    "os.popen": ("cmd_exec", (0,)),
    "os.execl": ("cmd_exec", None),
    "os.execv": ("cmd_exec", None),
    "os.execvp": ("cmd_exec", None),
    "eval": ("code_eval", (0,)),
    "exec": ("code_eval", (0,)),
    "compile": ("code_eval", (0,)),
    "importlib.import_module": ("code_eval", (0,)),
    "__import__": ("code_eval", (0,)),
    "yaml.load": ("deser", (0,)),
    "yaml.unsafe_load": ("deser", (0,)),
    "yaml.full_load": ("deser", (0,)),
    "pickle.loads": ("deser", (0,)),
    "pickle.load": ("deser", (0,)),
    "marshal.loads": ("deser", (0,)),
    "shelve.open": ("deser", (0,)),
    "jsonpickle.decode": ("deser", (0,)),
    "dill.loads": ("deser", (0,)),
    "cloudpickle.loads": ("deser", (0,)),
    "render_template_string": ("ssti", (0,)),
    "jinja2.Template": ("ssti", (0,)),
    "Template": ("ssti", (0,)),
    "Environment.from_string": ("ssti", (0,)),
    "from_string": ("ssti", (0,)),
    "tarfile.open": ("archive_extract", (0,)),
    "extractall": ("archive_extract", (0,)),
    "shutil.unpack_archive": ("archive_extract", (0,)),
    "requests.get": ("ssrf", (0,)),
    "requests.post": ("ssrf", (0,)),
    "requests.put": ("ssrf", (0,)),
    "requests.request": ("ssrf", (1,)),
    "httpx.get": ("ssrf", (0,)),
    "httpx.post": ("ssrf", (0,)),
    "httpx.put": ("ssrf", (0,)),
    "httpx.request": ("ssrf", (1,)),
    "urllib.request.urlopen": ("ssrf", (0,)),
    "open": ("path_io", (0,)),
    "send_file": ("path_io", (0,)),
    "os.remove": ("path_io", (0,)),
    "os.unlink": ("path_io", (0,)),
}

_JS_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "child_process.exec": ("cmd_exec", (0,)),
    "child_process.execSync": ("cmd_exec", (0,)),
    "child_process.execFile": ("cmd_exec", (0, 1)),
    "child_process.execFileSync": ("cmd_exec", (0, 1)),
    "child_process.spawn": ("cmd_exec", (0, 1)),
    "child_process.spawnSync": ("cmd_exec", (0, 1)),
    "child_process.fork": ("cmd_exec", (0, 1)),
    "exec": ("cmd_exec", (0,)),
    "execSync": ("cmd_exec", (0,)),
    "execFile": ("cmd_exec", (0, 1)),
    "execFileSync": ("cmd_exec", (0, 1)),
    "spawn": ("cmd_exec", (0, 1)),
    "spawnSync": ("cmd_exec", (0, 1)),
    "eval": ("code_eval", (0,)),
    "Function": ("code_eval", None),
    "vm.runInNewContext": ("code_eval", (0,)),
    "vm.runInThisContext": ("code_eval", (0,)),
    "vm.runInContext": ("code_eval", (0,)),
    "vm.Script": ("code_eval", (0,)),
    "vm.compileFunction": ("code_eval", (0,)),
    "runInNewContext": ("code_eval", (0,)),
    "runInThisContext": ("code_eval", (0,)),
    "runInContext": ("code_eval", (0,)),
    "ejs.render": ("ssti", (0,)),
    "pug.render": ("ssti", (0,)),
    "pug.compile": ("ssti", (0,)),
    "handlebars.compile": ("ssti", (0,)),
    "nunjucks.renderString": ("ssti", (0,)),
    "lodash.template": ("ssti", (0,)),
    "eta.render": ("ssti", (0,)),
    "node-serialize.unserialize": ("deser", (0,)),
    "serialize.unserialize": ("deser", (0,)),
    "unserialize": ("deser", (0,)),
    "js-yaml.load": ("deser", (0,)),
    "yaml.load": ("deser", (0,)),
    "res.redirect": ("redirect", (0,)),
    "response.redirect": ("redirect", (0,)),
    "fetch": ("ssrf", (0,)),
    "axios.get": ("ssrf", (0,)),
    "axios.post": ("ssrf", (0,)),
    "axios.put": ("ssrf", (0,)),
    "axios.request": ("ssrf", (0,)),
    "got": ("ssrf", (0,)),
    "undici.request": ("ssrf", (0,)),
    "fs.readFile": ("path_io", (0,)),
    "fs.readFileSync": ("path_io", (0,)),
    "fs.writeFile": ("path_io", (0,)),
    "fs.writeFileSync": ("path_io", (0,)),
    "fs.unlink": ("path_io", (0,)),
    "res.sendFile": ("path_io", (0,)),
    "document.write": ("xss", (0,)),
}

_JVM_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "Runtime.getRuntime().exec": ("cmd_exec", (0,)),
    "ProcessBuilder": ("cmd_exec", None),
    "parseExpression": ("ssti", (0,)),
    "SpelExpressionParser": ("ssti", (0,)),
    "Ognl.getValue": ("ssti", (0,)),
    "OgnlUtil.getValue": ("ssti", (0,)),
    "MVEL.eval": ("code_eval", (0,)),
    "ScriptEngine.eval": ("code_eval", (0,)),
    "GroovyShell.evaluate": ("code_eval", (0,)),
    "Velocity.evaluate": ("ssti", None),
    "ObjectInputStream": ("deser", (0,)),
    "readObject": ("deser", (0,)),
    "readUnshared": ("deser", (0,)),
    "XMLDecoder": ("deser", (0,)),
    "XStream.fromXML": ("deser", (0,)),
    "fromXML": ("deser", (0,)),
    "Yaml.load": ("deser", (0,)),
    "JSON.parseObject": ("deser", (0,)),
    "JSON.parse": ("deser", (0,)),
    "HessianInput": ("deser", (0,)),
    "readClassAndObject": ("deser", (0,)),
    "InitialContext.lookup": ("jndi", (0,)),
    "Context.lookup": ("jndi", (0,)),
    "Class.forName": ("code_eval", (0,)),
    "Method.invoke": ("code_eval", (0,)),
    "URLClassLoader": ("code_eval", (0,)),
    "DriverManager.getConnection": ("jndi", (0,)),
    "DocumentBuilderFactory": ("xxe", None),
    "SAXParserFactory": ("xxe", None),
    "XMLInputFactory": ("xxe", None),
    "RestTemplate": ("ssrf", None),
    "WebClient": ("ssrf", None),
    "URL.openConnection": ("ssrf", (0,)),
    "Files.write": ("path_io", (0,)),
    "Files.writeString": ("path_io", (0,)),
    "FileOutputStream": ("path_io", (0,)),
}

_CSHARP_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "SqlCommand": ("sql_exec", (0,)),
    "System.Data.SqlClient.SqlCommand": ("sql_exec", (0,)),
    "Microsoft.Data.SqlClient.SqlCommand": ("sql_exec", (0,)),
    "FromSqlRaw": ("sql_exec", (0,)),
    "ExecuteSqlRaw": ("sql_exec", (0,)),
    "ExecuteSqlRawAsync": ("sql_exec", (0,)),
    "Process.Start": ("cmd_exec", None),
    "System.Diagnostics.Process.Start": ("cmd_exec", None),
    "BinaryFormatter.Deserialize": ("deser", (0,)),
    "File.ReadAllText": ("path_io", (0,)),
    "File.ReadAllTextAsync": ("path_io", (0,)),
    "File.OpenRead": ("path_io", (0,)),
    "File.Open": ("path_io", (0,)),
    "System.IO.File.ReadAllText": ("path_io", (0,)),
    "System.IO.File.ReadAllTextAsync": ("path_io", (0,)),
    "System.IO.File.OpenRead": ("path_io", (0,)),
    "System.IO.File.Open": ("path_io", (0,)),
    "HttpClient.GetAsync": ("ssrf", (0,)),
    "GetAsync": ("ssrf", (0,)),
    "Html.Raw": ("xss", (0,)),
}

_CS_REQUEST_SOURCE_RE = re.compile(r"(?:^|\.)(Request\.(?:Query|Form|Headers|Cookies))(?:\.|$)")
_CS_HTTP_ATTR_RE = re.compile(r"\[(?:Http(?:Get|Post|Put|Delete|Patch))\b")
_CS_PARAM_BIND_ATTR_RE = re.compile(r"\[From(?:Query|Body|Route|Header)\b")
_CS_TRYPARSE_RE = re.compile(r"\b(?:int|Int32|long|Int64|Guid)\.TryParse\s*\(")
_CS_ATTR_STRIP_RE = re.compile(
    r"\[[A-Za-z_]\w*(?:\s*\([^)]*\))?(?:\s*,\s*[A-Za-z_]\w*(?:\s*\([^)]*\))?)*\]"
)

_GO_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "plugin.Open": ("code_eval", (0,)),
    "syscall.Exec": ("cmd_exec", (0, 1)),
    "http.Get": ("ssrf", (0,)),
    "http.Post": ("ssrf", (0,)),
    "http.NewRequest": ("ssrf", (1,)),
    "http.NewRequestWithContext": ("ssrf", (2,)),
    "os.Open": ("path_io", (0,)),
    "os.OpenFile": ("path_io", (0,)),
    "os.ReadFile": ("path_io", (0,)),
    "os.WriteFile": ("path_io", (0,)),
    "ioutil.WriteFile": ("path_io", (0,)),
    "os.Create": ("path_io", (0,)),
    "os.Remove": ("path_io", (0,)),
    "template.HTML": ("xss", (0,)),
    "template.JS": ("xss", (0,)),
}

_PHP_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "shell_exec": ("cmd_exec", (0,)),
    "exec": ("cmd_exec", (0,)),
    "system": ("cmd_exec", (0,)),
    "passthru": ("cmd_exec", (0,)),
    "popen": ("cmd_exec", (0,)),
    "proc_open": ("cmd_exec", (0,)),
    "pcntl_exec": ("cmd_exec", (0, 1)),
    "eval": ("code_eval", (0,)),
    "assert": ("code_eval", (0,)),
    "call_user_func": ("code_eval", (0,)),
    "call_user_func_array": ("code_eval", (0,)),
    "create_function": ("code_eval", (0,)),
    "ReflectionFunction": ("code_eval", (0,)),
    "ReflectionMethod": ("code_eval", (0,)),
    "createTemplate": ("ssti", (0,)),
    "unserialize": ("deser", (0,)),
    "simplexml_load_string": ("xxe", (0,)),
    "curl_exec": ("ssrf", (0,)),
    "mysqli_query": ("sql_exec", (1,)),
    "mysql_query": ("sql_exec", (0,)),
    "include": ("path_io", (0,)),
    "include_once": ("path_io", (0,)),
    "require": ("path_io", (0,)),
    "require_once": ("path_io", (0,)),
    "file_get_contents": ("path_io", (0,)),
    "file_put_contents": ("path_io", (0,)),
    "move_uploaded_file": ("path_io", (1,)),
    "fopen": ("path_io", (0, 1)),
    "copy": ("path_io", (0, 1)),
    "rename": ("path_io", (0, 1)),
    "readfile": ("path_io", (0,)),
    "unlink": ("path_io", (0,)),
}

_PHP_SUPERGLOBALS = frozenset({"$_GET", "$_POST", "$_REQUEST", "$_COOKIE", "$_SERVER", "$_FILES"})
_PHP_INT_CAST_TYPES = frozenset({"int", "integer", "float", "double", "real", "bool", "boolean"})
_PHP_INCLUDE_NODE_TYPES = frozenset(
    {
        "include_expression",
        "include_once_expression",
        "require_expression",
        "require_once_expression",
        "eval_expression",
    }
)
_PHP_SQL_METHODS = frozenset(
    {"select", "raw", "statement", "unprepared", "whereRaw", "selectRaw", "orderByRaw", "havingRaw"}
)
_PHP_REQUEST_METHODS = frozenset({"input", "query", "get"})
_PHP_NAMED_PLACEHOLDER_RE = re.compile(r"(?<!:):[A-Za-z_]\w*")

_RUST_SINKS: dict[str, tuple[str, tuple[int, ...] | None]] = {
    "sqlx::query": ("sql_exec", (0,)),
    "sqlx::query_as": ("sql_exec", (0,)),
    "sqlx::query_scalar": ("sql_exec", (0,)),
    "diesel::sql_query": ("sql_exec", (0,)),
    "reqwest::get": ("ssrf", (0,)),
    "reqwest::blocking::get": ("ssrf", (0,)),
    "std::fs::read": ("path_io", (0,)),
    "std::fs::read_to_string": ("path_io", (0,)),
    "std::fs::write": ("path_io", (0,)),
    "fs::read": ("path_io", (0,)),
    "fs::read_to_string": ("path_io", (0,)),
    "fs::write": ("path_io", (0,)),
    "std::fs::File::open": ("path_io", (0,)),
    "fs::File::open": ("path_io", (0,)),
    "File::open": ("path_io", (0,)),
}
_RUST_EXTRACTOR_TYPES = frozenset({"Query", "Path", "Json", "Form"})
_RUST_NUMERIC_TYPES = frozenset(
    {
        "i8",
        "i16",
        "i32",
        "i64",
        "i128",
        "isize",
        "u8",
        "u16",
        "u32",
        "u64",
        "u128",
        "usize",
        "f32",
        "f64",
        "bool",
    }
)
_RUST_INLINE_FMT_VAR_RE = re.compile(r"(?<!\{)\{([A-Za-z_]\w*)(?::[^}]*)?\}(?!\})")
_RUST_ARRAY_ALLOWLIST_RE = re.compile(r"""\[[^\]]*["'][^"']+["'][^\]]*\]\.contains\s*\(""")
_RUST_ROUTE_ATTR_RE = re.compile(
    r"#\[\s*(?:(?:actix_web|rocket)::)?(?:get|post|put|patch|delete|head|options|route)\s*\(",
    re.I,
)

_PY_REQUEST_ATTRS = frozenset(
    {
        "args",
        "form",
        "json",
        "values",
        "data",
        "files",
        "cookies",
        "headers",
        "GET",
        "POST",
        "BODY",
        "body",
        "query_params",
    }
)

_C_UNSAFE_SINKS: dict[str, tuple[str, tuple[int, ...] | None, bool]] = {
    # name -> (label, tainted_arg_indices, always_flag_unsafe)
    "strcpy": ("strcpy", (1,), True),
    "strcat": ("strcat", (1,), True),
    "sprintf": ("sprintf", None, True),
    "vsprintf": ("vsprintf", None, True),
    "gets": ("gets", (0,), True),
    "memcpy": ("memcpy", (1, 2), True),
    "memmove": ("memmove", (1, 2), False),
    "system": ("system", (0,), True),
    "popen": ("popen", (0,), True),
    "execl": ("exec", None, True),
    "execlp": ("exec", None, True),
    "execle": ("exec", None, True),
    "execv": ("exec", None, True),
    "execvp": ("exec", None, True),
    "execve": ("exec", None, True),
}

_C_SANITIZING_COPY = frozenset({"strncpy", "strlcpy", "strlcat"})
_C_FORMAT_FUNCS: dict[str, int] = {"printf": 0, "fprintf": 1, "syslog": 1, "vprintf": 0}
_C_SCANF_FUNCS: dict[str, int] = {"scanf": 0, "fscanf": 1, "sscanf": 1}

_SQL_METHOD_NAMES = frozenset(
    {
        "execute",
        "executemany",
        "raw",
        "query",
        "execQuery",
        "executeQuery",
        "executeUpdate",
        "createQuery",
        "Query",
        "Exec",
        "QueryRow",
        "QueryContext",
        "ExecContext",
        "QueryRowContext",
    }
)
