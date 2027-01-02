"""Tests for shared semantic rule-pack helpers across all 10 supported languages."""

from __future__ import annotations

import time
from typing import Any

import pytest

from app.services.audit_engine.vuln_db.rules_packs import (
    _FUNC_DECL_RE,
    _LANG_ALIASES,
    _MAX_SNIPPET_CHARS,
    _SEMANTIC_LANGS,
    _TEST_FILE_RE,
    _blank_comments,
    _emit,
    _extract_balanced_parens,
    _find_enclosing_window,
    _is_static_literal_expr,
    _is_test_path,
    _redact_literal_secret,
    _split_top_level_args,
)
from app.services.audit_engine.vuln_db.semantic_rules import scan_semantic_rules

ALL_SEMANTIC_LANGS: tuple[str, ...] = (
    "python",
    "javascript",
    "typescript",
    "java",
    "kotlin",
    "go",
    "php",
    "csharp",
    "ruby",
    "rust",
    "c",
    "cpp",
)

EXPECTED_EMIT_KEYS: frozenset[str] = frozenset(
    {
        "pattern_id",
        "rule_id",
        "title",
        "title_zh",
        "description",
        "cwe_id",
        "cwe",
        "severity",
        "category",
        "language",
        "confidence",
        "file_path",
        "line",
        "snippet",
        "evidence",
        "remediation",
        "engine",
    }
)


def test_semantic_langs_and_aliases() -> None:
    assert frozenset(ALL_SEMANTIC_LANGS) == _SEMANTIC_LANGS
    expected_aliases = {
        "cs": "csharp",
        "c#": "csharp",
        "dotnet": "csharp",
        "rs": "rust",
        "rb": "ruby",
        "rails": "ruby",
        "kt": "kotlin",
        "kts": "kotlin",
        "h": "c",
        "cc": "cpp",
        "cxx": "cpp",
        "hpp": "cpp",
    }
    for alias, canonical in expected_aliases.items():
        assert _LANG_ALIASES[alias] == canonical
        assert canonical in _SEMANTIC_LANGS

    # Verify facade accepts new aliases without throwing or skipping on unknown lang.
    for lang in (
        "ruby",
        "rb",
        "rails",
        "kt",
        "kts",
        "csharp",
        "cs",
        "rust",
        "rs",
        "c",
        "h",
        "cpp",
        "cc",
        "cxx",
        "hpp",
    ):
        assert isinstance(scan_semantic_rules("app/main.ext", "x = 1\n", lang), list)


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("tests/app.py", True),
        ("src/test_auth.py", True),
        ("src/auth_test.py", True),
        ("src/app.py", False),
        ("src/contest.py", False),
        ("frontend/__tests__/login.js", True),
        ("frontend/login.test.js", True),
        ("frontend/login.spec.mjs", True),
        ("frontend/login.ts", False),
        ("frontend/login.spec.ts", True),
        ("frontend/login.test.tsx", True),
        ("src/AuthTest.java", True),
        ("src/AuthTests.java", True),
        ("src/test/AuthService.java", True),
        ("src/AuthService.java", False),
        ("src/AuthTest.kt", False),
        ("src/test/AuthTest.kt", True),
        ("pkg/auth_test.go", True),
        ("testdata/sample.go", True),
        ("pkg/auth.go", False),
        ("tests/AuthTest.php", True),
        ("src/AuthController.php", False),
        ("src/AuthTest.cs", True),
        ("src/AuthTests.cs", True),
        ("src/AuthController.cs", False),
        ("spec/models/user.rb", True),
        ("models/user_spec.rb", True),
        ("models/user_test.rb", True),
        ("MODELS/USER_SPEC.RB", True),
        ("app/models/user.rb", False),
        ("app/models/inspector.rb", False),
        ("src/tests/auth.rs", True),
        ("src/lib.rs", False),
        (r"spec\models\user_spec.rb", True),
        ("", False),
    ],
)
def test_is_test_path_all_languages(path: str, expected: bool) -> None:
    assert _is_test_path(path) is expected


@pytest.mark.parametrize(
    ("lang", "source", "must_blank", "must_keep"),
    [
        (
            "python",
            '"""module doc\nline 2"""\n# line comment\nmsg = "keep # hash"\nlabel = "é"  # tail\n"""tail doc"""\n',
            ("# line comment", "module doc", "# tail", "tail doc"),
            ('msg = "keep # hash"', 'label = "é"'),
        ),
        (
            "javascript",
            '// js line\n/* js\nblock */\nconst u = "https://ex.com";\nconst t = `keep // ${x}`;\n',
            ("// js line", "js\nblock", "/*"),
            ('const u = "https://ex.com";', "const t = `keep // ${x}`;"),
        ),
        (
            "typescript",
            '// ts line\n/* ts block */\nconst s: string = "/* keep */"; // drop\n',
            ("// ts line", "/* ts block */", "// drop"),
            ('const s: string = "/* keep */";',),
        ),
        (
            "java",
            '// java line\n/* java\nblock */\nString u = "https://a.test/x";\n',
            ("// java line", "/* java", "block */"),
            ('String u = "https://a.test/x";',),
        ),
        (
            "kotlin",
            '// kt line\n/* kt block */\nval u = "https://a.test/x" // end\n',
            ("// kt line", "/* kt block */", "// end"),
            ('val u = "https://a.test/x"',),
        ),
        (
            "go",
            "// go line\n/* go block */\nraw := `keep // /*` // end\n",
            ("// go line", "/* go block */", "// end"),
            ("raw := `keep // /*`",),
        ),
        (
            "php",
            '// php slash\n# php hash\n/* php block */\n$u = "http://a.test/#frag";\n',
            ("// php slash", "# php hash", "/* php block */"),
            ('$u = "http://a.test/#frag";',),
        ),
        (
            "csharp",
            (
                "// cs line\n"
                "/* cs\n"
                "block */\n"
                'var a = "https://a.test/*x*/"; // tail\n'
                'var b = @"C:\\dir\\""//keep""\\"; // after-verbatim\n'
                'var c = $@"C:\\x\\{name} // keep"; // after-interp-verbatim\n'
                'var d = @$"C:\\y\\"; // after-at-dollar\n'
                "var ch = '/'; // after-char\n"
            ),
            (
                "// cs line",
                "/* cs",
                "block */",
                "// tail",
                "// after-verbatim",
                "// after-interp-verbatim",
                "// after-at-dollar",
                "// after-char",
            ),
            ('"https://a.test/*x*/"', "//keep", "{name} // keep", "var d =", "var ch = '/';"),
        ),
        (
            "ruby",
            (
                "# ruby line\n"
                'url = "https://a.test/#frag" # trailing\n'
                "single = 'keep # hash #{no}' # drop-single\n"
                'interp = "hi #{user_map["k"]}!" # drop-interp\n'
                'nested = "a #{\'x"y\'} #{ { k: "b#c" } }" # drop-nested\n'
                'escaped = "x \\#{not_interp} # stay" # drop-esc\n'
                "cmd = `echo #{arg} # stay` # drop-cmd\n"
                'multi = "start #{foo # comment-in-interp\n'
                '} # still-str" # drop-multi\n'
                "ratio = a / b # after-div\n"
                "pat = // # after-empty-regex\n"
            ),
            (
                "# ruby line",
                "# trailing",
                "# drop-single",
                "# drop-interp",
                "# drop-nested",
                "# drop-esc",
                "# drop-cmd",
                "# comment-in-interp",
                "# drop-multi",
                "# after-div",
                "# after-empty-regex",
            ),
            (
                '"https://a.test/#frag"',
                "'keep # hash #{no}'",
                'user_map["k"]',
                "'x\"y'",
                '"b#c"',
                "# stay",
                "# still-str",
                "pat = //",
            ),
        ),
        (
            "rust",
            (
                "// rust line\n"
                "/* rust\n"
                "block */\n"
                "fn f<'a>(s: &'static str) -> char { // life\n"
                "    let c = '/';\n"
                "    let q = '\\'';\n"
                '    let u = "https://a.test";\n'
                "    c\n"
                "}\n"
            ),
            ("// rust line", "/* rust", "block */", "// life"),
            ("fn f<'a>(s: &'static str)", "let c = '/';", "let q = '\\'';", '"https://a.test"'),
        ),
        (
            "c",
            (
                "// c line\n"
                "/* c\n"
                "block */\n"
                'const char *u = "https://a.test/*x*/"; // tail\n'
                "char ch = '/'; // after-char\n"
                "char esc = '\\''; // after-esc\n"
            ),
            ("// c line", "/* c", "block */", "// tail", "// after-char", "// after-esc"),
            ('"https://a.test/*x*/"', "char ch = '/';", "char esc = '\\'';"),
        ),
        (
            "cpp",
            (
                "// cpp line\n"
                "/* cpp\n"
                "block */\n"
                "int limit = 1'000'000; // after-digit-sep\n"
                'const char *u = "https://a.test/*x*/"; // tail\n'
                "char ch = '0'; // after-char\n"
            ),
            ("// cpp line", "/* cpp", "block */", "// after-digit-sep", "// tail", "// after-char"),
            ("1'000'000", '"https://a.test/*x*/"', "char ch = '0';"),
        ),
    ],
)
def test_blank_comments_preserves_lines_and_offsets_all_languages(
    lang: str,
    source: str,
    must_blank: tuple[str, ...],
    must_keep: tuple[str, ...],
) -> None:
    blanked = _blank_comments(source, lang)
    assert len(blanked) == len(source)
    assert blanked.count("\n") == source.count("\n")
    assert len(blanked.splitlines()) == len(source.splitlines())

    for token in must_blank:
        assert token not in blanked
    for token in must_keep:
        assert token in blanked
        assert blanked.index(token) == source.index(token)


def test_blank_comments_edge_cases() -> None:
    # Python syntax error falls back to blanking '#' comments while keeping line count.
    py_bad = "def broken(:\n    # comment\n    x = 1\n"
    py_out = _blank_comments(py_bad, "python")
    assert "# comment" not in py_out
    assert py_out.count("\n") == py_bad.count("\n")

    # Python unicode line offset before docstring remains exact.
    py_uni = 'x = "中文" + "a"\n"""secret_doc"""\ny = 2\n'
    py_uni_out = _blank_comments(py_uni, "python")
    assert "secret_doc" not in py_uni_out
    assert py_uni_out.index("y = 2") == py_uni.index("y = 2")

    # C# EOF single-line comment (no trailing newline) and unclosed block comment.
    assert _blank_comments("int x = 1; // eof", "csharp") == "int x = 1;       "
    unclosed_cs = "int x = 1;\n/* line2\nline3"
    unclosed_cs_out = _blank_comments(unclosed_cs, "csharp")
    assert len(unclosed_cs_out) == len(unclosed_cs)
    assert unclosed_cs_out.count("\n") == unclosed_cs.count("\n")
    assert "line2" not in unclosed_cs_out
    assert "line3" not in unclosed_cs_out

    # Ruby unclosed interpolation and escaped backtick terminate safely.
    rb_unclosed = 's = "#{foo # comment\nbar'
    rb_out = _blank_comments(rb_unclosed, "ruby")
    assert "# comment" not in rb_out
    assert len(rb_out) == len(rb_unclosed)
    assert rb_out.count("\n") == rb_unclosed.count("\n")

    rb_bt = "cmd = `echo \\` # still` # gone"
    rb_bt_out = _blank_comments(rb_bt, "ruby")
    assert "# still" in rb_bt_out
    assert "# gone" not in rb_bt_out

    # Ruby nested interpolation inside outer interpolation.
    rb_nested = 's = "a #{"b #{"c"} d"} e" # end'
    rb_nested_out = _blank_comments(rb_nested, "ruby")
    assert "# end" not in rb_nested_out
    assert 's = "a #{"b #{"c"} d"} e"' in rb_nested_out


@pytest.mark.parametrize(
    ("line", "expected_name"),
    [
        ("def handle_oauth(req):", "handle_oauth"),
        ("async def callback(code):", "callback"),
        ("export async function handleCallback(req) {", "handleCallback"),
        ("function renderPage(x) {", "renderPage"),
        ("public String handleLogin(String user) {", "handleLogin"),
        ("public suspend fun fetchUser(id: String) {", "fetchUser"),
        ("override fun onCreate() {", "onCreate"),
        ("func handleRequest(w http.ResponseWriter, r *http.Request) {", "handleRequest"),
        ("public static function verifyToken($tok) {", "verifyToken"),
        ("pub async unsafe fn dispatch(ptr: *const u8) {", "dispatch"),
        ("def index", "index"),
        ("def self.authenticate(params)", "authenticate"),
        ("private def verify_token(tok)", "verify_token"),
        ("def valid?", "valid?"),
        ("def save!", "save!"),
        ("public IActionResult Index() {", "Index"),
        ("public async Task<IActionResult> OAuthCallback(string code) {", "OAuthCallback"),
        ("private static Dictionary<string, List<int>> BuildMap(int x) {", "BuildMap"),
        ("protected override async Task<bool> CheckAsync<T>(T item) {", "CheckAsync"),
        ("internal sealed override void Run(string name) {", "Run"),
        ("static void Main(string[] args) {", "Main"),
        ("public string[] GetNames() {", "GetNames"),
        ("public string? FindOne(int id) => _db.Find(id);", "FindOne"),
        ("public MyController(int x) {", None),
        ("public const string Key = Load('a');", None),
        ("define foo", None),
        ("default value", None),
    ],
)
def test_func_decl_re_matches_cleanly(line: str, expected_name: str | None) -> None:
    match = _FUNC_DECL_RE.match(line)
    if expected_name is None:
        assert match is None
    else:
        assert match is not None
        assert (match.group(1) or match.group(2)) == expected_name


@pytest.mark.parametrize(
    ("lang", "lines", "lineno", "expected_window"),
    [
        (
            "python",
            [
                "def first():",
                "    return 1",
                "",
                "def target():",
                "    x = 2",
                "    return x",
                "",
                "@route('/next')",
                "def third():",
                "    return 3",
            ],
            5,
            (3, 7),
        ),
        (
            "javascript",
            [
                "function a() {",
                "  return 1;",
                "}",
                "export async function b() {",
                "  sink();",
                "}",
                "function c() {",
            ],
            5,
            (3, 6),
        ),
        (
            "typescript",
            [
                "function a() {",
                "  return 1;",
                "export function b(x: string) {",
                "  sink(x);",
                "function c() {",
            ],
            4,
            (2, 4),
        ),
        (
            "java",
            [
                "public void a() {",
                "  int x = 1;",
                "public String b(String s) {",
                "  sink(s);",
                "private void c() {",
            ],
            4,
            (2, 4),
        ),
        (
            "kotlin",
            [
                "fun a() {",
                "  val x = 1",
                "suspend fun b(s: String) {",
                "  sink(s)",
                "private fun c() {",
            ],
            4,
            (2, 4),
        ),
        (
            "go",
            ["func a() {", "  return", "func b(s string) {", "  sink(s)", "func c() {"],
            4,
            (2, 4),
        ),
        (
            "php",
            [
                "function a() {",
                "  return;",
                "public static function b($x) {",
                "  sink($x);",
                "private function c() {",
            ],
            4,
            (2, 4),
        ),
        (
            "csharp",
            [
                "public IActionResult First() {",
                "    return Ok();",
                "}",
                "public async Task<IActionResult> Second(string id) {",
                "    return Raw(id);",
                "}",
                "private static void Third() {",
                "}",
            ],
            5,
            (3, 6),
        ),
        (
            "ruby",
            [
                "def self.first",
                "  1",
                "end",
                "def second(params)",
                "  sink(params[:x])",
                "end",
                "private def third",
                "  3",
                "end",
            ],
            5,
            (3, 6),
        ),
        (
            "rust",
            ["pub fn a() {", "  let x = 1;", "pub async fn b(s: &str) {", "  sink(s);", "fn c() {"],
            4,
            (2, 4),
        ),
    ],
)
def test_find_enclosing_window_all_languages(
    lang: str,
    lines: list[str],
    lineno: int,
    expected_window: tuple[int, int],
) -> None:
    assert _find_enclosing_window(lines, lineno, lang) == expected_window


def test_find_enclosing_window_clamps_bounds() -> None:
    lines = ["line1", "line2", "line3"]
    assert _find_enclosing_window(lines, 0, "python", max_before=5, max_after=5) == (0, 3)
    assert _find_enclosing_window(lines, 99, "ruby", max_before=5, max_after=5) == (0, 3)


def test_extract_balanced_parens() -> None:
    s = 'fn("a)b", g(1, (2, 3)), `)`), tail'
    inner, close_idx = _extract_balanced_parens(s, 2)
    assert inner == '"a)b", g(1, (2, 3)), `)`'
    assert s[close_idx] == ")"

    # Escaped quote inside string does not close string prematurely.
    esc = r'fn("x\")y", 2)'
    esc_inner, esc_close = _extract_balanced_parens(esc, 2)
    assert esc_inner == r'"x\")y", 2'
    assert esc_close == len(esc) - 1

    # Non-'(' index, out-of-bounds index, and unclosed parens.
    assert _extract_balanced_parens("abc", 0) == ("", 0)
    assert _extract_balanced_parens("abc", 99) == ("", 99)
    unclosed = "fn(a, (b, c)"
    assert _extract_balanced_parens(unclosed, 2) == ("a, (b, c)", len(unclosed) - 1)


def test_split_top_level_args() -> None:
    raw = r""" 'a,b', "c\",d", `e,f`, fn(1, 2), [3, 4], {k: 5, m: 6}, tail """
    assert _split_top_level_args(raw) == [
        "'a,b'",
        r'"c\",d"',
        "`e,f`",
        "fn(1, 2)",
        "[3, 4]",
        "{k: 5, m: 6}",
        "tail",
    ]
    assert _split_top_level_args("") == []
    assert _split_top_level_args("   ") == []


@pytest.mark.parametrize(
    ("expr", "lang", "expected"),
    [
        ("", "python", True),
        ('"SELECT 1"', "python", True),
        ("'SELECT ' + '1'", "javascript", True),
        ('f"SELECT 1"', "python", True),
        ('f"SELECT {uid}"', "python", False),
        ("`SELECT 1`", "typescript", True),
        ("`SELECT ${uid}`", "javascript", False),
        ("`SELECT ${uid}`", "go", True),
        ('"SELECT 1"', "java", True),
        ('"SELECT 1"', "kotlin", True),
        ('"SELECT $uid"', "kotlin", False),
        ("'$uid'", "php", True),
        ('"$uid"', "php", False),
        ('@"C:\\tmp\\file"', "csharp", True),
        ('$"SELECT 1"', "csharp", True),
        ('$"SELECT {id}"', "csharp", False),
        ('$@"SELECT {id}"', "csharp", False),
        ('@$"SELECT {id}"', "csharp", False),
        ('"static"', "ruby", True),
        ("'#{uid}'", "ruby", True),
        ('"SELECT #{uid}"', "ruby", False),
        ("`echo #{uid}`", "ruby", False),
        ("`echo static`", "ruby", True),
        ('"static"', "rust", True),
        ('"SELECT " + user_id', "python", False),
        ('"SELECT " +', "python", False),
    ],
)
def test_is_static_literal_expr(expr: str, lang: str, expected: bool) -> None:
    assert _is_static_literal_expr(expr, lang) is expected


def test_redact_literal_secret() -> None:
    assert "<redacted>" in _redact_literal_secret('JWT_SECRET = "super-secret-value"')
    assert "super-secret-value" not in _redact_literal_secret('JWT_SECRET = "super-secret-value"')

    env_fb = _redact_literal_secret('jwt_secret = os.getenv("JWT_SECRET", "fallback-secret")')
    assert "fallback-secret" not in env_fb
    assert '"<redacted>"' in env_fb

    or_fb = _redact_literal_secret('const jwtSecret = process.env.JWT_SECRET || "node-secret";')
    assert "node-secret" not in or_fb
    assert '"<redacted>"' in or_fb

    call_lit = _redact_literal_secret('jwt.encode(payload, "inline-key", algorithm="HS256")')
    assert "inline-key" not in call_lit
    assert '"<redacted>"' in call_lit

    call_fb = _redact_literal_secret('jwt.decode(tok, os.getenv("K") or "or-fallback")')
    assert "or-fallback" not in call_fb
    assert '"<redacted>"' in call_fb

    dynamic = _redact_literal_secret("jwt.encode(payload, signing_key)")
    assert "signing_key" in dynamic


@pytest.mark.parametrize("lang", ALL_SEMANTIC_LANGS)
def test_emit_schema_dedup_redaction_and_truncation(lang: str) -> None:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    long_line = '  JWT_SECRET = "hardcoded-token" ' + ("x" * 300)
    orig_lines = [long_line, "  safe_call()"]

    # Out-of-bounds lines are ignored.
    for bad_line in (0, -1, 3):
        _emit(
            out,
            seen,
            rule_id="sem-test",
            title="Test",
            title_zh="测试",
            description="desc",
            cwe_id="CWE-798",
            severity="high",
            category="crypto",
            language=lang,
            confidence="high",
            file_path=f"src/app.{lang}",
            line=bad_line,
            orig_lines=orig_lines,
            remediation="fix",
        )
    assert out == []

    # First emit with redaction + truncation.
    _emit(
        out,
        seen,
        rule_id="sem-test",
        title="Test",
        title_zh="测试",
        description="desc",
        cwe_id="CWE-798",
        severity="high",
        category="crypto",
        language=lang,
        confidence="high",
        file_path=f"src/app.{lang}",
        line=1,
        orig_lines=orig_lines,
        remediation="fix",
        redact_secret=True,
    )
    # Duplicate (file_path, line, cwe_id) is suppressed.
    _emit(
        out,
        seen,
        rule_id="sem-test-dup",
        title="Dup",
        title_zh="重复",
        description="desc",
        cwe_id="CWE-798",
        severity="high",
        category="crypto",
        language=lang,
        confidence="high",
        file_path=f"src/app.{lang}",
        line=1,
        orig_lines=orig_lines,
        remediation="fix",
    )
    # Different CWE on the same line is emitted.
    _emit(
        out,
        seen,
        rule_id="sem-other",
        title="Other",
        title_zh="其他",
        description="desc",
        cwe_id="CWE-321",
        severity="medium",
        category="crypto",
        language=lang,
        confidence="medium",
        file_path=f"src/app.{lang}",
        line=1,
        orig_lines=orig_lines,
        remediation="fix",
    )

    assert len(out) == 2
    first = out[0]
    assert frozenset(first.keys()) == EXPECTED_EMIT_KEYS
    assert first["engine"] == "semantic"
    assert first["language"] == lang
    assert first["cwe"] == first["cwe_id"] == "CWE-798"
    assert first["pattern_id"] == first["rule_id"] == "sem-test"
    assert "hardcoded-token" not in first["snippet"]
    assert '"<redacted>"' in first["snippet"]
    assert first["evidence"] == first["snippet"]
    assert len(first["snippet"]) <= _MAX_SNIPPET_CHARS


def test_redos_latency_64kb_under_50ms() -> None:
    def _min_elapsed_ms(fn: Any, rounds: int = 3) -> float:
        best = float("inf")
        for _ in range(rounds):
            start = time.perf_counter()
            fn()
            best = min(best, (time.perf_counter() - start) * 1000.0)
        return best

    size = 64 * 1024
    func_payloads = [
        "public " * (size // 7),
        "public " + "a " * (size // 2),
        "public " + " " * size,
        "public " + "a, " * (size // 3),
        "public a " + "b<" * (size // 2),
        "public a b<" + "c" * size,
        "def " * (size // 4),
        "async " * (size // 6),
        " " * size + "!",
    ]
    for payload in func_payloads:
        elapsed_ms = _min_elapsed_ms(lambda p=payload: _FUNC_DECL_RE.match(p))
        assert elapsed_ms < 50.0, f"_FUNC_DECL_RE took {elapsed_ms:.2f}ms"

    test_payload = "test_" + "a" * size
    assert _min_elapsed_ms(lambda: _TEST_FILE_RE.search(test_payload)) < 50.0

    comment_payloads = [
        ("ruby", '"' + "#{" * (size // 2)),
        ("ruby", '"' + "a" * size),
        ("ruby", "# " * (size // 2)),
        ("csharp", "/* " + "a" * size),
        ("csharp", "//" + "a" * size),
        ("csharp", '@$"' + "a" * size),
        ("c", "/* " + "a" * size),
        ("cpp", "1'0" * (size // 3)),
    ]
    for lang, payload in comment_payloads:
        elapsed_ms = _min_elapsed_ms(lambda lg=lang, p=payload: _blank_comments(p, lg))
        assert elapsed_ms < 50.0, f"_blank_comments({lang}) took {elapsed_ms:.2f}ms"

    paren_payload = "(" + "a" * size
    assert _min_elapsed_ms(lambda: _extract_balanced_parens(paren_payload, 0)) < 50.0

    arg_payload = "a," * (size // 2)
    assert _min_elapsed_ms(lambda: _split_top_level_args(arg_payload)) < 50.0

    lit_payload = '"a"+' * (size // 4) + '"b"'
    assert _min_elapsed_ms(lambda: _is_static_literal_expr(lit_payload, "python")) < 50.0
