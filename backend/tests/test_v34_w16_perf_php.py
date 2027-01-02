"""Unit, negative-control, and 64KB ReDoS tests for the PHP performance analyzer."""

from __future__ import annotations

import time
from typing import Any

import pytest

from app.services.audit_engine.performance_pkg.php_analyzer import _analyze_php

_EXPECTED_FINDING_KEYS = {
    "rule_id",
    "issue_domain",
    "vulnerability_type",
    "category",
    "severity",
    "title",
    "title_zh",
    "file_path",
    "line_start",
    "line_end",
    "symbol_name",
    "summary",
    "domain_metrics",
    "remediation",
}
_VALID_CATEGORIES = {"database", "io", "concurrency", "regex", "algorithmic", "memory"}
_VALID_SEVERITIES = {"critical", "high", "medium", "low"}


def _assert_findings_schema(findings: list[dict[str, Any]], expected_path: str) -> None:
    for f in findings:
        assert _EXPECTED_FINDING_KEYS.issubset(f.keys())
        assert f["issue_domain"] == "performance"
        assert f["file_path"] == expected_path
        assert f["category"] in _VALID_CATEGORIES
        assert f["severity"] in _VALID_SEVERITIES
        assert f["line_start"] >= 1
        assert f["line_end"] >= f["line_start"]
        dm = f["domain_metrics"]
        for key in ("bottleneck_kind", "complexity_before", "complexity_after", "expected_gain"):
            assert isinstance(dm[key], str) and dm[key]


def test_php_n_plus_one_eloquent_pdo_mysqli() -> None:
    source = """<?php
class OrderController {
    public function syncOrders(array $userIds, PDO $pdo, mysqli $mysqli): void {
        foreach ($userIds as $uid) {
            $user = User::find($uid);
            $orders = Order::where('user_id', $uid)->first();
            $rows = DB::select("SELECT * FROM invoices WHERE user_id = ?", [$uid]);
            $pdo->query("SELECT name FROM profiles WHERE id = " . (int) $uid);
            mysqli_query($mysqli, "SELECT id FROM notes WHERE id = " . (int) $uid);
        }

        $stmt = $pdo->prepare("SELECT * FROM items WHERE id = ?");
        for ($i = 0; $i < count($userIds); $i++) {
            $stmt->execute([$userIds[$i]]);
        }

        while ($row = nextItem()) {
            foreach ($userIds as $uid) {
                $mysqli->query("SELECT id FROM audit WHERE id = " . (int) $uid);
            }
        }
    }
}
"""
    findings = _analyze_php("app/Http/Controllers/OrderController.php", source)
    _assert_findings_schema(findings, "app/Http/Controllers/OrderController.php")
    n1 = [f for f in findings if f["vulnerability_type"] == "n_plus_one_query"]
    assert len(n1) == 7
    assert all(f["symbol_name"] == "syncOrders" for f in n1)
    # Nested loop (while -> foreach) must escalate severity to critical.
    nested = [f for f in n1 if f["domain_metrics"].get("loop_depth", 0) >= 2]
    assert len(nested) == 1
    assert nested[0]["severity"] == "critical"


def test_php_blocking_io_and_subprocess_in_loops() -> None:
    source = """<?php
function processBatch(array $urls, array $files, array $cmds): void {
    foreach ($urls as $url) {
        $ch = curl_init($url);
        $resp = curl_exec($ch);
        $remote = file_get_contents("https://api.example.com/item");
        $remoteVar = file_get_contents($url);
    }

    for ($i = 0; $i < count($files); $i++) {
        $data = file_get_contents($files[$i]);
    }

    while ($cmd = array_pop($cmds)) {
        exec($cmd);
        shell_exec("ls -la " . escapeshellarg($cmd));
    }
}
"""
    findings = _analyze_php("app/Jobs/BatchJob.php", source)
    _assert_findings_schema(findings, "app/Jobs/BatchJob.php")
    io_findings = [f for f in findings if f["vulnerability_type"] == "io_in_loop"]
    assert len(io_findings) == 6
    kinds = [f["domain_metrics"]["io_kind"] for f in io_findings]
    assert kinds.count("network") == 3
    assert kinds.count("file") == 1
    assert kinds.count("subprocess") == 2
    assert all(f["symbol_name"] == "processBatch" for f in io_findings)


def test_php_string_concat_in_loops_all_syntaxes() -> None:
    source = """<?php
function renderReport(array $rows): string {
    $html = "";
    foreach ($rows as $row) {
        $html .= "<tr><td>" . $row . "</td></tr>";
    }
    foreach ($rows as $r):
        $html .= $r;
    endforeach;
    for ($i = 0; $i < 10; $i++)
        $html .= "x";
    do {
        $this->buffer .= "y";
    } while (false);
    return $html;
}
"""
    findings = _analyze_php("app/Views/Report.php", source)
    _assert_findings_schema(findings, "app/Views/Report.php")
    concat = [f for f in findings if f["vulnerability_type"] == "loop_string_concat"]
    assert len(concat) == 4
    assert all(f["rule_id"] == "perf-loop-string-concat" for f in concat)
    assert all(f["category"] == "algorithmic" for f in concat)
    assert any("$this->buffer" in f["title"] for f in concat)


def test_php_unbounded_queries() -> None:
    source = """<?php
function exportData(PDO $pdo, mysqli $conn): array {
    $a = User::all();
    $b = \\App\\Models\\Order::all(['id', 'total']);
    $c = Product::where('active', true)
        ->orderBy('created_at')
        ->get();
    $d = DB::table('audit_logs')->where('level', 'error')->get();
    $e = $pdo->query("SELECT * FROM sessions");
    $sql = "SELECT id, email FROM customers WHERE active = 1";
    $f = mysqli_query($conn, $sql);
    $g = DB::select("SELECT * FROM events");
    return [$a, $b, $c, $d, $e, $f, $g];
}
"""
    findings = _analyze_php("app/Services/ExportService.php", source)
    _assert_findings_schema(findings, "app/Services/ExportService.php")
    unbounded = [f for f in findings if f["vulnerability_type"] == "unbounded_query"]
    assert len(unbounded) == 7
    assert all(f["rule_id"] == "perf-unbounded-query" for f in unbounded)
    assert all(f["symbol_name"] == "exportData" for f in unbounded)


def test_php_preg_redos_detection() -> None:
    source = """<?php
function validateInputs(string $s): void {
    preg_match('/(a+)+/', $s);
    preg_match('#([a-zA-Z]+)*#i', $s);
    preg_replace('~(.*)*~ms', '', $s);
    preg_replace(['/^[a-z]+$/', '/(?:\\w+){2,}/'], ['', ''], $s);
    $pat = '/^(a\\/b+)+$/';
    preg_match_all($pat, $s, $matches);
}
"""
    findings = _analyze_php("app/Validation/Patterns.php", source)
    _assert_findings_schema(findings, "app/Validation/Patterns.php")
    redos = [f for f in findings if f["vulnerability_type"] == "redos_pattern"]
    assert len(redos) == 5
    assert all(f["rule_id"] == "perf-redos-pattern" for f in redos)
    assert all(f["severity"] == "high" for f in redos)


def test_php_comments_and_strings_produce_zero_false_positives() -> None:
    source = """<?php
#[Route('/users')]
function commentedOut(PDO $pdo, array $items): string {
    // foreach ($items as $item) { User::find($item); curl_exec($ch); $out .= $item; }
    # foreach ($items as $item) { file_get_contents("https://example.com"); exec("ls"); }
    /*
     * foreach ($items as $item) {
     *     $pdo->query("SELECT * FROM users");
     *     shell_exec("whoami");
     *     $s .= $item;
     * }
     * User::all();
     * preg_match('/(a+)+/', $x);
     */
    $doc = "foreach ($items as $i) { User::all(); curl_exec($ch); $s .= $i; }";
    $sqlHelp = 'SELECT * FROM users';
    $heredoc = <<<EOF
foreach ($items as $i) {
    User::find($i);
    preg_match('/(a+)+/', $i);
    $out .= $i;
}
EOF;
    $nowdoc = <<<'NOW'
User::all();
DB::table('users')->get();
NOW;
    return $doc . $sqlHelp . $heredoc . $nowdoc;
}
"""
    findings = _analyze_php("app/Clean/Comments.php", source)
    assert findings == [], f"Unexpected findings in commented/string code: {findings}"


def test_php_negative_controls_clean_code() -> None:
    source = """<?php
function cleanHandler(
    array $ids,
    PDO $pdo,
    mysqli $conn,
    Request $request,
    Cache $cache,
    string $input
): array {
    // Eager loading / batched queries outside loops.
    $users = User::with('posts')->whereIn('id', $ids)->limit(50)->get();
    $paged = Order::where('status', 'open')->paginate(25);
    $taken = Product::where('active', true)->take(20)->get();
    $single = User::where('id', 42)->get();
    $byEmail = User::where('email', '=', 'a@example.com')->get();

    // Bounded raw SQL & aggregates.
    $pdo->query("SELECT * FROM users LIMIT 100");
    $pdo->query("SELECT COUNT(*) FROM users");
    $pdo->query("SELECT id, name FROM users WHERE id = 7");
    mysqli_query($conn, "SELECT id FROM orders LIMIT 10");

    // Non-model static and instance calls must not FP.
    $reqAll = Request::all();
    $cfgVal = Config::get('app.name');
    $cached = $cache->get('users_list');
    $param = $request->get('page');

    // Blocking I/O and string concat OUTSIDE loops are not loop issues.
    $body = file_get_contents("/tmp/config.json");
    $ch = curl_init("https://example.com");
    curl_exec($ch);
    $msg = "hello";
    $msg .= " world";

    // Idiomatic non-blocking curl_multi_exec loop, numeric +=, array implode, safe regex.
    $parts = [];
    $total = 0;
    do {
        curl_multi_exec($mh, $running);
    } while ($running > 0);

    foreach ($users as $user) {
        $total += 1;
        $parts[] = $user->name;
        preg_match('/^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\\.[a-zA-Z]{2,}$/i', $user->email);
        preg_match('/\\(a+\\)+/', $input);
        preg_replace('~^(foo|bar)+$~u', '', $input);
    }
    $joined = implode(',', $parts);

    return [$users, $paged, $taken, $single, $byEmail, $reqAll, $cfgVal, $cached, $param, $body, $msg, $joined, $total];
}
"""
    findings = _analyze_php("app/Clean/CleanController.php", source)
    assert findings == [], f"Unexpected findings on clean code: {findings}"


@pytest.mark.parametrize(
    "name,payload",
    [
        ("unclosed_block_comment_stars", "<?php /*" + "*" * 65536),
        ("unclosed_dq_escaped_quotes", '<?php $s = "' + '\\"' * 32768),
        ("unclosed_sq_escaped_quotes", "<?php $s = '" + "\\'" * 32768),
        ("unclosed_heredoc", "<?php $s = <<<EOF\n" + "User::all();\n" * 5100),
        ("deep_parens", "<?php " + "(" * 32768 + ")" * 32768),
        ("deep_braces", "<?php " + "{" * 32768 + "}" * 32768),
        ("huge_fluent_chain", "<?php $q" + "->where('a',1)" * 4700 + ";"),
        ("huge_eloquent_chain", "<?php User::" + "where('a',1)->" * 4700 + "get();"),
        ("huge_repeated_gets", "<?php $q" + "->get()" * 9400 + ";"),
        ("many_braceless_loops", "<?php " + "for($i=0;$i<1;$i++) " * 3277 + "$x=1;"),
        (
            "huge_adversarial_sql",
            "<?php $pdo->query('" + "SELECT " * 5000 + "WHERE " * 5500 + "');",
        ),
        (
            "huge_adversarial_preg",
            "<?php preg_match('/" + "(" * 33000 + "a+" + ")+" * 16500 + "/', $s);",
        ),
        ("huge_commented_file", "<?php\n" + "// User::all(); curl_exec($c); $s .= $x;\n" * 1650),
        ("huge_backslashes", "<?php " + "\\" * 65536),
        ("huge_static_chain", "<?php " + "A::" * 21846 + "x;"),
        ("many_tiny_heredocs", "<?php\n" + "$s = <<<A\nA;\n" * 5100),
        ("nested_preg_brackets", "<?php " + "preg_match([" * 4700 + "'a'" + "])" * 4700 + ";"),
    ],
)
def test_php_64kb_adversarial_inputs_linear_time(name: str, payload: str) -> None:
    assert len(payload) >= 64 * 1024, f"{name} payload must be >= 64KB"
    start = time.perf_counter()
    result = _analyze_php(f"adversarial/{name}.php", payload)
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    assert isinstance(result, list)
    assert elapsed_ms < 50.0, f"{name} took {elapsed_ms:.2f}ms (limit 50ms)"
