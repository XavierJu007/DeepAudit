"""Deterministic v30.0 golden benchmark fixtures for Python, Java, and Go."""

from __future__ import annotations

from typing import Any

_V30_GOLDEN_FIXTURES_CORE: dict[str, dict[str, Any]] = {
    "python_fastapi": {
        "language": "python",
        "framework": "fastapi",
        "files": {
            "requirements.txt": "fastapi==0.115.0\npsycopg[binary]==3.2.1\n",
            "app/__init__.py": "",
            "app/routes/__init__.py": "",
            "app/services/__init__.py": "",
            "app/repositories/__init__.py": "",
            "app/routes/reports.py": (
                "from fastapi import APIRouter\n"
                "from app.services.report_service import (\n"
                "    download_report_safe_svc,\n"
                "    download_report_weak_svc,\n"
                "    get_report_by_id_safe_svc,\n"
                "    search_reports_svc,\n"
                ")\n\n"
                "router = APIRouter(prefix='/api/reports')\n\n"
                "@router.get('/search')\n"
                "def search_reports_route(q: str, conn):\n"
                "    return search_reports_svc(q, conn)\n\n"
                "@router.get('/download')\n"
                "def download_report_route(filename: str):\n"
                "    return download_report_weak_svc(filename)\n\n"
                "@router.get('/safe/{report_id}')\n"
                "def get_report_by_id_safe(report_id: str, conn):\n"
                "    return get_report_by_id_safe_svc(report_id, conn)\n\n"
                "@router.get('/safe-download')\n"
                "def download_report_safe(filename: str):\n"
                "    return download_report_safe_svc(filename)\n"
            ),
            "app/services/report_service.py": (
                "import re\n"
                "from pathlib import Path\n"
                "from app.repositories.report_repo import (\n"
                "    fetch_report_by_id_safe,\n"
                "    fetch_report_rows,\n"
                "    read_report_bytes,\n"
                "    read_report_safe,\n"
                ")\n\n"
                "BASE_DIR = Path('/srv/reports').resolve()\n\n"
                "def search_reports_svc(q: str, conn):\n"
                "    return prepare_report_query(q, conn)\n\n"
                "def prepare_report_query(q: str, conn):\n"
                "    return build_report_filter(q.strip(), conn)\n\n"
                "def build_report_filter(q: str, conn):\n"
                "    return fetch_report_rows(q, conn)\n\n"
                "def download_report_weak_svc(filename: str):\n"
                "    cleaned = strip_traversal_weak(filename)\n"
                "    return resolve_report_file(cleaned)\n\n"
                "def strip_traversal_weak(filename: str) -> str:\n"
                "    return filename.replace('../', '')\n\n"
                "def resolve_report_file(cleaned: str):\n"
                "    return read_report_bytes(cleaned)\n\n"
                "def get_report_by_id_safe_svc(report_id: str, conn):\n"
                "    return fetch_report_by_id_safe(report_id, conn)\n\n"
                "def download_report_safe_svc(filename: str):\n"
                "    if not re.fullmatch(r'[a-z0-9_-]{1,32}', filename, re.ASCII):\n"
                "        raise ValueError('invalid filename')\n"
                "    target = (BASE_DIR / filename).resolve()\n"
                "    if not target.is_relative_to(BASE_DIR):\n"
                "        raise ValueError('path outside base')\n"
                "    return read_report_safe(target)\n"
            ),
            "app/repositories/report_repo.py": (
                "def fetch_report_rows(term: str, conn):\n"
                "    return run_raw_sql(term, conn)\n\n"
                "def run_raw_sql(term: str, conn):\n"
                "    query = f\"SELECT id, title FROM reports WHERE title LIKE '%{term}%'\"\n"
                "    return conn.execute(query)\n\n"
                "def read_report_bytes(rel_path: str):\n"
                "    return open('/srv/reports/' + rel_path).read()\n\n"
                "def fetch_report_by_id_safe(report_id: str, conn):\n"
                "    return conn.execute('SELECT id, title FROM reports WHERE id = %s', (report_id,))\n\n"
                "def read_report_safe(target):\n"
                "    return open(target).read()\n"
            ),
        },
        "interproc_true_positives": [
            {
                "id": "py_sqli_5hop",
                "sink_kind": "sql_exec",
                "entry_symbol": "search_reports_route",
                "sink_symbol": "run_raw_sql",
                "min_hops": 4,
            },
            {
                "id": "py_path_weak_replace_4hop",
                "sink_kind": "path_io",
                "entry_symbol": "download_report_route",
                "sink_symbol": "read_report_bytes",
                "min_hops": 4,
            },
        ],
        "negative_controls": [
            {
                "id": "py_sql_parameterized",
                "kind": "interproc_no_chain",
                "entry_symbol": "get_report_by_id_safe",
                "sink_symbol": "fetch_report_by_id_safe",
                "sink_kind": "sql_exec",
            },
            {
                "id": "py_path_fullmatch_relative_to",
                "kind": "interproc_no_chain",
                "entry_symbol": "download_report_safe",
                "sink_symbol": "read_report_safe",
                "sink_kind": "path_io",
            },
        ],
        "sanitizer_cases": [
            {
                "id": "py_weak_dotdot_replace",
                "sink_kind": "path_traversal",
                "lang": "python",
                "snippet": "def clean_path(s: str) -> str:\n    return s.replace('../', '')\n",
                "expected_verdict": "bypassable",
            },
            {
                "id": "py_strong_fullmatch_ascii",
                "sink_kind": "regex_validation",
                "lang": "python",
                "snippet": (
                    "import re\n"
                    "def validate_name(s: str) -> bool:\n"
                    "    return bool(re.fullmatch(r'[a-z0-9_-]{1,32}', s, re.ASCII))\n"
                ),
                "expected_verdict": "sound",
            },
            {
                "id": "py_strong_param_sql",
                "sink_kind": "sql_injection",
                "lang": "python",
                "snippet": "cursor.execute('SELECT id, title FROM reports WHERE id = %s', (report_id,))",
                "expected_verdict": "sound",
            },
        ],
    },
    "java_spring_mybatis": {
        "language": "java",
        "framework": "spring_mybatis",
        "files": {
            "pom.xml": (
                "<project>\n"
                "  <dependencies>\n"
                "    <dependency>\n"
                "      <groupId>org.mybatis</groupId>\n"
                "      <artifactId>mybatis</artifactId>\n"
                "      <version>3.5.16</version>\n"
                "    </dependency>\n"
                "  </dependencies>\n"
                "</project>\n"
            ),
            "src/main/java/com/acme/OrderController.java": (
                "package com.acme;\n"
                "import org.springframework.web.bind.annotation.GetMapping;\n"
                "import org.springframework.web.bind.annotation.RestController;\n"
                "@RestController\n"
                "public class OrderController {\n"
                "    private final OrderService service = new OrderService();\n"
                "    @GetMapping(\"/orders/search\")\n"
                "    public String searchOrders(String sort) {\n"
                "        return service.loadSortedOrders(sort);\n"
                "    }\n"
                "    @GetMapping(\"/orders/export\")\n"
                "    public String exportOrders(String format) throws Exception {\n"
                "        return service.triggerExport(format);\n"
                "    }\n"
                "    @GetMapping(\"/orders/safe\")\n"
                "    public String getOrderSafe(String orderId) throws Exception {\n"
                "        return service.findOrderSafe(orderId);\n"
                "    }\n"
                "}\n"
            ),
            "src/main/java/com/acme/OrderService.java": (
                "package com.acme;\n"
                "public class OrderService {\n"
                "    private final OrderRepository repo = new OrderRepository();\n"
                "    public String loadSortedOrders(String sort) {\n"
                "        return normalizeSort(sort);\n"
                "    }\n"
                "    public String normalizeSort(String sort) {\n"
                "        return repo.queryOrdersUnsafe(sort);\n"
                "    }\n"
                "    public String triggerExport(String format) throws Exception {\n"
                "        return runExportJob(format);\n"
                "    }\n"
                "    public String runExportJob(String format) throws Exception {\n"
                "        return repo.execExportCmd(format);\n"
                "    }\n"
                "    public String findOrderSafe(String orderId) throws Exception {\n"
                "        return repo.queryOrderPrepared(orderId);\n"
                "    }\n"
                "}\n"
            ),
            "src/main/java/com/acme/OrderRepository.java": (
                "package com.acme;\n"
                "import java.sql.Connection;\n"
                "import java.sql.PreparedStatement;\n"
                "import java.sql.Statement;\n"
                "public class OrderRepository {\n"
                "    private Connection conn;\n"
                "    private Statement statement;\n"
                "    public String queryOrdersUnsafe(String sort) {\n"
                "        try {\n"
                "            statement.executeQuery(\"SELECT * FROM orders ORDER BY \" + sort);\n"
                "        } catch (Exception e) {}\n"
                "        return sort;\n"
                "    }\n"
                "    public String execExportCmd(String format) throws Exception {\n"
                "        Runtime.getRuntime().exec(\"sh -c export_\" + format);\n"
                "        return format;\n"
                "    }\n"
                "    public String queryOrderPrepared(String orderId) throws Exception {\n"
                "        PreparedStatement ps = conn.prepareStatement(\"SELECT * FROM orders WHERE id = ?\");\n"
                "        ps.setString(1, orderId);\n"
                "        ps.executeQuery();\n"
                "        return orderId;\n"
                "    }\n"
                "}\n"
            ),
            "src/main/resources/mappers/OrderMapper.xml": (
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
                "<mapper namespace=\"com.acme.OrderMapper\">\n"
                "  <select id=\"searchOrdersUnsafe\" resultType=\"map\">\n"
                "    SELECT id, total FROM orders ORDER BY ${sort}\n"
                "  </select>\n"
                "  <select id=\"selectOrderByIdSafe\" resultType=\"map\">\n"
                "    SELECT id, total FROM orders WHERE id = #{orderId}\n"
                "  </select>\n"
                "</mapper>\n"
            ),
        },
        "interproc_true_positives": [
            {
                "id": "java_sqli_4hop",
                "sink_kind": "sql_exec",
                "entry_symbol": "searchOrders",
                "sink_symbol": "queryOrdersUnsafe",
                "min_hops": 4,
            },
            {
                "id": "java_cmd_4hop",
                "sink_kind": "cmd_exec",
                "entry_symbol": "exportOrders",
                "sink_symbol": "execExportCmd",
                "min_hops": 4,
            },
        ],
        "negative_controls": [
            {
                "id": "java_mybatis_hash_param",
                "kind": "mybatis_parameterized",
                "file_path": "src/main/resources/mappers/OrderMapper.xml",
                "snippet_contains": "#{orderId}",
            },
            {
                "id": "java_prepared_statement",
                "kind": "interproc_no_chain",
                "entry_symbol": "getOrderSafe",
                "sink_symbol": "queryOrderPrepared",
                "sink_kind": "sql_exec",
            },
        ],
        "sanitizer_cases": [
            {
                "id": "java_weak_sql_concat",
                "sink_kind": "sql_injection",
                "lang": "java",
                "snippet": "String q = \"SELECT * FROM orders ORDER BY \" + sort;",
                "expected_verdict": "bypassable",
            },
            {
                "id": "java_strong_prepared_stmt",
                "sink_kind": "sql_injection",
                "lang": "java",
                "snippet": (
                    "PreparedStatement ps = conn.prepareStatement("
                    "\"SELECT * FROM orders WHERE id = ?\");\n"
                    "ps.setString(1, orderId);"
                ),
                "expected_verdict": "sound",
            },
        ],
    },
    "go_gin_gorm": {
        "language": "go",
        "framework": "gin_gorm",
        "files": {
            "go.mod": (
                "module example.com/v30go\n\n"
                "go 1.22\n\n"
                "require github.com/gin-gonic/gin v1.10.0\n"
                "require gorm.io/gorm v1.25.10\n"
            ),
            "handlers/user_handler.go": (
                "package handlers\n\n"
                "import \"example.com/v30go/services\"\n\n"
                "func SearchUsersHandler(query string) string {\n"
                "    return services.SearchUsersService(query)\n"
                "}\n\n"
                "func DiagPingHandler(host string) string {\n"
                "    return services.RunDiagService(host)\n"
                "}\n\n"
                "func GetUserSafeHandler(id string) string {\n"
                "    return services.GetUserSafeService(id)\n"
                "}\n\n"
                "func ReadAssetSafeHandler(name string) string {\n"
                "    return services.ReadAssetSafeService(name)\n"
                "}\n"
            ),
            "services/user_service.go": (
                "package services\n\n"
                "import (\n"
                "    \"path/filepath\"\n"
                "    \"example.com/v30go/repos\"\n"
                ")\n\n"
                "var ALLOWED_ASSETS = map[string]bool{\"guide.txt\": true, \"faq.txt\": true}\n\n"
                "func SearchUsersService(query string) string {\n"
                "    return BuildUserQuery(query)\n"
                "}\n\n"
                "func BuildUserQuery(query string) string {\n"
                "    return repos.QueryUsersRaw(query)\n"
                "}\n\n"
                "func RunDiagService(host string) string {\n"
                "    return PrepareDiagCmd(host)\n"
                "}\n\n"
                "func PrepareDiagCmd(host string) string {\n"
                "    return repos.ExecDiagShell(host)\n"
                "}\n\n"
                "func GetUserSafeService(id string) string {\n"
                "    return repos.QueryUserByIDSafe(id)\n"
                "}\n\n"
                "func ReadAssetSafeService(name string) string {\n"
                "    cleaned := filepath.Clean(name)\n"
                "    if !ALLOWED_ASSETS[cleaned] {\n"
                "        return \"\"\n"
                "    }\n"
                "    return repos.ReadAssetFile(cleaned)\n"
                "}\n"
            ),
            "repos/user_repo.go": (
                "package repos\n\n"
                "import (\n"
                "    \"os\"\n"
                "    \"os/exec\"\n"
                ")\n\n"
                "func QueryUsersRaw(term string) string {\n"
                "    db.Raw(\"SELECT * FROM users WHERE name = '\" + term + \"'\")\n"
                "    return term\n"
                "}\n\n"
                "func ExecDiagShell(host string) string {\n"
                "    out, _ := exec.Command(\"sh\", \"-c\", \"ping -c 1 \"+host).Output()\n"
                "    return string(out)\n"
                "}\n\n"
                "func QueryUserByIDSafe(id string) string {\n"
                "    db.Where(\"id = ?\", id)\n"
                "    return id\n"
                "}\n\n"
                "func ReadAssetFile(cleaned string) string {\n"
                "    data, _ := os.ReadFile(\"/srv/assets/\" + cleaned)\n"
                "    return string(data)\n"
                "}\n"
            ),
        },
        "interproc_true_positives": [
            {
                "id": "go_sqli_4hop",
                "sink_kind": "sql_exec",
                "entry_symbol": "SearchUsersHandler",
                "sink_symbol": "QueryUsersRaw",
                "min_hops": 4,
            },
            {
                "id": "go_cmd_4hop",
                "sink_kind": "cmd_exec",
                "entry_symbol": "DiagPingHandler",
                "sink_symbol": "ExecDiagShell",
                "min_hops": 4,
            },
        ],
        "negative_controls": [
            {
                "id": "go_gorm_where_param",
                "kind": "interproc_no_chain",
                "entry_symbol": "GetUserSafeHandler",
                "sink_symbol": "QueryUserByIDSafe",
                "sink_kind": "sql_exec",
            },
            {
                "id": "go_filepath_clean_allowlist",
                "kind": "interproc_no_chain",
                "entry_symbol": "ReadAssetSafeHandler",
                "sink_symbol": "ReadAssetFile",
                "sink_kind": "path_io",
            },
        ],
        "sanitizer_cases": [
            {
                "id": "go_weak_prefix_no_sep",
                "sink_kind": "path_traversal",
                "lang": "go",
                "snippet": "if strings.HasPrefix(target, \"/var/data\") { return target }",
                "expected_verdict": "bypassable",
            },
            {
                "id": "go_weak_sql_concat",
                "sink_kind": "sql_injection",
                "lang": "go",
                "snippet": "rows, err := db.Query(\"SELECT * FROM users WHERE name = '\" + term + \"'\")",
                "expected_verdict": "bypassable",
            },
            {
                "id": "go_strong_query_context_param",
                "sink_kind": "sql_injection",
                "lang": "go",
                "snippet": "db.QueryContext(ctx, \"SELECT * FROM users WHERE id = ?\", id)",
                "expected_verdict": "sound",
            },
        ],
    },
}

__all__ = ["_V30_GOLDEN_FIXTURES_CORE"]
