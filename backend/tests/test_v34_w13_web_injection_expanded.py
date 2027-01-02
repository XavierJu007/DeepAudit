"""Tests for ShadowLens v34.0 Wave 13 expanded web injection semantic rules."""

from __future__ import annotations

import re
import time
from pathlib import Path

from app.services.audit_engine.vuln_db import OfflineVulnDbStore, scan_code_with_offline_db
from app.services.audit_engine.vuln_db.rules_packs import web_injection
from app.services.audit_engine.vuln_db.semantic_rules import scan_semantic_rules

_EXPECTED_V34_WEB_RULES = {
    "v34-web-nosql-where-injection",
    "v34-web-nosql-raw-dict-query",
    "v34-web-ldap-filter-injection",
    "v34-web-xpath-injection",
    "v34-web-crlf-header-injection",
    "v34-web-csv-formula-injection",
    "v34-web-redos-user-regex",
    "v34-web-ssrf-unvalidated-url",
    "v34-web-zip-slip-archive",
    "v34-web-sql-order-by-injection",
    "v34-web-postmessage-wildcard-origin",
    "v34-web-postmessage-missing-origin-check",
    "v34-web-markdown-raw-html-xss",
    "v34-web-html-email-injection",
}

_REQUIRED_KEYS = {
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


def _rules(hits: list[dict]) -> set[str]:
    return {h["rule_id"] for h in hits}


def test_v34_nosql_where_regex_and_raw_dict_rules():
    js_vuln = """
const mongoose = require("mongoose");
async function searchUsers(req, res) {
  const byWhere = await User.find({ $where: "this.name == '" + req.query.name + "'" });
  const byRegex = await User.find({ bio: { $regex: req.query.q } });
  const byBody = await User.findOne(req.body);
  const byNested = await User.findOne({ email: req.body.email });
  return { byWhere, byRegex, byBody, byNested };
}
"""
    js_hits = scan_semantic_rules("src/users.js", js_vuln, "javascript")
    assert {
        "v34-web-nosql-where-injection",
        "v34-web-nosql-raw-dict-query",
    }.issubset(_rules(js_hits))
    assert all(_REQUIRED_KEYS.issubset(h.keys()) for h in js_hits)

    py_vuln = """
from pymongo import MongoClient

def find_user(collection, request):
    a = collection.find({"$where": f"this.role == '{request.args['role']}'"})
    b = collection.find({"email": {"$regex": request.args["pattern"]}})
    c = collection.find_one(request.json)
    return a, b, c
"""
    py_hits = scan_semantic_rules("app/mongo_repo.py", py_vuln, "python")
    assert {
        "v34-web-nosql-where-injection",
        "v34-web-nosql-raw-dict-query",
    }.issubset(_rules(py_hits))

    js_safe = """
const mongoose = require("mongoose");
const { z } = require("zod");
const querySchema = z.object({ email: z.string().email() });
function escapeRegExp(s) {
  return s.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&");
}
async function searchUsersSafe(req) {
  const parsed = querySchema.parse(req.body);
  const a = await User.findOne({ email: String(req.body.email) });
  const b = await User.find({ bio: { $regex: escapeRegExp(req.query.q) } });
  const c = await User.find({ $where: "this.active === true" });
  return { parsed, a, b, c };
}
"""
    assert scan_semantic_rules("src/users_safe.js", js_safe, "javascript") == []

    py_safe = """
import re
from pymongo import MongoClient

def find_user_safe(collection, request):
    safe_pat = re.escape(request.args["pattern"])
    a = collection.find({"email": {"$regex": safe_pat}})
    b = collection.find_one({"email": str(request.json["email"])})
    return a, b
"""
    assert scan_semantic_rules("app/mongo_safe.py", py_safe, "python") == []


def test_v34_ldap_and_xpath_injection_rules():
    py_ldap_vuln = """
import ldap3

def lookup_user(conn, username):
    filt = f"(uid={username})"
    return conn.search("dc=example,dc=org", filt)
"""
    assert "v34-web-ldap-filter-injection" in _rules(
        scan_semantic_rules("app/ldap_auth.py", py_ldap_vuln, "python")
    )

    java_ldap_vuln = """
import javax.naming.directory.DirContext;

class LdapSvc {
    void searchUser(DirContext ctx, String user, SearchControls sc) throws Exception {
        ctx.search("ou=users,dc=example,dc=com", "(uid=" + user + ")", sc);
    }
}
"""
    assert "v34-web-ldap-filter-injection" in _rules(
        scan_semantic_rules("src/LdapSvc.java", java_ldap_vuln, "java")
    )

    cs_ldap_vuln = """
using System.DirectoryServices;

public class AdLookup {
    public SearchResult FindUser(DirectoryEntry entry, string username) {
        var ds = new DirectorySearcher(entry);
        ds.Filter = $"(sAMAccountName={username})";
        return ds.FindOne();
    }
}
"""
    assert "v34-web-ldap-filter-injection" in _rules(
        scan_semantic_rules("Services/AdLookup.cs", cs_ldap_vuln, "csharp")
    )

    py_ldap_safe = """
from ldap3.utils.conv import escape_filter_chars

def lookup_user_safe(conn, username):
    safe_user = escape_filter_chars(username)
    filt = f"(uid={safe_user})"
    return conn.search("dc=example,dc=org", filt)
"""
    assert scan_semantic_rules("app/ldap_safe.py", py_ldap_safe, "python") == []

    java_ldap_safe = """
import javax.naming.directory.DirContext;

class LdapSvcSafe {
    void searchUser(DirContext ctx, String user, SearchControls sc) throws Exception {
        ctx.search("ou=users,dc=example,dc=com", "(uid={0})", new Object[]{user}, sc);
    }
}
"""
    assert scan_semantic_rules("src/LdapSvcSafe.java", java_ldap_safe, "java") == []

    py_regex_in_ldap_file = '''
import re
import ldap3

def check_filter_literal(args_str: str) -> bool:
    return bool(re.search(r"""\\bfilter\\s*=\\s*\\w+""", args_str))
'''
    assert scan_semantic_rules("app/ldap_helper.py", py_regex_in_ldap_file, "python") == []

    # XPath positive & negative controls
    py_xpath_vuln = """
from lxml import etree

def find_node(tree, username):
    return tree.xpath(f"//users/user[name='{username}']")
"""
    assert "v34-web-xpath-injection" in _rules(
        scan_semantic_rules("app/xml_repo.py", py_xpath_vuln, "python")
    )

    java_xpath_vuln = """
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;

class XmlRepo {
    String find(Object doc, String name) throws Exception {
        XPath xp = XPathFactory.newInstance().newXPath();
        return xp.evaluate("//user[name='" + name + "']/secret", doc);
    }
}
"""
    assert "v34-web-xpath-injection" in _rules(
        scan_semantic_rules("src/XmlRepo.java", java_xpath_vuln, "java")
    )

    py_xpath_safe = """
from lxml import etree

def find_node_safe(tree, username):
    return tree.xpath("//users/user[name=$name]", name=username)
"""
    assert scan_semantic_rules("app/xml_safe.py", py_xpath_safe, "python") == []

    java_xpath_safe = """
import javax.xml.xpath.XPath;
import javax.xml.xpath.XPathFactory;

class XmlRepoSafe {
    String find(Object doc, XPathVariableResolver resolver) throws Exception {
        XPath xp = XPathFactory.newInstance().newXPath();
        xp.setXPathVariableResolver(resolver);
        return xp.evaluate("//user[name=$name]/secret", doc);
    }
}
"""
    assert scan_semantic_rules("src/XmlRepoSafe.java", java_xpath_safe, "java") == []


def test_v34_crlf_and_csv_formula_injection_rules():
    py_crlf_vuln = """
def set_session_cookie(response, request):
    response.headers["Set-Cookie"] = f"sid={request.args['sid']}"
    response.headers["Location"] = request.args["next"]
    return response
"""
    assert "v34-web-crlf-header-injection" in _rules(
        scan_semantic_rules("app/headers.py", py_crlf_vuln, "python")
    )

    js_crlf_vuln = """
function redirectNext(req, res) {
  res.setHeader("Location", req.query.next);
  add_header("Set-Cookie", "pref=" + req.query.pref);
}
"""
    js_crlf_hits = scan_semantic_rules("src/headers.js", js_crlf_vuln, "javascript")
    assert "v34-web-crlf-header-injection" in _rules(js_crlf_hits)
    assert len(js_crlf_hits) == 2

    py_crlf_safe = """
from urllib.parse import quote

def set_session_cookie_safe(response, request):
    sid = request.args["sid"].replace("\\r", "").replace("\\n", "")
    response.headers["Set-Cookie"] = f"sid={sid}"
    response.headers["Location"] = quote(request.args["next"], safe="/:")
    response.headers["X-Frame-Options"] = "DENY"
    return response
"""
    assert scan_semantic_rules("app/headers_safe.py", py_crlf_safe, "python") == []

    js_crlf_safe = """
function redirectSafe(req, res) {
  const safeNext = String(req.query.next || "/").replace(/[\\r\\n]/g, "");
  res.setHeader("Location", safeNext);
  res.setHeader("Cache-Control", "no-store");
}
"""
    assert scan_semantic_rules("src/headers_safe.js", js_crlf_safe, "javascript") == []

    # CSV formula injection positive & negative controls
    py_csv_vuln = """
import csv

def export_users(rows, fh):
    writer = csv.writer(fh)
    writer.writerow(["ID", "Email", "Note"])
    for row in rows:
        if row["status"] == "active":
            writer.writerow([row["id"], row["email"], row["note"]])
"""
    csv_hits = scan_semantic_rules("app/export_csv.py", py_csv_vuln, "python")
    assert _rules(csv_hits) == {"v34-web-csv-formula-injection"}
    assert [h["line"] for h in csv_hits] == [9]

    py_csv_safe = """
import csv

def _escape_cell(val):
    text = str(val)
    if text and text[0] in ("=", "+", "-", "@"):
        return "'" + text
    return text

def export_users_safe(rows, fh):
    writer = csv.writer(fh)
    writer.writerow(["ID", "Email", "Note"])
    for row in rows:
        writer.writerow([_escape_cell(row["id"]), _escape_cell(row["email"])])
"""
    assert scan_semantic_rules("app/export_csv_safe.py", py_csv_safe, "python") == []


def test_v34_redos_ssrf_and_zip_slip_rules():
    py_redos_vuln = """
import re

def filter_logs(request, lines):
    pat = request.args.get("pattern", "")
    rx = re.compile(pat)
    return [ln for ln in lines if rx.search(ln)]
"""
    assert "v34-web-redos-user-regex" in _rules(
        scan_semantic_rules("app/search.py", py_redos_vuln, "python")
    )

    js_redos_vuln = """
function matchItems(req, items) {
  const rx = new RegExp(req.query.q, "i");
  return items.filter((item) => rx.test(item));
}
"""
    assert "v34-web-redos-user-regex" in _rules(
        scan_semantic_rules("src/search.js", js_redos_vuln, "javascript")
    )

    py_redos_safe = '''
import re

_SENSITIVE_FIELD_NAMES = "role|is_admin|balance"
_JWT_ALG_RE = re.compile(r"""["'](HS256|RS256)["']""")
_FIELDS_RE = re.compile(rf"\\b(?:{_SENSITIVE_FIELD_NAMES})\\b")

def filter_logs_safe(request, lines):
    pat = request.args.get("pattern", "")
    rx = re.compile(re.escape(pat))
    strict = re.compile(r"^[a-z0-9_-]{1,32}$")
    return [ln for ln in lines if rx.search(ln) and strict.match(ln)]
'''
    assert scan_semantic_rules("app/search_safe.py", py_redos_safe, "python") == []

    js_redos_safe = """
function matchItemsSafe(req, items) {
  const safe = String(req.query.q || "").replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&");
  const rx = new RegExp(safe, "i");
  const inlineRx = new RegExp(`(${req.query.q.replace(/[.*+?^${}()|[\\]\\\\]/g, "\\\\$&")})`, "gi");
  return items.filter((item) => rx.test(item) || inlineRx.test(item));
}
"""
    assert scan_semantic_rules("src/search_safe.js", js_redos_safe, "javascript") == []

    # SSRF across Python, JS, Go
    py_ssrf_vuln = """
import urllib.request
import requests

def fetch_webhook(target_url):
    a = urllib.request.urlopen(target_url)
    b = requests.get(target_url, timeout=5)
    return a, b
"""
    ssrf_hits = scan_semantic_rules("app/webhook.py", py_ssrf_vuln, "python")
    assert _rules(ssrf_hits) == {"v34-web-ssrf-unvalidated-url"}
    assert {h["line"] for h in ssrf_hits} == {6, 7}

    js_ssrf_vuln = """
import axios from "axios";
export async function proxy(req) {
  return axios.get(req.query.url);
}
"""
    assert "v34-web-ssrf-unvalidated-url" in _rules(
        scan_semantic_rules("src/proxy.ts", js_ssrf_vuln, "typescript")
    )

    go_ssrf_vuln = """
package proxy
import "net/http"

func FetchTarget(target string) (*http.Response, error) {
    return http.Get(target)
}
"""
    assert "v34-web-ssrf-unvalidated-url" in _rules(
        scan_semantic_rules("proxy/client.go", go_ssrf_vuln, "go")
    )

    py_ssrf_safe = """
import ipaddress
from urllib.parse import urlparse
import requests

ALLOWED_HOSTS = {"api.example.com"}

def fetch_webhook_safe(target_url, item_id):
    parsed = urlparse(target_url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked host")
    ip = ipaddress.ip_address("93.184.216.34")
    if ip.is_private or ip.is_loopback:
        raise ValueError("blocked ip")
    a = requests.get(target_url, timeout=5)
    b = requests.get(f"https://api.example.com/v1/items/{item_id}")
    return a, b
"""
    assert scan_semantic_rules("app/webhook_safe.py", py_ssrf_safe, "python") == []

    ts_ssrf_relative_safe = """
import axios from "axios";
export async function loadClientSafe(id: string) {
  const a = await fetch(`/api/users/${id}`);
  const b = await fetch("/api/users/" + encodeURIComponent(id));
  const c = await axios.get(`/api/tasks/${id}`);
  return { a, b, c };
}
"""
    assert scan_semantic_rules("src/api_client.ts", ts_ssrf_relative_safe, "typescript") == []

    ts_ssrf_proto_rel_vuln = """
export async function fetchProtoRel(host: string) {
  return fetch(`//${host}/secret`);
}
"""
    assert "v34-web-ssrf-unvalidated-url" in _rules(
        scan_semantic_rules("src/proto_rel.ts", ts_ssrf_proto_rel_vuln, "typescript")
    )

    # ZIP-slip across Python and Java
    py_zip_vuln = """
import zipfile
import tarfile

def unpack_bad(zip_path, tar_path, dest):
    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(dest)
    with tarfile.open(tar_path) as tf:
        tf.extractall(dest)
"""
    zip_hits = scan_semantic_rules("app/unpack.py", py_zip_vuln, "python")
    assert _rules(zip_hits) == {"v34-web-zip-slip-archive"}
    assert len(zip_hits) == 2

    java_zip_vuln = """
import java.io.File;
import java.util.zip.ZipEntry;

class Unpack {
    File resolveEntry(File destDir, ZipEntry entry) {
        return new File(destDir, entry.getName());
    }
}
"""
    assert "v34-web-zip-slip-archive" in _rules(
        scan_semantic_rules("src/Unpack.java", java_zip_vuln, "java")
    )

    py_zip_safe = """
import os
import zipfile
import tarfile
from pathlib import Path

def unpack_safe(zip_path, tar_path, dest):
    base = Path(dest).resolve()
    with zipfile.ZipFile(zip_path) as zf:
        for member in zf.namelist():
            target = (base / member).resolve()
            if not target.is_relative_to(base):
                raise ValueError("zip slip")
        zf.extractall(dest)
    with tarfile.open(tar_path) as tf:
        tf.extractall(dest, filter="data")
"""
    assert scan_semantic_rules("app/unpack_safe.py", py_zip_safe, "python") == []

    java_zip_safe = """
import java.io.File;
import java.util.zip.ZipEntry;

class UnpackSafe {
    File resolveEntry(File destDir, ZipEntry entry) throws Exception {
        File out = new File(destDir, entry.getName());
        if (!out.getCanonicalPath().startsWith(destDir.getCanonicalPath() + File.separator)) {
            throw new SecurityException("Zip Slip");
        }
        return out;
    }
}
"""
    assert scan_semantic_rules("src/UnpackSafe.java", java_zip_safe, "java") == []


def test_v34_sql_order_by_postmessage_markdown_and_email_rules():
    py_order_vuln = """
def list_items(cur, sort_col, limit_val):
    sql = f"SELECT id, title FROM items ORDER BY {sort_col} LIMIT {limit_val}"
    cur.execute(sql)
    return cur.fetchall()
"""
    assert "v34-web-sql-order-by-injection" in _rules(
        scan_semantic_rules("app/items.py", py_order_vuln, "python")
    )

    js_order_vuln = """
function listOrders(db, req) {
  const q = `SELECT id FROM orders GROUP BY ${req.query.group} ORDER BY ${req.query.sort}`;
  return db.query(q);
}
"""
    assert "v34-web-sql-order-by-injection" in _rules(
        scan_semantic_rules("src/orders.ts", js_order_vuln, "typescript")
    )

    py_order_safe = """
ALLOWED_SORT_COLS = {"created": "created_at", "title": "title"}
ALLOWED = {"name": "name"}

def list_items_safe(cur, sort_key, raw_limit, rel):
    col = ALLOWED_SORT_COLS.get(sort_key, "created_at")
    lim = int(raw_limit)
    sql = f"SELECT id, title FROM items ORDER BY {col} LIMIT {lim}"
    cur.execute(sql)
    col2 = ALLOWED[sort_key]
    cur.execute(f"SELECT * FROM t ORDER BY {col2}")
    if len(rel) > 100:
        raise ValueError(f"File exceeds readable size limit: {rel}")
    return cur.fetchall()
"""
    assert scan_semantic_rules("app/items_safe.py", py_order_safe, "python") == []

    ts_i18n_safe = """
export const SYSTEM_COPY = {
  hint: "Effective limit: {{limit}} tokens per request; offset: {{offset}}",
};
"""
    assert scan_semantic_rules("src/system.ts", ts_i18n_safe, "typescript") == []

    # postMessage wildcard + missing origin check
    js_pm_vuln = """
export function sendToken(popup, token) {
  popup.postMessage({ token }, "*");
}
window.addEventListener("message", (event) => {
  document.getElementById("msg").textContent = event.data;
});
"""
    pm_hits = scan_semantic_rules("src/bridge.ts", js_pm_vuln, "typescript")
    assert {
        "v34-web-postmessage-wildcard-origin",
        "v34-web-postmessage-missing-origin-check",
    }.issubset(_rules(pm_hits))

    js_pm_safe = """
const ALLOWED_ORIGINS = new Set(["https://app.example.com"]);
export function sendTokenSafe(popup, token) {
  popup.postMessage({ token }, "https://app.example.com");
}
window.addEventListener("message", (event) => {
  if (!ALLOWED_ORIGINS.has(event.origin)) return;
  document.getElementById("msg").textContent = event.data;
});
"""
    assert scan_semantic_rules("src/bridge_safe.ts", js_pm_safe, "typescript") == []

    # Markdown raw HTML & HTML email injection
    js_md_vuln = """
import MarkdownIt from "markdown-it";
import { marked } from "marked";

export function renderComment(rawMd) {
  const md = new MarkdownIt({ html: true });
  return md.render(rawMd) + marked.parse(rawMd);
}
"""
    assert "v34-web-markdown-raw-html-xss" in _rules(
        scan_semantic_rules("src/markdown.ts", js_md_vuln, "typescript")
    )

    js_md_safe = """
import MarkdownIt from "markdown-it";
import DOMPurify from "dompurify";

export function renderCommentSafe(rawMd) {
  const md = new MarkdownIt({ html: true });
  return DOMPurify.sanitize(md.render(rawMd));
}
"""
    assert scan_semantic_rules("src/markdown_safe.ts", js_md_safe, "typescript") == []

    py_email_vuln = """
from email.mime.text import MIMEText

def build_invite(user_name):
    return MIMEText(f"<h1>Welcome {user_name}</h1>", "html")
"""
    assert "v34-web-html-email-injection" in _rules(
        scan_semantic_rules("app/mailer.py", py_email_vuln, "python")
    )

    py_email_safe = """
import html
from email.mime.text import MIMEText

def build_invite_safe(user_name):
    safe_name = html.escape(user_name)
    return MIMEText(f"<h1>Welcome {safe_name}</h1>", "html")
"""
    assert scan_semantic_rules("app/mailer_safe.py", py_email_safe, "python") == []


def test_v34_all_14_rules_registered_exports_preserved_and_scanner_integration(tmp_path: Path):
    # Ensure exports required by semantic_rules.py remain intact.
    assert callable(web_injection._scan_csharp)
    assert callable(web_injection._scan_graphql)
    assert callable(web_injection._scan_web_injection)

    # Verify every expected rule ID fires cleanly via scanner pipeline too.
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "app.py").write_text(
        "\n".join(
            [
                "import csv, ldap3, re, zipfile, urllib.request",
                "from email.mime.text import MIMEText",
                "def handler(request, tree, conn, fh, dest, sort_col):",
                '    conn.search("dc=x,dc=y", f"(uid={request.args[\'u\']})")',
                "    tree.xpath(f\"//u[id={request.args['id']}]\")",
                "    urllib.request.urlopen(request.args['url'])",
                "    re.compile(request.args['re'])",
                "    zipfile.ZipFile('a.zip').extractall(dest)",
                "    csv.writer(fh).writerow([request.args['cell']])",
                '    sql = f"SELECT * FROM items ORDER BY {sort_col}"',
                '    return MIMEText(f"<p>{request.args[\'name\']}</p>", "html"), sql',
            ]
        ),
        encoding="utf-8",
    )
    (proj / "web.ts").write_text(
        "\n".join(
            [
                'import MarkdownIt from "markdown-it";',
                "export async function run(req: any, res: any, win: any, User: any) {",
                '  await User.find({ $where: "this.x == " + req.query.x });',
                "  await User.findOne(req.body);",
                '  res.setHeader("Location", req.query.next);',
                '  win.postMessage(req.body, "*");',
                '  window.addEventListener("message", (e) => { eval(e.data); });',
                "  const md = new MarkdownIt({ html: true });",
                "  return md.render(req.body.md);",
                "}",
            ]
        ),
        encoding="utf-8",
    )
    (proj / "tests").mkdir()
    (proj / "tests" / "test_ignored.py").write_text(
        "import zipfile\nzipfile.ZipFile('x.zip').extractall('/tmp')\n",
        encoding="utf-8",
    )

    store = OfflineVulnDbStore(data_dir=tmp_path / "store")
    hits = scan_code_with_offline_db(proj, store=store)
    found_v34 = {h["rule_id"] for h in hits if str(h.get("rule_id", "")).startswith("v34-web-")}
    assert found_v34 == _EXPECTED_V34_WEB_RULES
    assert not any(h["file_path"] == "tests/test_ignored.py" for h in hits)


def test_v34_web_injection_64kb_redos_latency():
    # Adversarial 64KB non-matching and near-miss inputs across all rule families.
    chunks = [
        'const safe_0 = "SELECT id FROM items ORDER BY created_at LIMIT 10";\n',
        'const msg_1 = "addEventListener message postMessage origin";\n',
        'const nosql_2 = { "$where": "this.ok", "$regex": "abc" };\n',
        'const ldap_3 = "(uid=alice)" + " " + "(cn=bob)";\n',
        'const hdr_4 = headers["Cache-Control"] = "public";\n',
        'const md_5 = new RegExp("^[a-z0-9]+$");\n',
    ]
    payload = ("".join(chunks) * 300)[:65536]
    # Single 64KB line with repeated delimiters, parens, quotes, and SQL clauses.
    single_line_64k = ("func(" + "'a', " * 40 + "x) " + "ORDER BY col ").ljust(65536, "a")

    lines_multi = payload.splitlines()
    lines_single = [single_line_64k]

    for lang, ext in (("python", "py"), ("typescript", "ts"), ("java", "java")):
        multi_runs: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            out_multi: list[dict] = []
            web_injection._scan_web_injection(
                f"src/perf.{ext}",
                payload,
                lines_multi,
                lines_multi,
                lang,
                out_multi,
                set(),
            )
            assert out_multi == []
            multi_runs.append((time.perf_counter() - t0) * 1000.0)
        best_multi = min(multi_runs)
        assert best_multi < 50.0, f"{lang} 64KB multiline took {best_multi:.2f}ms"
        assert scan_semantic_rules(f"src/perf.{ext}", payload, lang) == []

        single_runs: list[float] = []
        for _ in range(3):
            t1 = time.perf_counter()
            web_injection._scan_web_injection(
                f"src/single.{ext}",
                single_line_64k,
                lines_single,
                lines_single,
                lang,
                [],
                set(),
            )
            single_runs.append((time.perf_counter() - t1) * 1000.0)
        best_single = min(single_runs)
        assert best_single < 50.0, f"{lang} 64KB single-line took {best_single:.2f}ms"

    # Explicit punctuation-flood ReDoS regression (e.g. 64KB '[' for _CSV_SAFE_RE).
    punct_64k = ("[" * 65500, "(" * 65500, " " * 65500, '"' * 65500)
    for name in dir(web_injection):
        val = getattr(web_injection, name)
        if isinstance(val, re.Pattern):
            for flood in punct_64k:
                runs: list[float] = []
                for _ in range(3):
                    ts = time.perf_counter()
                    val.search(flood)
                    runs.append((time.perf_counter() - ts) * 1000.0)
                best_re = min(runs)
                assert best_re < 50.0, f"{name} took {best_re:.2f}ms on 64KB flood"
