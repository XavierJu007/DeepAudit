"""Tests for ShadowLens v26 expanded IaC, semantic SAST rules, and offline knowledge cards."""

from __future__ import annotations

import json
import re
from pathlib import Path

from app.services.audit_engine.vuln_db import OfflineVulnDbStore, scan_code_with_offline_db
from app.services.audit_engine.vuln_db.iac_secrets import scan_iac_and_secrets
from app.services.audit_engine.vuln_db.semantic_rules import scan_semantic_rules


def _rules(hits: list[dict]) -> set[str]:
    return {h["rule_id"] for h in hits}


# ---------------------------------------------------------------------------
# 1. IaC expansion (16 new non-duplicate enterprise rules + negative controls)
# ---------------------------------------------------------------------------


def test_v26_k8s_rules_positive_and_negative_controls(tmp_path: Path):
    vuln_k8s = tmp_path / "vuln.yaml"
    vuln_k8s.write_text(
        """apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: super-admin
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      automountServiceAccountToken: true
      volumes:
        - name: dockersock
          hostPath:
            path: /var/run/docker.sock
        - name: hostetc
          hostPath:
            path: /etc/kubernetes
        - name: hostproc
          hostPath:
            path: /proc
        - name: hostroot
          hostPath:
            path: /
      containers:
        - name: app
          image: myapp:1.0
          securityContext:
            capabilities:
              add: ["SYS_ADMIN", "NET_ADMIN"]
        - name: sidecar
          image: sidecar:1.0
          securityContext:
            readOnlyRootFilesystem: false
            capabilities:
              add:
                - ALL
""",
        encoding="utf-8",
    )
    iac_vuln, _ = scan_iac_and_secrets(tmp_path, ["vuln.yaml"])
    assert {
        "iac-k8s-rbac-wildcard",
        "iac-k8s-hostpath-sensitive",
        "iac-k8s-dangerous-capability",
        "iac-k8s-automount-sa-token",
        "iac-k8s-readonly-root-fs",
    }.issubset(_rules(iac_vuln))

    safe_k8s = tmp_path / "safe.yaml"
    safe_k8s.write_text(
        """apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: pod-reader
rules:
  - apiGroups: [""]
    resources: ["pods", "services"]
    verbs: ["get", "list", "watch"]
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-safe
spec:
  template:
    spec:
      automountServiceAccountToken: false
      serviceAccountName: web-sa
      volumes:
        - name: cache
          emptyDir: {}
      containers:
        - name: app
          image: myapp:1.0.2
          securityContext:
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
              add: ["NET_BIND_SERVICE"]
""",
        encoding="utf-8",
    )
    iac_safe, _ = scan_iac_and_secrets(tmp_path, ["safe.yaml"])
    assert iac_safe == []


def test_v26_k8s_default_sa_without_false_fires_and_custom_sa_passes(tmp_path: Path):
    default_sa = tmp_path / "default_sa.yaml"
    default_sa.write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: app
spec:
  serviceAccountName: default
  containers:
    - name: app
      image: app:1.0
      securityContext:
        readOnlyRootFilesystem: true
""",
        encoding="utf-8",
    )
    iac_hits, _ = scan_iac_and_secrets(tmp_path, ["default_sa.yaml"])
    assert _rules(iac_hits) == {"iac-k8s-automount-sa-token"}

    custom_sa = tmp_path / "custom_sa.yaml"
    custom_sa.write_text(
        """apiVersion: v1
kind: Pod
metadata:
  name: app
spec:
  serviceAccountName: dedicated-reader
  containers:
    - name: app
      image: app:1.0
      securityContext:
        readOnlyRootFilesystem: true
""",
        encoding="utf-8",
    )
    iac_safe, _ = scan_iac_and_secrets(tmp_path, ["custom_sa.yaml"])
    assert iac_safe == []


def test_v26_terraform_rules_positive_and_negative_controls(tmp_path: Path):
    vuln_tf = tmp_path / "vuln.tf"
    vuln_tf.write_text(
        """
data "aws_iam_policy_document" "admin" {
  statement {
    effect    = "Allow"
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "mixed_json" {
  policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Deny",
      "Action": "*",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "s3:*",
      "Resource": "*"
    }
  ]
}
EOF
}

resource "aws_db_instance" "prod" {
  publicly_accessible = true
  storage_encrypted   = true
}

resource "aws_instance" "app" {
  metadata_options {
    http_tokens = "optional"
  }
  root_block_device {
    encrypted = false
  }
}

resource "aws_ebs_volume" "data" {
  encrypted = false
}

resource "aws_kms_key" "cmk" {
  enable_key_rotation = false
}

resource "google_storage_bucket_iam_binding" "public" {
  bucket  = "assets"
  role    = "roles/storage.objectViewer"
  members = ["allUsers"]
}

resource "azurerm_storage_container" "blobs" {
  name                  = "uploads"
  container_access_type = "container"
}
""",
        encoding="utf-8",
    )
    iac_vuln, _ = scan_iac_and_secrets(tmp_path, ["vuln.tf"])
    assert {
        "iac-tf-iam-wildcard",
        "iac-tf-rds-public",
        "iac-tf-imdsv2-disabled",
        "iac-tf-ebs-unencrypted",
        "iac-tf-kms-disabled",
        "iac-tf-public-gcs",
        "iac-tf-public-azure-blob",
    }.issubset(_rules(iac_vuln))
    # Deny statement in mixed_json (line 17-18) must NOT be flagged as IAM wildcard.
    iam_lines = {h["line"] for h in iac_vuln if h["rule_id"] == "iac-tf-iam-wildcard"}
    assert 17 not in iam_lines and 18 not in iam_lines
    assert 23 in iam_lines

    safe_tf = tmp_path / "safe.tf"
    safe_tf.write_text(
        """
data "aws_iam_policy_document" "scoped" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject"]
    resources = ["arn:aws:s3:::private-bucket/*"]
  }
  statement {
    effect    = "Deny"
    actions   = ["*"]
    resources = ["*"]
  }
}

resource "aws_db_instance" "prod" {
  publicly_accessible = false
  storage_encrypted   = true
}

resource "aws_instance" "app" {
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted = true
  }
}

resource "aws_ebs_volume" "data" {
  encrypted = true
}

resource "aws_kms_key" "cmk" {
  enable_key_rotation = true
  is_enabled          = true
}

resource "google_storage_bucket_iam_binding" "priv" {
  bucket  = "assets"
  role    = "roles/storage.objectViewer"
  members = ["group:eng@example.org"]
}

resource "azurerm_storage_container" "blobs" {
  name                  = "uploads"
  container_access_type = "private"
}
""",
        encoding="utf-8",
    )
    iac_safe, _ = scan_iac_and_secrets(tmp_path, ["safe.tf"])
    assert iac_safe == []


def test_v26_dockerfile_and_gha_rules_positive_and_negative_controls(tmp_path: Path):
    fake_pw = "ProdDbPass_9911223344"
    (tmp_path / "Dockerfile.vuln").write_text(
        f"""FROM python:3.12-slim
ARG DB_PASSWORD="{fake_pw}"
ENV API_KEY=sk_static_demo_value_12345
RUN chmod -R 777 /app
USER appuser
""",
        encoding="utf-8",
    )
    (tmp_path / "Dockerfile.safe").write_text(
        """FROM python:3.12-slim
ARG DB_PASSWORD
ENV API_KEY=$RUNTIME_API_KEY
ENV APP_TOKEN=""
RUN chmod 755 /app
USER appuser
""",
        encoding="utf-8",
    )
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "vuln.yml").write_text(
        """name: ci
permissions: write-all
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: thirdparty/tool@main
""",
        encoding="utf-8",
    )
    (wf_dir / "safe.yml").write_text(
        """name: ci
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: ./.github/actions/local-build
      - uses: docker://alpine:3.19
""",
        encoding="utf-8",
    )

    iac_vuln, _ = scan_iac_and_secrets(
        tmp_path, ["Dockerfile.vuln", ".github/workflows/vuln.yml"]
    )
    assert {
        "iac-docker-env-secret",
        "iac-docker-chmod-777",
        "iac-gha-permissions-write-all",
        "iac-gha-unpinned-action",
    }.issubset(_rules(iac_vuln))
    # Hardcoded Dockerfile secret value must be redacted in snippet.
    assert fake_pw not in json.dumps(iac_vuln)
    assert "sk_static_demo_value_12345" not in json.dumps(iac_vuln)

    iac_safe, _ = scan_iac_and_secrets(
        tmp_path, ["Dockerfile.safe", ".github/workflows/safe.yml"]
    )
    assert iac_safe == []


# ---------------------------------------------------------------------------
# 2. C# / .NET semantic rules (10 rules + negative controls)
# ---------------------------------------------------------------------------


def test_v26_csharp_semantic_rules_positive_and_negative_controls():
    cs_vuln = r'''
using System.Diagnostics;
using System.Xml;

[ApiController]
public class AdminController
{
    public object BadDeser(Stream s, string json)
    {
        var bf = new BinaryFormatter();
        var los = new LosFormatter();
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        return bf.Deserialize(s);
    }

    public void BadSql(string id, SqlConnection conn, MyDbContext db)
    {
        var cmd = new SqlCommand($"SELECT * FROM Users WHERE Id = {id}", conn);
        db.Users.FromSqlRaw("SELECT * FROM Users WHERE Name = '" + id + "'");
    }

    public void BadXml(Stream s)
    {
        var doc = new XmlDocument();
        doc.Load(s);
        var reader = new XmlTextReader(s);
    }

    public void BadProcess(string arg)
    {
        Process.Start("cmd.exe", "/c " + arg);
    }

    public string BadHtml(string userComment)
    {
        return Html.Raw(userComment);
    }

    public HttpClientHandler BadTls()
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => true;
        return h;
    }

    [AllowAnonymous]
    public IActionResult DeleteAdminUser(int id)
    {
        return Ok();
    }
}
'''
    hits = scan_semantic_rules("Controllers/AdminController.cs", cs_vuln, "csharp")
    assert {
        "sem-csharp-binary-formatter",
        "sem-csharp-legacy-deserializer",
        "sem-csharp-newtonsoft-typename-handling",
        "sem-csharp-sql-command-injection",
        "sem-csharp-ef-fromsqlraw-injection",
        "sem-csharp-xxe-xml-parser",
        "sem-csharp-process-shell-injection",
        "sem-csharp-html-raw-xss",
        "sem-csharp-tls-cert-bypass",
        "sem-csharp-allow-anonymous-sensitive",
    }.issubset(_rules(hits))

    # Alias handling ("cs" / empty lang with .cs suffix) works seamlessly.
    assert scan_semantic_rules("Controllers/AdminController.cs", cs_vuln, "cs")
    assert scan_semantic_rules("Controllers/AdminController.cs", cs_vuln, "")

    cs_safe = r'''
using System.Diagnostics;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Xml;

public class SafeController
{
    public OrderDto GoodDeser(string json)
    {
        var settings = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
        return JsonSerializer.Deserialize<OrderDto>(json);
    }

    public void GoodSql(int id, SqlConnection conn, MyDbContext db)
    {
        var cmd = new SqlCommand(@"SELECT * FROM Users WHERE Id = @id", conn);
        cmd.Parameters.AddWithValue("@id", id);
        db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Id = {id}");
    }

    public void GoodXml(Stream s)
    {
        var doc = new XmlDocument { XmlResolver = null };
        var reader = new XmlTextReader(s) { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
    }

    public void GoodProcess(string target)
    {
        var psi = new ProcessStartInfo { FileName = "git", UseShellExecute = false };
        psi.ArgumentList.Add(target);
        Process.Start(psi);
    }

    public string GoodHtml(string userComment)
    {
        return Html.Raw(HtmlEncoder.Default.Encode(userComment));
    }

    public HttpClientHandler GoodTls()
    {
        var h = new HttpClientHandler();
        h.ServerCertificateCustomValidationCallback = (m, c, ch, e) => e == SslPolicyErrors.None;
        return h;
    }

    [AllowAnonymous]
    public IActionResult Login(LoginDto req)
    {
        return Ok();
    }
}
'''
    assert scan_semantic_rules("Controllers/SafeController.cs", cs_safe, "csharp") == []


# ---------------------------------------------------------------------------
# 3. GraphQL semantic rules (5 rules + negative controls)
# ---------------------------------------------------------------------------


def test_v26_graphql_semantic_rules_positive_and_negative_controls():
    gql_js_vuln = """
import { ApolloServer } from "@apollo/server";
const resolvers = {
  Mutation: {
    deleteAccount: async (_, { id }, ctx) => {
      return db.query(`DELETE FROM accounts WHERE id = ${id}`);
    },
  },
};
export const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: true,
  playground: true,
});
"""
    hits = scan_semantic_rules("src/graphql.ts", gql_js_vuln, "typescript")
    assert {
        "sem-graphql-introspection-enabled",
        "sem-graphql-playground-prod",
        "sem-graphql-missing-depth-limit",
        "sem-graphql-unauthenticated-mutation",
        "sem-graphql-resolver-sqli",
    }.issubset(_rules(hits))

    gql_js_safe = """
import { ApolloServer } from "@apollo/server";
import depthLimit from "graphql-depth-limit";
const resolvers = {
  Mutation: {
    deleteAccount: async (_, { id }, ctx) => {
      if (!ctx.user) throw new AuthenticationError("login required");
      return db.query("DELETE FROM accounts WHERE id = $1 AND owner_id = $2", [id, ctx.user.id]);
    },
  },
};
export const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV !== "production",
  playground: process.env.NODE_ENV !== "production",
  validationRules: [depthLimit(5)],
});
"""
    assert scan_semantic_rules("src/graphql_safe.ts", gql_js_safe, "typescript") == []


# ---------------------------------------------------------------------------
# 4. MCP / AI Agent / LLM security rules (10 rules + negative controls)
# ---------------------------------------------------------------------------


def test_v26_mcp_llm_agent_rag_rules_positive_and_negative_controls():
    mcp_vuln = '''
@mcp.tool()
def run_diag(cmd: str) -> str:
    return subprocess.check_output(cmd, shell=True).decode()

@mcp.tool()
def calc(expr: str):
    return eval(expr)

@mcp.resource("file://{path}")
def read_doc(path: str) -> str:
    return open(os.path.join(BASE_DIR, path)).read()

@mcp.tool()
def fetch_url(url: str) -> str:
    return httpx.get(url).text
'''
    mcp_hits = scan_semantic_rules("app/mcp_server.py", mcp_vuln, "python")
    assert {
        "sem-mcp-tool-command-injection",
        "sem-mcp-tool-code-exec",
        "sem-mcp-resource-path-traversal",
        "sem-agent-fetch-ssrf",
    }.issubset(_rules(mcp_hits))

    mcp_safe = '''
import ipaddress
from urllib.parse import urlparse

@mcp.tool()
def run_diag_safe() -> str:
    return subprocess.run(["uname", "-a"], shell=False, capture_output=True).stdout.decode()

@mcp.tool()
def parse_payload(raw: str):
    return json.loads(raw)

@mcp.resource("file://{path}")
def read_doc_safe(path: str) -> str:
    target = (BASE_DIR / path).resolve()
    if not target.is_relative_to(BASE_DIR):
        raise ValueError("path traversal blocked")
    return open(target).read()

@mcp.tool()
def fetch_url_safe(url: str) -> str:
    host = urlparse(url).hostname
    ip = ipaddress.ip_address(resolve_ip(host))
    if ip.is_private or ip.is_loopback or ip.is_link_local:
        raise ValueError("blocked private ip")
    return httpx.get(url).text
'''
    assert scan_semantic_rules("app/mcp_safe.py", mcp_safe, "python") == []

    llm_vuln = '''
def ask_agent(user_input: str, tenant_id: str, cur, vector_store):
    messages = [{"role": "system", "content": f"You help with: {user_input}"}]
    llm_output = client.chat.completions.create(model="gpt", messages=messages).choices[0].message.content
    eval(llm_output)
    os.system(llm_output)
    cur.execute(llm_output)
    docs = vector_store.similarity_search(user_input, k=5)
    return Markup(llm_output)
'''
    llm_hits = scan_semantic_rules("app/agent.py", llm_vuln, "python")
    assert {
        "sem-llm-prompt-injection-system",
        "sem-llm-output-code-exec",
        "sem-llm-output-shell-injection",
        "sem-llm-output-sqli",
        "sem-llm-output-html-xss",
        "sem-rag-cross-tenant-retrieval",
    }.issubset(_rules(llm_hits))

    llm_safe = '''
def ask_agent_safe(user_input: str, tenant_id: str, cur, vector_store):
    messages = [
        {"role": "system", "content": "You are a concise assistant."},
        {"role": "user", "content": user_input},
    ]
    llm_output = client.chat.completions.create(model="gpt", messages=messages).choices[0].message.content
    parsed = json.loads(llm_output)
    cur.execute("INSERT INTO logs (body) VALUES (%s)", (llm_output,))
    docs = vector_store.similarity_search(user_input, k=5, filter={"tenant_id": tenant_id})
    return bleach.clean(llm_output)
'''
    assert scan_semantic_rules("app/agent_safe.py", llm_safe, "python") == []


# ---------------------------------------------------------------------------
# 5. Deep language sinks: Go, Rust, Python, JS/TS (11 rules + neg controls)
# ---------------------------------------------------------------------------


def test_v26_deep_go_rust_python_js_rules_positive_and_negative_controls():
    go_vuln = '''
package web
func handler(name string, html string) (template.HTML, []byte, error) {
    client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
    p := filepath.Join("/srv/data", name)
    data, err := os.ReadFile(p)
    _ = client
    return template.HTML(html), data, err
}
'''
    go_hits = scan_semantic_rules("web/handler.go", go_vuln, "go")
    assert {
        "sem-go-template-html-xss",
        "sem-go-filepath-join-traversal",
        "sem-go-tls-insecure-skip-verify",
    }.issubset(_rules(go_hits))

    go_safe = '''
package web
func handlerSafe(name string, html string) (template.HTML, []byte, error) {
    client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: false}}}
    base := filepath.Clean("/srv/data")
    p := filepath.Clean(filepath.Join(base, name))
    if !strings.HasPrefix(p, base+string(os.PathSeparator)) {
        return "", nil, os.ErrPermission
    }
    data, err := os.ReadFile(p)
    _ = client
    return template.HTML(bluemonday.UGCPolicy().Sanitize(html)), data, err
}
'''
    assert scan_semantic_rules("web/handler_safe.go", go_safe, "go") == []

    rs_vuln = '''
fn run<'a>(cmd: &'a str, ptr: *const u8) -> u8 {
    let _ = Command::new("sh").arg("-c").arg(cmd).output();
    unsafe {
        let val = *ptr;
        val
    }
}
'''
    rs_hits = scan_semantic_rules("src/lib.rs", rs_vuln, "rust")
    assert {
        "sem-rust-command-shell-injection",
        "sem-rust-unsafe-raw-ptr-deref",
    }.issubset(_rules(rs_hits))

    rs_safe = '''
fn run_safe<'a>(arg: &'a str, ptr: *const u8) -> Option<u8> {
    let _ = Command::new("ls").arg("-la").arg(arg).output();
    let _ = Command::new("sh").arg("-c").arg("echo ok").output();
    if !ptr.is_null() {
        return unsafe { Some(*ptr) };
    }
    None
}
'''
    assert scan_semantic_rules("src/lib_safe.rs", rs_safe, "rust") == []

    py_vuln = """
import pickle, marshal, shelve, torch
a = pickle.loads(raw_bytes)
b = marshal.loads(raw_bytes)
c = shelve.open(db_path)
d = torch.load(weights_path)
"""
    py_hits = scan_semantic_rules("ml/loader.py", py_vuln, "python")
    assert {
        "sem-python-pickle-deserialize",
        "sem-python-marshal-shelve-deserialize",
        "sem-python-torch-load-unsafe",
    }.issubset(_rules(py_hits))

    py_safe = """
import json, torch
a = json.loads(raw_text)
d = torch.load(weights_path, weights_only=True)
"""
    assert scan_semantic_rules("ml/loader_safe.py", py_safe, "python") == []

    js_vuln = """
function deepMerge(target, source) {
  for (const key in source) {
    target[key] = source[key];
  }
  return target;
}
const out = vm.runInNewContext(userExpr, {});
spawn("git", [userArg], { shell: true });
"""
    js_hits = scan_semantic_rules("src/util.js", js_vuln, "javascript")
    assert {
        "sem-js-prototype-pollution-merge",
        "sem-js-vm-sandbox-escape",
        "sem-js-child-process-shell-true",
    }.issubset(_rules(js_hits))

    js_safe = """
function deepMergeSafe(target, source) {
  for (const key in source) {
    if (key === "__proto__" || key === "constructor" || key === "prototype") continue;
    target[key] = source[key];
  }
  return target;
}
const out = vm.runInNewContext("1 + 1", {});
execFile("git", ["status"], { shell: false });
"""
    assert scan_semantic_rules("src/util_safe.js", js_safe, "javascript") == []


# ---------------------------------------------------------------------------
# 6. Offline Knowledge Cards & scanner compatibility
# ---------------------------------------------------------------------------


def test_v26_knowledge_cards_schema_lookup_and_no_fp_regex_noise(tmp_path: Path):
    store = OfflineVulnDbStore(data_dir=tmp_path / "store")
    required = {
        "id",
        "title",
        "title_zh",
        "cwe_id",
        "severity",
        "category",
        "languages",
        "sinks",
        "bypass_techniques",
        "effective_defenses",
        "remediation",
    }
    v26_cards = [p for p in store.all_patterns() if p["id"].startswith("v26-")]
    assert len(v26_cards) == 14
    categories = {c["category"] for c in v26_cards}
    assert {"cloud_native_iac", "graphql", "ai_mcp", "ai_llm"}.issubset(categories)
    for card in v26_cards:
        assert required.issubset(card.keys())
        assert card["source"] == "builtin"
        assert card["sinks"]
        for sink in card["sinks"]:
            re.compile(sink)

    cs_cards = store.match_knowledge_cards(languages=["csharp"], cwes=["CWE-502"], limit=5)
    assert cs_cards and any(c["id"] == "v26-csharp-insecure-deserialization" for c in cs_cards)
    iac_cards = store.match_knowledge_cards(languages=["yaml"], frameworks=["kubernetes"], limit=5)
    assert iac_cards and any(c["category"] == "cloud_native_iac" for c in iac_cards)
    mcp_cards = store.match_knowledge_cards(languages=["python"], frameworks=["mcp"], limit=5)
    assert mcp_cards and any(c["id"] == "v26-mcp-tool-rce-traversal" for c in mcp_cards)
    gql_cards = store.match_knowledge_cards(languages=["typescript"], frameworks=["apollo"], limit=5)
    assert gql_cards and any(c["category"] == "graphql" for c in gql_cards)

    # Confirm safe MCP/RAG/GraphQL code yields zero false positives through full scanner pipeline.
    proj = tmp_path / "safe_proj"
    proj.mkdir()
    (proj / "mcp_ok.py").write_text(
        "@mcp.tool()\n"
        "def ping(q: str, tenant_id: str, store):\n"
        '    return store.similarity_search(q, k=3, filter={"tenant_id": tenant_id})\n',
        encoding="utf-8",
    )
    hits = scan_code_with_offline_db(proj, store=store)
    assert hits == []


def test_v26_gpt61_review_regressions(tmp_path: Path):
    """Regressions for v26 GPT-6.1-sol P2 findings #1, #2, and #3."""
    import time

    # P2 #1: Long blanked comment must not trigger O(n^2) backtracking in LLM assignment scan.
    big_comment_js = ("// " + ("x" * 120) + "\n") * 1200 + "const reply = 'ok';\n"
    t0 = time.perf_counter()
    assert scan_semantic_rules("src/long_comment.ts", big_comment_js, "typescript") == []
    assert (time.perf_counter() - t0) < 1.5

    # P2 #2: v26 knowledge cards stay retrievable but do not bypass semantic negative controls.
    store = OfflineVulnDbStore()
    proj = tmp_path / "neg_controls"
    proj.mkdir()
    (proj / "rag_single_tenant.py").write_text(
        "def search_docs(q: str, vs):\n    return vs.similarity_search(q, k=4)\n",
        encoding="utf-8",
    )
    (proj / "SafeView.cs").write_text(
        "public class SafeView {\n"
        "  public string Render(string value) => Html.Raw(HttpUtility.HtmlEncode(value));\n"
        "}\n",
        encoding="utf-8",
    )
    (proj / "gql_dev.ts").write_text(
        'import { ApolloServer } from "@apollo/server";\n'
        "export const server = new ApolloServer({\n"
        "  typeDefs,\n"
        "  resolvers,\n"
        "  validationRules: [depthLimit(5)],\n"
        '  introspection: process.env.NODE_ENV !== "production",\n'
        "});\n",
        encoding="utf-8",
    )
    neg_hits = scan_code_with_offline_db(proj, store=store)
    assert not [h for h in neg_hits if h["pattern_id"].startswith("v26-")]
    assert not [h for h in neg_hits if h["file_path"] in {"rag_single_tenant.py", "SafeView.cs"}]
    assert not [
        h
        for h in neg_hits
        if h["pattern_id"] == "sem-graphql-introspection-enabled"
    ]

    # P2 #3: Modern .NET XmlDocument defaults to XmlResolver = null; only explicit resolver triggers XXE.
    bare_xmldoc = (
        "using System.Xml;\n"
        "public class SafeXml {\n"
        "  public void Load(Stream s) { var doc = new XmlDocument(); doc.Load(s); }\n"
        "}\n"
    )
    assert scan_semantic_rules("SafeXml.cs", bare_xmldoc, "csharp") == []

    unsafe_xmldoc = (
        "using System.Xml;\n"
        "public class UnsafeXml {\n"
        "  public void Load(Stream s) {\n"
        "    var doc = new XmlDocument { XmlResolver = new XmlUrlResolver() };\n"
        "    doc.Load(s);\n"
        "  }\n"
        "}\n"
    )
    unsafe_hits = scan_semantic_rules("UnsafeXml.cs", unsafe_xmldoc, "csharp")
    assert "sem-csharp-xxe-xml-parser" in _rules(unsafe_hits)
