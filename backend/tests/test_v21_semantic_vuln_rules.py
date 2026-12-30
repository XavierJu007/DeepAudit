"""Tests for ShadowLens v21 high-precision multi-language semantic vulnerability rules."""

from __future__ import annotations

import json
from pathlib import Path

from app.services.audit_engine.vuln_db import OfflineVulnDbStore, scan_code_with_offline_db
from app.services.audit_engine.vuln_db.semantic_rules import scan_semantic_rules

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


def test_jwt_rules_positives_and_negative_controls():
    py_vuln = '''
import jwt

JWT_SECRET = "super-weak-jwt-secret"

def decode_none(token):
    return jwt.decode(token, "", algorithms=["none"])

def decode_unverified(token):
    return jwt.decode(token, options={"verify_signature": False})

def decode_confusion(token, public_key):
    return jwt.decode(token, public_key, algorithms=["HS256"])

def load_key_path(token, header):
    kid = header["kid"]
    return open(f"/etc/keys/{kid}.pem").read()

def load_key_sql(cur, header):
    kid = header.get("kid")
    cur.execute(f"SELECT key FROM jwt_keys WHERE kid = '{kid}'")
'''
    hits = scan_semantic_rules("app/auth.py", py_vuln, "python")
    assert {
        "sem-jwt-hardcoded-secret",
        "sem-jwt-alg-none",
        "sem-jwt-verify-disabled",
        "sem-jwt-alg-confusion",
        "sem-jwt-kid-path-traversal",
        "sem-jwt-kid-sqli",
    }.issubset(_rules(hits))
    assert "super-weak-jwt-secret" not in json.dumps(hits)
    assert all(_REQUIRED_KEYS.issubset(h.keys()) for h in hits)
    assert all(h["rule_id"] == h["pattern_id"] and h["cwe"] == h["cwe_id"] for h in hits)
    assert all(h["evidence"] == h["snippet"] and h["engine"] == "semantic" for h in hits)

    py_safe = '''
import os
import jwt

JWT_SECRET = os.environ["JWT_SECRET"]

def decode_safe(token, public_key):
    header = jwt.get_unverified_header(token)
    if header["alg"] == "none":
        raise ValueError("none algorithm forbidden")
    return jwt.decode(token, public_key, algorithms=["RS256"])

def load_key_safe(cur, header):
    kid = header["kid"]
    cur.execute("SELECT key FROM jwt_keys WHERE kid = %s", (kid,))
    return ALLOWED_KIDS[kid]
'''
    assert scan_semantic_rules("app/auth_safe.py", py_safe, "python") == []

    go_vuln = '''
package auth
import "github.com/golang-jwt/jwt/v5"

func parseBad(tok string, key []byte) {
    jwt.ParseUnverified(tok, jwt.MapClaims{})
    jwt.Parse(tok, func(t *jwt.Token) (any, error) {
        return key, nil
    })
}
'''
    go_hits = scan_semantic_rules("auth/jwt.go", go_vuln, "go")
    assert {"sem-jwt-verify-disabled", "sem-jwt-alg-confusion"}.issubset(_rules(go_hits))

    go_safe = '''
package auth
import "github.com/golang-jwt/jwt/v5"

func parseGood(tok string, pubKey any) (*jwt.Token, error) {
    return jwt.Parse(tok, func(t *jwt.Token) (any, error) {
        if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok {
            return nil, jwt.ErrSignatureInvalid
        }
        return pubKey, nil
    }, jwt.WithValidMethods([]string{"RS256"}))
}
'''
    assert scan_semantic_rules("auth/jwt_safe.go", go_safe, "go") == []

    js_vuln = """
const jwt = require("jsonwebtoken");
function readClaims(token, pubKey) {
  const a = jwt.decode(token);
  const b = jwt.verify(token, pubKey);
  return { a, b };
}
"""
    js_hits = scan_semantic_rules("src/jwt.js", js_vuln, "javascript")
    assert {"sem-jwt-verify-disabled", "sem-jwt-alg-confusion"}.issubset(_rules(js_hits))

    js_safe = """
const jwt = require("jsonwebtoken");
function readClaimsSafe(token, pubKey) {
  const header = jwt.decode(token, { complete: true });
  return jwt.verify(token, pubKey, { algorithms: ["RS256"] });
}
"""
    assert scan_semantic_rules("src/jwt_safe.js", js_safe, "javascript") == []


def test_oauth_saml_and_weak_random_rules():
    oauth_vuln = """
def oauth_callback(request):
    code = request.args.get("code")
    redirect_uri = request.args.get("redirect_uri")
    token = exchange_code(code)
    if redirect_uri.startswith("https://app.example.com"):
        return redirect(redirect_uri)
    return token
"""
    hits = scan_semantic_rules("app/oauth.py", oauth_vuln, "python")
    assert {"sem-oauth-state-missing", "sem-oauth-redirect-uri-unsafe"}.issubset(_rules(hits))

    oauth_safe = """
import hmac
from urllib.parse import urlparse

ALLOWED_REDIRECT_URIS = {"https://app.example.com/callback"}

def oauth_callback(request, session):
    code = request.args.get("code")
    state = request.args.get("state")
    if not hmac.compare_digest(state, session.pop("oauth_state")):
        raise PermissionError("bad state")
    redirect_uri = request.args.get("redirect_uri")
    if redirect_uri in ALLOWED_REDIRECT_URIS:
        return redirect(redirect_uri)
    return exchange_code(code)
"""
    assert scan_semantic_rules("app/oauth_safe.py", oauth_safe, "python") == []

    saml_java_vuln = """
class SamlHandler {
    void configure(ServiceProvider sp, String xml) throws Exception {
        sp.setWantAssertionsSigned(false);
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.newDocumentBuilder().parse(xml);
    }
}
"""
    saml_hits = scan_semantic_rules("src/SamlHandler.java", saml_java_vuln, "java")
    assert {"sem-saml-signature-disabled", "sem-saml-xxe-parser"}.issubset(_rules(saml_hits))

    saml_java_safe = """
class SamlHandlerSafe {
    void configure(ServiceProvider sp, String xml) throws Exception {
        sp.setWantAssertionsSigned(true);
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        dbf.newDocumentBuilder().parse(xml);
    }
}
"""
    assert scan_semantic_rules("src/SamlHandlerSafe.java", saml_java_safe, "java") == []

    # Weak random near auth token vs benign jitter/backoff
    py_rand_vuln = "import random\nreset_token = str(random.randint(100000, 999999))\n"
    assert "sem-weak-auth-token-random" in _rules(
        scan_semantic_rules("app/reset.py", py_rand_vuln, "python")
    )
    py_rand_safe = (
        "import random, secrets\n"
        "retry_delay = random.random() * 2\n"
        "reset_token = secrets.token_urlsafe(32)\n"
    )
    assert scan_semantic_rules("app/reset_safe.py", py_rand_safe, "python") == []

    go_rand_vuln = (
        'package auth\nimport "math/rand"\n'
        "func makeOtp() int { return rand.Intn(999999) }\n"
    )
    assert "sem-weak-auth-token-random" in _rules(
        scan_semantic_rules("auth/otp.go", go_rand_vuln, "go")
    )
    go_rand_safe = (
        'package auth\nimport "crypto/rand"\n'
        "func makeOtp() ([]byte, error) { b := make([]byte, 16); _, err := rand.Read(b); return b, err }\n"
    )
    assert scan_semantic_rules("auth/otp_safe.go", go_rand_safe, "go") == []


def test_multitenant_and_mass_assignment_rules():
    # Single-tenant file must NOT fire tenant-scoping rule
    single_tenant = "def get_item(item_id):\n    return Item.objects.get(id=item_id)\n"
    assert scan_semantic_rules("app/items.py", single_tenant, "python") == []

    multi_tenant_vuln = """
def get_invoice(invoice_id, tenant_id):
    return Invoice.objects.get(id=invoice_id)

def delete_doc(cur, doc_id):
    cur.execute("DELETE FROM documents WHERE id = %s", (doc_id,))
"""
    mt_hits = scan_semantic_rules("app/invoices.py", multi_tenant_vuln, "python")
    assert "sem-missing-tenant-scope" in _rules(mt_hits)
    assert {h["line"] for h in mt_hits} == {3, 6}

    multi_tenant_safe = """
def get_invoice(invoice_id, tenant_id):
    return Invoice.objects.get(id=invoice_id, tenant_id=tenant_id)

def get_tenant(tenant_id):
    return Tenant.objects.get(id=tenant_id)

def delete_doc(cur, doc_id, tenant_id):
    cur.execute("DELETE FROM documents WHERE id = %s AND tenant_id = %s", (doc_id, tenant_id))
"""
    assert scan_semantic_rules("app/invoices_safe.py", multi_tenant_safe, "python") == []

    # Spring mass assignment
    spring_vuln = """
@Entity
public class UserAccount {
    private String role;
}
@RestController
class UserController {
    @PostMapping("/u")
    UserAccount update(
        @RequestBody UserAccount user,
        @ModelAttribute UserAccount form
    ) {
        UserAccount target = new UserAccount();
        BeanUtils.copyProperties(form, target);
        return target;
    }
}
"""
    sp_hits = scan_semantic_rules("src/UserController.java", spring_vuln, "java")
    assert _rules(sp_hits) == {"sem-mass-assignment-spring"}
    assert len(sp_hits) == 3

    spring_safe = """
@RestController
class UserControllerSafe {
    @InitBinder
    void init(WebDataBinder binder) {
        binder.setAllowedFields("displayName", "bio");
    }
    @PostMapping("/u")
    void update(@RequestBody UserUpdateDTO dto, @ModelAttribute ProfileForm form) {
        BeanUtils.copyProperties(dto, target, "role", "isAdmin", "tenantId");
    }
}
"""
    assert scan_semantic_rules("src/UserControllerSafe.java", spring_safe, "java") == []

    # DRF mass assignment
    drf_vuln = """
from rest_framework import serializers
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = "__all__"
"""
    assert "sem-mass-assignment-drf" in _rules(
        scan_semantic_rules("app/serializers.py", drf_vuln, "python")
    )
    drf_safe = """
from rest_framework import serializers
class UserSerializer(serializers.ModelSerializer):
    class Meta:
        model = User
        fields = "__all__"
        read_only_fields = ["role", "is_staff", "tenant_id"]
"""
    assert scan_semantic_rules("app/serializers_safe.py", drf_safe, "python") == []

    # JS mass assignment
    js_ma_vuln = """
async function updateUser(req, res) {
  await User.create(req.body);
  Object.assign(user, req.body);
  await prisma.user.update({ where: { id: req.params.id }, data: { ...req.body } });
}
"""
    js_ma_hits = scan_semantic_rules("src/users.js", js_ma_vuln, "javascript")
    assert "sem-mass-assignment-js" in _rules(js_ma_hits)
    assert len([h for h in js_ma_hits if h["rule_id"] == "sem-mass-assignment-js"]) == 3

    js_ma_safe = """
async function updateUserSafe(req, res) {
  const { name, bio } = req.body;
  await User.create({ name, bio });
  Object.assign(user, pick(req.body, ["name", "bio"]));
  const opts = { ...req.body, page: 1 };
  return opts;
}
"""
    assert scan_semantic_rules("src/users_safe.js", js_ma_safe, "javascript") == []


def test_deserialization_expression_and_template_rules():
    java_vuln = """
import com.alibaba.fastjson.JSON;
import freemarker.template.Configuration;
import freemarker.template.Template;
import java.io.StringReader;

@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
class Poly {}

class DeserDemo {
    Object run(String raw, String expr, String tpl, Map<String, Object> ctx) throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        ParserConfig.getGlobalInstance().setAutoTypeSupport(true);
        JSON.parseObject(raw, Object.class);
        SpelExpressionParser p = new SpelExpressionParser();
        p.parseExpression(expr).getValue();
        Ognl.getValue(expr, ctx);
        MVEL.eval(expr, ctx);
        Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
        return new Template("t", new StringReader(tpl), cfg);
    }
}
"""
    hits = scan_semantic_rules("src/DeserDemo.java", java_vuln, "java")
    assert {
        "sem-java-jackson-json-type-info-class",
        "sem-java-jackson-default-typing",
        "sem-java-fastjson-autotype-enabled",
        "sem-java-fastjson-autotype",
        "sem-java-spel-injection",
        "sem-java-ognl-injection",
        "sem-java-mvel-injection",
        "sem-freemarker-ssti",
    }.issubset(_rules(hits))

    java_safe = """
import com.alibaba.fastjson.JSON;
import freemarker.template.Configuration;
import freemarker.template.Template;
import freemarker.core.TemplateClassResolver;
import java.io.StringReader;

@JsonTypeInfo(use = JsonTypeInfo.Id.NAME)
class SafePoly {}

class DeserSafe {
    Object run(String raw, String expr, Map<String, Object> ctx) throws Exception {
        PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
            .allowIfSubType("com.example.dto.").build();
        ObjectMapper mapper = new ObjectMapper();
        mapper.activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL);
        ParserConfig.getGlobalInstance().setSafeMode(true);
        JSON.parseObject(raw, SafePoly.class);
        SpelExpressionParser p = new SpelExpressionParser();
        EvaluationContext simple = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        p.parseExpression(expr).getValue(simple);
        Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
        cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
        return new Template("t", new StringReader("hello"), cfg);
    }
}
"""
    assert scan_semantic_rules("src/DeserSafe.java", java_safe, "java") == []

    py_tpl_vuln = """
from jinja2 import Environment, Template
env = Environment(autoescape=False)
t1 = Template(user_tpl)
t2 = env.from_string(user_tpl)
"""
    py_tpl_hits = scan_semantic_rules("app/tpl.py", py_tpl_vuln, "python")
    assert {"sem-jinja2-autoescape-false", "sem-jinja2-ssti"}.issubset(_rules(py_tpl_hits))

    py_tpl_safe = """
from jinja2 import Template
from jinja2.sandbox import SandboxedEnvironment
senv = SandboxedEnvironment(autoescape=True)
t1 = Template("<h1>Hello {{ name }}</h1>")
t2 = senv.from_string(user_tpl)
"""
    assert scan_semantic_rules("app/tpl_safe.py", py_tpl_safe, "python") == []

    js_tpl_vuln = """
const nunjucks = require("nunjucks");
nunjucks.configure({ autoescape: false });
const out = ejs.render(userTemplate, data);
"""
    js_tpl_hits = scan_semantic_rules("src/tpl.js", js_tpl_vuln, "javascript")
    assert {"sem-js-template-autoescape-false", "sem-js-template-ssti"}.issubset(
        _rules(js_tpl_hits)
    )


def test_scanner_integration_comments_tests_and_dedup(tmp_path: Path):
    proj = tmp_path / "proj"
    proj.mkdir()
    svc_src = (
        "\n".join(
            [
                '"""',
                'jwt.decode(tok, options={"verify_signature": False})',
                '"""',
                '# jwt.decode(tok, options={"verify_signature": False})',
                'payload = jwt.decode(tok, options={"verify_signature": False})',
                't = Template("safe static")',
            ]
        )
        + "\n"
    )
    (proj / "service.py").write_text(svc_src, encoding="utf-8")
    tests_dir = proj / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_auth.py").write_text(
        'jwt.decode(tok, options={"verify_signature": False})\n',
        encoding="utf-8",
    )

    sem_only = scan_semantic_rules("service.py", svc_src, "python")
    assert [h["line"] for h in sem_only] == [5]
    assert scan_semantic_rules("tests/test_auth.py", svc_src, "python") == []

    store = OfflineVulnDbStore(data_dir=tmp_path / "store")
    hits = scan_code_with_offline_db(proj, store=store)
    assert not any(h["file_path"] == "tests/test_auth.py" for h in hits)
    line4_hits = [h for h in hits if h["file_path"] == "service.py" and h["line"] == 4]
    assert line4_hits == []
    line5_hits = [h for h in hits if h["file_path"] == "service.py" and h["line"] == 5]
    assert len(line5_hits) == 1
    assert line5_hits[0]["engine"] == "semantic"
    assert line5_hits[0]["rule_id"] == "sem-jwt-verify-disabled"
    assert str(tmp_path) not in json.dumps(hits)
