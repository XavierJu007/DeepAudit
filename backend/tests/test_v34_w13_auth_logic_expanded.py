"""Tests for ShadowLens v34.0 Wave 13 expanded auth & logic semantic rules."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

from app.services.audit_engine.vuln_db import OfflineVulnDbStore, scan_code_with_offline_db
from app.services.audit_engine.vuln_db.semantic_rules import scan_semantic_rules

_EXPECTED_NEW_RULES: frozenset[str] = frozenset(
    {
        "v34-auth-jwt-unverified-decode",
        "v34-auth-jwt-missing-algorithms",
        "v34-auth-timing-unsafe-comparison",
        "v34-auth-predictable-reset-token",
        "v34-auth-reset-token-no-expiry",
        "v34-auth-reset-token-reusable",
        "v34-auth-session-fixation",
        "v34-auth-idor-mutation-no-ownership",
        "v34-logic-negative-quantity",
        "v34-logic-client-supplied-price",
        "v34-auth-spoofable-client-ip",
        "v34-auth-insecure-session-cookie",
        "v34-auth-hardcoded-backdoor-bypass",
        "v34-auth-client-controlled-privilege",
    }
)

_REQUIRED_SCHEMA_KEYS: frozenset[str] = frozenset(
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


def _rules(hits: list[dict]) -> set[str]:
    return {str(h["rule_id"]) for h in hits}


def test_jwt_unverified_decode_and_missing_algorithms() -> None:
    py_vuln = """
import jwt

def read_claims_only(token):
    return jwt.get_unverified_claims(token)

def decode_no_algs(token, secret):
    return jwt.decode(token, secret)

def decode_lowercase_false(token, secret):
    return jwt.decode(token, secret, verify=false)
"""
    py_hits = scan_semantic_rules("app/jwt_bad.py", py_vuln, "python")
    assert {
        "v34-auth-jwt-unverified-decode",
        "v34-auth-jwt-missing-algorithms",
    }.issubset(_rules(py_hits))

    java_vuln = """
import com.auth0.jwt.JWT;
public class JwtHelper {
    public String readSub(String token) {
        return JWT.decode(token).getSubject();
    }
}
"""
    assert "v34-auth-jwt-unverified-decode" in _rules(
        scan_semantic_rules("src/JwtHelper.java", java_vuln, "java")
    )

    js_vuln = """
const jwt = require("jsonwebtoken");
function verifyToken(token, secret) {
  const opts = { verify_signature: false };
  return jwt.verify(token, secret);
}
"""
    js_hits = scan_semantic_rules("src/auth.ts", js_vuln, "typescript")
    assert {
        "v34-auth-jwt-unverified-decode",
        "v34-auth-jwt-missing-algorithms",
    }.issubset(_rules(js_hits))

    # Hardened negative controls
    py_safe = """
import jwt

def decode_hs256(token, secret):
    hdr = jwt.get_unverified_header(token)
    opts = {"algorithms": ["HS256"]}
    a = jwt.decode(token, secret, algorithms=["HS256"])
    b = jwt.decode(token, secret, **opts)
    return hdr, a, b
"""
    assert scan_semantic_rules("app/jwt_safe.py", py_safe, "python") == []

    js_safe = """
const jwt = require("jsonwebtoken");
function verifySafe(token, secret, pubKey) {
  const a = jwt.verify(token, secret, { algorithms: ["HS256"] });
  const b = jwt.verify(token, pubKey, { algorithms: ["RS256"] });
  return { a, b };
}
"""
    assert scan_semantic_rules("src/auth_safe.ts", js_safe, "typescript") == []

    java_safe = """
import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
public class JwtSafe {
    public String verifySub(String token, RSAPublicKey pubKey) {
        String iss = JWT.decode(token).getIssuer();
        return JWT.require(Algorithm.RSA256(pubKey, null)).build().verify(token).getSubject();
    }
}
"""
    assert scan_semantic_rules("src/JwtSafe.java", java_safe, "java") == []


def test_timing_unsafe_comparison_and_hardcoded_backdoor_and_priv_flag() -> None:
    py_vuln = """
def verify_webhook(signature, expected_sig, token, request):
    if signature == expected_sig:
        pass
    if token == "backdoor:secret-999":
        return True
    is_admin = bool(request.args.get("is_admin"))
    if request.headers.get("X-Admin-Bypass") == "1":
        is_admin = True
    return is_admin
"""
    py_hits = scan_semantic_rules("app/webhook.py", py_vuln, "python")
    assert {
        "v34-auth-timing-unsafe-comparison",
        "v34-auth-hardcoded-backdoor-bypass",
        "v34-auth-client-controlled-privilege",
    }.issubset(_rules(py_hits))
    assert "backdoor:secret-999" not in json.dumps(py_hits)

    js_vuln = """
function checkAuth(req, expectedHmac) {
  if (req.headers["x-signature"] !== expectedHmac) return false;
  if (req.headers["x-api-key"] === "master-bypass-token") return true;
  const isAdmin = req.query.admin === "true";
  return isAdmin;
}
"""
    js_hits = scan_semantic_rules("src/webhook.js", js_vuln, "javascript")
    assert {
        "v34-auth-timing-unsafe-comparison",
        "v34-auth-hardcoded-backdoor-bypass",
        "v34-auth-client-controlled-privilege",
    }.issubset(_rules(js_hits))
    assert "master-bypass-token" not in json.dumps(js_hits)

    java_vuln = """
public class AuthUtil {
    public boolean check(String apiKey, String storedKey) {
        return apiKey.equals(storedKey);
    }
}
"""
    assert "v34-auth-timing-unsafe-comparison" in _rules(
        scan_semantic_rules("src/AuthUtil.java", java_vuln, "java")
    )

    # Hardened negative controls
    py_safe = """
import hmac

def verify_safe(signature, expected_sig, token, token_type, current_user, sig, fpath, data, digest):
    if token is None or len(token) != 32 or token_type == "Bearer":
        return False
    if sig.get("file_path") == fpath or sha256(data).hexdigest() != digest:
        return False
    if current_user.api_key == "your-api-key-here":
        raise ValueError("placeholder")
    if AuditSastSignal.task_id == sig.get("id"):
        return False
    if not hmac.compare_digest(signature, expected_sig):
        return False
    is_admin = bool(current_user.is_superuser and current_user.role == "admin")
    return is_admin
"""
    assert scan_semantic_rules("app/webhook_safe.py", py_safe, "python") == []

    js_safe = """
const crypto = require("crypto");
function checkSafe(sigBuf, expectedBuf, user, entry, token) {
  if (typeof entry?.apiKey === "string" || token.type === "heading") return false;
  const isAdmin = Boolean(user.role === "admin");
  return isAdmin && crypto.timingSafeEqual(sigBuf, expectedBuf);
}
"""
    assert scan_semantic_rules("src/webhook_safe.js", js_safe, "javascript") == []

    java_safe = """
import java.security.MessageDigest;
public class AuthSafe {
    public boolean check(byte[] sig, byte[] expected) {
        return MessageDigest.isEqual(sig, expected);
    }
}
"""
    assert scan_semantic_rules("src/AuthSafe.java", java_safe, "java") == []


def test_password_reset_predictable_expiry_and_reuse_rules() -> None:
    py_vuln = """
import hashlib
import time

def request_password_reset(email, db):
    reset_token = hashlib.md5(email.encode()).hexdigest()
    db.save_reset_token(email=email, reset_token=reset_token)
    return reset_token

def confirm_password_reset(user, reset_token, new_password):
    if user.reset_token == reset_token:
        user.hashed_password = hash_pw(new_password)
        user.save()
"""
    hits = scan_semantic_rules("app/reset.py", py_vuln, "python")
    assert {
        "v34-auth-predictable-reset-token",
        "v34-auth-reset-token-no-expiry",
        "v34-auth-reset-token-reusable",
    }.issubset(_rules(hits))

    js_vuln = """
const crypto = require("crypto");
async function forgotPassword(email, db) {
  const resetToken = crypto.createHash("sha1").update(email + Date.now()).digest("hex");
  await db.tokens.create({ email, resetToken });
  return resetToken;
}
async function resetPassword(user, resetToken, newPw) {
  user.password = await hash(newPw);
  await user.save();
}
"""
    js_hits = scan_semantic_rules("src/reset.ts", js_vuln, "typescript")
    assert {
        "v34-auth-predictable-reset-token",
        "v34-auth-reset-token-no-expiry",
        "v34-auth-reset-token-reusable",
    }.issubset(_rules(js_hits))

    # Hardened negative controls
    py_safe = """
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

def make_etag(body: bytes) -> str:
    return hashlib.md5(body).hexdigest()

def request_password_reset(email, db):
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)
    db.save_reset_token(email=email, token_hash=token_hash, expires_at=expires_at)
    return raw_token

def confirm_password_reset(user, reset_token, new_password):
    if user.reset_expires_at < datetime.now(timezone.utc):
        raise ValueError("expired")
    user.hashed_password = hash_pw(new_password)
    user.reset_token = None
    user.save()
"""
    assert scan_semantic_rules("app/reset_safe.py", py_safe, "python") == []

    js_safe = """
const crypto = require("crypto");
async function forgotPasswordSafe(email, redis) {
  const resetToken = crypto.randomBytes(32).toString("hex");
  await redis.setex(`reset:${resetToken}`, 900, email);
  return resetToken;
}
async function resetPasswordSafe(ResetToken, user, resetToken, newPw) {
  const rec = await ResetToken.findOne({ token: resetToken });
  if (!rec || rec.expiresAt < Date.now()) throw new Error("expired");
  user.password = await hash(newPw);
  await ResetToken.deleteOne({ token: resetToken });
}
"""
    assert scan_semantic_rules("src/reset_safe.ts", js_safe, "typescript") == []


def test_session_fixation_positive_and_negative_controls() -> None:
    py_vuln = """
def login_user(request, user):
    request.session["user_id"] = user.id
    return {"ok": True}
"""
    assert "v34-auth-session-fixation" in _rules(
        scan_semantic_rules("app/auth_views.py", py_vuln, "python")
    )

    js_vuln = """
async function loginHandler(req, res, user) {
  req.session.userId = user.id;
  res.json({ ok: true });
}
"""
    assert "v34-auth-session-fixation" in _rules(
        scan_semantic_rules("src/login.js", js_vuln, "javascript")
    )

    java_vuln = """
public class AuthServlet {
    public void login(HttpServletRequest request, HttpSession session, User user) {
        session.setAttribute("userId", user.getId());
    }
}
"""
    assert "v34-auth-session-fixation" in _rules(
        scan_semantic_rules("src/AuthServlet.java", java_vuln, "java")
    )

    # Hardened negative controls
    py_safe = """
def login_user(request, user):
    request.session.cycle_key()
    request.session["user_id"] = user.id
    return {"ok": True}

def jwt_login(user):
    return {"access_token": issue_jwt(user.id)}
"""
    assert scan_semantic_rules("app/auth_views_safe.py", py_safe, "python") == []

    js_safe = """
async function loginHandler(req, res, user) {
  req.session.regenerate((err) => {
    if (err) return res.status(500).end();
    req.session.userId = user.id;
    res.json({ ok: true });
  });
}
"""
    assert scan_semantic_rules("src/login_safe.js", js_safe, "javascript") == []

    java_safe = """
public class AuthServletSafe {
    public void login(HttpServletRequest request, HttpSession session, User user) {
        request.changeSessionId();
        session.setAttribute("userId", user.getId());
    }
}
"""
    assert scan_semantic_rules("src/AuthServletSafe.java", java_safe, "java") == []


def test_idor_mutation_positive_and_negative_controls() -> None:
    py_vuln = """
@app.delete("/posts/{post_id}")
def delete_post(post_id: int, current_user, cur):
    Post.objects.filter(id=post_id).delete()
    cur.execute("DELETE FROM comments WHERE id = %s", (post_id,))
"""
    py_hits = scan_semantic_rules("app/posts.py", py_vuln, "python")
    assert _rules(py_hits) == {"v34-auth-idor-mutation-no-ownership"}
    assert {h["line"] for h in py_hits} == {4, 5}

    ts_vuln = """
const resolvers = {
  Mutation: {
    deleteNote: async (_: any, { id }: any, ctx: any) => {
      if (!ctx.user) throw new Error("unauthenticated");
      return prisma.note.delete({ where: { id } });
    },
  },
};
"""
    assert "v34-auth-idor-mutation-no-ownership" in _rules(
        scan_semantic_rules("src/resolvers.ts", ts_vuln, "typescript")
    )

    # Hardened negative controls
    py_safe = """
@app.delete("/posts/{post_id}")
def delete_post_safe(post_id: int, current_user, cur):
    Post.objects.filter(id=post_id, user_id=current_user.id).delete()
    cur.execute("DELETE FROM comments WHERE id = %s AND owner_id = %s", (post_id, current_user.id))
"""
    assert scan_semantic_rules("app/posts_safe.py", py_safe, "python") == []

    ts_safe = """
const resolvers = {
  Mutation: {
    deleteNote: async (_: any, { id }: any, ctx: any) => {
      if (!ctx.user) throw new Error("unauthenticated");
      return prisma.note.delete({ where: { id, ownerId: ctx.user.id } });
    },
  },
};
"""
    assert scan_semantic_rules("src/resolvers_safe.ts", ts_safe, "typescript") == []


def test_checkout_negative_quantity_and_client_price_rules() -> None:
    py_vuln = """
def checkout_order(request, stripe):
    qty = int(request.json["quantity"])
    price = float(request.json["price"])
    total = price * qty
    return stripe.PaymentIntent.create(amount=total)
"""
    py_hits = scan_semantic_rules("app/billing.py", py_vuln, "python")
    assert {
        "v34-logic-negative-quantity",
        "v34-logic-client-supplied-price",
    }.issubset(_rules(py_hits))

    js_vuln = """
async function createOrder(req, Order, account) {
  const { totalAmount, qty } = req.body;
  account.balance -= qty;
  return Order.create({ amount: totalAmount });
}
"""
    js_hits = scan_semantic_rules("src/checkout.js", js_vuln, "javascript")
    assert {
        "v34-logic-negative-quantity",
        "v34-logic-client-supplied-price",
    }.issubset(_rules(js_hits))

    # Hardened negative controls
    py_safe = """
def checkout_order_safe(request, Product, stripe):
    product_id = request.json["product_id"]
    qty = int(request.json["quantity"])
    if qty <= 0:
        raise ValueError("quantity must be positive")
    product = Product.objects.get(id=product_id)
    total = product.price * qty
    return stripe.PaymentIntent.create(amount=total)
"""
    assert scan_semantic_rules("app/billing_safe.py", py_safe, "python") == []

    js_safe = """
async function createOrderSafe(req, Plan, stripe) {
  const qty = Number(req.body.quantity);
  if (!Number.isInteger(qty) || qty < 1) throw new Error("invalid quantity");
  const plan = await Plan.findById(req.body.planId);
  const total = plan.price * qty;
  return stripe.paymentIntents.create({ amount: total });
}
"""
    assert scan_semantic_rules("src/checkout_safe.js", js_safe, "javascript") == []


def test_spoofable_client_ip_and_insecure_session_cookie_rules() -> None:
    py_vuln = """
SESSION_COOKIE_HTTPONLY = False

def rate_limit_check(request, redis_client):
    ip = request.headers.get("X-Forwarded-For", "").split(",")[0]
    count = redis_client.incr(f"rl:{ip}")
    return count < 10

def set_user_session(resp, sid):
    resp.set_cookie("session_id", sid)
    return resp
"""
    py_hits = scan_semantic_rules("app/middleware.py", py_vuln, "python")
    assert {
        "v34-auth-spoofable-client-ip",
        "v34-auth-insecure-session-cookie",
    }.issubset(_rules(py_hits))

    js_vuln = """
function adminGate(req, res, session) {
  const ip = req.headers["x-real-ip"];
  if (!ALLOWED_IPS.includes(ip)) return res.status(403).end();
  res.cookie("auth_token", req.token, { httpOnly: true, sameSite: "lax" });
  return session({ secret: process.env.SESSION_SECRET, cookie: { httpOnly: false } });
}
"""
    js_hits = scan_semantic_rules("src/middleware.ts", js_vuln, "typescript")
    assert {
        "v34-auth-spoofable-client-ip",
        "v34-auth-insecure-session-cookie",
    }.issubset(_rules(js_hits))

    go_vuln = """
package web
func setSession(w http.ResponseWriter, sid string) {
    http.SetCookie(w, &http.Cookie{Name: "session_id", Value: sid})
}
"""
    assert "v34-auth-insecure-session-cookie" in _rules(
        scan_semantic_rules("web/cookies.go", go_vuln, "go")
    )

    # Hardened negative controls
    py_safe = """
TRUSTED_PROXIES = {"10.0.0.1"}

def rate_limit_safe(request, redis_client, logger):
    logger.info("xff=%s", request.headers.get("X-Forwarded-For"))
    if request.remote_addr in TRUSTED_PROXIES:
        ip = request.headers.get("X-Forwarded-For", "").split(",")[-1].strip()
    else:
        ip = request.remote_addr
    return redis_client.incr(f"rl:{ip}") < 10

def set_cookies_safe(resp, sid, csrf_tok):
    resp.set_cookie("session_id", sid, httponly=True, secure=True, samesite="Lax")
    resp.set_cookie("csrf_token", csrf_tok, secure=True, samesite="Lax")
    resp.set_cookie("theme", "dark")
    return resp
"""
    assert scan_semantic_rules("app/middleware_safe.py", py_safe, "python") == []

    js_safe = """
function safeCookieAndSession(res, session) {
  res.cookie("session_id", sid, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
  });
  return session({
    secret: process.env.SESSION_SECRET,
    cookie: { httpOnly: true, secure: true, sameSite: "lax" },
  });
}
"""
    assert scan_semantic_rules("src/middleware_safe.ts", js_safe, "typescript") == []

    go_safe = """
package web
func setSessionSafe(w http.ResponseWriter, sid string) {
    http.SetCookie(w, &http.Cookie{
        Name:     "session_id",
        Value:    sid,
        HttpOnly: true,
        Secure:   true,
        SameSite: http.SameSiteLaxMode,
    })
}
"""
    assert scan_semantic_rules("web/cookies_safe.go", go_safe, "go") == []


def test_scanner_integration_comments_test_paths_and_schema(tmp_path: Path) -> None:
    proj = tmp_path / "proj"
    proj.mkdir()
    src = (
        "\n".join(
            [
                '"""',
                'if token == "doc-backdoor-ignore":',
                '"""',
                '# if token == "comment-backdoor-ignore":',
                "def check(signature, expected_sig):",
                "    return signature == expected_sig",
            ]
        )
        + "\n"
    )
    (proj / "auth_svc.py").write_text(src, encoding="utf-8")
    tests_dir = proj / "tests"
    tests_dir.mkdir()
    (tests_dir / "test_auth.py").write_text(
        "def check(a, expected_sig): return a == expected_sig\n",
        encoding="utf-8",
    )

    assert scan_semantic_rules("tests/test_auth.py", src, "python") == []
    assert [h["line"] for h in scan_semantic_rules("auth_svc.py", src, "python")] == [6]
    store = OfflineVulnDbStore(data_dir=tmp_path / "store")
    hits = scan_code_with_offline_db(proj, store=store)
    assert not any(h["file_path"] == "tests/test_auth.py" for h in hits)
    svc_hits = [h for h in hits if h["file_path"] == "auth_svc.py"]
    assert len(svc_hits) == 1
    hit = svc_hits[0]
    assert hit["line"] == 6
    assert hit["rule_id"] == "v34-auth-timing-unsafe-comparison"
    assert hit["engine"] == "semantic"
    assert _REQUIRED_SCHEMA_KEYS.issubset(hit.keys())
    assert len(_EXPECTED_NEW_RULES) == 14


def test_redos_64kb_adversarial_latency_under_50ms() -> None:
    from app.services.audit_engine.vuln_db.rules_packs import _blank_comments
    from app.services.audit_engine.vuln_db.rules_packs.auth_and_logic import (
        _scan_mass_assignment,
        _scan_multi_tenant,
        _scan_oauth,
        _scan_saml,
    )

    auth_payloads = [
        ("python", "app/redos_eq.py", ("if token_type == 'a' and " * 2700) + "\n"),
        ("python", "app/redos_neq.py", ("if token_type != 'a' and " * 2700) + "\n"),
        ("python", "app/redos_jwt.py", ("jwt.decode(" + "a, " * 22000) + "\n"),
        ("python", "app/redos_unclosed.py", ("jwt.decode(" * 6000) + "\n"),
        ("javascript", "src/redos_js.ts", ("// x = " + "a" * 100 + "\n") * 650),
        ("python", "app/redos_ip.py", ("X-Forwarded-For " * 4200) + "\n"),
        ("python", "app/redos_cmp.py", ("a" * 33000) + " == " + ("b" * 33000) + "\n"),
        ("javascript", "src/redos_cookie.js", ('res.cookie("theme", ' * 3600) + "\n"),
        ("python", "app/redos_reset.py", ("def f():\n    x = 1\n" * 3500)),
    ]
    for lang, path, text in auth_payloads:
        assert len(text.encode("utf-8")) >= 64_000
        clean = _blank_comments(text, lang)
        clean_lines = clean.splitlines()
        orig_lines = text.splitlines()
        best_ms = 9999.0
        for _ in range(3):
            out: list[dict] = []
            seen: set[tuple[str, int, str]] = set()
            t0 = time.perf_counter()
            _scan_oauth(path, clean, clean_lines, orig_lines, lang, out, seen)
            _scan_saml(path, clean, clean_lines, orig_lines, lang, out, seen)
            _scan_multi_tenant(path, clean, clean_lines, orig_lines, lang, out, seen)
            _scan_mass_assignment(path, clean, clean_lines, orig_lines, lang, out, seen)
            best_ms = min(best_ms, (time.perf_counter() - t0) * 1000.0)
        assert best_ms < 50.0, f"{path} auth_and_logic took {best_ms:.1f}ms (>= 50ms)"

    e2e_payloads = [
        ("javascript", "src/e2e_comments.ts", ("// x = " + "a" * 100 + "\n") * 650),
        ("python", "app/e2e_ip.py", ("X-Forwarded-For " * 4200) + "\n"),
        ("python", "app/e2e_py_comments.py", ('# log_event("' + ("a" * 100) + '")\n') * 650),
    ]
    for lang, path, text in e2e_payloads:
        assert len(text.encode("utf-8")) >= 64_000
        best_e2e_ms = float("inf")
        for _ in range(3):
            t0 = time.perf_counter()
            scan_semantic_rules(path, text, lang)
            best_e2e_ms = min(best_e2e_ms, (time.perf_counter() - t0) * 1000.0)
        assert best_e2e_ms < 50.0, f"{path} scan_semantic_rules took {best_e2e_ms:.1f}ms"

    from app.services.audit_engine.vuln_db.rules_packs import auth_and_logic as _al

    regex_probes = [
        "x = " + " " * 65500,
        "hmac_secret" * 5500 + " = ",
        "UPDATE users SET " * 4000,
        "if request.args " * 4000,
        "if (req.query.a " * 4000,
        "const { " + " " * 65500,
        "is_admin = " + " " * 65500,
        "a" * 65500,
    ]
    for attr_name, pat in vars(_al).items():
        if not isinstance(pat, re.Pattern) or attr_name == "_RAW_SQL_SCOPED_TARGET_RE":
            continue
        for probe in regex_probes:
            t0 = time.perf_counter()
            list(pat.finditer(probe))
            dt_ms = (time.perf_counter() - t0) * 1000.0
            assert dt_ms < 50.0, f"{attr_name} took {dt_ms:.1f}ms on 64KB probe"
