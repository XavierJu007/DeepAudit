"""Tests for ShadowLens v34.0 Wave 13 memory-safety, crypto, and TLS semantic rules."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from app.services.audit_engine.vuln_db import (
    OfflineVulnDbStore,
    scan_code_with_offline_db,
    semantic_rules,
)
from app.services.audit_engine.vuln_db.rules_packs import _blank_comments, memory_and_crypto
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


def _rules(hits: list[dict[str, Any]]) -> set[str]:
    return {str(h["rule_id"]) for h in hits}


def _scan_c_cpp(file_path: str, code: str, lang: str) -> list[dict[str, Any]]:
    clean = _blank_comments(code, lang)
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, int, str]] = set()
    memory_and_crypto._scan_deep_lang_sinks(
        file_path,
        clean,
        clean.splitlines(),
        code.splitlines(),
        lang,
        out,
        seen,
    )
    return out


def test_v34_aes_ecb_mode_positives_and_negatives() -> None:
    py_vuln = """
from Crypto.Cipher import AES
cipher = AES.new(key, AES.MODE_ECB)
"""
    hits = scan_semantic_rules("crypto/ecb.py", py_vuln, "python")
    assert "v34-crypto-aes-ecb-mode" in _rules(hits)
    assert all(_REQUIRED_KEYS.issubset(h.keys()) for h in hits)

    js_vuln = """
const crypto = require("crypto");
const c1 = crypto.createCipheriv("aes-128-ecb", key, null);
const c2 = crypto.createDecipheriv("aes-256-ecb", key, null);
"""
    assert (
        len(
            [
                h
                for h in scan_semantic_rules("crypto/ecb.js", js_vuln, "javascript")
                if h["rule_id"] == "v34-crypto-aes-ecb-mode"
            ]
        )
        == 2
    )

    java_vuln = """
import javax.crypto.Cipher;
class AesBox {
    Cipher c1() throws Exception { return Cipher.getInstance("AES/ECB/PKCS5Padding"); }
    Cipher c2() throws Exception { return Cipher.getInstance("AES"); }
}
"""
    assert (
        len(
            [
                h
                for h in scan_semantic_rules("AesBox.java", java_vuln, "java")
                if h["rule_id"] == "v34-crypto-aes-ecb-mode"
            ]
        )
        == 2
    )

    php_vuln = '<?php\n$out = openssl_encrypt($data, "aes-256-ecb", $key, OPENSSL_RAW_DATA);\n'
    assert "v34-crypto-aes-ecb-mode" in _rules(scan_semantic_rules("ecb.php", php_vuln, "php"))

    c_vuln = "void enc(EVP_CIPHER_CTX *ctx) { EVP_EncryptInit_ex(ctx, EVP_aes_256_ecb(), NULL, key, NULL); }\n"
    assert "v34-crypto-aes-ecb-mode" in _rules(_scan_c_cpp("ecb.c", c_vuln, "c"))

    safe_py = """
from Crypto.Cipher import AES
import os
if mode == AES.MODE_ECB:
    raise ValueError("ECB disallowed")
cipher = AES.new(key, AES.MODE_GCM, nonce=os.urandom(12))
"""
    assert scan_semantic_rules("crypto/safe.py", safe_py, "python") == []

    safe_java = """
import javax.crypto.Cipher;
class SafeAes {
    Cipher c() throws Exception { return Cipher.getInstance("AES/GCM/NoPadding"); }
}
"""
    assert scan_semantic_rules("SafeAes.java", safe_java, "java") == []


def test_v34_deprecated_ciphers_positives_and_negatives() -> None:
    py_vuln = """
from Crypto.Cipher import DES, DES3, ARC4, Blowfish
c1 = DES.new(k1, DES.MODE_CBC, iv)
c2 = DES3.new(k2, DES3.MODE_CBC, iv)
c3 = ARC4.new(k3)
c4 = Blowfish.new(k4, Blowfish.MODE_CBC, iv)
"""
    py_hits = [
        h
        for h in scan_semantic_rules("legacy.py", py_vuln, "python")
        if h["rule_id"] == "v34-crypto-deprecated-cipher"
    ]
    assert len(py_hits) == 4

    go_vuln = """
package legacy
import (
    "crypto/des"
    "crypto/rc4"
)
func enc(k []byte) {
    _, _ = des.NewCipher(k)
    _, _ = des.NewTripleDESCipher(k)
    _, _ = rc4.NewCipher(k)
}
"""
    go_hits = [
        h
        for h in scan_semantic_rules("legacy.go", go_vuln, "go")
        if h["rule_id"] == "v34-crypto-deprecated-cipher"
    ]
    assert len(go_hits) == 3

    js_vuln = """
const c1 = crypto.createCipheriv("des-ede3-cbc", key, iv);
const c2 = crypto.createCipheriv("rc4", key, "");
const c3 = crypto.createCipheriv("bf-cbc", key, iv);
"""
    assert "v34-crypto-deprecated-cipher" in _rules(
        scan_semantic_rules("legacy.js", js_vuln, "javascript")
    )

    cs_vuln = """
class Legacy {
    void Run() {
        var a = new TripleDESCryptoServiceProvider();
        var b = DES.Create();
    }
}
"""
    assert (
        len(
            [
                h
                for h in scan_semantic_rules("Legacy.cs", cs_vuln, "csharp")
                if h["rule_id"] == "v34-crypto-deprecated-cipher"
            ]
        )
        == 2
    )

    safe_all = """
package modern
import (
    "crypto/aes"
    "crypto/cipher"
)
func seal(key, nonce, pt []byte) ([]byte, error) {
    description := "authenticated encryption"
    _ = description
    block, _ := aes.NewCipher(key)
    gcm, _ := cipher.NewGCM(block)
    return gcm.Seal(nil, nonce, pt, nil), nil
}
"""
    assert scan_semantic_rules("modern.go", safe_all, "go") == []


def test_v34_static_or_zero_iv_nonce_positives_and_negatives() -> None:
    py_vuln = """
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
iv = b"0123456789abcdef"
c1 = AES.new(key, AES.MODE_CBC, iv)
c2 = AES.new(key, AES.MODE_GCM, nonce=bytes(12))
ct1 = AESGCM(key).encrypt(b"\\x00" * 12, b"secret", None)
cc = ChaCha20Poly1305(key)
ct2 = cc.encrypt(b"fixed-nonce1", b"secret", None)
"""
    py_hits = [
        h
        for h in scan_semantic_rules("iv.py", py_vuln, "python")
        if h["rule_id"] == "v34-crypto-static-iv-nonce"
    ]
    assert len(py_hits) == 4

    js_vuln = """
const crypto = require("crypto");
const zeroIv = Buffer.alloc(16);
const c1 = crypto.createCipheriv("aes-256-cbc", key, zeroIv);
const c2 = crypto.createCipheriv("aes-256-gcm", key, Buffer.from("00112233445566778899aabb", "hex"));
"""
    js_hits = [
        h
        for h in scan_semantic_rules("iv.js", js_vuln, "javascript")
        if h["rule_id"] == "v34-crypto-static-iv-nonce"
    ]
    assert len(js_hits) == 2

    java_vuln = """
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
class BadIv {
    void f() {
        byte[] iv = new byte[12];
        GCMParameterSpec gcm = new GCMParameterSpec(128, iv);
        IvParameterSpec cbc = new IvParameterSpec("1234567890123456".getBytes());
    }
}
"""
    java_hits = [
        h
        for h in scan_semantic_rules("BadIv.java", java_vuln, "java")
        if h["rule_id"] == "v34-crypto-static-iv-nonce"
    ]
    assert len(java_hits) == 2

    go_vuln = """
package cryptoutil
import "crypto/cipher"
func sealZero(gcm cipher.AEAD, pt []byte) []byte {
    nonce := make([]byte, gcm.NonceSize())
    return gcm.Seal(nil, nonce, pt, nil)
}
"""
    assert "v34-crypto-static-iv-nonce" in _rules(scan_semantic_rules("iv.go", go_vuln, "go"))

    py_safe = """
import os, secrets
from Crypto.Cipher import AES
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.fernet import Fernet
iv = os.urandom(16)
c1 = AES.new(key, AES.MODE_CBC, iv)
nonce = secrets.token_bytes(12)
ct1 = AESGCM(key).encrypt(nonce, b"hello", None)
ct2 = ChaCha20Poly1305(key).encrypt(os.urandom(12), b"hello", None)
fernet_ct = Fernet(fkey).encrypt(b"literal-plaintext-not-a-nonce")
"""
    assert scan_semantic_rules("iv_safe.py", py_safe, "python") == []

    js_safe = """
const crypto = require("crypto");
const iv1 = crypto.randomBytes(12);
const c1 = crypto.createCipheriv("aes-256-gcm", key, iv1);
const iv2 = Buffer.alloc(16);
crypto.randomFillSync(iv2);
const c2 = crypto.createCipheriv("aes-256-cbc", key, iv2);
"""
    assert scan_semantic_rules("iv_safe.js", js_safe, "javascript") == []

    java_safe = """
import java.security.SecureRandom;
import javax.crypto.spec.GCMParameterSpec;
class GoodIv {
    GCMParameterSpec f() {
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);
        return new GCMParameterSpec(128, iv);
    }
}
"""
    assert scan_semantic_rules("GoodIv.java", java_safe, "java") == []

    go_safe = """
package cryptoutil
import (
    "crypto/cipher"
    "crypto/rand"
    "io"
)
func sealGood(gcm cipher.AEAD, pt []byte) ([]byte, error) {
    nonce := make([]byte, gcm.NonceSize())
    if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
        return nil, err
    }
    return gcm.Seal(nonce, nonce, pt, nil), nil
}
"""
    assert scan_semantic_rules("iv_safe.go", go_safe, "go") == []


def test_v34_weak_kdf_cost_and_salt_positives_and_negatives() -> None:
    py_vuln = """
import bcrypt, hashlib, os
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
s1 = bcrypt.gensalt(rounds=4)
dk1 = hashlib.pbkdf2_hmac("sha256", pw, os.urandom(16), 10000)
dk2 = hashlib.pbkdf2_hmac("sha256", pw, b"fixed-salt", 600_000)
dk3 = hashlib.scrypt(pw, salt=os.urandom(16), n=1024, r=8, p=1)
kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=b"", iterations=600000)
"""
    py_hits = [
        h
        for h in scan_semantic_rules("kdf.py", py_vuln, "python")
        if h["rule_id"] == "v34-crypto-weak-kdf-cost"
    ]
    assert len(py_hits) == 5

    js_vuln = """
const bcrypt = require("bcrypt");
const crypto = require("crypto");
bcrypt.hash(pw, 6);
crypto.pbkdf2Sync(pw, "static-salt", 50000, 32, "sha256");
crypto.scryptSync(pw, crypto.randomBytes(16), 64, { N: 4096 });
"""
    js_hits = [
        h
        for h in scan_semantic_rules("kdf.js", js_vuln, "javascript")
        if h["rule_id"] == "v34-crypto-weak-kdf-cost"
    ]
    assert len(js_hits) == 3

    go_vuln = """
package auth
func hashPw(pw []byte) {
    bcrypt.GenerateFromPassword(pw, bcrypt.MinCost)
    pbkdf2.Key(pw, []byte("static"), 10000, 32, sha256.New)
}
"""
    go_hits = [
        h
        for h in scan_semantic_rules("kdf.go", go_vuln, "go")
        if h["rule_id"] == "v34-crypto-weak-kdf-cost"
    ]
    assert len(go_hits) == 2

    py_safe = """
import bcrypt, hashlib, os
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
s1 = bcrypt.gensalt(rounds=12)
salt = os.urandom(16)
dk1 = hashlib.pbkdf2_hmac("sha256", pw, salt, 600_000)
dk2 = hashlib.scrypt(pw, salt=salt, n=16384, r=8, p=1)
kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=210000)
train_model(iterations=50)
"""
    assert scan_semantic_rules("kdf_safe.py", py_safe, "python") == []

    js_safe = """
const bcrypt = require("bcrypt");
const crypto = require("crypto");
const salt = crypto.randomBytes(16);
bcrypt.hash(pw, 12);
crypto.pbkdf2Sync(pw, salt, 210000, 32, "sha256");
crypto.scryptSync(pw, salt, 64, { N: 16384, r: 8, p: 1 });
"""
    assert scan_semantic_rules("kdf_safe.js", js_safe, "javascript") == []


def test_v34_weak_password_hash_positives_and_negatives() -> None:
    py_vuln = """
import hashlib
def store_password(raw_password: str) -> str:
    return hashlib.md5(raw_password.encode()).hexdigest()

def verify_user_pass(passwd: str) -> str:
    return hashlib.sha1(passwd.encode()).hexdigest()
"""
    py_hits = [
        h
        for h in scan_semantic_rules("pw.py", py_vuln, "python")
        if h["rule_id"] == "v34-crypto-weak-password-hash"
    ]
    assert len(py_hits) == 2

    js_vuln = """
const crypto = require("crypto");
function hashPassword(password) {
  return crypto.createHash("sha1").update(password).digest("hex");
}
"""
    assert "v34-crypto-weak-password-hash" in _rules(
        scan_semantic_rules("pw.js", js_vuln, "javascript")
    )

    php_vuln = """<?php
function savePassword($password) {
    return md5($password);
}
"""
    assert "v34-crypto-weak-password-hash" in _rules(scan_semantic_rules("pw.php", php_vuln, "php"))

    # Hardened negative controls: SHA-256 non-password cache/checksum AND non-password MD5 checksum.
    py_safe = """
import hashlib
from argon2 import PasswordHasher

def get_cache_key(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()

def compute_file_checksum(chunk: bytes) -> str:
    return hashlib.md5(chunk, usedforsecurity=False).hexdigest()

def compute_etag(body: bytes) -> str:
    return hashlib.md5(body).hexdigest()

def hash_password(password: str) -> str:
    return PasswordHasher().hash(password)
"""
    assert scan_semantic_rules("cache_safe.py", py_safe, "python") == []


def test_v34_rsa_pkcs1v15_and_weak_key_size_positives_and_negatives() -> None:
    py_vuln = """
from cryptography.hazmat.primitives.asymmetric import rsa, dsa, padding
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_v1_5
priv = rsa.generate_private_key(public_exponent=65537, key_size=1024)
dsa_priv = dsa.generate_private_key(key_size=1024)
legacy = RSA.generate(1024)
ct1 = priv.public_key().encrypt(b"secret", padding.PKCS1v15())
cipher = PKCS1_v1_5.new(legacy)
"""
    py_hits = scan_semantic_rules("rsa.py", py_vuln, "python")
    assert len([h for h in py_hits if h["rule_id"] == "v34-crypto-weak-key-size"]) == 3
    assert len([h for h in py_hits if h["rule_id"] == "v34-crypto-rsa-pkcs1v15"]) == 2

    java_vuln = """
import java.security.KeyPairGenerator;
import javax.crypto.Cipher;
class RsaVuln {
    void f() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(1024);
        Cipher c = Cipher.getInstance("RSA/ECB/PKCS1Padding");
    }
}
"""
    java_hits = scan_semantic_rules("RsaVuln.java", java_vuln, "java")
    assert {"v34-crypto-weak-key-size", "v34-crypto-rsa-pkcs1v15"}.issubset(_rules(java_hits))

    go_vuln = """
package asym
import (
    "crypto/rand"
    "crypto/rsa"
)
func wrap(msg []byte) ([]byte, error) {
    k, _ := rsa.GenerateKey(rand.Reader, 1024)
    return rsa.EncryptPKCS1v15(rand.Reader, &k.PublicKey, msg)
}
"""
    go_hits = scan_semantic_rules("asym.go", go_vuln, "go")
    assert {"v34-crypto-weak-key-size", "v34-crypto-rsa-pkcs1v15"}.issubset(_rules(go_hits))

    js_vuln = """
const crypto = require("crypto");
const { publicKey } = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });
const out = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING }, buf);
"""
    js_hits = scan_semantic_rules("asym.js", js_vuln, "javascript")
    assert {"v34-crypto-weak-key-size", "v34-crypto-rsa-pkcs1v15"}.issubset(_rules(js_hits))

    # Hardened negative controls: OAEP, 2048/4096-bit keys, ECC 256-bit keys, and PKCS1v15 *signing*.
    py_safe = """
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives import hashes
priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ec_priv = ec.generate_private_key(ec.SECP256R1())
ct = priv.public_key().encrypt(
    b"secret",
    padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
)
sig = priv.sign(
    b"message",
    padding.PKCS1v15(),
    hashes.SHA256(),
)
"""
    assert scan_semantic_rules("rsa_safe.py", py_safe, "python") == []

    go_safe = """
package asym
import (
    "crypto/ecdsa"
    "crypto/elliptic"
    "crypto/rand"
    "crypto/rsa"
    "crypto/sha256"
)
func wrapSafe(msg []byte) ([]byte, error) {
    k, _ := rsa.GenerateKey(rand.Reader, 2048)
    _, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
    return rsa.EncryptOAEP(sha256.New(), rand.Reader, &k.PublicKey, msg, nil)
}
"""
    assert scan_semantic_rules("asym_safe.go", go_safe, "go") == []


def test_v34_tls_verify_disabled_positives_negatives_and_non_duplication() -> None:
    py_vuln = """
import aiohttp, requests, ssl
r = requests.get("https://internal.example", verify=False)
ctx = ssl._create_unverified_context()
ctx2 = ssl.create_default_context()
ctx2.check_hostname = False
ctx2.verify_mode = ssl.CERT_NONE
conn = aiohttp.TCPConnector(ssl=False)
"""
    py_hits = [
        h
        for h in scan_semantic_rules("tls.py", py_vuln, "python")
        if h["rule_id"] == "v34-crypto-tls-verify-disabled"
    ]
    assert len(py_hits) == 5

    js_vuln = """
process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";
const https = require("https");
const agent = new https.Agent({ rejectUnauthorized: false });
"""
    js_hits = [
        h
        for h in scan_semantic_rules("tls.js", js_vuln, "javascript")
        if h["rule_id"] == "v34-crypto-tls-verify-disabled"
    ]
    assert len(js_hits) == 2

    java_vuln = """
import javax.net.ssl.*;
import java.security.cert.X509Certificate;
class TrustAllCerts implements X509TrustManager {
    public void checkClientTrusted(X509Certificate[] chain, String authType) {}
    public void checkServerTrusted(X509Certificate[] chain, String authType) {
        // intentionally empty
    }
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
}
"""
    java_hits = [
        h
        for h in scan_semantic_rules("TrustAllCerts.java", java_vuln, "java")
        if h["rule_id"] == "v34-crypto-tls-verify-disabled"
    ]
    assert len(java_hits) >= 2

    # Hardened negative controls
    py_safe = """
import requests, ssl, jwt
r = requests.get("https://api.example", verify=True)
r2 = requests.get("https://internal.example", verify="/etc/ssl/ca.pem")
ctx = ssl.create_default_context()
ctx.check_hostname = True
ctx.verify_mode = ssl.CERT_REQUIRED
"""
    assert scan_semantic_rules("tls_safe.py", py_safe, "python") == []

    # JWT verify=False must emit sem-jwt-verify-disabled ONLY, not v34-crypto-tls-verify-disabled.
    jwt_hits = scan_semantic_rules(
        "jwt_old.py", "payload = jwt.decode(tok, verify=False)\n", "python"
    )
    assert _rules(jwt_hits) == {"sem-jwt-verify-disabled"}

    java_safe = """
import javax.net.ssl.*;
import java.security.cert.X509Certificate;
class StrictTrustManager implements X509TrustManager {
    private final X509TrustManager delegate;
    StrictTrustManager(X509TrustManager delegate) { this.delegate = delegate; }
    public void checkClientTrusted(X509Certificate[] chain, String authType) throws java.security.cert.CertificateException {
        delegate.checkClientTrusted(chain, authType);
    }
    public void checkServerTrusted(X509Certificate[] chain, String authType) throws java.security.cert.CertificateException {
        delegate.checkServerTrusted(chain, authType);
    }
    public X509Certificate[] getAcceptedIssuers() { return delegate.getAcceptedIssuers(); }
}
"""
    assert scan_semantic_rules("StrictTrustManager.java", java_safe, "java") == []

    # Go InsecureSkipVerify and C# ServerCertificateCustomValidationCallback must NOT duplicate.
    go_hits = scan_semantic_rules(
        "client.go",
        "package net\nvar cfg = &tls.Config{InsecureSkipVerify: true}\n",
        "go",
    )
    assert _rules(go_hits) == {"sem-go-tls-insecure-skip-verify"}


def test_v34_hardcoded_pem_and_hmac_secret_with_redaction() -> None:
    pem_body_tok = "MIIEowIBAAKCAQEAtSyntheticKeyMaterialBodyDoNotLeak123456"
    hmac_fallback = "synthetic-hmac-fallback-9988"
    hmac_inline = "synthetic-inline-hmac-key-77"
    py_vuln = (
        f'PRIVATE_PEM = "-----BEGIN RSA PRIVATE KEY-----\\n{pem_body_tok}"\n'
        f'HMAC_SECRET = os.getenv("HMAC_SECRET", "{hmac_fallback}")\n'
        f'sig = hmac.new(b"{hmac_inline}", body, hashlib.sha256).hexdigest()\n'
    )
    hits = scan_semantic_rules("secrets.py", py_vuln, "python")
    assert {
        "v34-crypto-hardcoded-pem-private-key",
        "v34-crypto-hardcoded-hmac-secret",
    }.issubset(_rules(hits))
    serialized = json.dumps(hits)
    assert pem_body_tok not in serialized
    assert hmac_fallback not in serialized
    assert hmac_inline not in serialized

    js_secret = "node-hmac-fallback-token-42"
    js_vuln = (
        f'const hmacSecret = process.env.HMAC_SECRET || "{js_secret}";\n'
        f'const mac = crypto.createHmac("sha256", "{js_secret}").update(msg).digest("hex");\n'
    )
    js_hits = scan_semantic_rules("hmac.js", js_vuln, "javascript")
    assert _rules(js_hits) == {"v34-crypto-hardcoded-hmac-secret"}
    assert js_secret not in json.dumps(js_hits)

    py_safe = '''
import os, hmac, hashlib
PUBLIC_PEM = """-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA
-----END PUBLIC KEY-----"""
def is_private_pem(blob: str) -> bool:
    return blob.startswith("-----BEGIN PRIVATE KEY-----")

HMAC_SECRET = os.environ["HMAC_SECRET"]
sig = hmac.new(HMAC_SECRET.encode(), b"payload", hashlib.sha256).hexdigest()
'''
    assert scan_semantic_rules("secrets_safe.py", py_safe, "python") == []


def test_v34_c_cpp_memory_rules_positives_and_negatives(monkeypatch: pytest.MonkeyPatch) -> None:
    c_vuln = """
#include <stdlib.h>
#include <string.h>

void safe_sibling(const char *src, size_t len) {
    char buf[64];
    if (len > sizeof(buf)) return;
    memcpy(buf, src, len);
}

void vuln_copy(const char *src, size_t user_len, int signed_len) {
    char buf[64];
    memcpy(buf, src, user_len);
    char buf2[32];
    if (signed_len < 0) return;
    memmove(buf2, src, signed_len);
    char name[16];
    strncpy(name, src, user_len);
}

void *vuln_alloc(size_t count, size_t elem_sz, size_t hdr_len, size_t body_len) {
    void *p1 = malloc(count * elem_sz);
    size_t total = hdr_len + body_len;
    void *p2 = calloc(total, 1);
    return p1 ? p1 : p2;
}

int vuln_uaf(struct Node *p) {
    free(p);
    return p->val;
}
"""
    hits = _scan_c_cpp("native/mem.c", c_vuln, "c")
    assert {
        "v34-mem-c-unchecked-copy",
        "v34-mem-c-alloc-int-overflow",
        "v34-mem-c-use-after-free",
    }.issubset(_rules(hits))
    assert len([h for h in hits if h["rule_id"] == "v34-mem-c-unchecked-copy"]) == 3
    assert len([h for h in hits if h["rule_id"] == "v34-mem-c-alloc-int-overflow"]) == 2
    assert len([h for h in hits if h["rule_id"] == "v34-mem-c-use-after-free"]) == 1

    # Also verify scan_semantic_rules integration when _SEMANTIC_LANGS includes "c"/"cpp".
    monkeypatch.setattr(
        semantic_rules,
        "_SEMANTIC_LANGS",
        semantic_rules._SEMANTIC_LANGS | {"c", "cpp"},
    )
    via_facade = scan_semantic_rules("native/mem.cpp", c_vuln, "cpp")
    assert {
        "v34-mem-c-unchecked-copy",
        "v34-mem-c-alloc-int-overflow",
        "v34-mem-c-use-after-free",
    }.issubset(_rules(via_facade))

    c_safe = """
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

void safe_copy(const char *src, size_t len) {
    char buf[64];
    if (len > sizeof(buf)) return;
    memcpy(buf, src, len);
    char dst[32];
    strncpy(dst, src, sizeof(dst) - 1);
    dst[sizeof(dst) - 1] = '\\0';
    memcpy(dst, src, sizeof(dst));
}

void *safe_alloc(size_t count, size_t elem_sz, const char *s) {
    void *a = calloc(count, sizeof(int));
    if (count > SIZE_MAX / sizeof(int)) return NULL;
    void *b = malloc(count * sizeof(int));
    size_t total = 0;
    if (__builtin_mul_overflow(count, elem_sz, &total)) return NULL;
    void *c = malloc(total);
    void *d = malloc(16 * sizeof(int));
    char *dup = malloc(strlen(s) + 1);
    return a ? a : (b ? b : (c ? c : (d ? d : dup)));
}

int safe_uaf(struct Node *p, int err, int flag) {
    free(p);
    size_t sz = sizeof(*p);
    (void)sz;
    p = NULL;
    if (p != NULL) {
        return p->val;
    }
    if (err) {
        free(p);
        return -1;
    }
    if (flag) {
        free(p);
    } else {
        return p ? p->val : 0;
    }
    return 0;
}
"""
    assert _scan_c_cpp("native/mem_safe.c", c_safe, "c") == []


def test_v34_go_unsafe_slice_header_positives_and_negatives() -> None:
    go_vuln = """
package zerocopy
import (
    "reflect"
    "unsafe"
)
func bytesToStr(b []byte) string {
    hdr := (*reflect.SliceHeader)(unsafe.Pointer(&b))
    _ = hdr
    return *(*string)(unsafe.Pointer(&b))
}
func strToBytes(s string) []byte {
    var sh reflect.StringHeader
    sh.Data = uintptr(unsafe.Pointer(&s))
    return *(*[]byte)(unsafe.Pointer(&sh))
}
"""
    hits = [
        h
        for h in scan_semantic_rules("zerocopy/cast.go", go_vuln, "go")
        if h["rule_id"] == "v34-mem-go-unsafe-slice-header"
    ]
    assert len(hits) >= 3

    go_safe = """
package zerocopy
import "unsafe"
func bytesToStrSafe(b []byte) string {
    if len(b) == 0 {
        return ""
    }
    return unsafe.String(unsafe.SliceData(b), len(b))
}
func strToBytesSafe(s string) []byte {
    return unsafe.Slice(unsafe.StringData(s), len(s))
}
"""
    assert scan_semantic_rules("zerocopy/safe.go", go_safe, "go") == []


def test_v34_64kb_redos_linear_time_and_scanner_integration(tmp_path: Path) -> None:
    adversarial_cases = [
        ("py", "python", ("x = 'ok'\n" * 4000) + ("hashlib.pbkdf2_hmac(" * 1500)),
        ("py_comment", "python", ("# AES.MODE_ECB verify=False\n" * 2600) + "ok = 1\n"),
        ("js", "javascript", ("createCipheriv(" * 5200) + "\nconst x = 1;\n"),
        ("js_brace_ws", "javascript", "const iv = {" + (" " * 65540) + "!;\n"),
        ("java", "java", ("checkServerTrusted(" * 3500) + "\nclass A {}\n"),
        ("go", "go", ("package p\n" + "// reflect.SliceHeader\n" * 3000)),
        ("c_unclosed", "c", ("memcpy(dst, src, " * 4000)),
        ("c_memcpy_closed", "c", ("char dst[64];\n" + "memcpy(dst, src, sizeof(dst));\n" * 2200)),
        ("c_whitespace_boundary", "c", ("from " + " " * 65540 + ";\nmemcpy(dst, src, n);\n")),
        ("c_free", "c", ("free(p); p = NULL;\n" * 3800)),
    ]
    for idx, (tag, lang, payload) in enumerate(adversarial_cases):
        assert len(payload.encode("utf-8")) >= 64 * 1024, tag
        t0 = time.perf_counter()
        if lang == "c":
            res = _scan_c_cpp(f"redos_{idx}.c", payload, "c")
        else:
            res = scan_semantic_rules(f"redos_{idx}.{tag}", payload, lang)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert res == []
        assert elapsed_ms < 50.0, f"{tag} took {elapsed_ms:.1f}ms (> 50ms)"

    # Direct 64KB regex ReDoS checks (including verifier-reported adversarial probes).
    direct_regex_probes = [
        ("hmac_cat", memory_and_crypto._HMAC_VAR_ASSIGN_RE, ("hmac_secret" * 5960) + " = "),
        (
            "hmac_ws",
            memory_and_crypto._HMAC_VAR_ASSIGN_RE,
            'HMAC_SECRET = os.getenv("X", ' + (" " * 65520),
        ),
        ("alloc_eq_ws", memory_and_crypto._C_ALLOC_ASSIGN_RE, "x = " + (" " * 65540)),
        ("alloc_semi_ws", memory_and_crypto._C_ALLOC_ASSIGN_RE, "; " + (" " * 65540)),
        ("func_boundary_ws", memory_and_crypto._C_FUNC_BOUNDARY_RE, "from " + (" " * 65540) + ";"),
        (
            "static_bytes_brace_ws",
            memory_and_crypto._STATIC_BYTES_EXPR_RE,
            "{" + (" " * 65540) + "!",
        ),
    ]
    for probe_name, rx, text in direct_regex_probes:
        assert len(text.encode("utf-8")) >= 64 * 1024, probe_name
        t0 = time.perf_counter()
        assert rx.search(text) is None
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert elapsed_ms < 50.0, f"{probe_name} took {elapsed_ms:.1f}ms (> 50ms)"

    # End-to-end OfflineVulnDbStore scanner integration check for non-C languages.
    proj = tmp_path / "repo"
    proj.mkdir()
    (proj / "crypto_bad.py").write_text(
        "from Crypto.Cipher import AES\nc = AES.new(k, AES.MODE_ECB)\n",
        encoding="utf-8",
    )
    (proj / "crypto_ok.py").write_text(
        "import hashlib\nd = hashlib.sha256(cache_key.encode()).hexdigest()\n",
        encoding="utf-8",
    )
    hits = scan_code_with_offline_db(proj, store=OfflineVulnDbStore(data_dir=tmp_path / "store"))
    assert any(
        h["file_path"] == "crypto_bad.py" and h["pattern_id"] == "v34-crypto-aes-ecb-mode"
        for h in hits
    )
    assert not any(h["file_path"] == "crypto_ok.py" for h in hits)
