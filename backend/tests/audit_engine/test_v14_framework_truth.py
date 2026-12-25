"""Tests for the v14 deterministic Framework Ground-Truth Layer."""

from __future__ import annotations

import json
from pathlib import Path

from app.services.audit_engine.blackboard.models import CandidateFinding
from app.services.audit_engine.framework_truth import (
    ConfigFact,
    FilterRule,
    FrameworkTruthTable,
    SqlBindingSite,
    TruthConflict,
    check_finding_against_truth,
    extract_framework_truth,
    format_truth_prompt_digest,
)


def _write(root: Path, rel_path: str, content: str) -> Path:
    path = root / rel_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _build_ruoyi_fixture(root: Path) -> None:
    _write(
        root,
        "src/main/resources/application-druid.yml",
        """spring:
  datasource:
    druid:
      statViewServlet:
        enabled: true
        url-pattern: /druid/*
        loginUsername: ruoyi
        loginPassword: 123456
""",
    )
    _write(
        root,
        "src/main/resources/application.yml",
        """shiro:
  captchaEnabled: true
  cookie:
    cipherKey: "SecretCipherKey123456=="
csrf:
  enabled: true
xss:
  enabled: true
  excludes: /system/notice/*
""",
    )
    _write(
        root,
        "src/main/resources/generator.yml",
        """gen:
  allowOverwrite: false
  autoRemovePre: false
""",
    )
    _write(
        root,
        "src/main/resources/application-extra.properties",
        "spring.datasource.druid.statViewServlet.resetEnable=false\n",
    )
    _write(
        root,
        "src/main/resources/application-broken.yml",
        "spring:\n  datasource:\n    bad: [unterminated\n  druid:\n    statViewServlet:\n      deny: 10.0.0.1\n",
    )
    _write(
        root,
        "src/main/java/com/ruoyi/framework/config/ShiroConfig.java",
        """package com.ruoyi.framework.config;
public class ShiroConfig {
    public ShiroFilterFactoryBean shiroFilterFactoryBean() {
        LinkedHashMap<String, String> filterChainDefinitionMap = new LinkedHashMap<>();
        filterChainDefinitionMap.put("/captcha/captchaImage", "anon");
        filterChainDefinitionMap.put("/login", "anon");
        // filterChainDefinitionMap.put("/druid/**", "anon");
        filterChainDefinitionMap.put("/**", "user");
        return factory;
    }
}
""",
    )
    _write(
        root,
        "src/main/java/com/ruoyi/framework/config/SecurityConfig.java",
        """package com.ruoyi.framework.config;
public class SecurityConfig {
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
            .csrf(csrf -> csrf.disable())
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/health").permitAll()
                .anyRequest().authenticated()
            )
            .build();
    }
}
""",
    )
    _write(
        root,
        "src/main/java/com/ruoyi/web/controller/PublicController.java",
        """package com.ruoyi.web.controller;
@RestController
@RequestMapping("/public")
public class PublicController {
    @Anonymous
    @GetMapping("/ping")
    public String ping() {
        return "pong";
    }
}
""",
    )
    _write(
        root,
        "src/main/resources/mapper/UserMapper.xml",
        """<?xml version="1.0" encoding="UTF-8" ?>
<!DOCTYPE mapper PUBLIC "-//mybatis.org//DTD Mapper 3.0//EN" "http://mybatis.org/dtd/mybatis-3-mapper.dtd">
<mapper namespace="com.ruoyi.UserMapper">
  <!-- SELECT * FROM sys_user ORDER BY ${ignoredCol} -->
  <select id="selectUsers">
    SELECT * FROM sys_user WHERE user_id = #{userId} ${params.dataScope}
  </select>
</mapper>
""",
    )


def test_ruoyi_extraction_and_secret_redaction(tmp_path: Path) -> None:
    _build_ruoyi_fixture(tmp_path)
    table = extract_framework_truth(tmp_path)

    assert isinstance(table, FrameworkTruthTable)
    assert {"spring_boot", "shiro", "druid", "mybatis", "spring_security"} <= set(table.frameworks)

    public_json = json.dumps(table.to_public_dict())
    digest = format_truth_prompt_digest(table, target_files=["src/main/resources/generator.yml"])
    for raw_secret in ("123456", "SecretCipherKey123456=="):
        assert raw_secret not in public_json
        assert raw_secret not in repr(table)
        assert raw_secret not in digest

    pwd_facts = [
        f
        for f in table.config_facts
        if f.key == "spring.datasource.druid.statViewServlet.loginPassword"
    ]
    assert len(pwd_facts) == 1
    pwd = pwd_facts[0]
    assert isinstance(pwd, ConfigFact)
    assert pwd.is_secret is True
    assert pwd.value_masked == "[REDACTED len=6]"
    assert pwd.matches_value("123456") is True
    assert pwd.matches_value("ruoyi") is False
    assert "_salt" not in pwd.to_public_dict()

    user_facts = [
        f
        for f in table.config_facts
        if f.key == "spring.datasource.druid.statViewServlet.loginUsername"
    ]
    assert user_facts and user_facts[0].value_masked == "ruoyi"

    overwrite_flags = table.feature_flags["gen.allowOverwrite"]
    assert overwrite_flags["enabled"] is False
    assert overwrite_flags["kind"] == "feature"
    assert table.feature_flags["shiro.captchaEnabled"]["kind"] == "defense"
    assert table.feature_flags["spring_security.csrf.enabled"]["enabled"] is False

    assert "/captcha/captchaImage" in table.anonymous_paths
    assert "/login" in table.anonymous_paths
    assert "/public/ping" in table.anonymous_paths
    assert "/health" in table.anonymous_paths
    assert "/druid/**" not in table.anonymous_paths

    assert any(
        isinstance(r, FilterRule)
        and r.pattern == "/**"
        and r.expression == "user"
        and r.auth_required
        for r in table.filter_rules
    )
    assert any(
        isinstance(s, SqlBindingSite) and s.kind == "interpolated" for s in table.sql_binding_sites
    )
    assert any(
        isinstance(s, SqlBindingSite) and s.kind == "parameterized" for s in table.sql_binding_sites
    )
    assert all("ignoredCol" not in s.snippet for s in table.sql_binding_sites)
    assert any("Malformed YAML" in note for note in table.notes)

    # Target-file prioritization places generator.yml facts ahead of unrelated files.
    gen_pos = digest.find("gen.allowOverwrite")
    druid_pos = digest.find("statViewServlet.loginUsername")
    assert 0 < gen_pos < druid_pos


def test_ruoyi_conflict_detection_covers_all_codes(tmp_path: Path) -> None:
    _build_ruoyi_fixture(tmp_path)
    table = extract_framework_truth(tmp_path)

    # 1. Credential mismatch (CandidateFinding model)
    bad_cred = CandidateFinding(
        finding_id="f1",
        author_agent_id="hunter",
        title="Default Druid console credentials ruoyi/ruoyi",
        vulnerability_type="default_credentials",
        severity="high",
        file_path="src/main/resources/application-druid.yml",
        summary="Druid statViewServlet allows login using default credentials ruoyi/ruoyi.",
    )
    conflicts = check_finding_against_truth(bad_cred, table)
    cred_conflicts = [c for c in conflicts if c.code == "credential_mismatch"]
    assert cred_conflicts
    assert isinstance(cred_conflicts[0], TruthConflict)
    assert "123456" not in cred_conflicts[0].message
    assert "123456" not in cred_conflicts[0].expected_summary

    # Matching credentials produce no credential_mismatch.
    good_cred = {
        "title": "Druid monitor credentials configured",
        "severity": "medium",
        "file_path": "src/main/resources/application-druid.yml",
        "summary": "Druid statViewServlet uses login credentials ruoyi/123456.",
    }
    assert not [
        c for c in check_finding_against_truth(good_cred, table) if c.code == "credential_mismatch"
    ]

    # JSON-style password mismatch does not echo secret.
    json_pwd = {
        "title": "Hardcoded Druid password",
        "severity": "high",
        "file_path": "src/main/resources/application-druid.yml",
        "poc_script": '{"username": "ruoyi", "password": "wrongpassword"}',
    }
    json_conflicts = [
        c for c in check_finding_against_truth(json_pwd, table) if c.code == "credential_mismatch"
    ]
    assert json_conflicts
    assert "123456" not in json_conflicts[0].message
    assert "wrongpassword" not in json_conflicts[0].message

    # Remediation guide text does not trigger false credential mismatch.
    remed_only = {
        "title": "Weak config",
        "severity": "low",
        "summary": "Review Druid console exposure.",
        "remediation_guide": "Do not use default credentials ruoyi/ruoyi in production.",
    }
    assert not check_finding_against_truth(remed_only, table)

    # 2. Catch-all auth contradiction
    unauth_druid = {
        "title": "Unauthenticated Druid SQL monitor exposure",
        "severity": "high",
        "summary": "Anonymous access to /druid/index.html without authentication exposes SQL stats.",
    }
    auth_conflicts = [
        c
        for c in check_finding_against_truth(unauth_druid, table)
        if c.code == "catch_all_auth_contradiction"
    ]
    assert auth_conflicts

    # Paths covered by anon or @Anonymous do not trigger contradiction.
    anon_ok = {
        "title": "Unauthenticated captcha endpoint",
        "severity": "low",
        "summary": "GET /captcha/captchaImage and /public/ping are accessible without authentication.",
    }
    assert not [
        c
        for c in check_finding_against_truth(anon_ok, table)
        if c.code == "catch_all_auth_contradiction"
    ]

    # 3. Default-disabled feature claimed as high severity
    disabled_high = {
        "title": "RuoYi code generator arbitrary file overwrite",
        "severity": "high",
        "summary": "gen.allowOverwrite enables arbitrary file overwrite during code generation.",
    }
    disabled_conflicts = [
        c
        for c in check_finding_against_truth(disabled_high, table)
        if c.code == "default_disabled_high_claim"
    ]
    assert disabled_conflicts

    # Acknowledging default-disabled or low severity avoids conflict.
    disabled_ack = {
        "title": "RuoYi generator overwrite",
        "severity": "high",
        "summary": "allowOverwrite is disabled by default; requires enabling in generator.yml.",
    }
    assert not [
        c
        for c in check_finding_against_truth(disabled_ack, table)
        if c.code == "default_disabled_high_claim"
    ]
    disabled_low = {
        "title": "RuoYi generator overwrite",
        "severity": "low",
        "summary": "gen.allowOverwrite can overwrite files.",
    }
    assert not [
        c
        for c in check_finding_against_truth(disabled_low, table)
        if c.code == "default_disabled_high_claim"
    ]

    # 4. Config value mismatch
    cfg_mismatch = {
        "title": "Unsafe config",
        "severity": "medium",
        "summary": "generator.yml sets allowOverwrite: true and captchaEnabled: false.",
    }
    cfg_conflicts = [
        c
        for c in check_finding_against_truth(cfg_mismatch, table)
        if c.code == "config_value_mismatch"
    ]
    assert len(cfg_conflicts) == 2

    # Defense flag disabled must NOT trigger default_disabled_high_claim.
    defense_claim = {
        "title": "CSRF protection disabled",
        "severity": "high",
        "summary": "spring_security.csrf.enabled is disabled in SecurityConfig.",
    }
    assert not [
        c
        for c in check_finding_against_truth(defense_claim, table)
        if c.code == "default_disabled_high_claim"
    ]

    assert check_finding_against_truth(bad_cred, None) == []


def test_python_fastapi_django_flask_extraction(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "mysite/settings.py",
        """DEBUG = False
SECRET_KEY = "super-secret-django-key"
INSTALLED_APPS = ["django.contrib.auth"]
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
]
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]
}
TEMPLATES = [{"BACKEND": "django.template.backends.django.DjangoTemplates", "OPTIONS": {"autoescape": True}}]
""",
    )
    _write(
        tmp_path,
        "api/main.py",
        """from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
def verify_token(): pass
app = FastAPI(dependencies=[Depends(verify_token)])
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
""",
    )
    _write(
        tmp_path,
        "web/render.py",
        """from jinja2 import Environment
env = Environment()
""",
    )
    _write(
        tmp_path,
        "flask_app/app.py",
        """from flask import Flask
from flask_wtf import CSRFProtect
app = Flask(__name__)
app.config["DEBUG"] = False
CSRFProtect(app)
""",
    )

    table = extract_framework_truth(tmp_path)
    assert {"django", "fastapi", "flask", "jinja2"} <= set(table.frameworks)
    assert "super-secret-django-key" not in json.dumps(table.to_public_dict())
    assert table.feature_flags["django.debug"]["enabled"] is False
    assert table.feature_flags["django.csrf_middleware"]["enabled"] is True
    assert table.feature_flags["fastapi.cors"]["enabled"] is True
    assert any(
        r.framework == "fastapi" and r.expression == "Depends(verify_token)" and r.auth_required
        for r in table.filter_rules
    )
    assert any(
        r.framework == "django" and "IsAuthenticated" in r.expression and r.auth_required
        for r in table.filter_rules
    )
    assert any(
        f.key == "fastapi.cors.allow_origins" and f.value_masked == '["*"]'
        for f in table.config_facts
    )

    debug_finding = {
        "title": "Django debug mode stack trace disclosure",
        "severity": "medium",
        "summary": "Debug mode exposes internal secrets on error pages.",
    }
    assert any(
        c.code == "default_disabled_high_claim"
        for c in check_finding_against_truth(debug_finding, table)
    )


def test_go_gin_echo_and_net_http_extraction(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "main.go",
        """package main
import (
    "html/template"
    "net/http"
    "time"
    "github.com/gin-gonic/gin"
)
func main() {
    r := gin.New()
    r.Use(AuthMiddleware(), cors.Default())
    srv := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, TLSConfig: nil}
    _ = template.New("home")
    srv.ListenAndServeTLS("cert.pem", "key.pem")
}
""",
    )
    _write(
        tmp_path,
        "echo_srv.go",
        """package main
import (
    "text/template"
    "github.com/labstack/echo/v4"
    "github.com/labstack/echo/v4/middleware"
)
func setup() {
    e := echo.New()
    e.Use(middleware.JWT([]byte("secret")))
    _ = template.New("raw")
}
""",
    )

    table = extract_framework_truth(tmp_path)
    assert {"gin", "echo"} <= set(table.frameworks)
    assert any(
        r.framework == "gin" and r.expression == "AuthMiddleware()" and r.auth_required
        for r in table.filter_rules
    )
    assert any(
        r.framework == "gin" and r.expression == "cors.Default()" and not r.auth_required
        for r in table.filter_rules
    )
    assert any(
        r.framework == "echo" and "JWT" in r.expression and r.auth_required
        for r in table.filter_rules
    )
    assert table.feature_flags["go.html_template"]["enabled"] is True
    assert table.feature_flags["go.text_template"]["enabled"] is True
    assert any(
        f.key == "go.http.server.timeouts_configured" and f.raw_bool is True
        for f in table.config_facts
    )
    assert any(
        f.key == "go.http.server.listen_tls" and f.raw_bool is True for f in table.config_facts
    )


def test_node_express_nestjs_and_proxy_extraction(tmp_path: Path) -> None:
    _write(
        tmp_path,
        "package.json",
        json.dumps(
            {
                "dependencies": {
                    "express": "^4.18.0",
                    "@nestjs/core": "^10.0.0",
                    "react": "^18.0.0",
                    "vue": "^3.4.0",
                }
            }
        ),
    )
    _write(
        tmp_path,
        "server.js",
        """const express = require('express')
const app = express()
app.use(helmet())
app.use(cors({ origin: '*' }))
app.use('/api', authMiddleware)
""",
    )
    _write(
        tmp_path,
        "app.module.ts",
        """import { APP_GUARD } from '@nestjs/core';
const providers = [{ provide: APP_GUARD, useClass: JwtAuthGuard }];
""",
    )
    _write(
        tmp_path,
        "main.ts",
        """import { ValidationPipe } from '@nestjs/common';
app.useGlobalPipes(new ValidationPipe({ whitelist: true }));
""",
    )
    _write(
        tmp_path,
        "users.controller.ts",
        """import { Controller, Get } from '@nestjs/common';
@Controller('users')
export class UsersController {
  @Public()
  @Get('health')
  health() { return 'ok'; }
}
""",
    )
    _write(
        tmp_path,
        "vite.config.ts",
        """export default {
  server: {
    proxy: {
      '/api': { target: 'http://localhost:8080', changeOrigin: true }
    }
  }
}
""",
    )
    _write(tmp_path, "src/App.vue", "<template><div/></template>\n")
    _write(tmp_path, "src/Widget.tsx", "export const Widget = () => null;\n")

    table = extract_framework_truth(tmp_path)
    assert {"express", "nestjs", "react", "vue"} <= set(table.frameworks)
    assert table.feature_flags["express.helmet"]["enabled"] is True
    assert table.feature_flags["express.cors"]["enabled"] is True
    assert any(
        r.framework == "express" and r.pattern == "/api" and r.auth_required
        for r in table.filter_rules
    )
    assert any(
        r.framework == "nestjs" and r.expression == "APP_GUARD:JwtAuthGuard" and r.auth_required
        for r in table.filter_rules
    )
    assert table.feature_flags["nestjs.validation_pipe"]["enabled"] is True
    assert "/users/health" in table.anonymous_paths
    assert any(
        f.key == "proxy./api" and f.value_masked == "http://localhost:8080"
        for f in table.config_facts
    )


def test_edge_cases_empty_truncation_and_symlink(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist"
    assert extract_framework_truth(missing).frameworks == []
    assert format_truth_prompt_digest(None) == ""
    assert format_truth_prompt_digest(extract_framework_truth(missing)) == ""

    outside = tmp_path / "outside.yml"
    outside.write_text("secret:\n  password: outside-secret-value\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    _write(repo, "src/main/resources/application.yml", "gen:\n  allowOverwrite: false\n")
    link = repo / "src/main/resources/application-link.yml"
    link.symlink_to(outside)

    table = extract_framework_truth(repo)
    assert "outside-secret-value" not in json.dumps(table.to_public_dict())
    assert not any("outside-secret" in f.key for f in table.config_facts)

    # max_chars strictly enforced
    digest = format_truth_prompt_digest(table, max_chars=40)
    assert len(digest) <= 40
    assert format_truth_prompt_digest(table, max_chars=0) == ""

    # statViewServlet.enabled=false must NOT false-positive on generic word "enabled"
    repo2 = tmp_path / "repo2"
    _write(
        repo2,
        "src/main/resources/application-druid.yml",
        "spring:\n  datasource:\n    druid:\n      statViewServlet:\n        enabled: false\n",
    )
    table2 = extract_framework_truth(repo2)
    unrelated = {
        "title": "Arbitrary SSRF when webhook feature is enabled",
        "severity": "high",
        "summary": "Webhook callback endpoint fetches attacker URL.",
    }
    assert not [
        c
        for c in check_finding_against_truth(unrelated, table2)
        if c.code == "default_disabled_high_claim"
    ]
