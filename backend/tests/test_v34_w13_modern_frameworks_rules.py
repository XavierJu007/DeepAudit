"""Tests for ShadowLens v34.0 Wave 13 modern framework RCE, auth, XSS, and SQLi rules."""

from __future__ import annotations

import time
from typing import Any

import pytest

from app.services.audit_engine.vuln_db.rules_packs import _blank_comments
from app.services.audit_engine.vuln_db.rules_packs.modern_frameworks_rce_auth import (
    _RULE_META,
    scan_modern_frameworks_rules,
)

_REQUIRED_KEYS: frozenset[str] = frozenset(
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


def _scan(
    rel_posix: str, language: str, source: str, *, preblank: bool = True
) -> list[dict[str, Any]]:
    lines = source.splitlines()
    if preblank and language in {"python", "javascript", "typescript", "java", "kotlin", "php"}:
        blanked = _blank_comments(source, language)
    else:
        blanked = ""
    return scan_modern_frameworks_rules(rel_posix, language, source, lines, blanked)


def _rule_ids(hits: list[dict[str, Any]]) -> set[str]:
    return {str(h["rule_id"]) for h in hits}


def _assert_valid_schema(hits: list[dict[str, Any]]) -> None:
    assert hits, "Expected at least one finding"
    for h in hits:
        assert _REQUIRED_KEYS.issubset(h.keys())
        assert h["pattern_id"] == h["rule_id"]
        assert h["cwe"] == h["cwe_id"]
        assert h["evidence"] == h["snippet"]
        assert h["engine"] == "semantic"
        assert str(h["rule_id"]).startswith("v34-fw-")


# ---------------------------------------------------------------------------
# 1. Next.js Server Actions: missing auth & wildcard allowedOrigins
# ---------------------------------------------------------------------------
def test_nextjs_server_actions_missing_auth_and_origin() -> None:
    vuln_file_level = """
"use server";

export async function deleteAccount(formData: FormData) {
  const userId = String(formData.get("userId"));
  await db.user.delete({ where: { id: userId } });
}
"""
    hits = _scan("app/actions/account.ts", "typescript", vuln_file_level)
    _assert_valid_schema(hits)
    assert "v34-fw-nextjs-action-missing-auth" in _rule_ids(hits)

    vuln_inline = """
export default function BillingForm() {
  async function updateBilling(formData: FormData) {
    "use server";
    await prisma.billing.update({ data: { plan: formData.get("plan") } });
  }
  return updateBilling;
}
"""
    hits_inline = _scan("app/billing/page.tsx", "typescript", vuln_inline)
    assert "v34-fw-nextjs-action-missing-auth" in _rule_ids(hits_inline)

    safe_auth = """
"use server";
import { getServerSession } from "next-auth";

export async function deleteAccount(formData: FormData) {
  const session = await getServerSession();
  if (!session?.user) {
    throw new Error("Unauthorized");
  }
  await db.user.delete({ where: { id: session.user.id } });
}
"""
    assert _scan("app/actions/account_safe.ts", "typescript", safe_auth) == []

    vuln_cfg = """
const nextConfig = {
  experimental: {
    serverActions: {
      allowedOrigins: ["*"],
    },
  },
};
export default nextConfig;
"""
    cfg_hits = _scan("next.config.mjs", "javascript", vuln_cfg)
    _assert_valid_schema(cfg_hits)
    assert "v34-fw-nextjs-action-origin-wildcard" in _rule_ids(cfg_hits)

    safe_cfg = """
const nextConfig = {
  experimental: {
    serverActions: {
      allowedOrigins: ["app.example.com", "admin.example.com"],
    },
  },
};
export default nextConfig;
"""
    assert _scan("next.config.mjs", "javascript", safe_cfg) == []


# ---------------------------------------------------------------------------
# 2. Next.js middleware x-middleware-subrequest bypass
# ---------------------------------------------------------------------------
def test_nextjs_middleware_subrequest_bypass() -> None:
    vuln = """
import { NextRequest, NextResponse } from "next/server";

export function middleware(req: NextRequest) {
  if (req.headers.get("x-middleware-subrequest")) {
    return NextResponse.next();
  }
  if (!req.cookies.get("session")) {
    return NextResponse.redirect(new URL("/login", req.url));
  }
  return NextResponse.next();
}
"""
    hits = _scan("middleware.ts", "typescript", vuln)
    _assert_valid_schema(hits)
    assert "v34-fw-nextjs-middleware-subrequest-bypass" in _rule_ids(hits)

    safe_reject = """
import { NextRequest, NextResponse } from "next/server";

export function middleware(req: NextRequest) {
  if (req.headers.has("x-middleware-subrequest")) {
    return new NextResponse("Forbidden", { status: 403 });
  }
  return NextResponse.next();
}
"""
    assert _scan("middleware.ts", "typescript", safe_reject) == []

    safe_strip = """
import { NextRequest, NextResponse } from "next/server";

export function middleware(req: NextRequest) {
  const headers = new Headers(req.headers);
  headers.delete("x-middleware-subrequest");
  return NextResponse.next({ request: { headers } });
}
"""
    assert _scan("middleware.ts", "typescript", safe_strip) == []


# ---------------------------------------------------------------------------
# 3. React dangerouslySetInnerHTML & SSR __NEXT_DATA__ / JSON state XSS
# ---------------------------------------------------------------------------
def test_react_dangerously_set_innerhtml_and_ssr_json_xss() -> None:
    vuln_react = """
export function CommentCard({ htmlBody }: { htmlBody: string }) {
  return <div dangerouslySetInnerHTML={{ __html: htmlBody }} />;
}
"""
    hits = _scan("src/components/CommentCard.tsx", "typescript", vuln_react)
    _assert_valid_schema(hits)
    assert "v34-fw-react-dangerously-set-innerhtml" in _rule_ids(hits)

    safe_react = """
import DOMPurify from "dompurify";
export function CommentCard({ htmlBody }: { htmlBody: string }) {
  return (
    <div>
      <span dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(htmlBody) }} />
      <p dangerouslySetInnerHTML={{ __html: "<b>Static label</b>" }} />
    </div>
  );
}
"""
    assert _scan("src/components/CommentCardSafe.tsx", "typescript", safe_react) == []

    vuln_ssr = """
export function renderPage(pageProps: Record<string, unknown>) {
  return `<script id="__NEXT_DATA__" type="application/json">${JSON.stringify(pageProps)}</script>`;
}
"""
    ssr_hits = _scan("src/server/render.ts", "typescript", vuln_ssr)
    _assert_valid_schema(ssr_hits)
    assert "v34-fw-ssr-unescaped-json-state-xss" in _rule_ids(ssr_hits)

    safe_ssr = """
export function renderPage(pageProps: Record<string, unknown>) {
  const safeJson = JSON.stringify(pageProps).replace(/</g, "\\\\u003c");
  return `<script id="__NEXT_DATA__" type="application/json">${safeJson}</script>`;
}
"""
    assert _scan("src/server/renderSafe.ts", "typescript", safe_ssr) == []


# ---------------------------------------------------------------------------
# 4. GraphQL introspection, depth limit, and mutation missing authz
# ---------------------------------------------------------------------------
def test_graphql_rules_positives_and_negatives() -> None:
    vuln_apollo = """
import { ApolloServer } from "@apollo/server";

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: true,
});
"""
    hits = _scan("src/graphql/server.ts", "typescript", vuln_apollo)
    _assert_valid_schema(hits)
    assert {
        "v34-fw-graphql-introspection-prod",
        "v34-fw-graphql-missing-depth-limit",
    }.issubset(_rule_ids(hits))

    safe_apollo = """
import { ApolloServer } from "@apollo/server";
import depthLimit from "graphql-depth-limit";

const server = new ApolloServer({
  typeDefs,
  resolvers,
  introspection: process.env.NODE_ENV !== "production",
  validationRules: [depthLimit(6)],
});
"""
    assert _scan("src/graphql/serverSafe.ts", "typescript", safe_apollo) == []

    vuln_yaml = """
spring:
  graphql:
    schema:
      introspection:
        enabled: true
"""
    yaml_hits = _scan("src/main/resources/application.yml", "yaml", vuln_yaml)
    assert "v34-fw-graphql-introspection-prod" in _rule_ids(yaml_hits)

    safe_yaml = """
spring:
  graphql:
    schema:
      introspection:
        enabled: false
"""
    assert _scan("src/main/resources/application.yml", "yaml", safe_yaml) == []

    vuln_mutation = """
import { Resolver, Mutation, Args } from "@nestjs/graphql";

@Resolver()
export class UserResolver {
  @Mutation(() => Boolean)
  async deleteUser(@Args("id") id: string) {
    return this.usersService.delete(id);
  }
}
"""
    mut_hits = _scan("src/users/user.resolver.ts", "typescript", vuln_mutation)
    _assert_valid_schema(mut_hits)
    assert "v34-fw-graphql-mutation-missing-authz" in _rule_ids(mut_hits)

    safe_mutation = """
import { Resolver, Mutation, Args } from "@nestjs/graphql";

@Resolver()
export class UserResolver {
  @UseGuards(GqlAuthGuard)
  @Mutation(() => Boolean)
  async deleteUser(@Args("id") id: string) {
    return this.usersService.delete(id);
  }
}
"""
    assert _scan("src/users/userSafe.resolver.ts", "typescript", safe_mutation) == []


# ---------------------------------------------------------------------------
# 5. Spring SpEL injection
# ---------------------------------------------------------------------------
def test_spring_spel_injection() -> None:
    vuln = """
import org.springframework.expression.ExpressionParser;
import org.springframework.expression.spel.standard.SpelExpressionParser;

public class EvalService {
    public Object eval(String expr) {
        ExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression(expr).getValue();
    }
}
"""
    hits = _scan("src/main/java/com/acme/EvalService.java", "java", vuln)
    _assert_valid_schema(hits)
    assert "v34-fw-spring-spel-injection" in _rule_ids(hits)

    safe_literal = """
import org.springframework.expression.spel.standard.SpelExpressionParser;

public class EvalSafe {
    public Object eval(Object root) {
        SpelExpressionParser parser = new SpelExpressionParser();
        return parser.parseExpression("profile.displayName").getValue(root);
    }
}
"""
    assert _scan("src/main/java/com/acme/EvalSafe.java", "java", safe_literal) == []

    safe_simple_ctx = """
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.expression.spel.support.SimpleEvaluationContext;

public class EvalSimple {
    public Object eval(String expr, Object root) {
        SimpleEvaluationContext ctx = SimpleEvaluationContext.forReadOnlyDataBinding().build();
        return new SpelExpressionParser().parseExpression(expr).getValue(ctx, root);
    }
}
"""
    assert _scan("src/main/java/com/acme/EvalSimple.java", "java", safe_simple_ctx) == []


# ---------------------------------------------------------------------------
# 6. Spring Actuator exposed (YAML, properties, and Java SecurityFilterChain)
# ---------------------------------------------------------------------------
def test_spring_actuator_exposed() -> None:
    vuln_yml = """
management:
  endpoints:
    web:
      exposure:
        include: "*"
"""
    hits_yml = _scan("src/main/resources/application.yml", "yaml", vuln_yml)
    _assert_valid_schema(hits_yml)
    assert "v34-fw-spring-actuator-exposed" in _rule_ids(hits_yml)

    vuln_props = "management.endpoints.web.exposure.include=health,env,heapdump\n"
    hits_props = _scan("src/main/resources/application.properties", "properties", vuln_props)
    assert "v34-fw-spring-actuator-exposed" in _rule_ids(hits_props)

    vuln_yml_list = """
management:
  endpoints:
    web:
      exposure:
        include:
          - health
          - heapdump
"""
    hits_yml_list = _scan("src/main/resources/application.yml", "yaml", vuln_yml_list)
    assert "v34-fw-spring-actuator-exposed" in _rule_ids(hits_yml_list)

    safe_yml = """
management:
  endpoints:
    web:
      exposure:
        include: "health,info"
"""
    assert _scan("src/main/resources/application.yml", "yaml", safe_yml) == []

    vuln_java = """
public class SecConfig {
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/actuator/**").permitAll()
            .anyRequest().authenticated()
        ).build();
    }
}
"""
    hits_java = _scan("src/main/java/com/acme/SecConfig.java", "java", vuln_java)
    assert "v34-fw-spring-actuator-exposed" in _rule_ids(hits_java)

    safe_java = """
public class SecConfigSafe {
    SecurityFilterChain chain(HttpSecurity http) throws Exception {
        return http.authorizeHttpRequests(auth -> auth
            .requestMatchers("/actuator/health").permitAll()
            .requestMatchers("/actuator/**").hasRole("ADMIN")
            .anyRequest().authenticated()
        ).build();
    }
}
"""
    assert _scan("src/main/java/com/acme/SecConfigSafe.java", "java", safe_java) == []


# ---------------------------------------------------------------------------
# 7. Spring CSRF disabled alongside cookie/session auth
# ---------------------------------------------------------------------------
def test_spring_csrf_disabled_session_auth() -> None:
    vuln = """
public class WebSecConfig {
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
            .csrf(AbstractHttpConfigurer::disable)
            .formLogin(Customizer.withDefaults())
            .build();
    }
}
"""
    hits = _scan("src/main/java/com/acme/WebSecConfig.java", "java", vuln)
    _assert_valid_schema(hits)
    assert "v34-fw-spring-csrf-disabled-session-auth" in _rule_ids(hits)

    safe_stateless = """
public class ApiSecConfig {
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
            .csrf(AbstractHttpConfigurer::disable)
            .sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
            .oauth2ResourceServer(OAuth2ResourceServerConfigurer::jwt)
            .build();
    }
}
"""
    assert _scan("src/main/java/com/acme/ApiSecConfig.java", "java", safe_stateless) == []

    safe_csrf_enabled = """
public class WebSecConfigSafe {
    SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        return http
            .csrf(c -> c.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse()))
            .formLogin(Customizer.withDefaults())
            .build();
    }
}
"""
    assert _scan("src/main/java/com/acme/WebSecConfigSafe.java", "java", safe_csrf_enabled) == []


# ---------------------------------------------------------------------------
# 8. MyBatis ${...} XML/annotation SQLi (negative control: #{...})
# ---------------------------------------------------------------------------
def test_mybatis_dollar_sqli() -> None:
    vuln_xml = """
<mapper namespace="com.acme.UserMapper">
  <select id="findByName" resultType="User">
    SELECT * FROM users WHERE username = '${username}' ORDER BY ${sortCol}
  </select>
</mapper>
"""
    hits_xml = _scan("src/main/resources/mappers/UserMapper.xml", "xml", vuln_xml)
    _assert_valid_schema(hits_xml)
    assert "v34-fw-mybatis-dollar-sqli" in _rule_ids(hits_xml)

    safe_xml = """
<mapper namespace="com.acme.UserMapper">
  <select id="findByName" resultType="User">
    SELECT * FROM users WHERE username = #{username}
  </select>
</mapper>
"""
    assert _scan("src/main/resources/mappers/UserMapperSafe.xml", "xml", safe_xml) == []

    vuln_anno = """
public interface UserMapper {
    @Select("SELECT * FROM users WHERE email = '${email}'")
    User findByEmail(String email);
}
"""
    hits_anno = _scan("src/main/java/com/acme/UserMapper.java", "java", vuln_anno)
    assert "v34-fw-mybatis-dollar-sqli" in _rule_ids(hits_anno)

    safe_anno = """
public interface UserMapperSafe {
    @Select("SELECT * FROM users WHERE email = #{email}")
    User findByEmail(String email);
}
"""
    assert _scan("src/main/java/com/acme/UserMapperSafe.java", "java", safe_anno) == []


# ---------------------------------------------------------------------------
# 9. Shiro rememberMe hardcoded/default AES cipherKey
# ---------------------------------------------------------------------------
def test_shiro_hardcoded_cipherkey() -> None:
    vuln_default = """
public class ShiroConfig {
    public CookieRememberMeManager rememberMeManager() {
        CookieRememberMeManager mgr = new CookieRememberMeManager();
        mgr.setCipherKey(Base64.decode("kPH+bIxk5D2deZiIxcaaaA=="));
        return mgr;
    }
}
"""
    hits = _scan("src/main/java/com/acme/ShiroConfig.java", "java", vuln_default)
    _assert_valid_schema(hits)
    assert "v34-fw-shiro-hardcoded-cipherkey" in _rule_ids(hits)

    vuln_custom = """
public class ShiroConfigCustom {
    public CookieRememberMeManager rememberMeManager() {
        CookieRememberMeManager mgr = new CookieRememberMeManager();
        mgr.setCipherKey(Base64.decode("Y3VzdG9tSGFyZGNvZGVkS2V5MTIzNDU2=="));
        return mgr;
    }
}
"""
    hits_custom = _scan("src/main/java/com/acme/ShiroConfigCustom.java", "java", vuln_custom)
    assert "v34-fw-shiro-hardcoded-cipherkey" in _rule_ids(hits_custom)

    safe_cfg_env = "shiro.rememberMe.cipherKey=${SHIRO_CIPHER_KEY}\n"
    assert _scan("src/main/resources/application.properties", "properties", safe_cfg_env) == []

    safe_env = """
public class ShiroConfigEnv {
    public CookieRememberMeManager rememberMeManager() {
        CookieRememberMeManager mgr = new CookieRememberMeManager();
        mgr.setCipherKey(Base64.decode(System.getenv("SHIRO_CIPHER_KEY")));
        return mgr;
    }
}
"""
    assert _scan("src/main/java/com/acme/ShiroConfigEnv.java", "java", safe_env) == []

    safe_random = """
public class ShiroConfigRandom {
    public CookieRememberMeManager rememberMeManager() throws Exception {
        CookieRememberMeManager mgr = new CookieRememberMeManager();
        KeyGenerator kg = KeyGenerator.getInstance("AES");
        kg.init(128);
        mgr.setCipherKey(kg.generateKey().getEncoded());
        return mgr;
    }
}
"""
    assert _scan("src/main/java/com/acme/ShiroConfigRandom.java", "java", safe_random) == []


# ---------------------------------------------------------------------------
# 10. Quartz JobInvokeUtil reflection sink without strict allowlist
# ---------------------------------------------------------------------------
def test_quartz_job_invoke_rce() -> None:
    vuln = """
public class JobInvokeUtil {
    public static void invokeMethod(SysJob sysJob) throws Exception {
        String beanName = getBeanName(sysJob.getInvokeTarget());
        String methodName = getMethodName(sysJob.getInvokeTarget());
        Object bean = Class.forName(beanName).getDeclaredConstructor().newInstance();
        Method m = bean.getClass().getDeclaredMethod(methodName);
        m.invoke(bean);
    }
}
"""
    hits = _scan("src/main/java/com/acme/quartz/JobInvokeUtil.java", "java", vuln)
    _assert_valid_schema(hits)
    assert "v34-fw-quartz-job-invoke-rce" in _rule_ids(hits)

    safe = """
public class JobInvokeUtilSafe {
    private static final Set<String> ALLOWED_JOB_CLASSES = Set.of("com.acme.jobs.CleanupJob");
    public static void invokeMethod(SysJob sysJob) throws Exception {
        String beanName = getBeanName(sysJob.getInvokeTarget());
        if (!ALLOWED_JOB_CLASSES.contains(beanName)) {
            throw new SecurityException("Blocked untrusted job target");
        }
        Object bean = Class.forName(beanName).getDeclaredConstructor().newInstance();
        Method m = bean.getClass().getDeclaredMethod("execute");
        m.invoke(bean);
    }
}
"""
    assert _scan("src/main/java/com/acme/quartz/JobInvokeUtilSafe.java", "java", safe) == []


# ---------------------------------------------------------------------------
# 11. FastAPI/Starlette CORSMiddleware wildcard + credentials
# ---------------------------------------------------------------------------
def test_fastapi_cors_wildcard_credentials() -> None:
    vuln = """
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI()
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
)
"""
    hits = _scan("app/main.py", "python", vuln)
    _assert_valid_schema(hits)
    assert "v34-fw-fastapi-cors-wildcard-credentials" in _rule_ids(hits)

    safe_explicit = """
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://app.example.com"],
    allow_credentials=True,
)
"""
    assert _scan("app/main_safe.py", "python", safe_explicit) == []

    safe_no_creds = """
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
)
"""
    assert _scan("app/main_public.py", "python", safe_no_creds) == []


# ---------------------------------------------------------------------------
# 12. Celery pickle serializer / accept_content
# ---------------------------------------------------------------------------
def test_celery_pickle_serializer() -> None:
    vuln = """
from celery import Celery

app = Celery("worker")
app.conf.update(
    task_serializer="pickle",
    accept_content=["json", "pickle"],
)
"""
    hits = _scan("app/celery_app.py", "python", vuln)
    _assert_valid_schema(hits)
    assert "v34-fw-celery-pickle-serializer" in _rule_ids(hits)

    safe = """
from celery import Celery

app = Celery("worker")
app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
)
"""
    assert _scan("app/celery_safe.py", "python", safe) == []


# ---------------------------------------------------------------------------
# 13. Express trust proxy wildcard & unsafe res.render(req...)
# ---------------------------------------------------------------------------
def test_express_trust_proxy_and_render_traversal() -> None:
    vuln = """
import express from "express";
const app = express();
app.set("trust proxy", true);

app.get("/page", (req, res) => {
  const tpl = req.query.view;
  res.render(tpl, { user: req.user });
});
"""
    hits = _scan("src/app.ts", "typescript", vuln)
    _assert_valid_schema(hits)
    assert {
        "v34-fw-express-trust-proxy-wildcard",
        "v34-fw-express-render-path-traversal",
    }.issubset(_rule_ids(hits))

    safe = """
import express from "express";
const ALLOWED_VIEWS = ["home", "profile", "about"];
const app = express();
app.set("trust proxy", 1);

app.get("/page", (req, res) => {
  const tpl = String(req.query.view || "home");
  if (!ALLOWED_VIEWS.includes(tpl)) {
    return res.status(400).send("Invalid view");
  }
  res.render(tpl, { user: req.user });
});
"""
    assert _scan("src/appSafe.ts", "typescript", safe) == []


# ---------------------------------------------------------------------------
# 14. NestJS mutating controller missing @UseGuards
# ---------------------------------------------------------------------------
def test_nestjs_mutation_missing_guard() -> None:
    vuln = """
import { Controller, Delete, Param } from "@nestjs/common";

@Controller("users")
export class UsersController {
  @Delete(":id")
  remove(@Param("id") id: string) {
    return this.usersService.remove(id);
  }
}
"""
    hits = _scan("src/users/users.controller.ts", "typescript", vuln)
    _assert_valid_schema(hits)
    assert "v34-fw-nestjs-mutation-missing-guard" in _rule_ids(hits)

    safe_class_guard = """
import { Controller, Delete, Param, UseGuards } from "@nestjs/common";

@UseGuards(JwtAuthGuard)
@Controller("users")
export class UsersController {
  @Delete(":id")
  remove(@Param("id") id: string) {
    return this.usersService.remove(id);
  }
}
"""
    assert _scan("src/users/usersSafeClass.controller.ts", "typescript", safe_class_guard) == []

    safe_method_guard = """
import { Controller, Post, Body, UseGuards } from "@nestjs/common";

@Controller("users")
export class UsersController {
  @UseGuards(JwtAuthGuard)
  @Post()
  create(@Body() dto: CreateUserDto) {
    return this.usersService.create(dto);
  }
}
"""
    assert _scan("src/users/usersSafeMethod.controller.ts", "typescript", safe_method_guard) == []


# ---------------------------------------------------------------------------
# 15. Laravel unserialize & Blade {!! ... !!} XSS
# ---------------------------------------------------------------------------
def test_laravel_unserialize_and_blade_raw_xss() -> None:
    vuln_php = """<?php
class ImportController {
    public function import(Request $request) {
        $payload = unserialize($request->input('blob'));
        return response()->json($payload);
    }
}
"""
    hits_php = _scan("app/Http/Controllers/ImportController.php", "php", vuln_php)
    _assert_valid_schema(hits_php)
    assert "v34-fw-laravel-unsafe-unserialize" in _rule_ids(hits_php)

    safe_php = """<?php
class ImportControllerSafe {
    public function import(Request $request) {
        $payload = unserialize($request->input('blob'), ['allowed_classes' => false]);
        return response()->json($payload);
    }
}
"""
    assert _scan("app/Http/Controllers/ImportControllerSafe.php", "php", safe_php) == []

    vuln_blade = """
<div class="post">
  {!! $comment->body !!}
</div>
"""
    hits_blade = _scan("resources/views/post.blade.php", "php", vuln_blade)
    _assert_valid_schema(hits_blade)
    assert "v34-fw-laravel-blade-raw-xss" in _rule_ids(hits_blade)

    safe_blade = """
{{-- {!! $commented_out !!} --}}
<div class="post">
  {{ $comment->body }}
  {!! Purifier::clean($comment->html) !!}
  {!! csrf_field() !!}
</div>
"""
    assert _scan("resources/views/post_safe.blade.php", "php", safe_blade) == []


# ---------------------------------------------------------------------------
# 16. ThinkPHP unsafe whereRaw / Db::query with interpolated input
# ---------------------------------------------------------------------------
def test_thinkphp_raw_sqli() -> None:
    vuln = """<?php
use think\\facade\\Db;

class UserController {
    public function search() {
        $name = input('name');
        $rows = Db::query("SELECT * FROM users WHERE username = '{$name}'");
        return Db::name('users')->whereRaw("role = '" . input('role') . "'")->select();
    }
}
"""
    hits = _scan("app/controller/UserController.php", "php", vuln)
    _assert_valid_schema(hits)
    assert "v34-fw-thinkphp-raw-sqli" in _rule_ids(hits)
    assert len(hits) == 2

    safe = """<?php
use think\\facade\\Db;

class UserControllerSafe {
    public function search() {
        $name = input('name');
        $rows = Db::query("SELECT * FROM users WHERE username = ?", [$name]);
        return Db::name('users')->whereRaw('role = :role', ['role' => input('role')])->select();
    }
}
"""
    assert _scan("app/controller/UserControllerSafe.php", "php", safe) == []


# ---------------------------------------------------------------------------
# 17. Django mark_safe(f"...") & format_html misuse
# ---------------------------------------------------------------------------
def test_django_mark_safe_and_format_html_xss() -> None:
    vuln = """
from django.utils.safestring import mark_safe
from django.utils.html import format_html

def render_badge(username: str) -> str:
    a = mark_safe(f"<span class='u'>{username}</span>")
    b = format_html(f"<b>{username}</b>")
    return a + b
"""
    hits = _scan("app/views/badges.py", "python", vuln)
    _assert_valid_schema(hits)
    assert "v34-fw-django-mark-safe-xss" in _rule_ids(hits)
    assert len(hits) == 2

    safe = """
from django.utils.safestring import mark_safe
from django.utils.html import format_html, escape
import bleach

def render_badge(username: str, bio: str) -> str:
    a = format_html("<span class='u'>{}</span>", username)
    b = mark_safe(bleach.clean(bio))
    c = mark_safe(escape(username))
    d = mark_safe("<b>Static badge</b>")
    return a + b + c + d
"""
    assert _scan("app/views/badges_safe.py", "python", safe) == []


# ---------------------------------------------------------------------------
# 18. FastAPI / Flask unvalidated open redirect
# ---------------------------------------------------------------------------
def test_python_open_redirect() -> None:
    vuln_flask = """
from flask import Flask, redirect, request

app = Flask(__name__)

@app.route("/login")
def login():
    return redirect(request.args.get("next", "/"))
"""
    hits_flask = _scan("app/flask_views.py", "python", vuln_flask)
    _assert_valid_schema(hits_flask)
    assert "v34-fw-python-open-redirect" in _rule_ids(hits_flask)

    vuln_fastapi = """
from fastapi import FastAPI
from fastapi.responses import RedirectResponse

app = FastAPI()

@app.get("/go")
def go(next_url: str):
    return RedirectResponse(url=next_url)
"""
    hits_fa = _scan("app/fastapi_views.py", "python", vuln_fastapi)
    assert "v34-fw-python-open-redirect" in _rule_ids(hits_fa)

    safe_fastapi = """
from urllib.parse import urlparse
from fastapi import FastAPI, HTTPException
from fastapi.responses import RedirectResponse

app = FastAPI()

@app.get("/go")
def go(next_url: str):
    parsed = urlparse(next_url)
    if parsed.scheme or parsed.netloc:
        raise HTTPException(status_code=400, detail="Invalid redirect")
    return RedirectResponse(url=next_url)
"""
    assert _scan("app/fastapi_safe.py", "python", safe_fastapi) == []

    safe_flask = """
from flask import redirect, request, url_for
from django.utils.http import url_has_allowed_host_and_scheme

def login():
    target = request.args.get("next", "/")
    if not url_has_allowed_host_and_scheme(target, ALLOWED_HOSTS):
        return redirect(url_for("home"))
    return redirect(target)
"""
    assert _scan("app/flask_safe.py", "python", safe_flask) == []


# ---------------------------------------------------------------------------
# Cross-cutting: _is_test_path skipping, comment blanking, metadata integrity
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("rel_path", "lang", "src"),
    [
        (
            "tests/test_cors.py",
            "python",
            'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)',
        ),
        ("src/__tests__/app.ts", "typescript", 'app.set("trust proxy", true);'),
        (
            "src/users/users.spec.ts",
            "typescript",
            '@Controller("u")\nclass C {\n@Delete(":id")\nrm(){}\n}',
        ),
        (
            "src/test/java/EvalTest.java",
            "java",
            "new SpelExpressionParser().parseExpression(x).getValue();",
        ),
    ],
)
def test_test_paths_are_skipped(rel_path: str, lang: str, src: str) -> None:
    assert _scan(rel_path, lang, src) == []


def test_commented_out_vulnerabilities_do_not_trigger() -> None:
    xml_commented = "<mapper><!-- SELECT * FROM u WHERE id = '${id}' --></mapper>"
    assert _scan("mappers/User.xml", "xml", xml_commented) == []

    yaml_commented = "# management.endpoints.web.exposure.include: *\nmanagement:\n  endpoints:\n    web:\n      exposure:\n        include: health\n"
    assert _scan("application.yml", "yaml", yaml_commented) == []

    py_commented = '# app.conf.update(task_serializer="pickle", accept_content=["pickle"])\n'
    assert _scan("app/tasks.py", "python", py_commented) == []


def test_rule_catalog_prefix_and_full_coverage() -> None:
    assert len(_RULE_META) == 24
    assert all(rid.startswith("v34-fw-") for rid in _RULE_META)
    # Verify every single rule ID in _RULE_META is fireable on realistic input
    samples: list[tuple[str, str, str]] = [
        (
            "app/act.ts",
            "typescript",
            '"use server";\nexport async function delUser(id: string) { await db.user.delete(id); }',
        ),
        (
            "next.config.js",
            "javascript",
            'module.exports = { serverActions: { allowedOrigins: ["*"] } };',
        ),
        (
            "middleware.ts",
            "typescript",
            'export function middleware(req: any) { if (req.headers.get("x-middleware-subrequest")) return NextResponse.next(); }',
        ),
        (
            "ssr.ts",
            "typescript",
            'const s = `<script id="__NEXT_DATA__">${JSON.stringify(props)}</script>`;',
        ),
        (
            "c.tsx",
            "typescript",
            "export const C = ({ h }: any) => <div dangerouslySetInnerHTML={{ __html: h }} />;",
        ),
        (
            "gql.ts",
            "typescript",
            "const s = new ApolloServer({ typeDefs, resolvers, introspection: true });",
        ),
        (
            "res.ts",
            "typescript",
            "const resolvers = {\n  Mutation: {\n    deleteUser: async (_: any, a: any) => db.delete(a.id),\n  },\n};",
        ),
        (
            "Spel.java",
            "java",
            "class S { Object f(String e) { return new SpelExpressionParser().parseExpression(e).getValue(); } }",
        ),
        (
            "application.yml",
            "yaml",
            'management:\n  endpoints:\n    web:\n      exposure:\n        include: "*"\n',
        ),
        (
            "Sec.java",
            "java",
            "class C { void c(HttpSecurity http) { http.csrf(AbstractHttpConfigurer::disable).formLogin(Customizer.withDefaults()); } }",
        ),
        (
            "UserMapper.xml",
            "xml",
            '<mapper><select id="q">SELECT * FROM u WHERE id = ${id}</select></mapper>',
        ),
        (
            "Shiro.java",
            "java",
            'class S { void f() { mgr.setCipherKey(Base64.decode("kPH+bIxk5D2deZiIxcaaaA==")); } }',
        ),
        (
            "JobInvokeUtil.java",
            "java",
            "class JobInvokeUtil { void f(String c) { Class.forName(c); } }",
        ),
        (
            "main.py",
            "python",
            'app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)',
        ),
        (
            "celery_app.py",
            "python",
            'app.conf.update(task_serializer="pickle", accept_content=["pickle"])',
        ),
        (
            "views.py",
            "python",
            'from django.utils.safestring import mark_safe\ndef v(u): return mark_safe(f"<b>{u}</b>")',
        ),
        ("redir.py", "python", 'def go(request): return redirect(request.args.get("next"))'),
        (
            "app.js",
            "javascript",
            'app.set("trust proxy", true);\napp.get("/", (req, res) => res.render(req.query.p));',
        ),
        (
            "u.controller.ts",
            "typescript",
            '@Controller("u")\nexport class U {\n  @Delete(":id")\n  remove(id: string) { return id; }\n}',
        ),
        (
            "c.php",
            "php",
            '<?php\n$x = unserialize($_POST["d"]);\nDb::query("SELECT * FROM u WHERE id = " . input("id"));\n',
        ),
        ("v.blade.php", "php", "<div>{!! $user->bio !!}</div>"),
    ]
    fired: set[str] = set()
    for path, lang, src in samples:
        fired.update(_rule_ids(_scan(path, lang, src)))
    assert fired == set(_RULE_META.keys())


# ---------------------------------------------------------------------------
# ReDoS latency tests (< 50ms on 64KB adversarial inputs across all languages)
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("rel_path", "lang", "payload"),
    [
        (
            "src/adv.ts",
            "typescript",
            '"use server";\n'
            + "allowedOrigins: ["
            + '"a", ' * 10000
            + "\n<div dangerouslySetInnerHTML={{ __html: "
            + "x + " * 4000
            + "\nres.render(" * 2000,
        ),
        (
            "app/adv.py",
            "python",
            "CORSMiddleware(allow_origins=["
            + '"x",' * 12000
            + "\naccept_content=["
            + '"json",' * 4000
            + "\nredirect(" * 1500,
        ),
        (
            "src/Adv.java",
            "java",
            "SpelExpressionParser\n"
            + ".parseExpression(" * 2000
            + "requestMatchers("
            + '"/a",' * 6000
            + ".csrf(" * 1500,
        ),
        (
            "mappers/adv.xml",
            "xml",
            "<select " + " " * 32000 + "<mapper>" + "<!-- " * 4000 + "${" * 4000,
        ),
        (
            "resources/views/adv.blade.php",
            "php",
            "{{-- " * 6000 + "{!! " * 6000 + "unserialize(" * 2000,
        ),
        (
            "config/application.yml",
            "yaml",
            "management:\n  endpoints:\n    web:\n      exposure:\n" + "        - health\n" * 4000,
        ),
    ],
)
def test_redos_latency_under_50ms_on_64kb_adversarial_inputs(
    rel_path: str, lang: str, payload: str
) -> None:
    adv = payload if len(payload) >= 65536 else payload + (" " * (65536 - len(payload)))
    lines = adv.splitlines()
    timings: list[float] = []
    for _ in range(3):
        start = time.perf_counter()
        scan_modern_frameworks_rules(rel_path, lang, adv, lines, adv)
        timings.append((time.perf_counter() - start) * 1000.0)
    best_ms = min(timings)
    assert best_ms < 50.0, f"Latency {best_ms:.2f}ms >= 50ms for {rel_path} ({lang})"
