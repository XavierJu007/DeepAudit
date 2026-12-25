"""Tests for deterministic fullstack React/Vue/TS/JS <-> Backend API analyzer."""

from __future__ import annotations

import os
from pathlib import Path

from app.services.audit_engine.fullstack_analyzer import (
    analyze_fullstack_gaps,
    build_fullstack_slice_seeds,
)
from app.services.audit_engine.route_matrix import extract_route_matrix


def _write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def test_file_safety_skips_vendor_build_tests_and_escaping_symlinks(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    outside = tmp_path / "outside.ts"
    _write(outside, "fetch('/api/secret-escape'); eval(x);")

    _write(repo / "src" / "app.ts", "export const load = () => fetch('/api/health');\n")
    _write(repo / "src" / "app.mjs", "export const ping = () => fetch('/api/ping');\n")
    _write(repo / "node_modules" / "pkg" / "index.js", "fetch('/api/ignored-nm'); eval(x);")
    _write(repo / "dist" / "bundle.js", "fetch('/api/ignored-dist'); eval(x);")
    _write(repo / "build" / "out.js", "fetch('/api/ignored-build'); eval(x);")
    _write(repo / "src" / "app.test.tsx", "fetch('/api/ignored-test'); eval(x);")
    _write(repo / "tests" / "helper.spec.ts", "fetch('/api/ignored-spec'); eval(x);")

    escape_link = repo / "src" / "escape.ts"
    escape_dir = repo / "src" / "linked_dir"
    outside_dir = tmp_path / "outside_dir"
    _write(outside_dir / "bad.ts", "fetch('/api/ignored-dir-link');")
    os.symlink(outside, escape_link)
    os.symlink(outside_dir, escape_dir)

    report = analyze_fullstack_gaps(repo)
    assert report["summary"]["files_scanned"] == 2
    paths = [c["path"] for c in report["api_calls"]]
    assert paths == ["/api/ping", "/api/health"]
    assert report["dom_sinks"] == []
    # Never leak host paths
    assert str(tmp_path) not in str(report)


def test_extracts_api_calls_guards_and_dom_sinks_across_react_vue_ts(tmp_path: Path) -> None:
    repo = tmp_path / "app"
    _write(
        repo / "frontend" / "src" / "AdminUsers.tsx",
        """
import React, { useEffect, useState } from "react";
import axios from "axios";
import { api } from "./client";

export function AdminUsers({ userId }: { userId: string }) {
  const { isAdmin } = useAuth();
  const [note, setNote] = useState("");

  useEffect(() => {
    fetch(`/api/admin/users/${userId}`, { method: "DELETE" });
    axios.post("/api/admin/audit", { userId });
    api.get("/api/admin/users/" + userId).then((res) => setNote(res.data.note));
    request({ url: "/api/admin/reports", method: "put" });
  }, [userId]);

  if (!isAdmin) return <div>Don't enter</div>;
  // eval(ignoredInComment)
  /* dangerouslySetInnerHTML={{ __html: ignored }} */
  return <div dangerouslySetInnerHTML={{ __html: note }} />;
}
""".lstrip(),
    )
    _write(
        repo / "frontend" / "src" / "Router.tsx",
        """
export function AppRouter() {
  return (
    <ProtectedRoute role="admin">
      <AdminUsers userId="1" />
    </ProtectedRoute>
  );
}
export function AuthOnly() {
  return (
    <RequireAuth>
      <ProfilePage />
    </RequireAuth>
  );
}
""".lstrip(),
    )
    _write(
        repo / "frontend" / "src" / "router.ts",
        """
router.beforeEach((to, _from, next) => {
  if (to.path.startsWith("/admin")) return next();
  next();
});
export const routes = [
  {
    path: "/admin/panel",
    component: () => import("./AdminPanel.vue"),
    meta: { roles: ["admin"] },
  },
];
""".lstrip(),
    )
    _write(
        repo / "frontend" / "src" / "AdminPanel.vue",
        """
<template>
  <div>
    <!-- v-html="commentedOut" -->
    <button v-if="hasRole('admin')" v-hasPermi="['admin:edit']" @click="save">Edit</button>
    <div v-html="profile.bio"></div>
  </div>
</template>
<script setup lang="ts">
import { ref } from "vue";
import axios from "axios";

const profile = ref({ bio: "" });
async function load() {
  const res = await axios.get("/api/profile");
  profile.value = res.data;
}
function dangerous() {
  const el = document.getElementById("x")!;
  el.outerHTML = profile.value.bio;
  document.write(profile.value.bio);
  eval(profile.value.bio);
  const fn = new Function("return " + profile.value.bio);
  return fn;
}
</script>
""".lstrip(),
    )

    report = analyze_fullstack_gaps(repo)
    calls = {(c["method"], c["path"], c["client"], c["enclosing"]) for c in report["api_calls"]}
    assert ("DELETE", "/api/admin/users/{userId}", "fetch", "AdminUsers") in calls
    assert ("POST", "/api/admin/audit", "axios", "AdminUsers") in calls
    assert ("GET", "/api/admin/users/{userId}", "api", "AdminUsers") in calls
    assert ("PUT", "/api/admin/reports", "request", "AdminUsers") in calls
    assert ("GET", "/api/profile", "axios", "load") in calls

    guard_types = {g["guard_type"] for g in report["client_guards"]}
    assert {
        "ProtectedRoute",
        "RequireAuth",
        "router.beforeEach",
        "meta_roles",
        "v-if_guard",
        "v-hasPermi",
        "isAdmin",
        "useAuth",
    }.issubset(guard_types)

    sink_types = {s["sink_type"] for s in report["dom_sinks"]}
    assert {
        "dangerouslySetInnerHTML",
        "v-html",
        "outerHTML",
        "document.write",
        "eval",
        "new Function",
    }.issubset(sink_types)
    # Comments must not produce false sinks
    assert all("ignoredInComment" not in s["expression"] for s in report["dom_sinks"])
    assert all("commentedOut" not in s["expression"] for s in report["dom_sinks"])

    # Exact line number check in Vue template (line 5)
    vhtml = [s for s in report["dom_sinks"] if s["sink_type"] == "v-html"]
    assert len(vhtml) == 1
    assert vhtml[0]["line_start"] == 5
    assert vhtml[0]["enclosing_component"] == "AdminPanel"


def test_frontend_only_authz_gaps_and_negative_controls(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "frontend" / "src" / "AdminPanel.tsx",
        """
export function AdminPanel() {
  const allowed = hasRole("admin");
  if (!allowed) return null;
  const run = async () => {
    await fetch("/api/admin/users/42", { method: "DELETE" });
    await axios.post("/api/admin/settings", { k: 1 });
    await api.get("/api/admin/export");
    await api.post("/api/admin/protected", {});
    await api.get("/api/admin/inherited");
    await api.get("/api/admin/dynamic");
    await api.post("/api/login", {});
  };
  return <button onClick={run}>Go</button>;
}
export function MemberPage() {
  return (
    <RequireAuth>
      <button onClick={() => fetch("/api/member/profile")}>Load</button>
    </RequireAuth>
  );
}
export function PublicPage() {
  return <button onClick={() => fetch("/api/public/news")}>News</button>;
}
""".lstrip(),
    )
    # Wait: normalize /api/admin/users/42 -> let's also test template param matching
    _write(
        repo / "frontend" / "src" / "UserDelete.tsx",
        """
export function UserDelete({ id }: { id: string }) {
  if (!isAdmin) return null;
  return <button onClick={() => api.delete(`/api/admin/users/${id}`)}>Del</button>;
}
""".lstrip(),
    )

    route_matrix = {
        "routes": [
            {
                "method": "DELETE",
                "path": "/admin/users/:id",
                "file_path": "backend/routes/admin.ts",
                "line": 12,
                "handler": "deleteUser",
                "guard_status": "unauthenticated",
            },
            {
                "method": "POST",
                "path": "/admin/settings",
                "file_path": "backend/routes/admin.ts",
                "line": 28,
                "handler": "updateSettings",
                "guard_status": "missing_authz",
            },
            {
                "method": "GET",
                "path": "/admin/export",
                "file_path": "backend/routes/admin.ts",
                "line": 44,
                "handler": "exportData",
                "guard_status": "no_explicit_guard",
            },
            {
                "method": "POST",
                "path": "/admin/protected",
                "file_path": "backend/routes/admin.ts",
                "line": 60,
                "handler": "protectedAction",
                "guard_status": "explicit_authz",
                "guards": ["require_admin"],
            },
            {
                "method": "GET",
                "path": "/admin/inherited",
                "file_path": "backend/routes/admin.ts",
                "line": 70,
                "handler": "inheritedAction",
                "guard_status": "router_inherited",
                "guards": ["AdminRouterGuard"],
            },
            {
                "method": "GET",
                "path": "/admin/dynamic",
                "file_path": "backend/routes/admin.ts",
                "line": 80,
                "handler": "dynamicAction",
                "guard_status": "unknown",
            },
            {
                "method": "POST",
                "path": "/api/login",
                "file_path": "backend/routes/auth.ts",
                "line": 10,
                "handler": "login",
                "guard_status": "missing_guard",
            },
            {
                "method": "GET",
                "path": "/api/member/profile",
                "file_path": "backend/routes/member.ts",
                "line": 15,
                "handler": "profile",
                "guard_status": "authenticated_only",
                "guards": ["get_current_user"],
            },
            {
                "method": "GET",
                "path": "/api/public/news",
                "file_path": "backend/routes/public.ts",
                "line": 8,
                "handler": "news",
                "guard_status": "missing_guard",
            },
        ]
    }

    report = analyze_fullstack_gaps(repo, route_matrix=route_matrix)
    gap_paths = {
        (g["method"], g["backend_path"], g["backend_guard_status"])
        for g in report["frontend_only_authz_gaps"]
    }
    assert gap_paths == {
        ("DELETE", "/admin/users/:id", "unauthenticated"),
        ("POST", "/admin/settings", "missing_authz"),
        ("GET", "/admin/export", "no_explicit_guard"),
    }


def test_role_guard_against_authenticated_only_and_cross_file_protected_route(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "src" / "App.tsx",
        """
export function App() {
  return (
    <ProtectedRoute roles={["admin"]}>
      <DangerPage />
    </ProtectedRoute>
  );
}
""".lstrip(),
    )
    _write(
        repo / "src" / "pages" / "DangerPage.tsx",
        """
export function DangerPage() {
  const purge = () => axios.post("/api/v1/admin/purge", {});
  return <button onClick={purge}>Purge</button>;
}
""".lstrip(),
    )
    route_matrix = [
        {
            "method": "POST",
            "path": "/admin/purge",
            "file_path": "backend/admin.py",
            "line": 19,
            "handler": "purge",
            "auth_status": "authenticated_only",
            "guards": ["get_current_user"],
        }
    ]
    report = analyze_fullstack_gaps(repo, route_matrix=route_matrix)
    assert len(report["frontend_only_authz_gaps"]) == 1
    gap = report["frontend_only_authz_gaps"][0]
    assert gap["guard_scope"] == "route_component"
    assert gap["backend_guard_status"] == "authenticated_only"
    assert gap["severity"] == "high"


def test_stored_dom_xss_candidates_and_sanitizer_suppression(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "src" / "CommentView.vue",
        """
<template>
  <div v-html="comment.body"></div>
</template>
<script setup lang="ts">
import { ref } from "vue";
import axios from "axios";
const comment = ref({ body: "" });
async function fetchComment() {
  const res = await axios.get("/api/comments/7");
  comment.value = res.data;
}
</script>
""".lstrip(),
    )
    _write(
        repo / "src" / "SafeComment.vue",
        """
<template>
  <div v-html="DOMPurify.sanitize(comment.body)"></div>
</template>
<script setup lang="ts">
import DOMPurify from "dompurify";
import axios from "axios";
const comment = ref({ body: "" });
async function fetchComment() {
  const res = await axios.get("/api/comments/7");
  comment.value = res.data;
}
</script>
""".lstrip(),
    )
    _write(
        repo / "src" / "ReactUnsafe.tsx",
        """
export function ReactUnsafe() {
  const [bio, setBio] = useState("");
  useEffect(() => {
    fetch("/api/profile").then((r) => r.json()).then((d) => setBio(d.bio));
  }, []);
  return <div dangerouslySetInnerHTML={{ __html: bio }} />;
}
""".lstrip(),
    )
    _write(
        repo / "src" / "ReactSafeVar.tsx",
        """
export function ReactSafeVar() {
  const [raw, setRaw] = useState("");
  useEffect(() => {
    fetch("/api/profile").then((r) => r.json()).then((d) => setRaw(d.bio));
  }, []);
  const safe = escapeHtml(raw);
  return <div dangerouslySetInnerHTML={{ __html: safe }} />;
}
""".lstrip(),
    )
    _write(
        repo / "src" / "StaticHtml.tsx",
        """
export function StaticHtml() {
  useEffect(() => {
    fetch("/api/profile");
    const el = document.getElementById("root")!;
    el.innerHTML = "<b>Static Notice</b>";
  }, []);
  return null;
}
""".lstrip(),
    )

    route_matrix = {
        "routes": [
            {
                "method": "GET",
                "path": "/comments/{id}",
                "file_path": "backend/comments.py",
                "line": 10,
                "handler": "get_comment",
                "guard_status": "authenticated_only",
            },
            {
                "method": "POST",
                "path": "/comments",
                "file_path": "backend/comments.py",
                "line": 25,
                "handler": "create_comment",
                "guard_status": "authenticated_only",
            },
            {
                "method": "GET",
                "path": "/api/profile",
                "file_path": "backend/profile.py",
                "line": 12,
                "handler": "get_profile",
                "guard_status": "authenticated_only",
            },
        ]
    }

    report = analyze_fullstack_gaps(repo, route_matrix=route_matrix)
    hits = {
        (c["frontend_file"], c["sink_type"], c["has_store_sibling"])
        for c in report["stored_dom_xss_candidates"]
    }
    assert hits == {
        ("src/CommentView.vue", "v-html", True),
        ("src/ReactUnsafe.tsx", "dangerouslySetInnerHTML", False),
    }
    by_file = {c["frontend_file"]: c for c in report["stored_dom_xss_candidates"]}
    assert "comment" in by_file["src/CommentView.vue"]["shared_vars"]
    assert "bio" in by_file["src/ReactUnsafe.tsx"]["shared_vars"]


def test_postmessage_and_prototype_pollution_with_negative_controls(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _write(
        repo / "src" / "messaging.ts",
        """
export function setupUnsafe() {
  window.addEventListener("message", (event) => {
    console.log(event.origin);
    document.body.innerHTML = event.data.html;
  });
}

export function setupSafe() {
  window.addEventListener("message", (event) => {
    if (event.origin !== "https://trusted.example") return;
    handlePayload(event.data);
  });
}

function namedSafe(e: MessageEvent) {
  if (!ALLOWED_ORIGINS.includes(e.origin)) return;
  return e.data;
}
window.addEventListener("message", namedSafe);
""".lstrip(),
    )
    _write(
        repo / "src" / "merge.js",
        """
export function unsafeMerge(target, src) {
  target.__proto__.polluted = src.x;
  target.constructor.prototype.admin = true;
}

export function safeMerge(target, key, val) {
  if (key === "__proto__" || key === "constructor") return;
  if (["__proto__", "constructor", "prototype"].includes(key)) return;
  target[key] = val;
}
""".lstrip(),
    )

    report = analyze_fullstack_gaps(repo)
    pm = [s for s in report["client_sinks"] if s["kind"] == "postmessage_origin_missing"]
    pp = [s for s in report["client_sinks"] if s["kind"] == "prototype_pollution_sink"]

    assert len(pm) == 1
    assert pm[0]["file_path"] == "src/messaging.ts"
    assert pm[0]["line_start"] == 2
    assert pm[0]["cwe_id"] == "CWE-346"

    assert len(pp) == 2
    assert [p["line_start"] for p in pp] == [2, 3]
    assert all(p["cwe_id"] == "CWE-1321" for p in pp)
    assert report["summary"]["postmessage_origin_missing"] == 1
    assert report["summary"]["prototype_pollution_sink"] == 2


def test_integration_with_real_extract_route_matrix_and_slice_seeds(tmp_path: Path) -> None:
    repo = tmp_path / "fullstack"
    _write(
        repo / "backend" / "admin.py",
        """
from fastapi import APIRouter

router = APIRouter()

@router.delete("/admin/users/{user_id}")
def delete_user(user_id: int):
    return {"deleted": user_id}
""".lstrip(),
    )
    _write(
        repo / "frontend" / "src" / "Admin.tsx",
        """
export function Admin({ id }: { id: string }) {
  if (!hasRole("admin")) return null;
  window.addEventListener("message", (e) => { eval(e.data); });
  return <button onClick={() => fetch(`/api/admin/users/${id}`, { method: "DELETE" })}>Del</button>;
}
""".lstrip(),
    )

    matrix = extract_route_matrix(repo / "backend")
    report = analyze_fullstack_gaps(repo, route_matrix=matrix)
    assert len(report["frontend_only_authz_gaps"]) == 1
    gap = report["frontend_only_authz_gaps"][0]
    assert gap["backend_guard_status"] == "missing_guard"
    assert gap["method"] == "DELETE"
    assert gap["backend_path"] == "/admin/users/{user_id}"

    seeds = build_fullstack_slice_seeds(report)
    assert len(seeds) == 2
    assert seeds[0]["slice_id"] == "fullstack-001"
    assert seeds[0]["priority"] == "P0"
    assert seeds[0]["kind"] == "frontend_only_authz_gap"
    assert seeds[0]["slice_type"] == "entrypoint_module"
    assert seeds[0]["target_files"] == ["admin.py", "frontend/src/Admin.tsx"]
    assert seeds[1]["kind"] == "postmessage_origin_missing"
    assert seeds[1]["priority"] == "P1"

    # Deterministic repeatability & empty/None inputs
    assert build_fullstack_slice_seeds(report) == seeds
    assert build_fullstack_slice_seeds(None) == []
    assert analyze_fullstack_gaps(tmp_path / "does_not_exist")["summary"]["files_scanned"] == 0
