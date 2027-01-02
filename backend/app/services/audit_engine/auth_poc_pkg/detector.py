"""Repository and finding-level authentication bootstrap detector."""

from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import _auth_attr
from .bootstrap_helpers import (
    _build_loopback_snippet,
    _extract_finding_target_path,
    _infer_local_start_hint,
    _resolve_requires_auth,
)
from .constants import (
    _EXPRESS_FRAMEWORK_RE,
    _EXPRESS_JSON_LOGIN_HINT_RE,
    _EXPRESS_PASSPORT_RE,
    _EXPRESS_SESSION_RE,
    _FASTAPI_APP_FILE_RE,
    _FASTAPI_AUTH_RE,
    _FASTAPI_FRAMEWORK_RE,
    _FINDING_AUTH_GUARD_RE,
    _GO_AUTH_MW_RE,
    _GO_ECHO_RE,
    _GO_GIN_RE,
    _JWT_ALG_RE,
    _JWT_BARE_ALG_RE,
    _JWT_LIB_RE,
    _LOGIN_ENDPOINT_PATTERNS,
    _MANIFEST_NAMES,
    _PROTECTED_GUARD_STATUSES,
    _SESSION_COOKIE_NAME_RE,
    _SHIRO_RE,
    _SPRING_CLASS_PREFIX_RE,
    _SPRING_SECURITY_RE,
)
from .text_and_paths import (
    _collect_repo_files,
    _finding_snippets_blob,
    _finding_to_dict,
    _join_route,
    _normalize_endpoint,
    _read_bounded,
    _safe_rel,
    _strip_comments,
)


@dataclass
class _BootstrapScanState:
    scores: dict[str, int] = field(
        default_factory=lambda: {
            "spring_security": 0,
            "apache_shiro": 0,
            "fastapi_oauth2": 0,
            "jwt": 0,
            "express_passport": 0,
            "express_session": 0,
            "go_gin_auth": 0,
            "go_echo_auth": 0,
        }
    )
    evidence: list[str] = field(default_factory=list)
    manifests: set[str] = field(default_factory=set)
    jwt_algorithm: str | None = None
    login_candidates: list[tuple[int, str, str]] = field(default_factory=list)
    cookie_name: str | None = None
    fastapi_module: str | None = None
    express_entry: str | None = None
    go_entry: str | None = None
    uses_passport_jwt: bool = False

    def add_evidence(self, ref: str) -> None:
        if ref and ref not in self.evidence and len(self.evidence) < 8:
            self.evidence.append(ref)


def _scan_text_into_state(
    state: _BootstrapScanState,
    rel: str,
    clean: str,
    *,
    suffix: str,
) -> None:
    if not clean:
        return
    normalize_endpoint = _auth_attr("_normalize_endpoint", _normalize_endpoint)
    join_route = _auth_attr("_join_route", _join_route)

    low_name = posixpath.basename(rel).lower()
    if low_name in _MANIFEST_NAMES:
        state.manifests.add(low_name)

    if suffix == ".py" and state.fastapi_module is None and _FASTAPI_APP_FILE_RE.search(clean):
        mod = rel[:-3].replace("/", ".")
        if mod.endswith(".__init__"):
            mod = mod[: -len(".__init__")]
        state.fastapi_module = mod
    if suffix in {".js", ".ts", ".mjs", ".cjs"} and state.express_entry is None:
        if _EXPRESS_FRAMEWORK_RE.search(clean) and re.search(r"\.listen\s*\(", clean):
            state.express_entry = rel
    if suffix == ".go" and state.go_entry is None and re.search(r"\bfunc\s+main\s*\(", clean):
        d = posixpath.dirname(rel)
        state.go_entry = f"./{d}" if d else "."

    if m := _SHIRO_RE.search(clean):
        state.scores["apache_shiro"] += 7
        state.add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
    if m := _SPRING_SECURITY_RE.search(clean):
        state.scores["spring_security"] += 6
        state.add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
    if m := _FASTAPI_AUTH_RE.search(clean):
        bonus = (
            7
            if (_FASTAPI_FRAMEWORK_RE.search(clean) or "OAuth2PasswordBearer" in m.group(0))
            else 4
        )
        state.scores["fastapi_oauth2"] += bonus
        state.add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
    if m := _JWT_LIB_RE.search(clean):
        state.scores["jwt"] += 3
        state.add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
        if "passport-jwt" in m.group(0).lower() or "ExtractJwt" in clean:
            state.uses_passport_jwt = True
        if state.jwt_algorithm is None:
            alg_m = _JWT_ALG_RE.search(clean) or _JWT_BARE_ALG_RE.search(clean)
            if alg_m:
                state.jwt_algorithm = alg_m.group(1).upper()
    if m := _EXPRESS_PASSPORT_RE.search(clean):
        state.scores["express_passport"] += 6
        state.add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
    if m := _EXPRESS_SESSION_RE.search(clean):
        state.scores["express_session"] += 5
        state.add_evidence(f"{rel}:{clean.count(chr(10), 0, m.start()) + 1}")
    if _GO_AUTH_MW_RE.search(clean):
        if _GO_GIN_RE.search(clean):
            state.scores["go_gin_auth"] += 6
            gm = _GO_AUTH_MW_RE.search(clean)
            if gm:
                state.add_evidence(f"{rel}:{clean.count(chr(10), 0, gm.start()) + 1}")
        elif _GO_ECHO_RE.search(clean):
            state.scores["go_echo_auth"] += 6
            gm = _GO_AUTH_MW_RE.search(clean)
            if gm:
                state.add_evidence(f"{rel}:{clean.count(chr(10), 0, gm.start()) + 1}")

    if state.cookie_name is None:
        cm = _SESSION_COOKIE_NAME_RE.search(clean)
        if cm:
            state.cookie_name = cm.group(1) or cm.group(2)

    # Extract candidate login endpoints.
    cls_prefix = ""
    if suffix in {".java", ".kt"}:
        cp = _SPRING_CLASS_PREFIX_RE.search(clean)
        if cp:
            cls_prefix = cp.group(1).strip()
    for prio, pat in enumerate(_LOGIN_ENDPOINT_PATTERNS):
        for lm in pat.finditer(clean):
            raw_ep = lm.group(1).strip()
            if not raw_ep:
                continue
            if prio == 2 and cls_prefix and not raw_ep.startswith(cls_prefix):
                ep = join_route(cls_prefix, raw_ep)
            else:
                ep = normalize_endpoint(raw_ep)
            if prio == 0 or prio == 1:
                ct = "application/x-www-form-urlencoded"
            elif _EXPRESS_JSON_LOGIN_HINT_RE.search(clean) or "json" in clean.lower():
                ct = "application/json"
            else:
                ct = "application/json"
            state.login_candidates.append((prio, ep, ct))


def _incorporate_recon_and_route_hints(
    state: _BootstrapScanState,
    recon_model: dict[str, Any] | None,
    route_entry: dict[str, Any] | None,
) -> None:
    normalize_endpoint = _auth_attr("_normalize_endpoint", _normalize_endpoint)

    if isinstance(recon_model, dict):
        fws = {str(fw).lower() for fw in (recon_model.get("frameworks") or ())}
        for defense in recon_model.get("defenses") or ():
            if not isinstance(defense, dict):
                continue
            blob_d = f"{defense.get('category', '')} {defense.get('name', '')} {defense.get('scope', '')}"
            if _SHIRO_RE.search(blob_d):
                state.scores["apache_shiro"] += 3
            elif _SPRING_SECURITY_RE.search(blob_d):
                state.scores["spring_security"] += 3
            elif _FASTAPI_AUTH_RE.search(blob_d) or (
                "fastapi" in fws and defense.get("category") in _PROTECTED_GUARD_STATUSES
            ):
                state.scores["fastapi_oauth2"] += 2
            elif _EXPRESS_PASSPORT_RE.search(blob_d):
                state.scores["express_passport"] += 3
            elif _JWT_LIB_RE.search(blob_d):
                state.scores["jwt"] += 2

        for ep in recon_model.get("entrypoints") or ():
            if not isinstance(ep, dict):
                continue
            sym = str(ep.get("symbol") or "")
            lm = re.match(r"^POST\s+(/\S*(?:login|signin|token|session)\S*)$", sym, re.I)
            if lm:
                state.login_candidates.append(
                    (2, normalize_endpoint(lm.group(1)), "application/json")
                )

    if route_entry is not None:
        gstatus = str(route_entry.get("guard_status") or "").strip().lower()
        fw = str(route_entry.get("framework") or "").strip().lower()
        guards_blob = " ".join(str(g) for g in (route_entry.get("guards") or ()))
        if gstatus in _PROTECTED_GUARD_STATUSES or _FINDING_AUTH_GUARD_RE.search(guards_blob):
            if "spring" in fw or "shiro" in guards_blob.lower():
                state.scores[
                    "apache_shiro" if "shiro" in guards_blob.lower() else "spring_security"
                ] += 3
            elif "fastapi" in fw:
                state.scores["fastapi_oauth2"] += 3
            elif "express" in fw or "nest" in fw:
                state.scores[
                    "express_passport" if "passport" in guards_blob.lower() else "jwt"
                ] += 3
            elif "gin" in fw:
                state.scores["go_gin_auth"] += 3
            elif "echo" in fw:
                state.scores["go_echo_auth"] += 3
            else:
                state.scores["jwt"] += 2


def detect_auth_bootstrap(
    root: Path | None,
    recon_model: dict[str, Any] | None = None,
    finding: dict[str, Any] | Any | None = None,
    *,
    route_entry: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Detect repository/finding auth mechanism and build a Tier A++ loopback auth recipe.

    Returns ``None`` when no authentication mechanism is detected in the repository,
    ``recon_model``, ``route_entry``, or ``finding``.
    """
    finding_to_dict = _auth_attr("_finding_to_dict", _finding_to_dict)
    collect_repo_files = _auth_attr("_collect_repo_files", _collect_repo_files)
    read_bounded = _auth_attr("_read_bounded", _read_bounded)
    strip_comments = _auth_attr("_strip_comments", _strip_comments)
    finding_snippets_blob = _auth_attr("_finding_snippets_blob", _finding_snippets_blob)
    safe_rel = _auth_attr("_safe_rel", _safe_rel)
    infer_local_start_hint = _auth_attr("_infer_local_start_hint", _infer_local_start_hint)
    extract_finding_target_path = _auth_attr(
        "_extract_finding_target_path", _extract_finding_target_path
    )
    build_loopback_snippet = _auth_attr("_build_loopback_snippet", _build_loopback_snippet)
    resolve_requires_auth = _auth_attr("_resolve_requires_auth", _resolve_requires_auth)

    fdict = finding_to_dict(finding)
    repo_root = Path(root) if root is not None else None
    state = _BootstrapScanState()

    # 1. Scan repo files (bounded, comment-stripped).
    if repo_root is not None and repo_root.is_dir():
        for rel, fpath in collect_repo_files(repo_root):
            raw = read_bounded(fpath)
            if not raw:
                continue
            suffix = posixpath.splitext(rel.lower())[1]
            clean = strip_comments(raw, suffix=suffix)
            _scan_text_into_state(state, rel, clean, suffix=suffix)

    # 2. Scan finding snippets directly (allows detection even when root is None).
    finding_blob = finding_snippets_blob(fdict)
    if finding_blob:
        f_rel = safe_rel(fdict.get("file_path") if fdict else "", repo_root) or "finding"
        f_suffix = posixpath.splitext(f_rel.lower())[1] or ".py"
        _scan_text_into_state(
            state, f_rel, strip_comments(finding_blob, suffix=f_suffix), suffix=f_suffix
        )

    # 3. Incorporate recon_model frameworks/defenses and route_entry guards as hints.
    _incorporate_recon_and_route_hints(state, recon_model, route_entry)

    best_mech, best_score = max(state.scores.items(), key=lambda kv: kv[1])
    if best_score <= 0:
        return None

    # Refine mechanism name & cookie/header format.
    mechanism = best_mech
    if best_mech == "spring_security" and state.scores["jwt"] > 0:
        mechanism = "spring_security_jwt"
    elif best_mech == "jwt":
        if state.jwt_algorithm == "HS256":
            mechanism = "jwt_hs256"
        elif state.jwt_algorithm == "RS256":
            mechanism = "jwt_rs256"
        else:
            mechanism = f"jwt_{state.jwt_algorithm.lower()}" if state.jwt_algorithm else "jwt"

    if mechanism in {"spring_security", "apache_shiro"}:
        auth_kind = "cookie"
        cname = state.cookie_name or "JSESSIONID"
        cookie_or_header = f"Cookie: {cname}=<SESSION>"
        default_login = "/login"
        default_ct = "application/x-www-form-urlencoded"
    elif mechanism in {"express_session"} or (
        mechanism == "express_passport" and not state.uses_passport_jwt and state.scores["jwt"] == 0
    ):
        auth_kind = "cookie"
        cname = state.cookie_name or "connect.sid"
        cookie_or_header = f"Cookie: {cname}=<SESSION>"
        default_login = "/login"
        default_ct = "application/json"
    else:
        auth_kind = "bearer"
        cookie_or_header = "Authorization: Bearer <TOKEN>"
        if mechanism == "fastapi_oauth2":
            default_login = "/token"
            default_ct = "application/x-www-form-urlencoded"
        else:
            default_login = "/api/auth/login"
            default_ct = "application/json"

    if state.login_candidates:
        state.login_candidates.sort(key=lambda item: (item[0], len(item[1]), item[1]))
        login_endpoint = state.login_candidates[0][1]
        login_content_type = (
            "application/x-www-form-urlencoded"
            if mechanism == "fastapi_oauth2" and state.login_candidates[0][0] == 0
            else (
                "application/x-www-form-urlencoded"
                if mechanism in {"spring_security", "apache_shiro"}
                else state.login_candidates[0][2]
            )
        )
    else:
        login_endpoint = default_login
        login_content_type = default_ct

    local_start_hint, port = infer_local_start_hint(
        mechanism,
        state.manifests,
        state.fastapi_module,
        state.express_entry,
        state.go_entry,
    )
    target_method, target_path = extract_finding_target_path(fdict, route_entry)
    loopback_verify_snippet = build_loopback_snippet(
        port=port,
        login_endpoint=login_endpoint,
        login_content_type=login_content_type,
        auth_kind=auth_kind,
        cookie_or_header=cookie_or_header,
        target_path=target_path,
        target_method=target_method,
    )
    requires_auth = resolve_requires_auth(
        fdict=fdict,
        recon_model=recon_model,
        route_entry=route_entry,
        root=repo_root,
    )

    return {
        "mechanism": mechanism,
        "login_endpoint": login_endpoint,
        "login_method": "POST",
        "login_content_type": login_content_type,
        "cookie_or_header": cookie_or_header,
        "auth_kind": auth_kind,
        "jwt_algorithm": state.jwt_algorithm,
        "local_start_hint": local_start_hint,
        "loopback_verify_snippet": loopback_verify_snippet,
        "requires_auth": requires_auth,
        "evidence": state.evidence,
    }
