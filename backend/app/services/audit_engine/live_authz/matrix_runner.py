"""Live authorization matrix runner and multi-role session provisioner."""

from __future__ import annotations

import secrets
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from . import _la_attr
from .redaction_and_jar import (
    _ADMIN_ROLE_NAMES,
    _ALLOWED_METHODS,
    _AUTH_SCHEME_RE,
    _CANARY_PAYLOAD,
    _MUTATION_METHODS,
    _NON_AUTH_ERROR_HTTP_STATUSES,
    _SENSITIVE_HEADER_RE,
    _SESSION_DESTROYING_ROUTE_RE,
    MultiRoleSessionJar,
    Verdict,
    _redact_text,
)
from .response_classifiers import (
    _body_contains_identifier,
    _build_direct_pass_evidence,
    _build_evidence_step,
    _canonical_body,
    _classify_response_guard,
    _detect_horizontal_idor,
    _extract_routes,
    _invoke_transport,
    _is_accessible,
    _is_business_error_or_validation_failure,
    _is_complete_body_preview,
    _is_dynamic_path,
    _is_external_staging_transport,
    _is_html_response,
    _is_intentionally_public_route,
    _is_privileged_route,
    _substitute_canary_path,
)
from .seed_extraction import (
    _DEFAULT_LOGIN_PATHS,
    _DEFAULT_REGISTER_PATHS,
    _LOGIN_ROUTE_TOKENS,
    _REGISTER_ROUTE_TOKENS,
    _attempt_http_login_with_recipe,
    _attempt_http_register,
    _discover_seed_accounts,
    _extract_auth_paths,
    _extract_truth_frameworks,
    _find_managed_db_container,
    _is_external_staging_stack,
    _normalize_role_credential_spec,
    _seed_generic_sql_accounts,
    _seed_generic_sql_sessions,
    _seed_ruoyi_mysql_accounts,
    _SeedAccount,
)


def probe_live_authz_matrix(route_matrix: Any, transport: Any, sessions: MultiRoleSessionJar | None=None, *, allow_mutations: bool=False, max_routes: int=80) -> dict[str, Any]:
    """Probe routes across available roles and emit redacted deterministic authz verdicts."""
    jar = sessions if sessions is not None else _la_attr('MultiRoleSessionJar', MultiRoleSessionJar)()
    secret_values = jar.secret_values()
    mutations_allowed = bool(allow_mutations) and (not _la_attr('_is_external_staging_transport', _is_external_staging_transport)(transport))
    limit = max(0, int(max_routes))
    route_list = _la_attr('_extract_routes', _extract_routes)(route_matrix)
    deduped_routes: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    routes_truncated = 0
    for route in route_list:
        raw_method = str(route.get('method') or 'GET').strip().upper()
        if raw_method not in _la_attr('_ALLOWED_METHODS', _ALLOWED_METHODS):
            continue
        raw_path = str(route.get('path') or '').strip()
        if not raw_path or raw_path == '<dynamic>' or (not raw_path.startswith('/')):
            continue
        key = (raw_method, raw_path)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        if len(deduped_routes) >= limit:
            routes_truncated += 1
            continue
        deduped_routes.append(route)
    present_roles = jar.available_roles()
    auth_roles = [r for r in present_roles if r != 'unauth']
    low_priv_roles = [r for r in auth_roles if r not in _la_attr('_ADMIN_ROLE_NAMES', _ADMIN_ROLE_NAMES)]
    admin_role = next((r for r in auth_roles if r in _la_attr('_ADMIN_ROLE_NAMES', _ADMIN_ROLE_NAMES)), None)
    user_a_sess = jar.get_session('user_a')
    user_b_sess = jar.get_session('user_b')
    user_a_id = user_a_sess.get('user_id') if user_a_sess else None
    user_a_username = user_a_sess.get('username') if user_a_sess else None
    user_b_id = user_b_sess.get('user_id') if user_b_sess else None
    findings: list[dict[str, Any]] = []
    guarded_routes: list[dict[str, Any]] = []
    skipped_routes: list[dict[str, Any]] = []
    inconclusive_routes: list[dict[str, Any]] = []
    routes_probed = 0
    spa_fallback_bodies: dict[str, str] = {}
    spa_probe_done: set[str] = set()

    def _matches_spa_fallback(resp: Mapping[str, Any], *, role: str='unauth') -> bool:
        status = int(resp.get('status_code', 0) or 0)
        if not 200 <= status < 300 or not _la_attr('_is_html_response', _is_html_response)(resp):
            return False
        if not _la_attr('_is_complete_body_preview', _is_complete_body_preview)(resp):
            return False
        if role not in spa_probe_done:
            if not _la_attr('_is_accessible', _is_accessible)(resp):
                return False
            spa_probe_done.add(role)
            canary_path = f"/__shadowlens_nonexistent_{_la_attr('secrets', secrets).token_hex(3)}"
            canary_resp = _la_attr('_invoke_transport', _invoke_transport)(transport, 'GET', canary_path, headers=jar.as_headers(role), cookies=jar.as_cookies(role), json_body=None)
            canary_status = int(canary_resp.get('status_code', 0) or 0)
            if not canary_resp.get('error') and 200 <= canary_status < 300 and _la_attr('_is_html_response', _is_html_response)(canary_resp) and _la_attr('_is_complete_body_preview', _is_complete_body_preview)(canary_resp):
                canon = _la_attr('_canonical_body', _canonical_body)(str(canary_resp.get('body_preview') or ''))
                if canon:
                    spa_fallback_bodies[role] = canon
        baseline = spa_fallback_bodies.get(role)
        if baseline is None:
            return False
        body_canon: str = _la_attr('_canonical_body', _canonical_body)(str(resp.get('body_preview') or ''))
        return body_canon == baseline
    for route in deduped_routes:
        raw_method = str(route.get('method') or 'GET').strip().upper()
        probe_method = 'GET' if raw_method == 'ANY' else raw_method
        path = str(route.get('path') or '').strip()
        base_entry = {'method': raw_method, 'path': path, 'handler': route.get('handler'), 'file_path': route.get('file_path'), 'line': route.get('line'), 'framework': route.get('framework'), 'guard_status': route.get('guard_status'), 'guards': list(route.get('guards') or []), 'risk_score': route.get('risk_score')}
        if probe_method in _la_attr('_MUTATION_METHODS', _MUTATION_METHODS) and (not mutations_allowed):
            skipped_routes.append({**base_entry, 'verdict': 'skipped_mutation_readonly', 'probed_path': None, 'reason': 'State-changing method skipped because allow_mutations is False', 'evidence': [], 'counter_evidence': []})
            continue
        is_dynamic = _la_attr('_is_dynamic_path', _is_dynamic_path)(path)
        target_is_user_a_id = is_dynamic and user_a_id is not None
        canary_id = str(user_a_id) if target_is_user_a_id else 'shadowlens-canary-0'
        probed_path = _la_attr('_substitute_canary_path', _substitute_canary_path)(path, canary_id=canary_id) if is_dynamic else path
        json_body = dict(_la_attr('_CANARY_PAYLOAD', _CANARY_PAYLOAD)) if probe_method in {'POST', 'PUT', 'PATCH'} else None
        is_public = _la_attr('_is_intentionally_public_route', _is_intentionally_public_route)(route, path)
        is_privileged = _la_attr('_is_privileged_route', _is_privileged_route)(route, path)
        preserve_sessions = is_public or bool(_la_attr('_SESSION_DESTROYING_ROUTE_RE', _SESSION_DESTROYING_ROUTE_RE).search(path))
        roles_to_probe: list[str] = ['unauth'] if preserve_sessions else ['unauth'] + [r for r in auth_roles if r != 'unauth']
        raw_resps: dict[str, dict[str, Any]] = {}
        steps: dict[str, dict[str, Any]] = {}
        for role in roles_to_probe:
            req_headers = jar.as_headers(role)
            req_cookies = jar.as_cookies(role)
            resp = _la_attr('_invoke_transport', _invoke_transport)(transport, probe_method, probed_path, headers=req_headers, cookies=req_cookies, json_body=json_body)
            guarded, guard_reason = _la_attr('_classify_response_guard', _classify_response_guard)(resp)
            raw_resps[role] = resp
            steps[role] = _la_attr('_build_evidence_step', _build_evidence_step)(role=role, method=probe_method, probed_path=probed_path, req_headers=req_headers, req_cookies=req_cookies, json_body=json_body, resp=resp, guarded=guarded, guard_reason=guard_reason, secret_values=secret_values)
        routes_probed += 1
        unauth_resp = raw_resps['unauth']
        unauth_guarded = steps['unauth']['guarded']
        unauth_status = int(unauth_resp.get('status_code', 0) or 0)
        verdict: Verdict
        reason: str
        evidence: list[dict[str, Any]] = []
        counter_evidence: list[dict[str, Any]] = []
        if unauth_status == 0:
            verdict = 'inconclusive'
            reason = f"Transport error during unauth probe: {steps['unauth']['error'] or 'unknown'}"
            evidence = [steps['unauth']]
        elif is_public:
            verdict = 'confirmed_guarded'
            reason = 'Route is intentionally public'
            evidence = [steps['unauth']]
        elif _la_attr('_is_accessible', _is_accessible)(unauth_resp):
            if path == '/' and (not (route.get('guard_status') in {'explicit_authz', 'authenticated_only', 'router_inherited'} or route.get('anomaly'))):
                verdict = 'inconclusive'
                reason = 'Root path responded 2xx without an auth expectation'
                evidence = [steps['unauth']]
            elif _matches_spa_fallback(unauth_resp, role='unauth'):
                verdict = 'inconclusive'
                reason = 'Response matched SPA HTML fallback returned for nonexistent path'
                evidence = [steps['unauth']]
            else:
                verdict = 'confirmed_unauth_exposure'
                reason = f'Unauthenticated {probe_method} {probed_path} returned HTTP {unauth_status} without auth guard'
                evidence = [steps['unauth']]
                if admin_role and admin_role in steps:
                    counter_evidence = [steps[admin_role]]
        elif preserve_sessions and unauth_guarded and (not (is_privileged or is_dynamic)):
            verdict = 'confirmed_guarded'
            reason = f"Unauthenticated access blocked ({steps['unauth']['guard_reason']}); authenticated probe skipped to preserve live sessions"
            evidence = [steps['unauth']]
        elif preserve_sessions:
            verdict = 'inconclusive'
            reason = f"Unauthenticated access blocked ({steps['unauth']['guard_reason']}), but privileged/dynamic authenticated probe skipped to preserve live sessions" if unauth_guarded else f'Non-definitive unauth status ({unauth_status}); authenticated probe skipped to preserve live sessions'
            evidence = [steps['unauth']]
        else:
            role_spa_fallback = {r: _la_attr('_is_accessible', _is_accessible)(raw_resps[r]) and _matches_spa_fallback(raw_resps[r], role=r) for r in auth_roles}
            role_accessible = {r: _la_attr('_is_accessible', _is_accessible)(raw_resps[r]) and (not role_spa_fallback[r]) for r in auth_roles}
            admin_accessible = admin_role is not None and role_accessible.get(admin_role, False)
            breached_low_role = next((r for r in low_priv_roles if role_accessible.get(r, False)), None)
            idor_hit = False
            idor_reason: str | None = None
            if is_dynamic and 'user_a' in raw_resps and ('user_b' in raw_resps) and role_accessible.get('user_a', False) and role_accessible.get('user_b', False):
                idor_hit, idor_reason = _la_attr('_detect_horizontal_idor', _detect_horizontal_idor)(path=path, user_a_resp=raw_resps['user_a'], user_b_resp=raw_resps['user_b'], user_a_id=user_a_id, user_a_username=user_a_username, user_b_id=user_b_id, target_is_user_a_id=target_is_user_a_id)
            body_b = str(raw_resps['user_b'].get('body_preview') or '') if 'user_b' in raw_resps else ''
            user_b_self_scoped = bool(is_dynamic and 'user_b' in raw_resps and role_accessible.get('user_b', False) and (user_b_id is not None) and (str(user_b_id) != str(user_a_id)) and _la_attr('_body_contains_identifier', _body_contains_identifier)(body_b, user_b_id) and (not _la_attr('_body_contains_identifier', _body_contains_identifier)(body_b, user_a_id)) and (not _la_attr('_body_contains_identifier', _body_contains_identifier)(body_b, user_a_username)))
            if is_privileged and breached_low_role is not None:
                verdict = 'confirmed_vertical_privesc'
                reason = f'Low-privilege role {breached_low_role!r} accessed privileged route {probe_method} {probed_path}'
                evidence = [steps[breached_low_role]]
                counter_evidence = [steps['unauth']] + ([steps[admin_role]] if admin_role and admin_role in steps else [])
            elif idor_hit:
                verdict = 'confirmed_horizontal_idor'
                reason = idor_reason or 'user_b accessed user_a resource'
                evidence = [steps['user_b']]
                counter_evidence = [steps['unauth'], steps['user_a']]
            elif unauth_guarded and is_privileged and low_priv_roles and all(steps[r]['guarded'] or int(raw_resps[r].get('status_code', 0) or 0) == 404 for r in low_priv_roles):
                verdict = 'confirmed_guarded'
                reason = 'Privileged route denied unauthenticated and low-privilege roles'
                evidence = [steps['unauth']] + [steps[r] for r in low_priv_roles]
                if admin_accessible and admin_role:
                    counter_evidence = [steps[admin_role]]
            elif unauth_guarded and is_dynamic and ('user_a' in raw_resps) and ('user_b' in raw_resps) and role_accessible.get('user_a', False) and (steps['user_b']['guarded'] or int(raw_resps['user_b'].get('status_code', 0) or 0) == 404):
                verdict = 'confirmed_guarded'
                reason = 'Dynamic resource route allowed user_a and denied user_b'
                evidence = [steps['unauth'], steps['user_b']]
                counter_evidence = [steps['user_a']]
            elif unauth_guarded and is_privileged and (not low_priv_roles):
                verdict = 'inconclusive'
                reason = 'Privileged route blocked unauthenticated access, but no low-privilege session role was available to test vertical authorization'
                evidence = [steps[r] for r in roles_to_probe]
            elif unauth_guarded and is_dynamic and ('user_a' in raw_resps) and ('user_b' in raw_resps) and role_accessible.get('user_a', False) and role_accessible.get('user_b', False) and (not user_b_self_scoped):
                verdict = 'inconclusive'
                reason = 'Dynamic resource route returned accessible responses to both user_a and user_b without definitive ownership proof'
                evidence = [steps[r] for r in roles_to_probe]
            elif unauth_guarded and any(role_spa_fallback.get(r, False) for r in low_priv_roles):
                verdict = 'inconclusive'
                reason = 'Response matched SPA HTML fallback returned for nonexistent path'
                evidence = [steps[r] for r in roles_to_probe]
            elif unauth_guarded and any(not steps[r]['guarded'] and int(raw_resps[r].get('status_code', 0) or 0) in _la_attr('_NON_AUTH_ERROR_HTTP_STATUSES', _NON_AUTH_ERROR_HTTP_STATUSES) for r in low_priv_roles):
                verdict = 'inconclusive'
                reason = 'Unauthenticated access was blocked, but authenticated probe returned a non-auth HTTP error before authorization could be verified'
                evidence = [steps[r] for r in roles_to_probe]
            elif unauth_guarded and (is_privileged or is_dynamic) and any(_la_attr('_is_business_error_or_validation_failure', _is_business_error_or_validation_failure)(raw_resps[r]) for r in low_priv_roles):
                verdict = 'inconclusive'
                reason = 'Unauthenticated access was blocked, but low-privilege probe returned a validation or business error before authorization could be verified'
                evidence = [steps[r] for r in roles_to_probe]
            elif unauth_guarded:
                verdict = 'confirmed_guarded'
                reason = f"Unauthenticated access blocked ({steps['unauth']['guard_reason']})"
                evidence = [steps['unauth']]
                if admin_accessible and admin_role:
                    counter_evidence = [steps[admin_role]]
                elif breached_low_role:
                    counter_evidence = [steps[breached_low_role]]
            elif unauth_status == 404 and (admin_accessible or any(role_accessible.get(r, False) for r in low_priv_roles)):
                verdict = 'confirmed_guarded'
                reason = 'Route returned 404 to unauthenticated caller while accessible to authenticated role'
                evidence = [steps['unauth']]
                allowed_role = admin_role if admin_accessible else next(r for r in low_priv_roles if role_accessible.get(r, False))
                if allowed_role:
                    counter_evidence = [steps[allowed_role]]
            elif any(role_spa_fallback.get(r, False) for r in auth_roles):
                verdict = 'inconclusive'
                reason = 'Response matched SPA HTML fallback returned for nonexistent path'
                evidence = [steps[r] for r in roles_to_probe]
            else:
                verdict = 'inconclusive'
                reason = f'Non-definitive status codes (unauth={unauth_status})'
                evidence = [steps[r] for r in roles_to_probe]
        record = {**base_entry, 'verdict': verdict, 'probed_path': _la_attr('_redact_text', _redact_text)(probed_path, secret_values), 'reason': _la_attr('_redact_text', _redact_text)(reason, secret_values), 'evidence': evidence, 'counter_evidence': counter_evidence}
        if verdict in {'confirmed_unauth_exposure', 'confirmed_vertical_privesc', 'confirmed_horizontal_idor'}:
            if evidence:
                record['direct_pass_evidence'] = _la_attr('_build_direct_pass_evidence', _build_direct_pass_evidence)(verdict=verdict, method=probe_method, route_path=path, probed_path=probed_path, evidence_step=evidence[0], counter_steps=counter_evidence, reason=record['reason'])
            findings.append(record)
        elif verdict == 'confirmed_guarded':
            guarded_routes.append(record)
        else:
            inconclusive_routes.append(record)
    all_records = findings + guarded_routes + skipped_routes + inconclusive_routes
    counts = {'confirmed_unauth_exposure': 0, 'confirmed_vertical_privesc': 0, 'confirmed_horizontal_idor': 0, 'confirmed_guarded': 0, 'skipped_mutation_readonly': 0, 'inconclusive': 0}
    for rec in all_records:
        v = rec['verdict']
        if v in counts:
            counts[v] += 1
    return {'findings': findings, 'guarded_routes': guarded_routes, 'skipped_routes': skipped_routes, 'inconclusive_routes': inconclusive_routes, 'routes_probed': routes_probed, 'mutations_allowed': mutations_allowed, 'sessions': jar.to_public_dict(), 'summary': {'total_routes_input': len(route_list), 'routes_evaluated': len(all_records), 'routes_probed': routes_probed, 'routes_truncated': routes_truncated, **counts, 'findings_count': len(findings)}}


def provision_multirole_sessions(stack: Any, truth_table: Any=None, route_matrix: Any=None, *, seed_accounts: bool=True, project_root: Path | str | None=None, role_credentials: Mapping[str, Any] | None=None, preseeded_sessions: Mapping[str, Any] | None=None) -> MultiRoleSessionJar:
    """Bootstrap ``admin``, ``user_a``, and ``user_b`` sessions for an isolated or staging stack.

    Priority:
    0. Explicit ``role_credentials`` (headers/cookies or login credentials) for both
       ``managed_stack`` and ``external_staging``.
    1. Disposable MySQL (RuoYi or generic schema) / PostgreSQL (generic schema) auth
       seeding (for isolated ManagedLiveStack only).
    2. Bounded read-only workspace seed/fixture inspection (``data.sql``,
       ``seed.sql``, ``init.sql``, ``seed.js``, ``seed.py``, etc.) to detect
       demo/dev accounts and authenticate via real HTTP login requests (never
       executed when ``mode == 'external_staging'``).
    3. Generic HTTP registration + login route discovery from ``route_matrix``
       across flat JSON, nested ``{"user": {...}}`` JSON, and form-urlencoded.

    All explicit/discovered/generated passwords, cookies, and tokens are registered
    for redaction and are never exposed in ``to_public_dict()`` or notes.
    """
    jar: MultiRoleSessionJar = _la_attr('MultiRoleSessionJar', MultiRoleSessionJar)()
    run_tag = _la_attr('secrets', secrets).token_hex(3)
    creds: dict[str, tuple[str, str]] = {}
    for role in ('admin', 'user_a', 'user_b'):
        uname = f'sl_{role}_{run_tag}'
        pw = _la_attr('secrets', secrets).token_urlsafe(12)
        creds[role] = (uname, pw)
        jar.add_redaction_secret(pw)
    blueprint = getattr(stack, 'blueprint', None)
    is_ruoyi = bool(getattr(blueprint, 'is_ruoyi', False))
    db_name = str(getattr(blueprint, 'db_name', 'app') or 'app')
    if truth_table is not None:
        frameworks = _la_attr('_extract_truth_frameworks', _extract_truth_frameworks)(truth_table)
        if 'shiro' in frameworks and getattr(blueprint, 'language', '') == 'java':
            is_ruoyi = is_ruoyi or 'ruoyi' in str(getattr(blueprint, 'framework', '')).lower()
    is_external = _la_attr('_is_external_staging_stack', _is_external_staging_stack)(stack)
    login_paths = _la_attr('_extract_auth_paths', _extract_auth_paths)(route_matrix, defaults=_la_attr('_DEFAULT_LOGIN_PATHS', _DEFAULT_LOGIN_PATHS), tokens=_la_attr('_LOGIN_ROUTE_TOKENS', _LOGIN_ROUTE_TOKENS))
    discovered_login_paths = frozenset(_la_attr('_extract_auth_paths', _extract_auth_paths)(route_matrix, defaults=(), tokens=_la_attr('_LOGIN_ROUTE_TOKENS', _LOGIN_ROUTE_TOKENS), expand_unprefixed=False))
    explicit_failed_roles: set[str] = set()
    if isinstance(role_credentials, Mapping):
        for role in ('admin', 'user_a', 'user_b'):
            spec = _la_attr('_normalize_role_credential_spec', _normalize_role_credential_spec)(role_credentials.get(role))
            if spec is None:
                continue
            if spec['password']:
                jar.add_redaction_secret(spec['password'])
            for cv in spec['cookies'].values():
                jar.add_redaction_secret(cv)
            for hk, hv in spec['headers'].items():
                if _la_attr('_SENSITIVE_HEADER_RE', _SENSITIVE_HEADER_RE).search(hk):
                    jar.add_redaction_secret(hv)
                    match = _la_attr('_AUTH_SCHEME_RE', _AUTH_SCHEME_RE).match(hv.strip())
                    if match:
                        jar.add_redaction_secret(match.group(2).strip())
            ident = spec['username'] or spec['email']
            if spec['headers'] or spec['cookies']:
                jar.set_session(role, headers=spec['headers'] or None, cookies=spec['cookies'] or None, username=ident)
                jar.notes.append(f"Configured role '{role}' via explicit role_credentials headers/cookies")
            elif ident and spec['password']:
                headers, cookies, login_uid, recipe = _la_attr('_attempt_http_login_with_recipe', _attempt_http_login_with_recipe)(stack, login_paths, username=spec['username'], email=spec['email'], password=spec['password'], is_ruoyi=is_ruoyi, discovered_paths=discovered_login_paths)
                if headers or cookies:
                    jar.set_session(role, headers=headers, cookies=cookies, user_id=login_uid, username=ident)
                    if recipe is not None:
                        jar.record_login_recipe(role, method=recipe['method'], path=recipe['path'], body=recipe['body'], headers=recipe['headers'], content_type=recipe['content_type'], username=recipe['username'])
                    jar.notes.append(f"Authenticated role '{role}' via explicit role_credentials")
                else:
                    explicit_failed_roles.add(role)
                    jar.notes.append(f"Explicit role_credentials login failed for role '{role}'")
    seeded_user_ids: dict[str, str | int] = {}
    seed_accounts_found: list[_SeedAccount] = []
    if is_external:
        jar.notes.append('External staging target: disposable DB seeding and workspace seed inspection disabled')
    else:
        raw_root = project_root if project_root is not None else getattr(stack, '_project_root', None) or getattr(stack, 'project_root', None)

        def _apply_preseeded_sessions(sessions_map: Mapping[str, Any]) -> None:
            for role in ('admin', 'user_a', 'user_b'):
                if jar.get_session(role) is not None:
                    continue
                spec = sessions_map.get(role)
                if not isinstance(spec, Mapping):
                    continue
                p_headers = {str(k): str(v) for k, v in spec['headers'].items() if str(k).strip() and str(v)} if isinstance(spec.get('headers'), Mapping) else {}
                p_cookies = {str(k): str(v) for k, v in spec['cookies'].items() if str(k).strip() and str(v)} if isinstance(spec.get('cookies'), Mapping) else {}
                if not p_headers and (not p_cookies):
                    continue
                for sec in spec.get('secrets') or ():
                    if isinstance(sec, str) and sec:
                        jar.add_redaction_secret(sec)
                for hk, hv in p_headers.items():
                    jar.add_redaction_secret(hv)
                    if _la_attr('_SENSITIVE_HEADER_RE', _SENSITIVE_HEADER_RE).search(hk):
                        match = _la_attr('_AUTH_SCHEME_RE', _AUTH_SCHEME_RE).match(hv.strip())
                        if match:
                            jar.add_redaction_secret(match.group(2).strip())
                for cv in p_cookies.values():
                    jar.add_redaction_secret(cv)
                jar.set_session(role, headers=p_headers or None, cookies=p_cookies or None, user_id=spec.get('user_id'), username=spec.get('username'))
                jar.notes.append(f"Authenticated role '{role}' via disposable SQL session bootstrap")
        if seed_accounts:
            preseeded = preseeded_sessions if isinstance(preseeded_sessions, Mapping) and preseeded_sessions else getattr(stack, 'preseeded_sessions', None)
            if isinstance(preseeded, Mapping) and preseeded:
                _apply_preseeded_sessions(preseeded)
            unfilled_creds = {role: pair for role, pair in creds.items() if jar.get_session(role) is None}
            db_kind, db_container = _la_attr('_find_managed_db_container', _find_managed_db_container)(stack)
            db_password = str(getattr(stack, '_db_password', '') or '')
            if db_kind == 'mysql' and db_container is not None and db_password and unfilled_creds:
                mysql_ids, mysql_notes = _la_attr('_seed_ruoyi_mysql_accounts', _seed_ruoyi_mysql_accounts)(db_container, db_name, db_password, unfilled_creds)
                seeded_user_ids.update(mysql_ids)
                jar.notes.extend(mysql_notes)
                if not mysql_ids:
                    generic_ids, generic_notes = _la_attr('_seed_generic_sql_accounts', _seed_generic_sql_accounts)('mysql', db_container, db_name, db_password, unfilled_creds)
                    seeded_user_ids.update(generic_ids)
                    jar.notes.extend(generic_notes)
                    if not generic_ids:
                        sess_map, sess_notes = _la_attr('_seed_generic_sql_sessions', _seed_generic_sql_sessions)('mysql', db_container, db_name, db_password, project_root=raw_root)
                        jar.notes.extend(sess_notes)
                        if sess_map:
                            _apply_preseeded_sessions(sess_map)
            elif db_kind == 'postgres' and db_container is not None and db_password and unfilled_creds:
                pg_ids, pg_notes = _la_attr('_seed_generic_sql_accounts', _seed_generic_sql_accounts)('postgres', db_container, db_name, db_password, unfilled_creds)
                seeded_user_ids.update(pg_ids)
                jar.notes.extend(pg_notes)
                if not pg_ids:
                    sess_map, sess_notes = _la_attr('_seed_generic_sql_sessions', _seed_generic_sql_sessions)('postgres', db_container, db_name, db_password, project_root=raw_root)
                    jar.notes.extend(sess_notes)
                    if sess_map:
                        _apply_preseeded_sessions(sess_map)
            elif db_kind == 'postgres' and unfilled_creds:
                jar.notes.append('No supported disposable PostgreSQL auth schema configured; attempting HTTP/seed bootstrap')
        if raw_root is not None:
            seed_accounts_found, scanned_files = _la_attr('_discover_seed_accounts', _discover_seed_accounts)(Path(raw_root))
            for acc in seed_accounts_found:
                jar.add_redaction_secret(acc.password)
            if scanned_files:
                jar.notes.append(f'Detected {len(seed_accounts_found)} candidate seed account(s) from {len(scanned_files)} read-only fixture file(s)')
    register_paths = _la_attr('_extract_auth_paths', _extract_auth_paths)(route_matrix, defaults=_la_attr('_DEFAULT_REGISTER_PATHS', _DEFAULT_REGISTER_PATHS), tokens=_la_attr('_REGISTER_ROUTE_TOKENS', _REGISTER_ROUTE_TOKENS), extra_paired_register_from_logins=login_paths, max_paths=16)
    admin_candidates = [a for a in seed_accounts_found if a.role_hint == 'admin'][:3]
    user_candidates = [a for a in seed_accounts_found if a.role_hint == 'user'][:6]
    used_seed_keys: set[tuple[str, str]] = set()

    def _try_seed_login_for_role(role: str, candidates: Sequence[_SeedAccount]) -> bool:
        for acc in candidates:
            key = ((acc.username or '').lower(), (acc.email or '').lower())
            if key in used_seed_keys:
                continue
            headers, cookies, login_uid, recipe = _la_attr('_attempt_http_login_with_recipe', _attempt_http_login_with_recipe)(stack, login_paths, username=acc.username, email=acc.email, password=acc.password, is_ruoyi=is_ruoyi, discovered_paths=discovered_login_paths)
            if headers or cookies:
                used_seed_keys.add(key)
                jar.set_session(role, headers=headers, cookies=cookies, user_id=login_uid, username=acc.username or acc.email)
                if recipe is not None:
                    jar.record_login_recipe(role, method=recipe['method'], path=recipe['path'], body=recipe['body'], headers=recipe['headers'], content_type=recipe['content_type'], username=recipe['username'])
                jar.notes.append(f"Authenticated role '{role}' via workspace seed fixture ({acc.source_file})")
                return True
        return False
    for role in ('admin', 'user_a', 'user_b'):
        if jar.get_session(role) is not None:
            continue
        username, password = creds[role]
        uid: str | int | None = seeded_user_ids.get(role)
        if role in seeded_user_ids:
            headers, cookies, login_uid, recipe = _la_attr('_attempt_http_login_with_recipe', _attempt_http_login_with_recipe)(stack, login_paths, username=username, email=None, password=password, is_ruoyi=is_ruoyi, discovered_paths=discovered_login_paths)
            if headers or cookies:
                jar.set_session(role, headers=headers, cookies=cookies, user_id=login_uid if login_uid is not None else uid, username=username)
                if recipe is not None:
                    jar.record_login_recipe(role, method=recipe['method'], path=recipe['path'], body=recipe['body'], headers=recipe['headers'], content_type=recipe['content_type'], username=recipe['username'])
                continue
        if not is_external:
            pool = admin_candidates if role == 'admin' else user_candidates
            if pool and _try_seed_login_for_role(role, pool):
                continue
        if not is_external and seed_accounts and (role not in seeded_user_ids) and (role != 'admin'):
            reg_ok, reg_uid, reg_headers, reg_cookies = _la_attr('_attempt_http_register', _attempt_http_register)(stack, register_paths, username, password)
            if reg_ok:
                if uid is None:
                    uid = reg_uid
                if reg_headers or reg_cookies:
                    jar.set_session(role, headers=reg_headers, cookies=reg_cookies, user_id=uid, username=username)
                    jar.notes.append(f"Provisioned role '{role}' via HTTP registration")
                    continue
                headers, cookies, login_uid, recipe = _la_attr('_attempt_http_login_with_recipe', _attempt_http_login_with_recipe)(stack, login_paths, username=username, email=f'{username}@shadowlens.invalid', password=password, is_ruoyi=is_ruoyi, discovered_paths=discovered_login_paths)
                if headers or cookies:
                    jar.set_session(role, headers=headers, cookies=cookies, user_id=login_uid if login_uid is not None else uid, username=username)
                    if recipe is not None:
                        jar.record_login_recipe(role, method=recipe['method'], path=recipe['path'], body=recipe['body'], headers=recipe['headers'], content_type=recipe['content_type'], username=recipe['username'])
                    jar.notes.append(f"Provisioned role '{role}' via HTTP register + login")
                    continue
        reason = 'Explicit role_credentials login failed' if role in explicit_failed_roles and is_external else 'DB-seeded account login failed or unsupported login protocol' if role in seeded_user_ids else 'External staging target: DB seeding and workspace seed inspection disabled' if is_external else 'No supported DB auth schema, workspace seed login, or HTTP /register + /login succeeded'
        jar.skipped_roles[role] = reason
        jar.notes.append(f"Skipped role '{role}': {reason}")
    return jar
