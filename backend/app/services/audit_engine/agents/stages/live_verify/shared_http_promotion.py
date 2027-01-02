"""Shared live-app HTTP PoC candidate extraction and Tier-A promotion."""

from __future__ import annotations

import base64
import inspect
import logging
import re
import secrets as _secrets
import shlex
import urllib.parse
from collections.abc import Mapping, Sequence
from typing import Any

from app.utils.redaction import redact_secrets

from ....verifier_live_session import SharedVerifierAppSession, build_burp_and_curl_evidence
from .. import _LoopBoundSandboxProxy
from . import _lv_attr, _resolve_lv_attr
from .helpers_and_transports import (
    _SHARED_ALLOWED_METHODS,
    _SHARED_CURL_DATA_RE,
    _SHARED_CURL_HEADER_RE,
    _SHARED_CURL_METHOD_RE,
    _SHARED_HTTP_STATUS_RE,
    _SHARED_JSON_STATUS_RE,
    _SHARED_LABEL_STATUS_RE,
    _SHARED_RAW_HTTP_REQ_RE,
    _SHARED_RESPONSE_STATUS_LINE_RE,
    _LiveVerifyHostMixin,
    _safe_url_port,
)

logger = logging.getLogger("app.services.audit_engine.agents.orchestrator")


def _extract_exec_result(raw_result: Any) -> tuple[int, str]:
    if isinstance(raw_result, Mapping):
        return int(raw_result.get("exit_code", -1)), str(raw_result.get("stdout") or "")
    if isinstance(raw_result, tuple) and len(raw_result) == 3:
        return int(raw_result[0]), str(raw_result[1] or "")
    return int(getattr(raw_result, "exit_code", -1)), str(getattr(raw_result, "stdout", "") or "")


class SharedHttpPromotionMixin(_LiveVerifyHostMixin):
    """Extract loopback HTTP candidates from PoCs and promote verified hits against shared app."""

    @staticmethod
    def _extract_shared_live_http_candidates(
        poc_script: str,
        poc_output: str,
        verification_artifact: Mapping[str, Any] | None,
        *,
        port: int,
        base_url: str,
    ) -> list[tuple[str, str, dict[str, str], str | None]]:
        url_re = re.compile(rf"https?://(?:127\.0\.0\.1|localhost):{port}[^\s'\"<>)*{{}}]*")
        provenance_cmd_re = re.compile(
            rf"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(https?://(?:127\.0\.0\.1|localhost):{port}[^\s'\"<>)*{{}}]*)",
            re.IGNORECASE,
        )
        candidates: list[tuple[str, str, dict[str, str], str | None]] = []
        seen: set[tuple[str, str, tuple[tuple[str, str], ...], str | None]] = set()
        allowed_methods = _resolve_lv_attr("_SHARED_ALLOWED_METHODS", _SHARED_ALLOWED_METHODS)
        curl_method_re = _resolve_lv_attr("_SHARED_CURL_METHOD_RE", _SHARED_CURL_METHOD_RE)
        curl_header_re = _resolve_lv_attr("_SHARED_CURL_HEADER_RE", _SHARED_CURL_HEADER_RE)
        curl_data_re = _resolve_lv_attr("_SHARED_CURL_DATA_RE", _SHARED_CURL_DATA_RE)
        raw_http_req_re = _resolve_lv_attr("_SHARED_RAW_HTTP_REQ_RE", _SHARED_RAW_HTTP_REQ_RE)

        def _is_non_root(raw_url: str) -> bool:
            parsed = urllib.parse.urlsplit(raw_url)
            return bool(parsed.query) or (parsed.path not in {"", "/"})

        def _add(
            method: str,
            raw_url: str,
            headers: dict[str, str] | None = None,
            body: str | None = None,
        ) -> None:
            norm_method = method.upper()
            norm_url = raw_url.rstrip(".,;:'\")}]>")
            norm_headers = dict(headers or {})
            if not norm_url or norm_method not in allowed_methods:
                return
            key = (norm_method, norm_url, tuple(sorted(norm_headers.items())), body)
            if key in seen:
                return
            seen.add(key)
            candidates.append((norm_method, norm_url, norm_headers, body))

        def _parse_curl_line(line: str) -> tuple[str, dict[str, str], str | None]:
            method = "GET"
            method_match = curl_method_re.search(line)
            if method_match is not None:
                method = method_match.group(1).upper()
            headers: dict[str, str] = {}
            for h_match in curl_header_re.finditer(line):
                raw_hdr = h_match.group(1) or h_match.group(2) or ""
                if ":" in raw_hdr:
                    hk, hv = raw_hdr.split(":", 1)
                    if hk.strip():
                        headers[hk.strip()] = hv.strip()
            body: str | None = None
            data_match = curl_data_re.search(line)
            if data_match is not None:
                body = (
                    data_match.group(1) if data_match.group(1) is not None else data_match.group(2)
                )
            return method, headers, body

        # Priority 1: executable (non-comment) lines of poc_script, joining shell continuations.
        merged_lines: list[str] = []
        pending = ""
        for raw_line in poc_script.replace("\r\n", "\n").splitlines():
            stripped_right = raw_line.rstrip()
            segment = stripped_right.lstrip() if pending else stripped_right
            if not pending and segment.lstrip().startswith(("#", "//")):
                continue
            if segment.endswith("\\"):
                pending = f"{pending} {segment[:-1]}".strip()
                continue
            full_line = f"{pending} {segment}".strip() if pending else segment
            pending = ""
            if full_line:
                merged_lines.append(full_line)
        if pending:
            merged_lines.append(pending)

        exec_hits: list[tuple[str, str, dict[str, str], str | None]] = []
        for line in merged_lines:
            if line.lstrip().startswith(("#", "//")):
                continue
            for u_match in url_re.finditer(line):
                m, hdrs, b = _parse_curl_line(line)
                exec_hits.append((m, u_match.group(0), hdrs, b))
        exec_hits.sort(key=lambda item: (0 if _is_non_root(item[1]) else 1))
        for item in exec_hits:
            _add(*item)

        # Priority 2: recorded sandbox_http calls in verification_artifact.sandbox_provenance.commands_run.
        if isinstance(verification_artifact, Mapping):
            prov = verification_artifact.get("sandbox_provenance")
            commands = prov.get("commands_run") if isinstance(prov, Mapping) else None
            if isinstance(commands, Sequence) and not isinstance(commands, (str, bytes)):
                prov_hits: list[tuple[str, str]] = []
                for entry in commands:
                    if not isinstance(entry, str):
                        continue
                    pm = provenance_cmd_re.match(entry.strip())
                    if pm is not None:
                        prov_hits.append((pm.group(1).upper(), pm.group(2)))
                prov_hits.sort(key=lambda item: (0 if _is_non_root(item[1]) else 1))
                for m, u in prov_hits:
                    _add(m, u)

        # Priority 3: raw HTTP request blocks in poc_script (including commented templates) or poc_output.
        stripped_comment_script = "\n".join(
            re.sub(r"^\s*(?:#|//)\s?", "", ln)
            for ln in poc_script.replace("\r\n", "\n").splitlines()
        )
        for source in (poc_script, stripped_comment_script, poc_output):
            for req_match in raw_http_req_re.finditer(source):
                method = req_match.group(1).upper()
                target = req_match.group(2)
                full_url = (
                    target
                    if target.startswith("http")
                    else f"{base_url}{target if target.startswith('/') else '/' + target}"
                )
                _add(method, full_url)

        # Priority 4: fallback URL scan across full poc_script and poc_output, preferring non-root paths.
        fallback_hits: list[tuple[str, str, dict[str, str], str | None]] = []
        for source, parse_curl in ((poc_script, True), (poc_output, False)):
            for raw_ln in source.replace("\r\n", "\n").splitlines():
                for u_match in url_re.finditer(raw_ln):
                    if parse_curl:
                        m, hdrs, b = _parse_curl_line(raw_ln)
                    else:
                        m, hdrs, b = "GET", {}, None
                    fallback_hits.append((m, u_match.group(0), hdrs, b))
        fallback_hits.sort(key=lambda item: (0 if _is_non_root(item[1]) else 1))
        for item in fallback_hits:
            _add(*item)

        return candidates

    async def _promote_shared_live_http_finding(
        self,
        finding_id: str,
        shared_app: SharedVerifierAppSession,
    ) -> dict[str, Any] | None:
        if not shared_app.ready:
            return None
        sandbox = getattr(shared_app, "sandbox", None) or getattr(shared_app, "_sandbox", None)
        if isinstance(sandbox, _LoopBoundSandboxProxy):
            sandbox = sandbox._sandbox
        exec_fn = getattr(sandbox, "exec", None)
        if not callable(exec_fn):
            return None
        cand = await self.board.get_finding(finding_id)
        if cand is None:
            return None
        if cand.verification_tier != "tier_a_poc" or cand.verification_status != "confirmed":
            return None
        poc_output = (cand.poc_output or "").strip()
        if not poc_output:
            return None
        poc_script = (cand.poc_script or "").strip()
        combined = f"{poc_script}\n{poc_output}"
        port = int(shared_app.spec.port)
        parsed_base = urllib.parse.urlsplit(shared_app.base_url)
        allowed_bases = (
            shared_app.base_url,
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
        )
        if not any(
            prefix in combined
            for prefix in (*allowed_bases, f"127.0.0.1:{port}", f"localhost:{port}")
        ):
            return None
        http_status_re = _resolve_lv_attr("_SHARED_HTTP_STATUS_RE", _SHARED_HTTP_STATUS_RE)
        label_status_re = _resolve_lv_attr("_SHARED_LABEL_STATUS_RE", _SHARED_LABEL_STATUS_RE)
        json_status_re = _resolve_lv_attr("_SHARED_JSON_STATUS_RE", _SHARED_JSON_STATUS_RE)
        resp_status_line_re = _resolve_lv_attr(
            "_SHARED_RESPONSE_STATUS_LINE_RE", _SHARED_RESPONSE_STATUS_LINE_RE
        )
        allowed_methods = _resolve_lv_attr("_SHARED_ALLOWED_METHODS", _SHARED_ALLOWED_METHODS)
        safe_port = _lv_attr("_safe_url_port", _safe_url_port)

        status_match = (
            http_status_re.search(poc_output)
            or label_status_re.search(poc_output)
            or json_status_re.search(poc_output)
        )
        if status_match is None:
            logger.debug(
                "Shared live promotion skipped for %s: no HTTP status in poc_output", finding_id
            )
            return None
        expected_status = int(status_match.group(1))
        candidates = self._extract_shared_live_http_candidates(
            poc_script,
            poc_output,
            cand.verification_artifact if isinstance(cand.verification_artifact, Mapping) else None,
            port=port,
            base_url=shared_app.base_url,
        )
        if not candidates:
            logger.debug(
                "Shared live promotion skipped for %s: no loopback URL candidates found", finding_id
            )
            return None

        probed_count = 0
        replay_mode = "curl_replay"
        first_valid_candidate: tuple[str, str, dict[str, str], str | None] | None = None
        matched_proof: tuple[str, str, dict[str, str], str | None, int, str] | None = None
        for method, url, headers, body in candidates:
            if probed_count >= 3:
                break
            if not url or method not in allowed_methods:
                continue
            parsed_url = urllib.parse.urlsplit(url)
            if (
                parsed_url.scheme != parsed_base.scheme
                or (parsed_url.hostname or "").lower() not in {"127.0.0.1", "localhost"}
                or safe_port(parsed_url) != port
                or parsed_url.username is not None
                or parsed_url.password is not None
            ):
                continue
            request_target = (parsed_url.path or "/") + (
                f"?{parsed_url.query}" if parsed_url.query else ""
            )
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in request_target):
                continue
            probe_url = f"http://127.0.0.1:{port}{request_target}"
            if first_valid_candidate is None:
                first_valid_candidate = (method, probe_url, headers, body)

            probe_parts = [
                "curl",
                "-sS",
                "-i",
                "--max-time",
                "5",
                "--noproxy",
                "*",
                "--proto",
                "=http",
                "--max-redirs",
                "0",
                "-X",
                method,
            ]
            for hk, hv in headers.items():
                if any(ord(ch) < 32 or ord(ch) == 127 for ch in f"{hk}{hv}"):
                    continue
                probe_parts.extend(["-H", f"{hk}: {hv}"])
            if body is not None:
                probe_parts.extend(["--data-raw", body])
            probe_parts.append(probe_url)
            probe_cmd = " ".join(shlex.quote(part) for part in probe_parts)
            probed_count += 1
            try:
                raw_probe = exec_fn(probe_cmd, timeout=8.0)
                if inspect.isawaitable(raw_probe):
                    raw_probe = await raw_probe
            except Exception as exc:
                logger.debug(
                    "Shared live probe error for %s: %s",
                    finding_id,
                    redact_secrets(str(exc))[:160],
                )
                continue
            probe_exit, probe_stdout = _extract_exec_result(raw_probe)
            if probe_exit != 0 or not probe_stdout.strip():
                logger.debug(
                    "Shared live probe failed for %s (exit=%s, empty=%s)",
                    finding_id,
                    probe_exit,
                    not probe_stdout.strip(),
                )
                continue
            observed_match = resp_status_line_re.match(probe_stdout.lstrip())
            if observed_match is None:
                continue
            observed_status = int(observed_match.group(1))
            if observed_status != expected_status:
                logger.debug(
                    "Shared live probe status mismatch for %s: expected=%s observed=%s",
                    finding_id,
                    expected_status,
                    observed_status,
                )
                continue
            matched_proof = (method, probe_url, headers, body, observed_status, probe_stdout)
            break

        if (
            matched_proof is None
            and first_valid_candidate is not None
            and "VULN_CONFIRMED" in poc_script
            and "VULN_CONFIRMED" in poc_output
        ):
            first_line = poc_script.splitlines()[0].strip().lower() if poc_script else ""
            is_shell = (
                first_line.startswith("#!") and "sh" in first_line and "python" not in first_line
            ) or (
                not first_line.startswith("#!")
                and "curl " in poc_script
                and "import " not in poc_script
            )
            ext = ".sh" if is_shell else ".py"
            tmp_script = f"/tmp/sl_live_replay_{_secrets.token_hex(6)}{ext}"
            b64_payload = base64.b64encode((poc_script + "\n").encode("utf-8")).decode("ascii")
            runner_bin = "sh" if is_shell else "/opt/audit-venv/bin/python3"
            q_tmp = shlex.quote(tmp_script)
            q_b64 = shlex.quote(b64_payload)
            replay_cmd = (
                f"trap 'rm -f {q_tmp}' EXIT; "
                f"printf %s {q_b64} | base64 -d > {q_tmp} && "
                f"{runner_bin} {q_tmp}"
            )
            try:
                raw_replay = exec_fn(replay_cmd, timeout=12.0)
                if inspect.isawaitable(raw_replay):
                    raw_replay = await raw_replay
            except Exception as exc:
                logger.debug(
                    "Shared live script replay error for %s: %s",
                    finding_id,
                    redact_secrets(str(exc))[:160],
                )
                raw_replay = None
            if raw_replay is not None:
                replay_exit, replay_stdout = _extract_exec_result(raw_replay)
                replay_status_match = (
                    http_status_re.search(replay_stdout)
                    or label_status_re.search(replay_stdout)
                    or json_status_re.search(replay_stdout)
                )
                if (
                    replay_exit == 0
                    and "VULN_CONFIRMED" in replay_stdout
                    and replay_status_match is not None
                    and int(replay_status_match.group(1)) == expected_status
                ):
                    m, pu, hdrs, bd = first_valid_candidate
                    matched_proof = (m, pu, hdrs, bd, expected_status, replay_stdout)
                    replay_mode = "script_live_replay"

        if matched_proof is None:
            logger.debug(
                "Shared live promotion did not match expected status %s for %s after %d probe(s)",
                expected_status,
                finding_id,
                probed_count,
            )
            return None

        method, probe_url, headers, body, observed_status, probe_stdout = matched_proof
        response_excerpt = redact_secrets(probe_stdout)[:1200]
        build_evidence = _resolve_lv_attr(
            "build_burp_and_curl_evidence", build_burp_and_curl_evidence
        )
        evidence = build_evidence(
            method,
            probe_url,
            headers=headers or None,
            body=body,
            status_code=observed_status,
            response_excerpt=response_excerpt,
        )
        artifact = (
            dict(cand.verification_artifact)
            if isinstance(cand.verification_artifact, dict)
            else {}
        )
        artifact.update(evidence)
        artifact["shared_target_url"] = shared_app.base_url
        artifact["shared_live_verified"] = True
        proof_payload: dict[str, Any] = {
            "method": method,
            "url": redact_secrets(probe_url),
            "status_code": observed_status,
            "response_excerpt": response_excerpt,
            "session_id": getattr(shared_app, "session_id", None),
            "port": port,
        }
        if replay_mode != "curl_replay":
            proof_payload["replay_mode"] = replay_mode
        artifact["shared_live_proof"] = proof_payload
        cand.verification_artifact = artifact
        cand.verification_tier = "tier_a_live_verified"
        cand.verification_status = "live_confirmed"
        async with self.board._lock:
            if finding_id in self.board._state.findings:
                cand.fingerprint = self.board._state.findings[finding_id].fingerprint
                self.board._state.findings[finding_id] = cand
        return cand.model_dump()
