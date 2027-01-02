"""Dockerfile and Containerfile instruction parser and security scanner."""

from __future__ import annotations

import re
import shlex
from collections.abc import Callable
from typing import Any

from app.utils.redaction import redact_secrets

from . import _aa_attr
from .common import _make_finding
from .constants import (
    _DOCKER_ADD_URL_RE,
    _DOCKER_PIPE_SH_RE,
    _DOCKER_PRIVILEGED_RE,
    _DOCKER_SECRET_KEY_RE,
    _DOCKER_SENSITIVE_PORTS,
    _DOCKER_VAR_REF_RE,
)


def _join_dockerfile_instructions(text: str) -> list[tuple[int, str]]:
    instructions: list[tuple[int, str]] = []
    start_line = 0
    buf: list[str] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = line_no
        elif stripped.startswith("#"):
            continue
        if raw_line.rstrip().endswith("\\"):
            buf.append(raw_line.rstrip()[:-1].strip())
        else:
            buf.append(stripped)
            joined = " ".join(part for part in buf if part).strip()
            if joined:
                instructions.append((start_line, joined))
            buf = []
    if buf:
        joined = " ".join(part for part in buf if part).strip()
        if joined:
            instructions.append((start_line, joined))
    return instructions


def _strip_matching_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _extract_env_arg_pairs(instr_upper: str, rest: str) -> list[tuple[str, str]]:
    strip_quotes: Callable[[str], str] = _aa_attr("_strip_matching_quotes", _strip_matching_quotes)
    pairs: list[tuple[str, str]] = []
    try:
        tokens = shlex.split(rest)
    except ValueError:
        tokens = rest.split()
    if not tokens:
        return pairs
    if instr_upper == "ARG":
        for tok in tokens:
            if "=" in tok:
                key, val = tok.split("=", 1)
                pairs.append((key.strip(), strip_quotes(val.strip())))
        return pairs
    if "=" in tokens[0]:
        for tok in tokens:
            if "=" in tok:
                key, val = tok.split("=", 1)
                pairs.append((key.strip(), strip_quotes(val.strip())))
    else:
        parts = rest.split(None, 1)
        if len(parts) == 2:
            pairs.append((parts[0].strip(), strip_quotes(parts[1].strip())))
    return pairs


def _is_root_user(user_spec: str) -> bool:
    principal = user_spec.strip().split(":", 1)[0].strip().lower()
    return principal in {"root", "0"}


def _scan_dockerfile(data: bytes, *, artifact_path: str) -> list[dict[str, Any]]:
    join_instructions: Callable[[str], list[tuple[int, str]]] = _aa_attr(
        "_join_dockerfile_instructions", _join_dockerfile_instructions
    )
    extract_pairs: Callable[[str, str], list[tuple[str, str]]] = _aa_attr(
        "_extract_env_arg_pairs", _extract_env_arg_pairs
    )
    is_root_user: Callable[[str], bool] = _aa_attr("_is_root_user", _is_root_user)
    add_url_re: re.Pattern[str] = _aa_attr("_DOCKER_ADD_URL_RE", _DOCKER_ADD_URL_RE)
    pipe_sh_re: re.Pattern[str] = _aa_attr("_DOCKER_PIPE_SH_RE", _DOCKER_PIPE_SH_RE)
    privileged_re: re.Pattern[str] = _aa_attr("_DOCKER_PRIVILEGED_RE", _DOCKER_PRIVILEGED_RE)
    sensitive_ports: dict[int, str] = _aa_attr("_DOCKER_SENSITIVE_PORTS", _DOCKER_SENSITIVE_PORTS)
    var_ref_re: re.Pattern[str] = _aa_attr("_DOCKER_VAR_REF_RE", _DOCKER_VAR_REF_RE)
    secret_key_re: re.Pattern[str] = _aa_attr("_DOCKER_SECRET_KEY_RE", _DOCKER_SECRET_KEY_RE)
    redact_fn: Callable[..., str] = _aa_attr("redact_secrets", redact_secrets)
    make_finding: Callable[..., dict[str, Any]] = _aa_attr("_make_finding", _make_finding)

    text = data.decode("utf-8", errors="replace")
    instructions = join_instructions(text)
    findings: list[dict[str, Any]] = []

    stage_users: dict[str, str | None] = {}
    has_from = False
    current_stage_alias: str | None = None
    current_stage_line = 1
    current_stage_user: str | None = None
    current_stage_user_line = 1

    for line_no, line in instructions:
        parts = line.split(None, 1)
        instr = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if instr == "FROM":
            if has_from and current_stage_alias:
                stage_users[current_stage_alias] = current_stage_user
            has_from = True
            current_stage_line = line_no
            from_tokens = rest.split()
            base_image = ""
            alias: str | None = None
            idx = 0
            while idx < len(from_tokens):
                tok = from_tokens[idx]
                if tok.startswith("--"):
                    idx += 1
                    continue
                if not base_image:
                    base_image = tok.lower()
                elif tok.upper() == "AS" and idx + 1 < len(from_tokens):
                    alias = from_tokens[idx + 1].lower()
                    break
                idx += 1
            current_stage_alias = alias
            current_stage_user = stage_users.get(base_image)
            current_stage_user_line = line_no
            continue

        if instr == "USER" and rest:
            current_stage_user = rest.split()[0]
            current_stage_user_line = line_no
            continue

        if instr == "ADD" and add_url_re.match(line):
            url_match = re.search(r"https?://\S+", rest, re.IGNORECASE)
            indicator = redact_fn(
                url_match.group(0).strip("\"'") if url_match else "ADD http(s)://"
            )
            findings.append(
                make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-ADD-URL-001",
                    severity="high",
                    cwe_id="CWE-829",
                    title="Remote URL fetched via Dockerfile ADD",
                    detail=(
                        f"Line {line_no} uses ADD with a remote URL without "
                        f"integrity verification: {indicator}"
                    ),
                    indicator=indicator,
                    line_start=line_no,
                )
            )

        if instr == "RUN" and (pipe_match := pipe_sh_re.search(rest)):
            safe_ind = redact_fn(pipe_match.group(0)[:120])
            findings.append(
                make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-PIPE-SH-001",
                    severity="high",
                    cwe_id="CWE-829",
                    title="Unverified download piped to shell",
                    detail=f"Line {line_no} pipes remote download output directly into a shell.",
                    indicator=safe_ind,
                    line_start=line_no,
                )
            )

        if privileged_re.search(line):
            findings.append(
                make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-PRIV-001",
                    severity="critical",
                    cwe_id="CWE-250",
                    title="Container --privileged flag used",
                    detail=(
                        f"Line {line_no} references --privileged mode, "
                        "bypassing container isolation."
                    ),
                    indicator="--privileged",
                    line_start=line_no,
                )
            )

        if instr == "EXPOSE" and rest:
            for tok in rest.split():
                port_str = tok.split("/", 1)[0]
                if port_str.isdigit():
                    port = int(port_str)
                    severity = sensitive_ports.get(port)
                    if severity is not None:
                        findings.append(
                            make_finding(
                                artifact_path=artifact_path,
                                artifact_kind="dockerfile",
                                rule_id="DOCKER-EXPOSE-001",
                                severity=severity,
                                cwe_id="CWE-200",
                                title=f"Sensitive port exposed ({port})",
                                detail=f"Line {line_no} exposes sensitive port {port}.",
                                indicator=f"EXPOSE {port}",
                                line_start=line_no,
                            )
                        )

        if instr in {"ENV", "ARG"} and rest:
            for key, raw_val in extract_pairs(instr, rest):
                if not raw_val or var_ref_re.match(raw_val) or raw_val == "[REDACTED]":
                    continue
                key_is_secret = bool(secret_key_re.search(key))
                val_has_secret = redact_fn(raw_val) != raw_val
                if key_is_secret or val_has_secret:
                    redacted_val = (
                        redact_fn(raw_val, raw_val) if key_is_secret else redact_fn(raw_val)
                    )
                    redacted_pair = f"{key}={redacted_val}"
                    findings.append(
                        make_finding(
                            artifact_path=artifact_path,
                            artifact_kind="dockerfile",
                            rule_id="DOCKER-SECRET-001",
                            severity="high",
                            cwe_id="CWE-798",
                            title=f"Hardcoded secret in Dockerfile {instr}",
                            detail=f"Line {line_no} sets {instr} {redacted_pair}.",
                            indicator=redacted_pair,
                            line_start=line_no,
                        )
                    )

    if has_from:
        if current_stage_user is None:
            findings.append(
                make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-USER-ROOT-001",
                    severity="high",
                    cwe_id="CWE-250",
                    title="Container defaults to root user (missing USER)",
                    detail=(
                        f"Final build stage starting at line {current_stage_line} "
                        "has no non-root USER instruction."
                    ),
                    indicator="missing USER",
                    line_start=current_stage_line,
                )
            )
        elif is_root_user(current_stage_user):
            findings.append(
                make_finding(
                    artifact_path=artifact_path,
                    artifact_kind="dockerfile",
                    rule_id="DOCKER-USER-ROOT-001",
                    severity="high",
                    cwe_id="CWE-250",
                    title="Container runs as root user",
                    detail=(
                        f"Final build stage sets USER {current_stage_user} "
                        f"at line {current_stage_user_line}."
                    ),
                    indicator=f"USER {current_stage_user}",
                    line_start=current_stage_user_line,
                )
            )

    return findings
