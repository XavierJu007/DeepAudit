#!/usr/bin/env python3
"""ShadowLens CI audit gate CLI.

Supports offline findings JSON gating, remote ShadowLens API polling/query,
and local git diff scope inspection with cross-file caller expansion.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

SCRIPT_ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = SCRIPT_ROOT / "backend"

SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
FAIL_ON_CHOICES = ("critical", "high", "medium", "low")
_REJECTED_STATUSES = frozenset({"rejected_fp", "false_positive"})
_REVIEW_STATUSES = frozenset({"needs_review"})
_RESOLVED_STATUSES = frozenset({"resolved", "fixed", "ignored", "wontfix", "closed"})
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/~-]{0,199}$")
_PEM_BLOCK_RE = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\r?\n"
    r"[A-Za-z0-9+/=\r\n]{40,}"
    r"-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
_AWS_KEY_RE = re.compile(r"(?<![A-Za-z0-9_])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Za-z0-9_])")
_OPENAI_KEY_RE = re.compile(
    r"(?<![A-Za-z0-9_-])sk-(?:proj-|ant-api03-)[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
)
_SENSITIVE_FILE_EXTS = frozenset({".pem", ".key"})
_MAX_SCAN_BYTES = 200 * 1024


class GateInputError(ValueError):
    """Raised on invalid CLI inputs, unsafe git refs, or malformed finding payloads."""


def validate_git_ref(ref: str) -> str:
    """Validate a git ref strictly to reject option injection, traversal, and metachars."""
    if not ref:
        raise GateInputError("Git ref must not be empty.")
    if ref.startswith("-"):
        raise GateInputError(f"Unsafe git ref (leading dash): {ref!r}")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in ref):
        raise GateInputError("Unsafe git ref (contains whitespace or control characters).")
    if ".." in ref or "//" in ref or "@{" in ref:
        raise GateInputError(f"Unsafe git ref (disallowed sequence): {ref!r}")
    if ref.endswith((".", "/", ".lock")):
        raise GateInputError(f"Unsafe git ref (disallowed suffix): {ref!r}")
    if not _SAFE_REF_RE.fullmatch(ref):
        raise GateInputError(f"Unsafe git ref (disallowed characters): {ref!r}")
    return ref


def sanitize_url(raw_url: str) -> str:
    """Strip userinfo, query, and fragment before logging or reporting a URL."""
    parts = urllib.parse.urlsplit(raw_url)
    host = parts.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, "", ""))


def validate_api_url(raw_url: str) -> str:
    """Ensure remote API URL uses http(s) and includes a hostname."""
    cleaned = raw_url.strip()
    parts = urllib.parse.urlsplit(cleaned)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise GateInputError("API URL must be a valid http:// or https:// URL.")
    return cleaned


class _NoCrossOriginAuthRedirect(urllib.request.HTTPRedirectHandler):
    """Block redirects when Authorization headers could be forwarded cross-origin."""

    def __init__(self, origin: tuple[str, str, int | None]) -> None:
        self._origin = origin

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        target_origin = (target.scheme, (target.hostname or "").lower(), target.port)
        if target.scheme not in {"http", "https"} or target_origin != self._origin:
            raise urllib.error.HTTPError(
                req.full_url,
                code,
                "Refused cross-origin redirect for authenticated API request",
                headers,
                fp,
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _normalize_severity(value: Any) -> str:
    sev = str(value or "medium").strip().lower()
    return sev if sev in SEVERITY_RANK else "medium"


def _classify_finding(finding: dict[str, Any]) -> str:
    """Return one of: rejected_fp, needs_review, resolved, confirmed."""
    statuses = {
        str(finding.get(field) or "").strip().lower()
        for field in ("status", "verdict", "verification_status")
    }
    statuses.discard("")
    if statuses & _REJECTED_STATUSES:
        return "rejected_fp"
    if statuses & _REVIEW_STATUSES:
        return "needs_review"
    if statuses & _RESOLVED_STATUSES:
        return "resolved"
    return "confirmed"


def _summarize_finding(finding: dict[str, Any], bucket: str) -> dict[str, Any]:
    return {
        "bucket": bucket,
        "severity": _normalize_severity(finding.get("severity")),
        "status": str(finding.get("status") or finding.get("verdict") or "open"),
        "file_path": str(finding.get("file_path") or ""),
        "line_start": finding.get("line_start"),
        "title": str(finding.get("title") or finding.get("vulnerability_type") or "Finding"),
    }


def evaluate_findings(findings: list[dict[str, Any]], fail_on: str) -> dict[str, Any]:
    """Bucket findings and decide gate pass/fail based on confirmed severity threshold."""
    threshold = SEVERITY_RANK[fail_on]
    confirmed: list[dict[str, Any]] = []
    needs_review: list[dict[str, Any]] = []
    rejected_fp: list[dict[str, Any]] = []
    resolved: list[dict[str, Any]] = []
    blocking: list[dict[str, Any]] = []

    for idx, item in enumerate(findings):
        if not isinstance(item, dict):
            raise GateInputError(f"Finding entry at index {idx} must be a JSON object.")
        bucket = _classify_finding(item)
        summary = _summarize_finding(item, bucket)
        if bucket == "rejected_fp":
            rejected_fp.append(summary)
        elif bucket == "needs_review":
            needs_review.append(summary)
        elif bucket == "resolved":
            resolved.append(summary)
        else:
            confirmed.append(summary)
            if SEVERITY_RANK[summary["severity"]] >= threshold:
                blocking.append(summary)

    return {
        "passed": len(blocking) == 0,
        "fail_on": fail_on,
        "counts": {
            "total": len(findings),
            "confirmed": len(confirmed),
            "blocking": len(blocking),
            "needs_review": len(needs_review),
            "rejected_fp": len(rejected_fp),
            "resolved": len(resolved),
        },
        "blocking_findings": blocking,
        "needs_review_findings": needs_review,
        "rejected_fp_findings": rejected_fp,
    }


def _extract_findings_list(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("findings", "issues", "items"):
            val = payload.get(key)
            if isinstance(val, list):
                return val
    raise GateInputError("Expected a JSON array of findings (or object containing 'findings').")


def load_findings_json(path: Path) -> list[dict[str, Any]]:
    if not path.is_file():
        raise GateInputError(f"Findings JSON file not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise GateInputError(f"Failed to read findings JSON: {exc}") from exc
    if not isinstance(payload, list):
        raise GateInputError("Findings JSON must be a JSON array of finding objects.")
    return payload


def fetch_findings_from_api(
    api_url: str, token: str | None, timeout: float
) -> list[dict[str, Any]]:
    validated = validate_api_url(api_url)
    parsed = urllib.parse.urlsplit(validated)
    origin = (parsed.scheme, (parsed.hostname or "").lower(), parsed.port)
    headers = {"Accept": "application/json", "User-Agent": "ShadowLens-CI-Gate/1.0"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    request = urllib.request.Request(validated, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoCrossOriginAuthRedirect(origin))
    try:
        with opener.open(request, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise GateInputError(
            f"Remote API returned HTTP {exc.code} for {sanitize_url(validated)}"
        ) from None
    except urllib.error.URLError:
        raise GateInputError(f"Failed to connect to remote API {sanitize_url(validated)}") from None
    except OSError:
        raise GateInputError(f"I/O error querying remote API {sanitize_url(validated)}") from None

    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise GateInputError(f"Remote API returned invalid JSON: {exc}") from None
    return _extract_findings_list(payload)


def _git_diff_files(repo: Path, diff_base: str | None) -> list[str]:
    if diff_base is not None:
        ref = validate_git_ref(diff_base)
        cmd = [
            "git",
            "diff",
            "--name-only",
            "--diff-filter=ACMR",
            "-z",
            "--end-of-options",
            ref,
            "--",
        ]
    else:
        has_head = (
            subprocess.run(
                ["git", "rev-parse", "--verify", "HEAD"],
                cwd=repo,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            ).returncode
            == 0
        )
        cmd = ["git", "diff", "--name-only", "--diff-filter=ACMR", "-z"]
        if has_head:
            cmd.extend(["HEAD", "--"])
        else:
            cmd.append("--")

    proc = subprocess.run(cmd, cwd=repo, capture_output=True, check=False)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GateInputError(f"git diff failed: {err or f'exit {proc.returncode}'}")
    return [entry for entry in os.fsdecode(proc.stdout).split("\0") if entry]


def _import_grounding():
    if str(BACKEND_DIR) not in sys.path:
        sys.path.insert(0, str(BACKEND_DIR))
    from app.services.audit_engine import grounding

    return grounding


def _run_lightweight_safety_scan(
    repo: Path,
    changed_files: list[str],
    grounding_mod: Any,
) -> tuple[list[str], list[dict[str, Any]]]:
    expanded = grounding_mod.expand_diff_with_callers(repo, changed_files)
    index = grounding_mod.RepoSymbolIndex(repo).build()
    findings: list[dict[str, Any]] = []
    root = repo.resolve(strict=False)

    for rel in changed_files:
        norm = rel.replace("\\", "/").lstrip("./")
        full = (root / norm).resolve(strict=False)
        if not full.is_relative_to(root) or not full.is_file():
            continue

        name = full.name
        is_secret_file = name == ".env" or full.suffix.lower() in _SENSITIVE_FILE_EXTS
        raw_hits: list[tuple[int, str, str]] = []
        if is_secret_file:
            raw_hits.append((1, "critical", f"Sensitive file modified in diff: {norm}"))
        else:
            try:
                if full.stat().st_size > _MAX_SCAN_BYTES:
                    continue
                data = full.read_bytes()
            except OSError:
                continue
            if b"\x00" in data[:8192]:
                continue
            text = data.decode("utf-8-sig", errors="replace")
            if match := _PEM_BLOCK_RE.search(text):
                line_no = text.count("\n", 0, match.start()) + 1
                raw_hits.append((line_no, "critical", "Embedded private key block detected"))
            for pattern, label in (
                (_AWS_KEY_RE, "Potential hardcoded cloud access key detected"),
                (_OPENAI_KEY_RE, "Potential hardcoded API key detected"),
            ):
                if match := pattern.search(text):
                    line_no = text.count("\n", 0, match.start()) + 1
                    raw_hits.append((line_no, "high", label))

        if not raw_hits:
            continue
        ctx = index.lookup_file_context(norm)
        for line_no, sev, title in raw_hits:
            decision = grounding_mod.evaluate_balanced_fp_gate(
                file_path=norm,
                severity=sev,
                grounding_status="grounded",
                cross_file_ctx=ctx,
                caller_checked=is_secret_file,
                reachability="external_proven" if is_secret_file else None,
            )
            findings.append(
                {
                    "file_path": norm,
                    "line_start": line_no,
                    "severity": decision.severity,
                    "status": decision.status,
                    "verdict": decision.verdict,
                    "title": title,
                    "counter_evidence": decision.counter_evidence,
                }
            )
    return expanded, findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=".", help="Repository path (default: .)")
    parser.add_argument("--diff-base", default=None, help="Optional git ref for diff scope")
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="high",
        help="Fail when confirmed findings reach or exceed this severity (default: high)",
    )
    parser.add_argument(
        "--findings-json",
        default=None,
        help="Path to a JSON array of findings for offline gating",
    )
    parser.add_argument(
        "--api-url",
        default=None,
        help="Optional remote ShadowLens findings API URL",
    )
    parser.add_argument(
        "--token",
        default=None,
        help="Optional bearer token for --api-url (falls back to SHADOWLENS_API_TOKEN env)",
    )
    parser.add_argument(
        "--api-timeout",
        type=float,
        default=30.0,
        help="HTTP timeout in seconds for --api-url (default: 30)",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional file path to write the structured JSON gate report",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.findings_json and args.api_url:
            raise GateInputError("Specify at most one of --findings-json or --api-url.")
        if args.diff_base is not None:
            validate_git_ref(args.diff_base)

        repo = Path(args.repo).resolve(strict=False)
        if not repo.is_dir():
            raise GateInputError(f"Repository path does not exist or is not a directory: {repo}")

        report: dict[str, Any]
        if args.findings_json:
            findings = load_findings_json(Path(args.findings_json))
            report = {
                "mode": "findings_json",
                "repo": str(repo),
                "diff_base": args.diff_base,
                **evaluate_findings(findings, args.fail_on),
            }
        elif args.api_url:
            token = args.token if args.token is not None else os.environ.get("SHADOWLENS_API_TOKEN")
            findings = fetch_findings_from_api(args.api_url, token, args.api_timeout)
            report = {
                "mode": "remote_api",
                "repo": str(repo),
                "api_endpoint": sanitize_url(validate_api_url(args.api_url)),
                **evaluate_findings(findings, args.fail_on),
            }
        else:
            changed = _git_diff_files(repo, args.diff_base)
            grounding_mod = _import_grounding()
            expanded, findings = _run_lightweight_safety_scan(repo, changed, grounding_mod)
            report = {
                "mode": "local_diff",
                "repo": str(repo),
                "diff_base": args.diff_base,
                "changed_files": changed,
                "expanded_files": expanded,
                **evaluate_findings(findings, args.fail_on),
            }
    except GateInputError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(report, indent=2, ensure_ascii=False)
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    print(rendered)
    counts = report["counts"]
    status_word = "PASS" if report["passed"] else "FAIL"
    print(
        f"[ci_audit_gate] {status_word}: blocking={counts['blocking']} "
        f"(fail_on={report['fail_on']}), confirmed={counts['confirmed']}, "
        f"needs_review={counts['needs_review']}, rejected_fp={counts['rejected_fp']}, "
        f"resolved={counts['resolved']}",
        file=sys.stderr,
    )
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
