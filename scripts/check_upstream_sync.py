#!/usr/bin/env python3
"""Verify AGPL-3.0 and ShadowLens architectural invariants for upstream DeepAudit syncs."""

from __future__ import annotations

import ast
import importlib
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT / "backend"
VERSIONS_DIR = BACKEND_DIR / "alembic" / "versions"
VENV_PYTHON = BACKEND_DIR / ".venv" / "bin" / "python"
EXTENSION_MODULES = (
    "app.services.audit_engine.extensions.provider",
    "app.services.audit_engine.extensions.schemas",
    "app.services.audit_engine.extensions.pack_loader",
    "app.services.audit_engine.extensions.remote_client",
)
DUMMY_SECRET_KEY = "upstream-sync-check-placeholder-key-0123456789"


def check_license() -> tuple[bool, str]:
    license_path = ROOT / "LICENSE"
    if not license_path.is_file():
        return False, "LICENSE file is missing."
    content = license_path.read_text(encoding="utf-8", errors="replace")
    if not content.strip():
        return False, "LICENSE file is empty."
    required = ("GNU AFFERO GENERAL PUBLIC LICENSE", "Version 3, 19 November 2007")
    missing = [marker for marker in required if marker not in content]
    if missing:
        return False, f"LICENSE missing required AGPL-3.0 markers: {missing}"
    return True, "LICENSE contains AGPL-3.0 Version 3, 19 November 2007."


def _alembic_heads_via_ast() -> list[str]:
    revisions: dict[str, tuple[str, ...]] = {}
    for path in sorted(VERSIONS_DIR.glob("*.py")):
        if path.name.startswith("__"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        rev: str | None = None
        down: tuple[str, ...] = ()
        for node in tree.body:
            target_name: str | None = None
            value_node: ast.expr | None = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                if isinstance(node.targets[0], ast.Name):
                    target_name = node.targets[0].id
                    value_node = node.value
            elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
                target_name = node.target.id
                value_node = node.value
            if target_name not in {"revision", "down_revision"} or value_node is None:
                continue
            val = ast.literal_eval(value_node)
            if target_name == "revision":
                rev = str(val) if val is not None else None
            elif val is None:
                down = ()
            elif isinstance(val, str):
                down = (val,)
            elif isinstance(val, (tuple, list)):
                down = tuple(str(item) for item in val if item is not None)
        if rev:
            revisions[rev] = down

    referenced = {parent for parents in revisions.values() for parent in parents}
    return sorted(rev for rev in revisions if rev not in referenced)


def check_alembic_single_head() -> tuple[bool, str]:
    if not VERSIONS_DIR.is_dir():
        return False, f"Alembic versions directory missing: {VERSIONS_DIR}"
    os.environ.setdefault("SECRET_KEY", DUMMY_SECRET_KEY)
    try:
        if importlib.util.find_spec("alembic") is not None:
            from alembic.config import Config
            from alembic.script import ScriptDirectory

            cfg = Config(str(BACKEND_DIR / "alembic.ini"))
            cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
            heads = sorted(ScriptDirectory.from_config(cfg).get_heads())
            method = "alembic.script.ScriptDirectory"
        else:
            heads = _alembic_heads_via_ast()
            method = "AST fallback"
    except Exception as exc:
        return False, f"Failed to inspect Alembic migration graph: {exc}"

    if len(heads) != 1:
        return False, f"Expected exactly 1 Alembic head ({method}), found {len(heads)}: {heads}"
    return True, f"Alembic graph has exactly 1 head ({method}): {heads[0]}"


def _is_forbidden_tracked_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/").lstrip("./")
    if norm.endswith((".pem", ".key")):
        return True
    if norm == ".env" or norm.endswith("/.env"):
        return True
    return norm.startswith("packs/private") or "/packs/private" in norm


def check_no_tracked_secrets() -> tuple[bool, str]:
    proc = subprocess.run(
        ["git", "ls-files", "-z"],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        return False, f"git ls-files failed: {err or f'exit {proc.returncode}'}"
    tracked = [entry for entry in os.fsdecode(proc.stdout).split("\0") if entry]
    flagged = [path for path in tracked if _is_forbidden_tracked_path(path)]
    if flagged:
        return False, f"Forbidden secret/private pack files tracked in git: {flagged}"
    return True, f"No forbidden keys, .env, or private packs tracked ({len(tracked)} files)."


def _import_extensions_in_process() -> tuple[bool, str]:
    if str(BACKEND_DIR) not in sys.path:
        sys.path.insert(0, str(BACKEND_DIR))
    os.environ.setdefault("SECRET_KEY", DUMMY_SECRET_KEY)
    for mod_name in EXTENSION_MODULES:
        importlib.import_module(mod_name)
    return True, f"Imported {len(EXTENSION_MODULES)} extension contract modules cleanly."


def check_extension_imports() -> tuple[bool, str]:
    try:
        return _import_extensions_in_process()
    except ModuleNotFoundError as exc:
        if VENV_PYTHON.is_file() and Path(sys.executable).resolve() != VENV_PYTHON.resolve():
            code = (
                "import importlib, os, sys; "
                f"sys.path.insert(0, {str(BACKEND_DIR)!r}); "
                f"os.environ.setdefault('SECRET_KEY', {DUMMY_SECRET_KEY!r}); "
                f"mods = {list(EXTENSION_MODULES)!r}; "
                "[importlib.import_module(m) for m in mods]"
            )
            proc = subprocess.run(
                [str(VENV_PYTHON), "-c", code],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                return (
                    True,
                    f"Imported {len(EXTENSION_MODULES)} extension contract modules via backend/.venv.",
                )
            err = (proc.stderr or proc.stdout).strip().splitlines()
            tail = err[-1] if err else f"exit {proc.returncode}"
            return False, f"Extension import failed in backend/.venv: {tail}"
        return False, f"Extension import failed (missing dependency): {exc}"
    except Exception as exc:
        return False, f"Extension import failed: {exc}"


def main() -> int:
    checks = (
        ("AGPL-3.0 LICENSE", check_license),
        ("Alembic single head", check_alembic_single_head),
        ("No tracked private packs/secrets", check_no_tracked_secrets),
        ("Extension contract imports", check_extension_imports),
    )
    failures: list[str] = []
    for name, fn in checks:
        ok, message = fn()
        marker = "PASS" if ok else "FAIL"
        print(f"[{marker}] {name}: {message}")
        if not ok:
            failures.append(f"{name}: {message}")

    if failures:
        print(f"\nUpstream sync check failed ({len(failures)} check(s)).", file=sys.stderr)
        return 1
    print("\nAll upstream sync invariants passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
