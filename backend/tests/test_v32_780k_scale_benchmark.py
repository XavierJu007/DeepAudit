"""Tests for v32.0 SliceSemanticCache and the multi-language monorepo benchmark helper."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

from app.services.audit_engine.slice_semantic_cache import (
    SliceSemanticCache,
    compute_slice_semantic_key,
)


def _load_benchmark_module():
    script_path = Path(__file__).resolve().parents[2] / "scripts" / "benchmark_780k_monorepo.py"
    spec = importlib.util.spec_from_file_location("benchmark_780k_monorepo", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_python_comment_and_whitespace_invariance() -> None:
    src_a = "def compute(x, y):\n    # compute sum\n    total = x + y\n\n    return total\n"
    src_b = "# header comment\ndef compute(x,y):\n  total=x+y  # inline comment\n  return total\n"
    key_a = compute_slice_semantic_key(["app/calc.py"], {"app/calc.py": src_a})
    key_b = compute_slice_semantic_key(["./app/calc.py"], {"app/calc.py": src_b})
    assert key_a == key_b

    # String literal change (even whitespace inside a literal) MUST invalidate.
    lit_a = compute_slice_semantic_key(["app/calc.py"], {"app/calc.py": 'MSG = "hello world"\n'})
    lit_b = compute_slice_semantic_key(["app/calc.py"], {"app/calc.py": 'MSG = "hello  world"\n'})
    assert lit_a != lit_b

    # Logic edit MUST invalidate.
    src_c = "def compute(x, y):\n    total = x - y\n    return total\n"
    assert compute_slice_semantic_key(["app/calc.py"], {"app/calc.py": src_c}) != key_a


def test_operator_boundaries_remain_distinct() -> None:
    eq_a = compute_slice_semantic_key(["a.js"], {"a.js": "const ok = x == y;\n"})
    eq_b = compute_slice_semantic_key(["a.js"], {"a.js": "const ok = x==y;\n"})
    eq_split = compute_slice_semantic_key(["a.js"], {"a.js": "const ok = x = = y;\n"})
    assert eq_a == eq_b
    assert eq_a != eq_split


def test_multilang_comment_invariance_and_literal_sensitivity() -> None:
    cases = [
        (
            "web/app.js",
            "const msg = 'http://x.test'; // trailing\nfunction f(a, b) { /* c */ return a + b; }\n",
            "/* block */\nconst msg='http://x.test';\nfunction f(a,b){return a+b;}\n",
            "const msg = 'http://y.test';\nfunction f(a, b) { return a + b; }\n",
        ),
        (
            "svc/main.go",
            "// lead\npackage main\nfunc add(a int, b int) int { return a + b }\n",
            "package main\nfunc add(a int,b int)int{ /* mid */ return a+b }\n",
            "package main\nfunc add(a int, b int) int { return a * b }\n",
        ),
        (
            "src/Svc.java",
            "/** doc */\nclass Svc { int run(int x) { return x + 1; } }\n",
            "class Svc{int run(int x){/*c*/return x+1;}}//end\n",
            "class Svc { int run(int x) { return x + 2; } }\n",
        ),
        (
            "src/lib.rs",
            "// doc\npub fn pick<'a>(s: &'a str) -> &'a str { let url = r#\"http://a//b\"#; let _ = url; s }\n",
            "pub fn pick<'a>(s:&'a str)->&'a str{/*c*/let url=r#\"http://a//b\"#;let _=url;s}\n",
            "pub fn pick<'a>(s: &'a str) -> &'a str { let url = r#\"http://c//d\"#; let _ = url; s }\n",
        ),
        (
            "app/view.php",
            "<?php\n# hash comment\nfunction hi() { return 'ok'; } // eol\n",
            "<?php\n/* block */\nfunction hi(){return 'ok';}\n",
            "<?php\nfunction hi() { return 'nope'; }\n",
        ),
    ]
    for path, a, b, changed in cases:
        ka = compute_slice_semantic_key([path], {path: a})
        kb = compute_slice_semantic_key([path], {path: b})
        kc = compute_slice_semantic_key([path], {path: changed})
        assert ka == kb, f"Expected comment/whitespace invariance for {path}"
        assert ka != kc, f"Expected invalidation on real edit for {path}"


def test_context_dimensions_invalidate_semantic_key() -> None:
    files = {"app/a.py": "def f():\n    return 1\n", "app/b.py": "def g():\n    return 2\n"}
    base = compute_slice_semantic_key(
        ["app/b.py", "app/a.py"],
        files,
        callee_signatures="g()->int",
        ruleset_digest="rs-1",
        model_id="m-1",
        prompt_digest="p-1",
    )
    # Order-independent target_files produces identical key.
    assert (
        compute_slice_semantic_key(
            ["app/a.py", "app/b.py"],
            files,
            callee_signatures="g()->int",
            ruleset_digest="rs-1",
            model_id="m-1",
            prompt_digest="p-1",
        )
        == base
    )
    assert (
        compute_slice_semantic_key(
            ["app/a.py", "app/b.py"],
            files,
            callee_signatures="g()->str",
            ruleset_digest="rs-1",
            model_id="m-1",
            prompt_digest="p-1",
        )
        != base
    )
    assert (
        compute_slice_semantic_key(
            ["app/a.py", "app/b.py"],
            files,
            callee_signatures="g()->int",
            ruleset_digest="rs-2",
            model_id="m-1",
            prompt_digest="p-1",
        )
        != base
    )
    assert (
        compute_slice_semantic_key(
            ["app/a.py", "app/b.py"],
            files,
            callee_signatures="g()->int",
            ruleset_digest="rs-1",
            model_id="m-2",
            prompt_digest="p-1",
        )
        != base
    )
    assert (
        compute_slice_semantic_key(
            ["app/a.py", "app/b.py"],
            files,
            callee_signatures="g()->int",
            ruleset_digest="rs-1",
            model_id="m-1",
            prompt_digest="p-2",
        )
        != base
    )
    # Cross-project scope must prevent cache collisions on identical slice files.
    assert (
        compute_slice_semantic_key(
            ["app/a.py", "app/b.py"],
            files,
            callee_signatures="g()->int",
            ruleset_digest="rs-1",
            model_id="m-1",
            prompt_digest="p-1",
            project_scope="project-a",
        )
        != compute_slice_semantic_key(
            ["app/a.py", "app/b.py"],
            files,
            callee_signatures="g()->int",
            ruleset_digest="rs-1",
            model_id="m-1",
            prompt_digest="p-1",
            project_scope="project-b",
        )
    )


def test_slice_semantic_cache_lru_entry_and_byte_caps_and_symlink_refusal(tmp_path: Path) -> None:
    db_path = tmp_path / "sem.sqlite3"
    with SliceSemanticCache(db_path=db_path, max_entries=2, max_bytes=1024 * 1024) as cache:
        assert cache.get("k1") is None
        assert cache.put("k1", [{"id": 1}], metadata={"slice": "s1"}) is True
        assert cache.put("k2", [{"id": 2}], metadata={"slice": "s2"}) is True
        # Touch k1 so k2 becomes least-recently-used.
        assert cache.get("k1") == [{"id": 1}]
        assert cache.put("k3", [{"id": 3}], metadata={"slice": "s3"}) is True

        assert cache.get("k2") is None
        assert cache.get("k1") == [{"id": 1}]
        assert cache.get("k3") == [{"id": 3}]
        st = cache.stats()
        assert st["entries"] == 2
        assert st["evictions"] == 1
        assert st["hits"] == 3
        assert st["misses"] == 2

    # Byte-cap eviction test.
    byte_db = tmp_path / "sem_bytes.sqlite3"
    payload = [{"blob": "x" * 200}]
    with SliceSemanticCache(db_path=byte_db, max_entries=100, max_bytes=550) as cache:
        assert cache.put("b1", payload) is True
        assert cache.put("b2", payload) is True
        # Touch b1 so b2 is evicted when b3 arrives.
        assert cache.get("b1") == payload
        assert cache.put("b3", payload) is True
        assert cache.get("b2") is None
        assert cache.get("b1") == payload
        assert cache.get("b3") == payload
        assert cache.stats()["payload_bytes"] <= 550
        # Oversized single entry is refused cleanly.
        assert cache.put("huge", [{"blob": "z" * 1000}]) is False

    # Symlink refusal test.
    outside = tmp_path / "outside.sqlite3"
    outside.write_bytes(b"")
    link = tmp_path / "link.sqlite3"
    link.symlink_to(outside)
    with pytest.raises(ValueError, match="symlink"):
        SliceSemanticCache(db_path=link)


def test_benchmark_780k_generator_small_end_to_end() -> None:
    bench = _load_benchmark_module()
    result = bench.run_benchmark(
        target_files=60,
        target_loc=3000,
        real_edits=4,
        comment_edits=6,
    )
    assert result["total_files"] == 60
    assert result["total_loc"] >= 3000
    assert result["warm_reparsed_files"] == 10
    assert result["comment_only_reused"] == 6
    assert result["real_edit_invalidated"] == 4
    assert result["planted_chains_found"] >= 1
    assert result["semantic_cache_hit_ratio"] > 0.5
    assert result["estimated_token_savings_pct"] > 0.0
    assert result["temp_dir_cleaned"] is True
