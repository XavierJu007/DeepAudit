"""Validation tests for Wave 13 code_patterns.yaml offline knowledge-base expansion."""

from __future__ import annotations

import re
import time
from pathlib import Path

import yaml

from app.services.audit_engine.vuln_db import DEFAULT_BUILTIN_DIR, OfflineVulnDbStore
from app.services.audit_engine.vuln_db.schemas import CodePatternRecord
from app.services.audit_engine.vuln_db.store import _V26_KNOWLEDGE_CARDS

PATTERNS_PATH = DEFAULT_BUILTIN_DIR / "code_patterns.yaml"
_CWE_RE = re.compile(r"^CWE-\d+$")
_CJK_RE = re.compile(r"[\u4e00-\u9fff]")

_WAVE13_PREFIXES = (
    "cs-",
    "rb-",
    "nextjs-",
    "react-",
    "graphql-",
    "trpc-",
    "gha-",
    "k8s-",
    "tf-",
    "docker-",
    "ai-",
)

_JAVA_ENT_IDS = frozenset(
    {
        "java-spring4shell-databinder",
        "java-spring-actuator-exposed",
        "java-spring-cloud-gateway-spel",
        "java-spring-data-jpa-spel-query",
        "java-spring-security-web-ignoring",
        "java-spring-redirectview-open-redirect",
        "java-shiro-rememberme-static-key",
        "java-quartz-reflection-job-class",
        "java-xstream-unsafe-deser",
        "java-fastjson-autotype-parse",
        "java-jackson-enable-default-typing",
        "java-xmldecoder-unsafe-deser",
        "java-ognl-expression-eval",
        "java-commons-text-interpolator",
        "java-freemarker-class-resolver",
        "java-velocity-secure-uberspector",
        "java-jakarta-el-eval",
        "java-mybatis-xml-dollar-dynamic",
        "java-dubbo-generic-deser",
        "java-servlet-cookie-insecure-flags",
        "java-spring-webclient-ssrf",
        "java-jndi-ldap-provider-url",
    }
)


def _load_raw_patterns() -> list[dict[str, object]]:
    doc = yaml.safe_load(PATTERNS_PATH.read_text(encoding="utf-8"))
    assert isinstance(doc, dict)
    raw = doc["patterns"]
    assert isinstance(raw, list)
    return raw


def _is_wave13_entry(entry: dict[str, object]) -> bool:
    pid = str(entry["id"])
    return pid.startswith(_WAVE13_PREFIXES) or pid in _JAVA_ENT_IDS


def test_code_patterns_count_pydantic_schema_and_uniqueness() -> None:
    raw = _load_raw_patterns()
    assert len(raw) >= 360

    seen_ids: set[str] = set()
    v26_ids = {str(card["id"]) for card in _V26_KNOWLEDGE_CARDS}
    new_entries: list[CodePatternRecord] = []

    for item in raw:
        pid = str(item["id"])
        assert pid not in seen_ids, f"Duplicate pattern id: {pid}"
        assert pid not in v26_ids, f"Pattern id collides with v26 card: {pid}"
        seen_ids.add(pid)

        record = CodePatternRecord.model_validate(item)
        assert _CWE_RE.fullmatch(record.cwe_id), f"Invalid cwe_id on {pid}: {record.cwe_id}"
        assert record.title.strip(), f"Empty title on {pid}"
        assert record.title_zh.strip(), f"Empty title_zh on {pid}"
        assert record.source == "builtin", f"Unexpected source on {pid}: {record.source}"
        assert record.sinks, f"Missing sinks on {pid}"
        for sink in record.sinks:
            re.compile(sink)

        if _is_wave13_entry(item):
            assert _CJK_RE.search(record.title_zh), f"title_zh lacks Chinese text on {pid}"
            assert record.owasp.strip(), f"Empty owasp on {pid}"
            assert record.languages, f"Empty languages on {pid}"
            assert record.frameworks, f"Empty frameworks on {pid}"
            assert record.sources, f"Empty sources on {pid}"
            assert record.bypass_techniques, f"Empty bypass_techniques on {pid}"
            assert record.effective_defenses, f"Empty effective_defenses on {pid}"
            assert record.remediation.strip(), f"Empty remediation on {pid}"
            assert record.fix_example.strip(), f"Empty fix_example on {pid}"
            assert record.references, f"Empty references on {pid}"
            new_entries.append(record)

    assert len(new_entries) >= 125


def test_code_patterns_wave13_domain_coverage() -> None:
    raw = _load_raw_patterns()
    ids = [str(item["id"]) for item in raw]

    csharp = [pid for pid in ids if pid.startswith("cs-")]
    ruby = [pid for pid in ids if pid.startswith("rb-")]
    web_api = [pid for pid in ids if pid.startswith(("nextjs-", "react-", "graphql-", "trpc-"))]
    cloud_iac = [pid for pid in ids if pid.startswith(("gha-", "k8s-", "tf-", "docker-"))]
    java_ent = [pid for pid in ids if pid in _JAVA_ENT_IDS]
    ai_agent = [pid for pid in ids if pid.startswith("ai-")]

    assert len(csharp) >= 25
    assert len(ruby) >= 20
    assert len(web_api) >= 20
    assert len(cloud_iac) >= 20
    assert len(java_ent) >= 20
    assert len(ai_agent) >= 20


def test_code_patterns_sinks_linear_time_no_redos() -> None:
    raw = _load_raw_patterns()
    new_items = [item for item in raw if _is_wave13_entry(item)]
    # Synthetic adversarial string covering quotes, spaces, identifiers, and braces.
    payload = ("a" * 32 + " 'x' " + "(" * 16 + " " * 32 + "{foo} ") * 800
    assert len(payload) >= 60_000

    for item in new_items:
        pid = str(item["id"])
        sinks = item["sinks"]
        assert isinstance(sinks, list)
        for sink in sinks:
            compiled = re.compile(str(sink))
            start = time.perf_counter()
            compiled.search(payload)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            assert elapsed_ms < 50.0, f"Slow regex ({elapsed_ms:.1f}ms) in {pid}: {sink}"


def test_offline_vuln_db_store_loads_expanded_patterns(tmp_path: Path) -> None:
    raw = _load_raw_patterns()
    store = OfflineVulnDbStore(data_dir=tmp_path / "vuln_db_store")
    stats = store.stats()

    expected_store_total = len(raw) + len(_V26_KNOWLEDGE_CARDS)
    assert stats["total_patterns"] >= 360
    assert stats["total_patterns"] == expected_store_total
    assert stats["builtin_patterns"] == expected_store_total
    assert stats["pack_patterns"] == 0

    for expected_lang in ("csharp", "ruby", "typescript", "yaml", "hcl", "java", "python"):
        assert expected_lang in stats["languages"], (
            f"Missing language in store stats: {expected_lang}"
        )

    samples = [
        (["csharp"], ["dotnet"], ["CWE-502"]),
        (["ruby"], ["rails"], ["CWE-502"]),
        (["typescript"], ["nextjs"], ["CWE-862"]),
        (["typescript"], ["trpc"], ["CWE-862"]),
        (["yaml"], ["github-actions"], ["CWE-78"]),
        (["hcl"], ["terraform"], ["CWE-284"]),
        (["java"], ["xstream"], ["CWE-502"]),
        (["python"], ["mcp"], ["CWE-78"]),
    ]
    for languages, frameworks, cwes in samples:
        cards = store.match_knowledge_cards(languages=languages, frameworks=frameworks, cwes=cwes)
        assert cards, f"Expected cards for {languages}/{frameworks}/{cwes}"
