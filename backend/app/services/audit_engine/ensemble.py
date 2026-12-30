"""ShadowLens v20 Ensemble ("大力模式") multi-model isolated-memory audit primitives.

Provides:
- Pydantic validation, Fernet encryption/decryption, and response sanitization for
  per-task ``ensemble_config`` (3–5 isolated Hunter passes).
- Deterministic pass planning with heterogeneous model cycling, bounded temperature
  diversity for repeated models, deterministic slice ordering, and non-anchoring
  perspective hints.
- Deterministic cross-pass consensus merging that deduplicates within each pass
  (at most one vote per root cause per pass), clusters across passes using the
  blackboard root-cause helpers, and keeps the **full union** of discoveries
  (including ``1/K`` single-pass findings) annotated with ``ensemble_meta``.
"""

from __future__ import annotations

import hashlib
import random
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.core.encryption import decrypt_sensitive_data, encrypt_sensitive_data
from app.services.llm.service import LLMService
from app.services.llm.types import trusted_model_endpoint, validate_model_name

from .blackboard.models import AuditSlice, CandidateFinding
from .blackboard.store import (
    _evidence_rank,
    _fingerprint,
    _normalized_file,
    _normalized_kind,
    _terminal_sink,
    canonical_cwe,
)

MIN_ENSEMBLE_PASSES = 3
MAX_ENSEMBLE_PASSES = 5
DEFAULT_ENSEMBLE_PASSES = 3

_VALID_REASONING_EFFORTS = frozenset({"", "none", "low", "medium", "high", "xhigh", "max"})
_REPEAT_TEMP_SCHEDULE: tuple[float, ...] = (0.0, 0.25, 0.45, 0.60, 0.70)
_MAX_ENSEMBLE_TEMPERATURE = 0.8

_PRIORITY_RANK: dict[str, int] = {"P0": 0, "P1": 1, "P2": 2}
_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

_ENSEMBLE_PERSPECTIVE_HINTS_ZH: tuple[str, ...] = (
    "本轮采用独立盲审视角 1：优先沿 HTTP/RPC/CLI 入口到危险 Sink 逐跳追踪未经净化的污点与跨文件参数透传。",
    "本轮采用独立盲审视角 2：重点审查鉴权中间件、权限注解、多租户归属校验缺失、状态机绕过及默认/硬编码凭据。",
    "本轮采用独立盲审视角 3：重点审查二阶注入（先入库后消费）、模板/反序列化/反射、路径穿越、SSRF 与净化器绕过。",
    "本轮采用独立盲审视角 4：重点审查异常处理/回退分支、条件竞争、配置开关误用及易被忽略的边界逻辑缺陷。",
    "本轮采用独立盲审视角 5：以攻击者黑盒串联思维反查多接口组合漏洞、隐式信任边界与跨模块数据流缺口。",
)

_ENSEMBLE_PERSPECTIVE_HINTS_EN: tuple[str, ...] = (
    "Independent blind-pass lens 1: prioritize end-to-end taint tracing from HTTP/RPC/CLI entrypoints to dangerous sinks across files.",
    "Independent blind-pass lens 2: emphasize auth/authz guards, missing ownership checks, state-machine bypasses, and hardcoded/default credentials.",
    "Independent blind-pass lens 3: emphasize second-order injection, template/deserialization/reflection, path traversal, SSRF, and sanitizer bypasses.",
    "Independent blind-pass lens 4: emphasize error/fallback branches, race conditions, unsafe config toggles, and overlooked edge-case logic flaws.",
    "Independent blind-pass lens 5: adopt an attacker chaining mindset to examine multi-endpoint combinations, implicit trust boundaries, and cross-module gaps.",
)

_SLICE_ORDER_STRATEGIES: tuple[str, ...] = (
    "risk_order",
    "reverse_within_priority",
    "seeded_shuffle_3",
    "seeded_shuffle_4",
    "seeded_shuffle_5",
)

_FALLBACK_ROLE_MODEL_KEYS: tuple[str, ...] = (
    "hunter",
    "hunter_deep",
    "critic",
    "critic_secondary",
)


class EnsembleModelSpec(BaseModel):
    """Optional model endpoint override for one Ensemble pass slot."""

    model_config = ConfigDict(extra="ignore")

    provider: str | None = None
    model: str | None = None
    baseUrl: str | None = None
    apiKey: str | None = None
    reasoningEffort: str | None = None
    label: str | None = Field(default=None, max_length=64)


class EnsembleConfig(BaseModel):
    """Configuration for ``audit_profile='ensemble'`` multi-pass isolated-memory audits."""

    model_config = ConfigDict(extra="ignore")

    pass_count: int = Field(DEFAULT_ENSEMBLE_PASSES, ge=MIN_ENSEMBLE_PASSES, le=MAX_ENSEMBLE_PASSES)
    execution_mode: Literal["sequential", "parallel"] = "sequential"
    models: list[dict[str, Any]] = Field(default_factory=list, max_length=MAX_ENSEMBLE_PASSES)


def default_ensemble_config() -> dict[str, Any]:
    return {
        "pass_count": DEFAULT_ENSEMBLE_PASSES,
        "execution_mode": "sequential",
        "models": [],
    }


def _validate_model_entry(raw_spec: Any, *, idx: int) -> dict[str, Any]:
    if not isinstance(raw_spec, dict):
        raise ValueError(f"Ensemble 第 {idx} 个模型槽位必须是对象")
    entry: dict[str, Any] = {}
    if "provider" in raw_spec:
        provider = str(raw_spec.get("provider") or "").strip()
        if provider:
            entry["provider"] = LLMService._parse_provider(provider).value
    if "model" in raw_spec:
        model = str(raw_spec.get("model") or "").strip()
        if model:
            entry["model"] = validate_model_name(model)
    if "baseUrl" in raw_spec or "base_url" in raw_spec:
        raw_base = raw_spec.get("baseUrl") if "baseUrl" in raw_spec else raw_spec.get("base_url")
        base_url = str(raw_base or "").strip()
        if base_url:
            trusted = trusted_model_endpoint(base_url)
            if not trusted:
                raise ValueError(f"Ensemble 第 {idx} 个模型槽位 baseUrl 不受信任或非法")
            entry["baseUrl"] = trusted
    if "apiKey" in raw_spec or "api_key" in raw_spec:
        raw_key = raw_spec.get("apiKey") if "apiKey" in raw_spec else raw_spec.get("api_key")
        key_val = str(raw_key).strip() if raw_key is not None else ""
        if key_val:
            entry["apiKey"] = key_val
    if "reasoningEffort" in raw_spec or "reasoning_effort" in raw_spec:
        raw_eff = (
            raw_spec.get("reasoningEffort")
            if "reasoningEffort" in raw_spec
            else raw_spec.get("reasoning_effort")
        )
        effort = str(raw_eff or "").strip()
        if effort not in _VALID_REASONING_EFFORTS:
            raise ValueError(f"Ensemble 无效的推理强度: {effort}")
        if effort:
            entry["reasoningEffort"] = effort
    if "label" in raw_spec:
        label = str(raw_spec.get("label") or "").strip()[:64]
        if label:
            entry["label"] = label
    if raw_spec.get("hasApiKey") is True and "apiKey" not in entry:
        entry["hasApiKey"] = True
    return entry


def validate_ensemble_config(
    raw: dict[str, Any] | EnsembleConfig | None,
) -> dict[str, Any] | None:
    """Validate and canonicalize ``ensemble_config`` (3–5 passes, SSRF-safe endpoints)."""
    if raw is None:
        return None
    if isinstance(raw, EnsembleConfig):
        raw_dict = raw.model_dump(exclude_none=True)
    elif isinstance(raw, dict):
        raw_dict = dict(raw)
    else:
        raise ValueError("ensemble_config 必须是对象")

    model = EnsembleConfig.model_validate(raw_dict)
    cleaned_models = [
        _validate_model_entry(entry, idx=idx)
        for idx, entry in enumerate(model.models, start=1)
    ]
    return {
        "pass_count": model.pass_count,
        "execution_mode": model.execution_mode,
        "models": cleaned_models,
    }


def encrypt_ensemble_config(cfg: dict[str, Any] | None) -> dict[str, Any] | None:
    """Fernet-encrypt per-pass ``apiKey`` entries before DB persistence."""
    if not isinstance(cfg, dict):
        return None
    out = dict(cfg)
    raw_models = cfg.get("models")
    if isinstance(raw_models, list):
        encrypted_models: list[dict[str, Any]] = []
        for item in raw_models:
            if not isinstance(item, dict):
                continue
            copied = dict(item)
            for key_field in ("apiKey", "api_key"):
                raw_key = copied.get(key_field)
                if isinstance(raw_key, str) and raw_key.strip():
                    copied[key_field] = encrypt_sensitive_data(raw_key.strip())
            encrypted_models.append(copied)
        out["models"] = encrypted_models
    return out


def decrypt_ensemble_config(cfg: dict[str, Any] | None) -> dict[str, Any] | None:
    """Decrypt Fernet-encrypted per-pass ``apiKey`` entries for runtime LLM construction."""
    if not isinstance(cfg, dict):
        return None
    out = dict(cfg)
    raw_models = cfg.get("models")
    if isinstance(raw_models, list):
        decrypted_models: list[dict[str, Any]] = []
        for item in raw_models:
            if not isinstance(item, dict):
                continue
            copied = dict(item)
            for key_field in ("apiKey", "api_key"):
                raw_key = copied.get(key_field)
                if isinstance(raw_key, str) and raw_key.strip():
                    copied[key_field] = decrypt_sensitive_data(raw_key.strip())
            decrypted_models.append(copied)
        out["models"] = decrypted_models
    return out


def sanitize_ensemble_config(cfg: dict[str, Any] | None) -> dict[str, Any] | None:
    """Return a copy of ``ensemble_config`` with all API keys stripped."""
    if not isinstance(cfg, dict):
        return None
    raw_count = cfg.get("pass_count", DEFAULT_ENSEMBLE_PASSES)
    try:
        pass_count = max(MIN_ENSEMBLE_PASSES, min(MAX_ENSEMBLE_PASSES, int(raw_count)))
    except (TypeError, ValueError):
        pass_count = DEFAULT_ENSEMBLE_PASSES
    mode = str(cfg.get("execution_mode") or "sequential").strip().lower()
    if mode not in {"sequential", "parallel"}:
        mode = "sequential"

    clean_models: list[dict[str, Any]] = []
    raw_models = cfg.get("models")
    if isinstance(raw_models, list):
        for item in raw_models:
            if not isinstance(item, dict):
                continue
            has_key = bool(
                item.get("hasApiKey")
                or (isinstance(item.get("apiKey"), str) and item["apiKey"].strip())
                or (isinstance(item.get("api_key"), str) and item["api_key"].strip())
            )
            entry = {
                str(k): v
                for k, v in item.items()
                if k not in {"apiKey", "api_key"} and v is not None
            }
            if has_key:
                entry["hasApiKey"] = True
            clean_models.append(entry)
    return {
        "pass_count": pass_count,
        "execution_mode": mode,
        "models": clean_models,
    }


@dataclass(slots=True)
class ResolvedEnsemblePass:
    pass_index: int
    label: str
    provider: str
    model: str
    model_spec: dict[str, str]
    temperature: float
    slice_order_strategy: str
    perspective_hint: str


@dataclass(slots=True)
class EnsemblePassOutcome:
    pass_index: int
    model_label: str
    provider: str
    model: str
    temperature: float
    status: str
    slices_completed: int
    duration_ms: int
    tokens_used: int
    findings: list[CandidateFinding] = field(default_factory=list)
    raw_findings_count: int = 0


def _spec_to_str_dict(raw: dict[str, Any]) -> dict[str, str]:
    out: dict[str, str] = {}
    for canonical, aliases in (
        ("provider", ("provider",)),
        ("model", ("model",)),
        ("baseUrl", ("baseUrl", "base_url")),
        ("apiKey", ("apiKey", "api_key")),
        ("reasoningEffort", ("reasoningEffort", "reasoning_effort")),
    ):
        for alias in aliases:
            val = raw.get(alias)
            if isinstance(val, str) and val.strip():
                out[canonical] = val.strip()
                break
    return out


def _collect_distinct_role_model_specs(
    role_models: dict[str, dict[str, str]] | None,
    *,
    default_provider: str,
    default_model: str,
) -> list[dict[str, str]]:
    if not isinstance(role_models, dict):
        return []
    seen: set[tuple[str, str, str]] = set()
    specs: list[dict[str, str]] = []
    # Seed default first if a role overrides it with something different.
    default_tuple = (default_provider.lower(), default_model.lower(), "")
    seen.add(default_tuple)
    specs.append({})
    for key in _FALLBACK_ROLE_MODEL_KEYS:
        raw = role_models.get(key)
        if not isinstance(raw, dict):
            continue
        spec = _spec_to_str_dict(raw)
        if not (spec.get("model") or spec.get("provider") or spec.get("baseUrl")):
            continue
        ident = (
            (spec.get("provider") or default_provider).lower(),
            (spec.get("model") or default_model).lower(),
            (spec.get("baseUrl") or "").lower(),
        )
        if ident in seen:
            continue
        seen.add(ident)
        specs.append(spec)
    return specs if len(specs) > 1 else []


def resolve_ensemble_pass_plan(
    ensemble_config: dict[str, Any] | None,
    *,
    default_provider: str,
    default_model: str,
    base_temperature: float = 0.0,
    role_models: dict[str, dict[str, str]] | None = None,
    output_language: str | None = None,
) -> list[ResolvedEnsemblePass]:
    """Build deterministic pass descriptors with model cycling & anti-anchoring diversity."""
    cfg = ensemble_config if isinstance(ensemble_config, dict) else default_ensemble_config()
    try:
        pass_count = int(cfg.get("pass_count", DEFAULT_ENSEMBLE_PASSES))
    except (TypeError, ValueError):
        pass_count = DEFAULT_ENSEMBLE_PASSES
    pass_count = max(MIN_ENSEMBLE_PASSES, min(MAX_ENSEMBLE_PASSES, pass_count))

    raw_models = [m for m in (cfg.get("models") or ()) if isinstance(m, dict)]
    pool: list[tuple[dict[str, str], str]] = []
    if raw_models:
        for item in raw_models:
            spec = _spec_to_str_dict(item)
            custom_label = str(item.get("label") or "").strip()[:64]
            pool.append((spec, custom_label))
    else:
        role_pool = _collect_distinct_role_model_specs(
            role_models,
            default_provider=default_provider,
            default_model=default_model,
        )
        pool = [(spec, "") for spec in role_pool] or [({}, "")]

    use_en = str(output_language or "").strip().lower().startswith("en")
    hints = _ENSEMBLE_PERSPECTIVE_HINTS_EN if use_en else _ENSEMBLE_PERSPECTIVE_HINTS_ZH
    seen_model_counts: dict[tuple[str, str], int] = {}
    base_temp = max(0.0, min(_MAX_ENSEMBLE_TEMPERATURE, float(base_temperature or 0.0)))

    plan: list[ResolvedEnsemblePass] = []
    for idx in range(1, pass_count + 1):
        spec, custom_label = pool[(idx - 1) % len(pool)]
        eff_provider = spec.get("provider") or default_provider or "default"
        eff_model = spec.get("model") or default_model or "default"
        ident = (eff_provider.lower(), eff_model.lower())
        repeat_idx = seen_model_counts.get(ident, 0)
        seen_model_counts[ident] = repeat_idx + 1

        if repeat_idx == 0:
            temperature = base_temp
        else:
            sched = _REPEAT_TEMP_SCHEDULE[min(repeat_idx, len(_REPEAT_TEMP_SCHEDULE) - 1)]
            temperature = min(_MAX_ENSEMBLE_TEMPERATURE, max(base_temp, sched))

        label = custom_label or eff_model
        plan.append(
            ResolvedEnsemblePass(
                pass_index=idx,
                label=label,
                provider=eff_provider,
                model=eff_model,
                model_spec=spec,
                temperature=round(temperature, 2),
                slice_order_strategy=_SLICE_ORDER_STRATEGIES[
                    (idx - 1) % len(_SLICE_ORDER_STRATEGIES)
                ],
                perspective_hint=hints[(idx - 1) % len(hints)],
            )
        )
    return plan


def order_slices_for_pass(slices: Sequence[AuditSlice], pass_index: int) -> list[AuditSlice]:
    """Return fresh pending copies of ``slices`` ordered deterministically for ``pass_index``."""
    copies = [s.model_copy(deep=True, update={"status": "pending"}) for s in slices]
    strategy = _SLICE_ORDER_STRATEGIES[(max(1, pass_index) - 1) % len(_SLICE_ORDER_STRATEGIES)]
    if strategy == "risk_order":
        return sorted(copies, key=lambda s: (_PRIORITY_RANK.get(s.priority, 2), s.slice_id))
    if strategy == "reverse_within_priority":
        return [
            item
            for prio in ("P0", "P1", "P2")
            for item in sorted(
                (s for s in copies if s.priority == prio),
                key=lambda s: s.slice_id,
                reverse=True,
            )
        ]
    rng = random.Random(f"shadowlens-ensemble-pass-{pass_index}")
    grouped: list[AuditSlice] = []
    for prio in ("P0", "P1", "P2"):
        bucket = sorted((s for s in copies if s.priority == prio), key=lambda s: s.slice_id)
        rng.shuffle(bucket)
        grouped.extend(bucket)
    return grouped


def _severity_rank(severity: str | None) -> int:
    return _SEVERITY_RANK.get(str(severity or "").strip().lower(), 0)


def _findings_match_root_cause(a: CandidateFinding, b: CandidateFinding) -> bool:
    """Match findings across passes by exact fingerprint or ±40-line / same-sink heuristic."""
    fp_a = a.fingerprint or _fingerprint(a)
    fp_b = b.fingerprint or _fingerprint(b)
    if fp_a == fp_b:
        return True

    cwe_a = canonical_cwe(a.cwe_id, a.title)
    cwe_b = canonical_cwe(b.cwe_id, b.title)
    kind_a = _normalized_kind(a)
    kind_b = _normalized_kind(b)
    if not cwe_a and not cwe_b and kind_a in {"", "other", "unknown"}:
        return False
    if cwe_a or cwe_b:
        if not (cwe_a and cwe_b and cwe_a == cwe_b):
            return False
    elif kind_a != kind_b:
        return False

    path_a = _normalized_file(a.file_path) if a.file_path else ""
    path_b = _normalized_file(b.file_path) if b.file_path else ""
    if path_a and path_a == path_b and abs((a.line_start or 0) - (b.line_start or 0)) <= 40:
        return True

    sink_path_a, sink_line_a = _terminal_sink(a)
    sink_path_b, sink_line_b = _terminal_sink(b)
    return bool(
        sink_path_a
        and sink_path_a == sink_path_b
        and abs(sink_line_a - sink_line_b) <= 40
    )


def _dedupe_within_pass(findings: Sequence[CandidateFinding]) -> list[CandidateFinding]:
    """Keep at most one candidate per root cause within a single pass (prevents ballot stuffing)."""
    kept: list[CandidateFinding] = []
    for raw in findings:
        cand = raw.model_copy(deep=True)
        cand.fingerprint = cand.fingerprint or _fingerprint(cand)
        matched_idx: int | None = None
        for idx, existing in enumerate(kept):
            if _findings_match_root_cause(existing, cand):
                matched_idx = idx
                break
        if matched_idx is None:
            kept.append(cand)
        else:
            existing = kept[matched_idx]
            if (
                _evidence_rank(cand),
                _severity_rank(cand.severity),
            ) > (
                _evidence_rank(existing),
                _severity_rank(existing.severity),
            ):
                kept[matched_idx] = cand
    return kept


def _stable_merged_finding_id(rep: CandidateFinding, used_ids: set[str]) -> str:
    base = (rep.finding_id or "").strip()
    if base and base not in used_ids:
        used_ids.add(base)
        return base
    digest = hashlib.sha256(
        f"{rep.fingerprint or _fingerprint(rep)}|{rep.file_path or ''}|{rep.line_start or 0}".encode()
    ).hexdigest()[:10]
    candidate = f"ens-{digest}"
    suffix = 2
    while candidate in used_ids:
        candidate = f"ens-{digest}-{suffix}"
        suffix += 1
    used_ids.add(candidate)
    return candidate


def merge_ensemble_pass_findings(
    pass_outcomes: Sequence[EnsemblePassOutcome],
    *,
    total_passes: int | None = None,
    execution_mode: str = "sequential",
) -> tuple[list[CandidateFinding], dict[str, Any]]:
    """Deterministically merge findings from isolated passes, keeping the FULL union."""
    eff_total = max(1, int(total_passes if total_passes is not None else len(pass_outcomes) or 1))
    clusters: list[list[tuple[EnsemblePassOutcome, CandidateFinding]]] = []
    raw_total = 0

    for outcome in sorted(pass_outcomes, key=lambda o: o.pass_index):
        raw_total += outcome.raw_findings_count or len(outcome.findings)
        deduped = _dedupe_within_pass(outcome.findings)
        for cand in deduped:
            matched_cluster: list[tuple[EnsemblePassOutcome, CandidateFinding]] | None = None
            for cluster in clusters:
                if any(_findings_match_root_cause(member, cand) for _o, member in cluster):
                    matched_cluster = cluster
                    break
            if matched_cluster is None:
                clusters.append([(outcome, cand)])
            else:
                matched_cluster.append((outcome, cand))

    merged: list[CandidateFinding] = []
    used_ids: set[str] = set()
    unanimous_count = 0
    majority_count = 0
    single_pass_count = 0

    for cluster in clusters:
        best_outcome, best_cand = max(
            cluster,
            key=lambda pair: (
                _evidence_rank(pair[1]),
                _severity_rank(pair[1].severity),
                -pair[0].pass_index,
            ),
        )
        rep = best_cand.model_copy(deep=True)
        rep.fingerprint = rep.fingerprint or _fingerprint(rep)
        rep.finding_id = _stable_merged_finding_id(rep, used_ids)

        pass_indices = sorted({o.pass_index for o, _ in cluster})
        votes = len(pass_indices)
        models: list[str] = []
        alt_summaries: list[str] = []
        seen_summary_keys: set[str] = {str(rep.summary or "").strip().casefold()}

        for outcome, member in sorted(cluster, key=lambda pair: pair[0].pass_index):
            if outcome.model_label and outcome.model_label not in models:
                models.append(outcome.model_label)
            summary_text = str(member.summary or "").strip()
            if (
                summary_text
                and summary_text.casefold() not in seen_summary_keys
                and len(alt_summaries) < 4
            ):
                seen_summary_keys.add(summary_text.casefold())
                alt_summaries.append(summary_text[:500])

        if votes >= eff_total:
            level = "unanimous"
            unanimous_count += 1
        elif votes >= 2:
            level = "majority"
            majority_count += 1
        else:
            level = "single_pass"
            single_pass_count += 1

        rep.ensemble_meta = {
            "votes": votes,
            "total_passes": eff_total,
            "consensus_ratio": round(votes / eff_total, 3),
            "consensus_level": level,
            "passes": pass_indices,
            "models": models,
            "alternate_summaries": alt_summaries,
            "representative_pass": best_outcome.pass_index,
        }
        merged.append(rep)

    merged.sort(
        key=lambda f: (
            -int((f.ensemble_meta or {}).get("votes") or 0),
            -_severity_rank(f.severity),
            f.finding_id,
        )
    )

    completed_passes = sum(1 for o in pass_outcomes if o.status == "completed")
    summary = {
        "pass_count": eff_total,
        "completed_passes": completed_passes,
        "execution_mode": execution_mode,
        "passes": [
            {
                "pass_index": o.pass_index,
                "label": o.model_label,
                "provider": o.provider,
                "model": o.model,
                "temperature": o.temperature,
                "status": o.status,
                "slices_completed": o.slices_completed,
                "raw_findings": o.raw_findings_count or len(o.findings),
                "duration_ms": o.duration_ms,
                "tokens_used": o.tokens_used,
            }
            for o in sorted(pass_outcomes, key=lambda item: item.pass_index)
        ],
        "raw_candidates_total": raw_total,
        "merged_candidates_total": len(merged),
        "unanimous_count": unanimous_count,
        "majority_count": majority_count,
        "single_pass_count": single_pass_count,
    }
    return merged, summary
