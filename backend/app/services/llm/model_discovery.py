"""Safe remote model catalog discovery across all supported LLM providers."""

from __future__ import annotations

import json
import re
import zlib
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlsplit

import httpx

from .base_adapter import model_http_client
from .factory import LLMFactory
from .types import (
    DEFAULT_BASE_URLS,
    LLMConfig,
    LLMProvider,
    sanitized_llm_detail,
    trusted_model_endpoint,
    validate_model_name,
)

FETCH_MODELS_TIMEOUT_SECONDS = 15.0
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_ERROR_RESPONSE_BYTES = 4096
MAX_MODELS_RETURNED = 500
_VERSION_SUFFIX_RE = re.compile(r"/(?:v1beta|v1|v2|v3|v4)$", re.I)


@dataclass
class ModelDiscoveryResult:
    success: bool
    models: list[str]
    source: Literal["remote", "catalog"]
    message: str
    endpoint: str | None = None
    model_metadata: dict[str, dict[str, Any]] = field(default_factory=dict)


def _positive_int(value: Any) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def _string_list(value: Any) -> list[str] | None:
    if not isinstance(value, list):
        return None
    items: list[str] = []
    seen: set[str] = set()
    for raw in value:
        if not isinstance(raw, str):
            continue
        cleaned = raw.strip()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            items.append(cleaned)
            if len(items) >= 16:
                break
    return items or None


def _extract_model_metadata(item: dict[str, Any]) -> dict[str, Any]:
    meta: dict[str, Any] = {}
    raw_top_provider = item.get("top_provider")
    top_provider = raw_top_provider if isinstance(raw_top_provider, dict) else {}
    context_window = next(
        (
            val
            for val in (
                _positive_int(item.get("context_window")),
                _positive_int(item.get("context_length")),
                _positive_int(item.get("max_input_tokens")),
                _positive_int(item.get("inputTokenLimit")),
                _positive_int(top_provider.get("context_length")),
            )
            if val is not None
        ),
        None,
    )
    if context_window is not None:
        meta["context_window"] = context_window

    max_output_tokens = next(
        (
            val
            for val in (
                _positive_int(item.get("max_output_tokens")),
                _positive_int(item.get("max_completion_tokens")),
                _positive_int(item.get("outputTokenLimit")),
                _positive_int(top_provider.get("max_completion_tokens")),
            )
            if val is not None
        ),
        None,
    )
    if max_output_tokens is not None:
        meta["max_output_tokens"] = max_output_tokens

    raw_reasoning = item.get("reasoning")
    reasoning_dict = raw_reasoning if isinstance(raw_reasoning, dict) else {}
    reasoning_levels = next(
        (
            vals
            for vals in (
                _string_list(item.get("reasoning_levels")),
                _string_list(item.get("reasoning_efforts")),
                _string_list(item.get("supported_reasoning_levels")),
                _string_list(reasoning_dict.get("levels")),
                _string_list(reasoning_dict.get("efforts")),
            )
            if vals is not None
        ),
        None,
    )
    if reasoning_levels is not None:
        meta["reasoning_levels"] = reasoning_levels

    reasoning_flag: bool | None = None
    if isinstance(raw_reasoning, bool):
        reasoning_flag = raw_reasoning
    elif isinstance(item.get("supports_reasoning"), bool):
        reasoning_flag = item["supports_reasoning"]
    elif isinstance(reasoning_dict.get("supported"), bool):
        reasoning_flag = reasoning_dict["supported"]
    elif isinstance(item.get("supported_parameters"), list) and any(
        p in ("reasoning", "include_reasoning")
        for p in item["supported_parameters"]
        if isinstance(p, str)
    ):
        reasoning_flag = True
    elif reasoning_levels is not None:
        reasoning_flag = True
    if reasoning_flag is not None:
        meta["reasoning"] = reasoning_flag
    return meta


def _merge_headers(auth_headers: dict[str, str], custom_headers: dict[str, str]) -> dict[str, str]:
    headers = {
        "Accept": "application/json",
        "Accept-Encoding": "gzip, deflate",
        **auth_headers,
    }
    if custom_headers:
        headers.update(custom_headers)
    return headers


def _extract_models_and_metadata(
    payload: Any, *, gemini_filter: bool = False
) -> tuple[list[str], dict[str, dict[str, Any]]]:
    """Parse OpenAI, Anthropic, Gemini, Ollama, and list-style model payloads."""
    raw_items: list[Any]
    is_gemini_shape = False
    if isinstance(payload, dict):
        if isinstance(payload.get("data"), list):
            raw_items = payload["data"]
        elif isinstance(payload.get("models"), list):
            raw_items = payload["models"]
            is_gemini_shape = gemini_filter
        else:
            raw_items = []
    elif isinstance(payload, list):
        raw_items = payload
    else:
        raw_items = []

    models: list[str] = []
    model_metadata: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for item in raw_items:
        candidate = ""
        if isinstance(item, str):
            candidate = item.strip()
        elif isinstance(item, dict):
            if is_gemini_shape:
                methods = item.get("supportedGenerationMethods")
                if isinstance(methods, list) and "generateContent" not in methods:
                    continue
            for key in ("id", "name"):
                val = item.get(key)
                if isinstance(val, str) and val.strip():
                    candidate = val.strip()
                    break
        if not candidate:
            continue
        if candidate.startswith("models/"):
            candidate = candidate[len("models/") :]
        try:
            validated = validate_model_name(candidate)
        except ValueError:
            continue
        if validated not in seen:
            seen.add(validated)
            models.append(validated)
            if isinstance(item, dict):
                meta = _extract_model_metadata(item)
                if meta:
                    model_metadata[validated] = meta
            if len(models) >= MAX_MODELS_RETURNED:
                break
    return models, model_metadata


def _extract_models(payload: Any, *, gemini_filter: bool = False) -> list[str]:
    return _extract_models_and_metadata(payload, gemini_filter=gemini_filter)[0]


async def _read_limited_bytes(
    response: httpx.Response, max_bytes: int, *, allow_truncate: bool
) -> tuple[bytes, str | None]:
    """Read and optionally decompress a response stream with a strict output byte cap."""
    if hasattr(response, "_content"):
        raw = response._content
        if len(raw) > max_bytes:
            if allow_truncate:
                return raw[:max_bytes], None
            return b"", "模型列表响应体积超过 2 MB 限制"
        return raw, None

    encoding = (response.headers.get("content-encoding") or "").strip().lower()
    if encoding in ("", "identity"):
        chunks: list[bytes] = []
        total = 0
        async for chunk in response.aiter_raw(chunk_size=min(max_bytes, 65536)):
            if not chunk:
                continue
            if total + len(chunk) > max_bytes:
                if allow_truncate:
                    chunks.append(chunk[: max_bytes - total])
                    return b"".join(chunks), None
                return b"", "模型列表响应体积超过 2 MB 限制"
            chunks.append(chunk)
            total += len(chunk)
            if allow_truncate and total >= max_bytes:
                break
        return b"".join(chunks), None

    if encoding not in ("gzip", "x-gzip", "deflate"):
        if allow_truncate:
            return b"", None
        return b"", "上游返回了不支持的响应压缩格式"

    wbits = (zlib.MAX_WBITS | 16) if encoding in ("gzip", "x-gzip") else zlib.MAX_WBITS
    decompressor = zlib.decompressobj(wbits)
    raw_deflate_tried = encoding != "deflate"
    chunks = []
    total = 0
    raw_total = 0
    raw_cap = max(max_bytes, MAX_RESPONSE_BYTES)
    async for raw_chunk in response.aiter_raw(chunk_size=4096):
        if not raw_chunk:
            continue
        raw_total += len(raw_chunk)
        if raw_total > raw_cap:
            if allow_truncate:
                break
            return b"", "模型列表响应体积超过 2 MB 限制"
        remaining = max_bytes - total
        try:
            decoded = decompressor.decompress(raw_chunk, remaining + 1)
        except zlib.error:
            if not raw_deflate_tried and total == 0:
                raw_deflate_tried = True
                decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                try:
                    decoded = decompressor.decompress(raw_chunk, remaining + 1)
                except zlib.error:
                    return (b"", None) if allow_truncate else (b"", "上游压缩响应解析失败")
            else:
                return (b"", None) if allow_truncate else (b"", "上游压缩响应解析失败")
        if len(decoded) > remaining:
            if allow_truncate:
                chunks.append(decoded[:remaining])
                return b"".join(chunks), None
            return b"", "模型列表响应体积超过 2 MB 限制"
        chunks.append(decoded)
        total += len(decoded)
        if decompressor.unconsumed_tail:
            if allow_truncate:
                return b"".join(chunks), None
            return b"", "模型列表响应体积超过 2 MB 限制"
        if allow_truncate and total >= max_bytes:
            return b"".join(chunks), None

    remaining = max_bytes - total
    if remaining > 0:
        try:
            tail = decompressor.flush(remaining + 1)
        except zlib.error:
            return (b"", None) if allow_truncate else (b"", "上游压缩响应解析失败")
        if len(tail) > remaining:
            if allow_truncate:
                chunks.append(tail[:remaining])
            else:
                return b"", "模型列表响应体积超过 2 MB 限制"
        elif tail:
            chunks.append(tail)
    return b"".join(chunks), None


async def _read_limited_json(response: httpx.Response) -> tuple[Any, str | None]:
    content_length = response.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > MAX_RESPONSE_BYTES:
                return None, "模型列表响应体积超过 2 MB 限制"
        except ValueError:
            pass

    raw_bytes, err = await _read_limited_bytes(
        response, MAX_RESPONSE_BYTES, allow_truncate=False
    )
    if err:
        return None, err
    if not raw_bytes:
        return None, "上游返回空响应"
    try:
        return json.loads(raw_bytes.decode("utf-8", errors="replace")), None
    except ValueError:
        return None, "上游返回内容不是有效 JSON"


def _friendly_http_error(status: int, detail: str, provider: LLMProvider) -> str:
    if status == 401:
        msg = "API Key 无效或已过期，请检查后重试"
    elif status == 403:
        msg = "无权访问该提供商的模型列表，请检查 API Key 权限"
    elif status == 404:
        if provider == LLMProvider.AZURE:
            msg = "该 Azure 端点未提供 /models 接口，请手动填写部署名称（model）"
        else:
            msg = "未找到模型列表接口 (/models)，请检查 Base URL 是否正确或手动填写模型名"
    elif status == 429:
        msg = "API 请求频率超限，请稍后重试"
    else:
        msg = f"拉取模型列表失败 (HTTP {status})"
    if detail and detail not in msg:
        msg += f"（上游返回: {detail}）"
    return msg


def _friendly_exception(exc: Exception, secrets: tuple[str, ...]) -> str:
    detail = sanitized_llm_detail(str(exc), *secrets)
    low = detail.lower()
    if isinstance(exc, httpx.TimeoutException) or "timeout" in low:
        return "拉取模型列表超时，请检查网络或 API 地址"
    if isinstance(exc, ValueError):
        return detail or "模型服务地址未获部署者授权，请检查地址或加入白名单"
    if "redirect" in low:
        return "模型服务端点返回了重定向，已出于安全策略拒绝跟随"
    if isinstance(exc, httpx.ConnectError) or "connect" in low or "gaierror" in low:
        return f"无法连接到 API 服务，请检查网络或 Base URL（{detail}）" if detail else "无法连接到 API 服务"
    return detail or "拉取模型列表失败"


def _build_probes(
    provider: LLMProvider, base_url: str, api_key: str, custom_headers: dict[str, str]
) -> list[tuple[str, dict[str, str], bool]]:
    """Return ordered (url, headers, gemini_filter) probe candidates."""
    official_default = (DEFAULT_BASE_URLS.get(provider) or "").rstrip("/")
    is_custom_base = bool(official_default and base_url != official_default)
    path = urlsplit(base_url).path.rstrip("/")
    has_version_suffix = bool(_VERSION_SUFFIX_RE.search(path))

    if provider == LLMProvider.GEMINI:
        probes = [(f"{base_url}/models", _merge_headers({"x-goog-api-key": api_key}, custom_headers), True)]
        if is_custom_base:
            probes.append(
                (f"{base_url}/models", _merge_headers({"Authorization": f"Bearer {api_key}"}, custom_headers), False)
            )
            if not has_version_suffix:
                probes.append(
                    (f"{base_url}/v1/models", _merge_headers({"Authorization": f"Bearer {api_key}"}, custom_headers), False)
                )
        return probes

    if provider == LLMProvider.CLAUDE:
        anthropic_headers = _merge_headers(
            {"x-api-key": api_key, "anthropic-version": "2023-06-01"}, custom_headers
        )
        probes = [(f"{base_url}/models", anthropic_headers, False)]
        if not has_version_suffix:
            probes.append((f"{base_url}/v1/models", anthropic_headers, False))
        if is_custom_base:
            bearer_headers = _merge_headers({"Authorization": f"Bearer {api_key}"}, custom_headers)
            probes.append((f"{base_url}/models", bearer_headers, False))
            if not has_version_suffix:
                probes.append((f"{base_url}/v1/models", bearer_headers, False))
        return probes

    if provider == LLMProvider.OLLAMA:
        headers = _merge_headers({}, custom_headers)
        ollama_root = re.sub(r"/v1/?$", "", base_url, flags=re.I).rstrip("/")
        return [
            (f"{base_url}/models", headers, False),
            (f"{ollama_root}/api/tags", headers, False),
        ]

    if provider == LLMProvider.AZURE:
        headers = _merge_headers(
            {"api-key": api_key, "Authorization": f"Bearer {api_key}"}, custom_headers
        )
        return [(f"{base_url}/models", headers, False)]

    bearer = _merge_headers({"Authorization": f"Bearer {api_key}"}, custom_headers)
    probes = [(f"{base_url}/models", bearer, False)]
    if not has_version_suffix:
        probes.append((f"{base_url}/v1/models", bearer, False))
    return probes


async def fetch_provider_models(config: LLMConfig) -> ModelDiscoveryResult:
    """Fetch available models from the provider endpoint using ShadowLens SSRF guards."""
    provider = config.provider
    base_url = (config.base_url or DEFAULT_BASE_URLS.get(provider) or "").strip().rstrip("/")
    if provider in {LLMProvider.OPENAI_COMPATIBLE, LLMProvider.AZURE} and not base_url:
        return ModelDiscoveryResult(
            success=False,
            models=[],
            source="remote",
            message="该提供商需要配置 Base URL",
            endpoint=None,
        )

    try:
        base_url = trusted_model_endpoint(base_url) or ""
    except ValueError as exc:
        return ModelDiscoveryResult(
            success=False,
            models=[],
            source="remote",
            message=str(exc),
            endpoint=base_url or None,
        )

    if provider != LLMProvider.OLLAMA and not config.api_key:
        return ModelDiscoveryResult(
            success=False,
            models=[],
            source="remote",
            message="API Key 未配置，请先填写 API Key",
            endpoint=base_url,
        )

    official_baidu = DEFAULT_BASE_URLS[LLMProvider.BAIDU].rstrip("/")
    if provider == LLMProvider.BAIDU and (not config.base_url or base_url == official_baidu):
        return ModelDiscoveryResult(
            success=True,
            models=LLMFactory.get_available_models(LLMProvider.BAIDU),
            source="catalog",
            message="百度文心不支持远端拉取模型列表，已返回内置推荐模型",
            endpoint=base_url,
        )

    secrets = (config.api_key, *config.custom_headers.values())
    probes = _build_probes(provider, base_url, config.api_key, config.custom_headers)
    last_error = "未能拉取模型列表"

    async with model_http_client(base_url, FETCH_MODELS_TIMEOUT_SECONDS) as client:
        for index, (probe_url, headers, gemini_filter) in enumerate(probes):
            has_more = index < len(probes) - 1
            try:
                async with client.stream("GET", probe_url, headers=headers) as response:
                    status = response.status_code
                    if status >= 400:
                        raw_err, _ = await _read_limited_bytes(
                            response, MAX_ERROR_RESPONSE_BYTES, allow_truncate=True
                        )
                        detail = sanitized_llm_detail(
                            raw_err[:1024].decode("utf-8", errors="replace"), *secrets
                        )
                        last_error = _friendly_http_error(status, detail, provider)
                        if has_more and status in (401, 403, 404, 405):
                            continue
                        return ModelDiscoveryResult(
                            success=False,
                            models=[],
                            source="remote",
                            message=last_error,
                            endpoint=probe_url,
                        )
                    payload, parse_err = await _read_limited_json(response)
            except Exception as exc:
                last_error = _friendly_exception(exc, secrets)
                return ModelDiscoveryResult(
                    success=False,
                    models=[],
                    source="remote",
                    message=last_error,
                    endpoint=probe_url,
                )

            if parse_err:
                last_error = parse_err
                if has_more:
                    continue
                return ModelDiscoveryResult(
                    success=False,
                    models=[],
                    source="remote",
                    message=last_error,
                    endpoint=probe_url,
                )

            models, model_metadata = _extract_models_and_metadata(
                payload, gemini_filter=gemini_filter
            )
            if not models and gemini_filter:
                models, model_metadata = _extract_models_and_metadata(payload, gemini_filter=False)
            if models:
                return ModelDiscoveryResult(
                    success=True,
                    models=models,
                    source="remote",
                    message=f"已拉取 {len(models)} 个模型",
                    endpoint=probe_url,
                    model_metadata=model_metadata,
                )
            last_error = "上游接口未返回可用模型列表"
            if has_more:
                continue

    return ModelDiscoveryResult(
        success=False,
        models=[],
        source="remote",
        message=last_error,
        endpoint=probes[-1][0] if probes else base_url,
    )
