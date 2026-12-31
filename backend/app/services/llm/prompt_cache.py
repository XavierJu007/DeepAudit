"""
Prompt Caching 模块

为支持缓存的 LLM（如 Anthropic Claude）提供 Prompt 缓存功能。
通过在系统提示词和早期对话中添加缓存标记，减少重复处理，
显著降低 Token 消耗和响应延迟。

支持的 LLM:
- Anthropic Claude (claude-3-5-sonnet, claude-3-opus, claude-3-haiku)
- OpenAI (部分模型支持)

缓存策略:
- 短对话（<10轮）: 仅缓存系统提示词
- 中等对话（10-30轮）: 缓存系统提示词 + 前5轮对话
- 长对话（>30轮）: 多个缓存点，动态调整
"""

import json
import logging
import re
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from .tokenizer import TokenEstimator

logger = logging.getLogger(__name__)

_VOLATILE_PREFIX_KEYS: frozenset[str] = frozenset(
    {"generated_at", "checked_at", "created_at", "updated_at", "timestamp"}
)

_VOLATILE_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "uuid",
        re.compile(
            r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
        ),
    ),
    (
        "iso_timestamp",
        re.compile(
            r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
        ),
    ),
    (
        "unix_timestamp",
        re.compile(r"(?<![A-Za-z0-9_-])(?:1[5-9]\d{8}|2[0-1]\d{8})(?:\d{3})?(?![A-Za-z0-9_-])"),
    ),
    (
        "slice_id",
        re.compile(
            r"(?<![A-Za-z0-9_])slice-(?:[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*|[0-9a-fA-F]{6,})\b"
        ),
    ),
    (
        "run_id",
        re.compile(
            r"(?<![A-Za-z0-9_])run[-_](?:[A-Za-z0-9_-]*\d[A-Za-z0-9_-]*|[0-9a-fA-F]{6,})\b"
        ),
    ),
)
_RUN_ID_KV_RE: re.Pattern[str] = re.compile(
    r"""(["']?run[_-]?id["']?\s*[:=]\s*["']?)([^"',\s}]+)(["']?)""",
    re.IGNORECASE,
)


def _scan_volatile_prefix(prefix: str) -> tuple[list[str], list[str]]:
    if not prefix:
        return [], []
    tokens: list[str] = []
    seen_tokens: set[str] = set()
    categories: list[str] = []
    seen_categories: set[str] = set()

    for category, pattern in _VOLATILE_TOKEN_PATTERNS:
        for match in pattern.finditer(prefix):
            tok = match.group(0)
            if tok not in seen_tokens:
                seen_tokens.add(tok)
                tokens.append(tok)
            if category not in seen_categories:
                seen_categories.add(category)
                categories.append(category)

    for match in _RUN_ID_KV_RE.finditer(prefix):
        tok = match.group(2)
        if tok not in seen_tokens:
            seen_tokens.add(tok)
            tokens.append(tok)
        if "run_id" not in seen_categories:
            seen_categories.add("run_id")
            categories.append("run_id")

    return tokens, categories


def find_volatile_prefix_tokens(prefix: str) -> list[str]:
    """Return deduplicated volatile tokens (UUIDs, timestamps, slice/run IDs) in a shared prefix."""
    tokens, _ = _scan_volatile_prefix(prefix)
    return tokens


def strip_volatile_prefix_tokens(prefix: str) -> str:
    """Remove volatile tokens from a shared prompt prefix so it stays cache-stable."""
    if not prefix:
        return prefix
    cleaned = prefix
    for _, pattern in _VOLATILE_TOKEN_PATTERNS:
        cleaned = pattern.sub("", cleaned)
    cleaned = _RUN_ID_KV_RE.sub(r"\1\3", cleaned)
    return cleaned


def assert_prefix_stable(prefix: str) -> None:
    """Raise ``ValueError`` with sanitized category details if volatile tokens remain in ``prefix``."""
    tokens, categories = _scan_volatile_prefix(prefix)
    if tokens:
        raise ValueError(
            f"Unstable prompt cache prefix contains {len(tokens)} volatile token(s): "
            f"categories={', '.join(categories)}"
        )


def _canonicalize_prefix_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {
            str(k): _canonicalize_prefix_value(v)
            for k, v in sorted(value.items(), key=lambda item: str(item[0]))
            if str(k) not in _VOLATILE_PREFIX_KEYS
        }
    if isinstance(value, (list, tuple)):
        return [_canonicalize_prefix_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        canonical_items = [_canonicalize_prefix_value(item) for item in value]
        return sorted(
            canonical_items,
            key=lambda item: json.dumps(item, sort_keys=True, separators=(",", ":"), ensure_ascii=False),
        )
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def build_stable_shared_prefix(
    repo_overview: dict[str, Any] | None = None,
    recon_summary: dict[str, Any] | None = None,
    defenses: list[Any] | None = None,
    vuln_cards: list[Any] | None = None,
) -> str:
    """Render a deterministic shared prompt prefix stripped of volatile timestamps."""
    sections: list[str] = []
    if repo_overview:
        sections.append(
            "## Repository Overview\n" + _canonical_json(_canonicalize_prefix_value(repo_overview))
        )
    if recon_summary:
        sections.append(
            "## Recon Summary\n" + _canonical_json(_canonicalize_prefix_value(recon_summary))
        )
    if defenses:
        canonical_defenses = sorted(
            (_canonicalize_prefix_value(item) for item in defenses),
            key=_canonical_json,
        )
        sections.append("## Defenses\n" + _canonical_json(canonical_defenses))
    if vuln_cards:
        canonical_cards = sorted(
            (_canonicalize_prefix_value(item) for item in vuln_cards),
            key=_canonical_json,
        )
        sections.append("## Vulnerability Cards\n" + _canonical_json(canonical_cards))
    return "\n\n".join(sections)


class CacheStrategy(str, Enum):
    """缓存策略"""
    NONE = "none"                    # 不缓存
    SYSTEM_ONLY = "system_only"      # 仅缓存系统提示词
    SYSTEM_AND_EARLY = "system_early"  # 缓存系统提示词和早期对话
    MULTI_POINT = "multi_point"      # 多缓存点


@dataclass
class CacheConfig:
    """缓存配置"""
    enabled: bool = True
    strategy: CacheStrategy = CacheStrategy.SYSTEM_AND_EARLY
    
    # 缓存阈值
    min_system_prompt_tokens: int = 1000  # 系统提示词最小 token 数才启用缓存
    early_messages_count: int = 5         # 早期对话缓存的消息数
    
    # 多缓存点配置
    multi_point_interval: int = 10        # 多缓存点间隔（消息数）
    max_cache_points: int = 4             # 最大缓存点数量


@dataclass
class CacheStats:
    """缓存统计"""
    cache_hits: int = 0
    cache_misses: int = 0
    cached_tokens: int = 0
    total_tokens: int = 0
    
    @property
    def hit_rate(self) -> float:
        total = self.cache_hits + self.cache_misses
        return self.cache_hits / total if total > 0 else 0.0
    
    @property
    def token_savings(self) -> float:
        return self.cached_tokens / self.total_tokens if self.total_tokens > 0 else 0.0


class PromptCacheManager:
    """
    Prompt 缓存管理器
    
    负责:
    1. 检测 LLM 是否支持缓存
    2. 根据对话长度选择缓存策略
    3. 为消息添加缓存标记
    4. 统计缓存效果
    """
    
    # 支持缓存的模型
    CACHEABLE_MODELS = {
        # Anthropic Claude
        "claude-3-5-sonnet": True,
        "claude-3-5-sonnet-20241022": True,
        "claude-3-opus": True,
        "claude-3-opus-20240229": True,
        "claude-3-haiku": True,
        "claude-3-haiku-20240307": True,
        "claude-3-sonnet": True,
        "claude-3-sonnet-20240229": True,
        # OpenAI (部分支持)
        "gpt-4-turbo": False,  # 暂不支持
        "gpt-4o": False,
        "gpt-4o-mini": False,
    }
    
    # Anthropic 缓存标记
    ANTHROPIC_CACHE_CONTROL = {"type": "ephemeral"}
    
    def __init__(self, config: Optional[CacheConfig] = None):
        self.config = config or CacheConfig()
        self.stats = CacheStats()
        self._cache_enabled_for_session = True
    
    def supports_caching(self, model: str, provider: str) -> bool:
        """
        检查模型是否支持缓存

        Args:
            model: 模型名称
            provider: 提供商名称

        Returns:
            是否支持缓存
        """
        if not self.config.enabled:
            return False

        provider_l = (provider or "").lower()
        model_l = (model or "").lower()
        short_model = model_l.rsplit("/", 1)[-1]

        # Anthropic Claude 支持显式 cache_control 断点缓存
        if provider_l in ["anthropic", "claude"]:
            for known, enabled in self.CACHEABLE_MODELS.items():
                if known in model_l:
                    return enabled
            return short_model.startswith("claude-")

        # Preserve explicit False for legacy gpt-4-turbo/gpt-4o/gpt-4o-mini in message-mutation
        # APIs (covered by existing tests); automatic prefix caching is surfaced via
        # provider_cache_metadata().
        for known, enabled in self.CACHEABLE_MODELS.items():
            if known == short_model and not enabled:
                return False

        if provider_l in ["openai", "azure"] and short_model.startswith("gpt-5"):
            return True
        if provider_l == "deepseek" and short_model.startswith("deepseek"):
            return True
        if provider_l in ["google", "gemini", "vertex"] and short_model.startswith("gemini"):
            return True

        return False

    def provider_cache_metadata(
        self,
        model: str,
        provider: str = "",
        *,
        prefix_key: str = "",
    ) -> dict[str, Any]:
        """Return provider-specific prompt-cache eligibility and request metadata."""
        cache_key = prefix_key or None
        if not self.config.enabled:
            return {
                "supports_caching": False,
                "mode": "disabled",
                "provider": (provider or "").lower() or "unknown",
                "cache_key": cache_key,
            }

        provider_l = (provider or "").lower()
        model_l = (model or "").lower()
        short_model = model_l.rsplit("/", 1)[-1]

        if provider_l in ["anthropic", "claude"] or (
            not provider_l and short_model.startswith("claude-")
        ):
            supported = self.supports_caching(model, "anthropic")
            if supported:
                return {
                    "supports_caching": True,
                    "mode": "explicit_ephemeral",
                    "provider": "anthropic",
                    "cache_control": dict(self.ANTHROPIC_CACHE_CONTROL),
                    "cache_key": cache_key,
                }
            return {
                "supports_caching": False,
                "mode": "none",
                "provider": "anthropic",
                "cache_key": cache_key,
            }

        if provider_l in ["openai", "azure"] or (
            not provider_l and short_model.startswith(("gpt-4o", "gpt-5", "o1", "o3", "o4"))
        ):
            if short_model.startswith(("gpt-4o", "gpt-5", "o1", "o3", "o4")):
                return {
                    "supports_caching": True,
                    "mode": "automatic_prefix",
                    "provider": provider_l or "openai",
                    "cache_key": cache_key,
                }

        if provider_l == "deepseek" or short_model.startswith("deepseek"):
            return {
                "supports_caching": True,
                "mode": "automatic_prefix",
                "provider": "deepseek",
                "cache_key": cache_key,
            }

        if provider_l in ["google", "gemini", "vertex"] or short_model.startswith("gemini"):
            return {
                "supports_caching": True,
                "mode": "automatic_prefix",
                "provider": provider_l or "google",
                "cache_key": cache_key,
            }

        return {
            "supports_caching": False,
            "mode": "none",
            "provider": provider_l or "unknown",
            "cache_key": cache_key,
        }

    def mark_static_prefix(self, messages: List[Dict[str, Any]], model: str) -> List[Dict[str, Any]]:
        """Mark the shared system/task prefix with one Anthropic cache breakpoint."""
        if not self.supports_caching(model, "claude") or not messages or messages[0]["role"] != "system":
            return messages
        end = 1 if len(messages) > 1 and messages[1]["role"] == "user" and messages[1]["content"] else 0
        tokens = sum(estimate_tokens(m["content"] or "", model) for m in messages[:end + 1])
        if tokens < self.config.min_system_prompt_tokens:
            return messages
        marked = messages.copy()
        marked[end] = self._add_cache_to_message(messages[end].copy())
        return marked
    
    def determine_strategy(
        self,
        messages: List[Dict[str, Any]],
        system_prompt_tokens: int = 0,
    ) -> CacheStrategy:
        """
        根据对话状态确定缓存策略
        
        Args:
            messages: 消息列表
            system_prompt_tokens: 系统提示词的 token 数
            
        Returns:
            缓存策略
        """
        if not self.config.enabled:
            return CacheStrategy.NONE
        
        # 系统提示词太短，不值得缓存
        if system_prompt_tokens < self.config.min_system_prompt_tokens:
            return CacheStrategy.NONE
        
        message_count = len(messages)
        
        # 短对话：仅缓存系统提示词
        if message_count < 10:
            return CacheStrategy.SYSTEM_ONLY
        
        # 中等对话：缓存系统提示词和早期对话
        if message_count < 30:
            return CacheStrategy.SYSTEM_AND_EARLY
        
        # 长对话：多缓存点
        return CacheStrategy.MULTI_POINT
    
    def add_cache_markers_anthropic(
        self,
        messages: List[Dict[str, Any]],
        strategy: CacheStrategy,
    ) -> List[Dict[str, Any]]:
        """
        为 Anthropic Claude 消息添加缓存标记
        
        Anthropic 的缓存格式:
        - 在 content 中使用 cache_control 字段
        - 支持 text 类型的 content block
        
        Args:
            messages: 原始消息列表
            strategy: 缓存策略
            
        Returns:
            添加了缓存标记的消息列表
        """
        if strategy == CacheStrategy.NONE:
            return messages
        
        cached_messages = []
        
        for i, msg in enumerate(messages):
            new_msg = msg.copy()
            
            # 系统提示词缓存
            if msg.get("role") == "system":
                new_msg = self._add_cache_to_message(new_msg)
                cached_messages.append(new_msg)
                continue
            
            # 早期对话缓存
            if strategy in [CacheStrategy.SYSTEM_AND_EARLY, CacheStrategy.MULTI_POINT]:
                if i <= self.config.early_messages_count:
                    new_msg = self._add_cache_to_message(new_msg)
            
            # 多缓存点
            if strategy == CacheStrategy.MULTI_POINT:
                if i > 0 and i % self.config.multi_point_interval == 0:
                    cache_point_count = i // self.config.multi_point_interval
                    if cache_point_count <= self.config.max_cache_points:
                        new_msg = self._add_cache_to_message(new_msg)
            
            cached_messages.append(new_msg)
        
        return cached_messages
    
    def _add_cache_to_message(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        """
        为单条消息添加缓存标记
        
        Args:
            msg: 原始消息
            
        Returns:
            添加了缓存标记的消息
        """
        content = msg.get("content", "")
        
        # 如果 content 是字符串，转换为 content block 格式
        if isinstance(content, str):
            msg["content"] = [
                {
                    "type": "text",
                    "text": content,
                    "cache_control": self.ANTHROPIC_CACHE_CONTROL,
                }
            ]
        elif isinstance(content, list):
            # 已经是 content block 格式，为最后一个 block 添加缓存
            if content:
                last_block = content[-1]
                if isinstance(last_block, dict):
                    last_block["cache_control"] = self.ANTHROPIC_CACHE_CONTROL
        
        return msg
    
    def process_messages(
        self,
        messages: List[Dict[str, Any]],
        model: str,
        provider: str,
        system_prompt_tokens: int = 0,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """
        处理消息，添加缓存标记
        
        Args:
            messages: 原始消息列表
            model: 模型名称
            provider: 提供商名称
            system_prompt_tokens: 系统提示词 token 数
            
        Returns:
            (处理后的消息列表, 是否启用了缓存)
        """
        if not self.supports_caching(model, provider):
            return messages, False
        
        strategy = self.determine_strategy(messages, system_prompt_tokens)
        
        if strategy == CacheStrategy.NONE:
            return messages, False
        
        # 根据提供商选择缓存方法
        if provider.lower() in ["anthropic", "claude"]:
            cached_messages = self.add_cache_markers_anthropic(messages, strategy)
            logger.debug(f"Applied {strategy.value} caching strategy for Anthropic")
            return cached_messages, True
        
        return messages, False
    
    def update_stats(
        self,
        cache_creation_input_tokens: int = 0,
        cache_read_input_tokens: int = 0,
        total_input_tokens: int = 0,
    ):
        """
        更新缓存统计
        
        Args:
            cache_creation_input_tokens: 缓存创建的 token 数
            cache_read_input_tokens: 缓存读取的 token 数
            total_input_tokens: 总输入 token 数
        """
        if cache_read_input_tokens > 0:
            self.stats.cache_hits += 1
            self.stats.cached_tokens += cache_read_input_tokens
        else:
            self.stats.cache_misses += 1
        
        self.stats.total_tokens += total_input_tokens
    
    def get_stats_summary(self) -> Dict[str, Any]:
        """获取缓存统计摘要"""
        return {
            "cache_hits": self.stats.cache_hits,
            "cache_misses": self.stats.cache_misses,
            "hit_rate": f"{self.stats.hit_rate:.2%}",
            "cached_tokens": self.stats.cached_tokens,
            "total_tokens": self.stats.total_tokens,
            "token_savings": f"{self.stats.token_savings:.2%}",
        }


# 全局缓存管理器实例
prompt_cache_manager = PromptCacheManager()


def estimate_tokens(text: str, model: str = "gpt-4") -> int:
    """
    估算文本的 token 数量

    使用TokenEstimator进行精确计数（tiktoken）或改进的启发式估算。

    Args:
        text: 文本内容
        model: 模型名称

    Returns:
        Token数量
    """
    return TokenEstimator.count_tokens(text, model)
