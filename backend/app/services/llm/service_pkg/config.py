"""Configuration, provider resolution, timeouts, and output language mixin."""

from __future__ import annotations

import os
from typing import Any

from app.core.config import settings
from app.services.llm.types import (
    DEFAULT_BASE_URLS,
    DEFAULT_MODELS,
    LLMConfig,
    LLMProvider,
    operator_endpoints,
)

from .contracts import _LLMServiceHostMixin
from .helpers import _clean_api_key, _ls_attr


class LLMConfigMixin(_LLMServiceHostMixin):
    """Resolves runtime ``LLMConfig``, API keys, base URLs, timeouts, and output language."""

    def get_agent_timeout_config(self) -> dict[str, int]:
        """
        获取Agent超时配置（秒）

        Returns:
            包含各种超时配置的字典
        """
        cfg_settings = _ls_attr("settings", settings)
        user_llm_config = self._user_config.get("llmConfig", {})
        default_agent_timeout = max(0, int(getattr(cfg_settings, "AGENT_TIMEOUT_SECONDS", 0) or 0))
        default_sub_agent_timeout = max(
            0, int(getattr(cfg_settings, "SUB_AGENT_TIMEOUT_SECONDS", 0) or 0)
        )
        default_tool_timeout = max(1, int(getattr(cfg_settings, "TOOL_TIMEOUT_SECONDS", 60) or 60))

        def _opt_timeout(raw: Any, fallback: int) -> int:
            if raw is None or raw == "":
                return fallback
            return max(0, int(raw))

        raw_tool = user_llm_config.get("toolTimeout")
        tool_timeout = (
            int(raw_tool) if raw_tool is not None and int(raw_tool) > 0 else default_tool_timeout
        )
        return {
            "llm_first_token_timeout": user_llm_config.get("llmFirstTokenTimeout")
            or getattr(cfg_settings, "LLM_FIRST_TOKEN_TIMEOUT", 300),
            "llm_stream_timeout": user_llm_config.get("llmStreamTimeout")
            or getattr(cfg_settings, "LLM_STREAM_TIMEOUT", 180),
            "agent_timeout": _opt_timeout(user_llm_config.get("agentTimeout"), default_agent_timeout),
            "sub_agent_timeout": _opt_timeout(
                user_llm_config.get("subAgentTimeout"), default_sub_agent_timeout
            ),
            "tool_timeout": tool_timeout,
        }

    @property
    def config(self) -> LLMConfig:
        """
        获取LLM配置

        🔥 优先级（从高到低）：
        1. 数据库用户配置（系统配置页面保存的配置）
        2. 环境变量配置（.env 文件中的配置）

        如果用户配置中某个字段为空，则自动回退到环境变量。
        """
        if self._config is None:
            cfg_settings = _ls_attr("settings", settings)
            os_mod = _ls_attr("os", os)
            clean_key = _ls_attr("_clean_api_key", _clean_api_key)
            get_owned_urls = _ls_attr("operator_endpoints", operator_endpoints)
            default_urls = _ls_attr("DEFAULT_BASE_URLS", DEFAULT_BASE_URLS)
            default_models = _ls_attr("DEFAULT_MODELS", DEFAULT_MODELS)
            user_llm_config = self._user_config.get("llmConfig", {})

            env_provider = self._parse_provider(cfg_settings.LLM_PROVIDER)
            provider = self._parse_provider(user_llm_config.get("llmProvider") or env_provider)
            same_provider_as_env = provider == env_provider

            user_base_url = (user_llm_config.get("llmBaseUrl") or "").strip()
            if provider == LLMProvider.OLLAMA and not user_base_url:
                user_base_url = (user_llm_config.get("ollamaBaseUrl") or "").strip()
            base_url = (
                user_base_url
                or (cfg_settings.LLM_BASE_URL if same_provider_as_env else None)
                or self._get_provider_base_url(provider)
            )

            owned_urls = get_owned_urls() | {default_urls[provider]}
            is_custom_unowned_endpoint = (
                user_base_url and user_base_url.rstrip("/") not in owned_urls
            )
            api_key = clean_key(user_llm_config.get("llmApiKey")) or clean_key(
                self._get_provider_api_key_from_user_config(provider, user_llm_config)
            )
            if not api_key and not is_custom_unowned_endpoint:
                api_key = self.env_api_key(provider)
            if not api_key and provider == LLMProvider.OLLAMA:
                api_key = "ollama"

            model = (
                (user_llm_config.get("llmModel") or "").strip()
                or ((cfg_settings.LLM_MODEL or "").strip() if same_provider_as_env else "")
                or default_models.get(provider, "gpt-6.2-astra")
            )
            timeouts = self.get_agent_timeout_config()

            # 🔥 Timeout 优先级：用户配置（毫秒） > 环境变量（秒）
            timeout_ms = user_llm_config.get("llmTimeout")
            if timeout_ms:
                # 用户配置是毫秒，转换为秒
                timeout = max(1, int(timeout_ms / 1000))
            else:
                # 环境变量是秒
                timeout = int(getattr(cfg_settings, "LLM_TIMEOUT", 150))

            # 🔥 Temperature 优先级：用户配置 > 环境变量
            temperature = (
                user_llm_config.get("llmTemperature")
                if user_llm_config.get("llmTemperature") is not None
                else float(getattr(cfg_settings, "LLM_TEMPERATURE", 0.1))
            )
            saved_top_p = user_llm_config.get("llmTopP")
            top_p = cfg_settings.LLM_TOP_P if saved_top_p in (None, "") else float(saved_top_p)

            # 🔥 Max Tokens 优先级：用户配置 > 环境变量
            max_tokens = user_llm_config.get("llmMaxTokens") or int(
                getattr(cfg_settings, "LLM_MAX_TOKENS", 4096)
            )
            saved_context_window = user_llm_config.get("llmContextWindow")
            context_window = (
                None if saved_context_window in (None, "") else int(saved_context_window)
            )

            self._config = LLMConfig(
                provider=provider,
                api_key=api_key,
                model=model,
                base_url=base_url,
                timeout=timeout,
                temperature=temperature,
                top_p=top_p,
                max_tokens=max_tokens,
                context_window=context_window,
                reasoning_effort=(
                    user_llm_config.get("llmReasoningEffort")
                    or os_mod.getenv("LLM_REASONING_EFFORT", cfg_settings.LLM_REASONING_EFFORT)
                    or None
                ),
                custom_headers=user_llm_config.get("llmCustomHeaders"),
                llm_first_token_timeout=timeouts["llm_first_token_timeout"],
                llm_stream_timeout=timeouts["llm_stream_timeout"],
            )
        return self._config

    @staticmethod
    def _get_provider_api_key_from_user_config(
        provider: LLMProvider, user_llm_config: dict[str, Any]
    ) -> str | None:
        if provider not in {LLMProvider.OLLAMA, LLMProvider.OPENAI_COMPATIBLE}:
            value = user_llm_config.get(f"{provider.value}ApiKey")
            return str(value) if value is not None else None
        return None

    @staticmethod
    def _get_provider_api_key(provider: LLMProvider) -> str | None:
        cfg_settings = _ls_attr("settings", settings)
        os_mod = _ls_attr("os", os)
        field = f"{provider.value.upper()}_API_KEY"
        if provider == LLMProvider.OPENROUTER:
            env_value = os_mod.getenv(field, cfg_settings.OPENROUTER_API_KEY)
            return str(env_value) if env_value is not None else None
        value = getattr(cfg_settings, field, None)
        return str(value) if value is not None else None

    @classmethod
    def env_api_key(cls, provider: LLMProvider) -> str:
        cfg_settings = _ls_attr("settings", settings)
        clean_key = _ls_attr("_clean_api_key", _clean_api_key)
        if provider == cls._parse_provider(cfg_settings.LLM_PROVIDER):
            generic = clean_key(cfg_settings.LLM_API_KEY)
            if generic:
                return str(generic)
        return str(clean_key(cls._get_provider_api_key(provider)))

    def _get_provider_base_url(self, provider: LLMProvider) -> str | None:
        """根据提供商获取Base URL"""
        cfg_settings = _ls_attr("settings", settings)
        if provider == LLMProvider.OPENAI:
            return getattr(cfg_settings, "OPENAI_BASE_URL", None)
        elif provider == LLMProvider.OLLAMA:
            return getattr(cfg_settings, "OLLAMA_BASE_URL", "http://localhost:11434/v1")
        return None

    @staticmethod
    def _parse_provider(provider_str: str) -> LLMProvider:
        name = provider_str.strip().lower()
        return LLMProvider.OPENAI_COMPATIBLE if name == "custom" else LLMProvider(name)

    def _get_output_language(self) -> str:
        """获取输出语言配置（优先使用用户配置）"""
        cfg_settings = _ls_attr("settings", settings)
        user_other_config = self._user_config.get("otherConfig", {})
        lang = (
            user_other_config.get("outputLanguage")
            if isinstance(user_other_config, dict)
            else None
        )
        if isinstance(lang, str) and lang:
            return lang
        default_lang = getattr(cfg_settings, "OUTPUT_LANGUAGE", "zh-CN")
        return str(default_lang or "zh-CN")


__all__ = ["LLMConfigMixin"]
