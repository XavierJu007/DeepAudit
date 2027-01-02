"""Code analysis, rule/template resolution, and Critic review mixin."""

from __future__ import annotations

from functools import partial
from typing import Any

from app.services.llm.types import LLMMessage, LLMRequest

from .contracts import _LLMServiceHostMixin
from .helpers import CodeAnalyzer, OutputLimitError, _ls_attr, _usage_dict, logger
from .prompts import (
    _build_analysis_system_prompt,
    _build_code_user_prompt,
    _build_critic_prompts,
    _build_custom_analysis_system_prompt,
)


class LLMAnalysisMixin(_LLMServiceHostMixin):
    """High-level code audit, custom prompt, DB rule preparation, and Critic methods."""

    def _build_system_prompt(self, is_chinese: bool) -> str:
        """构建系统提示词（支持中英文）"""
        return _build_analysis_system_prompt(is_chinese)

    async def analyze_code(
        self,
        code: str,
        language: str,
        cross_file_context: str | None = None,
    ) -> dict[str, Any]:
        """
        分析代码并返回结构化问题
        支持中英文输出

        Raises:
            Exception: 当LLM调用失败或返回无效响应时抛出异常
        """
        log = _ls_attr("logger", logger)
        output_limit_err = _ls_attr("OutputLimitError", OutputLimitError)
        usage_dict_fn = _ls_attr("_usage_dict", _usage_dict)

        output_language = self._get_output_language()
        is_chinese = output_language == "zh-CN"

        system_prompt = self._build_system_prompt(is_chinese)
        user_prompt = _build_code_user_prompt(
            code,
            language,
            cross_file_context,
            is_chinese,
            strong_warning=True,
        )

        try:
            adapter = self.adapter_factory(self.config)
            request = LLMRequest(
                messages=[
                    LLMMessage(role="system", content=system_prompt),
                    LLMMessage(role="user", content=user_prompt),
                ],
                temperature=self.config.temperature,
                max_tokens=self.config.output_token_limit(),
            )

            request, masking_active = self._mask_request(request)
            response = self._restore_response(await adapter.complete(request), masking_active)
            if response.finish_reason == "length":
                raise output_limit_err(
                    f"模型达到输出上限 ({request.max_tokens} tokens)，未完成分析"
                )
            content = response.content

            log.info(
                "📥 LLM 响应接收完成 - Provider: %s, Model: %s, 长度: %d 字符",
                self.config.provider.value,
                self.config.model,
                len(content) if content else 0,
            )

            if not content or not content.strip():
                error_msg = f"LLM返回空响应 - Provider: {self.config.provider.value}, Model: {self.config.model}"
                log.error(error_msg)
                log.error(
                    f"响应详情 - Finish Reason: {response.finish_reason}, Usage: {response.usage}"
                )
                raise Exception(error_msg)

            result = self._parse_json(content)
            result["_usage"] = usage_dict_fn(response.usage)

            issues_count = len(result.get("issues", []))
            log.info(
                f"📊 LLM 分析结果: 发现 {issues_count} 个问题, 质量评分: {result.get('quality_score', 'N/A')}"
            )

            return result

        except Exception as e:
            log.error(f"LLM Analysis failed: {e}", exc_info=True)
            log.error(f"Provider: {self.config.provider.value}, Model: {self.config.model}")
            raise

    async def analyze_code_with_custom_prompt(
        self,
        code: str,
        language: str,
        custom_prompt: str,
        rules: list[Any] | None = None,
        output_language: str | None = None,
        cross_file_context: str | None = None,
    ) -> dict[str, Any]:
        """
        使用自定义提示词分析代码

        Args:
            code: 要分析的代码
            language: 编程语言
            custom_prompt: 自定义系统提示词
            rules: 可选的审计规则列表
            output_language: 输出语言 (zh/en)，如果不指定则使用系统配置
        """
        log = _ls_attr("logger", logger)
        output_limit_err = _ls_attr("OutputLimitError", OutputLimitError)
        usage_dict_fn = _ls_attr("_usage_dict", _usage_dict)

        if output_language:
            is_chinese = output_language == "zh"
        else:
            system_output_language = self._get_output_language()
            is_chinese = system_output_language == "zh-CN"

        full_system_prompt = _build_custom_analysis_system_prompt(custom_prompt, rules, is_chinese)
        user_prompt = _build_code_user_prompt(
            code,
            language,
            cross_file_context,
            is_chinese,
            strong_warning=False,
        )

        try:
            adapter = self.adapter_factory(self.config)
            request = LLMRequest(
                messages=[
                    LLMMessage(role="system", content=full_system_prompt),
                    LLMMessage(role="user", content=user_prompt),
                ],
                temperature=self.config.temperature,
                max_tokens=self.config.output_token_limit(),
            )

            request, masking_active = self._mask_request(request)
            response = self._restore_response(await adapter.complete(request), masking_active)
            if response.finish_reason == "length":
                raise output_limit_err(
                    f"模型达到输出上限 ({request.max_tokens} tokens)，未完成分析"
                )
            content = response.content

            if not content or not content.strip():
                raise Exception("LLM返回空响应")

            result = self._parse_json(content)
            result["_usage"] = usage_dict_fn(response.usage)
            return result

        except Exception as e:
            log.error(f"Custom prompt analysis failed: {e}", exc_info=True)
            raise

    async def review_issue_with_context(
        self,
        *,
        file_path: str,
        issue: dict[str, Any],
        code_snippet: str,
        cross_file_context: str,
        output_language: str | None = None,
    ) -> dict[str, Any]:
        """Second-pass Critic FP check for high/critical security findings in file-by-file scans."""
        usage_dict_fn = _ls_attr("_usage_dict", _usage_dict)
        if output_language:
            is_chinese = output_language == "zh" or output_language == "zh-CN"
        else:
            is_chinese = self._get_output_language() == "zh-CN"

        system_prompt, user_prompt = _build_critic_prompts(
            file_path=file_path,
            issue=issue,
            code_snippet=code_snippet,
            cross_file_context=cross_file_context,
            is_chinese=is_chinese,
        )

        adapter = self.adapter_factory(self.config)
        request = LLMRequest(
            messages=[
                LLMMessage(role="system", content=system_prompt),
                LLMMessage(role="user", content=user_prompt),
            ],
            temperature=self.config.temperature,
            max_tokens=min(self.config.output_token_limit(), 4096),
        )
        request, masking_active = self._mask_request(request)
        response = self._restore_response(await adapter.complete(request), masking_active)
        if not response.content or not response.content.strip():
            raise ValueError("LLM Critic 返回空响应")
        parsed = self._parse_json(response.content, required_key="verdict")
        verdict = str(parsed.get("verdict") or "needs_review").strip().lower()
        if verdict not in {"accepted", "needs_review", "rejected_fp"}:
            verdict = "needs_review"
        reachability = str(parsed.get("reachability") or "internal_unproven").strip().lower()
        if reachability not in {"external_proven", "internal_unproven", "unreachable_or_guarded"}:
            reachability = "internal_unproven"
        raw_ce = parsed.get("counter_evidence")
        counter_evidence = (
            [str(item).strip() for item in raw_ce if str(item).strip()]
            if isinstance(raw_ce, list)
            else ([str(raw_ce).strip()] if isinstance(raw_ce, str) and raw_ce.strip() else [])
        )
        return {
            "verdict": verdict,
            "reachability": reachability,
            "counter_evidence": counter_evidence,
            "fix_code": str(parsed["fix_code"]).strip()
            if isinstance(parsed.get("fix_code"), str) and parsed["fix_code"].strip()
            else None,
            "suggestion": str(parsed["suggestion"]).strip()
            if isinstance(parsed.get("suggestion"), str) and parsed["suggestion"].strip()
            else None,
            "_usage": usage_dict_fn(response.usage),
        }

    async def analyze_code_with_rules(
        self,
        code: str,
        language: str,
        rule_set_id: str | None = None,
        prompt_template_id: str | None = None,
        db_session: Any = None,
        use_default_template: bool = True,
        cross_file_context: str | None = None,
    ) -> dict[str, Any]:
        """
        使用指定的规则集和提示词模板分析代码

        Args:
            code: 要分析的代码
            language: 编程语言
            rule_set_id: 规则集ID（可选）
            prompt_template_id: 提示词模板ID（可选）
            db_session: 数据库会话
            use_default_template: 当没有指定模板时是否使用数据库中的默认模板
        """
        analyze = await self.prepare_code_analysis(
            db_session, rule_set_id, prompt_template_id, use_default_template
        )
        if cross_file_context:
            return await analyze(code, language, cross_file_context=cross_file_context)
        return await analyze(code, language)

    async def prepare_code_analysis(
        self,
        db_session: Any,
        rule_set_id: str | None = None,
        prompt_template_id: str | None = None,
        use_default_template: bool = True,
    ) -> CodeAnalyzer:
        """Resolve templates and rules once. The returned analyzer holds no ORM objects."""
        log = _ls_attr("logger", logger)
        custom_prompt = None
        rules = None

        if db_session:
            from sqlalchemy.future import select
            from sqlalchemy.orm import selectinload

            from app.models.prompt_template import PromptTemplate

            if prompt_template_id:
                result = await db_session.execute(
                    select(PromptTemplate).where(PromptTemplate.id == prompt_template_id)
                )
                template = result.scalar_one_or_none()
                if template:
                    output_language = self._get_output_language()
                    custom_prompt = (
                        (template.content_zh or template.content_en)
                        if output_language == "zh-CN"
                        else (template.content_en or template.content_zh)
                    )
            elif use_default_template:
                result = await db_session.execute(
                    select(PromptTemplate).where(
                        PromptTemplate.is_default.is_(True),
                        PromptTemplate.is_active.is_(True),
                        PromptTemplate.template_type == "system",
                    )
                )
                template = result.scalar_one_or_none()
                if template:
                    output_language = self._get_output_language()
                    custom_prompt = (
                        (template.content_zh or template.content_en)
                        if output_language == "zh-CN"
                        else (template.content_en or template.content_zh)
                    )
                    log.info(f"📋 使用默认提示词模板: {template.name}")

            if rule_set_id:
                from app.models.audit_rule import AuditRuleSet

                result = await db_session.execute(
                    select(AuditRuleSet)
                    .options(selectinload(AuditRuleSet.rules))
                    .where(AuditRuleSet.id == rule_set_id)
                )
                rule_set = result.scalar_one_or_none()
                if rule_set and rule_set.rules:
                    rules = [
                        {
                            "rule_code": r.rule_code,
                            "name": r.name,
                            "description": r.description,
                            "category": r.category,
                            "severity": r.severity,
                            "custom_prompt": r.custom_prompt,
                            "enabled": r.enabled,
                        }
                        for r in rule_set.rules
                        if r.enabled
                    ]

        if rules and not custom_prompt:
            custom_prompt = self._build_system_prompt(self._get_output_language() == "zh-CN")
        if custom_prompt:
            return partial(
                self.analyze_code_with_custom_prompt, custom_prompt=custom_prompt, rules=rules
            )

        return self.analyze_code


__all__ = ["LLMAnalysisMixin"]
