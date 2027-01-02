"""Logo asset loading, provenance metadata formatting, and WeasyPrint PDF rendering."""

from __future__ import annotations

import base64
import io
import os
import sys
from collections.abc import Callable
from typing import Any

from jinja2 import Template

from app.services.report_locale import ReportLocale
from app.utils.redaction import redact_secrets

from . import _rg_attr
from .templates_standard import STANDARD_REPORT_TEMPLATE


def logo_candidates() -> list[str]:
    """返回按优先级排序的 ShadowLens 打印 Logo 路径列表"""
    # Resolve relative to backend/app/services/ (parent of report_generator_pkg/).
    services_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return [
        os.path.normpath(os.path.join(services_dir, "../../static/images/shadowlens-logo.png")),
        os.path.normpath(
            os.path.join(services_dir, "../../../frontend/public/images/logo-icon.png")
        ),
        os.path.normpath(os.path.join(services_dir, "../../../frontend/public/images/logo.png")),
    ]


def get_logo_asset(
    *,
    logo_candidates_fn: Callable[[], list[str]] | None = None,
) -> tuple[str, str]:
    """读取并编码 ShadowLens Logo 图片，返回 (base64_data, mime_type)"""
    candidates_fn = logo_candidates_fn if logo_candidates_fn is not None else logo_candidates
    try:
        for logo_path in candidates_fn():
            if os.path.isfile(logo_path):
                with open(logo_path, "rb") as image_file:
                    payload = image_file.read()
                if not payload:
                    continue
                mime_type = "image/jpeg" if payload.startswith(b"\xff\xd8\xff") else "image/png"
                return base64.b64encode(payload).decode("utf-8"), mime_type
    except Exception as e:
        print(f"Error loading logo: {e}")
    return "", "image/png"


def get_logo_base64(
    *,
    get_logo_asset_fn: Callable[[], tuple[str, str]] | None = None,
) -> str:
    """读取并编码 Logo 图片"""
    asset_fn = get_logo_asset_fn if get_logo_asset_fn is not None else get_logo_asset
    logo_b64, _ = asset_fn()
    return logo_b64


def provenance_items(task: dict[str, Any], t: ReportLocale) -> list[tuple[str, str]]:
    """Build redacted provenance metadata pairs for PDF headers and cover tables."""
    redact = _rg_attr("redact_secrets", redact_secrets)
    items: list[tuple[str, str]] = []
    raw_provenance = task.get("provenance")
    provenance: dict[str, Any] = raw_provenance if isinstance(raw_provenance, dict) else {}
    commit_sha = task.get("commit_sha") or provenance.get("commit_sha")
    if commit_sha:
        items.append((t("Commit SHA", "Commit SHA"), redact(str(commit_sha))[:12]))
    diff_base = task.get("diff_base") or provenance.get("diff_base")
    if diff_base:
        items.append((t("Diff 基准", "Diff Base"), redact(str(diff_base))))
    policy_parts: list[str] = []
    if provenance.get("provider") or provenance.get("model"):
        provider = str(provenance.get("provider") or "").strip()
        model = str(provenance.get("model") or "").strip()
        policy_parts.append(f"{provider}/{model}" if provider and model else (provider or model))
    if provenance.get("policy_version"):
        policy_parts.append(f"policy={provenance['policy_version']}")
    if "masking_enabled" in provenance:
        policy_parts.append(f"masking={'on' if provenance.get('masking_enabled') else 'off'}")
    if policy_parts:
        items.append((t("模型 / 策略", "Model / Policy"), redact(" · ".join(policy_parts))))
    return items


def render_pdf(
    context: dict[str, Any],
    *,
    template_str: str | None = None,
    get_logo_asset_fn: Callable[[], tuple[str, str]] | None = None,
    default_template: str = STANDARD_REPORT_TEMPLATE,
) -> bytes:
    """Render an HTML template and context into PDF bytes using WeasyPrint."""
    # Load the native renderer only for PDF downloads.
    if sys.platform == "darwin":
        fallback = os.environ.get("DYLD_FALLBACK_LIBRARY_PATH", "")
        if "/opt/homebrew/lib" not in fallback.split(os.pathsep):
            os.environ["DYLD_FALLBACK_LIBRARY_PATH"] = "/opt/homebrew/lib:" + fallback

    from weasyprint import HTML
    from weasyprint.text.fonts import FontConfiguration

    try:
        from weasyprint.urls import URLFetcherResponse
    except ImportError:
        URLFetcherResponse = None

    # 注入 Logo
    asset_fn = get_logo_asset_fn if get_logo_asset_fn is not None else get_logo_asset
    logo_b64, logo_mime = asset_fn()
    context["logo_b64"] = logo_b64
    context["logo_mime"] = logo_mime

    def fetch_report_resource(url: str) -> Any:
        if logo_b64 and url == f"data:{logo_mime};base64,{logo_b64}":
            payload = base64.b64decode(logo_b64)
            if URLFetcherResponse is not None:
                return URLFetcherResponse(url, payload, headers={"Content-Type": logo_mime})
            return {"string": payload, "mime_type": logo_mime}
        raise ValueError("报告仅支持内嵌的项目 Logo")

    template_cls = _rg_attr("Template", Template)
    template = template_cls(template_str or default_template, autoescape=True)
    html_content = template.render(**context)
    font_config = FontConfiguration()
    pdf_file = io.BytesIO()
    HTML(string=html_content, url_fetcher=fetch_report_resource).write_pdf(
        pdf_file, font_config=font_config, presentational_hints=True
    )
    pdf_file.seek(0)
    return pdf_file.getvalue()


__all__ = [
    "get_logo_asset",
    "get_logo_base64",
    "logo_candidates",
    "provenance_items",
    "render_pdf",
]
