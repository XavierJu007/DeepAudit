"""DeepAudit Agent v2 core audit engine package."""

from typing import Any

__all__ = ["AuditPipelineConfig", "AuditPipelineResult", "run_standalone_audit"]


def __getattr__(name: str) -> Any:
    # Standalone index and scanner imports do not need application LLM configuration.
    if name in __all__:
        from . import pipeline

        return getattr(pipeline, name)
    raise AttributeError(name)
