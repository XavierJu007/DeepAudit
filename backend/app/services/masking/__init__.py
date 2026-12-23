"""Public interface for ShadowLens outbound data masking."""

from app.services.masking.engine import (
    MaskHit,
    MaskingPreviewResult,
    mask_messages,
    mask_text,
    preview_masking,
)
from app.services.masking.policy import (
    ExtraMaskPattern,
    MaskingCategories,
    MaskingEnforcement,
    MaskingPolicy,
    default_masking_config_dict,
    resolve_effective_policy,
)
from app.services.masking.scope import MaskingScope, StreamRestorer

__all__ = [
    "ExtraMaskPattern",
    "MaskHit",
    "MaskingCategories",
    "MaskingEnforcement",
    "MaskingPolicy",
    "MaskingPreviewResult",
    "MaskingScope",
    "StreamRestorer",
    "default_masking_config_dict",
    "mask_messages",
    "mask_text",
    "preview_masking",
    "resolve_effective_policy",
]
