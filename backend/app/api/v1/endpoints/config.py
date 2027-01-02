"""
用户配置API端点
"""

import asyncio as asyncio
import json as json
from typing import Annotated as Annotated
from typing import Any as Any
from typing import Literal as Literal

from fastapi import APIRouter
from fastapi import Depends as Depends
from fastapi import HTTPException as HTTPException
from fastapi import Response as Response
from pydantic import BaseModel as BaseModel
from pydantic import BeforeValidator as BeforeValidator
from pydantic import ConfigDict as ConfigDict
from pydantic import Field as Field
from pydantic import field_validator as field_validator
from sqlalchemy.ext.asyncio import AsyncSession as AsyncSession
from sqlalchemy.future import select as select

from app.api import deps as deps
from app.core.config import OptionalTopP as OptionalTopP
from app.core.config import settings as settings
from app.core.encryption import (
    SENSITIVE_LLM_FIELDS as SENSITIVE_LLM_FIELDS,
)
from app.core.encryption import (
    SENSITIVE_OTHER_FIELDS as SENSITIVE_OTHER_FIELDS,
)
from app.core.encryption import (
    decrypt_config as decrypt_config,
)
from app.core.encryption import (
    decrypt_sensitive_data as decrypt_sensitive_data,
)
from app.core.encryption import (
    encrypt_config as encrypt_config,
)
from app.core.encryption import (
    encrypt_sensitive_data as encrypt_sensitive_data,
)
from app.core.encryption import (
    without_embedding_key as without_embedding_key,
)
from app.core.encryption import (
    without_ssh_key as without_ssh_key,
)
from app.core.permissions import is_system_admin as is_system_admin
from app.db.session import get_db as get_db
from app.models.user import User as User
from app.models.user_config import UserConfig as UserConfig
from app.services.audit_log_service import record_audit_event as record_audit_event
from app.services.llm.allowlist_store import (
    MODEL_ENDPOINT_ALLOWLIST_KEY as MODEL_ENDPOINT_ALLOWLIST_KEY,
)
from app.services.llm.allowlist_store import (
    load_runtime_allowed_endpoints as load_runtime_allowed_endpoints,
)
from app.services.llm.allowlist_store import (
    save_runtime_allowed_endpoints as save_runtime_allowed_endpoints,
)
from app.services.llm.factory import NATIVE_ONLY_PROVIDERS as NATIVE_ONLY_PROVIDERS
from app.services.llm.factory import LLMFactory as LLMFactory
from app.services.llm.model_discovery import fetch_provider_models as fetch_provider_models
from app.services.llm.service import LLMService as LLMService
from app.services.llm.service import _clean_api_key as _clean_api_key
from app.services.llm.types import (
    DEFAULT_BASE_URLS as DEFAULT_BASE_URLS,
)
from app.services.llm.types import (
    MAX_RUNTIME_ALLOWED_ENDPOINTS as MAX_RUNTIME_ALLOWED_ENDPOINTS,
)
from app.services.llm.types import (
    LLMMessage as LLMMessage,
)
from app.services.llm.types import (
    LLMProvider as LLMProvider,
)
from app.services.llm.types import (
    LLMRequest as LLMRequest,
)
from app.services.llm.types import (
    custom_endpoints_enabled as custom_endpoints_enabled,
)
from app.services.llm.types import (
    explicit_endpoints as explicit_endpoints,
)
from app.services.llm.types import (
    get_runtime_allowed_endpoints as get_runtime_allowed_endpoints,
)
from app.services.llm.types import (
    llm_error_status as llm_error_status,
)
from app.services.llm.types import (
    normalize_allowlist_endpoint as normalize_allowlist_endpoint,
)
from app.services.llm.types import (
    parse_custom_headers as parse_custom_headers,
)
from app.services.llm.types import (
    sanitized_llm_detail as sanitized_llm_detail,
)
from app.services.llm.types import (
    set_runtime_allowed_endpoints as set_runtime_allowed_endpoints,
)
from app.services.llm.types import (
    trusted_model_endpoint as trusted_model_endpoint,
)
from app.services.llm.types import (
    validate_model_name as validate_model_name,
)
from app.services.masking import (
    MaskingPolicy as MaskingPolicy,
)
from app.services.masking import (
    default_masking_config_dict as default_masking_config_dict,
)
from app.services.masking import (
    preview_masking as preview_masking,
)
from app.services.masking import (
    resolve_effective_policy as resolve_effective_policy,
)

from .config_pkg.allowlist_and_models_routes import (
    fetch_llm_models_endpoint as fetch_llm_models_endpoint,
)
from .config_pkg.allowlist_and_models_routes import (
    get_endpoint_allowlist as get_endpoint_allowlist,
)
from .config_pkg.allowlist_and_models_routes import (
    router as _allowlist_and_models_router,
)
from .config_pkg.allowlist_and_models_routes import (
    update_endpoint_allowlist as update_endpoint_allowlist,
)
from .config_pkg.helpers import (
    _decrypt_llm_payload as _decrypt_llm_payload,
)
from .config_pkg.helpers import (
    _decrypt_role_models as _decrypt_role_models,
)
from .config_pkg.helpers import (
    _encrypt_llm_payload as _encrypt_llm_payload,
)
from .config_pkg.helpers import (
    _encrypt_role_models as _encrypt_role_models,
)
from .config_pkg.helpers import (
    _env_metadata as _env_metadata,
)
from .config_pkg.helpers import (
    _masking_enforcement as _masking_enforcement,
)
from .config_pkg.helpers import (
    _merge_llm_defaults as _merge_llm_defaults,
)
from .config_pkg.helpers import (
    _refresh_runtime_allowed_endpoints as _refresh_runtime_allowed_endpoints,
)
from .config_pkg.helpers import (
    _resolve_effective_llm_config as _resolve_effective_llm_config,
)
from .config_pkg.helpers import (
    get_default_config as get_default_config,
)
from .config_pkg.llm_test_routes import router as _llm_test_router
from .config_pkg.llm_test_routes import test_llm_connection as test_llm_connection
from .config_pkg.preview_and_providers_routes import (
    get_llm_providers as get_llm_providers,
)
from .config_pkg.preview_and_providers_routes import (
    preview_masking_endpoint as preview_masking_endpoint,
)
from .config_pkg.preview_and_providers_routes import (
    router as _preview_and_providers_router,
)
from .config_pkg.schemas import (
    _MAX_MASKING_PREVIEW_BYTES as _MAX_MASKING_PREVIEW_BYTES,
)
from .config_pkg.schemas import (
    _ROLE_MODEL_API_KEY_FIELDS as _ROLE_MODEL_API_KEY_FIELDS,
)
from .config_pkg.schemas import (
    _VALID_REASONING_EFFORTS as _VALID_REASONING_EFFORTS,
)
from .config_pkg.schemas import (
    ROLE_MODEL_KEYS as ROLE_MODEL_KEYS,
)
from .config_pkg.schemas import (
    EndpointAllowlistResponse as EndpointAllowlistResponse,
)
from .config_pkg.schemas import (
    EndpointAllowlistUpdateRequest as EndpointAllowlistUpdateRequest,
)
from .config_pkg.schemas import (
    LLMConfigSchema as LLMConfigSchema,
)
from .config_pkg.schemas import (
    LLMModelsFetchRequest as LLMModelsFetchRequest,
)
from .config_pkg.schemas import (
    LLMModelsFetchResponse as LLMModelsFetchResponse,
)
from .config_pkg.schemas import (
    LLMTestRequest as LLMTestRequest,
)
from .config_pkg.schemas import (
    LLMTestResponse as LLMTestResponse,
)
from .config_pkg.schemas import (
    MaskingPreviewRequest as MaskingPreviewRequest,
)
from .config_pkg.schemas import (
    OptionalContextWindow as OptionalContextWindow,
)
from .config_pkg.schemas import (
    OtherConfigSchema as OtherConfigSchema,
)
from .config_pkg.schemas import (
    ReasoningEffort as ReasoningEffort,
)
from .config_pkg.schemas import (
    RoleModelOverrideSchema as RoleModelOverrideSchema,
)
from .config_pkg.schemas import (
    RoleRoutingSchema as RoleRoutingSchema,
)
from .config_pkg.schemas import (
    UserConfigRequest as UserConfigRequest,
)
from .config_pkg.schemas import (
    UserConfigResponse as UserConfigResponse,
)
from .config_pkg.schemas import (
    _header_string as _header_string,
)
from .config_pkg.schemas import (
    _validate_masking_config as _validate_masking_config,
)
from .config_pkg.user_config_routes import (
    delete_my_config as delete_my_config,
)
from .config_pkg.user_config_routes import (
    get_default_config_endpoint as get_default_config_endpoint,
)
from .config_pkg.user_config_routes import (
    get_my_config as get_my_config,
)
from .config_pkg.user_config_routes import (
    router as _user_config_router,
)
from .config_pkg.user_config_routes import (
    update_my_config as update_my_config,
)

router = APIRouter()
router.include_router(_user_config_router)
router.include_router(_allowlist_and_models_router)
router.include_router(_llm_test_router)
router.include_router(_preview_and_providers_router)
