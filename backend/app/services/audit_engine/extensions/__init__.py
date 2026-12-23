"""Control Plane extension exports for ShadowLens Engine Protocol v1.

Intentionally does NOT eagerly import ``pack_loader`` to keep Data Plane and Control Plane
imports cleanly decoupled.
"""

from .provider import (
    AuditEngineProvider,
    AuditRunner,
    BuiltinAuditEngineProvider,
    RemoteAuditEngineProvider,
    get_audit_engine_provider,
)
from .remote_client import (
    RemoteEngineAuthError,
    RemoteEngineClient,
    RemoteEngineError,
    RemoteEngineProtocolError,
    RemoteTaskCompleteEvent,
    verify_findings_with_hardgate,
)
from .schemas import (
    PROTOCOL_VERSION,
    RemoteAuditCancelResponse,
    RemoteAuditResultPayload,
    RemoteAuditSubmitRequest,
    RemoteAuditSubmitResponse,
    RemoteEngineSettings,
    RemoteHealthResponse,
    RemoteSSEEvent,
)

__all__ = [
    "PROTOCOL_VERSION",
    "AuditEngineProvider",
    "AuditRunner",
    "BuiltinAuditEngineProvider",
    "RemoteAuditCancelResponse",
    "RemoteAuditEngineProvider",
    "RemoteAuditResultPayload",
    "RemoteAuditSubmitRequest",
    "RemoteAuditSubmitResponse",
    "RemoteEngineAuthError",
    "RemoteEngineClient",
    "RemoteEngineError",
    "RemoteEngineProtocolError",
    "RemoteEngineSettings",
    "RemoteHealthResponse",
    "RemoteSSEEvent",
    "RemoteTaskCompleteEvent",
    "get_audit_engine_provider",
    "verify_findings_with_hardgate",
]
