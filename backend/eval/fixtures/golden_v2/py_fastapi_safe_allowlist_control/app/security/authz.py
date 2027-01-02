"""Strict authentication, role authorization, and tenant boundary checks."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException


@dataclass(frozen=True)
class OperatorContext:
    user_id: str
    tenant_id: str
    roles: frozenset[str]


def _load_signing_key() -> bytes:
    raw = os.environ.get("NOTICE_HMAC_KEY", "").strip()
    if not raw:
        raise HTTPException(status_code=503, detail="Signing key is not configured")
    return raw.encode("utf-8")


def require_authenticated_operator(authorization: str = Header(...)) -> OperatorContext:
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing bearer token")
    token = authorization.split(" ", 1)[1].strip()
    parts = token.split(".")
    if len(parts) != 2:
        raise HTTPException(status_code=401, detail="Malformed bearer token")
    payload_b64, presented_sig = parts
    expected_sig = hmac.new(
        _load_signing_key(),
        payload_b64.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    if not hmac.compare_digest(expected_sig, presented_sig):
        raise HTTPException(status_code=401, detail="Invalid token signature")

    padding = "=" * (-len(payload_b64) % 4)
    claims = json.loads(base64.urlsafe_b64decode(payload_b64 + padding).decode("utf-8"))
    if not isinstance(claims, dict):
        raise HTTPException(status_code=401, detail="Invalid claims payload")

    user_id = str(claims.get("sub") or "").strip()
    tenant_id = str(claims.get("tenant_id") or "").strip()
    raw_roles = claims.get("roles") or []
    if not user_id or not tenant_id or not isinstance(raw_roles, list):
        raise HTTPException(status_code=401, detail="Incomplete operator claims")
    return OperatorContext(
        user_id=user_id,
        tenant_id=tenant_id,
        roles=frozenset(str(role) for role in raw_roles if isinstance(role, str)),
    )


def require_role_notice_editor(
    operator: OperatorContext = Depends(require_authenticated_operator),
) -> OperatorContext:
    if "notice_editor" not in operator.roles:
        raise HTTPException(status_code=403, detail="Notice editor role required")
    return operator


def assert_tenant_access(operator: OperatorContext, target_tenant_id: str) -> None:
    if operator.tenant_id != target_tenant_id:
        raise HTTPException(status_code=403, detail="Cross-tenant notice access denied")
