"""FastAPI Streamable HTTP endpoint for the ShadowLens MCP server."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.db.session import get_db
from app.mcp.protocol import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    INVALID_REQUEST,
    METHOD_NOT_FOUND,
    PARSE_ERROR,
    MCPError,
    build_initialize_result,
    error_result,
    ok_result,
)
from app.mcp.resources import list_resource_specs, read_resource
from app.mcp.tools import call_tool, list_tool_specs
from app.models.user import User

logger = logging.getLogger(__name__)
router = APIRouter()


async def _handle_rpc(
    request: Request,
    db: AsyncSession,
    current_user: User,
) -> Response:
    try:
        raw_body = await request.json()
    except ValueError:
        return JSONResponse(error_result(None, PARSE_ERROR, "Invalid JSON payload."))

    if not isinstance(raw_body, dict):
        return JSONResponse(error_result(None, INVALID_REQUEST, "Request body must be an object."))

    has_id = "id" in raw_body
    req_id = raw_body.get("id")
    if raw_body.get("jsonrpc") != "2.0":
        return JSONResponse(error_result(req_id, INVALID_REQUEST, "jsonrpc must equal '2.0'."))

    method = raw_body.get("method")
    if not isinstance(method, str) or not method.strip():
        return JSONResponse(
            error_result(req_id, INVALID_REQUEST, "method must be a non-empty string.")
        )

    params = raw_body.get("params")
    if params is not None and not isinstance(params, dict):
        return JSONResponse(error_result(req_id, INVALID_PARAMS, "params must be a JSON object."))
    params = params or {}

    if method == "notifications/initialized":
        if not has_id:
            return Response(status_code=202)
        return JSONResponse(ok_result(req_id, {}))

    if method == "initialize":
        return JSONResponse(ok_result(req_id, build_initialize_result()))
    if method == "ping":
        return JSONResponse(ok_result(req_id, {}))
    if method == "tools/list":
        return JSONResponse(ok_result(req_id, {"tools": list_tool_specs()}))
    if method == "resources/list":
        return JSONResponse(ok_result(req_id, {"resources": list_resource_specs()}))

    try:
        if method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name.strip():
                raise MCPError(INVALID_PARAMS, "params.name must be a non-empty string.")
            arguments = params.get("arguments")
            result = await call_tool(name.strip(), arguments, db, current_user)
            return JSONResponse(ok_result(req_id, result))
        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri.strip():
                raise MCPError(INVALID_PARAMS, "params.uri must be a non-empty string.")
            result = await read_resource(uri, db, current_user)
            return JSONResponse(ok_result(req_id, result))
    except MCPError as exc:
        return JSONResponse(error_result(req_id, exc.code, exc.message, exc.data))
    except Exception:
        logger.exception("Unhandled MCP error for method=%s", method)
        return JSONResponse(error_result(req_id, INTERNAL_ERROR, "Internal MCP server error."))

    return JSONResponse(error_result(req_id, METHOD_NOT_FOUND, f"Method not found: {method}"))


@router.post("")
async def mcp_http_root(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Response:
    """Handle Streamable HTTP JSON-RPC 2.0 MCP requests at /api/v1/mcp."""
    return await _handle_rpc(request, db, current_user)


@router.post("/", include_in_schema=False)
async def mcp_http_slash(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_user),
) -> Response:
    """Handle Streamable HTTP JSON-RPC 2.0 MCP requests at /api/v1/mcp/."""
    return await _handle_rpc(request, db, current_user)
