"""Zero-extra-dependency dual-mode MCP server for ShadowLens."""

from app.mcp.protocol import (
    PROTOCOL_VERSION,
    SERVER_NAME,
    SERVER_VERSION,
    UNTRUSTED_DATA_NOTICE,
)

__all__ = [
    "PROTOCOL_VERSION",
    "SERVER_NAME",
    "SERVER_VERSION",
    "UNTRUSTED_DATA_NOTICE",
]
