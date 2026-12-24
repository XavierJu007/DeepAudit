"""Entrypoint for `python -m app.mcp` stdio server."""

import sys

from app.mcp.stdio_server import run_stdio_server

if __name__ == "__main__":
    sys.exit(run_stdio_server())
