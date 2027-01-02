"""Hardened FastAPI entrypoint with explicit CORS origins and auth dependencies."""

from __future__ import annotations

from app.routes.notices import router as notices_router
from app.security.authz import require_authenticated_operator
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="Hardened Notice Service",
    version="1.0.0",
    dependencies=[Depends(require_authenticated_operator)],
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://portal.example.org"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

app.include_router(notices_router, prefix="/api/v1")
