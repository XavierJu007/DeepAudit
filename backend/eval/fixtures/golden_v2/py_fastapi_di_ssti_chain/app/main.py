"""FastAPI entrypoint for the marketing campaign banner preview portal."""

from __future__ import annotations

from app.routes.campaigns import router as campaigns_router
from fastapi import FastAPI

app = FastAPI(title="Campaign Preview Portal", version="1.0.0")
app.include_router(campaigns_router, prefix="/api/v1")


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}
