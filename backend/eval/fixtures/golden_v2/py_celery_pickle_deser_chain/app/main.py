"""FastAPI entrypoint for asynchronous dataset import ingestion."""

from __future__ import annotations

from app.routes.imports import router as imports_router
from fastapi import FastAPI

app = FastAPI(title="Async Import Pipeline", version="1.0.0")
app.include_router(imports_router, prefix="/api/v1")


@app.get("/health")
def health_check() -> dict[str, str]:
    return {"status": "ok"}
