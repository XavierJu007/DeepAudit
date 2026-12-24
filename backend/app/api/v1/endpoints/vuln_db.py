"""Offline vulnerability knowledge base API endpoints."""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api import deps
from app.db.session import get_db
from app.models.user import User
from app.services.audit_engine.vuln_db.store import MAX_BUNDLE_BYTES, OfflineVulnDbStore
from app.services.audit_log_service import record_audit_event

router = APIRouter()


def _load_store() -> OfflineVulnDbStore:
    return OfflineVulnDbStore()


@router.get("/stats")
async def get_vuln_db_stats(
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Return offline vulnerability DB counts, languages, ecosystems, categories, and bundles."""
    del current_user

    def _run() -> dict[str, Any]:
        return _load_store().stats()

    return await asyncio.to_thread(_run)


@router.get("/patterns")
async def list_vuln_db_patterns(
    q: str = Query("", max_length=200),
    language: str = Query("", max_length=64),
    cwe: str = Query("", max_length=64),
    severity: str = Query("", max_length=32),
    category: str = Query("", max_length=64),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Search curated offline code vulnerability patterns."""
    del current_user

    def _run() -> dict[str, Any]:
        return _load_store().search_patterns(
            q=q,
            language=language,
            cwe=cwe,
            severity=severity,
            category=category,
            limit=limit,
            offset=offset,
        )

    return await asyncio.to_thread(_run)


@router.get("/cves")
async def list_vuln_db_cves(
    q: str = Query("", max_length=200),
    ecosystem: str = Query("", max_length=64),
    package: str = Query("", max_length=200),
    severity: str = Query("", max_length=32),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    current_user: User = Depends(deps.get_current_user),
) -> dict[str, Any]:
    """Search built-in and imported offline CVE/OSV advisories."""
    del current_user

    def _run() -> dict[str, Any]:
        return _load_store().search_cves(
            q=q,
            ecosystem=ecosystem,
            package=package,
            severity=severity,
            limit=limit,
            offset=offset,
        )

    return await asyncio.to_thread(_run)


@router.post("/import")
async def import_vuln_db_bundle(
    request: Request,
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_admin),
) -> dict[str, Any]:
    """Import an OSV/CVE JSON or ZIP bundle into the local offline DB (admin only)."""
    payload = await file.read(MAX_BUNDLE_BYTES + 1)
    if len(payload) > MAX_BUNDLE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Bundle payload exceeds maximum allowed size (64MB)",
        )
    filename = file.filename or "bundle.json"

    def _run() -> dict[str, Any]:
        return _load_store().import_osv_bundle(payload, filename)

    try:
        result = await asyncio.to_thread(_run)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    bundle = result["bundle"]
    await record_audit_event(
        db,
        action="vuln_db.import",
        resource_type="vuln_db_bundle",
        resource_id=bundle["id"],
        actor=current_user,
        status="success",
        ip_address=request.client.host if request.client else None,
        summary=f"Imported offline vuln DB bundle {bundle['filename']} ({result['imported_count']} entries)",
        details={
            "bundle_id": bundle["id"],
            "filename": bundle["filename"],
            "sha256": bundle["sha256"],
            "imported_count": result["imported_count"],
            "skipped_count": result["skipped_count"],
        },
        commit=True,
    )
    return result


@router.delete("/bundles/{bundle_id}")
async def delete_vuln_db_bundle(
    bundle_id: str,
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(deps.get_current_admin),
) -> dict[str, Any]:
    """Delete a user-imported offline vulnerability bundle (admin only)."""

    def _run() -> bool:
        return _load_store().delete_bundle(bundle_id)

    deleted = await asyncio.to_thread(_run)
    if not deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Bundle not found")

    await record_audit_event(
        db,
        action="vuln_db.delete",
        resource_type="vuln_db_bundle",
        resource_id=bundle_id,
        actor=current_user,
        status="success",
        ip_address=request.client.host if request.client else None,
        summary=f"Deleted offline vuln DB bundle {bundle_id}",
        details={"bundle_id": bundle_id},
        commit=True,
    )
    return {"deleted": True, "id": bundle_id}
