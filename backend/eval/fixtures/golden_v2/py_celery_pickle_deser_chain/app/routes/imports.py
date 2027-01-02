"""HTTP routes accepting import bundles and enqueueing Celery jobs."""

from __future__ import annotations

from app.workers.import_tasks import process_import_bundle
from fastapi import APIRouter
from pydantic import BaseModel

router = APIRouter(prefix="/imports", tags=["imports"])


class ImportBundleRequest(BaseModel):
    dataset_name: str
    encoded_snapshot: str
    manifest_yaml: str


@router.post("/enqueue")
def enqueue_import_job(payload: ImportBundleRequest) -> dict[str, str]:
    async_result = process_import_bundle.delay(
        payload.dataset_name,
        payload.encoded_snapshot,
        payload.manifest_yaml,
    )
    return {"dataset_name": payload.dataset_name, "task_id": str(async_result.id)}
