"""Celery tasks processing queued import snapshots and manifests."""

from __future__ import annotations

import base64
from typing import Any

from app.celery_app import celery_app
from app.workers.payload_codec import decode_legacy_snapshot, parse_job_manifest


@celery_app.task(name="imports.process_bundle")
def process_import_bundle(
    dataset_name: str,
    encoded_snapshot: str,
    manifest_yaml: str,
) -> dict[str, Any]:
    raw_bytes = base64.b64decode(encoded_snapshot.encode("ascii"))
    snapshot_records = decode_legacy_snapshot(raw_bytes)
    manifest_meta = parse_job_manifest(manifest_yaml)
    return {
        "dataset": dataset_name,
        "manifest": manifest_meta,
        "snapshot": snapshot_records,
    }
