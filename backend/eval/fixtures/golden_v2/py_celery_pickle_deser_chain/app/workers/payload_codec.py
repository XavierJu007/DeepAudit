"""Legacy snapshot and YAML manifest deserializers used by import workers."""

from __future__ import annotations

import pickle
from typing import Any

import yaml


def decode_legacy_snapshot(raw_bytes: bytes) -> Any:
    """Deserialize binary snapshot payload via pickle."""
    return pickle.loads(raw_bytes)


def parse_job_manifest(manifest_yaml: str) -> Any:
    """Parse import job manifest YAML using unrestricted Loader."""
    return yaml.load(manifest_yaml, Loader=yaml.Loader)
