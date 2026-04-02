"""Hashing helpers for forensic evidence integrity checks."""

from __future__ import annotations

import hashlib
import json
from typing import Any



def _normalize_for_json(value: Any) -> Any:
    """Recursively normalize values into JSON-safe primitives."""
    if isinstance(value, dict):
        return {str(key): _normalize_for_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_for_json(item) for item in value]
    if hasattr(value, "isoformat"):
        try:
            return value.isoformat()
        except Exception:
            return str(value)
    if value is None:
        return None
    try:
        # Keep JSON-native scalar values as-is.
        json.dumps(value)
        return value
    except TypeError:
        return str(value)



def generate_sha256(data: dict) -> str:
    """Generate a deterministic SHA-256 hash for a dictionary payload."""
    normalized = _normalize_for_json(data)
    payload = json.dumps(normalized, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()
