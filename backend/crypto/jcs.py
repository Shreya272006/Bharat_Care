"""Deterministic JSON Canonicalization (RFC 8785 subset)."""

import json
from typing import Any


def canonicalize_json(obj: Any) -> bytes:
    """Serialize a Python object into deterministic sorted-key UTF-8 JSON bytes."""
    serialized = json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return serialized.encode("utf-8")
