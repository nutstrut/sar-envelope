"""JCS (RFC 8785) canonicalization.

Thin wrapper around the `jcs` package so callers depend on one stable
entry point (`canonicalize`) regardless of which conformant JCS library
backs it.
"""
from __future__ import annotations

from typing import Any

import jcs as _jcs


def canonicalize(value: Any) -> bytes:
    """Return the RFC 8785 JSON Canonicalization Scheme encoding of `value`.

    `value` must be a JSON-compatible structure (dict/list/str/int/float/
    bool/None). Returns UTF-8 bytes.
    """
    return _jcs.canonicalize(value)
