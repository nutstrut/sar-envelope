"""Receipt ID derivation and Ed25519 signature-input construction.

The portable SAR v0.1 signed core is exactly six fields:

    task_id_hash, verdict, confidence, reason_code, ts, verifier_kid

`receipt_id` and `signing_input` are two views of the same underlying
value: `sha256(JCS(core))`. `receipt_id` hex-encodes it with a `sha256:`
prefix; `signing_input` returns the raw 32 digest bytes that an Ed25519
private key signs directly (this profile signs the digest, not the raw
canonical bytes).

`counterparty` and any `_ext` metadata are never part of this core. That
is an issuer-specific extension of Default Settlement's wallet-bound
profile, not the portable v0.1 contract this package implements.
"""
from __future__ import annotations

import hashlib
from typing import Any, Mapping

from .canonicalize import canonicalize

CORE_FIELDS = (
    "task_id_hash",
    "verdict",
    "confidence",
    "reason_code",
    "ts",
    "verifier_kid",
)


class CoreFieldError(ValueError):
    """Raised when a receipt/core mapping is missing a required field."""


def extract_core(receipt: Mapping[str, Any]) -> dict:
    """Pull exactly the six signed-core fields out of a full receipt object.

    Raises `CoreFieldError` if any of the six fields is missing. Ignores
    any other field present on `receipt` (e.g. `receipt_id`, `sig`,
    `counterparty`, `_ext`) — those are envelope or unsigned metadata,
    not part of the signed core.
    """
    missing = [f for f in CORE_FIELDS if f not in receipt]
    if missing:
        raise CoreFieldError(f"receipt is missing required core field(s): {missing}")
    return {k: receipt[k] for k in CORE_FIELDS}


def core_digest(core: Mapping[str, Any]) -> bytes:
    """Return sha256(JCS(core)) as raw 32 bytes.

    `core` must contain exactly the six `CORE_FIELDS` (extra keys are
    rejected to avoid silently signing/deriving over the wrong field set —
    use `extract_core` first if you have a full receipt envelope).
    """
    extra = set(core.keys()) - set(CORE_FIELDS)
    if extra:
        raise CoreFieldError(f"core contains non-core field(s): {sorted(extra)}")
    missing = [f for f in CORE_FIELDS if f not in core]
    if missing:
        raise CoreFieldError(f"core is missing required field(s): {missing}")
    canonical = canonicalize(core)
    return hashlib.sha256(canonical).digest()


def receipt_id(core: Mapping[str, Any]) -> str:
    """Return the deterministic receipt ID: 'sha256:' + hex(core_digest(core))."""
    return "sha256:" + core_digest(core).hex()


def signing_input(core: Mapping[str, Any]) -> bytes:
    """Return the exact bytes an Ed25519 key signs for this core.

    Under the portable SAR v0.1 profile this is the 32-byte sha256 digest
    of the JCS-canonicalized core (the same value `receipt_id` hex-encodes),
    not the raw canonical JSON bytes.
    """
    return core_digest(core)
