"""SAR (Settlement Attestation Receipt) portable v0.1 envelope primitives.

Implements exactly four capabilities for the six-field portable signed core
(`task_id_hash, verdict, confidence, reason_code, ts, verifier_kid`):

1. JCS (RFC 8785) canonicalization — `canonicalize`.
2. Deterministic receipt/claim ID derivation — `receipt_id`.
3. Ed25519 signature-input construction — `signing_input`.
4. Key discovery against a published `.well-known/sar-keys.json` registry —
   `parse_key_registry`, `resolve_key`, `fetch_key_registry`.

This package does not verify signatures, run a trust registry, or implement
any issuer-specific extension (e.g. wallet-bound counterparty binding). See
the README for exact scope.
"""

from .canonicalize import canonicalize
from .core import (
    CORE_FIELDS,
    CoreFieldError,
    core_digest,
    extract_core,
    receipt_id,
    signing_input,
)
from .keys import (
    KeyEntry,
    UnknownKeyError,
    UnsupportedAlgorithmError,
    fetch_key_registry,
    parse_key_registry,
    resolve_key,
)

__version__ = "0.1.0"

__all__ = [
    "canonicalize",
    "CORE_FIELDS",
    "CoreFieldError",
    "core_digest",
    "extract_core",
    "receipt_id",
    "signing_input",
    "KeyEntry",
    "UnknownKeyError",
    "UnsupportedAlgorithmError",
    "fetch_key_registry",
    "parse_key_registry",
    "resolve_key",
    "__version__",
]
