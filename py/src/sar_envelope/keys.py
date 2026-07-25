"""Key discovery against a published `.well-known/sar-keys.json` registry.

The registry format is a JWK set: `{"keys": [{"kid", "kty", "crv", "x", ...}]}`.
This module resolves a `kid` to a usable Ed25519 public key and binds the
algorithm: only `kty == "OKP"` and `crv == "Ed25519"` are recognized. Any
other `kty`/`crv` combination is treated as an unsupported algorithm, not
silently accepted.

This module does not implement trust-registry logic (pinning, snapshotting,
revocation, or refresh policy) — it only parses and resolves. Callers that
need those properties should build them on top of `parse_key_registry`.
"""
from __future__ import annotations

import base64
import json
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, Mapping


SUPPORTED_KTY = "OKP"
SUPPORTED_CRV = "Ed25519"


class UnknownKeyError(KeyError):
    """Raised when a `kid` is not present in the registry."""


class UnsupportedAlgorithmError(ValueError):
    """Raised when a registry entry's kty/crv is not a recognized Ed25519 binding."""


@dataclass(frozen=True)
class KeyEntry:
    kid: str
    pubkey: bytes  # raw 32-byte Ed25519 public key
    alg: str  # always "Ed25519" for entries this module accepts
    raw: Mapping[str, Any]  # the original JWK entry, for inspection


def _b64url_decode(value: str) -> bytes:
    pad = (4 - (len(value) % 4)) % 4
    return base64.urlsafe_b64decode(value + ("=" * pad))


def parse_key_registry(document: Mapping[str, Any]) -> Dict[str, KeyEntry]:
    """Parse a `.well-known/sar-keys.json` document into `{kid: KeyEntry}`.

    Only entries with `kty == "OKP"` and `crv == "Ed25519"` are included.
    Raises `UnsupportedAlgorithmError` if an entry declares a `kid` but an
    unrecognized kty/crv, since silently skipping it would let a caller
    believe a key doesn't exist rather than that it exists under an
    unsupported algorithm binding.
    """
    keys = document.get("keys")
    if not isinstance(keys, list):
        raise ValueError("registry document must contain a 'keys' list")

    result: Dict[str, KeyEntry] = {}
    for entry in keys:
        kid = entry.get("kid")
        if not kid:
            continue
        kty = entry.get("kty")
        crv = entry.get("crv")
        if kty != SUPPORTED_KTY or crv != SUPPORTED_CRV:
            raise UnsupportedAlgorithmError(
                f"key {kid!r} declares kty={kty!r} crv={crv!r}; only "
                f"kty={SUPPORTED_KTY!r} crv={SUPPORTED_CRV!r} is supported"
            )
        x = entry.get("x")
        if not x:
            raise ValueError(f"key {kid!r} is missing required 'x' (public key) field")
        result[kid] = KeyEntry(kid=kid, pubkey=_b64url_decode(x), alg="Ed25519", raw=entry)
    return result


def resolve_key(registry: Mapping[str, KeyEntry], kid: str) -> KeyEntry:
    """Resolve `kid` to a `KeyEntry`, raising `UnknownKeyError` if absent."""
    try:
        return registry[kid]
    except KeyError as exc:
        raise UnknownKeyError(f"unknown key id: {kid!r}") from exc


def fetch_key_registry(
    url: str = "https://defaultverifier.com/.well-known/sar-keys.json",
    timeout: float = 10.0,
) -> Dict[str, KeyEntry]:
    """Fetch and parse a `.well-known/sar-keys.json` registry over HTTPS.

    Convenience wrapper around `parse_key_registry` using only the
    standard library. Callers who already have the document (e.g. from a
    pinned snapshot) should call `parse_key_registry` directly instead.
    """
    with urllib.request.urlopen(url, timeout=timeout) as response:
        document = json.load(response)
    return parse_key_registry(document)
