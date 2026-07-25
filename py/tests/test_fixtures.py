"""Conformance tests: sar_envelope must reproduce the published fixture corpus.

Fixture source: default-settlement-verifier/portable/fixtures/ (the canonical
Portable SAR v0.1 conformance corpus). Copied verbatim into ../fixtures/.
"""
import json
from pathlib import Path

import pytest

from sar_envelope import (
    CORE_FIELDS,
    CoreFieldError,
    UnknownKeyError,
    UnsupportedAlgorithmError,
    extract_core,
    parse_key_registry,
    receipt_id,
    resolve_key,
    signing_input,
)

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"

with open(FIXTURES_DIR / "portable-sar-fixtures.json") as f:
    RECEIPT_FIXTURES = json.load(f)

with open(FIXTURES_DIR / "portable-sar-fixture-keys.json") as f:
    FIXTURE_KEY_POLICY = json.load(f)

with open(FIXTURES_DIR / "sample-well-known-sar-keys.json") as f:
    WELL_KNOWN_REGISTRY = json.load(f)

# Fixtures whose six-field core hashes to their declared receipt_id.
# The rest are deliberately-invalid verifier test cases (tampered core,
# wallet-bound envelopes with a different core, etc.) and are asserted
# to NOT match, proving this isn't a trivial pass-through.
EXPECTED_MATCH = {
    "01_valid_portable": True,
    "02_unsigned_counterparty": True,
    "03_with_ext": True,
    "04_tampered_signed_field": False,
    "05_substituted_unsigned_metadata": True,
    "05b_stripped_unsigned_metadata": True,
    "06_unknown_key": True,
    "07_spoofed_key": True,
    "08_invalid_signature": True,
    "09_malformed_version": True,
    "09b_malformed_alg": True,
    "10_valid_walletbound_native": False,
    "11_walletbound_presented_as_portable": False,
    "12_metadata_grafted_walletbound": False,
    "13_portable_presented_as_walletbound_boundary_case": True,
    "14_ambiguous_envelope": True,
}


@pytest.mark.parametrize("name", sorted(EXPECTED_MATCH))
def test_receipt_id_matches_fixture_where_expected(name):
    receipt = RECEIPT_FIXTURES[name]
    core = extract_core(receipt)
    computed = receipt_id(core)
    should_match = EXPECTED_MATCH[name]
    if should_match:
        assert computed == receipt["receipt_id"], name
    else:
        assert computed != receipt["receipt_id"], name


def test_signing_input_is_digest_bytes_matching_receipt_id():
    receipt = RECEIPT_FIXTURES["01_valid_portable"]
    core = extract_core(receipt)
    digest = signing_input(core)
    assert isinstance(digest, bytes)
    assert len(digest) == 32
    assert receipt["receipt_id"] == "sha256:" + digest.hex()


def test_extract_core_rejects_missing_field():
    receipt = dict(RECEIPT_FIXTURES["01_valid_portable"])
    del receipt["verifier_kid"]
    with pytest.raises(CoreFieldError):
        extract_core(receipt)


def test_extract_core_drops_counterparty_and_ext():
    receipt = RECEIPT_FIXTURES["03_with_ext"]
    core = extract_core(receipt)
    assert set(core.keys()) == set(CORE_FIELDS)
    assert "_ext" not in core
    assert "counterparty" not in core


def test_key_registry_parses_well_known_format():
    registry = parse_key_registry(WELL_KNOWN_REGISTRY)
    assert "sar-prod-ed25519-01" in registry
    entry = resolve_key(registry, "sar-prod-ed25519-01")
    assert entry.alg == "Ed25519"
    assert len(entry.pubkey) == 32


def test_key_registry_unknown_kid_raises():
    registry = parse_key_registry(WELL_KNOWN_REGISTRY)
    with pytest.raises(UnknownKeyError):
        resolve_key(registry, "does-not-exist")


def test_key_registry_rejects_unsupported_algorithm():
    bad_doc = {"keys": [{"kid": "bad-1", "kty": "RSA", "crv": None, "x": "abc"}]}
    with pytest.raises(UnsupportedAlgorithmError):
        parse_key_registry(bad_doc)
