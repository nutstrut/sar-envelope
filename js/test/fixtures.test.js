import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import {
  CORE_FIELDS,
  CoreFieldError,
  UnknownKeyError,
  UnsupportedAlgorithmError,
  extractCore,
  parseKeyRegistry,
  receiptId,
  resolveKey,
  signingInput,
} from "../src/index.js";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixturesDir = path.join(here, "..", "fixtures");

const RECEIPT_FIXTURES = JSON.parse(
  readFileSync(path.join(fixturesDir, "portable-sar-fixtures.json"), "utf8")
);
const WELL_KNOWN_REGISTRY = JSON.parse(
  readFileSync(path.join(fixturesDir, "sample-well-known-sar-keys.json"), "utf8")
);

// Same expectation table as the Python suite (tests/test_fixtures.py) —
// fixtures whose six-field core hashes to their declared receipt_id, and
// the deliberately-invalid ones that must NOT match.
const EXPECTED_MATCH = {
  "01_valid_portable": true,
  "02_unsigned_counterparty": true,
  "03_with_ext": true,
  "04_tampered_signed_field": false,
  "05_substituted_unsigned_metadata": true,
  "05b_stripped_unsigned_metadata": true,
  "06_unknown_key": true,
  "07_spoofed_key": true,
  "08_invalid_signature": true,
  "09_malformed_version": true,
  "09b_malformed_alg": true,
  "10_valid_walletbound_native": false,
  "11_walletbound_presented_as_portable": false,
  "12_metadata_grafted_walletbound": false,
  "13_portable_presented_as_walletbound_boundary_case": true,
  "14_ambiguous_envelope": true,
};

for (const [name, shouldMatch] of Object.entries(EXPECTED_MATCH)) {
  test(`receiptId matches fixture where expected: ${name}`, async () => {
    const receipt = RECEIPT_FIXTURES[name];
    const core = extractCore(receipt);
    const computed = await receiptId(core);
    if (shouldMatch) {
      assert.equal(computed, receipt.receipt_id);
    } else {
      assert.notEqual(computed, receipt.receipt_id);
    }
  });
}

test("signingInput is digest bytes matching receiptId", async () => {
  const receipt = RECEIPT_FIXTURES["01_valid_portable"];
  const core = extractCore(receipt);
  const digest = await signingInput(core);
  assert.ok(digest instanceof Uint8Array);
  assert.equal(digest.length, 32);
  const hex = Buffer.from(digest).toString("hex");
  assert.equal(receipt.receipt_id, "sha256:" + hex);
});

test("extractCore rejects missing field", () => {
  const receipt = { ...RECEIPT_FIXTURES["01_valid_portable"] };
  delete receipt.verifier_kid;
  assert.throws(() => extractCore(receipt), CoreFieldError);
});

test("extractCore drops counterparty and _ext", () => {
  const receipt = RECEIPT_FIXTURES["03_with_ext"];
  const core = extractCore(receipt);
  assert.deepEqual(Object.keys(core).sort(), [...CORE_FIELDS].sort());
  assert.ok(!("_ext" in core));
  assert.ok(!("counterparty" in core));
});

test("key registry parses well-known format", () => {
  const registry = parseKeyRegistry(WELL_KNOWN_REGISTRY);
  assert.ok(registry.has("sar-prod-ed25519-01"));
  const entry = resolveKey(registry, "sar-prod-ed25519-01");
  assert.equal(entry.alg, "Ed25519");
  assert.equal(entry.pubkey.length, 32);
});

test("key registry unknown kid throws", () => {
  const registry = parseKeyRegistry(WELL_KNOWN_REGISTRY);
  assert.throws(() => resolveKey(registry, "does-not-exist"), UnknownKeyError);
});

test("key registry rejects unsupported algorithm", () => {
  const badDoc = { keys: [{ kid: "bad-1", kty: "RSA", crv: null, x: "abc" }] };
  assert.throws(() => parseKeyRegistry(badDoc), UnsupportedAlgorithmError);
});
