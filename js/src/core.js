/**
 * Receipt ID derivation and Ed25519 signature-input construction.
 *
 * The portable SAR v0.1 signed core is exactly six fields:
 *
 *   task_id_hash, verdict, confidence, reason_code, ts, verifier_kid
 *
 * `receiptId` and `signingInput` are two views of the same underlying
 * value: sha256(JCS(core)). `receiptId` hex-encodes it with a `sha256:`
 * prefix; `signingInput` returns the raw 32 digest bytes that an Ed25519
 * private key signs directly (this profile signs the digest, not the raw
 * canonical bytes).
 *
 * `counterparty` and any `_ext` metadata are never part of this core.
 * That is an issuer-specific extension of Default Settlement's
 * wallet-bound profile, not the portable v0.1 contract this package
 * implements.
 */
import { canonicalize } from "./canonicalize.js";

export const CORE_FIELDS = Object.freeze([
  "task_id_hash",
  "verdict",
  "confidence",
  "reason_code",
  "ts",
  "verifier_kid",
]);

export class CoreFieldError extends Error {}

/**
 * Pull exactly the six signed-core fields out of a full receipt object.
 * Throws CoreFieldError if any of the six fields is missing.
 * @param {object} receipt
 * @returns {object}
 */
export function extractCore(receipt) {
  const missing = CORE_FIELDS.filter((f) => !(f in receipt));
  if (missing.length) {
    throw new CoreFieldError(`receipt is missing required core field(s): ${missing.join(", ")}`);
  }
  const core = {};
  for (const f of CORE_FIELDS) core[f] = receipt[f];
  return core;
}

function bytesToHex(bytes) {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Return sha256(JCS(core)) as raw 32 bytes (Uint8Array).
 * @param {object} core
 * @returns {Promise<Uint8Array>}
 */
export async function coreDigest(core) {
  const keys = Object.keys(core);
  const extra = keys.filter((k) => !CORE_FIELDS.includes(k));
  if (extra.length) {
    throw new CoreFieldError(`core contains non-core field(s): ${extra.sort().join(", ")}`);
  }
  const missing = CORE_FIELDS.filter((f) => !(f in core));
  if (missing.length) {
    throw new CoreFieldError(`core is missing required field(s): ${missing.join(", ")}`);
  }
  const canonical = canonicalize(core);
  const digest = await crypto.subtle.digest("SHA-256", canonical);
  return new Uint8Array(digest);
}

/**
 * Return the deterministic receipt ID: 'sha256:' + hex(coreDigest(core)).
 * @param {object} core
 * @returns {Promise<string>}
 */
export async function receiptId(core) {
  const digest = await coreDigest(core);
  return "sha256:" + bytesToHex(digest);
}

/**
 * Return the exact bytes an Ed25519 key signs for this core: the 32-byte
 * sha256 digest of the JCS-canonicalized core (the same value `receiptId`
 * hex-encodes), not the raw canonical JSON bytes.
 * @param {object} core
 * @returns {Promise<Uint8Array>}
 */
export async function signingInput(core) {
  return coreDigest(core);
}
