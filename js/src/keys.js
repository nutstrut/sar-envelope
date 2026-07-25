/**
 * Key discovery against a published `.well-known/sar-keys.json` registry.
 *
 * The registry format is a JWK set: {"keys": [{"kid", "kty", "crv", "x", ...}]}.
 * This module resolves a `kid` to a usable Ed25519 public key and binds
 * the algorithm: only kty === "OKP" and crv === "Ed25519" are recognized.
 * Any other kty/crv combination is treated as an unsupported algorithm,
 * not silently accepted.
 *
 * This module does not implement trust-registry logic (pinning,
 * snapshotting, revocation, or refresh policy) — it only parses and
 * resolves. Callers that need those properties should build them on top
 * of `parseKeyRegistry`.
 */

export const SUPPORTED_KTY = "OKP";
export const SUPPORTED_CRV = "Ed25519";

export class UnknownKeyError extends Error {}
export class UnsupportedAlgorithmError extends Error {}

function base64urlToBytes(str) {
  const pad = (4 - (str.length % 4)) % 4;
  const b64 = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/**
 * Parse a `.well-known/sar-keys.json` document into a Map<kid, KeyEntry>,
 * where KeyEntry = { kid, pubkey: Uint8Array, alg: "Ed25519", raw }.
 *
 * Only entries with kty === "OKP" and crv === "Ed25519" are included.
 * Throws UnsupportedAlgorithmError if an entry declares a kid but an
 * unrecognized kty/crv, since silently skipping it would let a caller
 * believe a key doesn't exist rather than that it exists under an
 * unsupported algorithm binding.
 * @param {object} document
 * @returns {Map<string, {kid: string, pubkey: Uint8Array, alg: string, raw: object}>}
 */
export function parseKeyRegistry(document) {
  const keys = document && document.keys;
  if (!Array.isArray(keys)) {
    throw new Error("registry document must contain a 'keys' list");
  }
  const result = new Map();
  for (const entry of keys) {
    const kid = entry.kid;
    if (!kid) continue;
    const { kty, crv, x } = entry;
    if (kty !== SUPPORTED_KTY || crv !== SUPPORTED_CRV) {
      throw new UnsupportedAlgorithmError(
        `key ${JSON.stringify(kid)} declares kty=${JSON.stringify(kty)} crv=${JSON.stringify(crv)}; ` +
          `only kty=${JSON.stringify(SUPPORTED_KTY)} crv=${JSON.stringify(SUPPORTED_CRV)} is supported`
      );
    }
    if (!x) {
      throw new Error(`key ${JSON.stringify(kid)} is missing required 'x' (public key) field`);
    }
    result.set(kid, { kid, pubkey: base64urlToBytes(x), alg: "Ed25519", raw: entry });
  }
  return result;
}

/**
 * Resolve `kid` to a KeyEntry, throwing UnknownKeyError if absent.
 * @param {Map<string, object>} registry
 * @param {string} kid
 */
export function resolveKey(registry, kid) {
  const entry = registry.get(kid);
  if (!entry) {
    throw new UnknownKeyError(`unknown key id: ${kid}`);
  }
  return entry;
}

/**
 * Fetch and parse a `.well-known/sar-keys.json` registry over HTTPS.
 * Convenience wrapper around `parseKeyRegistry` using the global `fetch`
 * (Node 19+ / browsers). Callers who already have the document (e.g. a
 * pinned snapshot) should call `parseKeyRegistry` directly instead.
 * @param {string} url
 */
export async function fetchKeyRegistry(url = "https://defaultverifier.com/.well-known/sar-keys.json") {
  const response = await fetch(url);
  const document = await response.json();
  return parseKeyRegistry(document);
}
