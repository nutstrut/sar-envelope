/**
 * JCS (RFC 8785) canonicalization.
 *
 * Thin wrapper around the `canonicalize` npm package so callers depend on
 * one stable entry point regardless of which conformant JCS library backs
 * it.
 */
import jcsCanonicalize from "canonicalize";

/**
 * Return the RFC 8785 JSON Canonicalization Scheme encoding of `value` as
 * a UTF-8 Uint8Array.
 * @param {*} value
 * @returns {Uint8Array}
 */
export function canonicalize(value) {
  const text = jcsCanonicalize(value);
  return new TextEncoder().encode(text);
}
