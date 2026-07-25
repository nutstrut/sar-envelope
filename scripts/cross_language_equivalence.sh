#!/usr/bin/env bash
# Cross-language equivalence check: sar-envelope (Python) and sar-envelope
# (JS) must produce byte-identical receipt_id and signing_input for every
# fixture in the shared conformance corpus.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PY_VENV="${SAR_ENVELOPE_PY_VENV:-/tmp/sar-venv-dev}"

PY_OUT="$(mktemp)"
JS_OUT="$(mktemp)"
trap 'rm -f "$PY_OUT" "$JS_OUT"' EXIT

"$PY_VENV/bin/python" "$ROOT/py/scripts/dump_equivalence.py" | python3 -m json.tool --sort-keys > "$PY_OUT"
node "$ROOT/js/scripts/dump_equivalence.js" | python3 -m json.tool --sort-keys > "$JS_OUT"

if diff -u "$PY_OUT" "$JS_OUT"; then
  echo "OK: Python and JS produce identical receipt_id/signing_input for all fixtures"
else
  echo "MISMATCH: Python and JS diverge (see diff above)" >&2
  exit 1
fi
