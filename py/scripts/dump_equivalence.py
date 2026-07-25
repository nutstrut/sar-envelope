"""Dump canonicalization/receipt_id/signing_input for every fixture core.

Used by ../../scripts/cross_language_equivalence.sh to diff against the JS
implementation's output over the same fixtures.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from sar_envelope import extract_core, receipt_id, signing_input  # noqa: E402

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"

with open(FIXTURES_DIR / "portable-sar-fixtures.json") as f:
    receipts = json.load(f)

out = {}
for name, receipt in receipts.items():
    core = extract_core(receipt)
    out[name] = {
        "receipt_id": receipt_id(core),
        "signing_input_hex": signing_input(core).hex(),
    }

print(json.dumps(out, indent=2, sort_keys=True))
