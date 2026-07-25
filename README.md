# sar-envelope

Minimal envelope primitives for the portable SAR v0.1 signed core
(JCS canonicalization, receipt ID derivation, Ed25519 signature-input
construction, `.well-known/sar-keys.json` key discovery), published
separately for Python and JS:

- [`py/`](py/) — `pip install sar-envelope`
- [`js/`](js/) — `npm install sar-envelope`

Both implementations are tested against the same conformance fixture
corpus and produce byte-identical output (see
`scripts/cross_language_equivalence.sh`).

See each package's README for the full scope statement, install
instructions, and a minimal working example.
