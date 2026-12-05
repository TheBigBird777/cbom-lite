# cbom-lite

A tiny, stdlib-only scanner that walks a source tree and emits a
**CBOM (cryptography bill of materials)** in CycloneDX-flavoured JSON:
every place your code mentions a cryptographic algorithm, where it is,
whether a cryptographically relevant quantum computer would break it,
and what NIST post-quantum replacement to plan for.

One file, no dependencies, Python 3.10+.

## Usage

```bash
# Print the CBOM for a project to stdout
python3 cbom_lite.py /path/to/project

# Write it to a file instead
python3 cbom_lite.py /path/to/project -o cbom.json

# Pipe it somewhere useful
python3 cbom_lite.py ./src | python3 -c \
  "import json,sys; print(len(json.load(sys.stdin)['components']), 'crypto assets')"
```

Exit status is `0` on success and `2` (with a message on stderr) if the
argument is not a directory. Unreadable files are skipped, never fatal.
Binary files (NUL byte in the first 8 KB) and junk directories
(`.git`, `__pycache__`, `node_modules`, `.venv`, `venv`, `.tox`,
`.mypy_cache`) are skipped. Output order is deterministic:
sorted by file, then line, then algorithm.

## Example

Given `app.py`:

```python
from Crypto.PublicKey import RSA
import hashlib
h = hashlib.md5(b'x')
```

and `web.js`:

```js
const c = crypto.createCipheriv('aes-256-gcm', k, iv);
```

`python3 cbom_lite.py .` prints (UUID and timestamp vary per run;
abbreviated here only in the `tools` block — the components are verbatim):

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.6",
  "serialNumber": "urn:uuid:acba3f35-e10e-41ba-a5af-efd9e2560c57",
  "version": 1,
  "metadata": {
    "timestamp": "2026-12-05T05:03:08Z",
    "tools": [{"vendor": "cbom-lite", "name": "cbom-lite", "version": "1.0.0"}],
    "component": {"type": "application", "name": "cbom-demo"}
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "cbom-lite:1:app.py:1:RSA",
      "name": "RSA",
      "cryptoProperties": {"assetType": "algorithm"},
      "properties": [
        {"name": "algorithm", "value": "RSA"},
        {"name": "file", "value": "app.py"},
        {"name": "line", "value": "1"},
        {"name": "quantum-vulnerable", "value": "true"},
        {"name": "replacement", "value": "ML-KEM-768 for key establishment / ML-DSA-65 for signatures"},
        {"name": "evidence", "value": "from Crypto.PublicKey import RSA"}
      ]
    },
    {
      "type": "cryptographic-asset",
      "bom-ref": "cbom-lite:3:web.js:1:AES-256",
      "name": "AES-256",
      "cryptoProperties": {"assetType": "algorithm"},
      "properties": [
        {"name": "algorithm", "value": "AES-256"},
        {"name": "file", "value": "web.js"},
        {"name": "line", "value": "1"},
        {"name": "quantum-vulnerable", "value": "false"},
        {"name": "replacement", "value": "None - not Shor-vulnerable; Grover halves effective strength to ~128-bit, which remains acceptable"},
        {"name": "evidence", "value": "const c = crypto.createCipheriv('aes-256-gcm', k, iv);"}
      ]
    }
  ]
}
```

(The MD5 finding on `app.py` line 3 is omitted above for brevity; run
the example yourself to see all three components.)

## What it detects

Matching is case-insensitive and word-bounded, most specific rule first,
so `ML-DSA` does not also fire `DSA`, `ECDSA` does not also fire `DSA`,
and `AES-128` does not also fire generic `AES`.

| Algorithm | Quantum-vulnerable? | Replacement / note |
|---|---|---|
| RSA | Yes (Shor) | ML-KEM-768 (key establishment) / ML-DSA-65 (signatures) |
| ECDSA, DSA, Ed25519 / EdDSA | Yes (Shor) | ML-DSA-65 (FIPS 204) |
| ECDH, X25519 / Curve25519, Diffie-Hellman / DHE / DH | Yes (Shor) | ML-KEM-768 (FIPS 203) |
| MD5, SHA-1 | Yes — and classically broken | SHA-256 or SHA-384 |
| DES, 3DES | Yes — and classically weak | AES-256 |
| AES-128 | Yes (Grover → ~64-bit) | AES-256 |
| AES-256, AES (generic), ChaCha20 | No (not Shor-vulnerable) | None; Grover halves effective strength, 256-bit keys remain acceptable |
| SHA-256 / SHA-384 / SHA-512 / SHA-2 | No | None; remains acceptable |
| ML-KEM, ML-DSA, SLH-DSA (incl. Kyber / Dilithium / SPHINCS+) | No | Already post-quantum (FIPS 203 / 204 / 205) |

## Output format

Top level: `bomFormat: "CycloneDX"`, `specVersion: "1.6"`, a UUID
`serialNumber`, `metadata` (UTC timestamp, tool, scanned root name), and
`components`. Each component is `type: "cryptographic-asset"` with a
`bom-ref`, the algorithm as `name`, and `properties` carrying
`algorithm`, `file` (relative path), `line`, `quantum-vulnerable`
(`"true"`/`"false"`), `replacement`, and a short `evidence` excerpt
(first 120 characters of the matched line).

## Honest limits

- **This is a subset of CycloneDX, not full schema compliance.** It uses
  CycloneDX field names and shape so other tools can read the broad
  strokes, but it does not implement the full CBOM profile
  (`algorithmProperties`, certificates, protocols, related assets, …)
  and has not been validated against the official schema.
- **Regex detection has false positives and false negatives.** A comment
  saying "we removed RSA" is reported. Crypto invoked through a wrapper,
  a config file, a constant, or a library default is missed. Treat the
  output as a triage list for a human, not an inventory of record.
- **Not a certified CBOM tool.** Do not present its output as compliance
  evidence (e.g. for a formal migration audit) without independent review.
- Key sizes are only recognised when written next to the algorithm name
  (`AES-128`, `RSA-2048`); `RSA.generate(2048)` alone reports plain `RSA`.
- Lines are scanned up to 10,000 characters; longer (minified) lines are
  truncated, which can miss findings buried deep in a bundle.

## Tests

```bash
python3 test_cbom_lite.py
```

16 tests (stdlib `unittest`, plain run — no pytest needed) covering the
fixture tree, every algorithm in the table, overlap suppression
(ML-DSA ≠ DSA), case variations, word-boundary false hits, binary files,
junk directories, empty directories/files, a 500 KB single line, line
numbers, and the CLI (stdout, `-o`, missing / non-directory arguments).

## License

MIT — see `LICENSE`.

## Support

If this project saved you time, you can support its development on Ko-fi: https://ko-fi.com/shirebound
