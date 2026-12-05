#!/usr/bin/env python3
"""cbom-lite — scan a source tree and emit a CycloneDX-style CBOM JSON.

Stdlib only. Regex-based detection: fast and explainable, but it cannot
tell a real call site from a comment, a string, or a variable name.
See README.md for the honest limits.
"""
import argparse
import json
import os
import re
import sys
import uuid
from datetime import datetime, timezone

VERSION = "1.0.0"
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".tox", ".mypy_cache"}
# shortcut: cap scanned line length — a minified/generated file can carry a
# multi-MB single line; regex over it buys nothing. Revisit if minified
# bundles ever become a real target (they should be scanned via their source).
MAX_LINE = 10_000

# (name, pattern, quantum_vulnerable, replacement)
# Order matters: most specific first. Overlapping spans on a line are
# suppressed in scan_text(), so ML-DSA never also fires DSA, ECDSA never
# also fires DSA, AES-128 never also fires generic AES, etc.
RULES = [
    ("ML-KEM", r"\bML[-\s]?KEM(?:[-\s]?\d+)?\b|\bKyber(?:768|1024)?\b",
     False, "None - already post-quantum (NIST FIPS 203)"),
    ("ML-DSA", r"\bML[-\s]?DSA(?:[-\s]?\d+)?\b|\bDilithium\d?\b",
     False, "None - already post-quantum (NIST FIPS 204)"),
    ("SLH-DSA", r"\bSLH[-\s]?DSA(?:[-\s]?\d+)?\b|\bSPHINCS\+?\b",
     False, "None - already post-quantum (NIST FIPS 205)"),
    ("SHA-256", r"\bSHA[-\s]?256\b",
     False, "None - not Shor-vulnerable; Grover only halves hash preimage strength (still ~128-bit)"),
    ("SHA-384", r"\bSHA[-\s]?384\b",
     False, "None - not Shor-vulnerable; Grover only halves hash preimage strength"),
    ("SHA-512", r"\bSHA[-\s]?512\b",
     False, "None - not Shor-vulnerable; Grover only halves hash preimage strength"),
    ("SHA-2", r"\bSHA[-\s]?2\b",
     False, "None - not Shor-vulnerable; prefer SHA-256 or stronger"),
    ("SHA-1", r"\bSHA[-\s]?1\b",
     True, "SHA-256 or SHA-384 (SHA-1 is also classically broken: collision attacks)"),
    ("MD5", r"\bMD5\b",
     True, "SHA-256 or SHA-384 (MD5 is also classically broken: collision attacks)"),
    ("AES-128", r"\bAES[-\s]?128\b",
     True, "AES-256 (Grover halves effective strength: AES-128 drops to ~64-bit quantum security)"),
    ("AES-256", r"\bAES[-\s]?256\b",
     False, "None - not Shor-vulnerable; Grover halves effective strength to ~128-bit, which remains acceptable"),
    ("AES", r"\bAES(?:[-\s]?192)?\b",
     False, "AES-256 (confirm key size; Grover halves effective strength)"),
    ("ChaCha20", r"\bChaCha20(?:[-\s]?Poly1305)?\b",
     False, "None - not Shor-vulnerable; Grover halves effective strength, 256-bit key remains acceptable"),
    ("3DES", r"\b3DES\b|\bTriple[-\s]?DES\b|\bDES[-\s]?EDE\b",
     True, "AES-256 (3DES is also classically weak/deprecated)"),
    ("DES", r"\bDES\b",
     True, "AES-256 (DES is also classically broken: 56-bit key)"),
    ("Ed25519", r"\bEd25519\b|\bEdDSA\b",
     True, "ML-DSA-65 for signatures (NIST FIPS 204)"),
    ("X25519", r"\bX25519\b|\bCurve25519\b",
     True, "ML-KEM-768 for key establishment (NIST FIPS 203)"),
    ("ECDSA", r"\bECDSA\b",
     True, "ML-DSA-65 for signatures (NIST FIPS 204)"),
    ("ECDH", r"\bECDH\b",
     True, "ML-KEM-768 for key establishment (NIST FIPS 203)"),
    ("RSA", r"\bRSA(?:[-\s]?\d{3,4})?\b",
     True, "ML-KEM-768 for key establishment / ML-DSA-65 for signatures"),
    ("DSA", r"\bDSA\b",
     True, "ML-DSA-65 for signatures (NIST FIPS 204)"),
    ("Diffie-Hellman", r"\bDiffie[-\s]?Hellman\b|\bDHE\b|\bDH\b",
     True, "ML-KEM-768 for key establishment (NIST FIPS 203)"),
]
COMPILED = [(name, re.compile(pat, re.IGNORECASE), vuln, repl)
            for name, pat, vuln, repl in RULES]


def scan_text(text, relpath):
    """Return findings for one file's text: dicts with algorithm/file/line/etc."""
    findings = []
    for lineno, line in enumerate(text.splitlines(), 1):
        claimed = []  # spans already taken by a more specific rule
        probe = line[:MAX_LINE]
        for name, rx, vuln, repl in COMPILED:
            for m in rx.finditer(probe):
                if any(m.start() < end and start < m.end() for start, end in claimed):
                    continue
                claimed.append(m.span())
                findings.append({
                    "algorithm": name,
                    "file": relpath,
                    "line": lineno,
                    "quantum_vulnerable": vuln,
                    "replacement": repl,
                    "evidence": line.strip()[:120],
                })
    return findings


def scan_tree(root):
    """Walk root (deterministically), scanning every non-binary text file."""
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            path = os.path.join(dirpath, fname)
            rel = os.path.relpath(path, root)
            try:
                with open(path, "rb") as fh:
                    raw = fh.read()
            except OSError:
                continue  # unreadable file: skip, never abort the scan
            if b"\x00" in raw[:8192]:
                continue  # shortcut: NUL byte in head = binary; good enough here
            findings.extend(scan_text(raw.decode("utf-8", errors="ignore"), rel))
    findings.sort(key=lambda f: (f["file"], f["line"], f["algorithm"]))
    return findings


def build_bom(root):
    components = []
    for i, f in enumerate(scan_tree(root), 1):
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"cbom-lite:{i}:{f['file']}:{f['line']}:{f['algorithm']}",
            "name": f["algorithm"],
            "cryptoProperties": {"assetType": "algorithm"},
            "properties": [
                {"name": "algorithm", "value": f["algorithm"]},
                {"name": "file", "value": f["file"]},
                {"name": "line", "value": str(f["line"])},
                {"name": "quantum-vulnerable", "value": str(f["quantum_vulnerable"]).lower()},
                {"name": "replacement", "value": f["replacement"]},
                {"name": "evidence", "value": f["evidence"]},
            ],
        })
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": [{"vendor": "cbom-lite", "name": "cbom-lite", "version": VERSION}],
            "component": {"type": "application", "name": os.path.basename(os.path.abspath(root))},
        },
        "components": components,
    }


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cbom_lite", description=__doc__.splitlines()[0])
    ap.add_argument("directory", help="directory tree to scan")
    ap.add_argument("-o", "--output", help="write JSON here instead of stdout")
    args = ap.parse_args(argv)
    if not os.path.isdir(args.directory):
        print(f"error: not a directory: {args.directory}", file=sys.stderr)
        return 2
    text = json.dumps(build_bom(args.directory), indent=2) + "\n"
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
    else:
        try:
            sys.stdout.write(text)
        except BrokenPipeError:  # e.g. `cbom_lite.py . | head` — not an error
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
