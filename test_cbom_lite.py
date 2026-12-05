#!/usr/bin/env python3
"""Tests for cbom_lite. Stdlib unittest; run: python3 test_cbom_lite.py"""
import json
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cbom_lite

HERE = os.path.dirname(os.path.abspath(__file__))


def write(root, rel, content, binary=False):
    path = os.path.join(root, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    mode = "wb" if binary else "w"
    with open(path, mode) as fh:
        fh.write(content)
    return path


def by_algo(findings):
    out = {}
    for f in findings:
        out.setdefault(f["algorithm"], []).append(f)
    return out


class FixtureTree(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        write(self.root, "app.py",
              "from Crypto.PublicKey import RSA\n"
              "import hashlib\n"
              "h = hashlib.md5(b'x')  # MD5\n"
              "key = RSA.generate(2048)\n")
        write(self.root, "web.js",
              "const c = crypto.createCipheriv('aes-256-gcm', k, iv);\n"
              "const s = 'SHA-256';\n")
        write(self.root, "clean.txt", "hello world, no cryptography here\n")
        write(self.root, "modern.go",
              "kem := ML-KEM-768\nsig := ML-DSA-65\nhash := SHA-384\n")
        self.findings = cbom_lite.scan_tree(self.root)
        self.grouped = by_algo(self.findings)

    def tearDown(self):
        self.tmp.cleanup()

    def test_rsa_found_vulnerable_with_replacement(self):
        rsa = self.grouped["RSA"][0]
        self.assertTrue(rsa["quantum_vulnerable"])
        self.assertIn("ML-KEM-768", rsa["replacement"])
        self.assertIn("ML-DSA-65", rsa["replacement"])
        self.assertEqual(rsa["file"], "app.py")
        self.assertEqual(rsa["line"], 1)

    def test_md5_found_once_per_line_not_per_word(self):
        # 'hashlib.md5' and 'MD5' are on the same line but distinct spans;
        # the comment line must yield MD5 findings, none may be invented elsewhere.
        md5_lines = {f["line"] for f in self.grouped["MD5"]}
        self.assertTrue(md5_lines <= {3})
        self.assertTrue(self.grouped["MD5"][0]["quantum_vulnerable"])
        self.assertIn("SHA-256", self.grouped["MD5"][0]["replacement"])

    def test_aes256_and_sha256_not_vulnerable(self):
        self.assertFalse(self.grouped["AES-256"][0]["quantum_vulnerable"])
        self.assertFalse(self.grouped["SHA-256"][0]["quantum_vulnerable"])
        self.assertNotIn("AES", {k for k in self.grouped if k == "AES"},
                         "AES-256 must not also fire generic AES")

    def test_pq_algorithms_not_vulnerable_and_no_shadow_dsa(self):
        self.assertFalse(self.grouped["ML-KEM"][0]["quantum_vulnerable"])
        self.assertFalse(self.grouped["ML-DSA"][0]["quantum_vulnerable"])
        self.assertNotIn("DSA", self.grouped, "ML-DSA must not also fire DSA")
        self.assertNotIn("SHA-2", self.grouped, "SHA-384 must not also fire generic SHA-2")
        self.assertFalse(self.grouped["SHA-384"][0]["quantum_vulnerable"])

    def test_clean_file_produces_no_entries(self):
        self.assertFalse([f for f in self.findings if f["file"] == "clean.txt"])

    def test_bom_top_level_fields_and_component_shape(self):
        bom = cbom_lite.build_bom(self.root)
        json.dumps(bom)  # serialisable == valid JSON payload
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(bom["specVersion"], "1.6")
        self.assertIn("timestamp", bom["metadata"])
        self.assertTrue(bom["components"])
        for c in bom["components"]:
            self.assertEqual(c["type"], "cryptographic-asset")
            props = {p["name"]: p["value"] for p in c["properties"]}
            for key in ("algorithm", "file", "line", "quantum-vulnerable", "replacement"):
                self.assertIn(key, props)
            self.assertIn(props["quantum-vulnerable"], ("true", "false"))


class EdgeCases(unittest.TestCase):
    def scan(self, files):
        with tempfile.TemporaryDirectory() as root:
            for rel, content in files.items():
                binary = isinstance(content, bytes)
                write(root, rel, content, binary=binary)
            return cbom_lite.scan_tree(root)

    def test_empty_dir_and_empty_file(self):
        with tempfile.TemporaryDirectory() as root:
            self.assertEqual(cbom_lite.scan_tree(root), [])
            bom = cbom_lite.build_bom(root)
            self.assertEqual(bom["components"], [])
            self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(self.scan({"empty.py": ""}), [])

    def test_binary_file_skipped_even_with_crypto_bytes(self):
        findings = self.scan({"blob.bin": b"RSA\x00MD5\x00AES-256", "a.py": "x = 'RSA'\n"})
        self.assertEqual({f["file"] for f in findings}, {"a.py"})

    def test_junk_dirs_skipped(self):
        findings = self.scan({
            ".git/config.py": "RSA\n", "__pycache__/x.py": "RSA\n",
            "node_modules/y.js": "RSA\n", ".venv/z.py": "RSA\n",
            "src/ok.py": "RSA\n"})
        self.assertEqual({f["file"] for f in findings},
                         {os.path.join("src", "ok.py")})

    def test_case_variations(self):
        grouped = by_algo(self.scan({"a.txt": "rsa ecdsa sha-1 aes-128 chacha20 ed25519\n"}))
        for name in ("RSA", "ECDSA", "SHA-1", "AES-128", "ChaCha20", "Ed25519"):
            self.assertIn(name, grouped, name)
        self.assertTrue(grouped["AES-128"][0]["quantum_vulnerable"])
        self.assertIn("AES-256", grouped["AES-128"][0]["replacement"])
        self.assertFalse(grouped["ChaCha20"][0]["quantum_vulnerable"])
        self.assertNotIn("ECDH", grouped)
        self.assertNotIn("DSA", grouped, "ECDSA must not also fire DSA")

    def test_full_algorithm_coverage(self):
        text = "\n".join([
            "RSA", "ECDSA", "ECDH", "Ed25519", "X25519", "DSA",
            "Diffie-Hellman", "MD5", "SHA-1", "SHA-256", "AES",
            "ChaCha20", "DES", "3DES", "ML-KEM", "ML-DSA", "SLH-DSA"])
        grouped = by_algo(self.scan({"all.txt": text}))
        for name in ("RSA", "ECDSA", "ECDH", "Ed25519", "X25519", "DSA",
                     "Diffie-Hellman", "MD5", "SHA-1", "SHA-256", "AES",
                     "ChaCha20", "DES", "3DES", "ML-KEM", "ML-DSA", "SLH-DSA"):
            self.assertIn(name, grouped, name)
        for name in ("RSA", "ECDSA", "ECDH", "Ed25519", "X25519", "DSA",
                     "Diffie-Hellman", "MD5", "SHA-1", "DES", "3DES"):
            self.assertTrue(grouped[name][0]["quantum_vulnerable"], name)
        for name in ("SHA-256", "AES", "ChaCha20", "ML-KEM", "ML-DSA", "SLH-DSA"):
            self.assertFalse(grouped[name][0]["quantum_vulnerable"], name)

    def test_word_boundaries_no_false_hits(self):
        # Substrings inside longer words must not fire.
        self.assertEqual(self.scan({"a.txt": "RSVP DESCRIBE MODEST AESOP\n"}), [])

    def test_huge_line_does_not_crash_and_head_is_scanned(self):
        findings = self.scan({"big.txt": "RSA " + "x" * 500_000 + "\n"})
        self.assertEqual([f["algorithm"] for f in findings], ["RSA"])

    def test_line_numbers_are_correct(self):
        findings = self.scan({"a.py": "\n\n\nRSA\n"})
        self.assertEqual(findings[0]["line"], 4)


class Cli(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(HERE, "cbom_lite.py"), *args],
                              capture_output=True, text=True)

    def test_stdout_and_output_file(self):
        with tempfile.TemporaryDirectory() as root:
            write(root, "a.py", "k = RSA\n")
            r = self.run_cli(root)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["bomFormat"], "CycloneDX")
            out = os.path.join(root, "out.json")
            r = self.run_cli(root, "-o", out)
            self.assertEqual(r.returncode, 0, r.stderr)
            with open(out) as fh:
                self.assertEqual(json.load(fh)["components"][0]["name"], "RSA")

    def test_missing_and_file_not_dir_exit_nonzero(self):
        r = self.run_cli("/nonexistent/definitely-not-here")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("not a directory", r.stderr)
        with tempfile.NamedTemporaryFile() as fh:
            self.assertNotEqual(self.run_cli(fh.name).returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
