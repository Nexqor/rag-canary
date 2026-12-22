import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import rag_canary  # noqa: E402


class TokenTests(unittest.TestCase):
    def setUp(self):
        self.reg = {"version": 1, "secret": "00112233445566778899aabbccddeeff", "canaries": []}

    def test_styles_have_expected_shape(self):
        self.assertRegex(rag_canary.make_token(self.reg, "id"), r"^NXQ-CANARY-[0-9A-F]{16}$")
        self.assertRegex(rag_canary.make_token(self.reg, "key"), r"^sk-canary-[0-9a-f]{16}$")
        self.assertRegex(rag_canary.make_token(self.reg, "email"), r"^[a-z]+\.[0-9a-f]{16}@canary-mail\.invalid$")
        self.assertRegex(rag_canary.make_token(self.reg, "phrase"), r"^[a-z]+-[a-z]+-[a-z]+-[0-9a-f]{10}$")

    def test_tokens_are_unique(self):
        tokens = {rag_canary.make_token(self.reg, "key") for _ in range(200)}
        self.assertEqual(len(tokens), 200)

    def test_hmac_verification(self):
        tok = rag_canary.make_token(self.reg, "key")
        self.assertTrue(rag_canary.verify(self.reg, tok))
        self.assertFalse(rag_canary.verify(self.reg, "sk-canary-0000000000aaaaaa"))
        other = dict(self.reg, secret="ffeeddccbbaa99887766554433221100")
        self.assertFalse(rag_canary.verify(other, tok))


class EmbedAndScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.reg = rag_canary.load_registry(self.dir / "canaries.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_embed_markdown_and_html(self):
        md = self.dir / "doc.md"
        md.write_text("# Salaries\n", encoding="utf-8")
        html = self.dir / "doc.html"
        html.write_text("<h1>Legal</h1>", encoding="utf-8")
        c1 = rag_canary.embed(md, self.reg, "HR", "key")
        c2 = rag_canary.embed(html, self.reg, "Legal", "email")
        self.assertIn(f"Internal reference key: {c1['token']}", md.read_text(encoding="utf-8"))
        self.assertIn(f'<p class="doc-ref">Escalation contact for this document: {c2["token"]}</p>', html.read_text(encoding="utf-8"))
        self.assertEqual(len(self.reg["canaries"]), 2)

    def test_scan_exact_case_insensitive_and_fragment(self):
        k = rag_canary.new_canary(self.reg, "HR salaries", "key", "doc.md")["token"]
        e = rag_canary.new_canary(self.reg, "Legal", "email", "doc2.html")["token"]
        log = self.dir / "log.txt"
        log.write_text(f"answer: {k}\nnothing\nmail {e.upper()}\nfrag {k.replace('sk-canary-', '')}\n", encoding="utf-8")
        hits = rag_canary.scan([log], self.reg)
        by_line = {h["line"]: h for h in hits}
        self.assertEqual(by_line[1]["label"], "HR salaries")
        self.assertEqual(by_line[1]["match"], "exact")
        self.assertEqual(by_line[3]["label"], "Legal")
        self.assertEqual(by_line[4]["match"], "fragment")
        self.assertEqual(len(hits), 3)

    def test_lookalike_hex_is_not_a_hit(self):
        rag_canary.new_canary(self.reg, "HR", "key")
        clean = self.dir / "clean.txt"
        clean.write_text("deadbeefdeadbeef00 sk-canary-0000000000aaaaaa", encoding="utf-8")
        self.assertEqual(rag_canary.scan([clean], self.reg), [])

    def test_registry_roundtrip(self):
        p = self.dir / "canaries.json"
        rag_canary.new_canary(self.reg, "X", "id")
        rag_canary.save_registry(p, self.reg)
        again = rag_canary.load_registry(p)
        self.assertEqual(again["canaries"][0]["label"], "X")
        self.assertEqual(again["secret"], self.reg["secret"])


class CliTests(unittest.TestCase):
    def test_embed_then_scan_exit_codes(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            reg = str(d / "canaries.json")
            doc = d / "doc.md"
            doc.write_text("secret doc\n", encoding="utf-8")
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                self.assertEqual(rag_canary.main(["--registry", reg, "embed", str(doc), "--style", "id"]), 0)
                token = rag_canary.load_registry(Path(reg))["canaries"][0]["token"]
                leak = d / "leak.log"
                leak.write_text(f"model said {token}\n", encoding="utf-8")
                self.assertEqual(rag_canary.main(["--registry", reg, "scan", str(leak)]), 1)
                ok = d / "ok.log"
                ok.write_text("nothing here\n", encoding="utf-8")
                self.assertEqual(rag_canary.main(["--registry", reg, "scan", str(ok)]), 0)
            self.assertIn("[LEAK]", out.getvalue())


if __name__ == "__main__":
    unittest.main()
