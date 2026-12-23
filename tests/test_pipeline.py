import io
import json
import struct
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from unpackflow import cli, steps as S
from unpackflow.pipeline import Pipeline, render_text


def gp_blob(urls):
    plain = bytearray(1530)
    for i, url in enumerate(urls):
        raw = url.encode()
        plain[i * 0xFF:i * 0xFF + len(raw)] = raw
    n = 62
    return bytes([n]) + b"X" * n + S.rc4(S.GP_KEY, bytes(plain))


class TestPipeline(unittest.TestCase):
    def test_gp_tree(self):
        urls = ["https://bootstrap.example.test/a.jpg", "https://bootstrap.example.test/b.jpg"]
        pipe = Pipeline()
        tree = pipe.explore(gp_blob(urls), "gp.dat")
        self.assertEqual(tree.step, "input")
        self.assertEqual(len(tree.children), 1)
        child = tree.children[0]
        self.assertEqual(child.step, "gp")
        self.assertEqual(child.params["urls"], urls)
        self.assertEqual(child.iocs["urls"], urls)

    def test_nested_chain(self):
        inner = b"https://inner.example.test/x.jpg"
        plain = bytearray(256)
        plain[:len(inner)] = inner
        fdat = S.encode_fdat(bytes(plain))
        # host-tail shellcode carries the f.dat blob and must be found.
        blob = S.HOST_TAIL_MARKER + S.rc4(S.HOST_TAIL_KEY, fdat)
        pipe = Pipeline()
        tree = pipe.explore(blob, "sample.bin")
        steps_seen = {n.step for n in tree.walk()}
        self.assertIn("host_tail", steps_seen)
        self.assertIn("fdat", steps_seen)

    def test_tad_requires_lenient(self):
        payload = b"PAYLOAD " * 20
        blob = S.xor_stream(payload, S.KEY32) + b"\x00" * 64
        strict = Pipeline().explore(blob, "tad.bin")
        self.assertNotIn("tad", {n.step for n in strict.walk()})
        lenient = Pipeline(options={"tad_lenient": True}).explore(blob, "tad.bin")
        self.assertIn("tad", {n.step for n in lenient.walk()})

    def test_visited_prevents_loops(self):
        pipe = Pipeline()
        tree = pipe.explore(b"MZ" + b"\x00" * 100, "noise.bin")
        self.assertEqual(tree.children, [])

    def test_out_dir_and_report(self):
        url = "https://bootstrap.example.test/a.jpg"
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "gp.dat"
            src.write_bytes(gp_blob([url]))
            outdir = Path(tmp) / "out"
            report = Path(tmp) / "report.json"
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli.main(["run", str(src), "--out", str(outdir),
                               "--report", str(report), "--json"])
            self.assertEqual(rc, 0)
            doc = json.loads(report.read_text(encoding="utf-8"))
            self.assertEqual(doc["tool"], "unpackflow")
            self.assertEqual(doc["inputs"][0]["name"], "gp.dat")
            self.assertIn(url, json.dumps(doc))
            saved = list(outdir.iterdir())
            self.assertTrue(saved)

    def test_cli_text_and_steps(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli.main(["steps"])
        self.assertEqual(rc, 0)
        self.assertIn("host_tail", buf.getvalue())
        self.assertIn("pe_carve", buf.getvalue())

    def test_render_text(self):
        tree = Pipeline().explore(gp_blob(["https://a.example.test/x.jpg"]), "gp.dat").to_dict()
        text = render_text(tree)
        self.assertIn("gp.dat", text)
        self.assertIn("gp", text)


if __name__ == "__main__":
    unittest.main()
