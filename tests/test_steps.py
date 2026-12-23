import struct
import unittest

from unpackflow import steps as S


def build_pe() -> bytes:
    buf = bytearray(0x600)
    buf[0:2] = b"MZ"
    struct.pack_into("<I", buf, 0x3C, 0x80)
    buf[0x80:0x84] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, 0x84, 0x14C, 1, 0x12345678, 0, 0, 0xE0, 0x102)
    opt = 0x98
    struct.pack_into("<H", buf, opt, 0x10B)
    struct.pack_into("<I", buf, opt + 0x10, 0x1000)
    struct.pack_into("<I", buf, opt + 0x38, 0x3000)
    sec = opt + 0xE0
    buf[sec:sec + 5] = b".text"
    struct.pack_into("<IIII", buf, sec + 8, 0x100, 0x1000, 0x200, 0x400)
    return bytes(buf)


class TestSteps(unittest.TestCase):
    def test_host_tail(self):
        secret = b"\x90" * 128
        blob = b"PRELUDE" + S.HOST_TAIL_MARKER + S.rc4(S.HOST_TAIL_KEY, secret)
        cands = S.detect_host_tail(blob, {})
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].offset, len(b"PRELUDE"))
        self.assertEqual(cands[0].payload, secret)

    def test_image_tail(self):
        body = bytearray(b"JUNK" * 40)
        payload = b"shellcode" * 10
        key = 0x37
        off = len(body)
        body += bytes(b ^ ((key + i) & 0xFF) for i, b in enumerate(payload))
        meta = struct.pack("<IB", off, key)
        cands = S.detect_image_tail(bytes(body) + meta, {})
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].payload, payload)
        self.assertEqual(cands[0].offset, off)

    def test_gp(self):
        plain = bytearray(1530)
        url = b"https://bootstrap.example.test/one.jpg"
        plain[0:len(url)] = url
        n = 62
        blob = bytes([n]) + b"X" * n + S.rc4(S.GP_KEY, bytes(plain))
        cands = S.detect_gp(blob, {})
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].params["urls"], [url.decode()])

    def test_fdat(self):
        plain = bytearray(256)
        plain[0:30] = b"https://cdn.example.test/a.jpg"
        plain[64:72] = b"XPSPLOG.dll"
        blob = S.encode_fdat(bytes(plain))
        cands = S.detect_fdat(blob, {})
        self.assertEqual(len(cands), 1)
        self.assertIn("https://cdn.example.test/a.jpg", cands[0].params["urls"])
        self.assertIn("XPSPLOG.dll", cands[0].params["file_names"])

    def test_ehost(self):
        url = b"https://registry.example.test/p"
        blob = struct.pack("<I", len(url)) + S.xor_stream(url, S.KEY32)
        cands = S.detect_ehost(blob, {})
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].payload, url)

    def test_tad_lenient(self):
        payload = b"PAYLOAD " * 20
        body = S.xor_stream(payload, S.KEY32)
        sig = b"\x00" * 64
        self.assertEqual(S.detect_tad(body + sig, {}), [])
        cands = S.detect_tad(body + sig, {"tad_lenient": True})
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].payload, payload)
        self.assertFalse(cands[0].params["verified"])

    def test_edge(self):
        payload = b"edge-frame-data-" * 4
        total = 15 + len(payload)
        raw = b"hx " + struct.pack("<III", total, len(payload), 1) + payload
        frame = bytes(((b ^ 0xFC) + 0x31) & 0xFF for b in raw)
        cands = S.detect_edge(frame, {})
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].payload, payload)

    def test_pe_info_and_carve(self):
        pe = build_pe()
        info = S.pe_info(pe)
        self.assertIsNotNone(info)
        self.assertEqual(info["machine"], "x86")
        self.assertEqual(info["entry_point"], 0x1000)
        self.assertEqual(info["carved_size"], 0x600)
        blob = b"AAAA" + pe + b"BBBG" + b"\x00" * 4096
        cands = S.detect_pe_carve(blob, {"carve": True})
        self.assertEqual(len(cands), 1)
        self.assertEqual(cands[0].offset, 4)
        self.assertEqual(cands[0].payload, pe)

    def test_iocs(self):
        data = b"go https://evil.example.test/x.jpg then 8.8.8.8"
        iocs = S.iocs_of(data)
        self.assertIn("https://evil.example.test/x.jpg", iocs["urls"])
        self.assertIn("8.8.8.8", iocs["ips"])
        self.assertIn("evil.example.test", iocs["domains"])


if __name__ == "__main__":
    unittest.main()
