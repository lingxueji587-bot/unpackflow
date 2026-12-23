"""Decoder steps for the SilverFox / ValleyRAT loader chain.

Each ``Step`` recognises one obfuscation layer in a blob and yields one or more
``Candidate`` payloads together with provenance (offset, parameters).
"""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------
HOST_TAIL_MARKER = bytes.fromhex("2dc4bace4f6afceb")
HOST_TAIL_KEY = b"NYGpuKKiU7?[0kt"

GP_MIN_LEN = 0x0A
GP_MAX_LEN = 0x96
GP_PLAIN_LEN = 1530
GP_SLOT_STRIDE = 0xFF
GP_SLOT_SIZE = 0x100
GP_SLOT_COUNT = 6
GP_KEY = b"dqNXOIWXKRNcFjR"

KEY32 = bytes.fromhex(
    "0cab45c1ce622564c8c22cff925fa44d500d7627209e2f5479154463a9e26d9b"
)

EDGE_MAGIC = b"hx "
EDGE_HDR = 15


# ---------------------------------------------------------------------------
# primitives
# ---------------------------------------------------------------------------
def rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def xor_stream(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    good = sum(1 for b in data if 0x20 <= b < 0x7F or b in (9, 10, 13))
    return good / len(data)


@dataclass
class Candidate:
    offset: int
    payload: bytes
    params: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Step:
    name: str
    description: str
    detect: Callable[[bytes, Dict[str, Any]], List[Candidate]]


# ---------------------------------------------------------------------------
# steps
# ---------------------------------------------------------------------------
def detect_host_tail(data: bytes, opts: Dict[str, Any]) -> List[Candidate]:
    """_pinned host tail: marker then RC4(key); decoded payload is shellcode."""
    out: List[Candidate] = []
    start = 0
    while True:
        i = data.find(HOST_TAIL_MARKER, start)
        if i < 0:
            break
        body = data[i + len(HOST_TAIL_MARKER):]
        if len(body) >= 16:
            out.append(Candidate(i, rc4(HOST_TAIL_KEY, body), {"marker": "host_tail"}))
        start = i + 1
    return out


def detect_image_tail(data: bytes, opts: Dict[str, Any]) -> List[Candidate]:
    """image.* tail metadata: last 5 bytes = [u32 offset][u8 key], key++ XOR."""
    if len(data) < 5 + 64:
        return []
    meta = data[-5:]
    offset = int.from_bytes(meta[:4], "little")
    key = meta[4]
    body = data[:-5]
    if not (0 < offset < len(body)):
        return []
    payload = bytes(b ^ ((key + i) & 0xFF) for i, b in enumerate(body[offset:]))
    if len(payload) < 64:
        return []
    if opts.get("image_tail_magic"):
        want = opts["image_tail_magic"]
        if not payload.startswith(want):
            return []
    return [Candidate(offset, payload, {"key": key, "meta_offset": len(body)})]


def detect_gp(data: bytes, opts: Dict[str, Any]) -> List[Candidate]:
    """gp.dat bootstrap URL block."""
    if len(data) < 1 + GP_MIN_LEN + GP_PLAIN_LEN:
        return []
    n = data[0]
    if not (GP_MIN_LEN <= n <= GP_MAX_LEN):
        return []
    if len(data) != 1 + n + GP_PLAIN_LEN:
        return []
    plain = rc4(GP_KEY, data[1 + n:1 + n + GP_PLAIN_LEN])
    urls: List[str] = []
    for slot in range(GP_SLOT_COUNT):
        raw = plain[slot * GP_SLOT_STRIDE: slot * GP_SLOT_STRIDE + GP_SLOT_SIZE]
        text_b = raw.split(b"\x00", 1)[0]
        try:
            text = text_b.decode("ascii")
        except UnicodeDecodeError:
            continue
        if len(text) >= 12 and text.startswith(("http://", "https://")):
            urls.append(text)
    if not urls:
        return []
    payload = "\n".join(urls).encode("ascii")
    return [Candidate(0, payload, {"n": n, "urls": urls})]


def decode_fdat(blob: bytes) -> Optional[bytes]:
    if len(blob) < 16:
        return None
    n = len(blob) // 4 * 4
    out = bytearray()
    prev = 0
    for i in range(0, n, 4):
        g = blob[i:i + 4]
        out += bytes(b ^ prev for b in g)
        prev = g[3]
    out += blob[n:]
    return bytes(out)


def encode_fdat(plain: bytes) -> bytes:
    n = len(plain) // 4 * 4
    out = bytearray()
    prev = 0
    for i in range(0, n, 4):
        g = plain[i:i + 4]
        c = bytes(b ^ prev for b in g)
        out += c
        prev = c[3]
    out += plain[n:]
    return bytes(out)


def detect_fdat(data: bytes, opts: Dict[str, Any]) -> List[Candidate]:
    dec = decode_fdat(data)
    if dec is None:
        return []
    if b"http" not in dec:
        return []
    strings = re.findall(rb"[\x20-\x7e]{4,}", dec)
    text = dec.decode("latin-1")
    urls = [s for s in strings if s.startswith((b"http://", b"https://"))]
    if not urls:
        return []
    names = [
        s.decode("latin-1")
        for s in strings
        if re.match(rb"^[A-Za-z0-9_.\-]+\.(exe|dll|png|jpg|jpeg|db|txt|log)$", s, re.I)
    ]
    return [Candidate(0, dec, {"urls": [u.decode() for u in urls], "file_names": names,
                               "strings": len(strings)})]


def detect_ehost(data: bytes, opts: Dict[str, Any]) -> List[Candidate]:
    if len(data) < 5:
        return []
    n = int.from_bytes(data[:4], "little")
    if not (1 <= n <= 255) or len(data) != 4 + n:
        return []
    plain = xor_stream(data[4:], KEY32)
    try:
        text = plain.decode("ascii")
    except UnicodeDecodeError:
        return []
    if not text.startswith(("http://", "https://")):
        return []
    return [Candidate(0, plain, {"declared_len": n})]


def _ed25519_verify(digest: bytes, sig: bytes) -> Optional[bool]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except Exception:
        return None
    try:
        pk = Ed25519PublicKey.from_public_bytes(KEY32)
        pk.verify(sig, digest)
        return True
    except InvalidSignature:
        return False
    except Exception:
        return False


def detect_tad(data: bytes, opts: Dict[str, Any]) -> List[Candidate]:
    """/tad response: [len-64 body][64B Ed25519 sig over SHA-256(body)], XOR32."""
    if len(data) < 65:
        return []
    body, sig = data[:-64], data[-64:]
    digest = hashlib.sha256(body).digest()
    verdict = _ed25519_verify(digest, sig)
    plain = xor_stream(body, KEY32)
    if verdict is True:
        return [Candidate(0, plain, {"verified": True, "body_len": len(body)})]
    if opts.get("tad_lenient") and printable_ratio(plain) >= 0.75:
        return [Candidate(0, plain, {"verified": False, "tad_lenient": True,
                                     "body_len": len(body)})]
    if verdict is None:
        # cryptography not installed: fall back to a printable heuristic
        if printable_ratio(plain) >= 0.75:
            return [Candidate(0, plain, {"verified": False, "no_crypto": True,
                                         "body_len": len(body)})]
    return []


def detect_edge(data: bytes, opts: Dict[str, Any]) -> List[Candidate]:
    """Edge named-pipe frame: entire frame is encoded, magic 'hx ' inside.

    encode   b = ((b ^ 0xFC) + 0x31) & 0xFF
    decode   b = ((b + 0xCF) & 0xFF) ^ 0xFC
    header   magic(3) + u32 total + u32 declared_payload_len + u32 flag
    """
    if len(data) < EDGE_HDR:
        return []
    raw = bytes((((b + 0xCF) & 0xFF) ^ 0xFC) for b in data)
    if raw[:len(EDGE_MAGIC)] != EDGE_MAGIC:
        return []
    total, declared, flag = struct.unpack_from("<III", raw, 3)
    if total < EDGE_HDR or total > len(raw):
        return []
    payload = raw[EDGE_HDR:total]
    return [Candidate(EDGE_HDR, payload, {"total": total, "declared": declared,
                                         "flag": flag})]


def detect_pe_carve(data: bytes, opts: Dict[str, Any]) -> List[Candidate]:
    """Carve embedded PE images (MZ + valid PE header) out of a large blob."""
    if len(data) < 4096 or not opts.get("carve"):
        return []
    out: List[Candidate] = []
    start = 0
    limit = opts.get("carve_limit", 32)
    while len(out) < limit:
        i = data.find(b"MZ", start)
        if i < 0:
            break
        info = pe_info(data[i:i + 0x2000]) if i + 0x40 <= len(data) else None
        size = None
        if info is not None:
            size = info.get("carved_size")
        if info and size and 0x200 <= size <= len(data) - i:
            out.append(Candidate(i, data[i:i + size], {"carved": True}))
        start = i + 2
    return out


# ---------------------------------------------------------------------------
# PE helpers
# ---------------------------------------------------------------------------
_MACHINE = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x1C0: "arm"}


def pe_info(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 0x40 or data[:2] != b"MZ":
        return None
    e_lfanew = int.from_bytes(data[0x3C:0x40], "little")
    if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        return None
    machine, nsec, timestamp = struct.unpack_from("<HH I", data, e_lfanew + 4)
    opt_size = struct.unpack_from("<H", data, e_lfanew + 20)[0]
    opt_off = e_lfanew + 24
    if opt_off + 2 > len(data):
        return None
    magic = struct.unpack_from("<H", data, opt_off)[0]
    ep = size_image = None
    if magic == 0x10B and opt_off + 0x90 <= len(data):
        ep = struct.unpack_from("<I", data, opt_off + 0x10)[0]
        size_image = struct.unpack_from("<I", data, opt_off + 0x38)[0]
    elif magic == 0x20B and opt_off + 0x60 <= len(data):
        ep = struct.unpack_from("<I", data, opt_off + 0x10)[0]
        size_image = struct.unpack_from("<I", data, opt_off + 0x38)[0]
    sections = []
    sec_off = opt_off + opt_size
    carved = opt_off + opt_size + nsec * 40
    for k in range(min(nsec, 96)):
        p = sec_off + k * 40
        if p + 40 > len(data):
            break
        name = data[p:p + 8].rstrip(b"\x00").decode("latin-1", "replace")
        vsize, va, raw_size, raw_ptr = struct.unpack_from("<IIII", data, p + 8)
        sections.append({
            "name": name, "va": va, "vsize": vsize,
            "raw_ptr": raw_ptr, "raw_size": raw_size,
        })
        end = raw_ptr + raw_size
        if raw_ptr and raw_size and end > carved:
            carved = end
    return {
        "machine": _MACHINE.get(machine, hex(machine)),
        "timestamp": timestamp,
        "sections": sections,
        "entry_point": ep,
        "size_of_image": size_image,
        "carved_size": carved,
    }


_IOC_URL = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%\-]{4,200}")
_IOC_IP = re.compile(
    rb"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
_IOC_DOMAIN = re.compile(rb"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b")


def iocs_of(data: bytes) -> Dict[str, List[str]]:
    urls = []
    for m in _IOC_URL.finditer(data):
        u = m.group(0).decode("latin-1").rstrip(".,;)'\"")
        if u not in urls and "windows" not in u.lower():
            urls.append(u)
    ips = sorted({m.group(0).decode() for m in _IOC_IP.finditer(data)})
    domains = set()
    for m in _IOC_DOMAIN.finditer(data):
        d = m.group(0).decode("latin-1").lower().strip(".")
        if not re.match(r"^\d+\.\d+\.\d+\.\d+$", d) and d not in domains:
            domains.add(d)
    return {"urls": urls[:200], "ips": ips[:200], "domains": sorted(domains)[:200]}


# ---------------------------------------------------------------------------
# registry
# ---------------------------------------------------------------------------
BUILTIN_STEPS: List[Step] = [
    Step("host_tail", "host tail marker + RC4 shellcode", detect_host_tail),
    Step("image_tail", "image tail metadata + rolling XOR", detect_image_tail),
    Step("gp", "gp.dat RC4 URL slots", detect_gp),
    Step("fdat", "f.dat DWORD-chain XOR string table", detect_fdat),
    Step("ehost", "ehost registry URL value", detect_ehost),
    Step("tad", "/tad Ed25519-signed XOR32 response", detect_tad),
    Step("edge", "Edge named-pipe frame", detect_edge),
    Step("pe_carve", "embedded PE carve (requires --carve)", detect_pe_carve),
]
