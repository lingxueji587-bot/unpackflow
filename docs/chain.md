# SilverFox loader chain, as implemented by unpackflow

```
host PE ──► host_tail (marker + RC4) ──► image_tail (offset [+u8 key, key++]) ──► drop blob
                                                                                  │
                    ┌─────────────────────────────────────────────────────────────┤
                    │                                                             │
               gp.dat (RC4 URL slots)                                    f.dat (DWORD-chain XOR)
                    │                                                             │
                    └──────────────► decoded config strings / URLs ◄──────────────┘
                                                                                  │
                                                                    ehost (KEY32 XOR, registry)
                                                                                  │
                                                                    /tad (Ed25519 + KEY32 XOR)
                                                                                  │
                                                                    Edge frames ('hx ' protocol)
```

Every arrow is one `Step` in `unpackflow.steps`; each child artifact records the
producing step, the offset inside its parent and the decode parameters.

## Steps

| step | recognises | decode | output |
|---|---|---|---|
| `host_tail` | marker `2D C4 BA CE 4F 6A FC EB` | RC4, key `NYGpuKKiU7?[0kt` | shellcode payload |
| `image_tail` | last 5 bytes `[u32 off][u8 key]` | XOR with key++, starting at `off` | shellcode / second stage |
| `gp` | `1+n+1530` bytes, `n` in 10..150 | RC4 key `dqNXOIWXKRNcFjR` | newline-joined bootstrap URLs |
| `fdat` | length >= 16, `http` in the decoded text | DWORD-chain XOR (prev ciphertext byte) | decoded string table |
| `ehost` | `[u32 len][len bytes]`, `1..255` | XOR `KEY32` | registry URL |
| `tad` | length >= 65 | Ed25519 verify over SHA-256(body) with `KEY32`, then XOR `KEY32` | command response |
| `edge` | whole-frame encoding with `hx ` magic | `b = ((b + 0xCF) & 0xFF) ^ 0xFC` | pipe message payload |
| `pe_carve` | `MZ` + PE header, enabled by `--carve` | cut `raw_ptr + raw_size` span | embedded PE |

`tad` requires a valid Ed25519 signature by default; `--tad-lenient` accepts a
printable XOR32 body whose signature is not verified (useful for analysis
where only the wire format matters, never for trusted results).

## The report

```json
{
  "tool": "unpackflow",
  "version": "0.1.0",
  "inputs": [
    {
      "name": "drops.jpg",
      "step": "input",
      "sha256": "…",
      "size": 26629,
      "iocs": {"urls": [], "ips": [], "domains": []},
      "children": [
        {"name": "drops.jpg>image_tail", "step": "image_tail",
         "offset": 16384, "params": {"key": 55},
         "sha256": "…", "children": []}
      ]
    }
  ]
}
```

`--out DIR` writes every artifact as `NN_<step>_<sha8>.bin` so a report can be
replayed or diffed against the original analysis.
