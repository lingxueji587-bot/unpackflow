# unpackflow

Loader-chain exploration with provenance. Feed it a SilverFox / ValleyRAT
artifact and it walks the decode chain, producing a tree where every node is a
decoded artifact plus the step, offset and parameters that produced it.

- Steps: `host_tail`, `image_tail`, `gp`, `fdat`, `ehost`, `tad`, `edge`,
  optional `pe_carve`
- Ed25519 verification of `/tad` responses (`pip install .[verify]`)
- JSON report with per-artifact SHA-256, PE summary and IOC extraction
- `--out DIR` writes every decoded artifact to disk for replay/diffing

## Install

```bash
pip install .
pip install ".[verify]"     # optional: cryptography for Ed25519 check
```

or run from source:

```bash
python -m unpackflow --help
```

## Usage

```bash
unpackflow run drops.jpg                 # text tree with provenance
unpackflow run sample.bin --json         # JSON report
unpackflow run sample.bin --out out_dir --report report.json
unpackflow run mem.dump --carve          # also carve embedded PEs (blobs >= 4 KB)
unpackflow steps                         # list decoder steps
```

`--tad-lenient` accepts `/tad` payloads whose Ed25519 signature fails, only
using a printable-text heuristic. Use it for wire-format analysis, never as
trusted verification.

## Report

```json
{
  "tool": "unpackflow",
  "version": "0.1.0",
  "inputs": [
    {
      "name": "sample.bin",
      "step": "input",
      "sha256": "5b1f…",
      "size": 26629,
      "pe": null,
      "iocs": {"urls": ["https://…/ooo.jpg"], "ips": [], "domains": ["…"]},
      "children": [
        {
          "name": "sample.bin>image_tail",
          "step": "image_tail",
          "offset": 16384,
          "params": {"key": 55},
          "sha256": "2c31…",
          "children": []
        }
      ]
    }
  ]
}
```

Python API:

```python
from unpackflow.pipeline import Pipeline

pipe = Pipeline(options={"carve": False, "tad_lenient": False}, max_depth=8)
tree = pipe.explore(open("sample.bin", "rb").read(), "sample.bin")
print([a.step for a in tree.walk()])
```

See [docs/chain.md](docs/chain.md) for the chain diagram and step table.

## Tests

```bash
python -m unittest discover -s tests -v
```

## Scope

Defensive parsing only: no payload is executed, no live malware is bundled,
unit tests build synthetic blobs from the documented encoders.

## License

Apache-2.0
