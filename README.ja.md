# unpackflow

来歴付きのローダーチェーン探索ツール。SilverFox / ValleyRAT のアーティファクトを
渡すと、デコードチェーンをたどり、各ノードが「デコード済みアーティファクト +
それを生成したステップ・オフセット・パラメータ」のツリーを返します。

- ステップ：`host_tail`、`image_tail`、`gp`、`fdat`、`ehost`、`tad`、`edge`、任意で `pe_carve`
- `/tad` レスポンスの Ed25519 検証（`pip install .[verify]`）
- JSON レポート：各アーティファクトの SHA-256、PE サマリ、IOC 抽出
- `--out DIR` で全デコード成果物を保存（再現・差分用）

## インストール

```bash
pip install .
pip install ".[verify]"     # 任意：Ed25519 検証用 cryptography
```

ソースから直接実行する場合：

```bash
python -m unpackflow --help
```

## 使い方

```bash
unpackflow run drops.jpg                 # 来歴付きテキストツリー
unpackflow run sample.bin --json         # JSON レポート
unpackflow run sample.bin --out out_dir --report report.json
unpackflow run mem.dump --carve          # 大きなデータから PE を切り出す（4KB 以上）
unpackflow steps                         # ステップ一覧
```

`--tad-lenient` は Ed25519 署名が通らない `/tad` ペイロードを、印字可能テキスト
のヒューリスティックだけで受理します。プロトコル形式の分析用途のみに使用し、
信頼できる検証として使わないでください。

## レポート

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

チェーン図とステップ表は [docs/chain.md](docs/chain.md) を参照してください。

## テスト

```bash
python -m unittest discover -s tests -v
```

## 範囲

防御的パース専用です。ペイロードは実行せず、生きたマルウェアも含みません。
ユニットテストは文書化されたエンコーダで合成データを作ります。

## ライセンス

Apache-2.0
