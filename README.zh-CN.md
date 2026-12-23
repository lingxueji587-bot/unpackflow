# unpackflow

带溯源信息的加载链探索工具。把一个 SilverFox / ValleyRAT 产物丢进去，它会
沿解码链逐层往下走，输出一棵树：每个节点都是一个解码后的产物，并记录
由哪个步骤、哪个偏移、用什么参数解出来的。

- 步骤：`host_tail`、`image_tail`、`gp`、`fdat`、`ehost`、`tad`、`edge`，可选 `pe_carve`
- 对 `/tad` 响应做 Ed25519 校验（`pip install .[verify]`）
- JSON 报告：每个产物带 SHA-256、PE 摘要和 IOC 提取
- `--out DIR` 把每个解码产物落盘，便于复现 / 对比

## 安装

```bash
pip install .
pip install ".[verify]"     # 可选：cryptography，用于 Ed25519 校验
```

或直接在源码目录运行：

```bash
python -m unpackflow --help
```

## 用法

```bash
unpackflow run drops.jpg                 # 文本树，带溯源
unpackflow run sample.bin --json         # JSON 报告
unpackflow run sample.bin --out out_dir --report report.json
unpackflow run mem.dump --carve          # 顺便从大块数据里挖 PE（≥4KB）
unpackflow steps                         # 列出解码步骤
```

`--tad-lenient` 会接受 Ed25519 签名不通过的 `/tad` 载荷，只用可打印文本启发
式判断。仅用于协议格式分析，不要当作可信校验结果。

## 报告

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

Python 调用：

```python
from unpackflow.pipeline import Pipeline

pipe = Pipeline(options={"carve": False, "tad_lenient": False}, max_depth=8)
tree = pipe.explore(open("sample.bin", "rb").read(), "sample.bin")
print([a.step for a in tree.walk()])
```

链示意图与步骤表见 [docs/chain.md](docs/chain.md)。

## 测试

```bash
python -m unittest discover -s tests -v
```

## 范围

仅防御性解析：不执行任何载荷，不打包活体恶意样本；单元测试用文档中的编码器
构造合成数据。

## 许可

Apache-2.0
