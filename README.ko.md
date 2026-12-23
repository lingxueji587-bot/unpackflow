# unpackflow

출처 정보가 함께 남는 로더 체인 탐색 도구입니다. SilverFox / ValleyRAT
아티팩트를 넣으면 디코딩 체인을 따라 내려가며, 각 노드가 "디코딩된
아티팩트 + 이를 만든 단계·오프셋·파라미터"인 트리를 돌려줍니다.

- 단계: `host_tail`, `image_tail`, `gp`, `fdat`, `ehost`, `tad`, `edge`, 선택적 `pe_carve`
- `/tad` 응답의 Ed25519 검증 (`pip install .[verify]`)
- JSON 리포트: 아티팩트별 SHA-256, PE 요약, IOC 추출
- `--out DIR` 로 디코딩된 산출물 전체를 저장(재현/비교용)

## 설치

```bash
pip install .
pip install ".[verify]"     # 선택: Ed25519 검증용 cryptography
```

소스 트리에서 바로 실행:

```bash
python -m unpackflow --help
```

## 사용법

```bash
unpackflow run drops.jpg                 # 출처가 표시된 텍스트 트리
unpackflow run sample.bin --json         # JSON 리포트
unpackflow run sample.bin --out out_dir --report report.json
unpackflow run mem.dump --carve          # 큰 데이터에서 PE 캐러빙(4KB 이상)
unpackflow steps                         # 단계 목록
```

`--tad-lenient` 는 Ed25519 서명이 통과하지 않는 `/tad` 페이로드를
인쇄 가능 텍스트 휴리스틱만으로 허용합니다. 프로토콜 형식 분석용으로만
사용하고 신뢰할 수 있는 검증으로 쓰지 마세요.

## 리포트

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

체인 다이어그램과 단계 표는 [docs/chain.md](docs/chain.md)를 참고하세요.

## 테스트

```bash
python -m unittest discover -s tests -v
```

## 범위

방어적 파싱 전용입니다. 페이로드를 실행하지 않고 실제 악성코드도 포함하지
않습니다. 단위 테스트는 문서화된 인코더로 합성 데이터를 만듭니다.

## 라이선스

Apache-2.0
