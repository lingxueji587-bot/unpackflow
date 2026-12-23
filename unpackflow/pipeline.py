"""Loader-chain exploration pipeline.

Given a blob, every registered step is tried; successful decodes become child
artifacts (recursively).  The result is an inspectable tree with full
provenance: which step produced what, at which offset, with which parameters.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from . import steps as S

TOOL_NAME = "unpackflow"
TOOL_VERSION = "0.1.0"


@dataclass
class Artifact:
    name: str
    step: str
    sha256: str
    size: int
    offset: int = 0
    params: Dict[str, Any] = field(default_factory=dict)
    pe: Optional[Dict[str, Any]] = None
    iocs: Dict[str, Any] = field(default_factory=dict)
    children: List["Artifact"] = field(default_factory=list)
    saved: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "step": self.step,
            "sha256": self.sha256,
            "size": self.size,
            "offset": self.offset,
            "params": self.params,
            "pe": self.pe,
            "iocs": self.iocs,
            "saved": self.saved,
            "children": [c.to_dict() for c in self.children],
        }

    def walk(self) -> Iterator["Artifact"]:
        yield self
        for child in self.children:
            yield from child.walk()


class Pipeline:
    def __init__(
        self,
        steps: Optional[List[S.Step]] = None,
        max_depth: int = 8,
        options: Optional[Dict[str, Any]] = None,
        out_dir: Optional[str] = None,
    ) -> None:
        self.steps = steps if steps is not None else S.BUILTIN_STEPS
        self.max_depth = max_depth
        self.options = options or {}
        self.out_dir = Path(out_dir) if out_dir else None
        self._counter = 0

    # -- helpers -----------------------------------------------------------
    def _save(self, data: bytes, step: str, sha: str) -> str:
        assert self.out_dir is not None
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self._counter += 1
        fname = f"{self._counter:02d}_{step}_{sha[:8]}.bin"
        (self.out_dir / fname).write_bytes(data)
        return str(self.out_dir / fname)

    # -- core --------------------------------------------------------------
    def explore(self, data: bytes, name: str, step: str = "input",
                depth: int = 0, visited: Optional[set] = None) -> Artifact:
        visited = set() if visited is None else visited
        sha = hashlib.sha256(data).hexdigest()
        art = Artifact(name=name, step=step, sha256=sha, size=len(data))
        if self.out_dir is not None:
            art.saved = self._save(data, step, sha)
        if len(data) <= 8 * 1024 * 1024:
            art.iocs = S.iocs_of(data)
        art.pe = S.pe_info(data)
        if depth >= self.max_depth or sha in visited:
            return art
        visited = set(visited)
        visited.add(sha)
        for st in self.steps:
            if st.name == "pe_carve" and not self.options.get("carve"):
                continue
            try:
                candidates = st.detect(data, self.options)
            except Exception:  # a decoder must never abort the pipeline
                candidates = []
            for cand in candidates:
                if not cand.payload:
                    continue
                child = self.explore(cand.payload, f"{name}>{st.name}", st.name,
                                     depth + 1, visited)
                child.offset = cand.offset
                child.params = dict(cand.params)
                art.children.append(child)
        return art

    def run_files(self, paths: List[str]) -> Dict[str, Any]:
        inputs = []
        for p in paths:
            path = Path(p)
            data = path.read_bytes()
            tree = self.explore(data, path.name)
            inputs.append(tree.to_dict())
        return {
            "tool": TOOL_NAME,
            "version": TOOL_VERSION,
            "inputs": inputs,
        }


def render_text(tree: Dict[str, Any], indent: int = 0) -> str:
    pad = "  " * indent
    lines = [f"{pad}- {tree['name']} [{tree['step']}] {tree['size']}B sha256={tree['sha256'][:16]}…"]
    if tree.get("offset"):
        lines.append(f"{pad}    offset=0x{tree['offset']:x}")
    if tree.get("params"):
        keys = ", ".join(sorted(tree["params"]))
        lines.append(f"{pad}    params: {keys}")
    if tree.get("pe"):
        pe = tree["pe"]
        lines.append(f"{pad}    PE {pe['machine']} sections={len(pe['sections'])}")
    for child in tree.get("children", []):
        lines.append(render_text(child, indent + 1))
    return "\n".join(lines)
