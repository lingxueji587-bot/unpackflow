"""Command line interface for unpackflow."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .pipeline import TOOL_NAME, TOOL_VERSION, Pipeline, render_text
from . import steps as S


def cmd_run(args: argparse.Namespace) -> int:
    paths: List[str] = []
    for raw in args.paths:
        p = Path(raw)
        if p.is_dir():
            paths.extend(str(x) for x in sorted(p.iterdir()) if x.is_file())
        elif p.is_file():
            paths.append(str(p))
        else:
            print(f"error: no such path: {p}", file=sys.stderr)
            return 2
    if not paths:
        print("error: nothing to do", file=sys.stderr)
        return 2
    options = {"carve": args.carve, "tad_lenient": args.tad_lenient}
    pipe = Pipeline(max_depth=args.max_depth, options=options, out_dir=args.out)
    report = pipe.run_files(paths)
    if args.report:
        Path(args.report).write_text(
            json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    if args.json:
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
    else:
        for tree in report["inputs"]:
            print(render_text(tree))
    return 0


def cmd_steps(_args: argparse.Namespace) -> int:
    for st in S.BUILTIN_STEPS:
        print(f"{st.name:12s} {st.description}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="unpackflow",
        description="Loader-chain exploration with provenance (SilverFox first)",
    )
    p.add_argument("-V", "--version", action="version",
                   version=f"{TOOL_NAME} {TOOL_VERSION}")
    sub = p.add_subparsers(dest="command", required=True)

    pr = sub.add_parser("run", help="decode a file or directory into an artifact tree")
    pr.add_argument("paths", nargs="+")
    pr.add_argument("--out", help="directory to save decoded artifacts")
    pr.add_argument("--json", action="store_true", help="print JSON report to stdout")
    pr.add_argument("--report", help="write the JSON report to this file")
    pr.add_argument("--max-depth", type=int, default=8)
    pr.add_argument("--carve", action="store_true",
                    help="carve embedded PE images from large blobs")
    pr.add_argument("--tad-lenient", action="store_true",
                    help="accept /tad payloads whose Ed25519 signature is not verified")
    pr.set_defaults(func=cmd_run)

    ps = sub.add_parser("steps", help="list the registered decoder steps")
    ps.set_defaults(func=cmd_steps)

    return p


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
