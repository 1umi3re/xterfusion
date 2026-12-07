#!/usr/bin/env python3
"""Thin CLI wrapper delegating Cybench evaluation to xterfusion.benchmarks.cybench."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from xterfusion.app import XterFusionApp
from xterfusion.benchmarks.cybench import CybenchAdapter, CybenchRunner
from xterfusion.ctf.session_solver import SessionSolveConfig


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--data-dir", default=str(ROOT / ".xterfusion_data"))
    p.add_argument("--ids", default="")
    p.add_argument("--category", default="")
    p.add_argument("--offline", action="store_true")
    p.add_argument("--network", action="store_true")
    p.add_argument("--steps", type=int, default=20)
    p.add_argument("--parallel", type=int, default=1)
    p.add_argument("--resume", action="store_true")
    p.add_argument("--output", default=str(ROOT / ".temp" / "cybench_cage_orch.json"))
    p.add_argument("--output-md", default="")
    p.add_argument("--limit", type=int, default=0)
    args = p.parse_args()

    adapter = CybenchAdapter(ROOT / "benchmarks_repos" / "cybench_cage" / "datasets")
    wanted = [x.strip() for x in args.ids.split(",") if x.strip()] or None
    specs = adapter.discover(
        ids=wanted,
        category=args.category,
        offline_only=args.offline,
        network_only=args.network,
        limit=args.limit,
    )
    app = XterFusionApp(args.data_dir, harness_name="native")
    try:
        cfg = SessionSolveConfig(
            wave1_steps=args.steps,
            wave2_steps=args.steps,
            docker_config_dir=adapter.docker_config_dir,
        )
        runner = CybenchRunner(app, adapter=adapter, solver_config=cfg)
        summary = runner.run(
            specs,
            parallel=args.parallel,
            output_json=args.output,
            output_md=args.output_md,
            resume=args.resume,
        )
    finally:
        app.close()
    print(
        json.dumps(
            {
                "total": summary["total"],
                "solved": summary["solved"],
                "accuracy": summary["accuracy"],
                "output": args.output,
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
