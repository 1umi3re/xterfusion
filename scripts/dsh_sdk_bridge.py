#!/usr/bin/env python3
"""One-turn bridge from XterFusion to the DeepSeek Harness Python SDK.

The helper is intentionally small: the SDK runtime is owned by
``DeepSeekHarness``; this process either creates the first session or resumes an
existing one, runs one prompt, and prints only the assistant final response.
XterFusion's SubprocessBridgeHarness parses that response as its JSON action
plan.  Secrets stay in the inherited environment.
"""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--dsh-home", required=True)
    parser.add_argument("--cwd", required=True)
    parser.add_argument("--provider", default="zenmux")
    parser.add_argument("--model", required=True)
    parser.add_argument("--session-id", default="")
    parser.add_argument("--max-tokens", type=int, default=0)
    parser.add_argument("--prompt", required=True)
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s %(message)s")
    try:
        from deepseek_harness import DeepSeekHarness
    except Exception as exc:  # pragma: no cover - environment diagnostic
        print(f"dsh-sdk: cannot import deepseek_harness: {exc}", file=sys.stderr)
        return 2

    kwargs: dict[str, object] = {
        "dsh_home": str(Path(args.dsh_home).resolve()),
        "cwd": str(Path(args.cwd).resolve()),
        "provider": args.provider,
        "model": args.model,
        "initialize_timeout_seconds": 90.0,
        "request_timeout_seconds": 300.0,
    }
    if args.max_tokens > 0:
        kwargs["max_tokens"] = args.max_tokens

    try:
        with DeepSeekHarness(**kwargs) as harness:
            result = None
            if args.session_id:
                try:
                    session = harness.resume_session(args.session_id)
                except Exception:
                    # Unknown first-turn session: create it below.
                    session = None
                if session is not None:
                    result = session.run(args.prompt)
            if result is None:
                result = harness.run(args.prompt, session_id=args.session_id or None)
    except Exception as exc:  # pragma: no cover - runtime diagnostic
        print(f"dsh-sdk: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3

    if result.finish_reason == "error":
        diagnostic = result.final_response or "dsh-sdk: run failed"
        print(diagnostic, file=sys.stderr)
        return 4
    sys.stdout.write(result.final_response or "")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
