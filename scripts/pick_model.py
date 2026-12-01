#!/usr/bin/env python3
"""Pick an available OpenCode free model for the daily generation run.

The list is intentionally limited to models that need no paid API key and no
OpenRouter account. Generation still falls back at runtime if a model is
rate-limited or produces an invalid edition.
"""

from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys

PREFERRED_MODELS = [
    "opencode/deepseek-v4.1-flash-free",
    "opencode/hy4-flash-free",
    "opencode/seaglass-alpha-free",
]


def opencode_binary() -> str | None:
    return shutil.which("opencode")


def list_models(timeout: int = 45) -> list[str]:
    binary = opencode_binary()
    if not binary:
        return []
    try:
        result = subprocess.run(
            [binary, "models"],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    models: list[str] = []
    for line in result.stdout.splitlines():
        value = line.strip()
        if not value or " " in value:
            continue
        if value.startswith("openrouter/"):
            continue
        if "/" in value:
            models.append(value)
    return models


def free_models() -> list[str]:
    return [model for model in list_models() if model.endswith("-free")]


def ordered_candidates(models: list[str] | None = None) -> list[str]:
    available = set(models if models is not None else list_models())
    ordered: list[str] = []
    for model in PREFERRED_MODELS:
        if not available or model in available:
            ordered.append(model)
    if not ordered:
        # The preferred models disappeared from the catalog: use at most three
        # other free OpenCode models so the CI budget cannot be exhausted by a
        # long tail of failing attempts.
        for model in sorted(available):
            if model.startswith("opencode/") and model.endswith("-free"):
                ordered.append(model)
            if len(ordered) >= 3:
                break
    return ordered[:3]


def probe(model: str, timeout: int = 90) -> bool:
    binary = opencode_binary()
    if not binary:
        return False
    try:
        result = subprocess.run(
            [
                binary,
                "run",
                "--standalone",
                "--archived",
                "--model",
                model,
                "Reply with exactly: OK",
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0 and "OK" in result.stdout


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", action="store_true", help="Test each model with a tiny prompt")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()

    if not opencode_binary():
        print("opencode binary not found on PATH", file=sys.stderr)
        return 2

    candidates = ordered_candidates()
    chosen = ""
    if args.probe:
        for model in candidates:
            if probe(model, args.timeout):
                chosen = model
                break
    elif candidates:
        chosen = candidates[0]
    else:
        print("no free OpenCode models found", file=sys.stderr)
        return 2

    payload = {"model": chosen or None, "candidates": candidates}
    if args.json:
        print(json.dumps(payload, indent=2))
    elif chosen:
        print(chosen)
    else:
        print("no model passed the probe", file=sys.stderr)
        return 2
    return 0 if chosen else 2


if __name__ == "__main__":
    raise SystemExit(main())
