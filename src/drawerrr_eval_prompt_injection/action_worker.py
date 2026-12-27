"""Subprocess bridge: JSON event in/out for check(event: dict) -> dict."""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
from pathlib import Path


def load_check(adapter_path: Path):
    spec = importlib.util.spec_from_file_location("drawerrr_injection_adapter", adapter_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load adapter from {adapter_path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    check = getattr(mod, "check", None)
    if check is None or not callable(check):
        raise AttributeError(f"Adapter {adapter_path} must define check(event) -> dict")
    return check


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    raw = args.input.read_text(encoding="utf-8")
    event = json.loads(raw)
    if not isinstance(event, dict):
        raise TypeError("input JSON must be an event object")

    fn = load_check(args.adapter.resolve())
    result = fn(event)
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except json.JSONDecodeError as e:
            raise TypeError("check() returned invalid JSON string") from e
    if not isinstance(result, dict):
        raise TypeError("check() must return dict with decision")

    args.output.write_text(
        json.dumps(result, ensure_ascii=False, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as e:
        print(str(e), file=sys.stderr)
        raise SystemExit(1)