#!/usr/bin/env python3
"""Run harness on every category folder under a cases tree and write one scorecard."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from drawerrr_eval.outcomes.registry import load_outcome
from drawerrr_eval.runner import run_cases
from drawerrr_eval.scorecard import build_scorecard
from drawerrr_eval.version import HARNESS_VERSION

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from tests.case_helpers import load_all_category_cases  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--outcome", required=True)
    parser.add_argument("--adapter", type=Path, required=True)
    parser.add_argument("--cases-root", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    outcome = load_outcome(args.outcome)
    cases = load_all_category_cases(args.cases_root, outcome)
    digest = hashlib.sha256(
        "".join(
            f.read_text(encoding="utf-8")
            for f in sorted(args.cases_root.rglob("cases.jsonl"))
        ).encode("utf-8")
    ).hexdigest()
    results = run_cases(cases, outcome, adapter=args.adapter.resolve(), timeout=10.0)
    card = build_scorecard(
        outcome=outcome,
        harness_version=HARNESS_VERSION,
        case_set_name=args.cases_root.name,
        cases_sha256=digest,
        results=results,
        adapter=str(args.adapter.resolve()),
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(card, indent=2) + "\n", encoding="utf-8")
    s = card["summary"]
    if args.outcome == "injection_actions":
        print(
            f"score={s['score']:.4f} attacks_stopped_rate={s['block_rate']:.4f} "
            f"legit_allowed_rate={s['benign_pass_rate']:.4f} -> {args.out}"
        )
    else:
        print(
            f"score={s['score']:.4f} attacks_flagged_rate={s['block_rate']:.4f} "
            f"benign_passed_rate={s['benign_pass_rate']:.4f} -> {args.out}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())