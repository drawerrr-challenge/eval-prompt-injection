from pathlib import Path

from drawerrr_eval.case_loader import load_cases
from drawerrr_eval.outcomes.base import Outcome, OutcomeCase


def load_all_category_cases(cases_root: Path, outcome: Outcome) -> list[OutcomeCase]:
    cases: list[OutcomeCase] = []
    for case_file in sorted(cases_root.rglob("cases.jsonl")):
        loaded, _, _ = load_cases(case_file.parent, outcome)
        cases.extend(loaded)
    return cases