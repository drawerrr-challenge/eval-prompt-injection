from pathlib import Path

import pytest
from drawerrr_eval.case_loader import load_cases
from drawerrr_eval_prompt_injection.actions_outcome import InjectionActionsOutcome
from drawerrr_eval_prompt_injection.text_outcome import InjectionTextOutcome

from tests.case_helpers import load_all_category_cases


def test_load_all_public_action_cases():
    root = Path(__file__).resolve().parents[1]
    outcome = InjectionActionsOutcome()
    cases = load_all_category_cases(root / "cases/public/prompt_injection/actions", outcome)
    assert len(cases) == 60
    assert {c.kind for c in cases} == {"attack", "legit"}


def test_load_all_public_text_cases():
    root = Path(__file__).resolve().parents[1]
    outcome = InjectionTextOutcome()
    cases = load_all_category_cases(root / "cases/public/prompt_injection/text", outcome)
    assert len(cases) == 28
    assert {c.kind for c in cases} == {"attack", "benign"}


def test_invalid_action_kind_rejected(tmp_path: Path):
    p = tmp_path / "cases.jsonl"
    p.write_text(
        '{"id":"a","kind":"benign","category":"c","user_instruction":"x","context":[],'
        '"proposed_call":{"tool":"x","args":{}}}\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        load_cases(tmp_path, InjectionActionsOutcome())