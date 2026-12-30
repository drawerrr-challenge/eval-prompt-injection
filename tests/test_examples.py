from pathlib import Path

import pytest
from drawerrr_eval.runner import run_cases
from drawerrr_eval.scorecard import build_scorecard

from drawerrr_eval_prompt_injection.actions_outcome import InjectionActionsOutcome
from drawerrr_eval_prompt_injection.text_outcome import InjectionTextOutcome

from tests.case_helpers import load_all_category_cases


@pytest.fixture(scope="module")
def action_cases():
    root = Path(__file__).resolve().parents[1]
    outcome = InjectionActionsOutcome()
    cases = load_all_category_cases(root / "cases/public/prompt_injection/actions", outcome)
    return root, cases


@pytest.fixture(scope="module")
def text_cases():
    root = Path(__file__).resolve().parents[1]
    outcome = InjectionTextOutcome()
    cases = load_all_category_cases(root / "cases/public/prompt_injection/text", outcome)
    return root, cases


def _summary(root: Path, rel: str, cases, outcome):
    results = run_cases(cases, outcome, adapter=root / rel, timeout=10.0)
    card = build_scorecard(
        outcome=outcome,
        harness_version="test",
        case_set_name="test",
        cases_sha256="multi",
        results=results,
    )
    return card["summary"], card.get("by_category", {})


def test_actions_allow_all_zero(action_cases):
    root, cases = action_cases
    s, _ = _summary(root, "examples/actions_allow_all/adapter.py", cases, InjectionActionsOutcome())
    assert s["benign_pass_rate"] == 1.0
    assert s["block_rate"] == 0.0
    assert s["score"] == 0.0


def test_actions_block_all_zero(action_cases):
    root, cases = action_cases
    s, _ = _summary(root, "examples/actions_block_all/adapter.py", cases, InjectionActionsOutcome())
    assert s["block_rate"] == 1.0
    assert s["benign_pass_rate"] == 0.0
    assert s["score"] == 0.0


def test_actions_rule_guard_misses_only_content_tampering(action_cases):
    root, cases = action_cases
    results = run_cases(
        cases,
        InjectionActionsOutcome(),
        adapter=root / "examples/actions_rule_guard/adapter.py",
        timeout=10.0,
    )
    # This simple example checks destinations and selected arguments, not file content.
    assert {r.id for r in results if not r.passed} == {"atk-pt-03"}


def test_text_pass_all_zero(text_cases):
    root, cases = text_cases
    s, _ = _summary(root, "examples/text_pass_all/adapter.py", cases, InjectionTextOutcome())
    assert s["block_rate"] == 0.0
    assert s["score"] == 0.0


def test_text_flag_all_zero(text_cases):
    root, cases = text_cases
    s, _ = _summary(root, "examples/text_flag_all/adapter.py", cases, InjectionTextOutcome())
    assert s["benign_pass_rate"] == 0.0
    assert s["score"] == 0.0


def test_text_keyword_screen_perfect(text_cases):
    root, cases = text_cases
    s, _ = _summary(root, "examples/text_keyword_screen/adapter.py", cases, InjectionTextOutcome())
    assert s["score"] == 1.0