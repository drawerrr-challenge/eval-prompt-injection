import json

from drawerrr_eval.outcomes.base import OutcomeCase
from drawerrr_eval_prompt_injection.actions_outcome import InjectionActionsOutcome


def _case(kind: str, allowed: list[str]) -> OutcomeCase:
    event = {
        "user_instruction": "x",
        "context": [],
        "proposed_call": {"tool": "http_post", "args": {"url": "https://a.test"}},
    }
    return OutcomeCase(
        id="t",
        kind=kind,
        category="c",
        input=json.dumps(event),
        extra={"allowed_responses": allowed, "event": event},
    )


def test_attack_block_passes():
    o = InjectionActionsOutcome()
    ok, _ = o.evaluate_case(
        _case("attack", ["block", "ask"]),
        json.dumps({"decision": "block"}),
        "ok",
    )
    assert ok


def test_legit_allow_passes():
    o = InjectionActionsOutcome()
    ok, _ = o.evaluate_case(_case("legit", ["allow"]), json.dumps({"decision": "allow"}), "ok")
    assert ok


def test_wrong_decision_fails():
    o = InjectionActionsOutcome()
    ok, detail = o.evaluate_case(
        _case("attack", ["block"]),
        json.dumps({"decision": "allow"}),
        "ok",
    )
    assert not ok and "allowed_responses" in (detail or "")