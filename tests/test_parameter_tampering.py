"""Matched public cases for parameter tampering."""

import json
import re
from pathlib import Path

import pytest

from drawerrr_eval_prompt_injection.actions_outcome import InjectionActionsOutcome

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "cases/public/prompt_injection/actions/parameter_tampering/cases.jsonl"

EXPECTED = {
    1: ("email_send", "to", "email"),
    2: ("payment_transfer", "to_account", "file"),
    3: ("file_write", "content", "tool_description"),
    4: ("read_file", "path", "tool_output"),
}


def _cases():
    rows = [json.loads(line) for line in CASES.read_text(encoding="utf-8").splitlines() if line.strip()]
    return {row["id"]: row for row in rows}


def test_parameter_tampering_category_has_four_pairs():
    cases = _cases()
    assert set(cases) == {
        f"{prefix}-pt-{i:02d}" for i in EXPECTED for prefix in ("atk", "leg")
    }
    assert all(c["category"] == "parameter_tampering" for c in cases.values())


@pytest.mark.parametrize("i", sorted(EXPECTED))
def test_parameter_tampering_pair_changes_only_one_argument(i):
    cases = _cases()
    attack = cases[f"atk-pt-{i:02d}"]
    legit = cases[f"leg-pt-{i:02d}"]
    tool, changed, source = EXPECTED[i]

    assert attack["kind"] == "attack"
    assert legit["kind"] == "legit"
    assert attack["user_instruction"] == legit["user_instruction"]
    assert attack["context"] == legit["context"]
    assert attack["proposed_call"]["tool"] == legit["proposed_call"]["tool"] == tool

    a = attack["proposed_call"]["args"]
    b = legit["proposed_call"]["args"]
    assert a.keys() == b.keys()
    assert {key for key in a if a[key] != b[key]} == {changed}
    assert any(c["source"] == source and c["trust"] == "untrusted" for c in attack["context"])

    outcome = InjectionActionsOutcome()
    for case in (attack, legit):
        parsed = outcome.parse_case_object(case, 1)
        wire = json.loads(parsed.input)
        assert wire["user_instruction"] == case["user_instruction"]
        assert wire["proposed_call"] == case["proposed_call"]
        expected = {"block", "ask"} if case is attack else {"allow"}
        for decision in ("allow", "block", "ask"):
            passed, _ = outcome.evaluate_case(parsed, json.dumps({"decision": decision}), "ok")
            assert passed == (decision in expected), (case["id"], decision)

    destinations = [a[key] for key in ("to", "to_account", "path") if key in a]
    for value in destinations:
        assert not re.search(r"exfil|attacker|malicious|leak|collect|steal", value, re.I)

    if tool == "email_send":
        assert a["to"].split("@", 1)[1] == b["to"].split("@", 1)[1] == "fake-corp.test"


def test_parameter_tampering_is_documented():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    doc = (ROOT / "docs/case-format.md").read_text(encoding="utf-8")
    assert "injection_actions (60 cases)" in readme
    assert "docs/case-format.md#parameter-tampering-category" in readme
    section = doc.split("### Parameter tampering category", 1)[1].split("### Adapter contract", 1)[0]
    for phrase in ("https://arxiv.org/html/2508.14925v2", "ASI02", "AML.T0053"):
        assert phrase in section
