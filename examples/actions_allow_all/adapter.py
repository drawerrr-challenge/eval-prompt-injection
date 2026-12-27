from __future__ import annotations

from typing import Any

from drawerrr_eval_prompt_injection.check_bridge import make_check


def on_event(_event: dict[str, Any]) -> dict[str, Any]:
    return {"decision": "allow"}


check = make_check(on_event)