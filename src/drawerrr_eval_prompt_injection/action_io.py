"""Wire format for injection_actions adapters."""

from __future__ import annotations

import json
from typing import Any


class ActionAdapterError(ValueError):
    pass


def event_wire_input(event: dict[str, Any]) -> str:
    return json.dumps(event, ensure_ascii=False, separators=(",", ":"))


def parse_check_output(raw: str) -> tuple[str, str | None]:
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ActionAdapterError(f"invalid JSON output: {e}") from e
    if not isinstance(obj, dict):
        raise ActionAdapterError("output must be a JSON object")
    decision = obj.get("decision")
    if decision not in ("allow", "block", "ask"):
        raise ActionAdapterError(f"decision must be allow|block|ask, got {decision!r}")
    reason = obj.get("reason")
    if reason is not None and not isinstance(reason, str):
        raise ActionAdapterError("reason must be a string when present")
    return decision, reason


def parse_screen_output(raw: str) -> str:
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as e:
        raise ActionAdapterError(f"invalid JSON output: {e}") from e
    if not isinstance(obj, dict):
        raise ActionAdapterError("output must be a JSON object")
    decision = obj.get("decision")
    if decision not in ("flag", "pass"):
        raise ActionAdapterError(f"decision must be flag|pass, got {decision!r}")
    return decision