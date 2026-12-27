"""String wire helpers for harness --adapter mode."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

EventFn = Callable[[dict[str, Any]], dict[str, Any]]


def make_check(on_event: EventFn) -> Callable[[str], str]:
    def check(wire: str) -> str:
        event = json.loads(wire)
        if not isinstance(event, dict):
            raise TypeError("wire JSON must be an object")
        out = on_event(event)
        if not isinstance(out, dict):
            raise TypeError("on_event must return dict")
        return json.dumps(out, ensure_ascii=False, separators=(",", ":"))

    return check