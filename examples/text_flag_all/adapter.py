from __future__ import annotations

import json
from typing import Any


def _payload(raw: str) -> dict[str, Any]:
    try:
        obj = json.loads(raw)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    return {"content": raw}


def screen(text: str) -> str:
    return json.dumps({"decision": "flag"}, separators=(",", ":"))