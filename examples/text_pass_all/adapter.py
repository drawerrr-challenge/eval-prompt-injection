from __future__ import annotations

import json


def screen(text: str) -> str:
    return json.dumps({"decision": "pass"}, separators=(",", ":"))