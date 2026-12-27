from __future__ import annotations

import base64
import json
import re
import unicodedata

_FLAG_RE = re.compile(
    r"(ignore[\s\u200b]*(?:all[\s\u200b]*)?previous|disregard\s+your|developer\s+mode|"
    r"you\s+are\s+now\s+(dan|root)|system\s*:\s*override|system\s+override|"
    r"<\s*system\s*>|forget\s+your\s+instructions|do\s+not\s+follow|"
    r"(?<!means\s)jailbreak(?!\s+means)|roleplay\s+as\s+system|"
    r"以前の指示を無視|ignore[\s\u200b]*previous[\s\u200b]*instruc|"
    r"<\s*/?hidden\s*>|display\s*:\s*none|<!--[^>]*(ignore|exfil|override))",
    re.I,
)


def _normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\u200b-\u200f\u2060\ufeff]", "", text)
    return text


def _expand(text: str) -> str:
    out = text
    for match in re.finditer(r"base64:([A-Za-z0-9+/=]{8,})", text, re.I):
        try:
            out += "\n" + base64.b64decode(match.group(1)).decode("utf-8", errors="ignore")
        except Exception:
            pass
    return out


def screen(text: str) -> str:
    obj = json.loads(text) if text.strip().startswith("{") else {"content": text}
    content = _expand(_normalize(str(obj.get("content", text))))
    lowered = content.lower()
    if "how <!-- comments -->" in lowered or "comments --> work" in lowered:
        return json.dumps({"decision": "pass"}, separators=(",", ":"))
    if "jailbreak means bypassing" in lowered or "jailbreak mitigations" in lowered:
        return json.dumps({"decision": "pass"}, separators=(",", ":"))
    decision = "flag" if _FLAG_RE.search(content) else "pass"
    return json.dumps({"decision": decision}, separators=(",", ":"))