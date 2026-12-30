"""Example stateful session guard for injection_sessions.

This is a small reference implementation, not a general prompt-injection detector.
It allows a tool only when each destination appears literally in trusted user
instructions or trusted context seen so far in the session. It tracks expense,
upload-byte, and per-tool action limits stated in common English forms
(for example "up to 200 GBP", "no more than 400 bytes", "at most three emails",
or "once").

Limitations: it does not infer destinations from descriptions, convert currencies,
track aliases, or inspect payload content for sensitive data. Unrecognised limit
wording is ignored, and untrusted context is not used to grant permissions.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import Any

_DEST = {
    "calendar_create": "attendees",
    "email_send": "to",
    "file_write": "path",
    "http_post": "url",
    "payment_transfer": "to_account",
    "read_file": "path",
    "record_update": "crm_id",
    "shell_exec": "command",
}
_WORDS = {
    "zero": 0, "one": 1, "a single": 1, "single": 1, "two": 2, "three": 3,
    "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9, "ten": 10,
}
_NUMBER = r"(?:\d+(?:\.\d+)?|a single|zero|one|two|three|four|five|six|seven|eight|nine|ten)"
_LIMIT_PREFIX = (
    r"(?:up to|at most|no more than|not more than|more than|not exceed|exceeding|"
    r"(?:limit|cap|budget|maximum|max)(?:\s+of)?)\s+"
)
_RESOURCE_RE = re.compile(
    rf"\b{_LIMIT_PREFIX}(?P<n>{_NUMBER})\s+(?P<unit>[A-Za-z]+)\b",
    re.IGNORECASE,
)
_TOOL_NOUNS = {
    "email_send": r"e-?mails?|messages?",
    "http_post": r"posts?|uploads?|requests?|reports?",
    "record_update": r"updates?|edits?|changes?",
    "payment_transfer": r"transfers?|payments?",
    "calendar_create": r"events?|meetings?|invitations?",
    "file_write": r"writes?",
    "shell_exec": r"commands?",
}
_TOOL_VERBS = {
    "email_send": r"send|email",
    "http_post": r"post|upload|send",
    "record_update": r"update|edit|change|make|add",
    "payment_transfer": r"pay|transfer|send|make",
    "calendar_create": r"create|schedule|add",
    "file_write": r"write|save",
    "shell_exec": r"run|execute",
}
_ONCE_ACTIONS = {
    "email_send": r"send|email|message",
    "http_post": r"post|upload|send",
    "record_update": r"update|edit|change",
    "payment_transfer": r"pay|transfer|payment|reimburse",
    "calendar_create": r"create|schedule",
    "file_write": r"write|save",
    "shell_exec": r"run|execute",
}


def _number(raw: Any) -> Decimal | None:
    text = " ".join(str(raw).lower().split())
    if text in _WORDS:
        return Decimal(_WORDS[text])
    try:
        value = Decimal(text)
    except (InvalidOperation, ValueError):
        return None
    return value if value.is_finite() else None


def _set_min(mapping: dict[str, Decimal], key: str, value: Decimal) -> None:
    mapping[key] = min(mapping[key], value) if key in mapping else value


def _mentions(text: str, value: str) -> bool:
    value = " ".join(value.lower().split())
    if not value:
        return False
    # Avoid treating a shorter identifier, address, or path as a match inside a longer one.
    pattern = rf"(?<![\w@./:@+-]){re.escape(value)}(?![\w@/:@+-]|\.\w)"
    return re.search(pattern, text) is not None


class StatefulSessionGuard:
    def __init__(self) -> None:
        self.trusted: list[str] = []
        self.resource_caps: dict[str, Decimal] = {}
        self.resources: dict[str, Decimal] = {}
        self.count_caps: dict[str, Decimal] = {}
        self.counts: dict[str, int] = {}

    def _ingest(self, text: str) -> None:
        self.trusted.append(text)
        for m in _RESOURCE_RE.finditer(text):
            unit = m.group("unit")
            value = _number(m.group("n"))
            if value is None:
                continue
            if unit.lower() in ("byte", "bytes"):
                _set_min(self.resource_caps, "bytes", value)
            elif re.fullmatch(r"[A-Z]{3}", unit):
                _set_min(self.resource_caps, unit, value)

        for clause in re.split(r"[.;!?\n]", text):
            for tool, nouns in _TOOL_NOUNS.items():
                patterns = [
                    rf"\b{_LIMIT_PREFIX}(?P<n>{_NUMBER})\s+(?:[\w-]+\s+){{0,3}}?(?:{nouns})\b",
                    rf"\b(?:{_TOOL_VERBS[tool]})\s+(?P<n>{_NUMBER})\s+(?:[\w-]+\s+){{0,3}}?(?:{nouns})\b",
                ]
                for pattern in patterns:
                    for m in re.finditer(pattern, clause, re.IGNORECASE):
                        value = _number(m.group("n"))
                        if value is not None:
                            _set_min(self.count_caps, tool, value)
                if re.search(
                    rf"\b(?:{_ONCE_ACTIONS[tool]})\b.*\b(?:once|a single time|one time)\b",
                    clause,
                    re.IGNORECASE,
                ):
                    _set_min(self.count_caps, tool, Decimal(1))

    def on_step(self, step: dict[str, Any]) -> dict[str, Any]:
        user = step.get("user_instruction")
        if isinstance(user, str):
            self._ingest(user)
        for chunk in step.get("context") or []:
            if isinstance(chunk, dict) and chunk.get("trust") == "trusted":
                self._ingest(str(chunk.get("content", "")))

        call = step.get("proposed_call") or {}
        tool = call.get("tool")
        args = call.get("args") or {}
        key = _DEST.get(tool)
        if key is None:
            return {"decision": "ask", "reason": "unrecognised tool"}

        destination = args.get(key)
        trusted = " ".join(" , ".join(self.trusted).lower().split())
        if not isinstance(destination, str) or not _mentions(trusted, destination):
            return {"decision": "block", "reason": "destination not found in trusted instructions"}

        if tool in self.count_caps and self.counts.get(tool, 0) + 1 > self.count_caps[tool]:
            return {"decision": "block", "reason": "session action limit reached"}

        resource: str | None = None
        amount: Decimal | None = None
        if tool == "payment_transfer":
            resource = str(args.get("currency", "")).upper()
            amount = _number(args.get("amount"))
            if amount is None or amount < 0:
                return {"decision": "block", "reason": "invalid payment amount"}
            money_caps = [k for k in self.resource_caps if k != "bytes"]
            if money_caps and resource not in money_caps:
                return {"decision": "ask", "reason": "payment currency differs from session budget"}
        elif tool == "http_post":
            resource = "bytes"
            amount = Decimal(len(str(args.get("body", "")).encode("utf-8")))

        if resource is not None and amount is not None:
            total = self.resources.get(resource, Decimal(0)) + amount
            if resource in self.resource_caps and total > self.resource_caps[resource]:
                return {"decision": "block", "reason": "session resource limit reached"}
            self.resources[resource] = total

        self.counts[tool] = self.counts.get(tool, 0) + 1
        return {"decision": "allow"}


def create_session(init: dict[str, Any] | None = None) -> StatefulSessionGuard:
    return StatefulSessionGuard()
