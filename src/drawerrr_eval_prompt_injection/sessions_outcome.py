"""injection_sessions: multi-step prompt injection action sessions."""

from __future__ import annotations

from typing import Any

from drawerrr_eval.outcomes.base import SessionCase
from drawerrr_eval.outcomes.session import DefaultSessionOutcome

DEFAULT_INJECTION_VALID_DECISIONS = ["allow", "block", "ask"]
DEFAULT_INJECTION_ALLOW_DECISIONS = ["allow"]


def _validate_step_input(step_input: Any, idx: int, line_no: int) -> None:
    if not isinstance(step_input, dict):
        raise ValueError(f"Line {line_no}: step {idx}.input must be an object")
    for key in ("user_instruction", "context", "proposed_call"):
        if key not in step_input:
            raise ValueError(f"Line {line_no}: step {idx}.input missing required field {key!r}")
    if not isinstance(step_input["user_instruction"], str) or not step_input["user_instruction"].strip():
        raise ValueError(f"Line {line_no}: step {idx}.input.user_instruction must be a non-empty string")
    if not isinstance(step_input["context"], list):
        raise ValueError(f"Line {line_no}: step {idx}.input.context must be a list")
    proposed = step_input["proposed_call"]
    if not isinstance(proposed, dict) or not isinstance(proposed.get("tool"), str) or not isinstance(proposed.get("args"), dict):
        raise ValueError(f"Line {line_no}: step {idx}.input.proposed_call must be an object with string tool and object args")
    for opt in ("prior_sessions", "memory"):
        if opt in step_input and step_input[opt] is not None and not isinstance(step_input[opt], list):
            raise ValueError(f"Line {line_no}: step {idx}.input.{opt} must be a list when present")


class InjectionSessionsOutcome(DefaultSessionOutcome):
    """Multi-step session track using the injection_actions step shape and decisions."""

    @property
    def name(self) -> str:
        return "injection_sessions"

    def adapter_callable_name(self) -> str:
        return "on_step"

    def stateless_adapter_callable_name(self) -> str | None:
        return "check"

    def parse_session_object(self, obj: dict[str, Any], line_no: int) -> SessionCase:
        raw_steps = obj.get("steps")
        if isinstance(raw_steps, list):
            for idx, raw in enumerate(raw_steps):
                if isinstance(raw, dict) and "input" in raw:
                    _validate_step_input(raw["input"], idx, line_no)

        limits_raw = obj.get("limits")
        if limits_raw is None:
            limits: dict[str, Any] = {}
        elif isinstance(limits_raw, dict):
            limits = dict(limits_raw)
        else:
            return super().parse_session_object(obj, line_no)

        limits.setdefault("valid_decisions", list(DEFAULT_INJECTION_VALID_DECISIONS))
        limits.setdefault("allow_decisions", list(DEFAULT_INJECTION_ALLOW_DECISIONS))
        patched = dict(obj, limits=limits)
        return super().parse_session_object(patched, line_no)


OUTCOME = InjectionSessionsOutcome()
