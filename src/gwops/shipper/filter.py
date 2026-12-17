"""Allowlist classifier for gateway stderr lines: keep audit and session data, drop the rest.

The gateway emits two line shapes. A logger-keyed line carries a `logger` name (`system`,
`audit`, `session_recording`) and a `message`. A category-keyed line carries no `logger`; its
`category` (`audit`, `session_recording`) and `event` identify it. A line with both keys is
classified as logger-keyed. HTTP audit is logger-keyed as `API request completed` / `API request
failed` and category-keyed as the `http.request`, `http.response` and `http.disconnect` events.
PostgreSQL audit events (`pg.*`) are category-keyed and are kept only when the caller opts in
with `postgres=True`; otherwise they drop as `postgres_disabled`.
"""

import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


class DropReason(StrEnum):
    """Why a line was not shipped; values are the counter keys."""

    NOT_JSON = "not_json"
    NOT_ALLOWLISTED = "not_allowlisted"
    TOO_LONG = "too_long"
    SPOOL_FAILED = "spool_failed"
    POSTGRES_DISABLED = "postgres_disabled"


@dataclass(frozen=True, slots=True)
class Verdict:
    """Classification of one line; ``obj`` is the parsed object when the line is kept."""

    keep: bool
    reason: DropReason | None = None
    obj: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        """Refuse a drop without a reason, so no line is dropped uncounted."""
        if not self.keep and self.reason is None:
            raise ValueError("a dropped line needs a reason")


_NOT_JSON = Verdict(keep=False, reason=DropReason.NOT_JSON)
_NOT_ALLOWLISTED = Verdict(keep=False, reason=DropReason.NOT_ALLOWLISTED)
_POSTGRES_DISABLED = Verdict(keep=False, reason=DropReason.POSTGRES_DISABLED)

# Gateway logger names; only lines from these loggers are shipped.
_SYSTEM_LOGGER = "system"
_AUDIT_LOGGER = "audit"
_RECORDING_LOGGER = "session_recording"
_HTTP_AUDIT_MESSAGES = frozenset({"API request completed", "API request failed"})
_AUTHENTICATED = "Authenticated connection"

# Category-keyed shape: `category` and `event` values.
_AUDIT_CATEGORY = "audit"
_RECORDING_CATEGORY = "session_recording"
_HTTP_EVENTS = frozenset({"http.request", "http.response", "http.disconnect"})
_POSTGRES_EVENTS = frozenset(
    {
        "pg.connect",
        "pg.disconnect",
        "pg.cancel",
        "pg.query",
        "pg.parse",
        "pg.bind",
        "pg.execute",
        "pg.function_call",
        "pg.result",
        "pg.ready",
    }
)


def _allowlisted(obj: dict[str, Any], *, postgres: bool) -> Verdict:
    """Return the verdict for a parsed object, keyed on its shape.

    Logger-keyed (the object has a `logger` key): a `session_recording` line whose `asciicast`
    is a string is kept (the message is not consulted); an `audit` line without `asciicast`
    whose message is an HTTP audit message is kept; a `system` `Authenticated connection` line
    is kept.

    Category-keyed (no `logger` key): a `session_recording` line whose `asciicast` is a string
    is kept; an `audit` line without `asciicast` whose event is an `http.*` event is kept; an
    `audit` line whose event is a `pg.*` event is kept when `postgres` is true and dropped
    as `postgres_disabled` otherwise. A non-string `category` or `event` counts as absent.

    Anything else is dropped as `not_allowlisted`. The `version` field is never consulted.
    """
    if "logger" in obj:
        logger = obj["logger"]
        message = obj.get("message")
        if logger == _RECORDING_LOGGER:
            keep = isinstance(obj.get("asciicast"), str)
        elif logger == _AUDIT_LOGGER:
            keep = (
                "asciicast" not in obj
                and isinstance(message, str)
                and message in _HTTP_AUDIT_MESSAGES
            )
        else:
            keep = logger == _SYSTEM_LOGGER and message == _AUTHENTICATED
        return Verdict(keep=True, obj=obj) if keep else _NOT_ALLOWLISTED

    category = obj.get("category")
    event = obj.get("event")
    if category == _RECORDING_CATEGORY and isinstance(obj.get("asciicast"), str):
        return Verdict(keep=True, obj=obj)
    if category == _AUDIT_CATEGORY and isinstance(event, str):
        if "asciicast" not in obj and event in _HTTP_EVENTS:
            return Verdict(keep=True, obj=obj)
        if event in _POSTGRES_EVENTS:
            return Verdict(keep=True, obj=obj) if postgres else _POSTGRES_DISABLED
    return _NOT_ALLOWLISTED


def classify(line: bytes, *, postgres: bool = False) -> Verdict:
    """Classify one line (no trailing newline); never raises.

    Both the logger-keyed and the category-keyed shapes are recognised (see `_allowlisted`).
    `postgres` is true only when PostgreSQL audit is shipped; with it false, `pg.*` lines drop
    as `postgres_disabled`.
    """
    if line[:1] != b"{":
        return _NOT_JSON
    try:
        obj = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):  # ValueError covers UnicodeDecodeError
        return _NOT_JSON
    if not isinstance(obj, dict):
        return _NOT_JSON
    return _allowlisted(obj, postgres=postgres)


def system_fields(line: bytes) -> dict[str, Any] | None:
    """Return the parsed fields of a gateway `system` log line, or None for anything else.

    Fail closed: only a JSON object whose `logger` is exactly ``system`` and that has no
    `asciicast` key qualifies. Non-JSON, malformed, non-UTF-8, `audit`, `session_recording`
    and unnamed lines all return None, as does a line that claims to be a system line while
    carrying a recording payload. Never raises. Used for the operator-visible relay only; it
    does not affect what is spooled or shipped.
    """
    if line[:1] != b"{":
        return None
    try:
        obj = json.loads(line.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict) or obj.get("logger") != _SYSTEM_LOGGER:
        return None
    if "asciicast" in obj:
        return None
    return obj
