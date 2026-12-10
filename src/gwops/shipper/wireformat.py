"""Adds the `logger` and `message` keys a logger-keyed receiver reads to category-keyed lines.

A category-keyed gateway line carries `category` and `event` but no `logger` or `message`. A
receiver that predates that shape keys on `logger`, so :class:`LegacySplice` adds both keys just
before the line's closing brace. The added bytes come from a fixed table, never from the line, and
every original byte is kept.
"""

import re
from collections.abc import Callable, Mapping
from typing import Any

import structlog

from gwops.shipper.counters import FailureLog, location

logger = structlog.get_logger(__name__)

_AUDIT_CATEGORY = "audit"
_RECORDING_CATEGORY = "session_recording"

_AUDIT_SPLICES: dict[str, bytes] = {
    "API request completed": b',"logger":"audit","message":"API request completed"',
    "API request failed": b',"logger":"audit","message":"API request failed"',
}
_RECORDING_FINAL_SPLICE = b',"logger":"session_recording","message":"session finished"'
_RECORDING_SPLICE = b',"logger":"session_recording","message":"session recording"'

_SUPPORTED_VERSION = "1"
_MAX_VERSION_LEN = 32
_SAFE_VERSION = re.compile(r"[0-9A-Za-z._-]+")
_MAX_TRACKED_VERSIONS = 8


def _render_version(value: object) -> str:
    """Render a `version` for logs: the value when short and plain, else a type name."""
    match value:
        case str() if len(value) <= _MAX_VERSION_LEN and _SAFE_VERSION.fullmatch(value):
            return value
        case str():
            return "<string>"
        case bool():
            return "<boolean>"
        case int() | float():
            return "<number>"
        case None:
            return "<null>"
        case dict():
            return "<object>"
        case list():
            return "<array>"
    return "<other>"


class LegacySplice:
    """Adds `logger` and `message` to kept category-keyed recording and HTTP audit lines.

    A line is touched only when it has neither key, its `version` is ``"1"``, and it is a
    ``session_recording`` line or an ``audit`` line whose event is an HTTP audit event. A line
    with any other `version` ships unchanged and `on_unspliced` is called once for it, with one
    `shipper.wire_version_unknown` warning per distinct (category, rendered version) pair (at
    most eight pairs are tracked; the first pair beyond that logs one
    `shipper.wire_version_unknown_suppressed` warning and nothing further). Never raises and
    never loses a line: on failure the original line is returned, `on_shim_failed` is called
    and `shipper.shim_failed` is logged with the error type and source location only.
    """

    def __init__(
        self,
        on_shim_failed: Callable[[], None] | None = None,
        on_unspliced: Callable[[], None] | None = None,
    ) -> None:
        """Start with no versions seen.

        `on_shim_failed` is called once per line that failed; `on_unspliced` once per line
        passed through unspliced because its `version` is not supported.
        """
        self._on_shim_failed = on_shim_failed
        self._on_unspliced = on_unspliced
        self._suppression_logged = False
        self._failures = FailureLog("shipper.shim_failed")
        self._seen_versions: set[tuple[str, str]] = set()

    def apply(self, line: bytes, obj: Mapping[str, Any]) -> bytes:
        """Return `line` with `logger` and `message` spliced in, or unchanged; never raises.

        `obj` is `line` parsed.
        """
        try:
            return self._splice(line, obj)
        except Exception as exc:  # a line is never lost to the splice
            if self._on_shim_failed is not None:
                self._on_shim_failed()
            error_type = type(exc).__name__
            self._failures.emit(error_type, error_type=error_type, location=location(exc))
            return line

    def _splice(self, line: bytes, obj: Mapping[str, Any]) -> bytes:
        if "logger" in obj or "message" in obj:
            return line
        addition = self._addition(obj)
        if addition is None:
            return line
        if obj.get("version") != _SUPPORTED_VERSION:
            self._warn_version(obj)
            return line
        body = line.rstrip()
        if not body.endswith(b"}"):
            return line
        cut = len(body) - 1
        return line[:cut] + addition + line[cut:]

    @staticmethod
    def _addition(obj: Mapping[str, Any]) -> bytes | None:
        """The constant bytes for a qualifying line, or None when the line is not one."""
        category = obj.get("category")
        if category == _RECORDING_CATEGORY:
            final = obj.get("asciicast_final") is True
            return _RECORDING_FINAL_SPLICE if final else _RECORDING_SPLICE
        if category == _AUDIT_CATEGORY and "asciicast" not in obj:
            event = obj.get("event")
            if isinstance(event, str):
                return _AUDIT_SPLICES.get(event)
        return None

    def _warn_version(self, obj: Mapping[str, Any]) -> None:
        """Count the unspliced line, then warn once per (category, rendered version) pair."""
        if self._on_unspliced is not None:
            self._on_unspliced()
        rendered = _render_version(obj["version"]) if "version" in obj else "<absent>"
        is_recording = obj.get("category") == _RECORDING_CATEGORY
        category = _RECORDING_CATEGORY if is_recording else _AUDIT_CATEGORY
        key = (category, rendered)
        if key in self._seen_versions:
            return
        if len(self._seen_versions) >= _MAX_TRACKED_VERSIONS:
            if not self._suppression_logged:
                self._suppression_logged = True
                logger.warning("shipper.wire_version_unknown_suppressed")
            return
        self._seen_versions.add(key)
        logger.warning("shipper.wire_version_unknown", category=category, version=rendered)
