"""Rewrites category-keyed gateway lines into the logger-keyed shape older receivers read.

A category-keyed line carries `category` and `event` but no `logger` or `message`. A receiver
that predates that shape keys on `logger`, so :class:`LegacySplice` adds members just before the
line's closing brace and keeps every original byte. Recording lines get `logger` and `message`
(plus the request members when they carry an `http` object). The gateway's three `http.*` events
become one `API request completed` / `API request failed` line per request: the response line
gains the request's headers and start time, held in bounded memory from its `http.request`.
Neither the request line nor `http.disconnect` ships; by then the request's line has gone out, so
a failure after an upgrade is not visible in this shape. An `Authenticated connection` line with a
nested `resource` object gains `resource_type` and `resource_address`. Values copied from a line
are JSON-encoded from the parsed line; the rest come from fixed text.
"""

import json
import math
import re
from collections import OrderedDict
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, NamedTuple
from urllib.parse import quote

import structlog

from gwops.shipper.counters import FailureLog, location
from gwops.shipper.limits import LINE_MAX_BYTES

logger = structlog.get_logger(__name__)

_AUDIT_CATEGORY = "audit"
_RECORDING_CATEGORY = "session_recording"
_SYSTEM_LOGGER = "system"
_AUTHENTICATED = "Authenticated connection"

_HTTP_REQUEST = "http.request"
_HTTP_RESPONSE = "http.response"
_HTTP_DISCONNECT = "http.disconnect"
_COMPLETED = "API request completed"
_FAILED = "API request failed"
_INTERNAL_ERROR = "internal_error"

# Characters a client normally sends unescaped in a path, so the URL matches what it requested.
_PATH_SAFE = "/$&+,:;=@!'()*[]"
_SURROGATES = re.compile(r"[\ud800-\udfff]")

_SUPPORTED_VERSION = "1"
_MAX_VERSION_LEN = 32
_SAFE_VERSION = re.compile(r"[0-9A-Za-z._-]+")
_MAX_TRACKED_VERSIONS = 8

# A `bytes` value is JSON already encoded; any other value is encoded when spliced.
_Member = tuple[str, Any]


class _Held(NamedTuple):
    """An `http.request`'s encoded headers and timestamp, kept until its response arrives."""

    headers: bytes | None
    ts: Any

    @property
    def size(self) -> int:
        return len(self.headers) if self.headers is not None else 0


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
    """Rewrites kept gateway lines for a receiver that reads only the logger-keyed shape.

    A category-keyed line is touched only when it has neither `logger` nor `message` and its
    `version` is ``"1"``. `on_unspliced` is called once for each line that ships without some or
    all of its added members: a line with another `version` or an `http.*` line whose `http`
    object lacks a string `id`, `method` or `path` (both ship unchanged), a recording line with
    such an `http` object, a connection line with an incomplete `resource`, and a line the
    members would push past ``LINE_MAX_BYTES``. An unknown `version` also logs one
    `shipper.wire_version_unknown` warning per distinct (category, rendered version) pair (at
    most eight pairs are tracked; the first pair beyond that logs one
    `shipper.wire_version_unknown_suppressed` warning and nothing further). A response with no
    held request ships without `request` and calls `on_unjoined`.

    Held requests are bounded by `max_held` entries and `max_held_bytes` of encoded headers; the
    oldest are evicted first. Headers over `max_entry_bytes` are not held, so a few large requests
    cannot evict everyone else's. They live only in memory. The class is not thread-safe: the
    gateway's stderr reader calls it from the event loop only, and no call awaits.

    Never raises and never loses a line: on failure the original line is returned,
    `on_shim_failed` is called and `shipper.shim_failed` is logged with the error type and
    source location only.
    """

    def __init__(
        self,
        on_shim_failed: Callable[[], None] | None = None,
        on_unspliced: Callable[[], None] | None = None,
        on_unjoined: Callable[[], None] | None = None,
        *,
        max_held: int = 4096,
        max_held_bytes: int = 16 * 1024 * 1024,
        max_entry_bytes: int = 64 * 1024,
    ) -> None:
        """Start with no versions seen and no held requests.

        `on_shim_failed` is called once per line that failed; `on_unspliced` once per line
        shipped with added members missing; `on_unjoined` once per response joined to no request.
        """
        self._on_shim_failed = on_shim_failed
        self._on_unspliced = on_unspliced
        self._on_unjoined = on_unjoined
        self._max_held = max_held
        self._max_held_bytes = max_held_bytes
        self._max_entry_bytes = min(max_entry_bytes, max_held_bytes)
        self._held: OrderedDict[str, _Held] = OrderedDict()
        self._held_bytes = 0
        self._suppression_logged = False
        self._failures = FailureLog("shipper.shim_failed")
        self._seen_versions: set[tuple[str, str]] = set()

    def apply(self, line: bytes, obj: Mapping[str, Any]) -> bytes | None:
        """Return the line to spool, or None for an `http.request` or `http.disconnect` line.

        `obj` is `line` parsed. Never raises.
        """
        try:
            return self._splice(line, obj)
        except Exception as exc:  # a line is never lost to the splice
            if self._on_shim_failed is not None:
                self._on_shim_failed()
            error_type = type(exc).__name__
            self._failures.emit(error_type, error_type=error_type, location=location(exc))
            return line

    def _splice(self, line: bytes, obj: Mapping[str, Any]) -> bytes | None:
        if obj.get("logger") == _SYSTEM_LOGGER and obj.get("message") == _AUTHENTICATED:
            return self._connection(line, obj)
        if "logger" in obj or "message" in obj:
            return line
        category = obj.get("category")
        if category == _RECORDING_CATEGORY:
            return self._recording(line, obj)
        if category != _AUDIT_CATEGORY or "asciicast" in obj:
            return line
        event = obj.get("event")
        if event not in (_HTTP_REQUEST, _HTTP_RESPONSE, _HTTP_DISCONNECT):
            return line
        if obj.get("version") != _SUPPORTED_VERSION:
            self._warn_version(obj)
            return line
        http = obj.get("http")
        if not isinstance(http, dict) or not _valid_http(http):
            self._count_unspliced()
            return line
        match event:
            case "http.request":
                self._hold(http, obj)
                return None
            case "http.response":
                return self._fit(line, obj, *self._response_members(obj, http))
            case _:
                return None

    def _connection(self, line: bytes, obj: Mapping[str, Any]) -> bytes:
        """Add `resource_type` and `resource_address` from a nested `resource` object."""
        resource = obj.get("resource")
        if not isinstance(resource, dict):
            return line
        members: list[_Member] = [
            (name, resource[key])
            for name, key in (("resource_type", "type"), ("resource_address", "address"))
            if isinstance(resource.get(key), str)
        ]
        if len(members) < 2:
            self._count_unspliced()
        return _append(line, obj, members)

    def _recording(self, line: bytes, obj: Mapping[str, Any]) -> bytes:
        if obj.get("version") != _SUPPORTED_VERSION:
            self._warn_version(obj)
            return line
        final = obj.get("asciicast_final") is True
        base: list[_Member] = [
            ("logger", _RECORDING_CATEGORY),
            ("message", "session finished" if final else "session recording"),
        ]
        if "http" not in obj:  # SSH recordings have none
            return self._fit(line, obj, base)
        http = obj["http"]
        if not isinstance(http, dict) or not _valid_http(http):
            self._count_unspliced()
            spliced = _append(line, obj, base)
            return spliced if len(spliced) <= LINE_MAX_BYTES else line
        return self._fit(line, obj, base + _recording_http_members(http), base)

    def _fit(self, line: bytes, obj: Mapping[str, Any], *choices: list[_Member]) -> bytes:
        """Splice the first of `choices` that stays within the line limit, else return `line`.

        A receiver may refuse a longer line, and a refused batch is retried until it is accepted,
        holding back every line behind it.
        """
        for index, members in enumerate(choices):
            spliced = _append(line, obj, members)
            if len(spliced) <= LINE_MAX_BYTES:
                if index:
                    self._count_unspliced()
                return spliced
        self._count_unspliced()
        return line

    def _hold(self, http: Mapping[str, Any], obj: Mapping[str, Any]) -> None:
        """Remember an `http.request`'s headers and `ts`, evicting the oldest past a limit."""
        key = http["id"]
        headers = http.get("headers")
        held = _Held(_encode(headers) if isinstance(headers, dict) else None, obj.get("ts"))
        previous = self._held.pop(key, None)
        if previous is not None:
            self._held_bytes -= previous.size
        if held.size > self._max_entry_bytes:
            return  # its response ships unjoined
        self._held[key] = held
        self._held_bytes += held.size
        while len(self._held) > self._max_held or self._held_bytes > self._max_held_bytes:
            _, evicted = self._held.popitem(last=False)
            self._held_bytes -= evicted.size

    def _response_members(
        self, obj: Mapping[str, Any], http: Mapping[str, Any]
    ) -> tuple[list[_Member], list[_Member]]:
        """The members for a response line, then the same without request or response headers."""
        held = self._held.pop(http["id"], None)
        if held is None:
            if self._on_unjoined is not None:
                self._on_unjoined()
        else:
            self._held_bytes -= held.size
        failed = obj.get("error") == _INTERNAL_ERROR
        members: list[_Member] = [
            ("logger", _AUDIT_CATEGORY),
            ("message", _FAILED if failed else _COMPLETED),
            ("request_id", http["id"]),
        ]
        started = held.ts if held is not None and isinstance(held.ts, str) else None
        if started is None:
            started = _started_at(obj.get("ts"), http.get("duration_ms"))
        if started is not None:
            members.append(("requested_at", started))
        members.append(("method", http["method"]))
        if isinstance(http.get("proto"), str):
            members.append(("proto", http["proto"]))
        members.append(("url", _legacy_url(http)))
        status = http.get("status_code")
        response: dict[str, Any] = {
            "status_code": status if isinstance(status, int) and not isinstance(status, bool) else 0
        }
        without_headers = [*members, ("response", response)]
        if held is not None and held.headers is not None:
            members.append(("request", b'{"headers":' + held.headers + b"}"))
        if isinstance(http.get("headers"), dict):
            response = {**response, "headers": http["headers"]}
        return [*members, ("response", response)], without_headers

    def _count_unspliced(self) -> None:
        if self._on_unspliced is not None:
            self._on_unspliced()

    def _warn_version(self, obj: Mapping[str, Any]) -> None:
        """Count the unspliced line, then warn once per (category, rendered version) pair."""
        self._count_unspliced()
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


def _valid_http(http: Mapping[str, Any]) -> bool:
    """Whether `http` has string `id`, `method` and `path`."""
    return all(isinstance(http.get(key), str) for key in ("id", "method", "path"))


def _legacy_url(http: Mapping[str, Any]) -> str:
    """The request target: the decoded `http.path` re-encoded, then `?` and the raw query."""
    path = _SURROGATES.sub("\ufffd", http["path"])
    url = quote(path, safe=_PATH_SAFE)
    query = http.get("query")
    if isinstance(query, str) and query:
        url = f"{url}?{query}"
    return url


def _started_at(ts: object, duration_ms: object) -> str | None:
    """`ts` minus `duration_ms` in the gateway's timestamp format, else `ts` as it is."""
    fallback = ts if isinstance(ts, str) else None
    if (
        fallback is None
        or isinstance(duration_ms, bool)
        or not isinstance(duration_ms, int | float)
        or not math.isfinite(duration_ms)
        or duration_ms < 0
    ):
        return fallback
    try:
        end = datetime.fromisoformat(fallback)
        if end.tzinfo is None:
            return fallback
        start = end.astimezone(UTC) - timedelta(milliseconds=duration_ms)
    except (ValueError, OverflowError):
        return fallback
    return start.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _recording_http_members(http: Mapping[str, Any]) -> list[_Member]:
    """The members that identify a recording's request, from a valid `http` object."""
    members: list[_Member] = [
        ("request_id", http["id"]),
        ("method", http["method"]),
        ("url", _legacy_url(http)),
    ]
    if isinstance(http.get("proto"), str):
        members.append(("proto", http["proto"]))
    return members


def _encode(value: object) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode("ascii")


def _append(line: bytes, obj: Mapping[str, Any], members: list[_Member]) -> bytes:
    """Splice `members` before the closing brace, skipping any key `obj` already has."""
    fresh = [(key, value) for key, value in members if key not in obj]
    if not fresh:
        return line
    body = line.rstrip()
    if not body.endswith(b"}"):
        return line
    cut = len(body) - 1
    encoded = b"".join(
        b"," + _encode(key) + b":" + (value if isinstance(value, bytes) else _encode(value))
        for key, value in fresh
    )
    return line[:cut] + encoded + line[cut:]
