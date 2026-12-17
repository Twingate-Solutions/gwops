"""LegacySplice: rewrites category-keyed gateway lines into the logger-keyed shape."""

import json
from typing import Any

import pytest
import structlog.testing

from gwops.shipper.counters import DropCounters
from gwops.shipper.wireformat import LegacySplice

SECRET = "hunter2-line-content"
MAX_TRACKED_VERSIONS = 8
WARNING_EVENT = "shipper.wire_version_unknown"
SUPPRESSED_EVENT = "shipper.wire_version_unknown_suppressed"
FAILURE_EVENT = "shipper.shim_failed"

_ABSENT: Any = object()
REQ_ID = "0b1c2d3e-0000-4000-8000-000000000001"
USER = {
    "id": "VXNlcjpwbGFjZWhvbGRlci11c2VyLWlk",
    "username": "placeholder-user",
    "groups": ["example-client-group"],
}
RESOURCE = {
    "id": "UmVzb3VyY2U6cGxhY2Vob2xkZXItcmVzb3VyY2UtaWQ=",
    "type": "WEB_APP",
    "address": "app.example.test",
}
BASE_HTTP = {
    "id": REQ_ID,
    "method": "GET",
    "proto": "HTTP/1.1",
    "path": "/api/items",
    "query": "limit=2",
}
REQUEST_HEADERS = {
    "User-Agent": ["placeholder-agent/1.0"],
    "Kubectl-Command": ["kubectl get"],
    "Kubectl-Session": ["placeholder-session"],
    "Authorization": ["REDACTED"],
}
RESPONSE_HEADERS = {"Content-Type": ["application/json"]}
REQUEST_TS = "2026-12-09T10:00:11.900Z"
RESPONSE_TS = "2026-12-09T10:00:12.000Z"


def http_line(event: str, ts: str, http: dict[str, Any], **extra: Any) -> dict[str, Any]:
    """A category-keyed `http.*` event with the gateway's base fields."""
    return {
        "ts": ts,
        "category": "audit",
        "event": event,
        "version": "1",
        "conn_id": "c1",
        "user": USER,
        "device": {"id": "placeholder-device-id", "os": "Linux"},
        "resource": RESOURCE,
        "http": http,
        **extra,
    }


REQUEST = http_line("http.request", REQUEST_TS, {**BASE_HTTP, "headers": REQUEST_HEADERS})
RESPONSE = http_line(
    "http.response",
    RESPONSE_TS,
    {**BASE_HTTP, "duration_ms": 100, "status_code": 200, "headers": RESPONSE_HEADERS},
)
FAILED_RESPONSE = http_line(
    "http.response", RESPONSE_TS, {**BASE_HTTP, "duration_ms": 100}, error="internal_error"
)
DISCONNECT = http_line(
    "http.disconnect", RESPONSE_TS, {**BASE_HTTP, "duration_ms": 100}, error="internal_error"
)
HTTP_EVENTS = [
    pytest.param(REQUEST, id="request"),
    pytest.param(RESPONSE, id="response"),
    pytest.param(DISCONNECT, id="disconnect"),
]
AUDIT_COMPLETED = RESPONSE  # a kept HTTP line for the version and failure tests

RECORDING_FINAL = {
    "category": "session_recording",
    "version": "1",
    "asciicast": '{"version":2}',
    "asciicast_final": True,
}
RECORDING_SEGMENT = {**RECORDING_FINAL, "asciicast_final": False}
RECORDING_HTTP = {
    **RECORDING_SEGMENT,
    "conn_id": "c1",
    "http": {
        "id": REQ_ID,
        "method": "POST",
        "proto": "HTTP/1.1",
        "path": "/api/v1/namespaces/placeholder-ns/pods/placeholder-pod/exec",
        "query": "command=sh&tty=true",
    },
}
CONNECTION = {
    "levelname": "info",
    "ts": "2026-12-09T10:00:01.000Z",
    "logger": "system",
    "message": "Authenticated connection",
    "version": "2.2.0-dev",
    "conn_id": "c1",
    "resource": RESOURCE,
}


def enc(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def apply(obj: dict[str, Any], line: bytes | None = None) -> bytes:
    result = LegacySplice().apply(enc(obj) if line is None else line, obj)
    assert result is not None
    return result


def parse_without_duplicates(line: bytes) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [key for key, _ in pairs]
        assert len(keys) == len(set(keys)), f"duplicate keys in {keys}"
        return dict(pairs)

    parsed = json.loads(line, object_pairs_hook=reject_duplicates)
    assert isinstance(parsed, dict)
    return parsed


def make_splice(**limits: int) -> tuple[LegacySplice, dict[str, list[int]]]:
    """A splice whose callbacks record their calls."""
    calls: dict[str, list[int]] = {"shim_failed": [], "unspliced": [], "unjoined": []}
    splice = LegacySplice(
        on_shim_failed=lambda: calls["shim_failed"].append(1),
        on_unspliced=lambda: calls["unspliced"].append(1),
        on_unjoined=lambda: calls["unjoined"].append(1),
        **limits,
    )
    return splice, calls


def ship(splice: LegacySplice, obj: dict[str, Any]) -> bytes | None:
    return splice.apply(enc(obj), obj)


def request_for(request_id: str, headers: Any = _ABSENT) -> dict[str, Any]:
    http = {**REQUEST["http"], "id": request_id}
    if headers is not _ABSENT:
        http["headers"] = headers
    return {**REQUEST, "http": http}


def response_for(request_id: str) -> dict[str, Any]:
    return {**RESPONSE, "http": {**RESPONSE["http"], "id": request_id}}


def joined(out: bytes | None) -> bool:
    """Whether a shipped response carries its request's headers."""
    assert out is not None
    return "request" in json.loads(out)


SPLICED = [
    pytest.param(RECORDING_FINAL, "session_recording", "session finished", id="recording-final"),
    pytest.param(
        RECORDING_SEGMENT, "session_recording", "session recording", id="recording-not-final"
    ),
    pytest.param(
        {k: v for k, v in RECORDING_FINAL.items() if k != "asciicast_final"},
        "session_recording",
        "session recording",
        id="recording-final-absent",
    ),
    pytest.param(
        {**RECORDING_FINAL, "asciicast_final": "true"},
        "session_recording",
        "session recording",
        id="recording-final-string-is-not-true",
    ),
    pytest.param(
        {**RECORDING_FINAL, "asciicast_final": 1},
        "session_recording",
        "session recording",
        id="recording-final-int-is-not-true",
    ),
    pytest.param(
        {**RECORDING_FINAL, "ssh": {"session_id": "s1", "channel": {"id": "ch1"}}},
        "session_recording",
        "session finished",
        id="recording-ssh-ids-add-nothing",
    ),
]


@pytest.mark.parametrize(("obj", "logger_name", "message"), SPLICED)
def test_a_qualifying_line_gains_the_logger_and_message_from_the_constant_table(
    obj: dict[str, Any], logger_name: str, message: str
) -> None:
    result = parse_without_duplicates(apply(obj))
    assert result == {**obj, "logger": logger_name, "message": message}


@pytest.mark.parametrize(("obj", "logger_name", "message"), SPLICED)
def test_every_original_byte_before_the_closing_brace_is_kept_as_a_prefix(
    obj: dict[str, Any], logger_name: str, message: str
) -> None:
    line = enc(obj)
    result = apply(obj, line)
    assert result.startswith(line[:-1])
    assert result.endswith(b"}")
    assert len(result) > len(line)


@pytest.mark.parametrize("trailer", [b"\n", b"\r\n", b"  ", b" \t\r\n", b"\r"])
def test_whitespace_after_the_closing_brace_is_preserved(trailer: bytes) -> None:
    line = enc(AUDIT_COMPLETED) + trailer
    result = apply(AUDIT_COMPLETED, line)
    assert result.endswith(b"}" + trailer)
    assert parse_without_duplicates(result)["logger"] == "audit"


def test_a_recording_line_gains_constant_text_and_copies_no_value_from_the_line() -> None:
    obj = {**RECORDING_FINAL, "user": {"id": SECRET}}
    line = enc(obj)
    spliced = apply(obj, line)[len(line) - 1 : -1]
    assert SECRET.encode() not in spliced


def test_the_splice_is_not_applied_twice_to_its_own_output() -> None:
    first = apply(AUDIT_COMPLETED)
    second = LegacySplice().apply(first, json.loads(first))
    assert second == first


@pytest.mark.parametrize(
    "extra",
    [
        pytest.param({"logger": "audit"}, id="logger-present"),
        pytest.param({"message": "API request completed"}, id="message-present"),
        pytest.param({"logger": "audit", "message": "API request completed"}, id="both-present"),
    ],
)
def test_a_line_that_already_has_logger_or_message_ships_raw_without_a_warning(
    extra: dict[str, Any],
) -> None:
    obj = {**AUDIT_COMPLETED, **extra, "version": "2"}
    line = enc(obj)
    with structlog.testing.capture_logs() as logs:
        assert apply(obj, line) == line
    assert logs == []


@pytest.mark.parametrize(
    "obj",
    [
        pytest.param({"category": "audit", "event": "pg.query", "version": "1"}, id="pg-event"),
        pytest.param({"category": "audit", "event": "Channel opened", "version": "1"}, id="ssh"),
        pytest.param({"category": "audit", "version": "1"}, id="audit-no-event"),
        pytest.param({"category": "audit", "event": ["x"], "version": "1"}, id="list-event"),
        pytest.param({**RESPONSE, "asciicast": "x"}, id="http-event-with-asciicast"),
        pytest.param({**RESPONSE, "category": "other"}, id="other"),
        pytest.param({k: v for k, v in RESPONSE.items() if k != "category"}, id="no-category"),
        pytest.param({**RESPONSE, "category": ["audit"]}, id="list-category"),
        pytest.param({**RESPONSE, "event": "http.cancel"}, id="unlisted-http-event"),
        pytest.param(
            {"category": "audit", "event": "API request completed", "version": "1"},
            id="removed-completed-event",
        ),
        pytest.param(
            {"category": "audit", "event": "API request failed", "version": "1"},
            id="removed-failed-event",
        ),
        pytest.param({"category": "audit", "event": "ssh.connect", "version": "1"}, id="ssh-event"),
    ],
)
def test_a_line_that_does_not_qualify_ships_raw_without_a_warning(obj: dict[str, Any]) -> None:
    line = enc(obj)
    with structlog.testing.capture_logs() as logs:
        assert apply(obj, line) == line
    assert logs == []


@pytest.mark.parametrize("line", [b'{"category":"audit"', b"", b"   ", b"[1]"])
def test_a_line_without_a_closing_brace_ships_raw(line: bytes) -> None:
    assert apply(AUDIT_COMPLETED, line) == line


@pytest.mark.parametrize("version", ["2", "1.0", "", "01"])
def test_an_unsupported_version_ships_raw(version: str) -> None:
    obj = {**AUDIT_COMPLETED, "version": version}
    line = enc(obj)
    assert apply(obj, line) == line


@pytest.mark.parametrize("version", [1, 1.0, True, None, ["1"], {"v": "1"}])
def test_a_non_string_version_ships_raw(version: object) -> None:
    obj = {**AUDIT_COMPLETED, "version": version}
    line = enc(obj)
    assert apply(obj, line) == line


def test_a_missing_version_ships_raw() -> None:
    obj = {k: v for k, v in AUDIT_COMPLETED.items() if k != "version"}
    line = enc(obj)
    assert apply(obj, line) == line


def test_an_unknown_version_logs_one_warning_with_category_and_version() -> None:
    obj = {**AUDIT_COMPLETED, "version": "2"}
    with structlog.testing.capture_logs() as logs:
        apply(obj)
    assert logs == [
        {"event": WARNING_EVENT, "log_level": "warning", "category": "audit", "version": "2"}
    ]


def test_a_recording_with_an_unknown_version_warns_under_the_recording_category() -> None:
    obj = {**RECORDING_FINAL, "version": "2"}
    with structlog.testing.capture_logs() as logs:
        apply(obj)
    assert [(e["category"], e["version"]) for e in logs] == [("session_recording", "2")]


def test_the_same_unknown_version_warns_once_per_splice_instance() -> None:
    obj = {**AUDIT_COMPLETED, "version": "2"}
    line = enc(obj)
    splice = LegacySplice()
    with structlog.testing.capture_logs() as logs:
        for _ in range(5):
            splice.apply(line, obj)
    assert len(logs) == 1


def test_each_distinct_unknown_version_warns_once() -> None:
    splice = LegacySplice()
    with structlog.testing.capture_logs() as logs:
        for version in ["2", "3", "2", "3", "4"]:
            obj = {**AUDIT_COMPLETED, "version": version}
            splice.apply(enc(obj), obj)
    assert [e["version"] for e in logs] == ["2", "3", "4"]


def test_the_same_version_warns_once_per_category() -> None:
    splice = LegacySplice()
    audit = {**AUDIT_COMPLETED, "version": "2"}
    recording = {**RECORDING_FINAL, "version": "2"}
    with structlog.testing.capture_logs() as logs:
        for obj in [audit, recording, audit, recording]:
            splice.apply(enc(obj), obj)
    assert [(e["category"], e["version"]) for e in logs] == [
        ("audit", "2"),
        ("session_recording", "2"),
    ]


def _distinct_pairs(count: int) -> list[dict[str, Any]]:
    """`count` objects with distinct (category, version) pairs, alternating categories."""
    bases = [AUDIT_COMPLETED, RECORDING_FINAL]
    return [{**bases[n % 2], "version": f"v{n // 2}"} for n in range(count)]


def test_eight_pairs_warn_then_one_suppressed_warning_then_nothing() -> None:
    splice = LegacySplice()
    pairs = _distinct_pairs(MAX_TRACKED_VERSIONS)
    with structlog.testing.capture_logs() as logs:
        for obj in pairs:
            splice.apply(enc(obj), obj)
        assert [e["event"] for e in logs] == [WARNING_EVENT] * MAX_TRACKED_VERSIONS
        for obj in _distinct_pairs(MAX_TRACKED_VERSIONS + 3)[MAX_TRACKED_VERSIONS:]:
            splice.apply(enc(obj), obj)
        assert [e["event"] for e in logs][MAX_TRACKED_VERSIONS:] == [SUPPRESSED_EVENT]
        # A pair already tracked stays quiet, and so does every further new pair.
        for obj in [*pairs, {**AUDIT_COMPLETED, "version": "brand-new"}]:
            splice.apply(enc(obj), obj)
    assert len(logs) == MAX_TRACKED_VERSIONS + 1
    assert logs[-1] == {"event": SUPPRESSED_EVENT, "log_level": "warning"}


def test_a_version_past_the_cap_still_ships_raw() -> None:
    splice = LegacySplice()
    for n in range(MAX_TRACKED_VERSIONS):
        obj = {**AUDIT_COMPLETED, "version": f"v{n}"}
        splice.apply(enc(obj), obj)
    overflow = {**AUDIT_COMPLETED, "version": "overflow"}
    line = enc(overflow)
    assert splice.apply(line, overflow) == line


def test_on_unspliced_is_called_once_per_unknown_version_line_including_repeats() -> None:
    calls: list[int] = []
    splice = LegacySplice(on_unspliced=lambda: calls.append(1))
    obj = {**AUDIT_COMPLETED, "version": "2"}
    for _ in range(3):
        splice.apply(enc(obj), obj)
    assert calls == [1, 1, 1]


def test_on_unspliced_keeps_counting_past_the_warning_cap() -> None:
    calls: list[int] = []
    splice = LegacySplice(on_unspliced=lambda: calls.append(1))
    objs = _distinct_pairs(MAX_TRACKED_VERSIONS + 4)
    with structlog.testing.capture_logs():
        for obj in objs:
            splice.apply(enc(obj), obj)
        for obj in objs:
            splice.apply(enc(obj), obj)
    assert len(calls) == 2 * len(objs)


def test_on_unspliced_counts_an_absent_version() -> None:
    calls: list[int] = []
    obj = {k: v for k, v in AUDIT_COMPLETED.items() if k != "version"}
    LegacySplice(on_unspliced=lambda: calls.append(1)).apply(enc(obj), obj)
    assert calls == [1]


@pytest.mark.parametrize(("obj", "logger_name", "message"), SPLICED)
def test_on_unspliced_is_not_called_for_a_spliced_line(
    obj: dict[str, Any], logger_name: str, message: str
) -> None:
    calls: list[int] = []
    LegacySplice(on_unspliced=lambda: calls.append(1)).apply(enc(obj), obj)
    assert calls == []


@pytest.mark.parametrize("obj", [RESPONSE, FAILED_RESPONSE, DISCONNECT, REQUEST, RECORDING_HTTP])
def test_on_unspliced_is_not_called_for_a_line_it_handles(obj: dict[str, Any]) -> None:
    splice, calls = make_splice()
    ship(splice, obj)
    assert calls["unspliced"] == []
    assert calls["shim_failed"] == []


@pytest.mark.parametrize(
    "obj",
    [
        pytest.param({**AUDIT_COMPLETED, "logger": "audit", "version": "2"}, id="has-logger"),
        pytest.param({**AUDIT_COMPLETED, "message": "m", "version": "2"}, id="has-message"),
        pytest.param({"category": "audit", "event": "pg.query", "version": "2"}, id="pg-event"),
        pytest.param({**RESPONSE, "category": "other", "version": "2"}, id="other"),
        pytest.param(
            {k: v for k, v in RESPONSE.items() if k != "category"} | {"version": "2"},
            id="no-category",
        ),
        pytest.param({**RESPONSE, "event": "http.cancel", "version": "2"}, id="unlisted-event"),
    ],
)
def test_on_unspliced_is_not_called_for_an_ineligible_line(obj: dict[str, Any]) -> None:
    calls: list[int] = []
    LegacySplice(on_unspliced=lambda: calls.append(1)).apply(enc(obj), obj)
    assert calls == []


UNSAFE_VERSIONS = [
    pytest.param("x" * 33, "<string>", id="string-over-32-chars"),
    pytest.param("a b", "<string>", id="string-with-space"),
    pytest.param('a"b', "<string>", id="string-with-quote"),
    pytest.param("a\nb", "<string>", id="string-with-newline"),
    pytest.param("vé", "<string>", id="string-non-ascii"),
    pytest.param(SECRET + " " + "y" * 40, "<string>", id="long-string-with-content"),
    pytest.param(2, "<number>", id="int"),
    pytest.param(2.5, "<number>", id="float"),
    pytest.param(True, "<boolean>", id="boolean-true"),
    pytest.param(False, "<boolean>", id="boolean-false"),
    pytest.param(None, "<null>", id="null"),
    pytest.param({"a": 1}, "<object>", id="object"),
    pytest.param([1], "<array>", id="array"),
]


@pytest.mark.parametrize(("version", "rendered"), UNSAFE_VERSIONS)
def test_an_unsafe_version_is_logged_as_a_type_name_never_as_its_value(
    version: object, rendered: str
) -> None:
    obj = {**AUDIT_COMPLETED, "version": version}
    with structlog.testing.capture_logs() as logs:
        apply(obj)
    assert [e["version"] for e in logs] == [rendered]
    assert SECRET not in repr(logs)


def test_an_absent_version_is_logged_as_absent() -> None:
    obj = {k: v for k, v in AUDIT_COMPLETED.items() if k != "version"}
    with structlog.testing.capture_logs() as logs:
        apply(obj)
    assert [e["version"] for e in logs] == ["<absent>"]


def test_a_string_of_32_safe_characters_is_logged_as_is() -> None:
    version = "A0._-" * 6 + "ab"
    assert len(version) == 32
    obj = {**AUDIT_COMPLETED, "version": version}
    with structlog.testing.capture_logs() as logs:
        apply(obj)
    assert [e["version"] for e in logs] == [version]


def test_distinct_unsafe_values_that_render_alike_share_one_warning() -> None:
    splice = LegacySplice()
    with structlog.testing.capture_logs() as logs:
        for version in [2, 3, 4.5]:
            obj = {**AUDIT_COMPLETED, "version": version}
            splice.apply(enc(obj), obj)
    assert [e["version"] for e in logs] == ["<number>"]


class _Boom(RuntimeError):
    pass


def _explode(*_args: object) -> bytes:
    raise _Boom(SECRET)


@pytest.fixture
def exploding_splice(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("gwops.shipper.wireformat._append", _explode)


@pytest.mark.usefixtures("exploding_splice")
def test_an_internal_failure_returns_the_raw_bytes() -> None:
    line = enc(AUDIT_COMPLETED)
    assert LegacySplice().apply(line, AUDIT_COMPLETED) == line


@pytest.mark.usefixtures("exploding_splice")
def test_an_internal_failure_calls_on_shim_failed_once_per_line() -> None:
    calls: list[int] = []
    splice = LegacySplice(on_shim_failed=lambda: calls.append(1))
    splice.apply(enc(AUDIT_COMPLETED), AUDIT_COMPLETED)
    assert calls == [1]
    splice.apply(enc(AUDIT_COMPLETED), AUDIT_COMPLETED)
    assert calls == [1, 1]


@pytest.mark.usefixtures("exploding_splice")
def test_an_internal_failure_with_no_callback_still_ships_the_raw_line() -> None:
    line = enc(AUDIT_COMPLETED)
    assert LegacySplice(on_shim_failed=None).apply(line, AUDIT_COMPLETED) == line


@pytest.mark.usefixtures("exploding_splice")
def test_an_internal_failure_logs_the_error_type_and_location_but_no_line_content() -> None:
    obj = {**AUDIT_COMPLETED, "user": {"id": SECRET}}
    with structlog.testing.capture_logs() as logs:
        LegacySplice().apply(enc(obj), obj)
    assert len(logs) == 1
    entry = logs[0]
    assert entry["event"] == FAILURE_EVENT
    assert entry["log_level"] == "error"
    assert entry["error_type"] == "_Boom"
    assert entry["location"].startswith("test_wireformat.py:")
    assert set(entry) == {"event", "log_level", "error_type", "location"}
    assert SECRET not in repr(logs)


# --- HTTP events: the response line carries the request -------------------------------------


def test_a_request_line_is_folded_away_and_is_not_counted_as_unspliced() -> None:
    splice, calls = make_splice()
    assert ship(splice, REQUEST) is None
    assert calls == {"shim_failed": [], "unspliced": [], "unjoined": []}


def test_a_response_joined_to_its_request_carries_every_legacy_member() -> None:
    splice, calls = make_splice()
    ship(splice, REQUEST)
    line = enc(RESPONSE)
    out = splice.apply(line, RESPONSE)
    assert out is not None
    assert out.startswith(line[:-1])
    assert parse_without_duplicates(out) == {
        **RESPONSE,
        "logger": "audit",
        "message": "API request completed",
        "request_id": REQ_ID,
        "requested_at": REQUEST_TS,
        "method": "GET",
        "proto": "HTTP/1.1",
        "url": "/api/items?limit=2",
        "request": {"headers": REQUEST_HEADERS},
        "response": {"status_code": 200, "headers": RESPONSE_HEADERS},
    }
    assert calls["unjoined"] == []


def test_extra_http_keys_stay_inside_the_http_object() -> None:
    obj = {**RESPONSE, "http": {**RESPONSE["http"], "trailers": {"X-Trailer": ["v"]}}}
    parsed = parse_without_duplicates(apply(obj))
    assert "trailers" not in parsed
    assert parsed["http"]["trailers"] == {"X-Trailer": ["v"]}
    assert parsed["response"] == {"status_code": 200, "headers": RESPONSE_HEADERS}


def test_requests_and_responses_interleaved_are_each_joined_to_their_own_request() -> None:
    splice, calls = make_splice()
    ship(splice, request_for("a", {"User-Agent": ["agent-a"]}))
    ship(splice, request_for("b", {"User-Agent": ["agent-b"]}))
    out_b = json.loads(ship(splice, response_for("b")) or b"")
    out_a = json.loads(ship(splice, response_for("a")) or b"")
    assert out_a["request"]["headers"] == {"User-Agent": ["agent-a"]}
    assert out_b["request"]["headers"] == {"User-Agent": ["agent-b"]}
    assert calls["unjoined"] == []


@pytest.mark.parametrize(
    ("obj", "message", "status", "has_headers"),
    [
        pytest.param(RESPONSE, "API request completed", 200, True, id="completed"),
        pytest.param(
            {**RESPONSE, "error": "aborted"}, "API request completed", 200, True, id="aborted"
        ),
        pytest.param(
            {**FAILED_RESPONSE, "error": "aborted"},
            "API request completed",
            0,
            False,
            id="aborted-with-no-response",
        ),
        pytest.param(FAILED_RESPONSE, "API request failed", 0, False, id="internal-error"),
        pytest.param(
            {**FAILED_RESPONSE, "http": {**RESPONSE["http"]}},
            "API request failed",
            200,
            True,
            id="internal-error-after-a-response",
        ),
        pytest.param(
            {**RESPONSE, "error": "something-new"},
            "API request completed",
            200,
            True,
            id="unknown-error-value",
        ),
    ],
)
def test_the_message_and_response_follow_the_error_and_the_status(
    obj: dict[str, Any], message: str, status: int, has_headers: bool
) -> None:
    splice, _ = make_splice()
    ship(splice, REQUEST)
    parsed = json.loads(ship(splice, obj) or b"")
    assert parsed["message"] == message
    assert parsed["response"]["status_code"] == status
    assert ("headers" in parsed["response"]) is has_headers


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        pytest.param(404, 404, id="int"),
        pytest.param(True, 0, id="bool-true"),
        pytest.param(False, 0, id="bool-false"),
        pytest.param("200", 0, id="string"),
        pytest.param(200.0, 0, id="float"),
        pytest.param(None, 0, id="null"),
        pytest.param(_ABSENT, 0, id="absent"),
    ],
)
def test_a_status_code_that_is_not_an_integer_is_reported_as_zero(
    status: object, expected: int
) -> None:
    http = {k: v for k, v in RESPONSE["http"].items() if k != "status_code"}
    if status is not _ABSENT:
        http["status_code"] = status
    parsed = json.loads(apply({**RESPONSE, "http": http}))
    assert parsed["response"]["status_code"] == expected
    assert type(parsed["response"]["status_code"]) is int


def test_an_upgrade_ships_at_the_101_and_the_later_disconnect_is_folded_away() -> None:
    splice, calls = make_splice()
    upgrade = {**RESPONSE, "http": {**RESPONSE["http"], "status_code": 101}}
    assert ship(splice, REQUEST) is None
    out = json.loads(ship(splice, upgrade) or b"")
    assert (out["message"], out["response"]["status_code"], joined(enc(out))) == (
        "API request completed",
        101,
        True,
    )
    assert ship(splice, DISCONNECT) is None
    assert calls == {"shim_failed": [], "unspliced": [], "unjoined": []}


def test_a_disconnect_with_nothing_held_is_still_folded_away_without_a_count() -> None:
    splice, calls = make_splice()
    assert ship(splice, DISCONNECT) is None
    assert calls == {"shim_failed": [], "unspliced": [], "unjoined": []}


def test_a_response_with_no_held_request_ships_without_request_and_is_counted() -> None:
    splice, calls = make_splice()
    line = enc(RESPONSE)
    out = splice.apply(line, RESPONSE)
    assert out is not None
    parsed = parse_without_duplicates(out)
    assert "request" not in parsed
    assert parsed["message"] == "API request completed"
    assert parsed["response"] == {"status_code": 200, "headers": RESPONSE_HEADERS}
    assert parsed["requested_at"] == REQUEST_TS  # response ts minus duration_ms
    assert calls["unjoined"] == [1]
    assert out.startswith(line[:-1])


def test_a_held_request_is_released_by_its_response() -> None:
    splice, calls = make_splice()
    ship(splice, REQUEST)
    assert joined(ship(splice, RESPONSE))
    assert not joined(ship(splice, RESPONSE))
    assert calls["unjoined"] == [1]


@pytest.mark.parametrize(
    ("ts", "duration", "expected"),
    [
        pytest.param(RESPONSE_TS, 100, "2026-12-09T10:00:11.900Z", id="subtracts-duration"),
        pytest.param(RESPONSE_TS, 1500, "2026-12-09T10:00:10.500Z", id="crosses-a-second"),
        pytest.param(RESPONSE_TS, 100.0, "2026-12-09T10:00:11.900Z", id="float-duration"),
        pytest.param(RESPONSE_TS, 0, RESPONSE_TS, id="zero-duration"),
        pytest.param(
            "2026-12-09T12:00:12.000+02:00", 100, "2026-12-09T10:00:11.900Z", id="offset-is-utc"
        ),
        pytest.param(RESPONSE_TS, _ABSENT, RESPONSE_TS, id="no-duration"),
        pytest.param(RESPONSE_TS, None, RESPONSE_TS, id="null-duration"),
        pytest.param(RESPONSE_TS, -5, RESPONSE_TS, id="negative-duration"),
        pytest.param(RESPONSE_TS, True, RESPONSE_TS, id="bool-duration"),
        pytest.param(RESPONSE_TS, "100", RESPONSE_TS, id="string-duration"),
        pytest.param("2026-12-09T10:00:12", 100, "2026-12-09T10:00:12", id="naive-ts"),
        pytest.param("not-a-time", 100, "not-a-time", id="unparsable-ts"),
        pytest.param(_ABSENT, 100, _ABSENT, id="no-ts"),
        pytest.param(None, 100, _ABSENT, id="null-ts"),
        pytest.param(1733738412, 100, _ABSENT, id="numeric-ts"),
    ],
)
def test_requested_at_falls_back_to_the_response_time_minus_the_duration(
    ts: object, duration: object, expected: object
) -> None:
    http = {k: v for k, v in RESPONSE["http"].items() if k != "duration_ms"}
    if duration is not _ABSENT:
        http["duration_ms"] = duration
    obj = {k: v for k, v in RESPONSE.items() if k != "ts"} | {"http": http}
    if ts is not _ABSENT:
        obj["ts"] = ts
    parsed = json.loads(apply(obj))
    if expected is _ABSENT:
        assert "requested_at" not in parsed
    else:
        assert parsed["requested_at"] == expected


def test_a_held_request_time_wins_over_the_computed_one() -> None:
    splice, _ = make_splice()
    ship(splice, {**REQUEST, "ts": "2026-12-09T09:59:00.000Z"})
    parsed = json.loads(ship(splice, RESPONSE) or b"")
    assert parsed["requested_at"] == "2026-12-09T09:59:00.000Z"


def test_a_held_request_without_a_usable_time_falls_back_to_the_computed_one() -> None:
    splice, _ = make_splice()
    ship(splice, {k: v for k, v in REQUEST.items() if k != "ts"})
    parsed = json.loads(ship(splice, RESPONSE) or b"")
    assert parsed["requested_at"] == REQUEST_TS
    assert "request" in parsed


@pytest.mark.parametrize(
    ("path", "query", "url"),
    [
        pytest.param("/api/items", "limit=2", "/api/items?limit=2", id="plain"),
        pytest.param("/", "", "/", id="root"),
        pytest.param("/a b", "", "/a%20b", id="space"),
        pytest.param("/a?b", "", "/a%3Fb", id="decoded-question-mark"),
        pytest.param("/a?b", "c=1", "/a%3Fb?c=1", id="decoded-question-mark-and-real-query"),
        pytest.param("/a#b", "", "/a%23b", id="hash"),
        pytest.param("/100%", "", "/100%25", id="percent"),
        pytest.param("/a%2Fb", "", "/a%252Fb", id="percent-sequence-in-the-decoded-path"),
        pytest.param("/café", "", "/caf%C3%A9", id="non-ascii"),
        pytest.param("/a\ud800b", "", "/a%EF%BF%BDb", id="lone-surrogate"),
        pytest.param("/a\nb\tc", "", "/a%0Ab%09c", id="control-characters"),
        pytest.param("/$&+,:;=@!'()*[]", "", "/$&+,:;=@!'()*[]", id="reserved-stay-unescaped"),
        pytest.param("/a-b_c.d~e", "", "/a-b_c.d~e", id="unreserved-stay-unescaped"),
        pytest.param("/p", "q=café&r=%20", "/p?q=café&r=%20", id="query-is-verbatim"),
    ],
)
def test_the_url_is_the_encoded_path_plus_the_raw_query(path: str, query: str, url: str) -> None:
    obj = {**RESPONSE, "http": {**RESPONSE["http"], "path": path, "query": query}}
    out = apply(obj)
    assert out.isascii()
    assert json.loads(out)["url"] == url


@pytest.mark.parametrize("query", [_ABSENT, None, 5, ""])
def test_no_question_mark_is_added_without_a_usable_query(query: object) -> None:
    http = {k: v for k, v in RESPONSE["http"].items() if k != "query"}
    if query is not _ABSENT:
        http["query"] = query
    assert json.loads(apply({**RESPONSE, "http": http}))["url"] == "/api/items"


def test_a_response_without_a_proto_still_ships_and_gains_no_proto() -> None:
    http = {k: v for k, v in RESPONSE["http"].items() if k != "proto"}
    parsed = json.loads(apply({**RESPONSE, "http": http}))
    assert "proto" not in parsed
    assert parsed["message"] == "API request completed"


def test_a_key_the_line_already_has_is_not_added_again() -> None:
    obj = {**RESPONSE, "method": "KEEP", "url": "keep-url", "response": {"mine": 1}}
    parsed = parse_without_duplicates(apply(obj))
    kept = (parsed["method"], parsed["url"], parsed["response"])
    assert kept == ("KEEP", "keep-url", {"mine": 1})
    assert parsed["request_id"] == REQ_ID
    assert parsed["message"] == "API request completed"


@pytest.mark.parametrize("trailer", [b"\n", b"\r\n", b" \t"])
def test_whitespace_after_a_joined_response_is_preserved(trailer: bytes) -> None:
    splice, _ = make_splice()
    ship(splice, REQUEST)
    out = splice.apply(enc(RESPONSE) + trailer, RESPONSE)
    assert out is not None
    assert out.endswith(b"}" + trailer)
    assert parse_without_duplicates(out)["request"] == {"headers": REQUEST_HEADERS}


# --- Held requests: bounds and eviction -----------------------------------------------------


def _join_outcomes(splice: LegacySplice, ids: list[str]) -> list[bool]:
    return [joined(ship(splice, response_for(request_id))) for request_id in ids]


def test_the_oldest_requests_are_evicted_first_past_the_entry_limit() -> None:
    splice, calls = make_splice(max_held=3)
    ids = [f"r{n}" for n in range(6)]
    for request_id in ids:
        assert ship(splice, request_for(request_id, {"A": ["b"]})) is None
    assert _join_outcomes(splice, ids) == [False, False, False, True, True, True]
    assert calls["unjoined"] == [1, 1, 1]


def test_the_oldest_requests_are_evicted_first_past_the_byte_limit() -> None:
    splice, calls = make_splice(max_held_bytes=1000)
    ids = [f"r{n}" for n in range(5)]
    for request_id in ids:
        ship(splice, request_for(request_id, {"X": ["a" * 400]}))
    assert _join_outcomes(splice, ids) == [False, False, False, True, True]
    assert len(calls["unjoined"]) == 3


def test_a_header_set_over_the_byte_limit_is_not_held_and_evicts_nothing_else() -> None:
    splice, calls = make_splice(max_held_bytes=1000)
    ship(splice, request_for("small-1", {"A": ["b"]}))
    assert ship(splice, request_for("huge", {"X": ["a" * 5000]})) is None
    ship(splice, request_for("small-2", {"A": ["c"]}))
    assert _join_outcomes(splice, ["small-1", "huge", "small-2"]) == [True, False, True]
    assert calls["unjoined"] == [1]


def test_responses_free_their_share_of_both_limits() -> None:
    splice, calls = make_splice(max_held=2, max_held_bytes=1000)
    for n in range(20):
        ship(splice, request_for(f"done-{n}", {"X": ["a" * 400]}))
        assert joined(ship(splice, response_for(f"done-{n}")))
    ids = ["last-1", "last-2"]
    for request_id in ids:
        ship(splice, request_for(request_id, {"X": ["a" * 400]}))
    assert _join_outcomes(splice, ids) == [True, True]
    assert calls["unjoined"] == []


def test_a_duplicate_http_id_replaces_the_held_request_and_does_not_use_a_second_slot() -> None:
    splice, calls = make_splice(max_held=2)
    ship(splice, request_for("dup", {"User-Agent": ["first"]}))
    ship(splice, request_for("dup", {"User-Agent": ["second"]}))
    ship(splice, request_for("other", {"User-Agent": ["other"]}))
    out = json.loads(ship(splice, response_for("dup")) or b"")
    assert out["request"]["headers"] == {"User-Agent": ["second"]}
    assert joined(ship(splice, response_for("other")))
    assert calls["unjoined"] == []


def test_a_duplicate_http_id_is_the_newest_entry_when_the_limit_is_hit() -> None:
    splice, _ = make_splice(max_held=2)
    ship(splice, request_for("a"))
    ship(splice, request_for("b"))
    ship(splice, request_for("a"))  # a is now newer than b
    ship(splice, request_for("c"))  # evicts b
    assert _join_outcomes(splice, ["b", "a", "c"]) == [False, True, True]


def test_a_duplicate_over_the_byte_limit_drops_the_earlier_entry_it_replaces() -> None:
    splice, _ = make_splice(max_held_bytes=1000)
    ship(splice, request_for("dup", {"A": ["b"]}))
    ship(splice, request_for("dup", {"X": ["a" * 5000]}))
    assert _join_outcomes(splice, ["dup"]) == [False]


# --- Failure handling ----------------------------------------------------------------------

_ABSENT_HTTP = pytest.param(_ABSENT, id="absent")
MALFORMED_HTTP = [
    _ABSENT_HTTP,
    pytest.param(None, id="null"),
    pytest.param("GET /", id="string"),
    pytest.param([BASE_HTTP], id="list"),
    pytest.param({}, id="empty"),
    pytest.param({**BASE_HTTP, "id": 5}, id="int-id"),
    pytest.param({**BASE_HTTP, "id": None}, id="null-id"),
    pytest.param({k: v for k, v in BASE_HTTP.items() if k != "method"}, id="no-method"),
    pytest.param({**BASE_HTTP, "method": ["GET"]}, id="list-method"),
    pytest.param({**BASE_HTTP, "path": None}, id="null-path"),
    pytest.param({k: v for k, v in BASE_HTTP.items() if k != "path"}, id="no-path"),
]


@pytest.mark.parametrize("http", MALFORMED_HTTP)
@pytest.mark.parametrize("event", ["http.request", "http.response", "http.disconnect"])
def test_a_malformed_http_object_ships_the_line_as_written_and_counts_unspliced(
    event: str, http: object
) -> None:
    obj = {k: v for k, v in RESPONSE.items() if k != "http"} | {"event": event}
    if http is not _ABSENT:
        obj["http"] = http
    splice, calls = make_splice()
    line = enc(obj)
    with structlog.testing.capture_logs() as logs:
        assert splice.apply(line, obj) == line
    assert calls == {"shim_failed": [], "unspliced": [1], "unjoined": []}
    assert logs == []


def test_a_malformed_response_does_not_release_a_held_request() -> None:
    splice, _ = make_splice()
    ship(splice, REQUEST)
    ship(splice, {**RESPONSE, "http": {**BASE_HTTP, "id": 5}})
    assert joined(ship(splice, RESPONSE))


@pytest.mark.parametrize("event", ["http.request", "http.response", "http.disconnect"])
@pytest.mark.parametrize("version", ["2", None, _ABSENT])
def test_an_unsupported_version_on_an_http_event_ships_raw_and_is_counted(
    event: str, version: object
) -> None:
    obj = {**RESPONSE, "event": event}
    if version is _ABSENT:
        del obj["version"]
    else:
        obj["version"] = version
    splice, calls = make_splice()
    line = enc(obj)
    with structlog.testing.capture_logs() as logs:
        assert splice.apply(line, obj) == line
    assert calls == {"shim_failed": [], "unspliced": [1], "unjoined": []}
    assert [e["event"] for e in logs] == [WARNING_EVENT]


def test_a_request_with_an_unsupported_version_is_not_held() -> None:
    splice, calls = make_splice()
    line = enc({**REQUEST, "version": "2"})
    with structlog.testing.capture_logs():
        assert splice.apply(line, {**REQUEST, "version": "2"}) == line
    assert not joined(ship(splice, RESPONSE))
    assert calls["unjoined"] == [1]


def test_a_request_whose_headers_cannot_be_held_ships_as_written_and_counts_shim_failed() -> None:
    splice, calls = make_splice()
    obj = {**REQUEST, "http": {**REQUEST["http"], "headers": {"X": {1, 2}}}}
    line = enc(REQUEST)
    with structlog.testing.capture_logs() as logs:
        assert splice.apply(line, obj) == line
    assert calls["shim_failed"] == [1]
    assert [e["event"] for e in logs] == [FAILURE_EVENT]


# --- Recording and connection lines ---------------------------------------------------------


@pytest.mark.parametrize(
    ("final", "message"), [(False, "session recording"), (True, "session finished")]
)
def test_a_recording_line_with_an_http_object_gains_the_request_members(
    final: bool, message: str
) -> None:
    obj = {**RECORDING_HTTP, "asciicast_final": final}
    line = enc(obj)
    out = apply(obj, line)
    assert out.startswith(line[:-1])
    assert parse_without_duplicates(out) == {
        **obj,
        "logger": "session_recording",
        "message": message,
        "request_id": REQ_ID,
        "method": "POST",
        "url": "/api/v1/namespaces/placeholder-ns/pods/placeholder-pod/exec?command=sh&tty=true",
        "proto": "HTTP/1.1",
    }


def test_a_recording_line_gains_no_requested_at_headers_or_response() -> None:
    parsed = json.loads(apply(RECORDING_HTTP))
    assert {"requested_at", "request", "response"} & parsed.keys() == set()


@pytest.mark.parametrize(
    "http",
    [
        pytest.param({"id": REQ_ID, "path": "/x"}, id="no-method"),
        pytest.param("POST /x", id="not-an-object"),
        pytest.param(None, id="null"),
    ],
)
def test_a_recording_line_with_a_malformed_http_object_gets_logger_and_message_and_counts(
    http: object,
) -> None:
    splice, calls = make_splice()
    obj = {**RECORDING_HTTP, "http": http}
    parsed = json.loads(splice.apply(enc(obj), obj) or b"")
    assert parsed == {**obj, "logger": "session_recording", "message": "session recording"}
    assert calls == {"shim_failed": [], "unspliced": [1], "unjoined": []}


def test_a_recording_line_with_no_http_object_counts_nothing() -> None:
    splice, calls = make_splice()
    obj = {k: v for k, v in RECORDING_HTTP.items() if k != "http"}
    assert splice.apply(enc(obj), obj) is not None
    assert calls == {"shim_failed": [], "unspliced": [], "unjoined": []}


def test_a_recording_line_with_an_http_object_is_not_held_or_merged() -> None:
    splice, _ = make_splice()
    assert splice.apply(enc(RECORDING_HTTP), RECORDING_HTTP) is not None
    assert not joined(ship(splice, RESPONSE))


def test_a_connection_line_with_a_nested_resource_gains_the_two_legacy_members() -> None:
    line = enc(CONNECTION)
    out = apply(CONNECTION, line)
    assert out.startswith(line[:-1])
    assert parse_without_duplicates(out) == {
        **CONNECTION,
        "resource_type": "WEB_APP",
        "resource_address": "app.example.test",
    }


def test_a_connection_line_with_one_top_level_member_gains_only_the_other() -> None:
    obj = {**CONNECTION, "resource_type": "SSH"}
    parsed = parse_without_duplicates(apply(obj))
    assert (parsed["resource_type"], parsed["resource_address"]) == ("SSH", "app.example.test")


@pytest.mark.parametrize(
    "obj",
    [
        pytest.param(
            {
                **{k: v for k, v in CONNECTION.items() if k != "resource"},
                "version": "2.0.0",
                "user": USER,
                "resource_type": "WEB_APP",
                "resource_address": "app.example.test",
            },
            id="2.0.0-top-level-fields",
        ),
        pytest.param(
            {k: v for k, v in CONNECTION.items() if k != "resource"}, id="no-resource-at-all"
        ),
        pytest.param({**CONNECTION, "resource": "WEB_APP"}, id="resource-string"),
        pytest.param({**CONNECTION, "resource": None}, id="resource-null"),
        pytest.param({**CONNECTION, "resource": [RESOURCE]}, id="resource-list"),
        pytest.param(
            {**CONNECTION, "resource_type": "WEB_APP", "resource_address": "a"},
            id="both-members-already-present",
        ),
    ],
)
def test_a_connection_line_without_something_to_add_ships_byte_identical(
    obj: dict[str, Any],
) -> None:
    splice, calls = make_splice()
    line = enc(obj)
    assert splice.apply(line, obj) == line
    assert calls == {"shim_failed": [], "unspliced": [], "unjoined": []}


@pytest.mark.parametrize(
    ("resource", "added"),
    [
        pytest.param({"type": "WEB_APP"}, {"resource_type": "WEB_APP"}, id="no-address"),
        pytest.param({"address": "x"}, {"resource_address": "x"}, id="no-type"),
        pytest.param(
            {**RESOURCE, "type": 5}, {"resource_address": "app.example.test"}, id="int-type"
        ),
        pytest.param(
            {**RESOURCE, "address": None}, {"resource_type": "WEB_APP"}, id="null-address"
        ),
    ],
)
def test_an_incomplete_nested_resource_gives_what_is_usable_and_counts_unspliced_once(
    resource: dict[str, Any], added: dict[str, str]
) -> None:
    splice, calls = make_splice()
    obj = {**CONNECTION, "resource": resource}
    out = splice.apply(enc(obj), obj)
    assert out is not None
    assert parse_without_duplicates(out) == {**obj, **added}
    assert calls == {"shim_failed": [], "unspliced": [1], "unjoined": []}


def test_an_empty_nested_resource_ships_unchanged_and_counts_unspliced_once() -> None:
    splice, calls = make_splice()
    obj = {**CONNECTION, "resource": {}}
    line = enc(obj)
    assert splice.apply(line, obj) == line
    assert calls == {"shim_failed": [], "unspliced": [1], "unjoined": []}


# --- 2.0.0 lines ---------------------------------------------------------------------------

LEGACY_2_0_0_LINES = [
    pytest.param(
        b'{"levelname":"info","ts":"2026-12-09T10:00:12.000Z","logger":"audit",'
        b'"caller":"audit/http.go:88","message":"API request completed","version":"2.0.0",'
        b'"conn_id":"c1","request_id":"req-1","method":"GET","url":"/a",'
        b'"request":{"headers":{"User-Agent":["x"]}},"response":{"status_code":200}}',
        id="audit-completed",
    ),
    pytest.param(
        b'{"levelname":"error","ts":"2026-12-09T10:00:12.000Z","logger":"audit",'
        b'"message":"API request failed","version":"2.0.0","conn_id":"c1","request_id":"r2",'
        b'"method":"POST","url":"/a","response":{"status_code":0}}',
        id="audit-failed",
    ),
    pytest.param(
        b'{"levelname":"info","logger":"session_recording","message":"session recording",'
        b'"version":"2.0.0","conn_id":"c1","asciicast":"[0.1,\\"o\\",\\"x\\"]",'
        b'"ssh":{"id":"s1","channel":{"id":"ch1","type":"session"}}}',
        id="recording",
    ),
    pytest.param(
        b'{"levelname":"info","logger":"system","message":"Authenticated connection",'
        b'"version":"2.0.0","user":{"username":"placeholder-user"},"conn_id":"c1",'
        b'"resource_type":"WEB_APP","resource_address":"app.example.test"}',
        id="connection",
    ),
    pytest.param(
        b'{"levelname":"info","logger":"system","message":"Starting SSH proxy",'
        b'"version":"2.0.0","resource":{"type":"SSH","address":"x"}}',
        id="other-system-line-with-a-resource-object",
    ),
]


@pytest.mark.parametrize("line", LEGACY_2_0_0_LINES)
def test_a_2_0_0_line_ships_byte_identical(line: bytes) -> None:
    splice, calls = make_splice()
    with structlog.testing.capture_logs() as logs:
        assert splice.apply(line, json.loads(line)) == line
    assert calls == {"shim_failed": [], "unspliced": [], "unjoined": []}
    assert logs == []


# --- Equivalence with the 2.0.0 shape ------------------------------------------------------

_LEGACY_USER = (
    b'"user":{"id":"VXNlcjpwbGFjZWhvbGRlci11c2VyLWlk","username":"placeholder-user",'
    b'"groups":["example-client-group"]}'
)
EQUIVALENT_REQUESTS = [
    pytest.param(
        REQUEST,
        RESPONSE,
        b'{"levelname":"info","ts":"2026-12-09T10:00:12.000Z","logger":"audit",'
        b'"message":"API request completed","version":"2.0.0","conn_id":"c1",' + _LEGACY_USER + b","
        b'"request_id":"0b1c2d3e-0000-4000-8000-000000000001",'
        b'"requested_at":"2026-12-09T10:00:11.900Z","method":"GET","url":"/api/items?limit=2",'
        b'"request":{"headers":{"User-Agent":["placeholder-agent/1.0"],'
        b'"Kubectl-Command":["kubectl get"],"Kubectl-Session":["placeholder-session"],'
        b'"Authorization":["REDACTED"]}},'
        b'"response":{"status_code":200,"headers":{"Content-Type":["application/json"]}}}',
        id="completed-with-query",
    ),
    pytest.param(
        {**REQUEST, "http": {**REQUEST["http"], "method": "POST", "path": "/api/a b", "query": ""}},
        {
            **FAILED_RESPONSE,
            "http": {**FAILED_RESPONSE["http"], "method": "POST", "path": "/api/a b", "query": ""},
        },
        b'{"levelname":"error","ts":"2026-12-09T10:00:12.000Z","logger":"audit",'
        b'"message":"API request failed","version":"2.0.0","conn_id":"c1",' + _LEGACY_USER + b","
        b'"request_id":"0b1c2d3e-0000-4000-8000-000000000001",'
        b'"requested_at":"2026-12-09T10:00:11.900Z","method":"POST","url":"/api/a%20b",'
        b'"request":{"headers":{"User-Agent":["placeholder-agent/1.0"],'
        b'"Kubectl-Command":["kubectl get"],"Kubectl-Session":["placeholder-session"],'
        b'"Authorization":["REDACTED"]}},"response":{"status_code":0}}',
        id="failed-with-encoded-path",
    ),
    pytest.param(
        {**REQUEST, "http": {**REQUEST["http"], **RECORDING_HTTP["http"]}},
        {
            **RESPONSE,
            "http": {**RESPONSE["http"], **RECORDING_HTTP["http"], "status_code": 101},
        },
        b'{"levelname":"info","ts":"2026-12-09T10:00:12.000Z","logger":"audit",'
        b'"message":"API request completed","version":"2.0.0","conn_id":"c1",' + _LEGACY_USER + b","
        b'"request_id":"0b1c2d3e-0000-4000-8000-000000000001",'
        b'"requested_at":"2026-12-09T10:00:11.900Z","method":"POST",'
        b'"url":"/api/v1/namespaces/placeholder-ns/pods/placeholder-pod/exec?command=sh&tty=true",'
        b'"request":{"headers":{"User-Agent":["placeholder-agent/1.0"],'
        b'"Kubectl-Command":["kubectl get"],"Kubectl-Session":["placeholder-session"],'
        b'"Authorization":["REDACTED"]}},'
        b'"response":{"status_code":101,"headers":{"Content-Type":["application/json"]}}}',
        id="kubernetes-exec-upgrade",
    ),
]


def old_receiver_view(obj: dict[str, Any]) -> dict[str, Any]:
    """Exactly the fields a receiver written for the 2.0.0 line shape reads from an HTTP line."""
    headers = obj.get("request", {}).get("headers", {})
    assert obj["url"].startswith("/")
    return {
        "logger": obj["logger"],
        "message": obj["message"],
        "conn_id": obj["conn_id"],
        "method": obj["method"],
        "url": obj["url"],
        "requested_at": obj.get("requested_at") or obj["ts"],
        "request_id": obj["request_id"],
        "status_code": obj["response"]["status_code"],
        "user": obj["user"],
        "user_agent": headers.get("User-Agent"),
        "kubectl_command": headers.get("Kubectl-Command"),
        "kubectl_session": headers.get("Kubectl-Session"),
    }


@pytest.mark.parametrize(("request_obj", "response_obj", "legacy_line"), EQUIVALENT_REQUESTS)
def test_a_joined_line_reads_the_same_to_an_old_receiver_as_the_2_0_0_line(
    request_obj: dict[str, Any], response_obj: dict[str, Any], legacy_line: bytes
) -> None:
    splice, _ = make_splice()
    ship(splice, request_obj)
    out = ship(splice, response_obj)
    assert out is not None
    assert old_receiver_view(json.loads(out)) == old_receiver_view(json.loads(legacy_line))


# --- Line size cap -------------------------------------------------------------------------


def _joined_response_lengths() -> tuple[int, int, int]:
    """Lengths of the response line as written, joined with everything, and without headers."""
    splice, _ = make_splice()
    ship(splice, REQUEST)
    full = ship(splice, RESPONSE)
    assert full is not None
    splice, _ = make_splice()
    ship(splice, REQUEST)
    slim = {**RESPONSE, "http": {k: v for k, v in RESPONSE["http"].items() if k != "headers"}}
    bare = ship(splice, slim)
    assert bare is not None
    return len(enc(RESPONSE)), len(full), len(bare)


def test_a_response_that_fits_exactly_at_the_cap_ships_whole(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, full, _ = _joined_response_lengths()
    monkeypatch.setattr("gwops.shipper.wireformat.LINE_MAX_BYTES", full)
    splice, calls = make_splice()
    ship(splice, REQUEST)
    out = ship(splice, RESPONSE)
    assert out is not None
    assert len(out) == full
    assert "request" in json.loads(out)
    assert calls["unspliced"] == []


def test_a_response_over_the_cap_ships_without_request_and_response_headers_and_counts_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, full, _ = _joined_response_lengths()
    monkeypatch.setattr("gwops.shipper.wireformat.LINE_MAX_BYTES", full - 1)
    splice, calls = make_splice()
    ship(splice, REQUEST)
    out = ship(splice, RESPONSE)
    assert out is not None
    assert len(out) <= full - 1
    parsed = parse_without_duplicates(out)
    assert "request" not in parsed
    assert parsed["response"] == {"status_code": 200}
    assert parsed["message"] == "API request completed"
    assert parsed["request_id"] == REQ_ID
    assert calls == {"shim_failed": [], "unspliced": [1], "unjoined": []}


def test_a_response_that_cannot_fit_even_without_headers_ships_as_written_and_counts_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original, _, _ = _joined_response_lengths()
    monkeypatch.setattr("gwops.shipper.wireformat.LINE_MAX_BYTES", original + 5)
    splice, calls = make_splice()
    ship(splice, REQUEST)
    line = enc(RESPONSE)
    assert splice.apply(line, RESPONSE) == line
    assert calls == {"shim_failed": [], "unspliced": [1], "unjoined": []}


def test_a_response_already_over_the_cap_ships_as_written_and_counts_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr("gwops.shipper.wireformat.LINE_MAX_BYTES", 10)
    splice, calls = make_splice()
    line = enc(RESPONSE)
    assert splice.apply(line, RESPONSE) == line
    assert calls["unspliced"] == [1]


def test_a_recording_over_the_cap_drops_its_request_members_first(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    line = enc(RECORDING_HTTP)
    full = len(apply(RECORDING_HTTP))
    base = len(apply({k: v for k, v in RECORDING_HTTP.items() if k != "http"}, line))
    assert base < full
    monkeypatch.setattr("gwops.shipper.wireformat.LINE_MAX_BYTES", full - 1)
    splice, calls = make_splice()
    out = splice.apply(line, RECORDING_HTTP)
    assert out is not None
    parsed = parse_without_duplicates(out)
    assert (parsed["logger"], parsed["message"]) == ("session_recording", "session recording")
    assert "request_id" not in parsed
    assert calls["unspliced"] == [1]


@pytest.mark.parametrize(
    "recording", [RECORDING_HTTP, {**RECORDING_HTTP, "http": {"id": 1}}], ids=["valid", "malformed"]
)
def test_a_recording_that_cannot_take_logger_and_message_ships_raw_and_counts_once(
    monkeypatch: pytest.MonkeyPatch, recording: dict[str, Any]
) -> None:
    line = enc(recording)
    monkeypatch.setattr("gwops.shipper.wireformat.LINE_MAX_BYTES", len(line) + 5)
    splice, calls = make_splice()
    assert splice.apply(line, recording) == line
    assert calls["unspliced"] == [1]


def test_a_recording_without_http_over_the_cap_ships_raw_and_counts_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    line = enc(RECORDING_FINAL)
    monkeypatch.setattr("gwops.shipper.wireformat.LINE_MAX_BYTES", len(line) + 5)
    splice, calls = make_splice()
    assert splice.apply(line, RECORDING_FINAL) == line
    assert calls["unspliced"] == [1]


# --- Per-entry cap on held headers ---------------------------------------------------------


def test_the_default_entry_cap_holds_64_kib_of_headers_and_refuses_more() -> None:
    splice, calls = make_splice()
    ship(splice, request_for("under", {"X": ["a" * 60_000]}))
    ship(splice, request_for("over", {"X": ["a" * 70_000]}))
    assert _join_outcomes(splice, ["under", "over"]) == [True, False]
    assert calls["unjoined"] == [1]


def test_requests_over_the_entry_cap_are_not_held_and_evict_nobody() -> None:
    splice, calls = make_splice(max_entry_bytes=500, max_held_bytes=1000)
    small = ["s1", "s2", "s3"]
    for request_id in small:
        ship(splice, request_for(request_id, {"A": ["b"]}))
    large = [f"l{n}" for n in range(5)]
    for request_id in large:
        assert ship(splice, request_for(request_id, {"X": ["a" * 600]})) is None
    assert _join_outcomes(splice, [*small, *large]) == [True] * 3 + [False] * 5
    assert calls["unjoined"] == [1] * 5


def test_the_entry_cap_never_exceeds_the_total_byte_limit() -> None:
    splice, _ = make_splice(max_entry_bytes=10_000, max_held_bytes=1000)
    ship(splice, request_for("small", {"A": ["b"]}))
    ship(splice, request_for("big", {"X": ["a" * 2000]}))
    assert _join_outcomes(splice, ["small", "big"]) == [True, False]


# --- Held header values stay out of logs and counters --------------------------------------


def test_held_header_values_never_reach_logs_or_counters_even_when_splicing_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    drops = DropCounters()
    splice = LegacySplice(
        on_shim_failed=drops.count_shim_failed,
        on_unspliced=drops.count_unspliced,
        on_unjoined=drops.count_unjoined,
        max_held=2,
        max_entry_bytes=300,
    )
    secret_headers = {"Authorization": [SECRET], "Cookie": [SECRET + "-cookie"]}
    with structlog.testing.capture_logs() as logs:
        ship(splice, request_for("a", secret_headers))
        ship(splice, request_for("b", secret_headers))
        ship(splice, request_for("c", secret_headers))  # evicts a
        ship(splice, request_for("big", {"X": [SECRET * 100]}))  # over the entry cap
        ship(splice, response_for("a"))  # unjoined
        ship(splice, {**request_for("v", secret_headers), "version": "2"})  # unsupported
        ship(splice, response_for("b"))  # joined
        monkeypatch.setattr(
            "gwops.shipper.wireformat._append",
            lambda *args: (_ for _ in ()).throw(_Boom(repr(args))),
        )
        ship(splice, response_for("c"))  # the splice fails with the headers in its arguments
    assert drops.shim_failed == 1
    assert [e["event"] for e in logs].count(FAILURE_EVENT) == 1
    assert SECRET not in repr(logs)
    assert SECRET not in repr(drops.snapshot()) + repr(drops.take_changed())
