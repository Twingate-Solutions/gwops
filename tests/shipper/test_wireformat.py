"""LegacySplice: adds `logger` and `message` to category-keyed lines for a logger-keyed receiver."""

import json
from typing import Any

import pytest
import structlog.testing

from gwops.shipper.wireformat import LegacySplice

SECRET = "hunter2-line-content"
MAX_TRACKED_VERSIONS = 8
WARNING_EVENT = "shipper.wire_version_unknown"
SUPPRESSED_EVENT = "shipper.wire_version_unknown_suppressed"
FAILURE_EVENT = "shipper.shim_failed"

AUDIT_COMPLETED = {
    "category": "audit",
    "event": "API request completed",
    "version": "1",
    "user": {"id": "u1"},
}
AUDIT_FAILED = {**AUDIT_COMPLETED, "event": "API request failed"}
RECORDING_FINAL = {
    "category": "session_recording",
    "version": "1",
    "asciicast": '{"version":2}',
    "asciicast_final": True,
}
RECORDING_SEGMENT = {**RECORDING_FINAL, "asciicast_final": False}


def enc(obj: dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def apply(obj: dict[str, Any], line: bytes | None = None) -> bytes:
    return LegacySplice().apply(enc(obj) if line is None else line, obj)


def parse_without_duplicates(line: bytes) -> dict[str, Any]:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [key for key, _ in pairs]
        assert len(keys) == len(set(keys)), f"duplicate keys in {keys}"
        return dict(pairs)

    parsed = json.loads(line, object_pairs_hook=reject_duplicates)
    assert isinstance(parsed, dict)
    return parsed


SPLICED = [
    pytest.param(AUDIT_COMPLETED, "audit", "API request completed", id="audit-completed"),
    pytest.param(AUDIT_FAILED, "audit", "API request failed", id="audit-failed"),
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


def test_spliced_bytes_do_not_copy_any_value_from_the_line() -> None:
    obj = {**AUDIT_COMPLETED, "user": {"id": SECRET}}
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
        pytest.param(
            {
                "category": "audit",
                "event": "API request completed",
                "asciicast": "x",
                "version": "1",
            },
            id="audit-with-asciicast",
        ),
        pytest.param(
            {"category": "other", "event": "API request completed", "version": "1"}, id="other"
        ),
        pytest.param({"event": "API request completed", "version": "1"}, id="no-category"),
        pytest.param(
            {"category": ["audit"], "event": "API request completed", "version": "1"},
            id="list-category",
        ),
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


@pytest.mark.parametrize(
    "obj",
    [
        pytest.param({**AUDIT_COMPLETED, "logger": "audit", "version": "2"}, id="has-logger"),
        pytest.param({**AUDIT_COMPLETED, "message": "m", "version": "2"}, id="has-message"),
        pytest.param({"category": "audit", "event": "pg.query", "version": "2"}, id="pg-event"),
        pytest.param(
            {"category": "other", "event": "API request completed", "version": "2"}, id="other"
        ),
        pytest.param({"event": "API request completed", "version": "2"}, id="no-category"),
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


def _explode(_obj: object) -> bytes:
    raise _Boom(SECRET)


@pytest.fixture
def exploding_splice(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(LegacySplice, "_addition", staticmethod(_explode))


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
