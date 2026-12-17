"""Scrubbed real-gateway fixture: no tenant data in it, and the filter's verdict on every line."""

import base64
import binascii
import json
import re
from collections import Counter
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from gwops.reconciler.core import RemoteWebApp
from gwops.shipper.filter import DropReason, classify
from gwops.supervisor.main import BootstrapResult, bootstrap
from tests.drops_support import expected_drops
from tests.on_demand_support import make_settings

FIXTURE = Path(__file__).parent.parent / "fixtures" / "webapp_gateway_lines.ndjson"
RECORDING_FIXTURE = Path(__file__).parent.parent / "fixtures" / "ga_recording_lines.ndjson"
CATEGORY_FIXTURE = Path(__file__).parent.parent / "fixtures" / "category_keyed_lines.ndjson"
GW = "g-1"
OTHER_GW = "g-2"


def _seed(wire_format: str = "legacy", *, ship_postgres: bool = False) -> str:
    """A recording seed; PostgreSQL shipping needs https (nothing is dialled in these tests)."""
    scheme = "https" if ship_postgres else "http"
    return (
        "twingate:\n  network: acme\n  gateway_id: g-1\n"
        "recording:\n  enabled: true\n"
        f"  receiver_url: {scheme}://gatorcast.test:8000\n"
        f"  wire_format: {wire_format}\n"
        f"  ship_postgres: {str(ship_postgres).lower()}\n"
    )


# Hand-checked against the fixture: 158 lines = 151 JSON + 7 plain text (the `Error: use of closed
# network connection` line and the cobra usage block, with its blank line, that the GA binary
# prints on SIGTERM). Of the JSON lines, 58 are `Authenticated connection` (logger `system`, all
# WEB_APP) and 55 are `API request completed` (logger `audit`): 113 kept. The other 38 are
# `system` lines: startup, shutdown (`HTTP proxy stopped with error`, `Proxy component error`),
# cert reloads, `No redirect received`, `failed to serve request`,
# `Failed to authenticate connection`, and 7 standard-library lines the GA binary routes through
# the `system` logger (`http: proxy error: ...`, `Unsolicited response received ...`).
KEPT = 113
PLAIN = 7
STDLIB = 7
DROPPED = expected_drops(not_json=PLAIN, not_allowlisted=38)

# `Authenticated connection` lines per resource_address (sums to the 58 above).
AUTH_BY_APP = {
    "echo-plain": 18,
    "echo-tls": 8,
    "echo-vca": 1,
    "echo-wrongfull": 5,
    "verifier-a": 24,
    "verifier-b": 2,
}

_CREDENTIAL_HEADERS = {"authorization", "cookie", "set-cookie", "x-api-key"}
_TWINGATE_ID_KINDS = (
    "Resource:", "Group:", "Gateway:", "ServiceAccount", "RemoteNetwork:", "Connector:", "User:"
)  # fmt: skip


def _raw_lines() -> list[bytes]:
    return FIXTURE.read_bytes().splitlines()  # LF or CRLF, per checkout


def _headers(obj: dict[str, Any]) -> list[tuple[str, list[str]]]:
    found = []
    for side in ("request", "response"):
        block = obj.get(side)
        if isinstance(block, dict):
            found += list((block.get("headers") or {}).items())
    return found


class TestFixtureHygiene:
    """The fixture is committed, so it must carry placeholders only."""

    def test_shape_is_158_lines_of_which_7_are_plain_text(self) -> None:
        lines = _raw_lines()
        assert FIXTURE.read_bytes().endswith(b"\n")
        assert len(lines) == 158
        assert sum(not line.startswith(b"{") for line in lines) == PLAIN
        for line in lines:
            if line.startswith(b"{"):
                json.loads(line)

    def test_no_tenant_host_or_integration_run_names(self) -> None:
        text = FIXTURE.read_text(encoding="utf-8")
        assert re.search(r"[A-Za-z0-9-]+\.twingate\.com", text) is None
        assert "gwops-it-" not in text

    def test_no_private_ip_addresses(self) -> None:
        text = FIXTURE.read_text(encoding="utf-8")
        private = re.compile(
            r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b"
        )
        assert private.findall(text) == []
        assert re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text), "expected a documentation IP"

    def test_no_email_addresses(self) -> None:
        assert "@" not in FIXTURE.read_text(encoding="utf-8")

    def test_credential_header_values_are_placeholders(self) -> None:
        seen: set[str] = set()
        for line in _raw_lines():
            if not line.startswith(b"{"):
                continue
            for name, values in _headers(json.loads(line)):
                if name.lower() in _CREDENTIAL_HEADERS:
                    seen.add(name.lower())
                    assert values
                    assert all("PLACEHOLDER" in value for value in values), (name, values)
        assert seen == {"authorization", "cookie", "x-api-key"}

    def test_twingate_ids_decode_to_placeholders(self) -> None:
        checked = 0
        for token in set(re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", FIXTURE.read_text("utf-8"))):
            try:
                decoded = base64.b64decode(token, validate=True).decode("ascii")
            except (binascii.Error, UnicodeDecodeError):
                continue
            if decoded.startswith(_TWINGATE_ID_KINDS):
                checked += 1
                assert "placeholder" in decoded, decoded
        assert checked >= 2  # user/key id and the service-account group id


class TestClassifyReplay:
    """Every fixture line through the pure classifier."""

    def test_counts_per_reason_match_the_hand_checked_expectation(self) -> None:
        verdicts = [classify(line) for line in _raw_lines()]
        assert sum(v.keep for v in verdicts) == KEPT
        dropped = Counter(v.reason for v in verdicts if not v.keep)
        assert {r.value: dropped.get(r, 0) for r in DropReason} == DROPPED

    def test_every_kept_line_is_an_allowlisted_shape(self) -> None:
        shapes: Counter[tuple[str, str]] = Counter()
        for line in _raw_lines():
            verdict = classify(line)
            if verdict.keep:
                assert verdict.obj == json.loads(line)
                shapes[(verdict.obj["logger"], verdict.obj["message"])] += 1
        assert shapes == {
            ("system", "Authenticated connection"): 58,
            ("audit", "API request completed"): 55,
        }

    def test_every_plain_text_line_is_dropped_as_not_json(self) -> None:
        plain = [line for line in _raw_lines() if not line.startswith(b"{")]
        assert len(plain) == PLAIN
        assert {classify(line).reason for line in plain} == {DropReason.NOT_JSON}

    def test_stdlib_log_lines_are_system_json_lines_and_are_dropped(self) -> None:
        stdlib = [
            json.loads(line)
            for line in _raw_lines()
            if line.startswith(b"{") and (b"http: proxy error" in line or b"Unsolicited" in line)
        ]
        assert len(stdlib) == STDLIB
        assert {o["logger"] for o in stdlib} == {"system"}
        assert all(not classify(json.dumps(o).encode()).keep for o in stdlib)

    def test_service_lines_are_dropped_as_not_allowlisted(self) -> None:
        service = [
            line
            for line in _raw_lines()
            if b'"logger":"system",' in line and b"Authenticated connection" not in line
        ]
        assert len(service) == DROPPED["not_allowlisted"]
        assert {classify(line).reason for line in service} == {DropReason.NOT_ALLOWLISTED}


def _recording_lines() -> list[bytes]:
    return RECORDING_FIXTURE.read_bytes().splitlines()


class TestRecordingFixture:
    """Hand-built GA-shaped SSH (segmented) and Kubernetes sessions: placeholders only."""

    def test_shape_and_hygiene(self) -> None:
        text = RECORDING_FIXTURE.read_text(encoding="utf-8")
        lines = _recording_lines()
        assert len(lines) == 11
        assert all(json.loads(line)["version"] == "2.0.0" for line in lines)
        assert "@" not in text
        assert "gateway.audit" not in text and '"logger":"gateway"' not in text
        for token in set(re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text)):
            try:
                decoded = base64.b64decode(token, validate=True).decode("ascii")
            except (binascii.Error, UnicodeDecodeError):
                continue
            if decoded.startswith(_TWINGATE_ID_KINDS):
                assert "placeholder" in decoded, decoded

    def test_verdicts_per_logger_and_message(self) -> None:
        verdicts = [classify(line) for line in _recording_lines()]
        shapes: Counter[tuple[str, str]] = Counter(
            (v.obj["logger"], v.obj["message"]) for v in verdicts if v.keep and v.obj
        )
        assert shapes == {
            ("system", "Authenticated connection"): 2,
            ("audit", "API request completed"): 1,
            ("session_recording", "session recording"): 3,
            ("session_recording", "session finished"): 2,
        }
        dropped = Counter(v.reason for v in verdicts if not v.keep)
        assert dropped == {DropReason.NOT_ALLOWLISTED: 3}  # `Starting SSH proxy`, 2 SSH audit

    def test_an_ssh_session_is_several_segment_lines_then_a_final_line(self) -> None:
        ssh = [
            json.loads(line)
            for line in _recording_lines()
            if classify(line).keep and b'"logger":"session_recording"' in line and b'"ssh":' in line
        ]
        assert [o["message"] for o in ssh] == [
            "session recording",
            "session recording",
            "session finished",
        ]
        assert [o["asciicast_sequence_num"] for o in ssh] == [1, 2, 3]
        assert len({o["conn_id"] for o in ssh}) == 1
        assert all(isinstance(o["asciicast"], str) and o["asciicast"] for o in ssh)

    async def test_every_kept_line_is_spooled_as_the_original_bytes(
        self, fake_gateway: Callable[..., Path], tmp_path: Path
    ) -> None:
        result = await _replay_bootstrap(fake_gateway, tmp_path)
        assert result.spool is not None
        result.webapp_index.update([_app("echo-plain")], GW)
        originals = _recording_lines()
        for line in originals:
            result.process._on_stderr_line(line)
        spooled = [s.encode() for s in result.spool.read_batch(max_lines=100)[0]]
        # No web-app line here, so enrichment touches nothing: SSH and Kubernetes starts included.
        assert spooled == [line for line in originals if classify(line).keep]
        assert result.drops.snapshot() == expected_drops(not_allowlisted=3)


def _category_lines() -> list[bytes]:
    return CATEGORY_FIXTURE.read_bytes().splitlines()


def _shape(line: bytes) -> tuple[str, str]:
    obj = json.loads(line)
    return (obj.get("category") or obj["logger"], obj.get("event") or obj.get("message", ""))


def _parse_without_duplicates(line: bytes) -> dict[str, Any]:
    def reject(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        keys = [key for key, _ in pairs]
        assert len(keys) == len(set(keys)), f"duplicate keys in {keys}"
        return dict(pairs)

    parsed = json.loads(line, object_pairs_hook=reject)
    assert isinstance(parsed, dict)
    return parsed


# Hand-checked against the fixture: 27 lines = 4 logger-keyed `system` (3 `Authenticated
# connection`, 1 `Starting SSH proxy`) + 2 `ssh.*` audit events + 5 recording (3 SSH, 2 Kubernetes)
# + 7 HTTP events (3 requests, 3 responses, 1 disconnect) + 9 `pg.*` (the last, a failed
# `pg.connect`, has a top-level `error`).
CATEGORY_LINES = 27
CATEGORY_PG = 9
CATEGORY_NOT_ALLOWLISTED = 3  # `Starting SSH proxy` and the two `ssh.*` audit events
CATEGORY_KEPT_NON_PG = 15
CATEGORY_MERGED = 4  # in legacy mode: 3 `http.request` lines and the `http.disconnect`
LEGACY_SPLICED_SHAPES = {
    ("audit", "API request completed"): 2,
    ("audit", "API request failed"): 1,
    ("session_recording", "session recording"): 3,
    ("session_recording", "session finished"): 2,
}
EXEC_PATH = "/api/v1/namespaces/placeholder-ns/pods/placeholder-pod/exec"
HTTP_KEYS = {"id", "method", "proto", "path", "query"}
SSH_IDS = {"session_id": "a1b2c3d4", "channel": {"id": "ch-1"}}


def _is_web_app_connection(line: bytes) -> bool:
    return b'"message":"Authenticated connection"' in line and b'"type":"WEB_APP"' in line


class TestCategoryKeyedFixture:
    """Hand-built gateway-master line shapes: placeholders only, and the filter's verdicts."""

    def test_shape_and_hygiene(self) -> None:
        raw = CATEGORY_FIXTURE.read_bytes()
        text = raw.decode("utf-8")
        lines = _category_lines()
        assert raw.endswith(b"\n")
        assert b"\r" not in raw
        assert len(lines) == CATEGORY_LINES
        assert "@" not in text
        assert re.search(r"[A-Za-z0-9-]+\.twingate\.com", text) is None
        assert re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text) == []
        checked = 0
        for token in set(re.findall(r"[A-Za-z0-9+/]{16,}={0,2}", text)):
            try:
                decoded = base64.b64decode(token, validate=True).decode("ascii")
            except (binascii.Error, UnicodeDecodeError):
                continue
            if decoded.startswith(_TWINGATE_ID_KINDS):
                checked += 1
                assert "placeholder" in decoded, decoded
        assert checked >= 2  # the user id and the resource id

    def test_credential_header_values_are_placeholders(self) -> None:
        seen = set()
        for obj in map(json.loads, _category_lines()):
            headers = (obj.get("http") or {}).get("headers") or {}
            for name, values in headers.items():
                assert isinstance(values, list)
                assert all(isinstance(v, str) for v in values)
                if name.lower() in _CREDENTIAL_HEADERS:
                    seen.add(name.lower())
                    assert values == ["REDACTED"]
        assert seen == {"authorization"}

    def test_recording_lines_carry_the_gateway_field_types(self) -> None:
        objs = [json.loads(line) for line in _category_lines()]
        recordings = [o for o in objs if o.get("category") == "session_recording"]
        assert len(recordings) == 5
        assert all(isinstance(o["asciicast"], str) for o in recordings)
        assert all(isinstance(o["asciicast_sequence_num"], int) for o in recordings)
        assert [o["asciicast_final"] for o in recordings] == [False, False, True, False, True]
        assert all("event" not in o for o in recordings)
        ssh = [o for o in recordings if "ssh" in o]
        assert [o["ssh"] for o in ssh] == [SSH_IDS] * 3  # `session_id` and `channel.id` only
        assert all("http" not in o for o in ssh)
        kubernetes = [o for o in recordings if "http" in o]
        assert len(kubernetes) == 2
        assert all(set(o["http"]) == HTTP_KEYS for o in kubernetes)  # no headers on a recording
        assert len({o["http"]["id"] for o in kubernetes}) == 1

    def test_http_events_carry_the_gateway_field_types(self) -> None:
        objs = [json.loads(line) for line in _category_lines()]
        events = [o for o in objs if o.get("event", "").startswith("http.")]
        assert [o["event"] for o in events] == [
            "http.request", "http.response", "http.disconnect",
            "http.request", "http.response", "http.request", "http.response",
        ]  # fmt: skip
        assert all(set(o["http"]) >= HTTP_KEYS for o in events)
        moved = {"request", "response", "request_id", "requested_at"}
        assert all(not moved & set(o) for o in events)
        for o in (o for o in events if o["event"] == "http.request"):
            assert set(o["http"]) == HTTP_KEYS | {"headers"}
            assert all(isinstance(v, list) and v for v in o["http"]["headers"].values())
        responses = [o for o in events if o["event"] == "http.response"]
        assert [o["http"].get("status_code") for o in responses] == [101, 200, None]
        assert all(isinstance(o["http"]["duration_ms"], int) for o in responses)
        failed = responses[-1]
        assert failed["error"] == "internal_error"
        assert "headers" not in failed["http"]
        disconnect = next(o for o in events if o["event"] == "http.disconnect")
        assert disconnect["error"] == "internal_error"
        assert "status_code" not in disconnect["http"]
        exec_ids = {o["http"]["id"] for o in events if o["http"]["path"] == EXEC_PATH}
        assert len(exec_ids) == 1  # one id across the request, the 101 and the disconnect
        assert len({o["http"]["id"] for o in events}) == 3

    def test_ssh_audit_events_and_connection_lines_carry_the_gateway_field_types(self) -> None:
        objs = [json.loads(line) for line in _category_lines()]
        assert [o["event"] for o in objs if o.get("event", "").startswith("ssh.")] == [
            "ssh.connect",
            "ssh.disconnect",
        ]
        connections = [o for o in objs if o.get("message") == "Authenticated connection"]
        assert [o["resource"]["type"] for o in connections] == ["SSH", "KUBERNETES", "WEB_APP"]
        for o in connections:
            assert set(o["resource"]) == {"id", "type", "address"}
            assert isinstance(o["conn_id"], str)
            assert not {"user", "resource_type", "resource_address"} & set(o)
        category_keyed = [o for o in objs if "category" in o]
        assert {o["version"] for o in category_keyed} == {"1"}
        assert all("logger" not in o and "message" not in o for o in category_keyed)

    def test_postgres_lines_carry_the_gateway_field_types(self) -> None:
        objs = map(json.loads, _category_lines())
        pg = [o for o in objs if o.get("event", "").startswith("pg.")]
        assert len(pg) == CATEGORY_PG
        failed = [o for o in pg if "postgresql" not in o]
        assert [o["error"] for o in failed] == ["credential_failed"]
        assert all(o["postgresql"]["process_id"] == 4242 for o in pg if "postgresql" in o)

    def test_verdicts_without_postgres_shipping(self) -> None:
        lines = _category_lines()
        verdicts = [classify(line) for line in lines]
        kept = Counter(_shape(line) for line, v in zip(lines, verdicts, strict=True) if v.keep)
        assert kept == {
            ("system", "Authenticated connection"): 3,
            ("audit", "http.request"): 3,
            ("audit", "http.response"): 3,
            ("audit", "http.disconnect"): 1,
            ("session_recording", ""): 5,
        }
        assert Counter(v.reason for v in verdicts if not v.keep) == {
            DropReason.POSTGRES_DISABLED: CATEGORY_PG,
            DropReason.NOT_ALLOWLISTED: CATEGORY_NOT_ALLOWLISTED,
        }

    def test_verdicts_with_postgres_shipping_keep_every_pg_event(self) -> None:
        verdicts = [classify(line, postgres=True) for line in _category_lines()]
        assert sum(v.keep for v in verdicts) == CATEGORY_KEPT_NON_PG + CATEGORY_PG
        assert Counter(v.reason for v in verdicts if not v.keep) == {
            DropReason.NOT_ALLOWLISTED: CATEGORY_NOT_ALLOWLISTED
        }
        pg_events = {_shape(line)[1] for line in _category_lines() if b'"event":"pg.' in line}
        assert pg_events == {
            "pg.connect", "pg.query", "pg.parse", "pg.bind", "pg.execute", "pg.result",
            "pg.ready", "pg.disconnect",
        }  # fmt: skip


def _assert_gateway_mode_lines(spooled: list[bytes], kept: list[bytes]) -> None:
    """Every kept line ships as the gateway wrote it; a web-app connection also gains `gwops`."""
    assert len(spooled) == len(kept)
    for got, original in zip(spooled, kept, strict=True):
        if _is_web_app_connection(original):
            assert got.startswith(original[:-1])
            parsed = json.loads(got)
            assert parsed.pop("gwops")["match"] == "none"
            assert parsed == json.loads(original)  # nothing added for a legacy receiver
        else:
            assert got == original


class TestCategoryKeyedReplay:
    """The mixed fixture through the real stderr callback, once per wire format."""

    async def test_legacy_mode_rewrites_http_recording_and_connection_lines(
        self, fake_gateway: Callable[..., Path], tmp_path: Path
    ) -> None:
        result = await _replay_bootstrap(fake_gateway, tmp_path)
        assert result.spool is not None
        result.webapp_index.update([replace(_app("app"), address="app.example.test")], GW)
        originals = _category_lines()
        for line in originals:
            result.process._on_stderr_line(line)

        kept = [line for line in originals if classify(line).keep]
        folded_pattern = rb'"event":"http\.(request|disconnect)"'
        folded = [line for line in kept if re.search(folded_pattern, line)]
        shipped = [line for line in kept if line not in folded]
        spooled = [s.encode() for s in result.spool.read_batch(max_lines=100)[0]]
        assert len(kept) == CATEGORY_KEPT_NON_PG
        assert len(folded) == CATEGORY_MERGED
        assert len(spooled) == len(shipped) == CATEGORY_KEPT_NON_PG - CATEGORY_MERGED
        assert result.drops.snapshot() == expected_drops(
            postgres_disabled=CATEGORY_PG,
            not_allowlisted=CATEGORY_NOT_ALLOWLISTED,
        )
        assert result.drops.legacy_merged == CATEGORY_MERGED
        assert (result.drops.unjoined, result.drops.unspliced) == (0, 0)
        assert (result.drops.shim_failed, result.drops.enrich_failed) == (0, 0)
        assert b'"postgresql"' not in b"".join(spooled)

        added_by_shape: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for got, original in zip(spooled, shipped, strict=True):
            assert got.startswith(original[:-1])  # the gateway's bytes come first
            assert got.endswith(b"}")
            parsed, source = _parse_without_duplicates(got), json.loads(original)
            assert {k: v for k, v in parsed.items() if k in source} == source
            added = {k: v for k, v in parsed.items() if k not in source}
            shape = (
                ("system", source["message"])
                if "logger" in source
                else (parsed["logger"], parsed["message"])
            )
            added_by_shape.setdefault(shape, []).append(added)

        connections = added_by_shape.pop(("system", "Authenticated connection"))
        assert [sorted(a) for a in connections] == [
            ["resource_address", "resource_type"],
            ["resource_address", "resource_type"],
            ["gwops", "resource_address", "resource_type"],
        ]
        assert [a["resource_type"] for a in connections] == ["SSH", "KUBERNETES", "WEB_APP"]
        assert connections[2]["resource_address"] == "app.example.test"
        assert connections[2]["gwops"]["match"] == "exact"

        recording_added = {
            tuple(sorted(a))
            for shape, added in added_by_shape.items()
            if shape[0] == "session_recording"
            for a in added
        }
        assert recording_added == {
            ("logger", "message"),
            ("logger", "message", "method", "proto", "request_id", "url"),
        }
        kubernetes = [
            a for a in added_by_shape[("session_recording", "session recording")] if "url" in a
        ]
        assert [(a["method"], a["url"]) for a in kubernetes] == [
            ("POST", f"{EXEC_PATH}?command=sh&stdin=true&tty=true")
        ]

        completed = added_by_shape[("audit", "API request completed")]
        failed = added_by_shape[("audit", "API request failed")]
        assert [a["url"] for a in completed] == [
            f"{EXEC_PATH}?command=sh&stdin=true&tty=true",
            "/api/items?limit=2",
        ]
        assert [a["response"]["status_code"] for a in completed] == [101, 200]
        assert completed[0]["request"]["headers"]["Kubectl-Command"] == ["kubectl exec"]
        assert completed[0]["requested_at"] == "2026-12-09T10:00:07.000Z"
        assert completed[1]["request"]["headers"]["User-Agent"] == ["placeholder-agent/1.0"]
        [failure] = failed
        assert failure["response"] == {"status_code": 0}
        assert failure["requested_at"] == "2026-12-09T10:00:12.900Z"
        assert failure["request"]["headers"]["Accept"] == ["application/json"]
        response_members = {
            "logger", "message", "request_id", "requested_at", "method", "proto", "url",
            "request", "response",
        }  # fmt: skip
        assert all(set(a) == response_members for a in (*completed, *failed))
        assert {shape: len(added) for shape, added in added_by_shape.items()} == (
            LEGACY_SPLICED_SHAPES
        )

    async def test_gateway_mode_with_postgres_ships_every_kept_line_unrewritten(
        self, fake_gateway: Callable[..., Path], tmp_path: Path
    ) -> None:
        result = await _replay_bootstrap(
            fake_gateway, tmp_path, wire_format="gateway", ship_postgres=True
        )
        assert result.spool is not None
        originals = _category_lines()
        for line in originals:
            result.process._on_stderr_line(line)

        spooled = [s.encode() for s in result.spool.read_batch(max_lines=100)[0]]
        kept = [line for line in originals if classify(line, postgres=True).keep]
        _assert_gateway_mode_lines(spooled, kept)
        assert len(spooled) == CATEGORY_KEPT_NON_PG + CATEGORY_PG
        assert sum(b'"event":"pg.' in line for line in spooled) == CATEGORY_PG
        assert result.drops.snapshot() == expected_drops(not_allowlisted=CATEGORY_NOT_ALLOWLISTED)
        assert (result.drops.unjoined, result.drops.unspliced) == (0, 0)

    async def test_gateway_mode_without_postgres_ships_all_http_lines_byte_identical(
        self, fake_gateway: Callable[..., Path], tmp_path: Path
    ) -> None:
        result = await _replay_bootstrap(fake_gateway, tmp_path, wire_format="gateway")
        assert result.spool is not None
        originals = _category_lines()
        for line in originals:
            result.process._on_stderr_line(line)

        spooled = [s.encode() for s in result.spool.read_batch(max_lines=100)[0]]
        kept = [line for line in originals if classify(line).keep]
        _assert_gateway_mode_lines(spooled, kept)
        http_lines = [line for line in kept if b'"event":"http.' in line]
        assert len(http_lines) == 7
        assert all(line in spooled for line in http_lines)  # requests and disconnect included
        assert result.drops.snapshot() == expected_drops(
            postgres_disabled=CATEGORY_PG, not_allowlisted=CATEGORY_NOT_ALLOWLISTED
        )


def _app(name: str, gateway_id: str = GW, *, managed: bool = True) -> RemoteWebApp:
    return RemoteWebApp(
        id=f"r-{name}-{gateway_id}",
        name=name,
        gateway_id=gateway_id,
        address=f"{name}.run0001.rig.test",
        upstream_port=8443,
        alias=None,
        upstream_tls="verify_full",
        downstream_tls="tls13",
        downstream_port=443,
        header_rewrite_names=(),
        managed=managed,
    )


async def _replay_bootstrap(
    fake_gateway: Callable[..., Path],
    tmp_path: Path,
    *,
    wire_format: str = "legacy",
    ship_postgres: bool = False,
) -> BootstrapResult:
    """Bootstrap with the gateway held down, so only the test writes to the stderr callback."""
    seed = _seed(wire_format, ship_postgres=ship_postgres)
    result = await bootstrap(make_settings(tmp_path, fake_gateway(stderr_ticks=False), seed))
    assert not result.gateway_started
    return result


class TestChildStderrReplay:
    """The fixture through the real stderr callback: filter, enrich, spool."""

    async def test_kept_lines_are_spooled_in_order_with_web_app_tls_data_spliced(
        self, fake_gateway: Callable[..., Path], tmp_path: Path
    ) -> None:
        result = await _replay_bootstrap(fake_gateway, tmp_path)
        assert result.spool is not None
        result.webapp_index.update(
            [
                _app("echo-plain"),
                _app("echo-tls"),
                _app("echo-tls", managed=False),  # same address twice -> ambiguous
                _app("verifier-a", managed=False),
                _app("verifier-b", OTHER_GW),  # bound to another gateway -> none
            ],
            GW,
        )
        originals = _raw_lines()
        for line in originals:
            result.process._on_stderr_line(line)

        spooled = [s.encode() for s in result.spool.read_batch(max_lines=1000)[0]]
        expected = [line for line in originals if classify(line).keep]
        assert len(spooled) == len(expected) == KEPT
        assert result.drops.snapshot() == DROPPED

        matches: Counter[tuple[str, str]] = Counter()
        for got, original in zip(spooled, expected, strict=True):
            obj = json.loads(original)
            if obj["message"] != "Authenticated connection":
                assert got == original  # byte-identical
                continue
            splice = got[len(original) - 1 :]
            assert got[: len(original) - 1] == original[:-1]  # gateway bytes untouched
            assert splice.startswith(b',"gwops":{') and splice.endswith(b"}}")
            gwops = json.loads(got)["gwops"]
            assert gwops["schema"] == 1
            assert gwops["gateway_id"] == GW
            matches[(obj["resource_address"].split(".")[0], gwops["match"])] += 1
        assert matches == {
            ("echo-plain", "exact"): AUTH_BY_APP["echo-plain"],
            ("echo-tls", "ambiguous"): AUTH_BY_APP["echo-tls"],
            ("verifier-a", "exact"): AUTH_BY_APP["verifier-a"],
            ("echo-vca", "none"): AUTH_BY_APP["echo-vca"],
            ("echo-wrongfull", "none"): AUTH_BY_APP["echo-wrongfull"],
            ("verifier-b", "none"): AUTH_BY_APP["verifier-b"],
        }

    async def test_the_exact_match_carries_the_declared_fields_and_no_secrets(
        self, fake_gateway: Callable[..., Path], tmp_path: Path
    ) -> None:
        result = await _replay_bootstrap(fake_gateway, tmp_path)
        assert result.spool is not None
        result.webapp_index.update([_app("verifier-a", managed=False)], GW)
        line = next(
            raw
            for raw in _raw_lines()
            if b"Authenticated connection" in raw and b"verifier-a." in raw
        )
        result.process._on_stderr_line(line)
        [spooled] = result.spool.read_batch()[0]
        assert json.loads(spooled)["gwops"] == {
            "schema": 1,
            "gateway_id": GW,
            "match": "exact",
            "app": "verifier-a",
            "managed": False,
            "downstream_tls": "tls13",
            "downstream_port": 443,
            "upstream_tls": "verify_full",
            "upstream_port": 8443,
        }

    @pytest.mark.parametrize("index_populated", [True, False])
    async def test_no_dropped_line_content_reaches_the_spool(
        self, fake_gateway: Callable[..., Path], tmp_path: Path, index_populated: bool
    ) -> None:
        result = await _replay_bootstrap(fake_gateway, tmp_path)
        assert result.spool is not None
        if index_populated:
            result.webapp_index.update([_app("echo-plain")], GW)
        for line in _raw_lines():
            result.process._on_stderr_line(line)
        text = "\n".join(result.spool.read_batch(max_lines=1000)[0])
        for marker in ("Starting connect proxy", "proxy error", "Failed to load", "Listener"):
            assert marker not in text
