"""RecordingSettings: the wire_format and ship_postgres settings and their validation rules."""

import pytest
from pydantic import ValidationError

from gwops.configmodel.schema import RecordingSettings

HTTPS_URL = "https://receiver.example.test/ingest"
HTTP_URL = "http://receiver.example.test/ingest"


def test_wire_format_defaults_to_legacy() -> None:
    assert RecordingSettings().wire_format == "legacy"


def test_ship_postgres_defaults_to_false() -> None:
    assert RecordingSettings().ship_postgres is False


@pytest.mark.parametrize("value", ["legacy", "gateway"])
def test_both_wire_formats_are_accepted(value: str) -> None:
    assert RecordingSettings(wire_format=value).wire_format == value  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["", "Legacy", "GATEWAY", "raw", "v2", None, 1, True])
def test_an_unknown_wire_format_is_refused_naming_the_key(value: object) -> None:
    with pytest.raises(ValidationError, match=r"recording\.wire_format"):
        RecordingSettings(wire_format=value)  # type: ignore[arg-type]


def test_ship_postgres_with_the_legacy_wire_format_is_refused() -> None:
    with pytest.raises(ValidationError, match=r"ship_postgres.*wire_format: gateway"):
        RecordingSettings(ship_postgres=True, wire_format="legacy", receiver_url=HTTPS_URL)


def test_ship_postgres_with_the_default_wire_format_is_refused() -> None:
    with pytest.raises(ValidationError, match=r"ship_postgres"):
        RecordingSettings(ship_postgres=True)


def test_ship_postgres_with_an_http_receiver_url_is_refused() -> None:
    with pytest.raises(ValidationError, match=r"https://"):
        RecordingSettings(ship_postgres=True, wire_format="gateway", receiver_url=HTTP_URL)


def test_ship_postgres_with_an_https_receiver_url_is_accepted() -> None:
    settings = RecordingSettings(ship_postgres=True, wire_format="gateway", receiver_url=HTTPS_URL)
    assert settings.ship_postgres is True
    assert settings.wire_format == "gateway"


def test_ship_postgres_with_no_receiver_url_is_accepted() -> None:
    settings = RecordingSettings(ship_postgres=True, wire_format="gateway")
    assert settings.receiver_url is None


def test_an_http_receiver_url_is_accepted_without_ship_postgres() -> None:
    settings = RecordingSettings(wire_format="gateway", receiver_url=HTTP_URL)
    assert settings.receiver_url == HTTP_URL
