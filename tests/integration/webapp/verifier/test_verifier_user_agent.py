"""Attribution User-Agent of the rig verifier; skipped where its own requirements are absent."""

import asyncio
import sys
from pathlib import Path

import pytest

pytest.importorskip("jwt")
pytest.importorskip("fastapi")

# app.py imports its sibling `_version` as a top-level module.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import app as verifier  # noqa: E402
import httpx  # noqa: E402

PRODUCT = "twingate-gwops-gateway-verifier"
VERSION = "1.2.3"
JWKS_URL = "https://example.twingate.com/api/v1/jwk/ec"


def test_build_user_agent_renders_product_version_and_httpx_token() -> None:
    assert verifier.build_user_agent(version=VERSION) == (
        f"{PRODUCT}/{VERSION} python-httpx/{httpx.__version__}"
    )


def test_build_user_agent_defaults_to_the_baked_version() -> None:
    product, _ = verifier.build_user_agent().split(" ", 1)

    assert product == f"{PRODUCT}/{verifier.__version__}"


def test_jwks_fetch_sends_the_attribution_user_agent() -> None:
    seen: list[str | None] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.headers.get("user-agent"))
        return httpx.Response(200, json={"keys": []})

    async def fetch() -> None:
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            with pytest.raises(verifier.Unauthorized):
                await verifier.JwksCache(JWKS_URL, client).key_for("kid")

    asyncio.run(fetch())

    assert seen == [verifier.build_user_agent()]
