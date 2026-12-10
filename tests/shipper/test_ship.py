"""Shipper tests against a respx-mocked Gatorcast: commit-on-204, backoff+jitter
retrying the *same* batch, event-driven wake-up, and token hygiene (header yes,
logs never)."""

import asyncio
from collections.abc import AsyncIterator, Callable
from pathlib import Path

import httpx
import pytest
import respx
import structlog.testing

from gwops.shipper.counters import DropCounters
from gwops.shipper.filter import DropReason, classify
from gwops.shipper.ship import Shipper
from gwops.shipper.spool import Spool
from gwops.supervisor.main import _make_on_withheld, _postgres_withheld

TOKEN = "gc-secret-token-do-not-log"  # noqa: S105 - a test fixture, not a credential
BASE_URL = "http://gatorcast.test:8000"
INGEST_URL = f"{BASE_URL}/ingest"


def make_spool(tmp_path: Path) -> Spool:
    return Spool(tmp_path / "spool", max_bytes=1024 * 1024)


def make_shipper(
    spool: Spool,
    *,
    on_backoff: Callable[[float], None] | None = None,
    withhold: Callable[[str], bool] | None = None,
    on_withheld: Callable[[int], None] | None = None,
) -> Shipper:
    return Shipper(
        spool,
        BASE_URL,
        TOKEN,
        backoff_start=0.01,
        backoff_cap=0.05,
        on_backoff=on_backoff,
        withhold=withhold,
        on_withheld=on_withheld,
    )


async def drain(spool: Spool, timeout: float = 5.0) -> None:
    """Wait until every spooled line has been committed."""
    async with asyncio.timeout(timeout):
        while spool.pending_lines > 0:
            await asyncio.sleep(0.01)


@pytest.fixture
async def run_shipper() -> AsyncIterator[Callable[[Shipper], asyncio.Task[None]]]:
    tasks: list[asyncio.Task[None]] = []

    def _start(shipper: Shipper) -> asyncio.Task[None]:
        task = asyncio.create_task(shipper.run())
        tasks.append(task)
        return task

    yield _start
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


@respx.mock
async def test_204_commits_and_updates_lag(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    shipper = make_shipper(spool)
    lines = ['{"a":1}', '{"b":2}', '{"c":3}']
    for line in lines:
        spool.append(line.encode())

    run_shipper(shipper)
    await drain(spool)

    assert route.called
    request = route.calls[0].request
    assert request.content == ("\n".join(lines) + "\n").encode()
    assert request.headers["authorization"] == f"Bearer {TOKEN}"
    assert request.headers["content-type"] == "application/x-ndjson"
    assert shipper.lag.pending_lines == 0
    assert shipper.lag.last_success_at is not None


@respx.mock
async def test_each_post_stays_within_the_byte_cap(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    shipper = Shipper(spool, BASE_URL, TOKEN, batch_max_bytes=250)
    lines = ["x" * 99 for _ in range(5)]  # 100 B each in a body
    for line in lines:
        spool.append(line.encode())

    run_shipper(shipper)
    await drain(spool)

    bodies = [call.request.content for call in route.calls]
    assert [len(body) for body in bodies] == [200, 200, 100]
    assert b"".join(bodies) == ("\n".join(lines) + "\n").encode()


@respx.mock
async def test_line_over_the_byte_cap_ships_alone(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    shipper = Shipper(spool, BASE_URL, TOKEN, batch_max_bytes=100)
    big = "z" * 500
    for line in ("a", big, "b"):
        spool.append(line.encode())

    run_shipper(shipper)
    await drain(spool)

    assert [call.request.content for call in route.calls] == [
        b"a\n",
        big.encode() + b"\n",
        b"b\n",
    ]


@respx.mock
async def test_failure_backs_off_with_jitter_and_retries_same_batch(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(
        side_effect=[
            httpx.Response(500, text="boom"),
            httpx.Response(503, text="still boom"),
            httpx.Response(204),
        ]
    )
    delays: list[float] = []
    spool = make_spool(tmp_path)
    shipper = make_shipper(spool, on_backoff=delays.append)
    spool.append(b'{"seq":1}')
    spool.append(b'{"seq":2}')

    run_shipper(shipper)
    await drain(spool)

    assert route.call_count == 3
    bodies = {call.request.content for call in route.calls}
    assert len(bodies) == 1, "failed batches must be retried verbatim, never dropped"
    # Exponential backoff with jitter: attempt N sleeps in (delay/2, delay] where
    # delay doubles from backoff_start (0.01) to backoff_cap (0.05).
    assert len(delays) == 2
    assert 0.005 <= delays[0] <= 0.01
    assert 0.01 <= delays[1] <= 0.02
    assert shipper.lag.last_success_at is not None


@respx.mock
async def test_connect_error_retries_until_delivery(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(
        side_effect=[httpx.ConnectError("refused"), httpx.Response(204)]
    )
    spool = make_spool(tmp_path)
    shipper = make_shipper(spool)
    spool.append(b'{"x":1}')

    run_shipper(shipper)
    await drain(spool)
    assert route.call_count == 2


@respx.mock
async def test_empty_spool_waits_for_append(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    shipper = make_shipper(spool)

    run_shipper(shipper)
    await asyncio.sleep(0.05)
    assert not route.called, "an empty spool must wait, not poll Gatorcast"

    spool.append(b'{"late":1}')
    await drain(spool)
    assert route.call_count == 1


@respx.mock
async def test_token_never_appears_in_logs(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    respx.post(INGEST_URL).mock(
        side_effect=[httpx.Response(500, text="denied"), httpx.Response(204)]
    )
    spool = make_spool(tmp_path)
    shipper = make_shipper(spool)
    spool.append(b'{"x":1}')

    with structlog.testing.capture_logs() as logs:
        run_shipper(shipper)
        await drain(spool)

    assert logs, "failures must be logged"
    assert TOKEN not in repr(logs)


@respx.mock
async def test_other_2xx_still_commits(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    """The contract says 204 always, but any 2xx ack must not spin the retry loop."""
    respx.post(INGEST_URL).mock(return_value=httpx.Response(200))
    spool = make_spool(tmp_path)
    shipper = make_shipper(spool)
    spool.append(b'{"x":1}')

    run_shipper(shipper)
    await drain(spool)
    assert spool.pending_lines == 0


def _withhold_marked(line: str) -> bool:
    return "withhold-me" in line


@respx.mock
async def test_withheld_lines_are_not_in_the_post_body_and_the_cursor_commits_past_them(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    shipper = make_shipper(spool, withhold=_withhold_marked)
    for line in ['{"a":1}', '{"withhold-me":1}', '{"b":2}', '{"withhold-me":2}']:
        spool.append(line.encode())

    run_shipper(shipper)
    await drain(spool)

    assert [call.request.content for call in route.calls] == [b'{"a":1}\n{"b":2}\n']
    assert spool.pending_lines == 0
    assert spool.read_batch(100, 1024 * 1024)[0] == []


@respx.mock
async def test_on_withheld_gets_the_batch_count_once_after_the_commit(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    counts: list[int] = []
    pending_at_report: list[int] = []

    def on_withheld(count: int) -> None:
        counts.append(count)
        pending_at_report.append(spool.pending_lines)

    shipper = make_shipper(spool, withhold=_withhold_marked, on_withheld=on_withheld)
    for line in ['{"a":1}', '{"withhold-me":1}', '{"withhold-me":2}']:
        spool.append(line.encode())

    run_shipper(shipper)
    await drain(spool)
    await asyncio.sleep(0.05)

    assert counts == [2]
    assert pending_at_report == [0], "reported only after the batch was committed"


@respx.mock
async def test_on_withheld_is_not_called_for_a_batch_with_nothing_withheld(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    counts: list[int] = []
    shipper = make_shipper(spool, withhold=_withhold_marked, on_withheld=counts.append)
    spool.append(b'{"a":1}')

    run_shipper(shipper)
    await drain(spool)
    await asyncio.sleep(0.05)
    assert counts == []


@respx.mock
async def test_on_withheld_is_not_called_while_the_post_keeps_failing(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(500, text="boom"))
    spool = make_spool(tmp_path)
    counts: list[int] = []
    shipper = make_shipper(spool, withhold=_withhold_marked, on_withheld=counts.append)
    for line in ['{"a":1}', '{"withhold-me":1}']:
        spool.append(line.encode())

    run_shipper(shipper)
    async with asyncio.timeout(5.0):
        while route.call_count < 3:
            await asyncio.sleep(0.01)

    assert counts == []
    assert spool.pending_lines == 2, "nothing is committed, so the withheld line is still pending"
    assert {call.request.content for call in route.calls} == {b'{"a":1}\n'}


@respx.mock
async def test_a_retried_batch_counts_its_withheld_lines_once(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(
        side_effect=[httpx.Response(503), httpx.Response(503), httpx.Response(204)]
    )
    spool = make_spool(tmp_path)
    counts: list[int] = []
    shipper = make_shipper(spool, withhold=_withhold_marked, on_withheld=counts.append)
    for line in ['{"a":1}', '{"withhold-me":1}', '{"withhold-me":2}']:
        spool.append(line.encode())

    run_shipper(shipper)
    await drain(spool)
    await asyncio.sleep(0.05)

    assert route.call_count == 3
    assert counts == [2]


@respx.mock
async def test_an_all_withheld_batch_commits_without_a_post(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(500))
    spool = make_spool(tmp_path)
    counts: list[int] = []
    shipper = make_shipper(spool, withhold=_withhold_marked, on_withheld=counts.append)
    for line in ['{"withhold-me":1}', '{"withhold-me":2}', '{"withhold-me":3}']:
        spool.append(line.encode())

    run_shipper(shipper)
    await drain(spool)
    await asyncio.sleep(0.05)

    assert not route.called
    assert counts == [3]
    assert shipper.lag.last_success_at is None


@respx.mock
async def test_withholding_works_without_an_on_withheld_callback(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    shipper = make_shipper(spool, withhold=_withhold_marked)
    spool.append(b'{"withhold-me":1}')

    run_shipper(shipper)
    await drain(spool)
    assert not route.called


PG_LINE = '{"category":"audit","event":"pg.query","version":"1","postgresql":{"query":"x"}}'
HTTP_LINE = '{"category":"audit","event":"API request completed","version":"1"}'


@respx.mock
async def test_a_pg_line_spooled_with_postgres_on_is_not_delivered_by_a_shipper_with_it_off(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    # Spooled by an earlier run with PostgreSQL shipping on: the filter keeps the line.
    assert classify(PG_LINE.encode(), postgres=True).keep
    for line in (PG_LINE, HTTP_LINE, PG_LINE):
        spool.append(line.encode())
    drops = DropCounters()
    # The shipper as the supervisor builds it with PostgreSQL shipping off.
    shipper = make_shipper(spool, withhold=_postgres_withheld, on_withheld=_make_on_withheld(drops))

    run_shipper(shipper)
    await drain(spool)
    await asyncio.sleep(0.05)

    assert [call.request.content for call in route.calls] == [HTTP_LINE.encode() + b"\n"]
    assert b"pg." not in b"".join(call.request.content for call in route.calls)
    assert drops.snapshot()["postgres_disabled"] == 2
    assert drops.snapshot()[DropReason.NOT_JSON.value] == 0


@respx.mock
async def test_a_pg_only_spool_is_committed_and_counted_without_any_post_with_postgres_off(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    spool.append(PG_LINE.encode())
    drops = DropCounters()
    shipper = make_shipper(spool, withhold=_postgres_withheld, on_withheld=_make_on_withheld(drops))

    run_shipper(shipper)
    await drain(spool)
    await asyncio.sleep(0.05)

    assert not route.called
    assert drops.snapshot()["postgres_disabled"] == 1


@respx.mock
async def test_a_shipper_without_a_withhold_predicate_delivers_a_pg_line(
    tmp_path: Path, run_shipper: Callable[[Shipper], asyncio.Task[None]]
) -> None:
    route = respx.post(INGEST_URL).mock(return_value=httpx.Response(204))
    spool = make_spool(tmp_path)
    spool.append(PG_LINE.encode())

    run_shipper(make_shipper(spool))
    await drain(spool)

    assert [call.request.content for call in route.calls] == [PG_LINE.encode() + b"\n"]
