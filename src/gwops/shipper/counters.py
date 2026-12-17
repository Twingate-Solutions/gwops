"""Counts of gateway lines not shipped, by reason; no line content is ever held."""

import os
import time
from collections.abc import Callable
from typing import Any

import structlog

from gwops.shipper.filter import DropReason

logger = structlog.get_logger(__name__)


class DropCounters:
    """Per-reason drop counts since process start, with change tracking for the periodic log.

    Also counts lines shipped unchanged because enrichment failed (`enrich_failed`) or because
    the legacy wire-format splice failed (`shim_failed`), lines shipped without some or all of
    the members that splice adds (`unspliced`), and legacy-mode responses shipped without their
    request's headers (`unjoined`); none of these is a drop. `legacy_merged` counts the
    `http.request` and `http.disconnect` lines that legacy mode does not ship; it moves with
    every request, so it never triggers the periodic log by itself.
    """

    def __init__(self) -> None:
        """Start every reason, and the enrichment and splice failure counts, at zero."""
        self._counts: dict[DropReason, int] = dict.fromkeys(DropReason, 0)
        self._logged: dict[DropReason, int] = dict(self._counts)
        self._enrich_failed = 0
        self._enrich_failed_logged = 0
        self._shim_failed = 0
        self._shim_failed_logged = 0
        self._unspliced = 0
        self._unspliced_logged = 0
        self._unjoined = 0
        self._unjoined_logged = 0
        self._legacy_merged = 0

    def count(self, reason: DropReason, n: int = 1) -> None:
        """Record `n` dropped lines (one by default)."""
        self._counts[reason] += n

    def count_enrich_failed(self) -> None:
        """Record one line shipped unchanged because enrichment failed."""
        self._enrich_failed += 1

    @property
    def enrich_failed(self) -> int:
        """Lines shipped unchanged because enrichment failed, since process start."""
        return self._enrich_failed

    def count_shim_failed(self) -> None:
        """Record one line shipped unchanged because the wire-format splice failed."""
        self._shim_failed += 1

    @property
    def shim_failed(self) -> int:
        """Lines shipped unchanged because the wire-format splice failed, since process start."""
        return self._shim_failed

    def count_unspliced(self) -> None:
        """Record one line shipped without some or all of its added members."""
        self._unspliced += 1

    @property
    def unspliced(self) -> int:
        """Lines shipped without some or all of their added members, since process start."""
        return self._unspliced

    def count_unjoined(self) -> None:
        """Record one response shipped without its request because none was held."""
        self._unjoined += 1

    @property
    def unjoined(self) -> int:
        """Responses shipped without their request's headers, since process start."""
        return self._unjoined

    def count_legacy_merged(self) -> None:
        """Record one `http.request` or `http.disconnect` line that legacy mode does not ship."""
        self._legacy_merged += 1

    @property
    def legacy_merged(self) -> int:
        """Lines legacy mode does not ship by design, since process start."""
        return self._legacy_merged

    def snapshot(self) -> dict[str, int]:
        """Counts keyed by reason value, all reasons present."""
        return {reason.value: n for reason, n in self._counts.items()}

    def take_changed(self) -> dict[str, int] | None:
        """Every count, if any but `legacy_merged` changed since the last call."""
        if (
            self._counts == self._logged
            and self._enrich_failed == self._enrich_failed_logged
            and self._shim_failed == self._shim_failed_logged
            and self._unspliced == self._unspliced_logged
            and self._unjoined == self._unjoined_logged
        ):
            return None
        self._logged = dict(self._counts)
        self._enrich_failed_logged = self._enrich_failed
        self._shim_failed_logged = self._shim_failed
        self._unspliced_logged = self._unspliced
        self._unjoined_logged = self._unjoined
        return {
            **self.snapshot(),
            "enrich_failed": self._enrich_failed,
            "shim_failed": self._shim_failed,
            "unspliced": self._unspliced,
            "unjoined": self._unjoined,
            "legacy_merged": self._legacy_merged,
        }


def location(exc: BaseException) -> str | None:
    """``file:line`` of the innermost traceback frame, without any line content."""
    tb = exc.__traceback__
    while tb is not None and tb.tb_next is not None:
        tb = tb.tb_next
    if tb is None:
        return None
    return f"{os.path.basename(tb.tb_frame.f_code.co_filename)}:{tb.tb_lineno}"


class FailureLog:
    """Logs a failure at once per key, then at most once per interval with a suppressed count."""

    def __init__(
        self,
        event: str,
        *,
        interval: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Log under `event`; `clock` is injectable for tests."""
        self._event = event
        self._interval = interval
        self._clock = clock
        self._last: dict[str, float] = {}
        self._suppressed: dict[str, int] = {}

    def emit(self, key: str, **fields: Any) -> None:
        """Log an error for `key` unless one was logged within the interval."""
        now = self._clock()
        last = self._last.get(key)
        if last is not None and now - last < self._interval:
            self._suppressed[key] = self._suppressed.get(key, 0) + 1
            return
        self._last[key] = now
        suppressed = self._suppressed.pop(key, 0)
        if suppressed:
            fields["suppressed"] = suppressed
        logger.error(self._event, **fields)
