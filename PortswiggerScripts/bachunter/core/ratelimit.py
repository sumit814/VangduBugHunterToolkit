"""
Adaptive rate-limit governor — keeps the scanner polite and un-blocked.

Not a Technique. This is plumbing meant to be wired into ``HttpClient`` /
``engine`` later so that every outbound request routes through a single
back-pressure valve. The idea mirrors TCP congestion control:

  * We hold a *current* delay that each thread sleeps for **before** firing a
    request (:meth:`RateGovernor.before`).
  * We watch what comes back (:meth:`RateGovernor.observe`). A ``429`` /
    ``503`` — or a ``Retry-After`` header — means we pushed too hard: back off
    exponentially and honour any server-suggested cool-off.
  * A run of clean ``200``\\ s means we have head-room: decay the delay gently
    back toward the configured base so the scan does not crawl forever.

When the target keeps slamming the door (too many consecutive blocks) we stop
guessing and tell the caller to :meth:`RateGovernor.should_pause` — a hint to
sleep for a longer cool-off before resuming. Every mutator is guarded by a
:class:`threading.Lock` so the governor is safe to share across the worker pool.

``is_blocked`` is a stateless helper for spotting WAF / challenge pages so
callers can treat a ``200`` captcha wall the same as a hard ``429``.
"""
from __future__ import annotations

import re
import threading
import time
from email.utils import parsedate_to_datetime
from typing import Optional

# Statuses that signal we are being throttled / temporarily refused service.
_BACKOFF_STATUSES = frozenset({429, 503})

# Substrings that betray a WAF / bot-challenge interstitial served with 200/403.
_BLOCK_MARKERS = (
    "captcha",
    "access denied",
    "cloudflare",
    "request blocked",
    "attention required",
    "are you a robot",
    "unusual traffic",
)


def is_blocked(ex) -> bool:
    """Best-effort detection of a WAF / block / challenge response.

    True when the exchange is an outright ``429``, or a ``403`` whose body
    reads like a challenge wall (captcha, Cloudflare, "access denied", …).
    Accepts any object exposing ``.status`` and ``.body`` (an ``HttpExchange``)
    and never raises — a missing/odd field just yields ``False``.
    """
    if ex is None:
        return False
    status = getattr(ex, "status", 0) or 0
    if status == 429:
        return True
    body = (getattr(ex, "body", "") or "").lower()
    if status == 403 and any(m in body for m in _BLOCK_MARKERS):
        return True
    return False


class RateGovernor:
    """Adaptive delay + backoff shared across scan workers.

    Parameters
    ----------
    base_delay:
        The floor the current delay decays toward when the target is happy.
    max_delay:
        Hard ceiling on the per-request delay so exponential backoff cannot
        run away to minutes.
    """

    def __init__(self, base_delay: float = 0.0, max_delay: float = 8.0) -> None:
        self.base_delay = max(0.0, float(base_delay))
        self.max_delay = max(self.base_delay, float(max_delay))
        self._delay = self.base_delay
        self._consecutive_blocks = 0
        self._ok_streak = 0
        self._lock = threading.Lock()

    # -- knobs -----------------------------------------------------------------
    _GROWTH = 2.0          # exponential backoff multiplier on a block
    _DECAY = 0.85          # multiplicative decay per clean-streak step
    _MIN_STEP = 0.25       # first non-zero delay once we start backing off
    _OK_TO_DECAY = 3       # clean 200s needed before we relax
    _PAUSE_AFTER = 5       # consecutive blocks that trip should_pause()
    _COOLOFF = 30.0        # suggested pause, seconds

    @property
    def delay(self) -> float:
        """The delay (seconds) a request would currently sleep for."""
        with self._lock:
            return self._delay

    def before(self) -> None:
        """Sleep for the current delay ahead of a request. Never raises."""
        with self._lock:
            delay = self._delay
        if delay > 0:
            time.sleep(delay)

    def observe(self, status: int, headers: Optional[dict] = None) -> None:
        """Feed a response back in and adjust the delay accordingly.

        ``429`` / ``503`` (or any ``Retry-After``) grows the delay
        exponentially and honours a server-suggested wait; a sustained run of
        ``2xx`` decays it back toward ``base_delay``.
        """
        headers = headers or {}
        retry_after = _parse_retry_after(headers)
        status = int(status or 0)
        blocked = status in _BACKOFF_STATUSES or retry_after is not None

        with self._lock:
            if blocked:
                self._consecutive_blocks += 1
                self._ok_streak = 0
                grown = max(self._delay, self._MIN_STEP) * self._GROWTH
                if retry_after is not None:
                    grown = max(grown, retry_after)
                self._delay = min(self.max_delay, grown)
            elif 200 <= status < 300:
                self._consecutive_blocks = 0
                self._ok_streak += 1
                if self._ok_streak >= self._OK_TO_DECAY and self._delay > self.base_delay:
                    decayed = self._delay * self._DECAY
                    if decayed < self.base_delay + 0.01:
                        decayed = self.base_delay
                    self._delay = max(self.base_delay, decayed)
                    self._ok_streak = 0
            else:
                # 3xx/4xx that isn't a throttle: neither reward nor punish, but
                # break the clean streak so we don't decay off the back of it.
                self._ok_streak = 0

    def observe_exchange(self, ex) -> None:
        """Convenience: feed an ``HttpExchange``-like object straight in.

        Treats a WAF/challenge page (:func:`is_blocked`) as a throttle even
        when its raw status was ``200``/``403``.
        """
        if ex is None:
            return
        status = getattr(ex, "status", 0) or 0
        if is_blocked(ex) and status not in _BACKOFF_STATUSES:
            status = 429
        self.observe(status, getattr(ex, "response_headers", {}) or {})

    def should_pause(self) -> bool:
        """True when we've hit too many blocks in a row and should cool off."""
        with self._lock:
            return self._consecutive_blocks > self._PAUSE_AFTER

    def suggested_cooloff(self) -> float:
        """Seconds the caller should sleep when :meth:`should_pause` is true."""
        with self._lock:
            return max(self._COOLOFF, self._delay)

    def reset(self) -> None:
        """Clear all adaptive state back to the configured base."""
        with self._lock:
            self._delay = self.base_delay
            self._consecutive_blocks = 0
            self._ok_streak = 0


_RETRY_AFTER_SECONDS = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*$")


def _parse_retry_after(headers: dict) -> Optional[float]:
    """Parse a ``Retry-After`` header (delta-seconds or HTTP-date) -> seconds.

    Returns ``None`` when the header is absent/unparseable; a non-negative
    float otherwise. Case-insensitive on the header name.
    """
    if not headers:
        return None
    value = None
    for k, v in headers.items():
        if k.lower() == "retry-after":
            value = v
            break
    if not value:
        return None
    value = str(value).strip()
    m = _RETRY_AFTER_SECONDS.match(value)
    if m:
        try:
            return max(0.0, float(m.group(1)))
        except ValueError:
            return None
    # HTTP-date form: seconds until that instant.
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError):
        return None
    if when is None:
        return None
    try:
        delta = when.timestamp() - time.time()
    except (OverflowError, OSError, ValueError):
        return None
    return max(0.0, delta)
