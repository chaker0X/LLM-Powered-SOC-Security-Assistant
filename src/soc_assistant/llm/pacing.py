"""Proactive request pacing for rate-limited cloud providers (Groq free tier).

Groq limits each model per minute (requests and tokens) and per day. Reacting to 429
errors alone wastes requests and stalls batch evaluations, so before each request the
pacer waits until the request fits:

  - a sliding 60-second window of requests and tokens (estimated before sending,
    corrected with the real usage reported by the provider afterwards);
  - the provider's own rate-limit headers from the last response
    (x-ratelimit-remaining-tokens / -requests, x-ratelimit-reset-tokens / -requests),
    which also count requests made by other processes of the same organisation.

Limits are configured below the real ones (llm.groq.pacing in config.yaml). A wait longer
than `max_wait_s` raises instead of blocking, so the UI never hangs; batch evaluations
pass a longer wait. Time functions are injectable for tests.
"""

from __future__ import annotations

import re
import threading
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

WINDOW_S = 60.0
_DURATION = re.compile(r"(?:(\d+(?:\.\d+)?)h)?(?:(\d+(?:\.\d+)?)m(?!s))?(?:(\d+(?:\.\d+)?)s)?(?:(\d+(?:\.\d+)?)ms)?$")


def parse_reset(value: str | None) -> float | None:
    """'2m59.56s' -> 179.56, '7.66s' -> 7.66, '450ms' -> 0.45, '12' -> 12.0; None if unknown."""
    if not value:
        return None
    value = value.strip()
    try:
        return float(value)
    except ValueError:
        pass
    m = _DURATION.match(value)
    if not m or not any(m.groups()):
        return None
    h, mnt, s, ms = (float(g) if g else 0.0 for g in m.groups())
    return h * 3600 + mnt * 60 + s + ms / 1000


class PacingTimeout(RuntimeError):
    """The request would have to wait longer than allowed."""

    def __init__(self, wait_s: float, reason: str):
        super().__init__(f"waiting {wait_s:.0f} s for {reason}")
        self.wait_s, self.reason = wait_s, reason


@dataclass
class Pacer:
    requests_per_minute: int = 25
    tokens_per_minute: int = 7000
    max_wait_s: float = 20.0
    clock: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    on_wait: Callable[[float, str], None] | None = None      # progress callback (seconds, reason)
    _events: deque = field(default_factory=deque)            # (time, tokens) of recent requests
    _header_block_until: float = 0.0
    _header_reason: str = ""
    _lock: threading.Lock = field(default_factory=threading.Lock)
    waited_s: float = 0.0                                    # total time spent waiting
    last_event: list | None = None

    def _prune(self, now: float) -> None:
        while self._events and now - self._events[0][0] >= WINDOW_S:
            self._events.popleft()

    def needed_wait(self, tokens: int) -> tuple[float, str]:
        """Seconds to wait before a request of about `tokens` tokens fits, and why."""
        now = self.clock()
        self._prune(now)
        waits = [(0.0, "")]
        if self._header_block_until > now:
            waits.append((self._header_block_until - now, self._header_reason))
        if len(self._events) >= self.requests_per_minute:
            oldest = self._events[len(self._events) - self.requests_per_minute][0]
            waits.append((oldest + WINDOW_S - now, f"the {self.requests_per_minute} requests/min limit"))
        used = sum(t for _, t in self._events)
        if used + tokens > self.tokens_per_minute:
            freed, t_free = used, now
            for t0, tok in self._events:             # wait until enough old tokens leave the window
                freed -= tok
                t_free = t0 + WINDOW_S
                if freed + tokens <= self.tokens_per_minute:
                    break
            waits.append((t_free - now, f"the {self.tokens_per_minute} tokens/min limit"))
        return max(waits, key=lambda w: w[0])

    def acquire(self, tokens: int, max_wait_s: float | None = None) -> float:
        """Block until a request of `tokens` fits, then reserve it. Returns the wait."""
        if tokens > self.tokens_per_minute:
            raise PacingTimeout(float("inf"), f"a request larger than {self.tokens_per_minute} tokens/min")
        limit = self.max_wait_s if max_wait_s is None else max_wait_s
        total = 0.0
        with self._lock:
            while True:
                wait, reason = self.needed_wait(tokens)
                if wait <= 0:
                    break
                if total + wait > limit:
                    raise PacingTimeout(total + wait, reason)
                if self.on_wait:
                    self.on_wait(wait, reason)
                self.sleep(wait)
                total += wait
            self.last_event = [self.clock(), int(tokens)]
            self._events.append(self.last_event)
            self.waited_s += total
            return total

    def record_actual(self, event: list | None, actual: int | None) -> None:
        """Replace the estimate of a reserved request (`last_event` after acquire) with the
        real total reported by the provider."""
        if event is None or actual is None:
            return
        with self._lock:
            event[1] = int(actual)

    def observe_headers(self, headers: dict[str, str], next_tokens: int = 0) -> None:
        """Use the provider's remaining-quota headers: when the remaining tokens or requests
        of the current window cannot cover another request, hold until the window resets."""
        h = {k.lower(): v for k, v in headers.items()}
        now = self.clock()
        try:
            rem_tok = int(float(h["x-ratelimit-remaining-tokens"]))
        except (KeyError, ValueError):
            rem_tok = None
        try:
            rem_req = int(float(h["x-ratelimit-remaining-requests"]))
        except (KeyError, ValueError):
            rem_req = None
        block, reason = 0.0, ""
        if rem_tok is not None and rem_tok < max(next_tokens, 1):
            reset = parse_reset(h.get("x-ratelimit-reset-tokens"))
            if reset is not None:
                block, reason = reset, "the provider's token window (x-ratelimit-reset-tokens)"
        if rem_req is not None and rem_req < 1:
            reset = parse_reset(h.get("x-ratelimit-reset-requests"))
            if reset is not None and reset > block:
                block, reason = reset, "the provider's daily request limit (x-ratelimit-reset-requests)"
        with self._lock:
            if block > 0:
                self._header_block_until = max(self._header_block_until, now + block)
                self._header_reason = reason

    def hold(self, seconds: float, reason: str) -> None:
        """Do not send anything for `seconds` (e.g. after a 429 with Retry-After)."""
        with self._lock:
            self._header_block_until = max(self._header_block_until, self.clock() + seconds)
            self._header_reason = reason


_PACERS: dict[tuple[str, str], Pacer] = {}
_PACERS_LOCK = threading.Lock()


def pacer_for(provider: str, model: str, cfg: dict | None) -> Pacer | None:
    """One pacer per (provider, model) per process: Groq limits are per model."""
    if not cfg or not cfg.get("enabled", True):
        return None
    key = (provider, model)
    with _PACERS_LOCK:
        p = _PACERS.get(key)
        if p is None:
            p = _PACERS[key] = Pacer(requests_per_minute=int(cfg.get("requests_per_minute", 25)),
                                     tokens_per_minute=int(cfg.get("tokens_per_minute", 7000)),
                                     max_wait_s=float(cfg.get("max_wait_s", 20)))
        return p


def reset_pacers() -> None:
    with _PACERS_LOCK:
        _PACERS.clear()
