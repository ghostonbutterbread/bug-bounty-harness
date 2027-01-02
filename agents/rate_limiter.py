"""
Rate Limiter — Token bucket + sliding window rate limiting for all harnesses.

Usage:
    from rate_limiter import RateLimiter, create_http_limiter, create_api_limiter

    # General usage
    limiter = RateLimiter(requests_per_second=10, burst=20)
    limiter.wait()
    requests.get(url)

    # Per-host limiting
    limiter.wait_for_host("api.example.com")
    requests.get("https://api.example.com/endpoint")

    # Async HTTP context manager
    async with limiter.http():
        async with httpx.AsyncClient() as client:
            resp = await client.get(url)
            limiter.adapt_to_response(resp)

    # Pre-configured API limiters
    limiter = create_api_limiter("crt.sh")
    limiter = create_http_limiter(program="superdrug", target="api.superdrug.com")

    # Cross-process: every process passing the same shared_key shares one pace
    limiter = RateLimiter(requests_per_second=2, shared_key="superdrug/api.superdrug.com")

CLI (shell loops and multi-worker campaigns; blocks until this caller's slot):
    bbh agents/rate_limiter.py pace --key <program>/<host> --rps 2
"""

import argparse
import asyncio
import fcntl
import math
import os
import random
import re
import sys
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Callable, Optional

# ---------------------------------------------------------------------------
# Token Bucket
# ---------------------------------------------------------------------------

class _TokenBucket:
    """
    Thread-safe token bucket.

    Tokens accumulate at `rate` per second up to `capacity`.
    Each consume() call takes one token, blocking until one is available.
    """

    def __init__(self, rate: float, capacity: int):
        self._rate = max(rate, 0.001)       # tokens per second
        self._capacity = max(capacity, 1)
        self._tokens: float = float(capacity)
        self._last_refill = time.monotonic()
        self._lock = threading.Lock()

    def _refill(self) -> None:
        """Add tokens based on elapsed time (call under lock)."""
        now = time.monotonic()
        elapsed = now - self._last_refill
        self._tokens = min(
            float(self._capacity),
            self._tokens + elapsed * self._rate,
        )
        self._last_refill = now

    def consume(self, jitter: bool = True) -> None:
        """
        Block until a token is available, then consume one.
        Adds small random jitter to avoid thundering herd.
        """
        while True:
            with self._lock:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                # How long until next token
                wait_s = (1.0 - self._tokens) / self._rate

            # Add jitter: ±10% of wait time
            if jitter and wait_s > 0:
                wait_s *= 1.0 + random.uniform(-0.1, 0.1)

            time.sleep(max(0.001, wait_s))

    async def consume_async(self, jitter: bool = True) -> None:
        """Async version of consume — yields to event loop while waiting."""
        while True:
            with self._lock:
                self._refill()
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    return
                wait_s = (1.0 - self._tokens) / self._rate

            if jitter and wait_s > 0:
                wait_s *= 1.0 + random.uniform(-0.1, 0.1)

            await asyncio.sleep(max(0.001, wait_s))

    def set_rate(self, new_rate: float) -> None:
        """Adjust the rate (e.g. after detecting a 429)."""
        with self._lock:
            self._refill()
            self._rate = max(new_rate, 0.001)

    @property
    def rate(self) -> float:
        return self._rate


# ---------------------------------------------------------------------------
# Cross-process pacer
# ---------------------------------------------------------------------------

PACER_DIR_ENV = "BBH_PACER_DIR"


def pacer_dir() -> Path:
    """Local (never synced) state directory: pacing is per egress machine."""
    return Path(os.environ.get(PACER_DIR_ENV) or Path.home() / ".cache" / "bbh" / "pacer")


class SharedPacer:
    """Minimum gap between requests that share a key, across processes.

    Thread buckets only pace one process, so parallel workers or a sweep left
    running in the background each got the whole budget. Every caller of the
    same key (for example ``<program>/<host>``) takes an flock, waits until
    ``interval`` seconds after the last stamp, and atomically writes a new one.
    A garbled or future stamp is treated as "just now" (a full wait), never as
    "long ago" (no wait).
    """

    def __init__(
        self,
        key: str,
        *,
        state_dir: Path | None = None,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ):
        safe = re.sub(r"[^A-Za-z0-9._-]+", "_", str(key)).strip("._-") or "default"
        base = Path(state_dir) if state_dir else pacer_dir()
        base.mkdir(parents=True, exist_ok=True)
        self.key = key
        self.lock_path = base / f"{safe}.lock"
        self.state_path = base / f"{safe}.last"
        self._clock = clock
        self._sleep = sleep

    def _last_stamp(self, now: float, interval: float) -> float:
        try:
            value = float(self.state_path.read_text(encoding="utf-8").strip())
        except FileNotFoundError:
            return float("-inf")
        except (OSError, ValueError):
            return now
        if not math.isfinite(value) or value > now + interval:
            return now
        return value

    def wait(self, interval: float) -> float:
        """Block for this key's next slot; return the seconds slept."""
        interval = max(0.0, float(interval))
        with open(self.lock_path, "a", encoding="utf-8") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            try:
                now = self._clock()
                delay = max(0.0, self._last_stamp(now, interval) + interval - now)
                if delay:
                    self._sleep(delay)
                tmp = self.state_path.with_name(f"{self.state_path.name}.{os.getpid()}.tmp")
                tmp.write_text(f"{self._clock():.6f}\n", encoding="utf-8")
                os.replace(tmp, self.state_path)
                return delay
            finally:
                fcntl.flock(handle, fcntl.LOCK_UN)


# ---------------------------------------------------------------------------
# Main RateLimiter
# ---------------------------------------------------------------------------

class RateLimiter:
    """
    Token bucket rate limiter for API calls and HTTP requests.

    Features:
    - Token bucket algorithm (smooth, allows controlled bursts)
    - Per-host sub-limiters (prevents hammering a single host)
    - Auto-adapts from 429 / Retry-After / X-RateLimit-* headers
    - Jitter to avoid thundering herd
    - Thread-safe; async support via http() context manager
    - Cooldown state after repeated 429s

    Usage:
        limiter = RateLimiter(requests_per_second=10, burst=20)

        # Blocking sync call
        limiter.wait()
        requests.get(url)

        # Async context manager
        async with limiter.http():
            resp = await client.get(url)
            limiter.adapt_to_response(resp)

        # Per-host
        limiter.wait_for_host("api.example.com")
    """

    def __init__(
        self,
        requests_per_second: float = 10,
        burst: int = 20,
        *,
        shared_key: str | None = None,
        shared_state_dir: Path | None = None,
    ):
        self._rps = requests_per_second
        # Optional cross-process pace at the current rate (no burst) for every
        # process that passes the same key.
        self._pacer = SharedPacer(shared_key, state_dir=shared_state_dir) if shared_key else None
        # The ceiling the caller asked for. Adaptation may only ever go below
        # it: the headers adaptation reads come from the target, so an
        # unclamped raise would let a target -- or anything on the path -- set
        # our outbound rate. A published program limit always wins.
        self._configured_rps = max(requests_per_second, 0.001)
        self._burst = burst
        self._bucket = _TokenBucket(rate=requests_per_second, capacity=burst)

        # Per-host buckets: host -> _TokenBucket
        self._host_buckets: dict[str, _TokenBucket] = {}
        self._host_lock = threading.Lock()

        # Cooldown tracking after 429 storms
        self._cooldown_until: float = 0.0
        self._cooldown_lock = threading.Lock()
        self._consecutive_429s: int = 0

    def _set_rate(self, new_rate: float) -> None:
        """Keep the configured RPS and every active bucket in sync.

        Per-host buckets are included: a 429 backoff that only reached the
        global bucket would leave an already-created host bucket running at the
        pre-backoff rate.
        """
        # Never above the configured ceiling, whatever a response claims.
        self._rps = min(max(new_rate, 0.001), self._configured_rps)
        self._bucket.set_rate(self._rps)
        # Never call this while holding _host_lock: it takes that lock itself.
        with self._host_lock:
            for bucket in self._host_buckets.values():
                bucket.set_rate(self._rps)

    # ── Blocking sync ─────────────────────────────────────────────────────

    def _wait_shared(self) -> None:
        if self._pacer is not None:
            self._pacer.wait(1.0 / self._rps)

    def wait(self) -> None:
        """Blocking wait for a global token. Call before every request."""
        self._wait_cooldown()
        self._bucket.consume()
        self._wait_shared()

    def wait_for_host(self, host: str) -> None:
        """
        Per-host rate limiting. Waits on the global bucket, which is the
        aggregate ceiling across hosts, and on a per-host bucket at the
        configured rate -- `bounty-tools` states the ceiling *per host or app
        area*, so one host may use all of it. A run against several hosts is
        still bounded in total by the global bucket.
        """
        self._wait_cooldown()
        self._bucket.consume()
        self._host_bucket(host).consume()
        self._wait_shared()

    def _wait_cooldown(self) -> None:
        """Block until any active cooldown period expires."""
        with self._cooldown_lock:
            remaining = self._cooldown_until - time.monotonic()
        if remaining > 0:
            time.sleep(remaining)

    # ── Async context manager ─────────────────────────────────────────────

    @asynccontextmanager
    async def http(self):
        """
        Async context manager for HTTP requests with rate limiting.

        Example:
            async with limiter.http():
                resp = await client.get(url)
                limiter.adapt_to_response(resp)
        """
        # Async cooldown
        with self._cooldown_lock:
            remaining = self._cooldown_until - time.monotonic()
        if remaining > 0:
            await asyncio.sleep(remaining)

        await self._bucket.consume_async()
        if self._pacer is not None:
            await asyncio.to_thread(self._wait_shared)
        yield

    # ── Response adaptation ───────────────────────────────────────────────

    def adapt_to_response(self, response) -> None:
        """
        Auto-detect rate limits from response headers and status codes.

        Detects:
        - 429 Too Many Requests → exponential backoff
        - Retry-After header (seconds or HTTP date) on a 429 or 503
        - X-RateLimit-Remaining: 0 → slow down
        - X-RateLimit-Limit / X-RateLimit-Reset → recalculate rate
        - Cloudflare 503 / cf-ray header → short cooldown
        """
        if response is None:
            return

        status = getattr(response, "status_code", None)
        headers = getattr(response, "headers", {}) or {}

        # Normalise header keys to lowercase
        h = {k.lower(): v for k, v in headers.items()}

        if status == 429:
            self._handle_429(h)
        elif status in (503, 520, 521, 522, 524):
            # A 503's Retry-After says how long the service expects to be down
            # (RFC 9110, 10.2.3). Without one: Cloudflare / upstream down.
            wait = self._retry_after_seconds(h) if status == 503 else None
            if wait is not None:
                self._apply_cooldown(wait)
            elif "cf-ray" in h or "server" in h and "cloudflare" in h.get("server", "").lower():
                self._apply_cooldown(15.0)
        else:
            # Successful response — reset consecutive 429 counter
            with self._cooldown_lock:
                self._consecutive_429s = 0

        # Check X-RateLimit-Remaining
        remaining_str = h.get("x-ratelimit-remaining", "")
        if remaining_str.isdigit() and int(remaining_str) == 0:
            reset_str = h.get("x-ratelimit-reset", "")
            if reset_str.isdigit():
                reset_at = float(reset_str)
                now = time.time()
                wait = max(0, reset_at - now + 1.0)
                if 0 < wait < 120:
                    self._apply_cooldown(wait)

        # Dynamically adjust rate if X-RateLimit-Limit present
        limit_str = h.get("x-ratelimit-limit", "")
        if limit_str.isdigit():
            declared_limit = int(limit_str)
            # Use 80% of declared limit as our target rate (safety margin)
            safe_rps = declared_limit * 0.8 / 60.0  # assuming per-minute
            if safe_rps > 0:
                self._set_rate(safe_rps)

    @staticmethod
    def _retry_after_seconds(headers: dict) -> float | None:
        """Seconds to wait from Retry-After (seconds or HTTP date), or None."""
        retry_after = headers.get("retry-after", "")
        if not retry_after:
            return None
        try:
            return float(retry_after)
        except ValueError:
            # HTTP-date format — try to parse
            try:
                from email.utils import parsedate_to_datetime
                from datetime import timezone as _tz
                dt = parsedate_to_datetime(retry_after)
                return max(0, (dt.replace(tzinfo=_tz.utc).timestamp() - time.time()))
            except Exception:
                return None

    def _handle_429(self, headers: dict) -> None:
        """Handle a 429 response — parse Retry-After or apply exponential backoff."""
        with self._cooldown_lock:
            self._consecutive_429s += 1
            count = self._consecutive_429s

        wait = self._retry_after_seconds(headers)
        if wait is not None:
            self._apply_cooldown(wait)
            return

        # Exponential backoff: 5s, 10s, 20s, 40s … capped at 120s
        wait = min(5.0 * (2 ** (count - 1)), 120.0)
        # Add 10% jitter
        wait *= 1.0 + random.uniform(0, 0.1)
        self._apply_cooldown(wait)

        # Also halve the current rate permanently after 3+ consecutive 429s
        if count >= 3:
            new_rate = max(self._bucket.rate / 2.0, 0.1)
            self._set_rate(new_rate)

    def _apply_cooldown(self, seconds: float) -> None:
        """Set a cooldown period, extending if one is already active."""
        target = time.monotonic() + seconds
        with self._cooldown_lock:
            if target > self._cooldown_until:
                self._cooldown_until = target

    # ── Per-host buckets ──────────────────────────────────────────────────

    def _host_bucket(self, host: str) -> _TokenBucket:
        """Get or create a per-host bucket at the configured rate.

        It used to be created at half the configured rate, which made a
        single-host run -- the normal case for one program -- deliver half the
        rate its config, help text and policy all advertised. The published
        ceiling is per host or app area, so the per-host bucket carries it and
        the global bucket bounds the total across hosts.
        """
        host = host.lower().split(":")[0]  # strip port
        with self._host_lock:
            if host not in self._host_buckets:
                self._host_buckets[host] = _TokenBucket(
                    rate=self._rps,
                    # Rate matches the ceiling, but the burst stays narrower
                    # than the global one: an opening burst of the full global
                    # size can trip a strict per-second limit that the same
                    # sustained rate would not.
                    capacity=max(self._burst // 2, 2),
                )
            return self._host_buckets[host]

    # ── Introspection ─────────────────────────────────────────────────────

    def is_cooling_down(self) -> bool:
        with self._cooldown_lock:
            return time.monotonic() < self._cooldown_until

    def cooldown_remaining(self) -> float:
        with self._cooldown_lock:
            return max(0.0, self._cooldown_until - time.monotonic())

    def current_rate(self) -> float:
        return self._bucket.rate

    def __repr__(self) -> str:
        cd = self.cooldown_remaining()
        return (
            f"RateLimiter(rps={self._bucket.rate:.2f}, burst={self._burst}, "
            f"cooldown={cd:.1f}s)"
        )


# ---------------------------------------------------------------------------
# Factory: per-program HTTP limiter
# ---------------------------------------------------------------------------

# Canonical per-target request pace for BBH scripts.
#
# `bounty-tools` uses the published program rate limit (lower or higher than
# 15 rps), with 15 rps per host or app area as the default when a program
# publishes no limit. Pace bounds volume; it never bounds items found.
# A program that publishes a limit always wins — pass that rate in.
DEFAULT_TARGET_RPS = 15.0
DEFAULT_TARGET_BURST = 30

# Payload-bearing and state-changing requests share the same default ceiling.
# State-changing or fragile flows pass an explicit lower starting rate and can
# raise it from there as they see fit; a stable payload-probe loop, signed in or
# not, should not default to 1-3 rps. This is a pace, never a cap on how many
# payloads a run may try.
DEFAULT_PAYLOAD_RPS = 15.0
DEFAULT_PAYLOAD_BURST = 6

# Default limits per program. `hackerone`/`bugcrowd` here are the platform APIs,
# not target traffic, so they keep their own conservative pace.
_PROGRAM_DEFAULTS: dict[str, dict] = {
    "default": {"rps": DEFAULT_TARGET_RPS, "burst": DEFAULT_TARGET_BURST},
    "hackerone": {"rps": 2.0,  "burst": 5},
    "bugcrowd":  {"rps": 2.0,  "burst": 5},
}


def create_http_limiter(program: str = "default", target: str = "") -> RateLimiter:
    """
    Create a RateLimiter configured for a specific bug bounty program.

    Programs can define custom limits. Falls back to conservative defaults
    if the program is unknown.

    Args:
        program: Program slug (e.g. "superdrug", "hackerone")
        target:  Target hostname — used for logging only

    Returns:
        RateLimiter instance
    """
    cfg = _PROGRAM_DEFAULTS.get(program.lower(), _PROGRAM_DEFAULTS["default"])
    return RateLimiter(
        requests_per_second=cfg["rps"],
        burst=cfg["burst"],
    )


# ---------------------------------------------------------------------------
# Factory: pre-configured API limiters
# ---------------------------------------------------------------------------

# Known API rate limits (requests/second)
_API_LIMITS: dict[str, dict] = {
    "brave":               {"rps": 1.0,   "burst": 2},   # free tier: 1 q/s
    "api.search.brave.com": {"rps": 1.0,  "burst": 2},
    "crt.sh":              {"rps": 10.0,  "burst": 20},
    "crtsh":               {"rps": 10.0,  "burst": 20},
    "urlscan.io":          {"rps": 5.0,   "burst": 10},
    "urlscan":             {"rps": 5.0,   "burst": 10},
    "otx.alienvault.com":  {"rps": 20.0,  "burst": 40},
    "otx":                 {"rps": 20.0,  "burst": 40},
    "alienvault":          {"rps": 20.0,  "burst": 40},
    "bufferover":          {"rps": 10.0,  "burst": 20},
    "dns.bufferover.run":  {"rps": 10.0,  "burst": 20},
    "whoxy":               {"rps": 2.0,   "burst": 5},   # varies by plan
    "whoxy.com":           {"rps": 2.0,   "burst": 5},
    "shodan":              {"rps": 1.0,   "burst": 3},
    "shodan.io":           {"rps": 1.0,   "burst": 3},
    "censys":              {"rps": 2.0,   "burst": 5},
    "censys.io":           {"rps": 2.0,   "burst": 5},
    "virustotal":          {"rps": 0.25,  "burst": 4},   # 4 req/min free tier
    "virustotal.com":      {"rps": 0.25,  "burst": 4},
    "securitytrails":      {"rps": 2.0,   "burst": 5},
    "tavily":              {"rps": 2.0,   "burst": 5},   # varies by plan
    "api.tavily.com":      {"rps": 2.0,   "burst": 5},
    "perplexity":          {"rps": 1.0,   "burst": 3},   # varies by plan
    "api.perplexity.ai":   {"rps": 1.0,   "burst": 3},
    # Wayback/CDX 429s at modest parallelism and the lockout lasts 15+ minutes:
    # one request at a time, about one every 5 s.
    "wayback":             {"rps": 0.2,   "burst": 1},
    "web.archive.org":     {"rps": 0.2,   "burst": 1},
    "rdap":                {"rps": 10.0,  "burst": 20},
    "rdap.org":            {"rps": 10.0,  "burst": 20},
    "hackertarget":        {"rps": 1.0,   "burst": 3},
    "hackertarget.com":    {"rps": 1.0,   "burst": 3},
}


def create_api_limiter(api_name: str) -> RateLimiter:
    """
    Return a pre-configured RateLimiter for a known API.

    Known APIs:
        crt.sh          → 10 req/s
        urlscan.io      → 5 req/s
        otx.alienvault  → 20 req/s
        bufferover      → 10 req/s
        whoxy           → 2 req/s  (varies by plan)
        shodan          → 1 req/s
        censys          → 2 req/s
        virustotal      → 0.25 req/s (free tier)
        securitytrails  → 2 req/s
        wayback         → 0.2 req/s (one request per 5 s, burst 1)

    Falls back to a conservative 2 req/s for unknown APIs.

    Args:
        api_name: API name or hostname (case-insensitive)

    Returns:
        RateLimiter instance
    """
    key = api_name.lower().strip()
    cfg = _API_LIMITS.get(key, {"rps": 2.0, "burst": 5})
    return RateLimiter(
        requests_per_second=cfg["rps"],
        burst=cfg["burst"],
    )


# ---------------------------------------------------------------------------
# Convenience: extract host from URL
# ---------------------------------------------------------------------------

def host_from_url(url: str) -> str:
    """Extract hostname from a URL string."""
    from urllib.parse import urlparse
    return urlparse(url).hostname or url


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="BBH rate limiting helpers.")
    sub = parser.add_subparsers(dest="command", required=True)
    pace = sub.add_parser(
        "pace",
        help="Block until this caller's slot in a pace shared across processes, then exit 0.",
    )
    pace.add_argument("--key", required=True, help="Shared pace key, for example <program>/<host>.")
    rate = pace.add_mutually_exclusive_group(required=True)
    rate.add_argument("--rps", type=float, help="Aggregate requests per second for the key.")
    rate.add_argument("--interval", type=float, help="Minimum seconds between requests for the key.")
    pace.add_argument("--state-dir", help=f"Override the state directory (default ${PACER_DIR_ENV} or ~/.cache/bbh/pacer).")
    args = parser.parse_args(argv)
    if args.rps is not None and args.rps <= 0:
        parser.error("--rps must be positive")
    interval = args.interval if args.interval is not None else 1.0 / args.rps
    if interval < 0:
        parser.error("--interval must not be negative")
    SharedPacer(args.key, state_dir=Path(args.state_dir) if args.state_dir else None).wait(interval)
    # The key's own pace can only be slower than the program's limit, which every agent shares.
    queue, host = sys.modules.get("bbh_pace_requests"), args.key.rsplit("/", 1)[-1]
    if queue and "." in host:
        queue.take_turn("pace", host)
    return 0


if __name__ == "__main__":
    sys.exit(main())
