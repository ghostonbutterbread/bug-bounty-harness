from __future__ import annotations

from agents.rate_limiter import DEFAULT_TARGET_RPS, RateLimiter


def test_new_host_bucket_uses_adapted_rate_after_429_backoff() -> None:
    limiter = RateLimiter(requests_per_second=10, burst=20)

    limiter._handle_429({})
    limiter._handle_429({})
    limiter._handle_429({})

    host_bucket = limiter._host_bucket("api.example.com")

    # A host bucket carries the full configured rate: the published ceiling is
    # per host or app area, and the global bucket bounds the total.
    assert limiter.current_rate() == 5.0
    assert host_bucket.rate == 5.0


def test_backoff_reaches_a_host_bucket_that_already_exists() -> None:
    """A bucket created before the backoff must slow down too.

    The rate only drops after three consecutive 429s, so take all three: a
    host bucket left at the pre-backoff rate would keep a host-paced loop
    running at full speed through a throttle.
    """
    limiter = RateLimiter(requests_per_second=10, burst=20)
    host_bucket = limiter._host_bucket("api.example.com")
    assert host_bucket.rate == 10.0

    for _ in range(3):
        limiter._handle_429({})

    assert limiter.current_rate() == 5.0
    assert host_bucket.rate == limiter.current_rate()


def test_single_host_pace_is_the_configured_rate() -> None:
    """Halving the per-host rate made "default 15" mean 7.5 for one program."""
    limiter = RateLimiter(requests_per_second=DEFAULT_TARGET_RPS, burst=4)
    assert limiter._host_bucket("target.example").rate == DEFAULT_TARGET_RPS
