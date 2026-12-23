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


def test_rate_changes_while_host_paced_threads_are_consuming() -> None:
    """`_set_rate` takes the host lock; consumers hold a bucket lock.

    Ordering is host lock then bucket lock, and `consume` sleeps outside its
    lock, so neither side can stall the other. This pins that.
    """
    import threading

    limiter = RateLimiter(requests_per_second=200, burst=50)
    stop = threading.Event()
    errors: list[BaseException] = []

    def worker(host: str) -> None:
        try:
            while not stop.is_set():
                limiter.wait_for_host(host)
        except BaseException as exc:   # pragma: no cover - only on a real fault
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(f"h{index % 2}.example",), daemon=True)
               for index in range(4)]
    for thread in threads:
        thread.start()
    try:
        for rate in range(100, 80, -1):
            limiter._set_rate(float(rate))
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=5)

    assert not [t for t in threads if t.is_alive()], "a consumer never returned"
    assert not errors, f"consumer raised: {errors}"
    assert limiter.current_rate() == 81.0
    assert all(bucket.rate == 81.0 for bucket in limiter._host_buckets.values())


class _Headers:
    """Minimal response stand-in: adaptation reads only status and headers."""

    def __init__(self, status: int, headers: dict[str, str]) -> None:
        self.status_code = status
        self.headers = headers


def test_a_response_cannot_raise_the_rate_above_the_configured_ceiling() -> None:
    """The headers adaptation reads come from the target.

    Unclamped, one `X-RateLimit-Limit: 999999` took a 15 rps limiter to over
    13,000 rps on both buckets. A program's published limit has to win over
    anything a response claims.
    """
    limiter = RateLimiter(requests_per_second=15, burst=30)
    limiter.wait_for_host("target.example")          # create the host bucket

    limiter.adapt_to_response(_Headers(200, {"x-ratelimit-limit": "999999"}))

    assert limiter.current_rate() == 15
    assert limiter._host_bucket("target.example").rate == 15


def test_a_program_published_limit_is_not_raised_by_a_generous_header() -> None:
    limiter = RateLimiter(requests_per_second=2, burst=5)
    limiter.wait_for_host("target.example")

    limiter.adapt_to_response(_Headers(200, {"x-ratelimit-limit": "6000"}))

    assert limiter.current_rate() == 2
    assert limiter._host_bucket("target.example").rate == 2


def test_adaptation_can_still_lower_the_rate() -> None:
    """The clamp is one-directional: slowing down must still work."""
    limiter = RateLimiter(requests_per_second=60, burst=10)
    limiter.wait_for_host("target.example")

    limiter.adapt_to_response(_Headers(200, {"x-ratelimit-limit": "1200"}))

    assert limiter.current_rate() == 16.0   # 1200 * 0.8 / 60
    assert limiter._host_bucket("target.example").rate == 16.0


def test_retry_after_on_a_503_sets_the_cooldown() -> None:
    import time
    from email.utils import formatdate

    for headers, low, high in (
        ({"Retry-After": "40"}, 38, 40),
        ({"Retry-After": "40", "Server": "cloudflare"}, 38, 40),
        ({"Retry-After": formatdate(time.time() + 40, usegmt=True)}, 37, 40),
        ({"Server": "cloudflare"}, 13, 15),
        ({}, 0, 0),
    ):
        limiter = RateLimiter(requests_per_second=10, burst=20)
        limiter.adapt_to_response(_Headers(503, headers))
        assert low <= limiter.cooldown_remaining() <= high, headers


def test_host_burst_stays_narrower_than_the_global_burst() -> None:
    """An opening burst of the full global size can trip a per-second limit."""
    limiter = RateLimiter(requests_per_second=15, burst=30)
    assert limiter._host_bucket("target.example")._capacity == 15


def test_wayback_preset_is_one_request_per_five_seconds():
    from agents.rate_limiter import create_api_limiter

    for name in ("wayback", "web.archive.org"):
        limiter = create_api_limiter(name)
        assert limiter.current_rate() <= 0.2
        assert limiter._burst == 1


def _fake_pacer(tmp_path, stamp_text=None, now=1000.0):
    from agents.rate_limiter import SharedPacer

    slept = []
    pacer = SharedPacer("demo/api.example.test", state_dir=tmp_path, clock=lambda: now, sleep=slept.append)
    if stamp_text is not None:
        pacer.state_path.write_text(stamp_text)
    return pacer, slept


def test_shared_pacer_first_use_does_not_wait(tmp_path):
    pacer, slept = _fake_pacer(tmp_path)
    assert pacer.wait(2.0) == 0.0 and slept == []
    assert float(pacer.state_path.read_text()) == 1000.0


def test_shared_pacer_waits_out_the_remaining_gap(tmp_path):
    pacer, slept = _fake_pacer(tmp_path, "999.5\n")
    assert pacer.wait(2.0) == 1.5 and slept == [1.5]


import pytest  # noqa: E402


@pytest.mark.parametrize("stamp", ["garbage", "", "nan", "inf", "99999999999"])
def test_shared_pacer_garbled_or_future_stamp_means_full_wait(tmp_path, stamp):
    pacer, slept = _fake_pacer(tmp_path, stamp)
    assert pacer.wait(2.0) == 2.0 and slept == [2.0]


def test_shared_pacer_paces_separate_processes(tmp_path):
    import subprocess
    import sys
    import time
    from pathlib import Path

    script = Path(__file__).resolve().parent / "rate_limiter.py"
    cmd = [sys.executable, str(script), "pace", "--key", "demo/host", "--interval", "0.4", "--state-dir", str(tmp_path)]
    start = time.monotonic()
    procs = [subprocess.Popen(cmd) for _ in range(3)]
    assert [p.wait(timeout=30) for p in procs] == [0, 0, 0]
    # The first slot is free; the other two each wait a full interval.
    assert time.monotonic() - start >= 0.8


def test_rate_limiter_shared_key_paces_across_instances(tmp_path):
    import time

    a = RateLimiter(requests_per_second=10, burst=20, shared_key="demo/x", shared_state_dir=tmp_path)
    b = RateLimiter(requests_per_second=10, burst=20, shared_key="demo/x", shared_state_dir=tmp_path)
    start = time.monotonic()
    for limiter in (a, b, a, b):
        limiter.wait()
    # Each instance alone would burst all four; together they share 10 rps.
    assert time.monotonic() - start >= 0.3
