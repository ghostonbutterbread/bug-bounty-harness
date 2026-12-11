#!/usr/bin/env python3
"""Resolve the IANA timezone of this host's current egress for a browser launch.

Bot managers compare a browser's timezone with the timezone their geo-IP data
gives the connecting address; a Houston exit with a Los Angeles clock is a
documented mismatch signal. Hoster's exit rotates host-wide, so the launcher
asks at each launch, for the exit in use right now, and starts Chrome with
``TZ`` set. Run directly to print what the next launch would use.
"""
from __future__ import annotations

import json
import sys
import urllib.parse
import urllib.request
from zoneinfo import ZoneInfo

# Geo-IP services that report a timezone for the caller's address, tried in
# order. Both answer over HTTPS without a key at our launch volume.
LOOKUPS = (
    ("ipinfo.io", "https://ipinfo.io/json"),
    ("ipapi.co", "https://ipapi.co/json/"),
)
TIMEOUT_SECONDS = 3.0


def valid_zone(value) -> str | None:
    """Return value when it names a real IANA zone (never a path or a TZ rule)."""
    if not isinstance(value, str) or not value or value.startswith(("/", ":")) or ".." in value:
        return None
    try:
        ZoneInfo(value)
    except Exception:
        return None
    return value


def lookup(timeout: float = TIMEOUT_SECONDS, opener=None) -> dict:
    """Ask each geo-IP source directly (no ambient proxy) for the egress timezone.

    Returns ``{"status": "resolved", "zone", "source", "city"}`` or
    ``{"status": "unavailable", "reason"}``. Never raises for network errors.
    """
    opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}))
    failures = []
    for source, url in LOOKUPS:
        try:
            request = urllib.request.Request(url, headers={"Accept": "application/json"})
            with opener.open(request, timeout=timeout) as response:
                data = json.loads(response.read(65536))
        except Exception as exc:
            failures.append(f"{source}: {type(exc).__name__}")
            continue
        zone = valid_zone(data.get("timezone") if isinstance(data, dict) else None)
        if zone:
            city = data.get("city") if isinstance(data.get("city"), str) else None
            return {"status": "resolved", "zone": zone, "source": source, "city": city}
        failures.append(f"{source}: no valid timezone")
    return {"status": "unavailable", "reason": "; ".join(failures)}


def proxy_is_local(proxy_server: str | None) -> bool:
    """True when the browser egresses from this host (no proxy, or a loopback one)."""
    if not proxy_server:
        return True
    host = urllib.parse.urlsplit(proxy_server if "://" in proxy_server else f"http://{proxy_server}").hostname
    return host in {"127.0.0.1", "localhost", "::1"}


def resolve(mode: str, proxy_server: str | None = None, lookup_fn=None) -> dict:
    """Pick the timezone for a launch.

    ``mode`` is ``auto`` (follow this host's egress), ``system`` (leave the
    host default) or an explicit IANA zone. A remote proxy's exit is not this
    host's, so ``auto`` leaves the default there rather than guessing.
    """
    if mode == "system":
        return {"status": "system", "reason": "timezone mode system"}
    if mode != "auto":
        zone = valid_zone(mode)
        if not zone:
            raise ValueError(f"--timezone must be auto, system, or an IANA zone name, not {mode!r}")
        return {"status": "resolved", "zone": zone, "source": "explicit"}
    if not proxy_is_local(proxy_server):
        return {"status": "system", "reason": "remote proxy egress; host lookup would not match it"}
    return (lookup_fn or lookup)()


def main(argv=None) -> int:
    result = lookup()
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "resolved" else 1


if __name__ == "__main__":
    sys.exit(main())
