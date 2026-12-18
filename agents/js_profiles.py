"""Generic JavaScript execution-profile detection and persistence helpers.

Profiles describe how a program serves and loads its JavaScript, not which
program it is.  ``chunked`` means the current build serves hashed, runtime or
manifest-loaded chunks (for example a webpack, Next.js or Vite chunk fleet);
``standard`` means no such build shape was observed yet.

``inventory`` calls :func:`detect_chunked_signals` for every artifact and
persists the resulting profile in the program's JS library.  Later agents can
read the profile instead of rediscovering the build shape.  A profile is only
a methodology hint and never authorizes target traffic.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

PROFILE_CHUNKED = "chunked"
PROFILE_STANDARD = "standard"
PROFILES = (PROFILE_CHUNKED, PROFILE_STANDARD)

# Strong runtime/manifest evidence in JavaScript text.  These are deliberately
# specific to chunk loaders/manifests; a generic word such as "chunk" in a
# comment or an unrelated hash in a filename must not select the profile.
_CONTENT_SIGNALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("webpackJsonp", re.compile(r"\bwebpackJsonp\b")),
    ("webpackChunk", re.compile(r"\bwebpackChunk\w*\b")),
    ("__webpack_require__", re.compile(r"__webpack_require__\s*\.")),
    ("webpack runtime .u/.e", re.compile(r"__webpack_require__\s*\.\s*[ue]\s*(?:=|\()")),
    ("webpack chunk filename", re.compile(r"\b(?:chunkFilename|chunkFilenameFunction|ChunkLoadError)\b")),
    ("vite preload", re.compile(r"\b__vitePreload\b|\b__vite__mapDeps\b")),
    ("next chunks", re.compile(r"/_next/static/chunks/")),
    ("build manifest", re.compile(r"__BUILD_MANIFEST|\b__NEXT_DATA__\b\s*=|/_next/static/[\w-]+/_buildManifest\.js")),
    ("module preload map", re.compile(r"__webpack_require__\s*\.\s*(?:miniCssF|p)\b")),
)

# URL-only evidence for chunk fleets.  These catch an incremental pull whose
# first artifacts are chunk URLs even before a runtime bundle is downloaded.
_URL_SIGNALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("next chunk url", re.compile(r"/_next/static/chunks/", re.I)),
    ("webpack chunk url", re.compile(r"/(?:static/)?chunks?/", re.I)),
    ("hashed chunk url", re.compile(
        r"(?:^|/)(?:[^/?#]*?(?:chunk|vendors?|runtime|app|pages|main)[^/?#]*?[.-][0-9a-f]{6,}|[0-9a-f]{8,})\.js(?:[?#]|$)",
        re.I,
    )),
)


def _matches(text: str, rules: tuple[tuple[str, re.Pattern[str]], ...]) -> list[str]:
    return [name for name, pattern in rules if pattern.search(text)]


def detect_chunked_signals(text: str | None, url: str = "") -> list[str]:
    """Return deduplicated evidence names that the artifact is chunked JavaScript."""
    signals: list[str] = []
    if text:
        signals.extend(_matches(text, _CONTENT_SIGNALS))
    if url:
        # Inline-script identities reuse the page URL; they are artifact ids, not chunk URLs.
        parsed_url = url.split("#", 1)[0]
        if "#inline-script-" not in url and not parsed_url.lower().endswith(".map"):
            signals.extend(_matches(parsed_url, _URL_SIGNALS))
    return list(dict.fromkeys(signals))


def merge_signals(signals: list[str] | tuple[str, ...] | set[str]) -> list[str]:
    return list(dict.fromkeys(str(item) for item in signals if str(item)))


def read_profile(path: Path) -> dict | None:
    """Read a persisted profile; malformed or unknown profiles are ignored."""
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("profile") not in PROFILES:
        return None
    return data


def build_profile(
    *,
    requested: str,
    detected_signals: list[str],
    previous: dict | None,
    run_id: str,
    updated_at: str,
) -> dict:
    """Compute the profile record for this run.

    ``requested`` is ``auto``, ``chunked`` or ``standard``.  Auto detection
    selects chunked when signals are observed.  Without signals, a previously
    persisted profile is preserved because one partial run is not evidence that
    the build shape changed; an explicit override or new evidence updates it.
    """
    signals = merge_signals(detected_signals)
    if requested in PROFILES:
        profile = requested
        source = "manual"
        basis = f"manual override: {requested}"
    elif signals:
        profile = PROFILE_CHUNKED
        source = "auto"
        basis = "observed chunked JavaScript signals: " + ", ".join(signals)
    elif previous and previous.get("profile") in PROFILES:
        profile = str(previous["profile"])
        source = "persisted"
        basis = f"preserved from prior run; no chunked signals in this run ({previous.get('basis') or 'no prior basis'})"
    else:
        profile = PROFILE_STANDARD
        source = "auto"
        basis = "no chunked JavaScript signals observed"
    if profile == PROFILE_CHUNKED and source == "persisted" and previous:
        signals = list(previous.get("signals") or [])
    return {
        "profile": profile,
        "basis": basis,
        "signals": signals,
        "source": source,
        "run_id": run_id,
        "updated_at": updated_at,
    }
