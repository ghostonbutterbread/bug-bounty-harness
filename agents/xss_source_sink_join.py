"""Join one artifact's source sites against its sink sites to rank review order.

:mod:`agents.xss_source_sites` already asks for this in its own docstring --
"Consumers join source hits against ``scan_sink_sites`` output per artifact to
prioritize review" -- and until 2026-12-09 nothing implemented it. The analyzer
ran both scans on every artifact and wrote both lists to ``metadata.jsonl``
side by side, unjoined, so the only ranking an agent inherited was frequency.

Frequency is the wrong order. It is anti-correlated with exploitability: on a
1,621-body corpus a frequency ranking put framework internals on top (a Next.js
head-tag helper, a Preact ``__html`` path, and a DOM-API *monitoring* library
whose code merely lists ``innerHTML outerHTML insertAdjacentHTML`` as strings)
while the artifact that actually mattered -- an Angular checkout confirmation
bundle reachable from order data -- sat well down the list. Ranking the same two
scans by *who can write the input* surfaced it first.

WHAT THIS IS NOT
----------------
Co-occurrence in one artifact is **not** a data-flow edge, and neither is a
small character distance. Both scans are bounded regex seeds over possibly
minified text; a shared file or a nearby offset is a reason to read the code,
nothing more. ``/js-hunt`` says the same thing: "A shared file or nearby offset
is a review lead, not a proven data-flow edge." Only a runtime tracer
(``skills/xss/scripts/domtaint.py``) observes a real flow, and only a browser
proves impact.

So every record here is a **seed signal**, never an observed fact, and the
module reports the scan truncation flags it was handed rather than hiding them:
a join over a truncated scan is itself partial.
"""
from __future__ import annotations

import collections

# How much attacker reach each source family represents. A URL fragment never
# leaves the browser, so it is invisible to server-side reflection testing and
# can only be caught here or at runtime; cookies and storage usually need a
# second bug to write, so they rank lowest.
SOURCE_WEIGHTS: dict[str, int] = {
    "url_fragment": 5,
    "url_param": 4,
    "postmessage": 4,
    "route_param": 3,
    "dom_data": 3,
    "form_field": 2,
    "server_response": 2,  # needs a stored or reflected value to control
    "cookie": 1,
    "web_storage": 1,
}
# How much consequence each sink family carries if a controlled value reaches it.
SINK_WEIGHTS: dict[str, int] = {
    "dom_write": 5,
    "eval": 5,
    "html_parse": 4,
    "jquery_parse": 4,
    "framework_raw_html": 4,
    "framework_trust_bypass": 4,
    "iframe_srcdoc": 4,
    "jquery_html": 4,
    "jquery_html_property": 4,
    "script_content": 4,
    "jquery_html_bare_receiver": 3,
    "framework_template_candidate": 3,
    "script_import": 3,
    "script_import_candidate": 2,
    "navigation": 2,
    "url_attribute": 2,
    "jquery_attribute": 2,
    "string_timer_candidate": 2,
    "jquery_selector_candidate": 1,
    "event_handler": 1,
    "trusted_types_policy_candidate": 0,  # a defence marker, not a sink
    "inert_parse_candidate": 0,  # points at a sanitizer; the write that follows is its own site
}
_DEFAULT_WEIGHT = 1
# Within this many characters the two sites may share a function, so the pair is
# worth reading first. Tuned to a generous minified-function span; it is a
# reading hint, not a flow claim.
NEAR_CHARS = 2_000


def join_source_sink_sites(source_hits: list[dict], sink_hits: list[dict], *,
                           near_chars: int = NEAR_CHARS,
                           source_truncated: bool = False,
                           sink_truncated: bool = False) -> dict:
    """Rank one artifact's (source family, sink family) co-occurrences.

    Returns ``pairs`` in descending rank order, each carrying the two families,
    the two signatures, how many site combinations back it, the smallest
    character distance seen, and the closest concrete offsets so a reader can go
    straight to the code. ``rank`` is the artifact-level score; ``exhaustive`` is
    false whenever either input scan was truncated.

    Every field is a seed signal. See the module docstring.
    """
    if near_chars < 1:
        raise ValueError("near_chars must be positive")
    pairs: dict[tuple[str, str], dict] = {}
    for sink in sink_hits:
        sink_weight = SINK_WEIGHTS.get(sink["family"], _DEFAULT_WEIGHT)
        if sink_weight == 0:
            continue
        for source in source_hits:
            source_weight = SOURCE_WEIGHTS.get(source["family"], _DEFAULT_WEIGHT)
            key = (source["signature"], sink["signature"])
            distance = abs(sink["start"] - source["start"])
            entry = pairs.get(key)
            if entry is None:
                entry = pairs[key] = {
                    "source_signature": source["signature"],
                    "source_family": source["family"],
                    "sink_signature": sink["signature"],
                    "sink_family": sink["family"],
                    "sink_tier": sink["tier"],
                    "weight": source_weight * sink_weight,
                    "combinations": 0,
                    "near_combinations": 0,
                    "min_distance": distance,
                    "nearest_source_start": source["start"],
                    "nearest_sink_start": sink["start"],
                    "nearest_source_name": source.get("name", ""),
                }
            entry["combinations"] += 1
            if distance <= near_chars:
                entry["near_combinations"] += 1
            if distance < entry["min_distance"]:
                entry["min_distance"] = distance
                entry["nearest_source_start"] = source["start"]
                entry["nearest_sink_start"] = sink["start"]
                entry["nearest_source_name"] = source.get("name", "")
    ranked = sorted(
        pairs.values(),
        # weight first, then proximity, then a stable offset tiebreak.
        key=lambda pair: (-pair["weight"], -pair["near_combinations"],
                          pair["min_distance"], pair["nearest_sink_start"]),
    )
    families = collections.Counter(
        (pair["source_family"], pair["sink_family"]) for pair in ranked)
    return {
        "pairs": ranked,
        "rank": sum(pair["weight"] for pair in ranked),
        "near_pairs": sum(1 for pair in ranked if pair["near_combinations"]),
        "distinct_family_pairs": len(families),
        "basis": "co-occurrence in one artifact; NOT a data-flow edge",
        "exhaustive": not (source_truncated or sink_truncated),
    }


def top_pair_lines(join: dict, limit: int = 10) -> list[str]:
    """Render the strongest pairs for a review packet, newest readers first."""
    lines: list[str] = []
    for pair in join["pairs"][:limit]:
        near = "same-region" if pair["near_combinations"] else "far apart"
        name = f" name={pair['nearest_source_name']}" if pair["nearest_source_name"] else ""
        lines.append(
            f"- {pair['source_signature']} -> {pair['sink_signature']} "
            f"[{pair['sink_tier']}] weight={pair['weight']} {near} "
            f"min_distance={pair['min_distance']}{name} "
            f"(source@{pair['nearest_source_start']} sink@{pair['nearest_sink_start']})"
        )
    if len(join["pairs"]) > limit:
        lines.append(f"- showing {limit} of {len(join['pairs'])} pairs")
    return lines
