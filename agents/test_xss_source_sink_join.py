"""The source-to-sink co-occurrence join: ranking only, never a flow claim."""
from __future__ import annotations

import pytest

from agents.xss_sink_sites import scan_sink_sites
from agents.xss_source_sink_join import (
    SINK_WEIGHTS, SOURCE_WEIGHTS, join_source_sink_sites, top_pair_lines)
from agents.xss_source_sites import scan_source_sites


def _src(family: str, start: int, signature: str = "s", name: str = "") -> dict:
    return {"signature": signature, "family": family, "start": start,
            "end": start + 1, "name": name}


def _sink(family: str, start: int, signature: str = "k", tier: str = "html") -> dict:
    return {"signature": signature, "family": family, "tier": tier,
            "start": start, "end": start + 1}


def test_empty_inputs_are_safe():
    join = join_source_sink_sites([], [])
    assert join["pairs"] == []
    assert join["rank"] == 0
    assert join["exhaustive"] is True


def test_rank_is_reach_times_consequence_not_count():
    """One url_fragment -> dom_write must outrank many web_storage -> event_handler.

    This is the whole point of the module: a frequency ranking put framework
    internals above the artifact that actually mattered on a real corpus.
    """
    strong = join_source_sink_sites([_src("url_fragment", 0)],
                                    [_sink("dom_write", 10)])
    weak = join_source_sink_sites(
        [_src("web_storage", i * 10) for i in range(40)],
        [_sink("event_handler", 5 + i * 10, tier="candidate") for i in range(40)])
    assert strong["pairs"][0]["weight"] > weak["pairs"][0]["weight"]
    assert strong["pairs"][0]["weight"] == (
        SOURCE_WEIGHTS["url_fragment"] * SINK_WEIGHTS["dom_write"])


def test_highest_weight_pair_sorts_first():
    join = join_source_sink_sites(
        [_src("web_storage", 0, "storage"), _src("url_fragment", 1, "hash")],
        [_sink("event_handler", 2, "handler", "candidate"), _sink("eval", 3, "eval", "code")],
    )
    assert join["pairs"][0]["source_signature"] == "hash"
    assert join["pairs"][0]["sink_signature"] == "eval"


def test_trusted_types_policy_is_not_treated_as_a_sink():
    """createPolicy is a defence marker; pairing it would invert the ranking."""
    join = join_source_sink_sites([_src("url_param", 0)],
                                  [_sink("trusted_types_policy_candidate", 5,
                                         tier="candidate")])
    assert join["pairs"] == []
    assert join["rank"] == 0


def test_proximity_breaks_ties_but_distance_is_recorded_not_asserted():
    near, far = 100, 50_000
    join = join_source_sink_sites(
        [_src("url_param", 0, "a"), _src("url_param", far, "b")],
        [_sink("dom_write", near, "w")],
    )
    pair = next(p for p in join["pairs"] if p["source_signature"] == "a")
    assert pair["min_distance"] == near
    assert pair["near_combinations"] == 1
    assert join["near_pairs"] >= 1
    distant = next(p for p in join["pairs"] if p["source_signature"] == "b")
    assert distant["near_combinations"] == 0
    assert distant["min_distance"] == far - near


def test_nearest_offsets_point_at_the_closest_combination():
    join = join_source_sink_sites(
        [_src("url_param", 0, "a", name="q"), _src("url_param", 900, "a", name="r")],
        [_sink("dom_write", 1000, "w")],
    )
    pair = join["pairs"][0]
    assert pair["nearest_source_start"] == 900
    assert pair["nearest_sink_start"] == 1000
    assert pair["nearest_source_name"] == "r"


def test_basis_is_stated_and_never_claims_a_flow():
    join = join_source_sink_sites([_src("url_param", 0)], [_sink("dom_write", 1)])
    assert "NOT a data-flow edge" in join["basis"]


@pytest.mark.parametrize("source_trunc,sink_trunc", [(True, False), (False, True), (True, True)])
def test_a_truncated_input_scan_makes_the_join_non_exhaustive(source_trunc, sink_trunc):
    join = join_source_sink_sites([_src("url_param", 0)], [_sink("dom_write", 1)],
                                  source_truncated=source_trunc,
                                  sink_truncated=sink_trunc)
    assert join["exhaustive"] is False


def test_unknown_families_still_rank_instead_of_vanishing():
    """A new rule family must not silently drop out of the ranking."""
    join = join_source_sink_sites([_src("brand_new_source", 0)],
                                  [_sink("brand_new_sink", 1)])
    assert join["pairs"] and join["rank"] > 0


def test_near_chars_must_be_positive():
    with pytest.raises(ValueError):
        join_source_sink_sites([], [], near_chars=0)


def test_top_pair_lines_render_for_a_packet():
    join = join_source_sink_sites([_src("url_fragment", 0, "location.hash", name="q")],
                                  [_sink("dom_write", 40, "Element.innerHTML")])
    lines = top_pair_lines(join)
    assert len(lines) == 1
    assert "location.hash -> Element.innerHTML" in lines[0]
    assert "same-region" in lines[0] and "name=q" in lines[0]


def test_end_to_end_over_the_real_scanners():
    """The documented consumer contract: join the two real scan outputs."""
    text = ("var q = new URLSearchParams(location.search).get('next');"
            "document.getElementById('o').innerHTML = q;")
    sources = scan_source_sites(text)
    sinks = scan_sink_sites(text)
    join = join_source_sink_sites(sources["hits"], sinks["hits"],
                                  source_truncated=sources["truncated"],
                                  sink_truncated=sinks["truncated"])
    assert join["pairs"], "real scans should co-occur in this snippet"
    assert join["exhaustive"] is True
    assert any(p["sink_family"] == "dom_write" for p in join["pairs"])
