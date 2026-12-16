"""Tests for the control-card gem layer in agents/controls.py.

Shape axes, the computed gem gate, payoff-first ranking, sightings rolled up from
Attempts, `match`, cross-program technique memory, proven sinks with no control
in front, and the weak-points rollup. Every fixture is synthetic (example.com
hosts, temporary roots).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from agents import controls as cli
from agents.controls import ControlStore, decides_by, gem_gate
from agents.map_store import MapStore
from agents.storage_resolver import resolve_storage

REPO = Path(__file__).resolve().parents[1]
APPEND = REPO / "scripts" / "append_attempt.py"
URL = "https://app.example.com/comments/new"
WWW = "https://www.example.com/search"


@pytest.fixture
def root(tmp_path: Path) -> Path:
    shared = tmp_path / "shared"
    for program in ("alpha", "beta"):
        resolve_storage(program, lane="web", root_override=shared, create=True)
    return shared


def _store(root: Path, program: str = "alpha") -> MapStore:
    store = MapStore(program, root=str(root), create=True)
    store.init()
    return store


@pytest.fixture
def store(root: Path) -> MapStore:
    return _store(root)


@pytest.fixture
def controls(store: MapStore) -> ControlStore:
    return ControlStore(store)


def _obs(store: MapStore, url: str = URL, title: str = "seen", run_id: str | None = None) -> str:
    path = store.write(url=url, surface="xss", body="observed\n", title=title, run_id=run_id)
    return path.relative_to(store.maps_root).as_posix()


def _card(controls: ControlStore, obs: str, name: str, *, mechanisms: list[str] | None = None,
          anchors: list[str] | None = None, run_id: str | None = None, reason: str | None = None, **fields) -> None:
    base = {"layer": "sanitizer", "consumer": "comment view", "payoff": "script for viewers"}
    controls.record(name=name, observation_paths=[obs], anchors=anchors, fields={**base, **fields},
                    mechanisms=mechanisms, summary=None, reason=reason, agent="t", run_id=run_id)


# A card that passes every gate: a strip filter on a raw stored sink, reach proven.
GEM = {"origin": "custom", "gives": "xss@app.example.com", "severity": "high", "behind": "raw",
       "reach": "reach-proven", "reach_evidence": "A-1", "delivery": "cross-user-stored"}


def _row(controls: ControlStore, control_id: str, **board) -> dict:
    return next(row for row in controls.board(**board)["rows"] if row["id"] == control_id)


def _gadget(store: MapStore, *, title: str, needs: str, gives: str, url: str = URL, status: str = "active",
            body: str = "Capability: x.\n", tags: str = "gadget", run_id: str | None = None) -> str:
    path = store.write(url=url, surface="xss", title=title, body=body, tags=tags.split(","), needs=needs, gives=gives,
                       status=status, run_id=run_id)
    return path.relative_to(store.maps_root).as_posix()


# --- shape axes ---------------------------------------------------------------------------


def test_an_older_card_reads_every_axis_as_unknown(controls: ControlStore, store: MapStore):
    _card(controls, _obs(store), "Old filter", mechanisms=["reject"])
    record = json.loads((store.maps_root / "_behaviors" / "old-filter" / "control.json").read_text())
    assert not {"behind", "reach", "delivery", "feedback", "gates", "sink"} & set(record)
    row = _row(controls, "old-filter")
    assert (row["decides_by"], row["behind"], row["reach"], row["delivery"], row["feedback"], row["cost_gates"]) == (
        "unknown", "unknown", "unknown", "unknown", "unknown", [])
    assert row["state"] == "candidate" and row["payoff_proof"] == "unproven"
    card = (store.maps_root / "_behaviors" / "old-filter" / "index.md").read_text()
    assert "- decides by: unknown (no deciding mechanism recorded)" in card
    assert "- cost: feedback unknown; gates unknown" in card


@pytest.mark.parametrize("mechanisms, origin, layer, expected", [
    (["blocklist"], "custom", "sanitizer", "blocklist"),
    (["blocklist", "strip"], "custom", "sanitizer", "strip"),
    (["strip"], "custom", "sanitizer", "strip"),
    (["blocklist", "reject"], "custom", "input-validator", "reject-on-match"),
    (["reject"], "custom", "input-validator", "unknown"),
    (["canonicalize"], "custom", "route-matcher", "canonicalize"),
    (["allowlist", "blocklist"], "custom", "input-validator", "allowlist"),
    (["exact-match"], "custom", "input-validator", "exact-match"),
    (["encode"], "library", "sanitizer", "encoder"),
    (["encode"], "custom", "sanitizer", "encoder"),
    (["strip", "encode"], "custom", "input-validator", "strip"),  # a custom encoder beside a list is partial
    (["strip"], "custom", "output-encoder", "strip"),
    (["strip", "encode"], "library", "sanitizer", "encoder"),
    ([], "library", "output-encoder", "encoder"),
    (["strip"], "library", "sanitizer", "library-sanitizer"),
    (["allowlist", "strip"], "library", "sanitizer", "library-sanitizer"),
    (["blocklist"], "library", "sanitizer", "blocklist"),
    ([], "custom", "sanitizer", "unknown"),
])
def test_decides_by_is_read_from_mechanism_origin_and_layer(mechanisms, origin, layer, expected):
    assert decides_by({"mechanisms": mechanisms, "origin": origin, "layer": layer})[0] == expected


def test_decides_by_flag_adds_its_mechanisms_and_cannot_disagree(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Rejecter", origin="custom", decides_by="reject-on-match")
    assert controls.detail("rejecter")["mechanisms"] == ["blocklist", "reject"]
    _card(controls, obs, "Listed", origin="custom", mechanisms=["allowlist"])
    with pytest.raises(ValueError, match="would still read allowlist"):
        _card(controls, obs, "Listed", decides_by="blocklist", reason="saw a keyword filter")
    _card(controls, obs, "Listed", mechanisms=["blocklist"], decides_by="blocklist", reason="saw a keyword filter")
    assert decides_by(controls.detail("listed"))[0] == "blocklist"
    with pytest.raises(ValueError, match="reads from --origin library --layer sanitizer"):
        _card(controls, obs, "Custom one", origin="custom", decides_by="library-sanitizer")
    _card(controls, obs, "Library one", decides_by="library-sanitizer", library="ExampleSanitizer 2.1")
    record = controls.detail("library-one")
    assert (record["origin"], record["layer"], decides_by(record)[0]) == ("library", "sanitizer", "library-sanitizer")
    assert controls.detail("library-one")["computed"]["difficulty"] == "very-hard"  # the rubric still applies
    _card(controls, obs, "Exact origin", layer="input-validator", decides_by="exact-match")
    row = controls.detail("exact-origin")["computed"]
    assert (row["decides_by"], row["difficulty"], row["approach"]) == ("exact-match", "not-by-payload", "go-around")


def test_axis_values_validate_and_a_proof_state_needs_its_proof(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    gadget = _gadget(store, title="Email change without re-auth", needs="xss@app.example.com", gives="ato")
    plain = _obs(store, title="plain observation")
    for fields, message in (({"behind": "bogus"}, "invalid behind"), ({"delivery": "email"}, "invalid delivery"),
                            ({"reach": "sink-proven"}, "needs --reach-evidence"),
                            ({"gates": ["none", "paid-plan"]}, "do not combine"),
                            ({"sink": plain}, "is not a gadget"), ({"sink": "xss/none/index.md"}, "unknown MapStore")):
        with pytest.raises(ValueError, match=message):
            _card(controls, obs, "Axes", **fields)
    assert not (store.maps_root / "_behaviors" / "axes").exists()
    _card(controls, obs, "Axes", behind="transformed-after", reach="sink-proven", reach_evidence="A-7",
          delivery="link", feedback="slow", gates=["paid-plan"], sink=gadget)
    card = (store.maps_root / "_behaviors" / "axes" / "index.md").read_text()
    assert "- reach: sink-proven — evidence: A-7" in card and f"- sink gadget: {gadget}" in card
    assert "- cost: feedback slow; gates paid-plan" in card
    with pytest.raises(ValueError, match="needs --reason"):
        _card(controls, obs, "Axes", reach="reach-proven")
    _card(controls, obs, "Axes", reach="reach-proven", reason="canary A-9 landed raw in the email field",
          reach_evidence="A-9")
    revisions = [(row["field"], row["old"], row["new"]) for row in controls.detail("axes")["revisions"]]
    assert ("reach", "sink-proven", "reach-proven") in revisions


# --- gem gate -------------------------------------------------------------------------------


def _gate(families: list[dict] | None = None, **record) -> dict:
    """The gate on a GEM-shaped strip filter, with ``record`` overriding its fields."""
    base = {"layer": "sanitizer", "mechanisms": ["blocklist", "strip"], **GEM, "gives": ["xss@app.example.com"]}
    return gem_gate({**base, **record}, families=families or [], chain=[])


def _failed(gate: dict) -> dict[str, str]:
    return {item["short"]: item["why"] for item in gate["gates"] if item["result"] == "fail"}


def test_the_gate_names_what_failed_and_why():
    assert _gate()["state"] == "gem"
    candidate = _gate(behind="unknown", delivery="unknown")
    assert candidate["state"] == "candidate"
    assert [item["short"] for item in candidate["gates"] if item["result"] == "unknown"] == ["behind", "delivery"]
    encoded = _gate(behind="encoded")
    assert encoded["state"] == "knowledge" and encoded["payoff"] == "negated"
    assert "buys nothing unless something re-decodes" in _failed(encoded)["behind encoded"]
    assert _gate(behind="sanitized")["payoff"] == "negated"
    self_only = _gate(delivery="self-only")
    assert "no victim" in _failed(self_only)["self-only"] and self_only["payoff"] == "negated"
    hypothetical = _gate(reach="hypothetical")
    assert _failed(hypothetical) == {"reach hypothetical": "hypothetical: the sink is not proven"}
    assert hypothetical["payoff"] == "unproven"
    sink_only = _gate(reach="sink-proven")
    assert sink_only["state"] == "candidate" and sink_only["payoff"] == "full"
    assert [item["short"] for item in sink_only["gates"] if item["result"] == "unknown"] == ["path unproven"]
    allowlist = _gate(mechanisms=["allowlist"])
    assert "no parser mismatch recorded" in _failed(allowlist)["decides by allowlist"]
    assert allowlist["payoff"] == "full"  # a hard bypass still pays; it ranks lower in its tier
    mismatch = {"family": "host parsing", "state": "open", "mismatch": "validator: one URL parser; fetcher: another"}
    assert _gate(mechanisms=["allowlist"], families=[mismatch])["state"] == "gem"
    assert _gate(mechanisms=["allowlist"], families=[{**mismatch, "state": "walked-negative"}])["state"] == "knowledge"
    assert _failed(_gate(gives=["none"], gives_reason="every reader escapes"))["gives none"].startswith("buys nothing")


def test_server_side_payloads_need_no_victim_delivery():
    ssrf = _gate(gives=["internal-read"], delivery="unknown")
    assert ssrf["state"] == "gem"
    assert next(item["why"] for item in ssrf["gates"] if item["gate"] == "delivery").startswith("server-side")
    assert _gate(gives=["unknown"], vuln_class="ssrf", delivery="unknown")["state"] == "candidate"  # gives unknown
    by_class = gem_gate({"vuln_class": "sqli"}, families=[], chain=[])
    assert next(item["result"] for item in by_class["gates"] if item["gate"] == "delivery") == "pass"
    assert _gate(gives=["xss"], delivery="unknown")["state"] == "candidate"


def test_a_sink_gadget_on_the_chain_proves_the_path(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    gadget = _gadget(store, title="OAuth code follows the redirect", needs="redirect@app.example.com",
                     gives="token-theft")
    shape = {"origin": "custom", "mechanisms": ["blocklist"], "behind": "raw", "delivery": "link", "sink": gadget}
    _card(controls, obs, "Redirect filter", gives="redirect@app.example.com", **shape)
    row = _row(controls, "redirect-filter")
    assert (row["state"], row["reach"]) == ("gem", "reach-proven")
    assert "the sink is the stored gadget the chain follows" in row["reach_source"]
    assert (row["severity"], row["severity_source"]) == ("high", "payout")  # token theft, no estimate on the card
    _card(controls, obs, "Other redirect filter", gives="redirect@other.example.net", **shape)
    other = _row(controls, "other-redirect-filter")
    assert (other["state"], other["reach"]) == ("candidate", "sink-proven")
    assert any("prove the input reaches the sink" in need for need in other["needs"])


# --- ranking ------------------------------------------------------------------------------------


def test_payoff_ranks_first_and_an_unproven_sink_drops_one_tier(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    proven = {"behind": "raw", "reach": "reach-proven", "reach_evidence": "A-1", "delivery": "cross-user-stored"}
    # hard but critical: a maintained library, sink proven
    _card(controls, obs, "Hard critical", origin="library", layer="input-validator", library="ExampleParser 4",
          gives="xss@app.example.com", severity="critical", **{**proven, "reach": "sink-proven"})
    _card(controls, obs, "Easy low gem", origin="custom", mechanisms=["blocklist"], gives="xss@app.example.com",
          severity="low", **proven)
    _card(controls, obs, "Hypothetical critical", origin="custom", mechanisms=["blocklist"],
          gives="xss@app.example.com", severity="critical", **{**proven, "reach": "hypothetical"})
    _card(controls, obs, "Proven high gem", origin="custom", mechanisms=["blocklist"], gives="xss@app.example.com",
          severity="high", **proven)
    _card(controls, obs, "Proven high gated", origin="custom", mechanisms=["blocklist"], gives="xss@app.example.com",
          severity="high", gates=["paid-plan"], **proven)
    _card(controls, obs, "Encoded critical", origin="custom", mechanisms=["blocklist"], gives="xss@app.example.com",
          severity="critical", **{**proven, "behind": "encoded"})
    board = controls.board()
    assert [row["id"] for row in board["rows"]] == [
        "hard-critical", "proven-high-gem", "proven-high-gated", "hypothetical-critical", "easy-low-gem",
        "encoded-critical"]
    rows = {row["id"]: row for row in board["rows"]}
    assert rows["hard-critical"]["difficulty"] == "very-hard" and rows["easy-low-gem"]["difficulty"] == "easy-medium"
    assert rows["hypothetical-critical"]["tier"] == rows["proven-high-gem"]["tier"]  # demoted one tier, then by state
    assert rows["encoded-critical"]["bottom"]
    # payoff first: the best tier's candidate is picked over a gem one tier down
    assert board["suggested"]["id"] == "hard-critical"
    text = cli.board_markdown(board, program="alpha", filters={})
    assert "| **Gem** |" in text and "| Knowledge (reach hypothetical) |" in text
    assert "Gems 3, candidates 1, knowledge 2, sinks missing an input 0." in text
    assert "gates: paid-plan" in cli.needs_text(rows["proven-high-gated"])


def test_walked_negatives_and_the_prior_lower_the_chance(controls: ControlStore, store: MapStore, root: Path):
    obs = _obs(store)
    _card(controls, obs, "Fresh", origin="custom", mechanisms=["blocklist"], gives="xss@app.example.com",
          severity="high")
    _card(controls, obs, "Walked", layer="input-validator", origin="custom", mechanisms=["blocklist"],
          gives="xss@app.example.com", severity="high")
    controls.family("walked", name="case folding", state="walked-negative", result="rejected", agent="t",
                    run_id=None)
    rows = controls.board()["rows"]
    assert [(row["id"], row["chance"]) for row in rows] == [("fresh", 0.65), ("walked", 0.433)]
    sibling = ControlStore(_store(root, "beta"))  # the same kind of control on another program, walked out
    _card(sibling, _obs(sibling.store), "Sibling", origin="custom", mechanisms=["blocklist"], gives="xss")
    sibling.family("sibling", name="case folding", state="walked-negative", result="rejected", agent="t",
                   run_id=None)
    assert _row(controls, "fresh")["chance"] == 0.433


# --- sightings via Attempts --------------------------------------------------------------------


def _append(root: Path, tmp_path: Path, attempts: list[dict] | dict, run_id: str = "run-s1"):
    env = {**os.environ, "HOME": str(tmp_path / "home"), "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, str(APPEND), "--program", "alpha", "--lane", "web", "--run-id", run_id,
                           "--root", str(root), "--timestamp-now"], input=json.dumps(attempts), capture_output=True,
                          text=True, check=False, env=env, cwd=tmp_path)


def _attempt(location: str, verdict: str, control_id: str = "Comment filter") -> dict:
    return {"tool": "canary", "target": f"{URL}?draft=1", "outcome": "blocked", "stop_reason": f"canary {verdict}",
            "input_location": location, "control_id": control_id, "verdict": verdict}


def test_sightings_roll_up_onto_one_card(controls: ControlStore, store: MapStore, root: Path, tmp_path: Path,
                                         capsys: pytest.CaptureFixture[str]):
    _card(controls, _obs(store), "Comment filter", origin="custom", mechanisms=["strip"], gives="xss@app.example.com")
    attempts = store.layout.lane_root / "attempts" / "_runs" / "run-s1" / "attempts.jsonl"
    refused = _append(root, tmp_path, [_attempt("body:text", "stripped"), _attempt("body:title", "bogus")])
    assert refused.returncode == 2 and "needs its verdict" in refused.stderr and not attempts.exists()
    typo = _append(root, tmp_path, _attempt("body:text", "stripped", control_id="comment-fliter"))
    assert typo.returncode == 2 and "names no control card in this lane" in typo.stderr and not attempts.exists()
    done = _append(root, tmp_path, [_attempt("body:text", "stripped"), _attempt("body:text", "stripped"),
                                    _attempt("body:title", "Rejected")])
    assert done.returncode == 0, done.stderr
    assert json.loads(done.stdout)["next"][0].endswith("logged on control card comment-filter")
    stored = [json.loads(line) for line in attempts.read_text().splitlines()]
    assert {row["control_id"] for row in stored} == {"comment-filter"}  # the name, normalized to the card ID
    assert [row["verdict"] for row in stored] == ["stripped", "stripped", "rejected"]
    row = _row(controls, "comment-filter")
    assert row["sightings"] == {"count": 3, "locations": 2, "verdicts": {"stripped": 2, "rejected": 1},
                                "runs": ["run-s1"]}
    assert "Evidence: seen 3 times at 2 inputs (stripped 2, rejected 1)" in cli.how_hard(row)
    assert [row["id"] for row in controls.board(run_ids=["run-s1"])["rows"]] == ["comment-filter"]  # a sighting run
    assert cli.main(["show", "--program", "alpha", "--root", str(root), "--id", "comment-filter"]) == 0
    assert ("Sightings (Attempts naming control_id comment-filter): seen 3 times at 2 inputs (stripped 2,"
            " rejected 1); runs: run-s1") in capsys.readouterr().out


def test_an_exact_stream_outside_a_lane_skips_the_card_check(tmp_path: Path):
    stream = tmp_path / "loose.jsonl"
    env = {**os.environ, "HOME": str(tmp_path / "home"), "PYTHONDONTWRITEBYTECODE": "1"}
    result = subprocess.run([sys.executable, str(APPEND), "--path", str(stream), "--timestamp-now"],
                            input=json.dumps(_attempt("q", "raw", control_id="Some Card")), capture_output=True,
                            text=True, check=False, env=env, cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert json.loads(stream.read_text())["control_id"] == "some-card"


# --- match ----------------------------------------------------------------------------------------


def test_match_finds_the_existing_card_before_a_new_one(controls: ControlStore, store: MapStore, root: Path,
                                                        capsys: pytest.CaptureFixture[str]):
    _card(controls, _obs(store), "Comment filter", origin="custom", mechanisms=["strip"], anchors=["comment-body"],
          description="hand-written filter for comment bodies", stops="script tags, event handlers")
    _card(controls, _obs(store, url=WWW, title="search"), "Search edge rule", layer="edge-waf", origin="vendor",
          library="Example CDN 2", description="Example CDN rule on the search query")
    _card(controls, _obs(store, title="old"), "Retired filter", origin="custom", status="retired",
          description="old comment preview filter")
    assert [item["id"] for item in controls.match(host="app.example.com")][:1] == ["comment-filter"]
    assert controls.match(anchors=["comment-body"])[0]["reasons"] == ["anchor comment-body"]
    by_words = controls.match(text="comment script")
    assert [item["id"] for item in by_words] == ["comment-filter", "retired-filter"]  # closed cards still listed
    assert by_words[0]["reasons"] == ["words: comment, script"]
    assert [item["id"] for item in controls.match(library="example cdn 3.1")] == ["search-edge-rule"]
    assert [item["id"] for item in controls.match(layer="edge-waf")] == ["search-edge-rule"]
    assert controls.match(layer="edge-waf", host="other.example.org") == []
    url_hit = controls.match(url=URL, layer="sanitizer")[0]
    assert url_hit["id"] == "comment-filter" and url_hit["reasons"][:2] == ["same URL", "same host"]
    with pytest.raises(ValueError, match="at least one of"):
        controls.match()
    base = ["--program", "alpha", "--root", str(root)]
    assert cli.main(["match", *base, "--host", "www.example.com"]) == 0
    out = capsys.readouterr().out
    assert out.startswith("Existing control cards that may be this one") and "`search-edge-rule` score 2" in out
    assert cli.main(["match", *base, "--text", "nothing matches this"]) == 0
    assert capsys.readouterr().out.startswith("No existing control card matches.")


# --- cross-program technique memory ----------------------------------------------------------------


def _route_card(root: Path, program: str, name: str, library: str, families: list[tuple[str, str]]) -> ControlStore:
    store = _store(root, program)
    controls = ControlStore(store)
    _card(controls, _obs(store, url=f"https://{program}.example.com/admin"), name, layer="route-matcher",
          origin="vendor", library=library, mechanisms=["blocklist"], gives="privilege")
    for family, state in families:
        controls.family(name, name=family, state=state, result="came back", agent="t", run_id=None)
    return controls


def test_technique_memory_counts_walked_families_across_programs(root: Path):
    _route_card(root, "alpha", "Admin path rule", "Example Proxy 1.2",
                [("Dot segments", "walked-positive"), ("case", "walked-negative")])
    _route_card(root, "alpha", "Api path rule", "Example Proxy", [("dot  segments", "walked-negative")])
    _route_card(root, "alpha", "Untouched rule", "Example Proxy", [])
    _route_card(root, "beta", "Admin route rule", "example proxy v2", [("dot segments", "walked-positive")])
    beta = _route_card(root, "beta", "Fresh route rule", "Example Proxy", [])
    prior = _row(beta, "fresh-route-rule")["prior"]
    assert (prior["label"], prior["similar"], prior["fell"], prior["programs"]) == (
        "route-matcher, blocklist, vendor example", 3, 2, 2)
    assert prior["families"] == [{"family": "dot segments", "worked": 2, "walked": 3},
                                 {"family": "case", "worked": 0, "walked": 1}]
    assert cli._prior_text(prior) == ("2/3 similar fell (route-matcher, blocklist, vendor example; 2 programs);"
                                      " best: dot segments 2/3")
    own = _row(ControlStore(_store(root, "alpha")), "admin-path-rule")["prior"]
    assert (own["similar"], own["fell"]) == (2, 1)  # a card is never its own prior
    other_vendor = _route_card(root, "beta", "Other vendor rule", "Other Proxy", [])
    backed_off = _row(other_vendor, "other-vendor-rule")["prior"]
    assert backed_off["label"] == "route-matcher, blocklist, vendor, any name" and backed_off["similar"] == 3
    assert "Prior: 2/3 similar fell" in cli.how_hard(_row(beta, "fresh-route-rule"))


# --- proven sinks with no control in front -------------------------------------------------------


def test_proven_sinks_with_a_missing_input_are_board_rows(controls: ControlStore, store: MapStore):
    unfed = _gadget(store, title="Email change without re-auth", needs="xss@app.example.com", gives="ato",
                    body="Capability: x.\n- untried: deliver script through a stored comment\n", run_id="run-g")
    _gadget(store, title="Export by link", needs="one-click", gives="cross-account-read")  # nothing missing
    _gadget(store, title="Unconfirmed gadget", needs="xss@app.example.com", gives="ato", status="candidate")
    board = controls.board()
    assert [row["id"] for row in board["rows"]] == [unfed] and board["sinks"] == 1
    sink = board["rows"][0]
    assert cli.you_get(sink) == "ATO (High, est. from payout; sink proven, input missing)"
    assert cli.state_text(sink) == "Sink, missing input"
    assert sink["missing"] == ["xss@app.example.com"]
    assert cli.needs_text(sink) == ("an input that gives xss@app.example.com; nothing on the board gives it;"
                                    " Next: deliver script through a stored comment")
    text = cli.board_markdown(board, program="alpha", filters={})
    assert text.startswith("## What can we bypass? alpha") and f"Gadget: Email change without re-auth `{unfed}`" in text
    assert [row["id"] for row in controls.board(run_ids=["run-g"])["rows"]] == [unfed]
    assert controls.board(host="www.example.com")["rows"] == []
    assert controls.board(vuln_class="ssrf")["rows"] == []
    _card(controls, _obs(store), "Comment filter", origin="custom", mechanisms=["strip"], gives="xss@app.example.com")
    rows = controls.board()["rows"]
    assert [row["id"] for row in rows] == ["comment-filter"]  # now fed: the control's chain carries the ATO
    assert cli.you_get(rows[0]).startswith("ATO (High, est. from payout; reach unknown)")


# --- weak points ------------------------------------------------------------------------------------


def test_weak_points_group_cards_by_layer_host_and_stack(controls: ControlStore, store: MapStore, root: Path,
                                                         capsys: pytest.CaptureFixture[str]):
    obs, www = _obs(store), _obs(store, url=WWW, title="www")
    _card(controls, obs, "Gem filter", origin="custom", mechanisms=["strip"], **{k: v for k, v in GEM.items()
                                                                                 if k != "origin"})
    _card(controls, obs, "Open filter", origin="custom", mechanisms=["strip"], gives="xss@app.example.com")
    _card(controls, www, "Edge rule", layer="edge-waf", origin="vendor", library="Example CDN",
          gives="xss@www.example.com", behind="encoded")
    _card(controls, www, "Old edge rule", layer="edge-waf", origin="vendor", library="Example CDN", status="bypassed")
    _card(controls, www, "Policy", layer="csp", origin="custom", gives="xss", reach="hypothetical")
    _card(controls, www, "Frame rule", layer="browser", origin="custom", gives="xss", reach="hypothetical")
    controls.family("frame-rule", name="case folding", state="walked-negative", result="rejected", agent="t",
                    run_id=None)
    result = controls.weak_points()
    layers = {group["name"]: group for group in result["groups"]["layer"]}
    assert (layers["sanitizer"]["gem"], layers["sanitizer"]["candidate"], layers["sanitizer"]["read"]) == (1, 1, "soft")
    assert (layers["edge-waf"]["knowledge"], layers["edge-waf"]["bypassed"], layers["edge-waf"]["read"]) == (
        1, 1, "soft")
    assert (layers["csp"]["knowledge"], layers["csp"]["read"]) == (1, "untested")  # nothing walked: not hardened
    assert (layers["browser"]["walked_out"], layers["browser"]["read"]) == (1, "hardened")
    hosts = {group["name"]: group for group in result["groups"]["host"]}
    assert hosts["app.example.com"]["gem"] == 1 and hosts["www.example.com"]["knowledge"] == 3
    assert [group["name"] for group in result["groups"]["stack"]] == ["custom", "vendor example"]
    assert cli.main(["weak-points", "--program", "alpha", "--root", str(root)]) == 0
    out = capsys.readouterr().out
    assert "### By layer" in out and "| sanitizer | soft | 1 | 1 | 0 | 0 | 0 | 0 |" in out
    assert out.rstrip().endswith("Proven sinks with no control in front: 0 (listed on `controls.py board`).")


# --- CLI round trip ---------------------------------------------------------------------------------


def test_cli_records_axes_and_shows_the_gate(store: MapStore, root: Path, capsys: pytest.CaptureFixture[str]):
    base = ["--program", "alpha", "--root", str(root)]
    assert cli.main(["record", *base, "--name", "Host allowlist", "--observation", _obs(store), "--layer",
                     "input-validator", "--origin", "custom", "--consumer", "server-side fetcher", "--payoff",
                     "internal reads", "--decides-by", "allowlist", "--behind", "raw", "--reach", "reach-proven",
                     "--reach-evidence", "A-3", "--feedback", "instant", "--gate", "none", "--gives",
                     "internal-read", "--severity", "high", "--run-id", "run-c"]) == 0
    capsys.readouterr()
    assert cli.main(["show", *base, "--id", "host-allowlist"]) == 0
    out = capsys.readouterr().out
    assert "Gem gate (computed; bypass-board.md, The gem gate): Knowledge (decides by allowlist)" in out
    assert "- delivery: pass — server-side: the attacker sends it, no victim delivery" in out
    assert cli.main(["family", *base, "--id", "host-allowlist", "--name", "host parsing", "--state", "open",
                     "--next", "send a host with an embedded credential section", "--mismatch",
                     "validator: one URL parser; fetcher: another"]) == 0
    capsys.readouterr()
    assert cli.main(["board", *base, "--json"]) == 0
    row = json.loads(capsys.readouterr().out)["rows"][0]
    assert (row["state"], row["cost_gates"], row["feedback"]) == ("gem", ["none"], "instant")
    assert row["next"] == "host parsing: send a host with an embedded credential section"
    card = (store.maps_root / "_behaviors" / "host-allowlist" / "index.md").read_text()
    assert "(parser mismatch: validator: one URL parser; fetcher: another)" in card


# --- review regressions -------------------------------------------------------------------------


def test_leaving_reach_blank_never_outranks_admitting_it_is_hypothetical(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    shape = {"origin": "custom", "mechanisms": ["strip"], "gives": "xss@app.example.com", "severity": "high",
             "behind": "raw", "delivery": "link"}
    _card(controls, obs, "A hypothetical", reach="hypothetical", **shape)
    _card(controls, obs, "B blank", **shape)
    rows = {row["id"]: row for row in controls.board()["rows"]}
    assert (rows["a-hypothetical"]["state"], rows["b-blank"]["state"]) == ("knowledge", "candidate")
    assert rows["a-hypothetical"]["rank_state"] == rows["b-blank"]["rank_state"] == "candidate"
    assert rows["a-hypothetical"]["tier"] == rows["b-blank"]["tier"]
    assert [row["id"] for row in controls.board()["rows"]] == ["a-hypothetical", "b-blank"]  # a tie, by name


def test_a_control_that_buys_nothing_does_not_feed_a_proven_sink(controls: ControlStore, store: MapStore):
    gadget = _gadget(store, title="Email change without re-auth", needs="xss@app.example.com", gives="ato")
    _card(controls, _obs(store), "Encoded filter", origin="custom", mechanisms=["strip"], gives="xss@app.example.com",
          behind="encoded")
    rows = controls.board()["rows"]
    assert [row["id"] for row in rows] == [gadget, "encoded-filter"]  # the sink stays; the dead end sits last


def test_restating_decides_by_changes_nothing(controls: ControlStore, store: MapStore):
    _card(controls, _obs(store), "Stripper", origin="custom", mechanisms=["strip"])
    _card(controls, _obs(store), "Stripper", decides_by="strip")  # no --reason needed: nothing changes
    detail = controls.detail("stripper")
    assert detail["mechanisms"] == ["strip"] and detail["revisions"] == []


def test_damaged_cards_and_attempts_elsewhere_do_not_break_the_board(controls: ControlStore, store: MapStore,
                                                                       root: Path):
    _card(controls, _obs(store), "Fine filter", origin="custom", mechanisms=["strip"], gives="xss")
    other = _store(root, "beta").maps_root / "_behaviors"
    (other / "broken").mkdir(parents=True)
    (other / "broken" / "control.json").write_text('["not a card"]')
    (other / "torn").mkdir()
    (other / "torn" / "control.json").write_text(json.dumps({"id": "torn", "layer": "sanitizer"}))
    (other / "torn" / "control_rows.jsonl").write_text(json.dumps({"id": "r1", "type": "family"}) + "\n")
    runs = store.layout.lane_root / "attempts" / "_runs"
    (runs / "bad").mkdir(parents=True)
    (runs / "bad" / "attempts.jsonl").write_bytes(b'\xff\xfe{"control_id": "fine-filter"\n')
    (runs / "odd" / "attempts.jsonl").mkdir(parents=True)  # a directory where a stream should be
    row = _row(controls, "fine-filter")
    assert row["sightings"]["count"] == 0 and row["prior"]["similar"] == 0


def test_needs_names_the_chains_missing_link_and_its_untried_step(controls: ControlStore, store: MapStore):
    _gadget(store, title="Export by object ID", needs="victim-session@app.example.com + known-id",
            gives="cross-account-read")
    _card(controls, _obs(store), "Partial", origin="custom", mechanisms=["strip"], gives="xss@app.example.com")
    assert "the chain also needs known-id" in _row(controls, "partial")["needs"]
    _gadget(store, title="Email change without re-auth", needs="xss@app.example.com", gives="ato",
            body="Capability: x.\n- untried: confirm the email change lands without a prompt\n")
    row = _row(controls, "partial")
    assert row["then"] == "confirm the email change lands without a prompt"
    assert cli.needs_text(row).endswith("then the chain's untried link: confirm the email change lands without a"
                                        " prompt")


def test_host_control_needs_a_victim_and_a_sink_only_board_says_so(controls: ControlStore, store: MapStore):
    assert _gate(gives=["host-control@cdn.example.com"], delivery="unknown")["state"] == "candidate"
    _gadget(store, title="Email change without re-auth", needs="xss@app.example.com", gives="ato")
    text = cli.board_markdown(controls.board(), program="alpha", filters={})
    assert "Suggested pick: none; no control is listed, and each sink above needs an input first." in text


def test_a_sighting_needs_its_verdict_but_a_lone_verdict_is_left_alone(controls: ControlStore, store: MapStore,
                                                                         root: Path, tmp_path: Path):
    _card(controls, _obs(store), "Comment filter", origin="custom", mechanisms=["strip"])
    no_verdict = {key: value for key, value in _attempt("body:text", "stripped").items() if key != "verdict"}
    result = _append(root, tmp_path, no_verdict)
    assert result.returncode == 2 and "needs its verdict" in result.stderr
    other_workflow = {key: value for key, value in _attempt("q", "stripped").items() if key != "control_id"}
    other_workflow["verdict"] = "tested_no_signal"  # another workflow's verdict, not a sighting
    assert _append(root, tmp_path, other_workflow).returncode == 0
    stored = (store.layout.lane_root / "attempts" / "_runs" / "run-s1" / "attempts.jsonl").read_text()
    assert json.loads(stored)["verdict"] == "tested_no_signal"
    assert _row(controls, "comment-filter")["sightings"]["count"] == 0


def test_weak_points_ignore_closed_walks_and_count_a_worked_family(controls: ControlStore, store: MapStore):
    obs = _obs(store)
    _card(controls, obs, "Retired rule", layer="csp", origin="custom", gives="xss", status="retired")
    controls.family("retired-rule", name="case folding", state="walked-negative", result="rejected", agent="t",
                    run_id=None)
    _card(controls, obs, "Retired worked", layer="csp", origin="custom", gives="xss", status="retired")
    controls.family("retired-worked", name="case folding", state="walked-positive", result="fired", agent="t",
                    run_id=None)
    _card(controls, obs, "Lagging rule", layer="browser", origin="custom", gives="xss", reach="hypothetical")
    controls.family("lagging-rule", name="case folding", state="walked-positive", result="fired", agent="t",
                    run_id=None)
    layers = {group["name"]: group for group in controls.weak_points()["groups"]["layer"]}
    assert (layers["csp"]["walked_out"], layers["csp"]["read"]) == (0, "closed")
    assert layers["browser"]["read"] == "soft"  # a family worked even though the status still says open


def test_closed_rows_list_no_needs(controls: ControlStore, store: MapStore):
    _gadget(store, title="Export by object ID", needs="victim-session@app.example.com + known-id",
            gives="cross-account-read")
    _card(controls, _obs(store), "Done", origin="custom", mechanisms=["strip"], gives="xss@app.example.com",
          status="bypassed")
    row = _row(controls, "done", include_closed=True)
    assert row["needs"] == [] and cli.needs_text(row) == ""
