"""XSS hunts start from what script is worth: trust map, tiers, dry run, grind."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def text(relative: str) -> str:
    return " ".join((ROOT / relative).read_text(encoding="utf-8").split())


def test_router_starts_from_value_and_routes_each_new_reference() -> None:
    router = text("skills/xss/SKILL.md")
    assert "load `trust-map`" in router
    for ref in ("references/xss-value.md", "references/grind.md",
                "references/technique-packs/custom-enforcer.md"):
        assert ref in router
        assert (ROOT / "skills/xss" / ref).is_file()
    assert "Tiers size depth; they never gate a probe." in router
    assert "send a basic context-fit executable payload early" in router
    assert "When a simple proof payload doesn't fire" in router
    assert "a missing delivery path sizes depth but never gates exploring a promising sink" in router
    assert "is a gadget, not a campaign" in router
    assert "extra functionality from a trusted third-party origin" in router
    assert "use it as a gadget source under `live-testing-policy`" in router
    assert "don't hunt the provider" in router
    assert "bring the gadget back to the in-scope domain" in router
    assert "enforcer_harness.py" in router


def test_value_reference_sizes_depth_without_closing_paths() -> None:
    value = text("skills/xss/references/xss-value.md")
    assert "Value sizes depth. It never closes a path or blocks a discriminating probe." in value
    assert "impact-fit-policy" in value
    assert "A weak CSP never ranks a domain by itself." in value
    assert "they do not override the router's rule to keep pressure on a warm vector" in value


def test_dry_run_checks_delivery_by_widening_reach_before_impact() -> None:
    value = text("skills/xss/references/xss-value.md")
    delivery = value.index("Delivery: can someone other than the attacker reach this content?")
    impact = value.index("Impact: would script here reach the payoff?")
    assert delivery < impact
    for lever in ("visibility toggle", "share link", "invite", "membership", "chat share",
                  "report this", "link previews"):
        assert lever in value, lever
    assert "references/idea-catalog.md" in value
    assert "assumption-testing" in value
    assert "A recorded blocker is a hypothesis, not a closure." in value
    assert "not a full takeover grind, but don't close an untested execution path" in value
    assert "blocked or lower-ranked chain, not a negative XSS result" in value


def test_grind_maps_to_existing_owners_and_has_a_falsifiable_exit() -> None:
    grind = text("skills/xss/references/grind.md")
    for owner in ("references/source-acquisition.md", "live-map", "references/lifecycle.md",
                  "hypothesis-live-testing", "injection-testing-policy",
                  "references/continuation-dimensions.md", "assumption-testing",
                  "references/technique-packs/custom-enforcer.md", "/coverage"):
        assert owner in grind, owner
    assert "A missing owned account or fixture is a blocker, not exhaustion." in grind


def test_custom_enforcer_designates_the_approved_runner() -> None:
    pack = text("skills/xss/references/technique-packs/custom-enforcer.md")
    assert "This is a designated boundary." in pack
    assert "networking off" in pack
    assert "never evaluates it in Python or from your working tree" in pack
    assert "Confirm once, live," in pack


def test_trust_map_lets_scope_decide_and_measures_live() -> None:
    skill = text("skills/trust-map/SKILL.md")
    assert "**The scope list decides scope.**" in skill
    assert "in scope when the program lists it" in skill
    assert "is a hypothesis until it is re-measured in this run" in skill
    assert "Load `live-testing-policy`".lower() in skill.lower()
    assert "An allowlisted or otherwise trusted third-party origin is a gadget source under `live-testing-policy`" in skill
    assert "bring the chain back to the in-scope domain" in skill
    assert "it never writes MapStore" in skill


def test_escalation_catalog_is_reachable_and_uses_gadget_words() -> None:
    escalation = text("skills/xss-escalation/SKILL.md")
    assert "references/idea-catalog.md" in escalation
    catalog = text("skills/xss-escalation/references/idea-catalog.md")
    assert "## Widen reach (delivery)" in (ROOT / "skills/xss-escalation/references/idea-catalog.md").read_text()
    import sys
    sys.path.insert(0, str(ROOT))
    from agents.gadget_chain import CAPABILITIES
    import re
    for word in set(re.findall(r"`gives ([a-z0-9-]+)`", catalog)):
        assert word in CAPABILITIES, word


def test_class_table_offers_trust_map_for_xss() -> None:
    classes = json.loads((ROOT / "agents/class-skills.json").read_text())["classes"]
    assert "trust-map" in classes["xss"]["situational"]
