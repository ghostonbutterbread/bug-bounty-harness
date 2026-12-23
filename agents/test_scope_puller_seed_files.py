from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from agents import scope_puller
import program_config
import pytest
from agents.scope_validator import ScopeValidator
from agents.skill_text import raw, together


def test_scope_puller_imports_as_package() -> None:
    assert scope_puller.canonical_program_slug("https://bugcrowd.com/engagements/demo") == "demo"


def test_duplicate_chart_guidance_preserves_inferred_count_meanings() -> None:
    skill = Path(__file__).resolve().parents[1] / "skills/pullscope"
    # The chart rules live in the reference; SKILL.md has to send the agent there
    # when the operator hands over duplicate facts.
    together(raw(skill / "SKILL.md"), "operator supplies", "references/duplicate-intelligence.md",
             "none of it is scope authorization")
    together(raw(skill / "references/duplicate-intelligence.md"), "labels override layout",
             "larger count", "inferred", "not the duplicate count", "ambiguous")


def test_scope_directory_for_owner_handle_uses_final_handle(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    scope_puller.save_scope("owner/demo", {"domains": {"example.test"}, "urls": set()}, legacy=False)
    assert (tmp_path / "Shared/scopes/demo/duplicate-intelligence.md").is_file()
    assert not (tmp_path / "Shared/scopes/owner/demo/duplicate-intelligence.md").exists()


def test_manual_duplicate_intelligence_created_once_and_preserved(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    data = {"platform": "bugcrowd", "domains": {"*.example.test"}, "urls": set(), "out_of_scope": []}
    scope_puller.save_scope("demo", data, legacy=False)
    path = tmp_path / "Shared/scopes/demo/duplicate-intelligence.md"
    assert path.exists()
    assert "unknown" in path.read_text().lower()
    manual = "# Manual observations\n\n*.example.test: 42 known issues\n"
    path.write_text(manual)
    scope_puller.save_scope("demo", data, legacy=False)
    assert path.read_text() == manual


def test_invalid_scope_does_not_initialize_duplicate_intelligence(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    with pytest.raises(RuntimeError, match="Parsed 0"):
        scope_puller.save_scope("demo", {"domains": set(), "urls": set()}, legacy=False)
    assert not (tmp_path / "Shared/scopes/demo/duplicate-intelligence.md").exists()


def test_duplicate_intelligence_failure_does_not_discard_saved_scope(monkeypatch, tmp_path: Path, capsys) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    def fail(_base):
        raise PermissionError("fixture denied")
    monkeypatch.setattr(scope_puller, "initialize_duplicate_intelligence", fail)
    data = {"platform": "bugcrowd", "domains": {"*.example.test"}, "urls": set(), "out_of_scope": []}
    scope_puller.save_scope("demo", data, legacy=False)
    assert "*.example.test" in (tmp_path / "Shared/scopes/demo/in-scope.txt").read_text()
    assert "manual duplicate intelligence could not be initialized" in capsys.readouterr().out


def test_incomplete_duplicate_template_is_not_published_and_retry_succeeds(monkeypatch, tmp_path: Path) -> None:
    path_open = Path.open
    fdopen = os.fdopen

    class FailingWriter:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            self.handle.__enter__()
            return self

        def __exit__(self, *args):
            return self.handle.__exit__(*args)

        def write(self, value):
            self.handle.write(value[:12])
            raise OSError("fixture write failure")

    def failing_open(path, mode="r", *args, **kwargs):
        handle = path_open(path, mode, *args, **kwargs)
        return FailingWriter(handle) if path.name == "duplicate-intelligence.md" and mode == "x" else handle

    def failing_fdopen(fd, *args, **kwargs):
        return FailingWriter(fdopen(fd, *args, **kwargs))

    with monkeypatch.context() as failure:
        failure.setattr(Path, "open", failing_open)
        failure.setattr(os, "fdopen", failing_fdopen)
        with pytest.raises(OSError, match="fixture write failure"):
            scope_puller.initialize_duplicate_intelligence(tmp_path)
    path = tmp_path / "duplicate-intelligence.md"
    assert not path.exists()
    assert scope_puller.initialize_duplicate_intelligence(tmp_path)
    assert "unknown" in path.read_text().lower()


def test_concurrent_manual_entry_wins_initialization_race(monkeypatch, tmp_path: Path) -> None:
    link = os.link
    path = tmp_path / "duplicate-intelligence.md"
    def concurrent_create(source, target):
        path.write_text("Operator data\n")
        link(source, target)
    monkeypatch.setattr(os, "link", concurrent_create)
    assert not scope_puller.initialize_duplicate_intelligence(tmp_path)
    assert path.read_text() == "Operator data\n"
    assert set(tmp_path.iterdir()) == {path}


def test_bugcrowd_descriptive_web_apps_grant_is_written(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    raw = {"data": {"scope": [{"name": "in", "inScope": True, "targets": [
        {"name": "*.example.test Web Apps", "uri": ""},
    ]}]}}
    monkeypatch.setattr(scope_puller, "fetch_json", lambda _: raw)
    html = '<div data-api-endpoints="{&quot;engagementBriefApi&quot;:{&quot;getBriefVersionDocument&quot;:&quot;/brief&quot;}}"></div>'
    parsed = scope_puller.parse_bugcrowd_public_engagement("demo", html)
    scope_puller.save_scope("demo", parsed)
    assert (tmp_path / "Shared/scopes/demo/in-scope.txt").read_text().splitlines()[-1] == "*.example.test"


def test_bugcrowd_descriptive_exclusion_overrides_wildcard(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    data = {
        "platform": "bugcrowd", "domains": {"*.example.test"}, "urls": set(),
        "out_of_scope": [{"name": "private.example.test Web Apps", "uri": ""}],
    }
    scope_puller.save_scope("demo", data)
    assert (tmp_path / "Shared/scopes/demo/out-of-scope.txt").read_text() == "private.example.test\n"
    assert (tmp_path / "Shared/bounty_recon/demo/scope/out-of-scope.txt").read_text() == "private.example.test\n"
    validator = ScopeValidator("demo", scopes_base=tmp_path / "Shared/scopes")
    assert validator.is_in_scope("https://public.example.test/")
    assert not validator.is_in_scope("https://private.example.test/")


@pytest.mark.parametrize("name", [
    "Not private.example.test Web Apps",
    "private.example.test and admin.example.test Web Apps",
    "private.example.test Web Apps except admin.example.test",
    "Private applications",
])
def test_bugcrowd_ambiguous_exclusion_refuses_all_writes(monkeypatch, tmp_path: Path, name: str) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    path = tmp_path / "Shared/scopes/demo/in-scope.txt"
    path.parent.mkdir(parents=True)
    path.write_text("previous scope\n")
    data = {
        "platform": "bugcrowd", "domains": {"*.example.test"}, "urls": set(),
        "out_of_scope": [{"name": name, "uri": ""}],
    }
    with pytest.raises(RuntimeError, match="unresolved Bugcrowd exclusion"):
        scope_puller.save_scope("demo", data)
    assert path.read_text() == "previous scope\n"
    assert not (path.parent / "out-of-scope.txt").exists()


def test_bugcrowd_exclusion_with_uri_and_ambiguous_name_is_blocked(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    data = {"platform": "bugcrowd", "domains": {"*.example.test"}, "urls": set(),
            "out_of_scope": [{"name": "All other applications", "uri": "https://private.example.test/"}]}
    with pytest.raises(RuntimeError, match="unresolved Bugcrowd exclusion"):
        scope_puller.save_scope("demo", data)
    assert not (tmp_path / "Shared/scopes/demo/in-scope.txt").exists()


def test_bugcrowd_exclusion_keeps_both_uri_and_different_host_name(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    data = {"platform": "bugcrowd", "domains": {"*.example.test"}, "urls": set(),
            "out_of_scope": [{"name": "admin.example.test", "uri": "https://private.example.test/path"}]}
    scope_puller.save_scope("demo", data)
    validator = ScopeValidator("demo", scopes_base=tmp_path / "Shared/scopes")
    assert not validator.is_in_scope("https://private.example.test/path/below")
    assert validator.is_in_scope("https://private.example.test/other")  # only the path is excluded
    assert not validator.is_in_scope("https://admin.example.test/")
    assert validator.is_in_scope("https://public.example.test/")


@pytest.mark.parametrize("name", [
    "Not private.example.test Web Apps",
    "private.example.test and admin.example.test Web Apps",
    "private.example.test Web Apps except admin.example.test",
    "private.example.test Web Apps (not in scope)",
    "https://private.example.test and admin.example.test Web Apps",
    "https://private.example.test/path not in scope",
])
def test_bugcrowd_ambiguous_names_do_not_grant(name: str) -> None:
    domains, urls = set(), set()
    scope_puller.add_bugcrowd_target_to_scope(domains, urls, name=name, uri="")
    assert domains == set()
    assert urls == set()


@pytest.mark.parametrize("name,uri,extra_urls", [
    ("*.example.test", "https://example.test/private", set()),
    ("*.example.test", "https://different.example.test/", set()),
    ("*.example.test", "https://example.test/", {"https://*.example.test/"}),
    ("*.example.test Web Apps", "https://example.test/private", set()),
])
def test_bugcrowd_uri_does_not_gain_unrelated_or_path_wide_wildcard(name, uri, extra_urls) -> None:
    domains, urls = set(), set()
    scope_puller.add_bugcrowd_target_to_scope(domains, urls, name=name, uri=uri)
    assert domains == set()
    assert urls == {uri} | extra_urls


def test_bugcrowd_wildcard_uri_keeps_its_path() -> None:
    domains, urls = set(), set()
    uri = "https://*.example.test/private"
    scope_puller.add_bugcrowd_target_to_scope(domains, urls, name="", uri=uri)
    assert domains == set()
    assert urls == {uri}


def test_bugcrowd_explicit_uri_precedes_descriptive_name() -> None:
    domains, urls = set(), set()
    uri = "https://api.example.test/private path"
    scope_puller.add_bugcrowd_target_to_scope(domains, urls, name="*.example.test Web Apps", uri=uri)
    assert domains == set()
    assert urls == {uri}


def test_bugcrowd_scope_preserves_wildcard_name_when_uri_is_root_url(monkeypatch) -> None:
    raw = {
        "data": {
            "brief": {},
            "engagementConfiguration": {},
            "scope": [
                {
                    "id": "group-1",
                    "name": "In Scope Targets",
                    "inScope": True,
                    "targets": [
                        {
                            "id": "target-1",
                            "name": "*.flourish.studio",
                            "uri": "https://flourish.studio/",
                            "category": "website",
                        },
                        {
                            "id": "target-2",
                            "name": "*.xyzbmojn.net",
                            "uri": "https://xyzbmojn.net/",
                            "category": "website",
                        },
                    ],
                }
            ],
        }
    }
    monkeypatch.setattr(scope_puller, "fetch_json", lambda _url: raw)

    html = (
        '<div data-api-endpoints="'
        + json.dumps({"engagementBriefApi": {"getBriefVersionDocument": "/engagements/demo/brief"}}).replace('"', "&quot;")
        + '"></div>'
    )
    parsed = scope_puller.parse_bugcrowd_public_engagement("demo", html)

    assert not parsed["domains"]
    assert "https://*.flourish.studio/" in parsed["urls"]
    assert "https://*.xyzbmojn.net/" in parsed["urls"]
    assert "https://flourish.studio/" in parsed["urls"]
    assert "https://xyzbmojn.net/" in parsed["urls"]


def test_intigriti_public_page_parses_rendered_in_and_out_of_scope_cards() -> None:
    html = """
    <lib-asset-detail><div class="asset-container"><div class="asset-name"><span>*.in.example.com</span></div><div>Wildcard</div><div>Tier 2</div></div></lib-asset-detail>
    <lib-asset-detail><div class="asset-container"><div class="asset-name"><a>https://api.example.com/v1</a></div><div>URL</div><div>Tier 3</div></div></lib-asset-detail>
    <lib-asset-detail><div class="asset-container oos-asset"><div class="asset-name"><span>*.out.example.com</span></div><div>Wildcard</div><div>Out of scope</div></div></lib-asset-detail>
    <lib-asset-detail><div class="asset-container oos-asset"><div class="asset-name"><span>example CTF</span></div><div>Other</div><div>Out of scope</div></div></lib-asset-detail>
    """
    parsed = scope_puller.parse_intigriti_public_program("owner/demo", html)

    assert parsed["domains"] == {"*.in.example.com"}
    assert parsed["urls"] == {"https://api.example.com/v1"}
    assert [target["uri"] for target in parsed["out_of_scope"]] == ["*.out.example.com", "example CTF"]
    assert parsed["rules"]["platform"] == "intigriti"


def _intigriti_category_card(name: str, tier: str, bullets: str, *, oos: bool = False) -> str:
    container = "asset-container oos-asset" if oos else "asset-container"
    return (
        f'<lib-asset-detail><div class="{container}"><div class="asset-details">'
        f'<div class="asset-name"><span>{name}</span></div><div>Other</div><div>{tier}</div>'
        f'</div><div class="asset-description"><lib-markdown-viewer><div class="marked">'
        f"<ul>{bullets}</ul></div></lib-markdown-viewer></div></div></lib-asset-detail>"
    )


def test_intigriti_category_card_resolves_its_description_hosts() -> None:
    """A card named for a product carries its real hosts in the description."""
    html = _intigriti_category_card(
        "Elvenar",
        "Tier 2",
        "<li><p>xs-play.elvenar.com<br>The landing page for the game login.</p></li>"
        "<li><p>xs0.elvenar.com<br>The master server.</p></li>",
    )

    parsed = scope_puller.parse_intigriti_public_program("owner/demo", html)

    assert parsed["domains"] == {"xs-play.elvenar.com", "xs0.elvenar.com"}
    targets = {t["uri"]: t for group in parsed["assets"] for t in group["targets"]}
    assert targets["xs0.elvenar.com"]["parent"] == "Elvenar"
    assert targets["xs0.elvenar.com"]["description"] == "The master server."
    assert targets["xs0.elvenar.com"]["group"] == "tier-2"
    # The product label itself stays an inventory record but never a host.
    assert "Elvenar" in targets
    assert "Elvenar" not in parsed["domains"]


def test_intigriti_category_bullets_split_alternates_and_expand_ranges() -> None:
    html = _intigriti_category_card(
        "Tribal Wars",
        "Tier 2",
        "<li><p>tribalwars.cash / xs0.tribalwars.cash<br>The master server.</p></li>"
        "<li><p>xs(1-3).tribalwars.cash<br>The actual game worlds.</p></li>",
    )

    parsed = scope_puller.parse_intigriti_public_program("owner/demo", html)

    assert parsed["domains"] == {
        "tribalwars.cash", "xs0.tribalwars.cash",
        "xs1.tribalwars.cash", "xs2.tribalwars.cash", "xs3.tribalwars.cash",
    }


def test_intigriti_category_card_keeps_prose_and_links_out_of_scope_entries() -> None:
    """Trailing prose is not an asset, and a bullet's wording cannot reclassify the card."""
    html = _intigriti_category_card(
        "Backend/Non-Game",
        "Tier 1",
        '<li><p><a href="http://www.innogames.com">www.innogames.com</a><br>'
        "<em><strong>The application form is a 3rd party tool and out-of-scope.</strong></em></p></li>"
        "<li><p>*.igpayment.com</p></li>",
    ) + "<p><strong>Note for automated-scanning:</strong><br>keep scanners to 1 request/s.</p>"

    parsed = scope_puller.parse_intigriti_public_program("owner/demo", html)

    assert parsed["domains"] == {"www.innogames.com", "*.igpayment.com"}
    # "out-of-scope" inside a bullet must not move the Tier 1 card out of scope.
    assert parsed["out_of_scope"] == []
    assert any(t["group"] == "tier-1" for g in parsed["assets"] for t in g["targets"])


def test_intigriti_unrendered_category_page_names_the_rendering_requirement() -> None:
    html = (
        '<lib-asset-detail><div class="asset-container"><div class="asset-name">'
        "<span>Elvenar</span></div><div>Other</div><div>Tier 2</div></div></lib-asset-detail>"
    )

    with pytest.raises(RuntimeError, match="--html-file"):
        scope_puller.parse_intigriti_public_program("owner/demo", html)


def test_intigriti_program_url_slug_is_the_handle_not_the_tab() -> None:
    """A tab suffix such as /detail must not become the scope directory name."""
    slug = scope_puller.canonical_program_slug
    assert slug("https://app.intigriti.com/programs/innogames/innogames/detail") == "innogames"
    assert slug("https://app.intigriti.com/programs/owner/demo/updates") == "demo"
    assert slug("https://app.intigriti.com/researcher/programs/owner/demo") == "demo"
    assert slug("https://app.intigriti.com/programs/owner/handle") == "handle"
    # Unchanged for other platforms and bare handles.
    assert slug("https://bugcrowd.com/engagements/canva") == "canva"
    assert slug("owner/demo") == "demo"


def test_asset_descriptions_render_grouped_and_stay_out_of_the_scope_lists() -> None:
    scope_data = {
        "program": "demo",
        "assets": [{"name": "tier-2", "targets": [
            {"uri": "xs0.demo.test", "description": "The master server.", "parent": "Elvenar"},
            {"uri": "xs1.demo.test", "description": "The game world.", "parent": "Elvenar"},
            {"uri": "Elvenar", "description": ""},
        ]}],
    }

    rendered = scope_puller.render_asset_descriptions(scope_data)

    assert rendered.count("## tier-2 / Elvenar") == 1
    assert "- `xs0.demo.test` - The master server." in rendered
    assert "- `xs1.demo.test` - The game world." in rendered
    # A description-less inventory record contributes no row.
    assert "Elvenar`" not in rendered
    # No descriptions at all means no file body to write.
    assert scope_puller.render_asset_descriptions({"program": "demo", "assets": []}) == ""


def test_intigriti_host_range_refuses_unbounded_or_malformed_shorthand() -> None:
    assert scope_puller.expand_intigriti_host_range("xs(1-3).example.com") == [
        "xs1.example.com", "xs2.example.com", "xs3.example.com",
    ]
    assert scope_puller.expand_intigriti_host_range("xs(3-1).example.com") is None
    assert scope_puller.expand_intigriti_host_range("xs(1-500).example.com") is None
    assert scope_puller.expand_intigriti_host_range("plain.example.com") is None


def test_intigriti_shorthand_uses_public_program_url_and_saves_scope(monkeypatch) -> None:
    fetched: list[str] = []
    saved = {}
    scope_data = {"domains": {"*.example.com"}, "urls": set(), "out_of_scope": [], "assets": [], "rules": {}}
    monkeypatch.setattr(scope_puller, "fetch_page", lambda url: fetched.append(url) or "<rendered-page>")
    monkeypatch.setattr(scope_puller, "parse_intigriti_public_program", lambda program, page: scope_data)
    monkeypatch.setattr(scope_puller, "save_scope", lambda program, data, **_kw: saved.update(program=program, data=data))

    assert scope_puller.pull_scope("owner/demo", "intigriti") is scope_data
    assert fetched == ["https://app.intigriti.com/researcher/programs/owner/demo"]
    assert saved == {"program": "owner/demo", "data": scope_data}


def test_hackerone_parser_normalizes_host_like_scope_identifiers() -> None:
    parsed = scope_puller.parse_hackerone_scope(
        {"structured_scopes": {"edges": [
            {"node": {"asset_type": "OTHER", "asset_identifier": "v1. kidswebservices.com", "eligible_for_submission": True}},
            {"node": {"asset_type": "OTHER", "asset_identifier": "dev.epicgames.com/*", "eligible_for_submission": True}},
            {"node": {"asset_type": "OTHER", "asset_identifier": "EOS C# SDK", "eligible_for_submission": True}},
        ]}}
    )
    assert parsed["domains"] == {"v1.kidswebservices.com", "dev.epicgames.com"}
    assert parsed["urls"] == set()


def test_routable_scope_entry_normalizes_obvious_host_formatting_without_widening() -> None:
    assert scope_puller.routable_scope_entry("v1. kidswebservices.com") == "v1.kidswebservices.com"
    assert scope_puller.routable_scope_entry("dev.epicgames.com/*") == "dev.epicgames.com"
    assert scope_puller.routable_scope_entry("Any other Epic games owned asset") is None
    assert scope_puller.routable_scope_entry("https://api.example.com/v1. release") == "https://api.example.com/v1. release"


def test_save_scope_preserves_exact_in_scope_urls(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    scope_puller.save_scope(
        "example",
        {"domains": ["v1. kidswebservices.com", "dev.epicgames.com/*"], "urls": ["https://api.example.com/v1. release"], "out_of_scope": []},
    )
    content = (tmp_path / "Shared/scopes/example/in-scope.txt").read_text()
    assert "v1.kidswebservices.com" in content
    assert "dev.epicgames.com\n" in content
    assert "https://api.example.com/v1. release" in content


def test_save_scope_writes_out_of_scope_files_for_canonical_and_legacy_locations(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    scope_puller.save_scope(
        "demo",
        {
            "domains": {"*.example.com"},
            "urls": {"https://api.example.com/v1"},
            "out_of_scope": [
                {"uri": "private.example.com", "category": "url", "group": "out-of-scope"},
                {"uri": "*.excluded.example.com", "category": "wildcard", "group": "out-of-scope"},
                {"uri": "HTTPS://upper.example.com/private", "category": "url", "group": "out-of-scope"},
                {"uri": "10.0.0.1/8", "category": "cidr", "group": "out-of-scope"},
                {"uri": "2001:db8::1/64", "category": "cidr", "group": "out-of-scope"},
                {"uri": "192.0.2.1", "category": "ip", "group": "out-of-scope"},
                {"uri": "any example CTF", "category": "other", "group": "out-of-scope", "description": "human-only exclusion"},
            ],
            "assets": [],
            "rules": {},
        },
    )

    canonical = tmp_path / "Shared" / "scopes" / "demo" / "out-of-scope.txt"
    legacy = tmp_path / "Shared" / "bounty_recon" / "demo" / "scope" / "out-of-scope.txt"
    structured = tmp_path / "Shared" / "scopes" / "demo" / "out-of-scope.json"
    # A path-scoped exclusion stays a path deny (scheme/host lowercased), not a host deny.
    expected = "*.excluded.example.com\n10.0.0.0/8\n192.0.2.1\n2001:db8::/64\nhttps://upper.example.com/private\nprivate.example.com\n"
    assert canonical.read_text() == expected
    assert legacy.read_text() == expected
    assert json.loads(structured.read_text())[-1]["uri"] == "any example CTF"


def test_hackerone_structured_scope_keeps_only_eligible_network_assets() -> None:
    team = {
        "structured_scopes": {"edges": [
            {"node": {"asset_type": "WILDCARD", "asset_identifier": "*.example.com", "eligible_for_submission": True, "eligible_for_bounty": True, "instruction": "test carefully", "max_severity": "critical"}},
            {"node": {"asset_type": "URL", "asset_identifier": "https://api.example.com/v1", "eligible_for_submission": True, "eligible_for_bounty": False, "instruction": "", "max_severity": "high"}},
            {"node": {"asset_type": "OTHER", "asset_identifier": "https://docs.example.com/guide", "eligible_for_submission": True, "eligible_for_bounty": False, "instruction": "", "max_severity": "low"}},
            {"node": {"asset_type": "OTHER", "asset_identifier": "Tier A - Core Assets", "eligible_for_submission": True, "eligible_for_bounty": True, "instruction": "", "max_severity": "high"}},
            {"node": {"asset_type": "GOOGLE_PLAY_APP_ID", "asset_identifier": "com.example.android", "eligible_for_submission": True, "eligible_for_bounty": True, "instruction": "", "max_severity": "medium"}},
            {"node": {"asset_type": "SOURCE_CODE", "asset_identifier": "https://github.com/example/private-repo", "eligible_for_submission": True, "eligible_for_bounty": True, "instruction": "", "max_severity": "medium"}},
            {"node": {"asset_type": "SOURCE_CODE", "asset_identifier": "https://api.example.com/documentation", "eligible_for_submission": True, "eligible_for_bounty": True, "instruction": "", "max_severity": "medium"}},
            {"node": {"asset_type": "URL", "asset_identifier": "https://out.example.com", "eligible_for_submission": False, "eligible_for_bounty": False, "instruction": "excluded", "max_severity": "none"}},
        ]},
    }
    parsed = scope_puller.parse_hackerone_scope(team)
    assert parsed["domains"] == {"*.example.com"}
    assert parsed["urls"] == {"https://api.example.com/v1", "https://docs.example.com/guide", "https://api.example.com/documentation"}
    # assets.json preserves every eligible structured asset, even types that
    # cannot become a network target (such as a mobile package identifier).
    assert [item["name"] for item in parsed["assets"]] == ["critical", "high", "medium", "low"]
    assert [item["uri"] for item in parsed["out_of_scope"]] == ["https://out.example.com"]


def test_hackerone_pull_uses_structured_scope_without_page_scrape(monkeypatch) -> None:
    saved = {}
    monkeypatch.setattr(scope_puller, "fetch_hackerone_team", lambda handle: {
        "policy": "No denial of service.", "submission_state": "open", "offers_bounties": True,
        "structured_scopes": {"edges": [{"node": {"asset_type": "URL", "asset_identifier": "https://api.example.com", "eligible_for_submission": True, "eligible_for_bounty": True, "instruction": "", "max_severity": "high"}}]},
    })
    monkeypatch.setattr(scope_puller, "save_scope", lambda program, data, **_kw: saved.update(program=program, data=data))
    result = scope_puller.pull_scope("https://hackerone.com/demo/policy_scopes", "hackerone")
    assert saved["program"] == "demo"
    assert result["urls"] == {"https://api.example.com"}
    assert result["rules"]["source_brief_url"] == scope_puller.HACKERONE_GRAPHQL


def test_hackerone_fetch_paginates_every_structured_scope_page(monkeypatch) -> None:
    requests = []
    responses = iter([
        {
            "data": {"team": {
                "handle": "demo", "policy": "policy",
                "structured_scopes": {
                    "edges": [{"node": {"asset_identifier": "one.example.com"}}],
                    "pageInfo": {"hasNextPage": True, "endCursor": "cursor-1"},
                },
            }},
        },
        {
            "data": {"team": {
                "handle": "demo", "policy": "policy",
                "structured_scopes": {
                    "edges": [{"node": {"asset_identifier": "two.example.com"}}],
                    "pageInfo": {"hasNextPage": False, "endCursor": "cursor-2"},
                },
            }},
        },
    ])

    class Response:
        def __init__(self, body):
            self.body = body

        def read(self):
            return json.dumps(self.body).encode()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    def fake_urlopen(request, timeout):
        assert timeout == 30
        requests.append(json.loads(request.data.decode()))
        return Response(next(responses))

    monkeypatch.setattr(scope_puller.urllib.request, "urlopen", fake_urlopen)

    team = scope_puller.fetch_hackerone_team("demo")

    assert [request["variables"]["after"] for request in requests] == [None, "cursor-1"]
    query = requests[0]["query"]
    assert "query TeamScope($handle: String!, $after: String)" in query
    assert "after: $after" in query
    assert "pageInfo" in query and "hasNextPage" in query and "endCursor" in query
    assert [edge["node"]["asset_identifier"] for edge in team["structured_scopes"]["edges"]] == [
        "one.example.com", "two.example.com",
    ]


def test_hackerone_fetch_refuses_a_repeated_pagination_cursor(monkeypatch) -> None:
    responses = iter([
        {"data": {"team": {"structured_scopes": {
            "edges": [], "pageInfo": {"hasNextPage": True, "endCursor": "cursor-1"},
        }}}},
        {"data": {"team": {"structured_scopes": {
            "edges": [], "pageInfo": {"hasNextPage": True, "endCursor": "cursor-1"},
        }}}},
    ])

    class Response:
        def read(self):
            return json.dumps(next(responses)).encode()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(scope_puller.urllib.request, "urlopen", lambda *_args, **_kwargs: Response())

    with pytest.raises(RuntimeError, match="cannot continue scope pagination"):
        scope_puller.fetch_hackerone_team("demo")


def test_hackerone_fetch_refuses_scope_response_without_pagination_metadata(monkeypatch) -> None:
    class Response:
        def read(self):
            return json.dumps({
                "data": {"team": {"handle": "demo", "structured_scopes": {"edges": []}}},
            }).encode()

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

    monkeypatch.setattr(scope_puller.urllib.request, "urlopen", lambda *_args, **_kwargs: Response())

    with pytest.raises(RuntimeError, match="pagination metadata"):
        scope_puller.fetch_hackerone_team("demo")


def test_program_config_prefers_pulled_scope_over_scope_prose(monkeypatch, tmp_path: Path) -> None:
    scopes = tmp_path / "scopes"
    web_bounty = tmp_path / "web_bounty"
    (scopes / "demo").mkdir(parents=True)
    (scopes / "demo" / "in-scope.txt").write_text("# scope\n*.example.com\nHTTPS://api.example.com/v2\n")
    scope_md = web_bounty / "demo" / "web" / "scope"
    scope_md.mkdir(parents=True)
    (scope_md / "scope.md").write_text("Out of scope: returns.example.com and hackerone.com\n")
    monkeypatch.setattr(program_config, "SCOPES_DIR", scopes)
    monkeypatch.setattr(program_config, "BASE_DIR", web_bounty)
    cfg = program_config.ProgramConfig.load("demo")
    # A path-scoped URL must not be widened into a host-wide campaign allow-list.
    assert cfg.scope_domains == ["*.example.com"]


def test_save_scope_rejects_an_empty_network_scope() -> None:
    with pytest.raises(RuntimeError, match="refusing to overwrite scope files"):
        scope_puller.save_scope("demo", {"domains": set(), "urls": set()}, legacy=False)


def test_path_scoped_exclusion_stays_a_path_deny(monkeypatch, tmp_path: Path) -> None:
    """A vimeo-shaped exclusion (one path on a wildcard-granted host) must not deny the host."""
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    data = {
        "platform": "hackerone",
        "domains": {"*.example.test"},
        "urls": set(),
        "out_of_scope": [
            {"name": "http://www.example.test/blog", "uri": "http://www.example.test/blog"},
            {"name": "https://cdn.example.test/", "uri": "https://cdn.example.test/"},
            {"name": "legacy.example.test", "uri": "legacy.example.test"},
        ],
    }
    scope_puller.save_scope("demo", data, legacy=False)
    saved = (tmp_path / "Shared/scopes/demo/out-of-scope.txt").read_text().split()
    assert saved == ["cdn.example.test", "http://www.example.test/blog", "legacy.example.test"]
    validator = ScopeValidator("demo", scopes_base=tmp_path / "Shared/scopes", include_legacy=False)
    assert validator.is_in_scope("https://www.example.test/")
    assert not validator.is_in_scope("https://www.example.test/blog/post")
    assert not validator.is_in_scope("https://cdn.example.test/x")


def _h1_scope(*nodes: tuple[str, str, bool]) -> dict:
    data = scope_puller.parse_hackerone_scope({"structured_scopes": {"edges": [
        {"node": {"asset_type": kind, "asset_identifier": value, "eligible_for_submission": eligible}}
        for kind, value, eligible in nodes
    ]}})
    return data | {"program": "demo", "platform": "hackerone"}


@pytest.mark.parametrize("value,lines,denied,allowed", [
    ("*bc.example.test", ["*bc.example.test"], "https://abc.example.test/", "https://www.example.test/"),
    ("dev-*.example.test", ["dev-*.example.test"], "https://dev-eu.example.test/", "https://www.example.test/"),
    ("api.zone.*.example.test", ["api.zone.*.example.test"], "https://api.zone.a.example.test/", "https://api.example.test/"),
    ("http://dev*.example.test", ["dev*.example.test"], "https://dev1.example.test/", "https://www.example.test/"),
    ("a.example.test,b.example.test", ["a.example.test", "b.example.test"], "https://b.example.test/", "https://c.example.test/"),
    ("example.test/blog, *.example.test/news, c.example.test",
     ["c.example.test", "https://*.example.test/news", "https://example.test/blog"],
     "https://www.example.test/news/1", "https://www.example.test/"),
    ("s3://static.example.test", ["static.example.test"], "https://static.example.test/", "https://www.example.test/"),
    ("https://www.example.test/api/*/admin", ["https://www.example.test/api/"],
     "https://www.example.test/api/eu/admin", "https://www.example.test/shop"),
    ("::1, 192.0.2.0/24", ["192.0.2.0/24", "::1"], "http://192.0.2.9/", "https://www.example.test/"),
])
def test_every_enforceable_exclusion_form_is_saved(monkeypatch, tmp_path: Path, value, lines, denied, allowed) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    data = _h1_scope(("WILDCARD", "*.example.test", True), ("OTHER", value, False))
    scope_puller.save_scope("demo", data, legacy=False)
    assert (tmp_path / "Shared/scopes/demo/out-of-scope.txt").read_text().split() == lines
    assert data["unparsed_exclusions"] == []
    validator = ScopeValidator("demo", scopes_base=tmp_path / "Shared/scopes", include_legacy=False)
    assert not validator.is_in_scope(denied)
    assert validator.is_in_scope(allowed)


@pytest.mark.parametrize("value,saved", [
    ("Recent Acquisitions", ""),
    ("Mover (mover.example.test)", "mover.example.test\n"),
    ("192.0.2.0/*", ""),
    ("192.0.2.1-192.0.2.9", ""),
    ("https://www.example.test/*/admin", ""),
])
def test_unparsed_exclusion_is_named_and_the_pull_ends_non_zero(monkeypatch, tmp_path: Path, capsys, value, saved) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    nodes = [("WILDCARD", "*.example.test", True), ("OTHER", value, False), ("HARDWARE", "Charging case", False)]
    team = {"structured_scopes": {"edges": [
        {"node": {"asset_type": kind, "asset_identifier": text, "eligible_for_submission": eligible}}
        for kind, text, eligible in nodes]}}
    monkeypatch.setattr(scope_puller, "fetch_hackerone_team", lambda _handle: team)
    run = lambda: scope_puller.run_pull("demo", "hackerone", use_api=False, release_check=False)  # noqa: E731
    assert run() == scope_puller.UNPARSED_EXCLUSIONS_EXIT
    out = capsys.readouterr().out
    assert f"- {value}" in out
    assert "Charging case" not in out  # hardware is never a host line
    base = tmp_path / "Shared/scopes/demo"
    assert (base / "out-of-scope.txt").read_text() == saved
    assert (base / "in-scope.txt").read_text().endswith("*.example.test\n")
    # The operator settles it once in scope-review.json.
    (base / "scope-review.json").write_text(json.dumps({"exclusions": [
        {"platform_name": value, "entry": "mover-*.example.test"}]}))
    assert run() == 0
    assert (base / "out-of-scope.txt").read_text() == "mover-*.example.test\n"


@pytest.mark.parametrize("prose,lines", [
    ("Testing any other system than https://bounty.example.test, in particular *.example.test or *.other.test.",
     ["*.other.test"]),
    ("Everything except shop.example.test", []),
    ("Everything except api.example.test/v1", []),
    ("Legacy (old.example.test) and https://shop.example.test/admin", ["https://shop.example.test/admin", "old.example.test"]),
])
def test_prose_exclusion_never_blocks_a_host_granted_by_name(monkeypatch, tmp_path: Path, capsys, prose, lines) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    grants = ["https://bounty.example.test", "shop.example.test", "https://api.example.test/v1/*"]
    data = _h1_scope(*(("URL", grant, True) for grant in grants), ("OTHER", prose, False))
    scope_puller.save_scope("demo", data, legacy=False)
    assert (tmp_path / "Shared/scopes/demo/out-of-scope.txt").read_text().split() == lines
    assert [value.split(" (saved only")[0] for value in data["unparsed_exclusions"]] == [prose]
    assert f"- {prose}" in capsys.readouterr().out
    validator = ScopeValidator("demo", scopes_base=tmp_path / "Shared/scopes", include_legacy=False)
    for url in ("https://bounty.example.test/", "https://shop.example.test/", "https://api.example.test/v1/x"):
        assert validator.is_in_scope(url)


def test_complete_exclusion_still_wins_over_an_exact_grant(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    data = _h1_scope(("URL", "shop.example.test", True), ("URL", "a.example.test", True),
                     ("OTHER", "shop.example.test, b.example.test", False))
    scope_puller.save_scope("demo", data, legacy=False)
    assert (tmp_path / "Shared/scopes/demo/out-of-scope.txt").read_text().split() == ["b.example.test", "shop.example.test"]
    assert data["unparsed_exclusions"] == []


def test_grants_are_never_widened_and_unsaved_ones_are_named(monkeypatch, tmp_path: Path, capsys) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    scope_puller.save_scope("demo", _h1_scope(
        ("URL", "https://*.wild.example.test/api/*", True),
        ("WILDCARD", "api-*.example.test", True),
        ("URL", "a.example.test,b.example.test", True),
        ("OTHER", "Core Assets", True),
        ("WILDCARD", "*evil.example.test", True),
        ("GOOGLE_PLAY_APP_ID", "com.example.app", True),
    ), legacy=False)
    lines = (tmp_path / "Shared/scopes/demo/in-scope.txt").read_text().splitlines()[1:]
    assert lines == ["a.example.test", "api-*.example.test", "b.example.test", "https://*.wild.example.test/api/*"]
    validator = ScopeValidator("demo", scopes_base=tmp_path / "Shared/scopes", include_legacy=False)
    assert validator.is_in_scope("https://x.wild.example.test/api/v1")
    assert not validator.is_in_scope("https://x.wild.example.test/admin")
    assert validator.is_in_scope("https://api-v2.example.test/")
    out = capsys.readouterr().out
    assert "Domains: 3\n" in out and "URLs: 1\n" in out
    assert "Listed in scope but not saved, so the scope check refuses them: *evil.example.test; Core Assets\n" in out


def test_save_scope_refuses_when_no_grant_is_usable(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    with pytest.raises(RuntimeError, match="customer portal"):
        scope_puller.save_scope("demo", {"domains": {"customer portal"}, "urls": set()}, legacy=False)
    assert not (tmp_path / "Shared").exists()


def test_html_to_text_drops_style_script_and_svg_text() -> None:
    page = (
        "<html><head><style>.nsm-dialog{color:red}</style>"
        "<script>var x = 1;</script><noscript>enable js</noscript></head>"
        "<body><svg><text>logo</text></svg><template><p>hidden</p></template>"
        "<p>Policy</p><svg/><p>Rules apply</p></body></html>"
    )
    assert scope_puller.html_to_text(page).split() == ["Policy", "Rules", "apply"]


def test_oversized_program_policy_warns(monkeypatch, tmp_path: Path, capsys) -> None:
    monkeypatch.setattr(scope_puller.Path, "home", lambda: tmp_path)
    monkeypatch.setattr(scope_puller, "POLICY_SIZE_WARN_BYTES", 10)
    scope_puller.save_scope("demo", {"domains": {"example.test"}, "urls": set()}, legacy=False)
    assert "program-policy.md for 'demo'" in capsys.readouterr().out
