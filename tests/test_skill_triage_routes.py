"""Focused regression checks for the canonical BBH skill triage."""
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.scope_seed_files import recon_scope_file_lines
from agents.recon_ry import copy_recon_outputs

SKILLS = ROOT / "skills"


def text(path: str) -> str:
    return (ROOT / path).read_text(encoding="utf-8")


def test_new_skills_have_discoverable_routes_and_no_local_runtime_path() -> None:
    registry = text("SKILL_REGISTRY.md")
    jwt = text("skills/jwt-auth/SKILL.md")
    requests = text("skills/request-exploration/SKILL.md")
    for name in ("cookie-session-analysis", "form-submission-testing"):
        skill = (SKILLS / name / "SKILL.md").read_text(encoding="utf-8")
        assert skill.startswith(f"---\nname: {name}\n")
        assert f"| **{name}** |" in registry
        assert "/home/ryushe/.hermes" not in skill
    assert "/cookie-session-analysis" in jwt
    assert "opaque server-side session IDs" in jwt
    assert "non-authentic synthetic fixture" in jwt
    assert "do not pass a live cookie value in chat or CLI" in jwt
    assert "{nonsecret-synthetic-fixture-ref}" in registry
    assert "{owned-cookie-fixture}" not in registry
    assert "never supply a cookie value in chat" in registry
    assert "/form-submission-testing" in requests
    assert requests.index("/form-submission-testing") < requests.index("Capture the valid baseline request")


def test_cookie_and_form_testing_preserve_safety_contracts() -> None:
    cookie = text("skills/cookie-session-analysis/SKILL.md")
    form = text("skills/form-submission-testing/SKILL.md")
    for phrase in ("`-cookie` passes its value in process arguments", "synthetic", "isolated", "offline"):
        assert phrase in cookie
    assert "`-url` issues a live HTTP request" in cookie  # no live replay from this offline route
    assert "present runnable workflow does not accept live bearer cookies" in cookie
    assert "stop and request a separately reviewed isolated secret-handling adapter" in cookie
    for phrase in ("valid", "baseline", "conditional", "account-testing-policy", "CAPTCHA"):
        assert phrase in form
    assert "## JavaScript Lens" in form
    assert "source/proxy packet" in form and "allowed task-MITM baseline" in form
    assert "source code alone does" in form
    assert "## JavaScript Lens" in cookie
    assert "not an input to this offline CookieMonster workflow" in cookie
    assert "Never carry a bearer value" in cookie


def test_scope_merge_is_small_and_not_a_duplicate_recon_router() -> None:
    recon = " ".join(text("skills/recon/SKILL.md").split())
    assert "every eligible root host" in recon
    assert "one-host smoke" in recon
    assert "path-scoped repository/package URL" in recon
    assert "does **not** enforce scheme or port" in recon
    assert "do not run" in recon and "active `exact-urls`" in recon
    assert "distinct `--remote-project` for each host" in recon
    assert "previous detached job has completed" in recon
    assert "per project" in recon and "not an aggregate concurrent limiter" in recon
    assert not (SKILLS / "scope-aware-recon").exists()
    assert not (SKILLS / "triager-poc-authoring").exists()
    for obsolete in ("finding-ingestion", "offline-agent-analysis", "severity-recording-contract"):
        assert not (SKILLS / obsolete).exists()


def test_exact_url_scope_file_is_only_a_host_filter() -> None:
    lines, deferred = recon_scope_file_lines(
        ["https://portal.example.test:8443/", "https://docs.example.test/package/x"]
    )
    assert lines == ["portal.example.test"]  # scheme and port cannot survive
    assert deferred == ["https://docs.example.test/package/x"]
    recon = text("skills/recon/SKILL.md")
    assert "post-run artifact filtering cannot undo an out-of-scope request" in recon
    assert "request-level destinations" in recon


def test_mandatory_recon_ry_child_route_preserves_exact_host_stop_gate() -> None:
    child = " ".join(text("skills/recon-ry/SKILL.md").split())
    playbook = " ".join(text("prompts/recon-ry-playbook.md").split())
    assert "Read `prompts/recon-ry-playbook.md`" in child
    assert "host-granular scope file does not enforce scheme, port, or path" in child
    assert "one distinct project per eligible host" in child
    assert "A grant limited to one origin or path does not authorize that active profile" in child
    assert "A URL limited to one scheme/port or an allowed path is **not** a host-wide grant" in playbook
    # The "do not run active stages" wording was superseded by a stronger,
    # wrapper-enforced refusal. Assert the current property, not the old phrasing.
    assert "wrapper refuses the entire active run" in playbook
    assert "`exact-urls`" in playbook
    assert "--remote-project /home/ryushe/bounties/<program>/exact/<host-key>" in playbook
    assert "do not launch the next host until the prior PID has completed" in playbook
    assert "not** an aggregate concurrent cap" in playbook
    assert "Run it once per exact scoped host" not in playbook
    assert "launch Recon-Ry once as the durable broad collector" not in child


def test_mixed_scope_broad_profiles_are_not_implicitly_safe() -> None:
    lines, deferred = recon_scope_file_lines(
        ["*.example.test", "https://limited.other.test:8443/"]
    )
    assert lines == ["*.example.test", "limited.other.test"]
    assert deferred == []  # the restricted origin becomes a host filter
    recon = " ".join(text("skills/recon/SKILL.md").split())
    playbook = " ".join(text("prompts/recon-ry-playbook.md").split())
    entry = " ".join(text("prompts/recon-playbook.md").split())
    child = " ".join(text("skills/recon-ry/SKILL.md").split())
    assert "wildcard hosts **and** a restricted exact origin/path" in recon
    assert "Do not launch either broad profile on the mixed set" in recon
    # The profile list has grown since this was written, which is what broke the
    # original exact-sentence pin. Assert the claim and each covered profile so
    # extending the list stays green while dropping one still fails.
    assert "This preflight applies to **every** active profile" in playbook
    for profile in ("`snap`", "`full`", "`exact-urls`", "`queue`"):
        assert profile in playbook, f"preflight no longer names {profile}"
    # Both phrasings were superseded by wrapper-enforced refusals. The property
    # is unchanged: a mixed or path-restricted scope must not be widened into a
    # host-wide active run.
    assert "refuses to fall back to subdomain enumeration from an exact URL" in playbook
    assert "including mixed wildcard scope" in playbook
    assert "mixed-scope preflight before `snap` or `full`" in child
    assert "wildcard scope alongside an origin/path-limited exact URL" in entry
    assert "Stop the active run" in entry
    assert "verified request-level confinement" in entry
    assert "use `exact-urls` once per eligible host" in entry
    assert "exact-urls` per approved origin" not in entry


# Skills can't hardcode Hoster's home (647991dd, test_skill_hygiene), so the skill
# uses the form that expands on Hoster and the playbook may spell the path out.
# `--source` takes `~`, not `$HOME`: the local shell would expand `$HOME` here.
SOURCE_HOME = r"(?:~|/home/ryushe)"
PROJECT_HOME = r"(?:\$HOME|/home/ryushe)"


def test_exact_host_ingest_uses_its_own_project_and_distinct_target(tmp_path: Path) -> None:
    playbook = text("prompts/recon-ry-playbook.md")
    child = text("skills/recon-ry/SKILL.md")
    exact_project = "/home/ryushe/bounties/<program>/exact/<host-key>"
    assert f"--remote-project {exact_project}" in playbook
    for route in (playbook, child):
        assert re.search(rf"--source ryushe@hoster:{SOURCE_HOME}/bounties/<program>/exact/<host-key>\s", route)
        assert "--target <approved-host>" in route
        assert "program root" in route

    # The underlying ingest copier is non-recursive across project directories.
    root = tmp_path / "program"
    host = root / "exact" / "host-key"
    host.mkdir(parents=True)
    (root / "alive.txt").write_text("https://stale.example.test\n", encoding="utf-8")
    (host / "alive.txt").write_text("https://host.example.test\n", encoding="utf-8")
    parsed = tmp_path / "parsed"
    copy_recon_outputs(host, parsed)
    assert (parsed / "alive.txt").read_text(encoding="utf-8") == "https://host.example.test\n"
    assert "stale.example.test" not in (parsed / "alive.txt").read_text(encoding="utf-8")


def test_recon_current_data_routes_select_the_completed_project() -> None:
    parent = text("prompts/recon-playbook.md")
    recon = " ".join(text("skills/recon/SKILL.md").split())
    playbook = text("prompts/recon-ry-playbook.md")
    child = text("skills/recon-ry/SKILL.md")
    assert "select each completed run's recorded `project=` path" in parent
    assert "Do not substitute the program root" in parent
    assert "Ingest each completed exact-host project with its own host target" in recon
    for route in (playbook, child):
        assert re.search(rf"^PROJECT={PROJECT_HOME}/bounties/<program>/exact/<host-key>$", route, re.M)
        assert 'ls -1t "$PROJECT/history"' in route
        assert re.search(rf"PROJECT={PROJECT_HOME}/bounties/<program>`\s+instead", route)
        assert "project=` path" in route
        assert "program root" in route
    assert "ls -1t /home/ryushe/bounties/<program>/history" not in playbook


def test_url_review_intake_uses_promoted_aggregate_not_stale_program_root() -> None:
    for path in ("prompts/url-ingest-playbook.md", "skills/url-ingest/references/url-ingest-reference.md"):
        route = text(path)
        assert "bbh scripts/recon_bus.py query <program> --artifact alive --format path" in route
        assert '--source "$ALIVE_PATH" --run-id <run-id> --scope-filter auto' in route
        assert "project=" in route
        assert "/home/ryushe/bounties/<program>/alive.txt" not in route
