"""The HARNESS_SHARED_BASE contract must mean one thing across the harness.

``bounty_core`` is a pinned library that reads no environment: ``resolve_storage()``
takes an explicit root. The variable is documented in this repository's README,
so ``agents/storage_resolver.py`` resolves it and passes it down. Before that,
``resolve_storage()`` ignored the variable while ``agents/recon/bus.py``,
``agents/live_map.py`` and ``agents/hybrid_runner.py`` honoured it -- they agreed
only because nothing set it. These tests pin both halves to the same root.
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PY = sys.executable


def _run(code: str, shared_base: str | None = None) -> str:
    env = {k: v for k, v in os.environ.items() if k != "HARNESS_SHARED_BASE"}
    if shared_base is not None:
        env["HARNESS_SHARED_BASE"] = shared_base
    proc = subprocess.run(
        [PY, "-c", code], cwd=ROOT, env=env, capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip()


BOTH_ROOTS = (
    "import sys; sys.path.insert(0, '.')\n"
    "from agents.storage_resolver import shared_base\n"
    "from agents.recon.bus import SHARED_BASE\n"
    "print(shared_base()); print(SHARED_BASE)\n"
)


def test_unset_resolves_to_the_documented_portable_default():
    facade, bus = _run(BOTH_ROOTS).splitlines()
    assert facade == bus
    assert facade == str(Path("~/Shared/web_bounty").expanduser())


def test_a_configured_root_moves_both_halves_together():
    facade, bus = _run(BOTH_ROOTS, shared_base="/tmp/bbh-contract/web_bounty").splitlines()
    assert facade == bus == "/tmp/bbh-contract/web_bounty"


LANE = (
    "import sys; sys.path.insert(0, '.')\n"
    "from agents.storage_resolver import resolve\n"
    "print(resolve({program!r}, lane={lane!r}).lane_root)\n"
)


def test_a_root_that_already_names_its_family_is_not_doubled():
    """The variable's documented default includes the family; resolve_storage
    appends it. Stripping must happen once, not never and not twice."""
    got = _run(LANE.format(program="example", lane="web"),
               shared_base="/tmp/bbh-contract/web_bounty")
    assert got == "/tmp/bbh-contract/web_bounty/example/web"
    assert "web_bounty/web_bounty" not in got


def test_a_root_without_a_family_segment_lands_in_the_same_place():
    got = _run(LANE.format(program="example", lane="web"), shared_base="/tmp/bbh-contract")
    assert got == "/tmp/bbh-contract/web_bounty/example/web"


def test_a_non_web_family_is_not_trapped_under_the_web_default():
    """HARNESS_SHARED_BASE defaults to a web_bounty root; a binaries lane must
    still resolve under binaries, not under web_bounty/binaries."""
    got = _run(LANE.format(program="canva", lane="exe"),
               shared_base="/tmp/bbh-contract/web_bounty")
    assert got == "/tmp/bbh-contract/binaries/canva/exe"


def test_cli_prints_one_concrete_absolute_path():
    """Guidance cites this command instead of a machine-specific literal, so it
    has to emit a real path an agent can act on."""
    out = _run(
        "import sys; sys.path.insert(0, '.')\n"
        "from agents.storage_resolver import _main\n"
        "_main(['example', '--lane', 'web', '--key', 'canonical_root'])\n",
        shared_base="/tmp/bbh-contract/web_bounty",
    )
    assert out == "/tmp/bbh-contract/web_bounty/example/web"
    assert Path(out).is_absolute()


# --- HARNESS_WORDLISTS -------------------------------------------------------
# The documented default used to be ~/wordlists, which exists nowhere, so
# agents/fuzz_runner.py resolved zero wordlists and raised on a dead root. The
# discovery lists are in /usr/share/wordlists, which prompts/use-wordlists-
# playbook.md already called the primary tree. Note the checkout there is spelt
# "Seclists", so a case-sensitive lookup for "SecLists" silently finds nothing.

WORDLISTS_ROOT = (
    "import sys; sys.path.insert(0, '.')\n"
    "from agents.storage_resolver import wordlists_root\n"
    "print(wordlists_root())\n"
)


def test_wordlists_default_matches_the_documented_default():
    """Code and README must not drift: the last default pointed at nothing."""
    env = {k: v for k, v in os.environ.items() if k != "HARNESS_WORDLISTS"}
    proc = subprocess.run([PY, "-c", WORDLISTS_ROOT], cwd=ROOT, env=env,
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    resolved = proc.stdout.strip()
    assert resolved == "/usr/share/wordlists"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert f"| `HARNESS_WORDLISTS` |" in readme
    assert f"`{resolved}` |" in readme


def test_wordlists_root_follows_the_variable():
    env = {**os.environ, "HARNESS_WORDLISTS": "/tmp/bbh-wl"}
    proc = subprocess.run([PY, "-c", WORDLISTS_ROOT], cwd=ROOT, env=env,
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip() == "/tmp/bbh-wl"


FUZZ_RESOLVE = (
    "import sys; sys.path.insert(0, 'agents')\n"
    "from fuzz_runner import FuzzAgent\n"
    "print('\\n'.join(str(p) for p in FuzzAgent._resolve_wordlists(None)))\n"
)


def _resolve_under(tmp_path: Path, layout: str) -> list[str]:
    (tmp_path / layout).mkdir(parents=True, exist_ok=True)
    (tmp_path / layout / "common.txt").write_text("admin\n", encoding="utf-8")
    env = {**os.environ, "HARNESS_WORDLISTS": str(tmp_path)}
    proc = subprocess.run([PY, "-c", FUZZ_RESOLVE], cwd=ROOT, env=env,
                          capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    return [line for line in proc.stdout.strip().splitlines() if line]


def test_fuzz_runner_finds_wordlists_in_a_flat_curated_root(tmp_path):
    assert _resolve_under(tmp_path, ".") == [str(tmp_path / "common.txt")]


def test_fuzz_runner_finds_wordlists_in_a_seclists_checkout(tmp_path):
    found = _resolve_under(tmp_path, "SecLists/Discovery/Web-Content")
    assert found == [str(tmp_path / "SecLists/Discovery/Web-Content/common.txt")]


def test_fuzz_runner_matches_the_lowercase_seclists_spelling(tmp_path):
    """The installed tree is /usr/share/wordlists/Seclists, not SecLists."""
    found = _resolve_under(tmp_path, "Seclists/Discovery/Web-Content")
    assert found == [str(tmp_path / "Seclists/Discovery/Web-Content/common.txt")]


def test_missing_wordlists_name_the_variable_and_how_to_read_it(tmp_path):
    """The old message printed a dead hardcoded root and no way to fix it."""
    env = {**os.environ, "HARNESS_WORDLISTS": str(tmp_path / "empty")}
    proc = subprocess.run(
        [PY, "-c",
         "import sys; sys.path.insert(0, 'agents')\n"
         "from fuzz_runner import FuzzAgent, DEFAULT_WORDLISTS, WORDLIST_SUBDIRS\n"
         "assert FuzzAgent._resolve_wordlists(None) == []\n"
         "print('empty')\n"],
        cwd=ROOT, env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    source = (ROOT / "agents" / "fuzz_runner.py").read_text(encoding="utf-8")
    assert "HARNESS_WORDLISTS" in source
    assert "storage_resolver.py --wordlists" in source
    assert "WORDLIST_ROOT" not in source


def test_capture_queue_and_index_read_the_same_lane():
    """A looker's capture is useless if the hunter's index query reads another root."""
    roots = _run(
        "import sys; sys.path.insert(0, '.')\n"
        "from argparse import Namespace\n"
        "from agents import inventory_refresh, js_chunk_locations, live_map\n"
        "from agents.live_needs import LiveNeedStore\n"
        "from agents.surface_index import cli\n"
        "args = Namespace(program='demo', family='web_bounty', lane='web', root=None)\n"
        "print(live_map.map_paths('demo').root.parents[2])\n"
        "print(LiveNeedStore('demo').root.parent)\n"
        "for tool in (cli, js_chunk_locations, inventory_refresh): print(tool._resolve_root(args))\n",
        shared_base="/tmp/bbh-contract/web_bounty",
    ).splitlines()
    assert roots == ["/tmp/bbh-contract/web_bounty/demo/web"] * 5


# --- every store, not only the callers of resolve() --------------------------

STORE_WRITES = {
    "findings ledger": ["agents/me_ledger.py", "add", "--program", "demo", "--family", "web_bounty", "--lane", "web",
                        "--file", "https://app.example.test/x", "--class", "idor", "--type", "t", "--severity", "LOW",
                        "--verification", "attempt:r:1", "--version", "v1"],
    "blockers": ["agents/blockers.py", "record", "--program", "demo", "--producer", "t", "--run-id", "r",
                 "--subject", "https://app.example.test/x", "--test-scope", "idor", "--blocker-key", "k",
                 "--blocker-type", "auth-state", "--reason", "r", "--unblock-condition", "u",
                 "--remediation-evidence", "e"],
    "errors": ["agents/error_store.py", "record", "--program", "demo", "--producer", "t", "--subject", "s",
               "--reason", "r", "--layer", "application", "--channel", "http", "--status-or-event", "500",
               "--fingerprint", "f", "--trigger-family", "type"],
    "manual finding": ["agents/manual_hunter.py", "demo", "--lane", "web", "--add",
                       "Title: IDOR on orders\nClass: idor\nURL: https://app.example.test/orders\nSeverity: LOW\n"
                       "Duplicate risk: LOW - t\nReview Tier: CONFIRMED\nDescription: reads another order\n"
                       "Attacker gets: the order\nAttacker needs: an account\nProof: marker read back\n"],
    "program": ["scripts/program_init.py", "demo", "--skip-scope", "--artifact-root", "{tmp}/artifacts"],
}


@pytest.mark.parametrize("store", sorted(STORE_WRITES))
def test_a_store_write_lands_under_the_configured_root_only(store, tmp_path):
    """An isolated run used to write its findings and program state into the real ~/Shared."""
    home, isolated = tmp_path / "home", tmp_path / "isolated"
    home.mkdir()
    env = {**os.environ, "HOME": str(home), "HARNESS_SHARED_BASE": str(isolated / "web_bounty"),
           "BBH_SKIP_DEP_CHECK": "1"}
    command = [part.replace("{tmp}", str(tmp_path)) for part in STORE_WRITES[store]]
    proc = subprocess.run([PY, *command], cwd=ROOT, env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert (isolated / "web_bounty" / "demo" / "web").is_dir()
    assert not (home / "Shared").exists()


def test_the_default_root_stays_shared_default(monkeypatch):
    """Naming the default in the variable must not turn every layout into an explicit local one."""
    from agents import storage_resolver

    monkeypatch.setenv("HARNESS_SHARED_BASE", "~/Shared/web_bounty")
    assert storage_resolver.default_root() is None
    assert storage_resolver.default_root("/tmp/x") == "/tmp/x"


@pytest.mark.parametrize("program, lane", [("..", "web"), (".", "web"), ("demo", ".."), ("demo", " . ")])
def test_folder_shortcuts_are_not_program_or_lane_names(program, lane, tmp_path):
    from agents import ledger, storage_resolver

    with pytest.raises(ValueError, match="folder shortcut"):
        storage_resolver.resolve_storage(program, family="web_bounty", lane=lane, root_override=tmp_path, create=True)
    with pytest.raises(ValueError, match="folder shortcut"):
        ledger.ledger_list(program, family="web_bounty", lane=lane, root_override=tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_an_edited_context_file_survives_the_next_run(tmp_path):
    from agents import storage_resolver

    layout = storage_resolver.resolve_storage("demo", lane="web", root_override=tmp_path)
    context = storage_resolver.write_context_files(layout)["me_context"]
    context.write_text("Ryushe's own notes\n", encoding="utf-8")
    storage_resolver.write_context_files(layout)
    assert context.read_text(encoding="utf-8") == "Ryushe's own notes\n"


def test_no_ledger_reader_creates_the_lane_it_was_asked_about(tmp_path):
    from agents import ledger, ledger_v2

    lane = {"family": "web_bounty", "lane": "web", "root_override": tmp_path}
    assert ledger.read_team_findings("typo", **lane) == []
    assert ledger.create_team_ledger("typo", target_root=tmp_path, snapshot_loader=dict, **lane).list_all() == []
    for module in (ledger, ledger_v2):
        assert module.ledger_list("typo", **lane) == []
        assert module.ledger_get("typo", "D01", **lane) is None
        assert module.ledger_check("typo", "a.js", 1, "xss", **lane) == (False, None)
        assert module.ledger_sightings("typo", "D01", **lane) == []
    assert list(tmp_path.iterdir()) == []
