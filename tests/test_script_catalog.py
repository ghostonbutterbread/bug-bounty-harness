"""``bbh --find`` and ``bbh --list``: a generated catalog that can only point at scripts that run."""
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import script_catalog  # noqa: E402

TOOLS = script_catalog.build(ROOT)


def bbh(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, str(ROOT / "scripts/bbh.py"), *args], capture_output=True, text=True)


@pytest.mark.parametrize(("job", "expected"), [
    ("record attempt", "scripts/append_attempt.py"),
    ("read past attempts", "scripts/read_attempts.py"),
    ("what have we already tried on this host", "scripts/read_attempts.py"),
    ("search mapstore", "agents/map_store.py"),
    ("dedupe before testing", "agents/map_store.py"),
    ("dedup", "agents/map_store.py"),
    ("already tested url", "agents/map_store.py"),
    ("find gadgets", "agents/map_store.py"),
    ("next url to review", "agents/url_ingest.py"),
    ("is this finding a duplicate", "agents/me_ledger.py"),
    ("another agent working on this idea", "agents/hypothesis_ledger.py"),
    ("what is still open", "agents/coverage.py"),
    ("defense filter", "agents/controls.py"),
    ("stack trace", "agents/error_store.py"),
    ("download javascript", "agents/js_analyzer.py"),
    ("diff json snapshots", "scripts/state_diff.py"),
    ("known blocker", "agents/blockers.py"),
    ("is this host in scope", "agents/scope_validator.py"),
    ("release browser", "skills/chromium-test/scripts/browser_provisioner.py"),
    ("test account inventory", "skills/account-management/scripts/account_inventory.py"),
])
def test_a_job_described_in_plain_words_finds_its_script(job, expected):
    assert expected in [tool.path for tool in script_catalog.find(TOOLS, job)[:3]]


def test_every_listed_script_exists_and_leaves_out_what_bbh_cannot_run():
    paths = [tool.path for tool in TOOLS]
    assert len(paths) == len(set(paths)) and all((ROOT / path).is_file() for path in paths)
    assert "agents/surface_index/cli.py" not in paths  # package-relative imports; scripts/surface_index.py runs it
    assert not [path for path in paths if Path(path).name.startswith("test_")]


def test_a_script_no_skill_names_is_listed_last_and_says_so(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "skills/demo").mkdir(parents=True)
    for name in ("aaa_orphan", "zzz_owned"):
        (tmp_path / f"scripts/{name}.py").write_text('"""Count widgets."""\nif __name__ == "__main__":\n    pass\n')
    (tmp_path / "skills/demo/SKILL.md").write_text("Run `bbh scripts/zzz_owned.py`.")
    found = script_catalog.find(script_catalog.build(tmp_path), "count widgets")
    assert [tool.path for tool in found] == ["scripts/zzz_owned.py", "scripts/aaa_orphan.py"]
    assert "read the code" in script_catalog.render(found[1])


def test_find_reports_no_match_and_a_mistyped_path_points_at_the_catalog():
    missing = bbh("--find", "zzqqxv")
    assert missing.returncode != 0 and "No script matches" in missing.stdout + missing.stderr
    wrong = bbh("agents/mapstore.py")
    assert wrong.returncode == 2 and "agents/map_store.py" in wrong.stderr and "bbh --find" in wrong.stderr
    assert json.loads(bbh("--find", "record", "attempt", "--json").stdout)[0]["path"] == "scripts/append_attempt.py"
