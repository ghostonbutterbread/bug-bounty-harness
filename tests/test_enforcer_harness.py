"""Offline enforcer harness: oracle, sinks, isolation and output contract."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "xss" / "scripts" / "enforcer_harness.py"


def _load():
    spec = importlib.util.spec_from_file_location("enforcer_harness", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


eh = _load()


@pytest.fixture(scope="module")
def sandbox_flag():
    """[] when Chromium starts with its sandbox here, ['--no-sandbox'] when the OS refuses it."""
    pytest.importorskip("playwright")
    try:
        r = eh.Runner("", sandbox=True)
        r.close()
        return []
    except eh.SandboxUnavailable:
        pass
    except Exception as exc:  # chromium not installed, etc.
        pytest.skip(f"chromium unavailable: {exc}")
    try:
        eh.Runner("", sandbox=False).close()
    except Exception as exc:
        pytest.skip(f"chromium unavailable: {exc}")
    return ["--no-sandbox"]


def _run(args, cwd=None):
    return subprocess.run([sys.executable, "-P", str(SCRIPT), *args], capture_output=True, text=True,
                          timeout=300, cwd=cwd)


def test_selftest_passes(sandbox_flag):
    r = _run(["selftest", *sandbox_flag])
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("PASS") == 3


def test_user_candidate_token_fires_and_output_carries_coverage(tmp_path, sandbox_flag):
    code = tmp_path / "id.js"
    code.write_text("function keep(s){ return s; }")
    cands = tmp_path / "c.txt"
    cands.write_text("<img src=x onerror=__HX__>\n\"<details open ontoggle=__HX__>\"\n")
    out = tmp_path / "out"
    r = _run(["run", "--code", str(code), "--call", "keep(input)", "--candidates", str(cands),
              "--no-generate", "--out", str(out), *sandbox_flag])
    assert r.returncode == 0, r.stderr
    rows = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
    assert [row["fired"] for row in rows] == [True, True]
    assert "top.__hx(1)" in rows[0]["payload"]
    summary = json.loads((out / "summary.json").read_text())
    assert summary["coverage"]["exhaustive"] is False
    assert summary["network_blocked_count"] == 0


def test_href_sink_classifies_tab_split_javascript_scheme(tmp_path, sandbox_flag):
    code = tmp_path / "u.js"
    code.write_text("function safe(u){ return /^javascript:/i.test(u) ? '#' : u; }")
    cands = tmp_path / "c.txt"
    cands.write_text("java\tscript:__HX__\nhttps://example.test/\n")
    out = tmp_path / "out"
    r = _run(["run", "--code", str(code), "--call", "safe(input)", "--sink", "href", "--candidates",
              str(cands), "--no-generate", "--out", str(out), *sandbox_flag])
    assert r.returncode == 0, r.stderr
    rows = [json.loads(line) for line in (out / "results.jsonl").read_text().splitlines()]
    assert rows[0]["structural"] == ["a[href=javascript:]"]
    assert rows[1]["structural"] == []


def test_strict_escaper_yields_no_hits_on_generated_set(tmp_path, sandbox_flag):
    code = tmp_path / "s.js"
    code.write_text(eh.SELFTEST_STRICT)
    out = tmp_path / "out"
    r = _run(["run", "--code", str(code), "--call", "clean(input)", "--max", "600", "--out", str(out), *sandbox_flag])
    assert r.returncode == 3, r.stderr  # 600 of the generated candidates is part of them
    summary = json.loads((out / "summary.json").read_text())
    assert summary["counts"]["fired"] == 0 and summary["counts"]["structural"] == 0


def test_run_where_every_candidate_errors_is_invalid(tmp_path, sandbox_flag):
    code = tmp_path / "enf.js"
    code.write_text("function clean(s){return s}")
    out = tmp_path / "out"
    r = _run(["run", "--code", str(code), "--call", "sanitise(input)", "--max", "20", "--out", str(out), *sandbox_flag])
    assert r.returncode == 1
    assert "INVALID RUN" in r.stdout and "sanitise is not defined" in r.stdout
    assert json.loads((out / "summary.json").read_text())["status"] == "INVALID RUN"


def test_partly_errored_and_capped_run_says_how_much_was_tested(tmp_path, monkeypatch, capsys):
    code = tmp_path / "x.js"
    code.write_text("function f(s){return s}")
    cands = tmp_path / "c.txt"
    cands.write_text("one\ntwo\nthree\n")

    def fake(_code, _call, _sink, rows, *_a):
        return [{"id": c["id"], "family": "user", "payload": c["payload"], "output_snippet": "", "fired": False,
                 "structural": [], "css": [], "error": "Error: rejected" if c["id"] == 1 else None} for c in rows
                ], {"sandbox": "on", "blocked_requests": [], "code_load_errors": []}
    monkeypatch.setattr(eh, "fuzz", fake)
    assert eh.main(["run", "--code", str(code), "--call", "f(input)", "--no-generate", "--candidates", str(cands),
                    "--max", "2", "--out", str(tmp_path / "o")]) == 3
    text = capsys.readouterr().out
    assert "1 of 3 candidates tested: 1 cut by --max, 1 errored (first: Error: rejected)" in text


def test_code_is_read_from_a_fresh_temp_copy_and_cwd_is_untouched(tmp_path, monkeypatch):
    src_dir = tmp_path / "caller"
    src_dir.mkdir()
    src = src_dir / "enforcer.js"
    src.write_text("function f(s){return s}")
    made = []
    real = eh.tempfile.mkdtemp
    monkeypatch.setattr(eh.tempfile, "mkdtemp", lambda **kw: made.append(real(**kw)) or made[-1])
    monkeypatch.chdir(src_dir)
    before = sorted(os.listdir(src_dir))
    code, digest = eh.load_code(str(src))
    assert code == "function f(s){return s}" and len(digest) == 64
    assert made and Path(made[0]) != src_dir and not Path(made[0]).exists()
    assert sorted(os.listdir(src_dir)) == before


def test_refuses_non_empty_out_dir(tmp_path):
    code = tmp_path / "x.js"
    code.write_text("function f(s){return s}")
    out = tmp_path / "out"
    out.mkdir()
    (out / "old.txt").write_text("keep me")
    with pytest.raises(SystemExit) as exc:
        eh.main(["run", "--code", str(code), "--call", "f(input)", "--out", str(out)])
    assert "not empty" in str(exc.value)
    assert (out / "old.txt").read_text() == "keep me"


def test_sandbox_refusal_asks_for_explicit_flag(tmp_path, monkeypatch, capsys):
    code = tmp_path / "x.js"
    code.write_text("function f(s){return s}")

    def refuse(*a, **k):
        raise eh.SandboxUnavailable("Chromium sandboxing failed!")
    monkeypatch.setattr(eh, "fuzz", refuse)
    rc = eh.main(["run", "--code", str(code), "--call", "f(input)", "--no-generate", "--out", str(tmp_path / "o")])
    assert rc == 1  # nothing was tested
    assert "--no-sandbox" in capsys.readouterr().err


def test_generator_is_deterministic_and_hints_prioritise_unmentioned_names():
    a, b = eh.generate(), eh.generate()
    assert a == b and len(a) > 1000
    assert len({row["template"] for row in a}) == len(a)
    h = eh.hints("var BAD=['onerror','onload']; s.replace(/<script.*?>/gi,'')")
    assert "onerror" in h["present_events"] and "onbegin" in h["absent_events"]
    assert any("script" in r for r in h["regex_literals"])
    assert h["coverage"]["exhaustive"] is False
