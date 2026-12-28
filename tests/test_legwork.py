"""``bbh scripts/legwork.py``: Bunny runs the scripts that fit, and says honestly how each one went."""
import json
import re
import signal
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import legwork  # noqa: E402
import script_catalog  # noqa: E402

JOBS, OTHERS = legwork.load()
PAGE = "https://app.acme.test/settings"


# --- the table ------------------------------------------------------------------------------------

def test_every_script_has_someone_who_runs_it() -> None:
    placed = {job.script for job in JOBS.values()} | {path for group in OTHERS.values() for path in group["scripts"]}
    known = {tool.path for tool in script_catalog.build(ROOT)}
    assert not known - placed, ("agents/legwork.json doesn't say who runs these. Add a job if Bunny can run it on a page, "
                                f"a capture or a folder; otherwise put it in the group that fits: {sorted(known - placed)}")
    assert not placed - known, f"agents/legwork.json names scripts that don't exist: {sorted(placed - known)}"


def test_a_script_sits_in_one_group_only() -> None:
    paths = [path for group in OTHERS.values() for path in group["scripts"]]
    assert sorted(paths) == sorted(set(paths))
    assert all(group["why"] for group in OTHERS.values())


@pytest.mark.parametrize("job", JOBS.values(), ids=JOBS)
def test_job_is_well_formed(job: legwork.Job) -> None:
    classes = json.loads((ROOT / "agents/class-skills.json").read_text())["classes"]
    assert set(job.classes) <= {"*", *classes}
    assert job.touches in legwork.TOUCHES
    assert job.gives.endswith(".")
    if job.touches in ("page", "payloads"):
        assert job.slow, "a script that loads a page runs one at a time and its result is reused"
        assert "{url}" in job.run or "{origin}" in job.run, "the scope check needs the address"
    if job.touches == "payloads":
        assert job.later, "a script that sends payloads never starts by itself"
        assert "*" not in job.classes
    if "{out}" in job.run or job.saved:
        assert job.slow
    assert job.read in ("out.txt", "err.txt") or job.read.startswith("files/") and "{out}" in job.run


@pytest.mark.parametrize("job", JOBS.values(), ids=JOBS)
def test_job_uses_options_the_script_has(job: legwork.Job) -> None:
    if job.script.endswith(".js"):
        assert (ROOT / job.script).is_file()
        return
    for command in (job.run, *job.instead.values()):
        assert_options_exist(job, command)


def assert_options_exist(job: legwork.Job, command: str) -> None:
    words = command.replace("[", " ").replace("]", " ").split()
    subcommand = words[1:2] if re.fullmatch(r"[a-z][a-z-]*", words[1]) else []
    shown = subprocess.run([sys.executable, str(ROOT / "scripts/bbh.py"), job.script, *subcommand, "--help"],
                           capture_output=True, text=True, timeout=60)
    assert shown.returncode == 0, shown.stderr
    has = set(re.findall(r"--[a-z][\w-]*", shown.stdout))
    wants = {word for word in words if word.startswith("--")}
    if "{already-identified}" in command:
        wants.add("--already-identified")
    assert wants <= has, f"{job.name} passes options {job.script} doesn't have: {sorted(wants - has)}"


# --- running --------------------------------------------------------------------------------------

@pytest.fixture
def lab(tmp_path, monkeypatch):
    """A made-up program and made-up scripts, run by this Python instead of bbh."""
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))
    monkeypatch.setattr(legwork, "launcher", lambda job, command: [sys.executable, *command])
    monkeypatch.setattr(legwork, "refusal", lambda *_: "")
    monkeypatch.setattr(legwork, "room", lambda minutes: "")
    jobs: dict[str, legwork.Job] = {}
    monkeypatch.setattr(legwork, "load", lambda: (jobs, {}))

    def add(name: str, code: str, arguments: str = "", **settings) -> Path:
        script = tmp_path / f"{name}.py"
        script.write_text(code)
        settings = {"gives": f"What {name} gives.", "classes": ("*",), **settings}
        jobs[name] = legwork.Job(name=name, run=f"{script} {arguments}".strip(), **settings)
        return script

    add.jobs = jobs
    add.folder = tmp_path
    return add


def go(*words: str, command: str = "run", url: str = PAGE) -> int:
    (legwork.lane_folder("acme", "web", None).parent).mkdir(parents=True, exist_ok=True)
    return legwork.main([command, "--program", "acme", *(["--url", url] if url else []), *words])


def test_results_come_back_ready_for_a_packet(lab, capsys) -> None:
    lab("chains", "import sys\nfor n in range(30): print('chain', n)\nprint(sys.argv)", "--class {class}", show=3)
    assert go("--class", "dom-xss") == 0
    said = capsys.readouterr().out
    assert "## Script results: acme, xss, " + PAGE in said
    assert "### chains: done" in said and "What chains gives." in said
    assert "    chain 2\n    showing 3 of 31 lines; the rest: " in said
    out = Path(re.search(r"the rest: (\S+)", said).group(1))
    assert "'--class', 'xss'" in out.read_text(), "aliases become the class the stores use"


def test_a_failure_never_reads_as_a_clean_page(lab, capsys) -> None:
    lab("breaks", "import sys; print('0 results'); sys.exit('the page timed out')")
    assert go() == 1
    said = capsys.readouterr()
    assert "### breaks: FAILED, so this says nothing about the page (exit 1: the page timed out)" in said.out
    assert "Nothing finished" in said.err


def test_gaps_and_mixed_results_have_their_own_exit_code(lab, capsys) -> None:
    lab("works", "print('one')")
    lab("partly", "import sys; print('some'); print('2 of 9 pages missing', file=sys.stderr); sys.exit(3)")
    assert go() == 3
    said = capsys.readouterr().out
    assert "### works: done" in said and "### partly: done, WITH GAPS" in said
    assert "what it said about that: " in said


def test_a_script_that_exits_1_for_nothing_found_still_ran(lab, capsys) -> None:
    lab("sweep", "import sys; print('0 findings'); sys.exit(1)", done=(0, 1))
    lab("crash", "raise RuntimeError('no browser')", done=(0, 1))
    assert go() == 3
    said = capsys.readouterr().out
    assert "### sweep: done at" in said
    assert "### crash: FAILED" in said and "RuntimeError: no browser" in said


def test_a_script_that_cannot_start_is_reported(lab, capsys, monkeypatch) -> None:
    lab("gone", "")
    monkeypatch.setattr(legwork, "launcher", lambda job, command: ["/nonexistent/python"])
    assert go() == 1
    assert "couldn't start it" in capsys.readouterr().out


def test_a_silent_success_says_so(lab, capsys) -> None:
    lab("quiet", "")
    assert go() == 0
    assert "(it printed nothing)" in capsys.readouterr().out


def test_the_answer_can_be_in_a_report_or_on_stderr(lab, capsys) -> None:
    lab("report", "import sys, pathlib; out = pathlib.Path(sys.argv[1]); out.mkdir(); (out / 'map.md').write_text('weak CSP'); print('1 page')",
        "{out}", slow=True, read="files/map.md")
    lab("chatty", "import sys; print('3 sinks', file=sys.stderr)", read="err.txt")
    lab("elsewhere", "import sys; print('wrote it to a file', file=sys.stderr)")
    assert go() == 0
    said = capsys.readouterr().out
    assert "    weak CSP" in said and "1 page" not in said
    assert "    3 sinks" in said
    assert "(it printed nothing; what it said along the way: " in said


def test_a_phone_script_stays_out_of_a_web_packet(lab, capsys) -> None:
    lab("looks", "print('ok')")
    lab("decode", "print('ok')", "{apk}", needs="--apk", lanes=("apk",))
    go()
    assert "decode" not in capsys.readouterr().out
    go("--lane", "apk")
    assert "- `decode` needs --apk." in capsys.readouterr().out


COUNTS = "import sys, pathlib; p = pathlib.Path(__file__).with_suffix('.runs'); p.open('a').write('x'); print('ran')"


def test_a_slow_result_is_reused_for_a_day(lab, capsys, monkeypatch) -> None:
    ran = lab("slow", COUNTS, "{url}", slow=True).with_suffix(".runs")
    assert go() == go() == 0
    assert ran.read_text() == "x"
    assert "so not run again" in capsys.readouterr().out
    go("--again")
    assert ran.read_text() == "xx"
    go(url=PAGE + "/other")
    assert ran.read_text() == "xxx", "another page is another question"
    now = time.time()
    monkeypatch.setattr(legwork.time, "time", lambda: now + 25 * 3600)
    go()
    assert ran.read_text() == "xxxx"


def test_an_empty_store_is_not_a_failure(lab, capsys) -> None:
    lab("lookup", "import sys; sys.exit('ERROR: no store for acme')", empty="no store")
    assert go() == 0
    assert "### lookup: done" in (said := capsys.readouterr().out) and "(nothing stored yet)" in said


def test_a_summary_at_the_end_is_what_gets_shown(lab, capsys) -> None:
    lab("sweep", "for n in range(50): print('line', n)", show=-2)
    go()
    assert "    line 48\n    line 49\n    showing the last 2 of 50 lines" in capsys.readouterr().out


def test_a_mistyped_program_gets_no_folder(lab, capsys) -> None:
    lab("lookup", "print('ok')")
    assert legwork.main(["run", "--program", "acmee"]) == 2
    assert "check the name" in capsys.readouterr().err
    assert not (lab.folder / "shared" / "acmee").exists()


def test_a_quick_lookup_always_runs(lab) -> None:
    ran = lab("quick", COUNTS).with_suffix(".runs")
    go(), go()
    assert ran.read_text() == "xx"


def test_a_failed_slow_run_is_tried_again(lab) -> None:
    ran = lab("slow", COUNTS + "; sys.exit(1)", slow=True).with_suffix(".runs")
    go(), go()
    assert ran.read_text() == "xx"


def test_hunters_on_one_page_cost_one_run(lab) -> None:
    ran = lab("slow", "import time; time.sleep(.3)\n" + COUNTS, "{url}", slow=True).with_suffix(".runs")
    args = legwork.build_parser().parse_args(["run", "--program", "acme", "--url", PAGE])
    legwork.lane_folder("acme", "web", None).parent.mkdir(parents=True, exist_ok=True)
    values = legwork.gather(args)
    ready, _ = legwork.split(list(lab.jobs.values()), values)
    base = legwork.lane_folder("acme", "web", None)
    with ThreadPoolExecutor(4) as pool:
        done = list(pool.map(lambda _: legwork.carry_out(*ready[0], base, args, values), range(4)))
    assert ran.read_text() == "x"
    assert {result.status for result in done} <= {"finished", "running"}


def test_slow_scripts_take_turns(lab) -> None:
    code = ("import time, pathlib; log = pathlib.Path(__file__).with_name('log'); log.open('a').write('<'); "
            "time.sleep(.2); log.open('a').write('>')")
    for name in ("one", "two", "three"):
        lab(name, code, slow=True)
    threads = [threading.Thread(target=lambda name=name: legwork.carry_out(
        lab.jobs[name], [lab.jobs[name].script], legwork.lane_folder("acme", "web", None),
        legwork.build_parser().parse_args(["run", "--program", "acme"]), {})) for name in lab.jobs]
    [thread.start() for thread in threads], [thread.join() for thread in threads]
    assert (lab.folder / "log").read_text() == "<><><>"


def test_no_memory_means_not_run_and_it_says_so(lab, capsys, monkeypatch) -> None:
    lab("slow", "print('ran')", slow=True)
    monkeypatch.setattr(legwork, "room", lambda minutes: "this machine was short on memory")
    assert go() == 1
    said = capsys.readouterr().out
    assert "### slow: not run (this machine was short on memory)" in said


def test_payload_scripts_wait_to_be_named(lab, capsys) -> None:
    ran = lab("sweep", COUNTS, "{url} {param}", slow=True, touches="payloads", later="a parameter fetches an address",
              needs="--with param=<name>").with_suffix(".runs")
    lab("looks", "print('ok')")
    assert go() == 0
    assert not ran.exists()
    assert "- `sweep`, when a parameter fetches an address. What sweep gives. Sends payloads." in capsys.readouterr().out
    assert go("--job", "sweep") == 2
    assert "sweep needs --with param=<name>" in capsys.readouterr().err
    assert go("--job", "sweep", "--with", "param=next") == 0
    said = capsys.readouterr().out
    assert "### sweep [param=next]: done" in said and "logs it as an Attempt" in said


def test_a_missing_input_is_named(lab, capsys) -> None:
    lab("decode", "print('ok')", "{apk}", needs="--apk")
    lab("looks", "print('ok')")
    assert go() == 0
    assert "- `decode` needs --apk." in capsys.readouterr().out


def test_logins_and_tokens_stay_out_of_the_record(lab, capsys) -> None:
    lab("page", "import sys; print(len(sys.argv))", "{url} [--header {header}]", slow=True)
    secret = "zz81secret92"
    assert go("--header", f"Cookie: sid={secret}", url=f"{PAGE}?token={secret}") == 0
    folder = legwork.lane_folder("acme", "web", None)
    record = next(folder.rglob("run.json")).read_text()
    assert secret not in record + capsys.readouterr().out
    assert "Cookie: ..." in record and "token=REDACTED" in record
    assert not any(secret in str(path) for path in folder.rglob("*"))


def test_a_script_that_repeats_a_login_does_not_put_it_in_the_record(lab, capsys) -> None:
    lab("page", "import sys; sys.exit(' '.join(sys.argv[1:]) + ' did not load')", "{url} {header} {cdp} {api-key}", slow=True)
    long = "a1B2c3D4e5F6g7H8i9J0k1L2"
    go("--header", "Cookie: sid=zz81secret92", "--cdp", "ws://127.0.0.1:9222/devtools/browser/zz82secret92",
       "--with", "api-key=zz83secret92", url=f"https://app.acme.test/reset/{long}?token=zz84secret92")
    folder = legwork.lane_folder("acme", "web", None)
    said = next(folder.rglob("run.json")).read_text() + capsys.readouterr().out + " ".join(map(str, folder.rglob("*")))
    assert "did not load" in said
    assert "secret92" not in said and long not in said


@pytest.mark.parametrize(("header", "said"), [
    ("Cookie: theme=dark; sid=zz85secret92", "session sid=zz85secret92 was rejected"),
    ("Authorization: Bearer zz86secret92", "token zz86secret92 has expired"),
    ("Cookie: sid=zz87secret92" + "x" * 40, "." * (legwork.LINE_CHARS - 12) + "zz87secret92" + "x" * 40),
], ids=["one cookie of two", "token alone", "cut off by the line length"])
def test_part_of_a_login_is_kept_out_too(lab, header, said) -> None:
    lab("page", f"import sys; sys.exit({said!r})", "{url} {header}", slow=True)
    go("--header", header)
    record = next(legwork.lane_folder("acme", "web", None).rglob("run.json")).read_text()
    assert '"status": "failed"' in record and "secret92" not in record


def test_a_short_code_after_reset_is_kept_out(lab, capsys) -> None:
    lab("page", "", "{url}", slow=True)
    go(url="https://app.acme.test/reset/9f8a7c6b5d4e3f2a")
    folder = legwork.lane_folder("acme", "web", None)
    said = capsys.readouterr().out + " ".join(map(str, folder.rglob("*"))) + next(folder.rglob("run.json")).read_text()
    assert "/reset/REDACTED" in said and "9f8a7c6b5d4e3f2a" not in said


def test_a_label_does_not_blank_out_folder_names(lab) -> None:
    lab("page", "import sys; sys.exit('someone: no page in /home/someone/x.har')", "{url} {header}", slow=True)
    go("--header", "X-Bug-Bounty: someone")
    why = json.loads(next(legwork.lane_folder("acme", "web", None).rglob("run.json")).read_text())["why"]
    assert why.endswith("...: no page in /home/someone/x.har")


def test_a_long_piece_of_code_is_not_taken_for_a_file(lab, capsys) -> None:
    lab("fuzz", "import sys; print(len(sys.argv[1]))", "{call}", slow=True)
    assert go("--with", "call=/" + "a" * 5000) == 0
    assert "    5001" in capsys.readouterr().out


def test_results_show_every_question_that_was_asked(lab, capsys, tmp_path) -> None:
    lab("fuzz", "import sys; print(open(sys.argv[1]).read())", "{code}", slow=True)
    lab("page", "import sys; sys.exit('B failed' if 'bob' in sys.argv[1] else print('A finished'))", "{header}", slow=True)
    for name in ("one", "two"):
        (tmp_path / f"{name}.js").write_text(f"checks {name}")
        go("--job", "fuzz", "--with", f"code={tmp_path / name}.js")
    for name in ("alice", "bob"):
        go("--job", "page", "--header", f"Cookie: sid={name}-session")
    capsys.readouterr()
    go(command="results")
    said = capsys.readouterr().out
    assert all(part in said for part in ("checks one", "checks two", f"code={tmp_path}/one.js", "A finished", "B failed"))
    (tmp_path / "one.js").write_text("checks one again")
    go("--job", "fuzz", "--with", f"code={tmp_path}/one.js")
    capsys.readouterr()
    go(command="results")
    assert capsys.readouterr().out.count("checks one") == 1, "an edited file replaces its older answer"


def test_a_fixed_script_runs_again(lab, capsys) -> None:
    lab("page", "print('old answer')", "{url}", slow=True)
    go()
    lab("page", "print('new answer')", "{url}", slow=True)
    go()
    assert "new answer" in capsys.readouterr().out


def test_a_recording_that_still_grows_is_one_question(lab, tmp_path) -> None:
    flows = tmp_path / "task.flows"
    flows.write_text("one")
    ran = lab("page", COUNTS, "{flows}", slow=True).with_suffix(".runs")
    go("--flows", str(flows))
    flows.write_text("one two")
    go("--flows", str(flows))
    assert ran.read_text() == "x"


def test_a_login_in_the_address_is_refused(lab, capsys) -> None:
    lab("page", "", "{url}")
    assert go(url="https://bob:hunter2pw@app.acme.test/") == 2
    assert "hunter2pw" not in capsys.readouterr().err


def test_results_are_per_page_and_class(lab, capsys) -> None:
    lab("leads", "import sys; print('leads for', sys.argv[1])", "{class}")
    lab("shared", "print('any class')", "{url}", slow=True)
    lab("only-xss", "print('xss')", classes=("xss",))
    go("--class", "xss"), go("--class", "ssrf"), go("--class", "ssrf", url=PAGE + "/b")
    capsys.readouterr()
    assert go("--class", "ssrf", command="results") == 0
    said = capsys.readouterr().out
    assert "leads for ssrf" in said and "any class" in said
    assert "leads for xss" not in said and "only-xss" not in said and said.count("### leads") == 1
    assert go(command="results", url=PAGE + "/never") == 1
    assert "No script has run here yet" in capsys.readouterr().out
    assert go(command="results", url="") == 0
    assert capsys.readouterr().out.count("### leads") == 3


def test_a_run_that_died_is_not_shown_as_running(lab, capsys) -> None:
    lab("slow", "print('ok')", slow=True)
    go()
    record = next(legwork.lane_folder("acme", "web", None).rglob("run.json"))
    data = json.loads(record.read_text())
    pid, started = data["processes"][0]
    record.write_text(json.dumps({**data, "status": "running", "processes": [[pid, "1"]]}))
    go(command="results")
    assert "### slow: CUT OFF, not a result" in capsys.readouterr().out
    record.write_text(json.dumps({**data, "status": "running", "processes": [[pid, started]]}))
    go(command="results")
    assert "### slow: still running" in capsys.readouterr().out, "this test process is the one that started it"


def test_a_run_lost_on_another_machine_does_not_block_the_page(lab, capsys) -> None:
    ran = lab("slow", COUNTS, slow=True).with_suffix(".runs")
    go()
    record = next(legwork.lane_folder("acme", "web", None).rglob("run.json"))
    away = {**json.loads(record.read_text()), "status": "running", "host": "elsewhere"}
    record.write_text(json.dumps({**away, "started": time.time()}))
    go()
    assert ran.read_text() == "x" and "can't see from here" in capsys.readouterr().out
    go("--again")
    assert ran.read_text() == "xx"
    for folder in legwork.lane_folder("acme", "web", None).glob("slow/*/*"):
        (folder / "run.json").write_text(json.dumps({**away, "started": time.time() - 7 * 3600}))
    go()
    assert ran.read_text() == "xxx"


def test_an_edited_input_is_a_new_question(lab, tmp_path) -> None:
    check, scripts = tmp_path / "check.js", tmp_path / "js"
    (scripts / "chunks").mkdir(parents=True)
    check.write_text("one")
    ran = lab("fuzz", COUNTS, "{code} {js}", slow=True).with_suffix(".runs")
    ask = ("--with", f"code={check}", "--js", str(scripts))
    go(*ask), go(*ask)
    assert ran.read_text() == "x"
    check.write_text("three")
    go(*ask)
    assert ran.read_text() == "xx"
    (scripts / "chunks" / "late.js").write_text("new")
    go(*ask), go(*ask)
    assert ran.read_text() == "xxx"


def test_a_recording_can_change_the_command(lab, capsys, tmp_path) -> None:
    har = tmp_path / "page.har"
    har.write_text("{}")
    script = lab("map", "import sys; print(sys.argv[1:])", "live {url}", slow=True)
    lab.jobs["map"] = replace(lab.jobs["map"], instead={"har": f"{script} saved {{har}}"})
    go(), go("--har", str(har))
    said = capsys.readouterr().out
    assert f"['live', '{PAGE}']" in said and f"['saved', '{har}']" in said


def test_what_else_there_is_comes_before_the_slow_scripts(lab, capsys) -> None:
    lab("quick", "print('ok')")
    lab("slow", "print('ok')", slow=True)
    lab("sweep", "print('ok')", slow=True, touches="payloads", later="a filter refuses ours")
    go("--class", "xss")
    said = capsys.readouterr().out
    order = [said.index(part) for part in ("### quick", "### More, when you need it", "### Still to come: slow", "### slow: done")]
    assert order == sorted(order)
    go("--class", "xss", "--cdp", "http://127.0.0.1:9222", command="results")
    assert "- `sweep`, when a filter refuses ours." in capsys.readouterr().out


def runner(lab, code: str, before: str = "") -> tuple[subprocess.Popen, Path]:
    """legwork in a process of its own, once its slow script is up."""
    lab("slow", "import os, time, signal, pathlib\n" + code + "\nprint('up', flush=True); time.sleep(60)", slow=True)
    start = (f"import sys, signal; sys.path[:0] = [{str(ROOT / 'scripts')!r}, {str(ROOT / 'tests')!r}]\n{before}\n"
             "import legwork\n"
             f"job = legwork.Job(name='slow', run={lab.jobs['slow'].run!r}, gives='x.', classes=('*',), slow=True)\n"
             "legwork.load = lambda: ({'slow': job}, {})\n"
             "legwork.room = lambda minutes: ''\n"
             "legwork.STOP_SECONDS = 1\n"
             "legwork.launcher = lambda job, command: [sys.executable, *command]\n"
             "legwork.main(['run', '--program', 'acme'])\n")
    folder = legwork.lane_folder("acme", "web", None)
    folder.parent.mkdir(parents=True, exist_ok=True)
    process = subprocess.Popen([sys.executable, "-c", start], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    until = time.monotonic() + 20
    while time.monotonic() < until and not any(out.stat().st_size for out in folder.rglob("out.txt")):
        time.sleep(.05)
    return process, next(folder.rglob("run.json"))


def still_up(lab) -> list[int]:
    found = subprocess.run(["pgrep", "-f", str(lab.folder / "slow.py")], capture_output=True, text=True).stdout
    return [int(pid) for pid in found.split()]


@pytest.mark.parametrize("code", ["", "signal.signal(signal.SIGTERM, signal.SIG_IGN)"], ids=["polite", "stubborn"])
def test_stopping_bunny_stops_the_script(lab, code) -> None:
    process, record = runner(lab, code)
    process.send_signal(signal.SIGTERM)
    assert process.wait(15) == 128 + signal.SIGTERM
    assert json.loads(record.read_text())["status"] == "cut off"
    assert not still_up(lab)


def test_stopping_twice_does_not_leave_the_script_behind(lab) -> None:
    process, record = runner(lab, "signal.signal(signal.SIGTERM, signal.SIG_IGN)")
    process.send_signal(signal.SIGTERM)
    time.sleep(.2)
    process.send_signal(signal.SIGTERM)
    assert process.wait(15) == 128 + signal.SIGTERM
    assert not still_up(lab)
    assert json.loads(record.read_text())["status"] == "cut off"


def test_a_stop_while_a_script_starts_does_not_leave_it_behind(lab, monkeypatch) -> None:
    lab("slow", "import time; time.sleep(60)", slow=True)
    real = legwork.subprocess.Popen

    def stopped_right_after(*args, **more):
        child = real(*args, **more)
        legwork.os.kill(legwork.os.getpid(), signal.SIGTERM)
        return child

    monkeypatch.setattr(legwork.subprocess, "Popen", stopped_right_after)
    with pytest.raises(SystemExit) as stop:
        go()
    monkeypatch.undo()
    assert stop.value.code == 128 + signal.SIGTERM and not still_up(lab)


def test_hanging_up_does_not_stop_a_nohup_run(lab) -> None:
    process, _ = runner(lab, "", before="signal.signal(signal.SIGHUP, signal.SIG_IGN)")
    process.send_signal(signal.SIGHUP)
    time.sleep(.5)
    assert process.poll() is None
    process.send_signal(signal.SIGTERM)
    process.wait(15)


def test_if_only_bunny_is_killed_the_script_keeps_its_turn(lab, capsys, monkeypatch) -> None:
    process, _ = runner(lab, "")
    process.kill(), process.wait(5)
    (left,) = still_up(lab)
    try:
        go(command="results", url="")
        assert "### slow: still running" in capsys.readouterr().out
        assert f"(pid {left})" in (legwork.state_folder() / "slow.lock").read_text(), "whoever waits is told who has it"
        with open(legwork.state_folder() / "slow.lock", "a+") as handle, pytest.raises(BlockingIOError):
            legwork.fcntl.flock(handle, legwork.fcntl.LOCK_EX | legwork.fcntl.LOCK_NB)
    finally:
        legwork.os.kill(left, signal.SIGKILL)


@pytest.mark.parametrize(("words", "says"), [
    (("--class", "nope"), "unknown class 'nope'"),
    (("--job", "nope"), "no job named nope"),
    (("--flows", "/no/such/file"), "doesn't exist"),
    (("--with", "param"), "--with takes name=value"),
    (("--with", "param=q"), "nothing here reads --with param. looks takes no --with"),
])
def test_usage_errors_say_what_to_change(lab, capsys, words, says) -> None:
    lab("looks", "print('ok')")
    assert go(*words) == 2
    assert says in capsys.readouterr().err
    assert go(url="app.acme.test/settings") == 2


# --- what it may touch ----------------------------------------------------------------------------

@pytest.fixture
def scopes(tmp_path, monkeypatch):
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    from agents import scope_validator
    (tmp_path / "acme").mkdir()
    (tmp_path / "acme" / "in-scope.txt").write_text("app.acme.test\n")

    class Validator(scope_validator.ScopeValidator):
        def __init__(self, program, **more):
            super().__init__(program, scopes_base=tmp_path, **more)

    monkeypatch.setattr(scope_validator, "ScopeValidator", Validator)
    return tmp_path / "acme"


def may(job: str, *words: str, url: str = PAGE) -> str:
    args = legwork.build_parser().parse_args(["run", "--program", "acme", "--url", url, *words])
    legwork.lane_folder("acme", "web", None).parent.mkdir(parents=True, exist_ok=True)
    return legwork.refusal(JOBS[job], args, legwork.gather(args))


def test_only_pages_in_scope_are_opened(scopes) -> None:
    assert may("niche-xss") == ""
    assert "not in acme's saved scope" in may("niche-xss", url="https://evil.test/")
    assert may("niche-xss", url="http://127.0.0.1:8000/") == ""
    assert may("ranked-leads", url="https://evil.test/") == "", "a lookup in our own files touches nothing"


def test_no_saved_scope_means_no_page_load(scopes) -> None:
    (scopes / "in-scope.txt").unlink()
    assert may("niche-xss")


def test_a_program_that_wants_a_label_gets_one_or_no_traffic(scopes, tmp_path) -> None:
    (scopes / "testing-policy.md").write_text("Send the header `X-Bug-Bounty: <handle>` on every request.\n")
    flows = tmp_path / "lane.mitm"
    flows.write_text("")
    assert "wants our traffic labelled, so pass --header" in may("niche-xss")
    assert may("niche-xss", "--header", "X-Bug-Bounty: someone") == ""
    assert may("niche-xss", "--cdp", "http://127.0.0.1:9222", "--already-identified") == ""
    assert may("niche-xss", "--flows", str(flows)) == "", "recorded traffic sends nothing"
    assert "this script can't add a label" in may("ssrf-sweep", "--header", "X-Bug-Bounty: someone")


def test_a_user_agent_tag_can_be_given_as_a_header(scopes) -> None:
    (scopes / "testing-policy.md").write_text("Append `acme-bounty` to your User-Agent.\n")
    assert "the whole User-Agent" in may("trust-map")
    assert may("trust-map", "--header", "User-Agent: Mozilla/5.0 acme-bounty") == ""
    stock = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36"
    assert may("trust-map", "--header", f"User-Agent: {stock}") != ""
    assert may("niche-xss", "--with", "agent-suffix=acme-bounty") == ""


# --- only the lookups -----------------------------------------------------------------------------

def test_quick_runs_the_lookups_and_names_what_it_left(lab, capsys) -> None:
    lab("fast", "print('known already')")
    lab("page", "print('should not run')", slow=True)
    assert go("--class", "xss", "--quick") == 0
    said = capsys.readouterr().out
    assert "known already" in said and "should not run" not in said
    assert "### Not started: page" in said and f"bbh --class xss --program acme --url {PAGE}" in said


def test_quick_and_a_named_job_dont_mix(lab, capsys) -> None:
    lab("fast", "print('x')")
    assert go("--quick", "--job", "fast") == 2
    assert "leave out" in capsys.readouterr().err
