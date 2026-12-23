from __future__ import annotations

import json
import subprocess
from types import SimpleNamespace
from pathlib import Path

import pytest

from agents import recon_ry


def test_ingest_copies_recon_outputs_and_writes_manifest(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(recon_ry, "promote_run", lambda _args: {"status": "ok", "appends": {}})
    monkeypatch.setattr(recon_ry, "summarize_url_index", lambda _program: {})
    source = tmp_path / "source"
    source.mkdir()
    (source / "alive.txt").write_text("https://a.example\nhttps://b.example\n", encoding="utf-8")
    (source / "params.txt").write_text("https://a.example/?q=1\n", encoding="utf-8")
    (source / "jsfiles.txt").write_text("https://a.example/app.js\n", encoding="utf-8")
    (source / "dirs_status").mkdir()
    (source / "dirs_status" / "200.txt").write_text("https://a.example/admin\n", encoding="utf-8")

    args = recon_ry.build_parser().parse_args(
        [
            "ingest",
            "demo",
            "--source",
            str(source),
            "--target",
            "app.example",
            "--root",
            str(tmp_path / "shared"),
        ]
    )

    manifest_path = recon_ry.ingest(args)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert manifest["tool"] == "recon-ry"
    assert manifest["program"] == "demo"
    assert manifest["family"] == "web_bounty"
    assert manifest["lane"] == "web"
    assert manifest["counts"]["alive_urls"] == 2
    assert manifest["counts"]["params"] == 1
    assert manifest["counts"]["js_files"] == 1
    assert manifest["counts"]["promoted_findings"] == 0
    assert (manifest_path.parent / "parsed" / "alive.txt").read_text(encoding="utf-8").startswith("https://a.example")
    # Small results are copied once (parsed/), not duplicated into raw/.
    assert not (manifest_path.parent / "raw" / "dirs_status").exists()
    assert not (manifest_path.parent / "raw" / "alive.txt").exists()
    assert (manifest_path.parent / "parsed" / "dirs_status" / "200.txt").exists()
    assert manifest["recon_bus_promotion"]["status"] == "ok"


def test_ingest_root_keeps_every_store_in_one_place(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(recon_ry.bus, "run_httpx", lambda *_a, **_k: {"ran": True, "success": True, "count": 0})
    source, root = tmp_path / "source", tmp_path / "shared"
    source.mkdir()
    (source / "hosts.txt").write_text("a.example.test\nb.elsewhere.test\n", encoding="utf-8")
    (source / "params.txt").write_text("https://a.example.test/?q=1\n", encoding="utf-8")
    (source / "httpx.jsonl").write_text("{}\n", encoding="utf-8")
    (root / "scopes/demo").mkdir(parents=True)
    (root / "scopes/demo/in-scope.txt").write_text("*.example.test\n", encoding="utf-8")
    monkeypatch.setattr(recon_ry.url_ingest, "SHARED_BASE", tmp_path / "live")

    args = recon_ry.build_parser().parse_args(["ingest", "demo", "--source", str(source), "--root", str(root)])
    manifest_path = recon_ry.ingest(args)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    recon = root / "web_bounty/demo/web/recon"
    assert manifest_path.is_relative_to(recon)
    assert (recon / "aggregated/hosts.txt").read_text(encoding="utf-8").splitlines() == ["a.example.test"]
    assert manifest["url_index_summary"]["total_urls"] == 1
    assert not (root / "demo").exists() and not (tmp_path / "live").exists()
    assert manifest["counts"]["hosts"] == 2
    assert manifest["not_copied"] == ["httpx.jsonl"]


def test_ingest_says_when_the_recon_bus_did_not_take_everything(tmp_path: Path, monkeypatch, capsys) -> None:
    def refuse(_args):
        raise SystemExit("no in-scope entries loaded for program 'demo'")

    monkeypatch.setattr(recon_ry, "promote_run", refuse)
    monkeypatch.setattr(recon_ry, "summarize_url_index", lambda _program: {})
    source = tmp_path / "source"
    source.mkdir()
    (source / "alive.txt").write_text("https://a.example\n", encoding="utf-8")
    argv = ["ingest", "demo", "--source", str(source), "--target", "a.example", "--root", str(tmp_path / "shared")]
    with pytest.raises(SystemExit, match="did not take all of them: no in-scope entries"):
        recon_ry.main(argv)
    manifest = json.loads(Path(capsys.readouterr().out.strip()).read_text(encoding="utf-8"))
    assert manifest["status"] == "partial"
    assert manifest["counts"]["alive_urls"] == 1


def test_ingest_keeps_secrets_and_bulky_dirs_out_of_shared(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(recon_ry, "promote_run", lambda _args: {"status": "ok", "appends": {}})
    monkeypatch.setattr(recon_ry, "summarize_url_index", lambda _program: {})
    marker = "SYNTHETIC-SECRET-VALUE"

    def fake_fetch(_source: str, destination: Path, _ssh_key: Path | None = None) -> None:
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "alive.txt").write_text("https://a.example\n", encoding="utf-8")
        (destination / "secrets.txt").write_text(f"{marker}-1\n{marker}-2\n", encoding="utf-8")
        (destination / "history" / "run1").mkdir(parents=True)
        (destination / "history" / "run1" / "secrets.txt").write_text(f"{marker}\n", encoding="utf-8")
        (destination / "eyewitness").mkdir()
        (destination / "eyewitness" / "shot.png").write_bytes(b"\x89PNG" * 10)

    monkeypatch.setattr(recon_ry, "fetch_remote_source", fake_fetch)
    shared = tmp_path / "shared"
    args = recon_ry.build_parser().parse_args(
        ["ingest", "demo", "--source", "ryushe@hoster:/home/ryushe/bounties/demo",
         "--target", "app.example", "--root", str(shared), "--work-dir", str(tmp_path / "work")]
    )
    manifest_path = recon_ry.ingest(args)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    stored = [p for p in shared.rglob("*") if p.is_file()]
    assert not any(p.name in {"secrets.txt", "shot.png"} or "history" in p.parts or "eyewitness" in p.parts for p in stored)
    assert not any(marker in p.read_text(encoding="utf-8", errors="ignore") for p in stored)
    kept = {r["name"]: r for r in manifest["kept_out_of_shared"]}
    assert kept["secrets.txt"]["lines"] == 2
    assert kept["secrets.txt"]["source"] == "ryushe@hoster:/home/ryushe/bounties/demo/secrets.txt"
    assert kept["history"]["files"] == 1
    assert kept["eyewitness"]["files"] == 1 and kept["eyewitness"]["bytes"] == 40
    assert all("fetched_copy" not in r for r in kept.values())
    assert manifest["counts"]["secrets"] == 2
    assert manifest["counts"]["parsed_records"] == 1


def test_remote_ingest_uses_unique_fetch_dir_and_cleans_on_failure(tmp_path: Path, monkeypatch) -> None:
    fetched_dirs: list[Path] = []

    def fake_fetch(_source: str, destination: Path, _ssh_key: Path | None = None) -> None:
        fetched_dirs.append(destination)
        destination.mkdir(parents=True, exist_ok=True)
        (destination / ".auth").mkdir()
        (destination / ".auth" / "recon-ry-auth.json").write_text("secret", encoding="utf-8")
        (destination / "alive.txt").write_text("https://a.example\n", encoding="utf-8")

    def fail_promotion(_args):
        raise RuntimeError("promotion failed")

    monkeypatch.setattr(recon_ry, "fetch_remote_source", fake_fetch)
    monkeypatch.setattr(recon_ry, "promote_run", fail_promotion)
    monkeypatch.setattr(recon_ry, "summarize_url_index", lambda _program: {})
    args = recon_ry.build_parser().parse_args(
        [
            "ingest",
            "demo",
            "--source",
            "ryushe@hoster:/home/ryushe/bounties/demo",
            "--target",
            "app.example",
            "--root",
            str(tmp_path / "shared"),
            "--work-dir",
            str(tmp_path / "fetch-work"),
        ]
    )

    manifest_path = recon_ry.ingest(args)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "partial"
    assert manifest["recon_bus_promotion"]["status"] == "partial_promotion_failed"

    assert len(fetched_dirs) == 1
    assert fetched_dirs[0].name.startswith("recon_ry_fetch_demo_")
    assert not fetched_dirs[0].exists()


def test_remote_ingest_keep_fetched_uses_per_run_dirs(tmp_path: Path, monkeypatch) -> None:
    fetched_dirs: list[Path] = []

    def fake_fetch(_source: str, destination: Path, _ssh_key: Path | None = None) -> None:
        fetched_dirs.append(destination)
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "alive.txt").write_text("https://a.example\n", encoding="utf-8")

    monkeypatch.setattr(recon_ry, "fetch_remote_source", fake_fetch)
    monkeypatch.setattr(recon_ry, "promote_run", lambda _args: {"status": "ok", "appends": {}})
    monkeypatch.setattr(recon_ry, "summarize_url_index", lambda _program: {})

    for _ in range(2):
        args = recon_ry.build_parser().parse_args(
            [
                "ingest",
                "demo",
                "--source",
                "ryushe@hoster:/home/ryushe/bounties/demo",
                "--target",
                "app.example",
                "--root",
                str(tmp_path / "shared"),
                "--work-dir",
                str(tmp_path / "fetch-work"),
                "--keep-fetched",
            ]
        )
        recon_ry.ingest(args)

    assert len(fetched_dirs) == 2
    assert fetched_dirs[0] != fetched_dirs[1]
    assert all(path.exists() for path in fetched_dirs)


def test_start_dry_run_uses_hoster_wrapper(capsys) -> None:
    parser = recon_ry.build_parser()
    args = parser.parse_args(
        [
            "start",
            "demo",
            "--url",
            "example.com",
            "--profile",
            "subs",
            "--dry-run",
            "--allow-unscoped",
        ]
    )

    recon_ry.start_remote(args)

    output = capsys.readouterr().out
    assert "$HOME/bin/recon-ry" in output
    assert "--subs" in output
    assert "--url" in output
    assert "example.com" in output
    assert "rate_limit.conf" in output
    assert "timeout=0" in output
    assert "default=2" in output
    assert "aggregating run into Recon Bus" in output
    assert "bbh --root" in output
    assert "bbh --print-command scripts/recon_bus.py" in output
    assert output.index("bbh --root") < output.index("nohup")
    assert "bbh scripts/recon_bus.py" in output
    assert "/home/ryushe/projects/bug_bounty_harness" not in output
    assert "promote-run" in output
    assert "--no-probe" in output
    assert "urls.txt" in output
    assert "wild.txt" in output
    assert 'export PATH="$HOME/go/bin:$HOME/.local/bin:$HOME/bin:/usr/local/bin:/usr/bin:/bin:$PATH"' in output


def test_wildcard_profiles_use_all_staged_roots_without_url_override(monkeypatch, capsys) -> None:
    class MultiRootScope:
        def __init__(self, program: str, strict: bool = True):
            self._entries = [
                SimpleNamespace(raw="*.first.example", entry_type="wildcard"),
                SimpleNamespace(raw="*.second.example", entry_type="wildcard"),
            ]
            self._out_of_scope = []

        def is_empty(self) -> bool:
            return False

        def validate_or_fail(self, _url: str) -> None:
            return None

    monkeypatch.setattr(recon_ry, "ScopeValidator", MultiRootScope)
    for profile in ("full", "subs", "fast"):
        args = recon_ry.build_parser().parse_args(
            ["start", "demo", "--url", "first.example", "--profile", profile, "--dry-run"]
        )
        recon_ry.start_remote(args)
        output = capsys.readouterr().out
        assert "first.example\nsecond.example\nRECONRY_WILD_TXT" in output
        command = next(line for line in output.splitlines() if '"$HOME/bin/recon-ry" recon ' in line)
        assert f"--{profile}" in command
        assert "--url" not in command
        assert "--scope-file" in command

    for profile in ("exact-urls", "urls"):
        args = recon_ry.build_parser().parse_args(
            ["start", "demo", "--url", "first.example", "--profile", profile, "--dry-run"]
        )
        recon_ry.start_remote(args)
        output = capsys.readouterr().out
        command = next(line for line in output.splitlines() if '"$HOME/bin/recon-ry" recon ' in line)
        assert "--url " in command and "first.example" in command
        assert "--scope-file" in command
        if profile == "exact-urls":
            assert "RECONRY_WILD_TXT'\nRECONRY_WILD_TXT" in output


def test_allow_unscoped_does_not_drop_saved_exclusion_filter(monkeypatch, capsys) -> None:
    class SavedScope:
        def __init__(self, program: str, strict: bool = True):
            self._entries = [
                SimpleNamespace(raw="*.first.example", entry_type="wildcard"),
                SimpleNamespace(raw="*.second.example", entry_type="wildcard"),
            ]
            self._out_of_scope = [
                SimpleNamespace(raw="*.blocked.first.example", entry_type="wildcard"),
            ]

        def is_empty(self) -> bool:
            return False

        def validate_or_fail(self, url: str) -> None:
            assert url == "first.example"

    monkeypatch.setattr(recon_ry, "ScopeValidator", SavedScope)
    args = recon_ry.build_parser().parse_args(
        ["start", "demo", "--url", "first.example", "--profile", "full", "--allow-unscoped", "--dry-run"]
    )
    recon_ry.start_remote(args)
    output = capsys.readouterr().out
    command = next(line for line in output.splitlines() if '"$HOME/bin/recon-ry" recon ' in line)
    assert "--url" not in command
    assert "--scope-file" in command
    assert "--out-scope-file" in command
    assert "*.blocked.first.example" in output


def test_wildcard_start_rejects_unrepresentable_saved_host_filter(monkeypatch, capsys) -> None:
    class SavedScope:
        def __init__(self, program: str, strict: bool = True):
            self._entries = [SimpleNamespace(raw="*.first.example", entry_type="wildcard")]
            self._out_of_scope = []

        def is_empty(self) -> bool:
            return False

        def validate_or_fail(self, url: str) -> None:
            assert url == "first.example"

    monkeypatch.setattr(recon_ry, "ScopeValidator", SavedScope)
    monkeypatch.setattr(recon_ry, "build_remote_scope_files", lambda _program, **_kwargs: ({}, ["unrepresentable"]))
    args = recon_ry.build_parser().parse_args(
        ["start", "demo", "--url", "first.example", "--profile", "full", "--allow-unscoped", "--dry-run"]
    )
    with pytest.raises(SystemExit, match="no usable host filter"):
        recon_ry.start_remote(args)
    assert "$HOME/bin/recon-ry" not in capsys.readouterr().out


def test_excluded_wildcard_roots_are_not_staged_as_roots(monkeypatch, capsys) -> None:
    class ExcludedRootScope:
        def __init__(self, program: str, strict: bool = True):
            self._entries = [
                SimpleNamespace(raw="*.first.example", entry_type="wildcard"),
                SimpleNamespace(raw="*.second.example", entry_type="wildcard"),
                SimpleNamespace(raw="*.sub.first.example", entry_type="wildcard"),
                SimpleNamespace(raw="*.leaf.second.example", entry_type="wildcard"),
            ]
            self._out_of_scope = [
                SimpleNamespace(raw="*.second.example", entry_type="wildcard"),
                SimpleNamespace(raw="*.sub.first.example", entry_type="wildcard"),
            ]

        def is_empty(self) -> bool:
            return False

        def validate_or_fail(self, _url: str) -> None:
            return None

    monkeypatch.setattr(recon_ry, "ScopeValidator", ExcludedRootScope)
    args = recon_ry.build_parser().parse_args(
        ["start", "demo", "--url", "first.example", "--profile", "subs", "--dry-run"]
    )
    recon_ry.start_remote(args)
    output = capsys.readouterr().out
    wild_body = output.split("RECONRY_WILD_TXT'\n", 1)[1].split("RECONRY_WILD_TXT", 1)[0]
    assert wild_body == "first.example\n"
    assert "--out-scope-file" in output


@pytest.mark.parametrize("profile", ["full", "subs", "fast", "urls"])
@pytest.mark.parametrize("allow_unscoped", [False, True])
def test_wildcard_profile_rejects_when_all_saved_wildcards_are_excluded(
    monkeypatch, capsys, profile, allow_unscoped
) -> None:
    class ExactHostAndExcludedWildcard:
        def __init__(self, program: str, strict: bool = True):
            self._entries = [
                SimpleNamespace(raw="first.example", entry_type="domain"),
                SimpleNamespace(raw="*.second.example", entry_type="wildcard"),
            ]
            self._out_of_scope = [SimpleNamespace(raw="*.second.example", entry_type="wildcard")]

        def is_empty(self) -> bool:
            return False

        def validate_or_fail(self, url: str) -> None:
            assert url == "first.example"

    monkeypatch.setattr(recon_ry, "ScopeValidator", ExactHostAndExcludedWildcard)
    flags = ["--allow-unscoped"] if allow_unscoped else []
    args = recon_ry.build_parser().parse_args(
        ["start", "demo", "--url", "first.example", "--profile", profile, "--dry-run", *flags]
    )
    with pytest.raises(SystemExit, match="no eligible wildcard roots"):
        recon_ry.start_remote(args)
    assert "$HOME/bin/recon-ry" not in capsys.readouterr().out


@pytest.mark.parametrize("profile", ["full", "subs", "fast", "urls", "params", "dork", "dir"])
@pytest.mark.parametrize("auth_args", [
    ["--header", "X-Test-Identity: synthetic"],
    ["--cookie", "sid=synthetic"],
    ["--auth", "blue"],
    ["--auth-seed-file", "/nonexistent/synthetic.json"],
])
def test_credentialed_start_rejects_non_exact_profile_before_staging(profile, auth_args, capsys) -> None:
    args = recon_ry.build_parser().parse_args(
        ["start", "demo", "--url", "first.example", "--profile", profile,
         "--dry-run", "--allow-unscoped", *auth_args]
    )
    with pytest.raises(SystemExit, match="exact-urls"):
        recon_ry.start_remote(args)
    assert "$HOME/bin/recon-ry" not in capsys.readouterr().out


def test_start_dry_run_uses_exact_urls_flag(capsys) -> None:
    parser = recon_ry.build_parser()
    args = parser.parse_args(
        [
            "start",
            "demo",
            "--url",
            "https://app.example.com",
            "--profile",
            "exact-urls",
            "--dry-run",
            "--allow-unscoped",
        ]
    )

    recon_ry.start_remote(args)

    output = capsys.readouterr().out
    assert '"$HOME/bin/recon-ry" recon --exact-urls' in output
    command = next(line for line in output.splitlines() if '"$HOME/bin/recon-ry" recon ' in line)
    assert "--url " in command and "https://app.example.com" in command
    assert "--full" not in output
    assert "--subs" not in output


def test_start_dry_run_uses_header_safe_exact_profile_for_manual_headers(capsys) -> None:
    parser = recon_ry.build_parser()
    args = parser.parse_args(
        [
            "start",
            "demo",
            "--url",
            "https://app.example.com",
            "--profile",
            "exact-urls",
            "--header",
            "X-Bugcrowd-Username: ryushe",
            "--dry-run",
            "--allow-unscoped",
        ]
    )

    recon_ry.start_remote(args)

    output = capsys.readouterr().out
    assert '"$HOME/bin/recon-ry" recon --profile exact-urls-header' in output
    assert '"$HOME/bin/recon-ry" recon --exact-urls' not in output
    assert '"header_names": [' in output
    assert "X-Bugcrowd-Username" in output


def test_queue_dry_run_uses_one_exact_url_at_a_time(tmp_path: Path, capsys) -> None:
    urls = tmp_path / "targets.txt"
    urls.write_text("https://one.example.com\nhttps://two.example.com/\n", encoding="utf-8")
    args = recon_ry.build_parser().parse_args(
        [
            "queue", "demo", "--url-file", str(urls), "--profile", "exact-urls", "--allow-unscoped", "--dry-run"
        ]
    )

    recon_ry.queue_remote(args)

    output = capsys.readouterr().out
    assert "queue_urls.txt" in output
    assert "timeout=0" in output
    assert "--exact-urls" in output
    assert "bbh --root" in output
    assert "bbh --print-command scripts/recon_bus.py" in output
    assert "bbh scripts/recon_bus.py" in output
    assert "promote-run" in output
    assert "/home/ryushe/projects/bug_bounty_harness/scripts/recon_bus.py" not in output
    assert output.index("bbh --root") < output.index("nohup")
    assert "one.example.com" in output
    assert "two.example.com" in output
    assert "while IFS= read -r target_url" in output


def test_queue_passes_the_saved_scope_to_every_run(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setattr(recon_ry.ScopeValidator, "SCOPES_BASE", tmp_path / "scopes")
    monkeypatch.setattr(recon_ry.ScopeValidator, "LEGACY_RECON_BASE", tmp_path / "legacy")
    (tmp_path / "scopes/synthetic").mkdir(parents=True)
    (tmp_path / "scopes/synthetic/in-scope.txt").write_text("*.example.test\n", encoding="utf-8")
    (tmp_path / "scopes/synthetic/out-of-scope.txt").write_text("*.dev.example.test\n", encoding="utf-8")
    urls, root = tmp_path / "queue.txt", tmp_path / "queue-root"
    urls.write_text("https://a.example.test/\nhttps://b.example.test/\n", encoding="utf-8")
    recon_ry.queue_remote(recon_ry.build_parser().parse_args(
        ["queue", "synthetic", "--url-file", str(urls), "--dry-run", "--remote-project", str(root)]))
    home = tmp_path / "home"
    (home / "bin").mkdir(parents=True)
    for name in ("recon-ry", "bbh"):
        (home / "bin" / name).write_text(f'#!/bin/sh\necho "{name} $*" >> {home}/calls\n')
        (home / "bin" / name).chmod(0o755)
    launch = capsys.readouterr().out.replace("printf 'pid=%s", "wait; printf 'pid=%s", 1)
    subprocess.run(["bash", "-c", launch], check=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                   env={"HOME": str(home), "PATH": f"{home / 'bin'}:/usr/bin:/bin"})
    runs = [line for line in (home / "calls").read_text().splitlines() if line.startswith("recon-ry recon")]
    assert len(runs) == 2
    for line in runs:
        assert f"--scope-file {root}/_scope/in-scope-hosts.txt --out-scope-file {root}/_scope/out-of-scope-hosts.txt" in line
    assert (root / "_scope/in-scope-hosts.txt").read_text().splitlines()[1:] == ["*.example.test"]
    # Recon-Ry reads "*.x" as subdomains only, so the base is written as well.
    assert (root / "_scope/out-of-scope-hosts.txt").read_text().splitlines()[1:] == ["*.dev.example.test", "dev.example.test"]


@pytest.mark.parametrize("asked,used", [([], "default=1"), (["--rate-limit-rps", "0.5"], "default=0.5"),
                                        (["--rate-limit-rps", "8"], "default=1")])
def test_launch_never_goes_over_the_programs_own_rate(tmp_path: Path, monkeypatch, capsys, asked, used) -> None:
    monkeypatch.setattr(recon_ry.bus, "SHARED_BASE", tmp_path)
    (tmp_path / "synthetic/web").mkdir(parents=True)
    (tmp_path / "synthetic/web/rate_limit.conf").write_text("default=1\n", encoding="utf-8")
    urls = tmp_path / "queue.txt"
    urls.write_text("https://a.example.test/\n", encoding="utf-8")
    args = recon_ry.build_parser().parse_args(
        ["queue", "synthetic", "--url-file", str(urls), "--allow-unscoped", "--dry-run", *asked])
    recon_ry.queue_remote(args)
    assert used in capsys.readouterr().out.splitlines()


def test_queue_worker_reaches_every_host_after_failures_and_stdin_readers(tmp_path: Path, capsys) -> None:
    """Run the generated worker against stub tools: one drains stdin, one host fails, one promotion fails."""
    urls = tmp_path / "queue.txt"
    urls.write_text("".join(f"https://{name}.example.test/\n" for name in ("a", "b", "c", "d")))
    args = recon_ry.build_parser().parse_args([
        "queue", "synthetic", "--url-file", str(urls), "--allow-unscoped", "--dry-run",
        "--remote-project", str(tmp_path / "queue-root"),
    ])
    recon_ry.queue_remote(args)
    command = capsys.readouterr().out
    home = tmp_path / "remote-home"
    (home / "bin").mkdir(parents=True)
    calls = home / "calls"
    stubs = {
        "recon-ry": f'cat >/dev/null; echo "recon $*" >> {calls}; case "$*" in *https://b.*) exit 4;; esac',
        "bbh": f'cat >/dev/null; echo "bbh $*" >> {calls}; case "$*" in *promote-run*https-c.*) exit 1;; esac',
    }
    for name, body in stubs.items():
        (home / "bin" / name).write_text(f"#!/bin/sh\n{body}\n")
        (home / "bin" / name).chmod(0o755)
    # The launcher backgrounds the worker; wait for it so the log is complete.
    launch = command.replace("printf 'pid=%s", "wait; printf 'pid=%s", 1)
    subprocess.run(["bash", "-c", launch], check=True, stdin=subprocess.DEVNULL, capture_output=True, timeout=60,
                   env={"HOME": str(home), "PATH": f"{home / 'bin'}:/usr/bin:/bin"})
    log = next((home / "recon-ry-logs").glob("synthetic-exact-url-queue-*.log")).read_text()
    lines = [line.split(" log=")[0] for line in log.splitlines()]
    assert lines == [
        "completed target=https://a.example.test/",
        "failed target=https://b.example.test/ step=recon exit=4",
        "failed target=https://c.example.test/ step=promotion exit=1",
        "completed target=https://d.example.test/",
        "queue finished: 2 of 4 completed, failed: https://b.example.test/ https://c.example.test/",
    ]
    assert calls.read_text().count("recon recon") == 4


@pytest.mark.parametrize("auth_args", [
    ["--header", "Authorization: Bearer synthetic"],
    ["--auth-header", "X-Test-Identity: synthetic"],
    ["--cookie", "sid=synthetic"],
    ["--auth", "blue"],
    ["--auth-seed-file", "/nonexistent/synthetic.json"],
])
def test_queue_rejects_shared_auth_before_resolving_or_staging(tmp_path: Path, auth_args, capsys) -> None:
    urls = tmp_path / "targets.txt"
    urls.write_text("https://first.example\nhttps://second.example\n", encoding="utf-8")
    args = recon_ry.build_parser().parse_args(
        ["queue", "demo", "--url-file", str(urls), "--profile", "exact-urls",
         "--allow-unscoped", "--dry-run", *auth_args]
    )
    with pytest.raises(SystemExit, match="single-host start"):
        recon_ry.queue_remote(args)
    assert "$HOME/bin/recon-ry" not in capsys.readouterr().out


def test_start_and_queue_timeout_default_to_unlimited() -> None:
    parser = recon_ry.build_parser()
    start = parser.parse_args(["start", "demo", "--url", "https://example.com"])
    queue = parser.parse_args(["queue", "demo", "--url-file", "/tmp/targets.txt"])

    assert start.timeout == 0
    assert queue.timeout == 0


def test_start_full_fails_closed_when_scope_has_no_wildcards(monkeypatch) -> None:
    class ExactOnlyScope:
        def __init__(self, program: str, strict: bool = True):
            self._entries = [SimpleNamespace(raw="api.example.com", entry_type="domain")]

        def is_empty(self) -> bool:
            return False

        def validate_or_fail(self, _url: str) -> None:
            return None

    monkeypatch.setattr(recon_ry, "ScopeValidator", ExactOnlyScope)
    args = recon_ry.build_parser().parse_args(
        ["start", "demo", "--url", "https://api.example.com", "--profile", "full", "--dry-run"]
    )

    try:
        recon_ry.start_remote(args)
    except SystemExit as exc:
        assert "no wildcard targets" in str(exc)
    else:
        raise AssertionError("expected full profile to reject exact-only scope")


def test_start_dry_run_stages_manual_auth_without_leaking_values(capsys) -> None:
    parser = recon_ry.build_parser()
    args = parser.parse_args(
        [
            "start",
            "demo",
            "--url",
            "https://example.com",
            "--profile",
            "exact-urls",
            "--dry-run",
            "--allow-unscoped",
            "--auth-header",
            "Authorization: Bearer SECRET_TOKEN",
            "--cookie",
            "sid=SECRET_COOKIE",
        ]
    )

    recon_ry.start_remote(args)

    output = capsys.readouterr().out
    assert "--auth-seed" in output
    assert "/home/ryushe/bounties/demo/.auth/recon-ry-auth.json" in output
    assert "nohup env RECON_RY_AUTH_SEED" in output
    assert "RECON_RY_AUTH_HOST" in output
    assert "bash -c" in output
    assert '"redacted": true' in output
    assert "SECRET_TOKEN" not in output
    assert "SECRET_COOKIE" not in output


def test_start_dry_run_custom_headers_isolate_saved_scope_seeds(monkeypatch, capsys) -> None:
    monkeypatch.setattr(
        recon_ry,
        "build_remote_seed_files",
        lambda *_args, **_kwargs: {
            "urls.txt": "https://example.com\nhttps://api.example.com\n",
            "wild.txt": "example.com\nsecond.example\n",
        },
    )
    parser = recon_ry.build_parser()
    args = parser.parse_args(
        [
            "start", "demo", "--url", "https://example.com", "--profile", "exact-urls",
            "--dry-run", "--allow-unscoped", "--header", "Authorization: Bearer ***",
            "--header", "X-Program-Researcher: ryushe",
        ]
    )

    recon_ry.start_remote(args)

    output = capsys.readouterr().out
    assert "https://example.com" in output
    assert "https://api.example.com" not in output
    assert "second.example" not in output
    assert "cat > '/home/ryushe/bounties/demo/wild.txt'" in output
    assert "'RECONRY_WILD_TXT'\nRECONRY_WILD_TXT" in output
    command = next(line for line in output.splitlines() if '"$HOME/bin/recon-ry" recon ' in line)
    assert "--url " in command and "https://example.com" in command
    assert "Authorization" in output
    assert "X-Program-Researcher" in output


def test_legacy_auth_header_alias_remains_supported() -> None:
    parser = recon_ry.build_parser()
    args = parser.parse_args(
        ["start", "demo", "--url", "https://example.com", "--auth-header", "Authorization: Bearer ***"]
    )
    assert args.header == ["Authorization: Bearer ***"]


def test_start_dry_run_uses_explicit_auth_seed_metadata_only(tmp_path: Path, capsys) -> None:
    seed = tmp_path / "auth.json"
    seed.write_text(
        json.dumps(
            {
                "account_label": "blue",
                "session_source": "test",
                "cookies": [{"name": "sid", "value": "SECRET_COOKIE", "url": "https://example.com"}],
                "headers": {"Authorization": "Bearer SECRET_TOKEN"},
            }
        ),
        encoding="utf-8",
    )
    seed.chmod(0o600)
    parser = recon_ry.build_parser()
    args = parser.parse_args(
        [
            "start",
            "demo",
            "--url",
            "https://example.com",
            "--profile",
            "exact-urls",
            "--dry-run",
            "--allow-unscoped",
            "--auth-seed-file",
            str(seed),
        ]
    )

    recon_ry.start_remote(args)

    output = capsys.readouterr().out
    assert '"cookie_count": 1' in output
    assert "Authorization" in output
    assert "SECRET_TOKEN" not in output
    assert "SECRET_COOKIE" not in output


def test_live_auth_staging_uses_stdin_not_ssh_argv(monkeypatch) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(recon_ry.subprocess, "run", fake_run)
    args = SimpleNamespace(remote="ryushe@hoster", ssh_key="/tmp/key", dry_run=False)
    seed = {
        "headers": {"Authorization": "Bearer SECRET_TOKEN"},
        "cookies": [{"name": "sid", "value": "SECRET_COOKIE", "url": "https://example.com"}],
    }

    path = recon_ry.stage_remote_auth_seed(args, "/home/ryushe/bounties/demo", seed, {"status": "enabled"})

    assert path == "/home/ryushe/bounties/demo/.auth/recon-ry-auth.json"
    assert calls
    command, kwargs = calls[0]
    assert "SECRET_TOKEN" not in " ".join(command)
    assert "SECRET_COOKIE" not in " ".join(command)
    assert "SECRET_TOKEN" in kwargs["input"]
    assert "SECRET_COOKIE" in kwargs["input"]


def test_build_remote_seed_files_uses_saved_scope(monkeypatch) -> None:
    class DemoScope:
        def __init__(self, program: str, strict: bool = True):
            self.program = program
            self.strict = strict
            self._entries = [
                SimpleNamespace(raw="*.example.com", entry_type="wildcard"),
                SimpleNamespace(raw="api.example.com", entry_type="domain"),
                SimpleNamespace(raw="app.example.com", entry_type="domain"),
            ]

        def is_empty(self) -> bool:
            return False

        def validate_or_fail(self, url: str) -> None:
            assert url == "example.com"

    monkeypatch.setattr(recon_ry, "ScopeValidator", DemoScope)

    files = recon_ry.build_remote_seed_files("demo", "example.com")

    assert files["urls.txt"] == "example.com\napi.example.com\napp.example.com\n"
    assert "url.txt" not in files
    assert files["wild.txt"] == "example.com\n"


def test_optional_saved_hosts_pass_start_guard_and_match_recon_files(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(recon_ry.ScopeValidator, "SCOPES_BASE", tmp_path)
    monkeypatch.setattr(recon_ry.ScopeValidator, "LEGACY_RECON_BASE", tmp_path / "legacy")
    scope_dir = tmp_path / "synthetic"
    scope_dir.mkdir()
    (scope_dir / "in-scope.txt").write_text("api(-eu1)?.example.com\n*.site(-eu1)?.example.net\n")

    for host in ("api.example.com", "api-eu1.example.com", "sub.site.example.net", "sub.site-eu1.example.net"):
        recon_ry.validate_start_scope("synthetic", host)
    with pytest.raises(SystemExit):
        recon_ry.validate_start_scope("synthetic", "unrelated.example.com")
    seeds = recon_ry.build_remote_seed_files("synthetic", "api.example.com")
    scopes, deferred = recon_ry.build_remote_scope_files("synthetic")
    assert "api-eu1.example.com\n" in seeds["urls.txt"]
    assert "site-eu1.example.net\n" in seeds["wild.txt"]
    assert "*.site-eu1.example.net\n" in scopes["_scope/in-scope-hosts.txt"]
    assert deferred == []


def test_validate_start_scope_fails_closed_when_no_scope(monkeypatch) -> None:
    class EmptyScope:
        def __init__(self, program: str, strict: bool = True):
            self.program = program
            self.strict = strict
            self._entries = []

        def is_empty(self) -> bool:
            return True

    monkeypatch.setattr(recon_ry, "ScopeValidator", EmptyScope)

    try:
        recon_ry.validate_start_scope("demo", "https://example.com")
    except SystemExit as exc:
        assert "No saved scope" in str(exc)
    else:
        raise AssertionError("expected fail-closed SystemExit")


def test_validate_start_scope_rejects_out_of_scope(monkeypatch) -> None:
    class DemoScope:
        def __init__(self, program: str, strict: bool = True):
            self.program = program
            self.strict = strict
            self._entries = []

        def is_empty(self) -> bool:
            return False

        def validate_or_fail(self, url: str) -> None:
            raise recon_ry.OutOfScopeError("out of scope")

    monkeypatch.setattr(recon_ry, "ScopeValidator", DemoScope)

    try:
        recon_ry.validate_start_scope("demo", "https://evil.example")
    except SystemExit as exc:
        assert "out of scope" in str(exc)
    else:
        raise AssertionError("expected out-of-scope SystemExit")
