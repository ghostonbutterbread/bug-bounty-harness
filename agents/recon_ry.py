"""Wrapper and ingest helper for Ryushe's recon-ry tool."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

_AGENT_DIR = Path(__file__).resolve().parent
if str(_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(_AGENT_DIR))



from bounty_core.recon import start_run, write_manifest

import url_ingest
from scope_validator import OutOfScopeError, ScopeValidator, _ScopeEntry, _extract_host
from scope_seed_files import clean_scope_value, recon_scope_file_lines, recon_seed_lines
from recon import bus
from recon_store import summarize_url_index
from recon.promote_run import promote_run


DEFAULT_REMOTE = "ryushe@hoster"
DEFAULT_SSH_KEY = Path.home() / ".ssh" / "hoster"
# Interpolated inside double quotes so the remote shell expands $HOME. A
# non-interactive ssh command gets a bare PATH without ~/.local/bin or ~/bin,
# so shell-quoting this constant left "$HOME" literal and every bbh call on the
# remote failed with "bbh: command not found". Safe to leave unquoted: it is a
# fixed constant, never built from user or program input.
REMOTE_RECON_PATH = "$HOME/go/bin:$HOME/.local/bin:$HOME/bin:/usr/local/bin:/usr/bin:/bin"
# Small result lists copied once into the canonical run's parsed/ directory.
TOP_LEVEL_ARTIFACTS = (
    "alive.txt",
    "hosts.txt",
    "urls.txt",
    "wild.txt",
    "ports.txt",
    "naabu.jsonl",
    "dirs.txt",
    "params_raw.txt",
    "params.txt",
    "jsfiles.txt",
    "dorks.txt",
    "rate_limit.conf",
)
# Flat status-partitioned URL lists; promote_run reads them as the dir queue.
DIR_ARTIFACTS = ("dirs_status",)
# Never copied into the canonical run, which lives in synced ~/Shared storage.
# The manifest records each one's size and its source location instead.
KEPT_OUT_ARTIFACTS = {
    "secrets.txt": "secret-bearing; kept out of synced Shared storage",
    "history": "bulky prior-run snapshots that can hold secrets; read in place",
    "eyewitness": "bulky screenshots and page captures; read in place",
}
AUTH_RESOLVER = Path(__file__).resolve().parents[1] / "skills" / "account-management" / "scripts" / "auth_resolver.py"


def safe_slug(value: str, *, default: str = "target") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", str(value or "").strip()).strip("._-")
    return cleaned or default


def line_count(path: Path) -> int:
    if not path.is_file():
        return 0
    with path.open("r", encoding="utf-8", errors="ignore") as handle:
        return sum(1 for line in handle if line.strip())


def copy_if_present(source: Path, destination: Path, copied: list[Path]) -> None:
    if not source.exists():
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    if source.is_dir():
        if destination.exists():
            shutil.rmtree(destination)
        shutil.copytree(source, destination, symlinks=False)
    else:
        shutil.copy2(source, destination)
    copied.append(destination)


def kept_out_record(source_dir: Path, name: str, source_location: str) -> dict | None:
    """Describe a kept-out artifact by size and location, never by content."""
    path = source_dir / name
    if not path.exists():
        return None
    record: dict = {
        "name": name,
        "reason": KEPT_OUT_ARTIFACTS[name],
        "source": f"{source_location.rstrip('/')}/{name}",
    }
    if path.is_dir():
        files = [item for item in path.rglob("*") if item.is_file()]
        record["files"] = len(files)
        record["bytes"] = sum(item.stat().st_size for item in files)
    else:
        record["lines"] = line_count(path)
    return record


def copy_recon_outputs(
    source_dir: Path, parsed_dir: Path, *, source_location: str | None = None
) -> tuple[list[Path], list[dict]]:
    """Copy small results into parsed/ once; record secret-bearing or bulky ones."""
    parsed_files: list[Path] = []
    for name in (*TOP_LEVEL_ARTIFACTS, *DIR_ARTIFACTS):
        copy_if_present(source_dir / name, parsed_dir / name, parsed_files)
    location = source_location or str(source_dir)
    kept_out = [
        record
        for name in KEPT_OUT_ARTIFACTS
        if (record := kept_out_record(source_dir, name, location)) is not None
    ]
    return parsed_files, kept_out


def not_copied(source_dir: Path) -> list[str]:
    """Top-level result files that ingest leaves behind, so the manifest can name them."""
    known = {*TOP_LEVEL_ARTIFACTS, *KEPT_OUT_ARTIFACTS}
    return sorted(path.name for path in source_dir.iterdir()
                  if path.is_file() and path.name not in known and not path.name.startswith(".") and path.stat().st_size)


def index_summary(program: str, shared_base: str | None) -> dict:
    """The URL index of the store this ingest wrote to."""
    original = url_ingest.SHARED_BASE
    if shared_base:
        url_ingest.SHARED_BASE = Path(shared_base)
    try:
        return summarize_url_index(program)
    finally:
        url_ingest.SHARED_BASE = original


def build_counts(parsed_dir: Path, *, secrets: int = 0) -> dict[str, int]:
    counts = {
        "raw_records": 0,
        "parsed_records": 0,
        "promotion_candidates": 0,
        "promoted_findings": 0,
        "alive_urls": line_count(parsed_dir / "alive.txt"),
        "hosts": line_count(parsed_dir / "hosts.txt"),
        "seed_urls": line_count(parsed_dir / "urls.txt"),
        "params": line_count(parsed_dir / "params.txt"),
        "raw_params": line_count(parsed_dir / "params_raw.txt"),
        "js_files": line_count(parsed_dir / "jsfiles.txt"),
        # Counted at the source; secrets.txt itself is never copied here.
        "secrets": secrets,
        "dorks": line_count(parsed_dir / "dorks.txt"),
    }
    counts["parsed_records"] = sum(
        counts[key]
        for key in ("alive_urls", "hosts", "seed_urls", "params", "raw_params", "js_files", "dorks")
    )
    counts["raw_records"] = counts["parsed_records"]
    return counts


def is_remote_source(source: str) -> bool:
    return ":" in source and not source.startswith("/") and not source.startswith("./")


def fetch_remote_source(source: str, destination: Path, ssh_key: Path | None = None) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    ssh_key_args = ["-i", str(ssh_key)] if ssh_key else []
    if shutil.which("rsync"):
        ssh = "ssh " + " ".join(ssh_key_args) if ssh_key_args else "ssh"
        subprocess.run(
            ["rsync", "-a", "--exclude", ".auth/", "-e", ssh, source.rstrip("/") + "/", str(destination) + "/"],
            check=True,
        )
        return
    subprocess.run(["scp", "-r", *ssh_key_args, source.rstrip("/"), str(destination)], check=True)
    shutil.rmtree(destination / ".auth", ignore_errors=True)


def ingest(args: argparse.Namespace) -> Path:
    source = str(args.source)
    source_label = source
    temp_remote_dir: Path | None = None
    try:
        if is_remote_source(source):
            work_dir = Path(args.work_dir).expanduser()
            work_dir.mkdir(parents=True, exist_ok=True)
            temp_remote_dir = Path(
                tempfile.mkdtemp(prefix=f"recon_ry_fetch_{safe_slug(args.program)}_", dir=str(work_dir))
            )
            fetch_remote_source(source, temp_remote_dir, Path(args.ssh_key).expanduser() if args.ssh_key else None)
            source_dir = temp_remote_dir
        else:
            source_dir = Path(source).expanduser().resolve(strict=True)

        if not source_dir.is_dir():
            raise NotADirectoryError(f"source is not a directory: {source_dir}")

        target = args.target or Path(source.rstrip("/")).name or args.program
        run = start_run(
            tool="recon-ry",
            target=safe_slug(target),
            program=args.program,
            family=args.family,
            lane=args.lane,
            root_override=args.root,
        )
        run.command_path.write_text(
            f"ingest source={source_label}\n",
            encoding="utf-8",
        )
        run.stdout_path.write_text("", encoding="utf-8")
        run.stderr_path.write_text("", encoding="utf-8")
        (run.raw_dir / "source_path.txt").write_text(source_label + "\n", encoding="utf-8")

        parsed_files, kept_out = copy_recon_outputs(
            source_dir, run.parsed_dir, source_location=source_label if temp_remote_dir else None
        )
        if temp_remote_dir and args.keep_fetched:
            for record in kept_out:
                record["fetched_copy"] = str(temp_remote_dir / record["name"])
        # The Recon Bus keeps web programs in <root>/web_bounty, like the run above.
        shared_base = str(run.layout.lane_root.parents[2] / "web_bounty") if args.root else None
        try:
            promotion = promote_run(
                argparse.Namespace(
                    program=args.program,
                    run_root=str(run.parsed_dir),
                    run_id=run.run_id,
                    shared_base=shared_base,
                    no_index=False,
                    probe_urls=True,
                    httpx_bin=None,
                )
            )
        except (Exception, SystemExit) as exc:
            promotion = {"status": "partial_promotion_failed", "error": str(exc)}
        manifest = {
            "status": "ok" if promotion.get("status") in {"ok", "nothing_to_promote"} else "partial",
            "finished_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "exit_code": 0,
            "source": source_label,
            "mode": "ingest",
            "raw_files": [str(run.raw_dir / "source_path.txt")],
            "parsed_files": [str(path) for path in parsed_files],
            "kept_out_of_shared": kept_out,
            "not_copied": not_copied(source_dir),
            "recon_bus_promotion": promotion,
            "url_index_summary": index_summary(args.program, shared_base),
            "counts": build_counts(
                run.parsed_dir,
                secrets=next((r.get("lines", 0) for r in kept_out if r["name"] == "secrets.txt"), 0),
            ),
            "promoted_finding_ids": [],
            "promotion_policy": "No automatic ledger promotion. Recon artifacts are stored for later review.",
        }
        return write_manifest(run, manifest)
    finally:
        if temp_remote_dir and not args.keep_fetched:
            shutil.rmtree(temp_remote_dir, ignore_errors=True)


def ingest_command(args: argparse.Namespace) -> None:
    manifest_path = ingest(args)
    print(manifest_path)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    promotion = manifest.get("recon_bus_promotion") or {}
    if manifest["status"] != "ok":
        raise SystemExit(
            "Recon-Ry outputs were saved, but the Recon Bus did not take all of them: "
            f"{promotion.get('error') or promotion.get('failed_appends')}"
        )


def ssh_command(remote: str, ssh_key: Path | None, command: str) -> list[str]:
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"]
    if ssh_key:
        cmd.extend(["-i", str(ssh_key)])
    cmd.extend([remote, command])
    return cmd


def validate_recon_scope_containment(validator: ScopeValidator) -> None:
    """Refuse saved origin/path restrictions that host filters cannot enforce."""
    # Prose lines are skipped by the matcher, and exclusion lines that mix
    # rules with prose keep only the rules; both are scope text a host filter
    # may not represent, so a launch refuses rather than proceed past them.
    for kind, line in [*getattr(validator, "skipped_scope_lines", []), *getattr(validator, "lossy_scope_lines", [])]:
        raise SystemExit(
            f"Recon-Ry refused: saved scope {kind} is invalid or unrepresentable "
            f"({line}); correct or review it before launch."
        )
    for kind, entries in (("grant", validator._entries), ("exclusion", getattr(validator, "_out_of_scope", []))):
        for entry in entries:
            raw = str(getattr(entry, "raw", "")).split("#", 1)[0].strip()
            if not raw:
                continue
            restricted = "://" in raw or "?" in raw
            if not restricted and "/" in raw:
                try:
                    ip_network(raw, strict=False)
                except ValueError:
                    restricted = True
            if not restricted and ":" in raw and "/" not in raw:
                try:
                    ip_address(raw.strip("[]"))
                except ValueError:
                    restricted = True
            if restricted:
                raise SystemExit(
                    f"Recon-Ry refused: saved scope {kind} has an origin, port or path restriction "
                    f"({raw}); host filters do not provide request-level containment for redirects, "
                    "subresources and nested tools. Active coverage is deferred; use a separately "
                    "verified request-contained method for the restricted scope."
                )
            _, deferred = recon_scope_file_lines([raw])
            if deferred or _ScopeEntry(raw).has_invalid_authority():
                raise SystemExit(
                    f"Recon-Ry refused: saved scope {kind} is invalid or unrepresentable "
                    f"({raw}); correct or review it before launch."
                )


def _scope_signature(validator: ScopeValidator) -> tuple[tuple[str, ...], tuple[str, ...]]:
    return tuple(str(entry.raw) for entry in validator._entries), tuple(
        str(entry.raw) for entry in getattr(validator, "_out_of_scope", [])
    )


def _load_recon_scope(program: str, url: str | None = None, *, allow_unscoped: bool = False, expected_scope: tuple | None = None) -> ScopeValidator:
    """Check each loaded scope and reject changes during launch preparation."""
    validator = ScopeValidator(program=program, strict=True)
    validate_recon_scope_containment(validator)
    if expected_scope is not None and _scope_signature(validator) != expected_scope:
        raise SystemExit("Recon-Ry refused: saved scope changed during launch preparation; retry after reviewing scope.")
    if url is None:
        return validator
    if validator.is_empty():
        if allow_unscoped:
            # An unscoped run has no generated scope filters. Refuse even unrelated exclusions: nested tools or
            # discovered hosts could otherwise reach them unfiltered.
            if getattr(validator, "_out_of_scope", []):
                raise SystemExit(
                    "Recon-Ry refused: saved exclusions exist but no grants are loaded; "
                    "--allow-unscoped cannot enforce those exclusions. Load the saved "
                    "scope or use a separately verified request-contained method."
                )
            return validator
        raise SystemExit(
            f"No saved scope is loaded for {program!r}. Run /pullscope first or pass "
            "--allow-unscoped only after Ryushe explicitly approves this target."
        )
    try:
        validator.validate_or_fail(url)
    except OutOfScopeError as exc:
        raise SystemExit(str(exc)) from exc
    return validator


def validate_start_scope(program: str, url: str, *, allow_unscoped: bool = False) -> None:
    _load_recon_scope(program, url, allow_unscoped=allow_unscoped)


def validate_profile_scope(program: str, profile: str, *, url: str | None = None, allow_unscoped: bool = False, expected_scope: tuple | None = None) -> None:
    """Reject wildcard-dependent profiles when published scope has exact URLs only."""
    if profile not in {"full", "snap", "subs", "fast", "urls"}:
        return
    validator = _load_recon_scope(program, url, allow_unscoped=allow_unscoped, expected_scope=expected_scope)
    if validator.is_empty():
        return
    has_wildcard = any(
        getattr(entry, "entry_type", "") == "wildcard"
        or clean_scope_value(getattr(entry, "raw", "")).startswith("*.")
        for entry in getattr(validator, "_entries", [])
    )
    if not has_wildcard:
        raise SystemExit(
            f"Profile {profile!r} requires wildcard targets, but {program!r} has no wildcard targets. "
            "Use --profile exact-urls for exact URL-only scope."
        )


def build_remote_seed_files(program: str, seed_url: str, *, allow_unscoped: bool = False, expected_scope: tuple | None = None) -> dict[str, str]:
    """Build recon-ry project seed files from saved scope plus the requested seed URL."""
    domains: list[str] = []
    urls: list[str] = [seed_url]
    validator = _load_recon_scope(program, seed_url, allow_unscoped=allow_unscoped, expected_scope=expected_scope)
    if not validator.is_empty():
        # A wildcard exclusion covering a whole root must not become an enum
        # input merely because the inclusive scope also lists that root.
        denied_lines, _ = recon_scope_file_lines([
            getattr(entry, "raw", "") for entry in getattr(validator, "_out_of_scope", [])
        ])
        denied_roots = [line[2:] for line in denied_lines if line.startswith("*.")]
        for entry in getattr(validator, "_entries", []):
            raw = clean_scope_value(getattr(entry, "raw", "")).removesuffix(".")
            if not raw:
                continue
            if raw.startswith("*.") and any(
                raw[2:].lower() == denied or raw[2:].lower().endswith("." + denied)
                for denied in denied_roots
            ):
                continue
            if not raw.startswith("*.") and any(
                _ScopeEntry(denied.raw).matches(raw, exclusion=True)
                for denied in getattr(validator, "_out_of_scope", [])
            ):
                continue
            if getattr(entry, "entry_type", "") == "url_pattern" or raw.startswith(("http://", "https://")):
                urls.append(raw)
            else:
                domains.append(raw)

    url_lines, wild_lines = recon_seed_lines(domains, urls)
    return {
        "urls.txt": "\n".join(url_lines) + ("\n" if url_lines else ""),
        "wild.txt": "\n".join(wild_lines) + ("\n" if wild_lines else ""),
    }


def build_remote_scope_files(program: str, *, url: str | None = None, allow_unscoped: bool = False, expected_scope: tuple | None = None) -> tuple[dict[str, str], list[str]]:
    """Build recon-ry --scope-file/--out-scope-file bodies from saved scope.

    Returns ``({filename: body}, deferred)``. A saved origin, port or path
    restriction is refused before conversion; the host-granular filter cannot
    express it. An empty mapping means saved scope yielded no usable hosts.
    """
    validator = _load_recon_scope(program, url, allow_unscoped=allow_unscoped, expected_scope=expected_scope)
    if validator.is_empty():
        return {}, []

    in_scope = [getattr(e, "raw", "") for e in getattr(validator, "_entries", [])]
    out_of_scope = [getattr(e, "raw", "") for e in getattr(validator, "_out_of_scope", [])]
    allow_lines, deferred = recon_scope_file_lines(in_scope)
    deny_lines, _ = recon_scope_file_lines(out_of_scope)
    # Saved "*.x" also excludes x itself; Recon-Ry's "*.x" is subdomains only.
    deny_lines = sorted({*deny_lines, *(line[2:] for line in deny_lines if line.startswith("*."))})
    if not allow_lines:
        return {}, deferred

    header = f"# Generated by the Ghost recon-ry wrapper from saved {program} scope.\n"
    files = {
        "_scope/in-scope-hosts.txt": header + "\n".join(sorted(allow_lines)) + "\n",
    }
    if deny_lines:
        files["_scope/out-of-scope-hosts.txt"] = header + "\n".join(sorted(deny_lines)) + "\n"
    return files, deferred


def launch_rate(program: str, requested: float) -> float:
    """The requested rate, or the program's own limit when that is lower."""
    published = bus.published_rps(program)
    if published is None or requested <= published:
        return requested
    print(f"rate: {program} allows {published:g} requests/s; using that instead of {requested:g}", file=sys.stderr)
    return published


def rate_limit_conf_body(rate_limit_rps: float, timeout: int) -> str:
    rate = max(float(rate_limit_rps), 0.1)
    timeout = max(int(timeout), 0)
    lines = [
        "# rate_limit.conf - generated by Ghost recon-ry wrapper",
        f"# Values are requests per second. Generated: {datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')}",
        f"timeout={timeout}",
        "",
        f"default={rate:g}",
        "",
    ]
    for tool in [
        "subfinder",
        "assetfinder",
        "amass",
        "katana",
        "hakrawler",
        "waybackurls",
        "gau",
        "httpx",
        "nuclei",
        "ffuf",
    ]:
        lines.append(f"{tool}={rate:g}")
    return "\n".join(lines) + "\n"


def validate_launch_target(target: str):
    """Reject destinations the host-oriented downstream tool cannot represent.

    This validates input only; it does not confine subsequent requests.
    Bare host/path inputs retain the queue's existing HTTPS interpretation.
    """
    launch_target = target if "://" in target else f"https://{target}"
    if "\\" in launch_target or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in launch_target):
        raise SystemExit(f"Invalid URL: {target}")
    try:
        parsed = urlparse(launch_target)
        port = parsed.port
    except ValueError as exc:
        raise SystemExit(f"Invalid port or URL: {target}") from exc
    if parsed.netloc.endswith(":") or port == 0:
        raise SystemExit(f"Invalid port: {target}")
    if not parsed.hostname or parsed.scheme not in {"http", "https"} or parsed.username is not None:
        raise SystemExit(f"Invalid URL: {target}")
    if not _extract_host(launch_target):
        # A malformed bracket/port spelling is not a safe authority either.
        raise SystemExit(f"Invalid port or URL: {target}")
    if port is not None and port != {"http": 80, "https": 443}[parsed.scheme]:
        raise SystemExit(f"Recon-Ry cannot safely run a non-default port: {target}")
    return launch_target, parsed


def start_remote(args: argparse.Namespace) -> None:
    validate_launch_target(args.url)
    initial = _load_recon_scope(args.program, args.url, allow_unscoped=args.allow_unscoped)
    expected_scope = _scope_signature(initial)
    validate_profile_scope(args.program, args.profile, url=args.url, allow_unscoped=args.allow_unscoped, expected_scope=expected_scope)
    # Recon-Ry's non-exact profiles can discover sibling hosts. Their manual
    # headers are not gated by RECON_RY_AUTH_HOST, so a single URL seed is not
    # sufficient to constrain credential delivery.
    credential_material = bool(args.auth or args.auth_seed_file or args.header or args.cookie)
    if credential_material and args.profile != "exact-urls":
        raise SystemExit("credentialed recon requires --profile exact-urls; wider profiles can send headers to discovered hosts")
    project_dir = args.remote_project or f"/home/ryushe/bounties/{safe_slug(args.program)}"
    url_part = f" --url {shell_quote(args.url)}" if args.url else ""
    verbose = " -vv" if args.very_verbose else " -v"
    rate_conf = rate_limit_conf_body(launch_rate(args.program, args.rate_limit_rps), args.timeout)
    seed_files = build_remote_seed_files(args.program, args.url, allow_unscoped=args.allow_unscoped, expected_scope=expected_scope)
    if args.profile in {"full", "snap", "subs", "fast", "urls"} and not seed_files["wild.txt"].strip():
        # Do not fall back to --url enumeration when the only saved wildcard
        # roots were excluded; an exact seed host does not authorize its subtree.
        if not _load_recon_scope(args.program, args.url, allow_unscoped=args.allow_unscoped, expected_scope=expected_scope).is_empty():
            raise SystemExit(f"Profile {args.profile!r} has no eligible wildcard roots; use --profile exact-urls")
    # Exact-host mode must never seed sibling scope entries into its project.
    if args.profile == "exact-urls":
        seed_files = {
            "urls.txt": args.url.strip() + "\n",
            "wild.txt": "",
        }
    if args.profile in {"full", "snap", "subs", "fast"} and seed_files["wild.txt"].strip():
        # Recon-Ry prefers --url over wild.txt for subdomain enumeration.
        # Keep the URL for BBH scope validation, but let the staged wildcard
        # roots drive the remote enumeration instead of silently using one.
        url_part = ""
    # Recon-Ry filters some inputs and output artifacts using these host rules;
    # this is not request-level confinement for redirects or subresources.
    scope_arg = ""
    scope_files: dict[str, str] = {}
    deferred_scope: list[str] = []
    scope_files, deferred_scope = build_remote_scope_files(args.program, url=args.url, allow_unscoped=args.allow_unscoped, expected_scope=expected_scope)
    if not scope_files and args.profile in {"full", "snap", "subs", "fast", "urls"}:
        if not _load_recon_scope(args.program, args.url, allow_unscoped=args.allow_unscoped, expected_scope=expected_scope).is_empty():
            raise SystemExit("saved scope has no usable host filter for wildcard recon; use --profile exact-urls")
    if scope_files:
        scope_arg = f" --scope-file {shell_quote(project_dir + '/_scope/in-scope-hosts.txt')}"
        if "_scope/out-of-scope-hosts.txt" in scope_files:
            scope_arg += f" --out-scope-file {shell_quote(project_dir + '/_scope/out-of-scope-hosts.txt')}"
    seed_files = {**seed_files, **scope_files}
    # Finish all scope reloads before the auth resolver or SSH can start.
    auth_seed, auth_summary = resolve_auth_seed(args)
    # EyeWitness and hakrawler do not accept arbitrary HTTP headers. When a
    # header-bearing seed is supplied, use the equivalent exact-host profile
    # that contains only tools with verified header forwarding.
    effective_profile = "exact-urls-header" if auth_seed and args.profile == "exact-urls" else args.profile
    profile_flag = f"--{effective_profile}" if effective_profile in {"full", "subs", "fast", "urls", "params", "dork", "dir", "exact-urls"} else f"--profile {effective_profile}"
    remote_auth_seed = stage_remote_auth_seed(args, project_dir, auth_seed, auth_summary)
    auth_file_cmds, _ = remote_auth_seed_commands(project_dir, auth_seed, auth_summary, dry_run=True) if args.dry_run else ("", "")
    auth_host = host_from_seed_url(args.url)
    auth_env_parts = []
    if remote_auth_seed:
        auth_env_parts.append(f"RECON_RY_AUTH_SEED={shell_quote(remote_auth_seed)}")
    if remote_auth_seed and auth_host:
        auth_env_parts.append(f"RECON_RY_AUTH_HOST={shell_quote(auth_host)}")
    auth_env = f"env {' '.join(auth_env_parts)} " if auth_env_parts else ""
    auth_arg = f" --auth-seed {shell_quote(remote_auth_seed)}" if remote_auth_seed else ""
    seed_file_cmds = ""
    for filename, body in seed_files.items():
        marker = "RECONRY_" + re.sub(r"[^A-Z0-9]+", "_", filename.upper()).strip("_")
        if "/" in filename:
            seed_file_cmds += f"mkdir -p {shell_quote(project_dir + '/' + filename.rsplit('/', 1)[0])}\n"
        seed_file_cmds += (
            f"cat > {shell_quote(project_dir + '/' + filename)} <<'{marker}'\n"
            f"{body}"
            f"{marker}\n"
        )
    recon_command = (
        f"\"$HOME/bin/recon-ry\" recon {profile_flag} --project {shell_quote(project_dir)}"
        f"{url_part}{scope_arg}{auth_arg}{verbose}"
    )
    recon_and_promote = (
        recon_command
        + " && echo '[*] recon complete; aggregating run into Recon Bus'"
        + " && bbh scripts/recon_bus.py"
        + f" promote-run {shell_quote(args.program)} --run-root {shell_quote(project_dir)} --no-probe"
    )
    remote_cmd = (
        "set -eu; "
        f'export PATH="{REMOTE_RECON_PATH}:$PATH"; '
        "mkdir -p \"$HOME/bounties\" \"$HOME/recon-ry-logs\"; "
        f"mkdir -p {shell_quote(project_dir)}; "
        f"{seed_file_cmds}"
        f"{auth_file_cmds}"
        f"cat > {shell_quote(project_dir + '/rate_limit.conf')} <<'RECONRY_RATE_LIMIT'\n"
        f"{rate_conf}"
        "RECONRY_RATE_LIMIT\n"
        # Resolve the selected remote lane before a background job inherits its
        # PATH. Both checks fail closed if the expected dispatcher or promotion
        # target is absent.
        "bbh --root; bbh --print-command scripts/recon_bus.py; "
        f"log=\"$HOME/recon-ry-logs/{safe_slug(args.program)}-$(date -u +%Y%m%dT%H%M%SZ).log\"; "
        f"nohup {auth_env}bash -c {shell_quote(recon_and_promote)} > \"$log\" 2>&1 & "
        "printf 'pid=%s\\nlog=%s\\nproject=%s\\nauth=%s\\n' \"$!\" \"$log\" "
        f"{shell_quote(project_dir)} {shell_quote(str(auth_summary.get('status', 'disabled')))}"
    )
    if scope_arg:
        print(f"scope: {len(scope_files)} scope file(s) staged into {project_dir}/_scope", file=sys.stderr)
    else:
        print(
            "scope: no scope file staged; recon-ry will run unfiltered",
            file=sys.stderr,
        )
    for asset in deferred_scope:
        # Host-granular scope cannot express a path-scoped asset without
        # claiming its whole host; surface it for manual review instead.
        print(f"scope: deferred path-scoped asset (review manually): {asset}", file=sys.stderr)
    if args.dry_run:
        print(remote_cmd)
        return
    subprocess.run(ssh_command(args.remote, Path(args.ssh_key).expanduser() if args.ssh_key else None, remote_cmd), check=True)


def queue_remote(args: argparse.Namespace) -> None:
    """Run exact-host recon sequentially for a file of scoped root URLs."""
    if args.profile != "exact-urls":
        raise SystemExit("queue currently supports only --profile exact-urls")
    if args.auth or args.auth_seed_file or args.header or args.cookie:
        raise SystemExit("queue cannot share credentials across hosts; use single-host start --profile exact-urls")
    source = Path(args.url_file).expanduser()
    if not source.is_file():
        raise SystemExit(f"URL file not found: {source}")
    targets: list[str] = []
    seen: set[tuple[str, str, int | None]] = set()
    expected_scope = None
    for raw in source.read_text(encoding="utf-8").splitlines():
        target = raw.strip()
        if not target or target.startswith("#"):
            continue
        launch_target, parsed = validate_launch_target(target)
        port = parsed.port
        if parsed.path not in {"", "/"} or parsed.params or parsed.query or parsed.fragment:
            raise SystemExit(f"Exact-host queue accepts root URLs only; handle path-scoped assets as source review: {target}")
        normalized = (parsed.scheme, parsed.hostname.lower(), port or {"http": 80, "https": 443}.get(parsed.scheme))
        # Validate the same destination spelling that will be sent to Recon-Ry,
        # including duplicates, before suppressing equivalent origins.
        validator = _load_recon_scope(args.program, launch_target, allow_unscoped=args.allow_unscoped, expected_scope=expected_scope)
        if expected_scope is None:
            expected_scope = _scope_signature(validator)
        if normalized in seen:
            continue
        seen.add(normalized)
        targets.append(launch_target)
    if not targets:
        raise SystemExit(f"No usable root URLs in {source}")

    queue_root = args.remote_project or f"/home/ryushe/bounties/{safe_slug(args.program)}/exact-url-queue"
    queue_file = f"{queue_root}/queue_urls.txt"
    rate_conf = rate_limit_conf_body(launch_rate(args.program, args.rate_limit_rps), args.timeout)
    queue_body = "\n".join(targets) + "\n"
    # The same host filter that start passes; see the note there on its limits.
    scope_files, deferred_scope = ({}, []) if validator.is_empty() else build_remote_scope_files(
        args.program, expected_scope=expected_scope)
    scope_cmds = f"mkdir -p {shell_quote(queue_root + '/_scope')}\n"
    scope_arg = ""
    for filename, flag in (("_scope/in-scope-hosts.txt", "--scope-file"), ("_scope/out-of-scope-hosts.txt", "--out-scope-file")):
        if filename in scope_files:
            scope_cmds += f"cat > {shell_quote(queue_root + '/' + filename)} <<'RECONRY_SCOPE'\n{scope_files[filename]}RECONRY_SCOPE\n"
            scope_arg += f' {flag} "$queue_root/{filename}"'
    print(f"scope: {len(scope_files)} scope file(s) staged into {queue_root}/_scope" if scope_files
          else "scope: no scope file staged; recon-ry will run unfiltered", file=sys.stderr)
    for asset in deferred_scope:
        print(f"scope: deferred path-scoped asset (review manually): {asset}", file=sys.stderr)
    worker = (
        "set -eu\n"
        f"queue_root={shell_quote(queue_root)}\n"
        f"queue_file={shell_quote(queue_file)}\n"
        "total=0; completed=0; failed=''\n"
        "while IFS= read -r target_url || [ -n \"$target_url\" ]; do\n"
        "  [ -n \"$target_url\" ] || continue\n"
        "  total=$((total + 1))\n"
        "  target_host=$(python3 -c 'from urllib.parse import urlparse; import sys; print(urlparse(sys.argv[1]).hostname)' \"$target_url\")\n"
        "  target_scheme=${target_url%%://*}\n"
        "  project=\"$queue_root/$target_scheme-$target_host\"\n"
        "  mkdir -p \"$project\"\n"
        "  printf '%s\\n' \"$target_url\" > \"$project/urls.txt\"\n"
        "  : > \"$project/wild.txt\"\n"
        "  cp \"$queue_root/rate_limit.conf\" \"$project/rate_limit.conf\"\n"
        "  item_log=\"$HOME/recon-ry-logs/queue-$(date -u +%Y%m%dT%H%M%SZ)-$target_scheme-$target_host.log\"\n"
        # </dev/null: the tools inside read stdin, which here is the rest of the queue.
        "  step=recon; rc=0\n"
        f"  \"$HOME/bin/recon-ry\" recon --exact-urls --project \"$project\" --url \"$target_url\"{scope_arg} -v > \"$item_log\" 2>&1 </dev/null || rc=$?\n"
        "  if [ \"$rc\" -eq 0 ]; then\n"
        "    step=promotion\n"
        "    echo '[*] recon complete; aggregating run into Recon Bus' >> \"$item_log\"\n"
        f"    bbh scripts/recon_bus.py promote-run {shell_quote(args.program)} --run-root \"$project\" --no-probe >> \"$item_log\" 2>&1 </dev/null || rc=$?\n"
        "  fi\n"
        "  if [ \"$rc\" -eq 0 ]; then\n"
        "    completed=$((completed + 1))\n"
        "    printf 'completed target=%s log=%s\\n' \"$target_url\" \"$item_log\"\n"
        "  else\n"
        "    failed=\"$failed $target_url\"\n"
        "    printf 'failed target=%s step=%s exit=%s log=%s\\n' \"$target_url\" \"$step\" \"$rc\" \"$item_log\"\n"
        "  fi\n"
        "done < \"$queue_file\"\n"
        "printf 'queue finished: %s of %s completed, failed:%s\\n' \"$completed\" \"$total\" \"${failed:- none}\"\n"
        "[ -z \"$failed\" ]\n"
    )
    remote_cmd = (
        "set -eu; "
        f'export PATH="{REMOTE_RECON_PATH}:$PATH"; '
        "mkdir -p \"$HOME/recon-ry-logs\"; "
        f"mkdir -p {shell_quote(queue_root)}; "
        f"{scope_cmds}"
        f"cat > {shell_quote(queue_file)} <<'RECONRY_QUEUE_URLS'\n{queue_body}RECONRY_QUEUE_URLS\n"
        f"cat > {shell_quote(queue_root + '/rate_limit.conf')} <<'RECONRY_RATE_LIMIT'\n{rate_conf}RECONRY_RATE_LIMIT\n"
        f"master_log=\"$HOME/recon-ry-logs/{safe_slug(args.program)}-exact-url-queue-$(date -u +%Y%m%dT%H%M%SZ).log\"; "
        "bbh --root; bbh --print-command scripts/recon_bus.py; "
        f"nohup bash -c {shell_quote(worker)} > \"$master_log\" 2>&1 & "
        "printf 'pid=%s\\nlog=%s\\nqueue=%s\\ntargets=%s\\nauth=disabled\\n' \"$!\" \"$master_log\" "
        f"{shell_quote(queue_root)} {shell_quote(str(len(targets)))}"
    )
    if args.dry_run:
        print(remote_cmd)
        return
    subprocess.run(ssh_command(args.remote, Path(args.ssh_key).expanduser() if args.ssh_key else None, remote_cmd), check=True)


def status_remote(args: argparse.Namespace) -> None:
    remote_cmd = (
        "set -eu; "
        "printf 'processes:\\n'; "
        "pgrep -af 'main.sh recon|recon-ry recon' | grep -v 'pgrep -af' || true; "
        "printf '\\nrecent logs:\\n'; "
        "ls -1t \"$HOME/recon-ry-logs\" 2>/dev/null | sed -n '1,10p' || true"
    )
    subprocess.run(ssh_command(args.remote, Path(args.ssh_key).expanduser() if args.ssh_key else None, remote_cmd), check=True)


def shell_quote(value: str) -> str:
    return "'" + str(value).replace("'", "'\"'\"'") + "'"


def parse_cookie_header(header: str, target_url: str) -> list[dict[str, str | bool]]:
    cookies: list[dict[str, str | bool]] = []
    for chunk in re.split(r";\s*", header.strip()):
        if not chunk or "=" not in chunk:
            continue
        name, value = chunk.split("=", 1)
        name = name.strip()
        if not name:
            continue
        cookies.append({"name": name, "value": value.strip(), "url": target_url, "path": "/", "secure": True})
    return cookies


def host_from_seed_url(value: str) -> str:
    parsed = urlparse(value if "://" in value else f"https://{value}")
    return (parsed.hostname or "").lower()


def load_owner_only_json(path: Path) -> dict:
    mode = path.stat().st_mode & 0o777
    if mode & 0o077:
        raise SystemExit(f"Auth seed must be owner-only: {path} mode={oct(mode)}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise SystemExit(f"Auth seed must be a JSON object: {path}")
    return data


def auth_seed_summary(seed: dict, *, source: str, selector: str | None = None) -> dict[str, object]:
    headers = seed.get("headers") if isinstance(seed.get("headers"), dict) else {}
    cookies = seed.get("cookies") if isinstance(seed.get("cookies"), list) else []
    return {
        "status": "enabled",
        "source": source,
        "selector": selector,
        "account_label": seed.get("account_label"),
        "pwnfox_color": seed.get("pwnfox_color"),
        "session_source": seed.get("session_source"),
        "cookie_count": len(cookies),
        "header_names": sorted(str(key) for key in headers.keys()),
    }


def resolve_auth_seed(args: argparse.Namespace) -> tuple[dict | None, dict[str, object]]:
    sources = [bool(args.auth), bool(args.auth_seed_file), bool(args.header), bool(args.cookie)]
    if sum(1 for enabled in sources if enabled) == 0:
        return None, {"status": "disabled"}
    if args.auth and (args.auth_seed_file or args.header or args.cookie):
        raise SystemExit("--auth cannot be combined with --auth-seed-file, --header, or --cookie")
    if args.auth_seed_file and (args.header or args.cookie):
        raise SystemExit("--auth-seed-file cannot be combined with --header or --cookie")

    if args.auth:
        command = [
            sys.executable,
            str(AUTH_RESOLVER),
            "resolve",
            "--program",
            args.program,
            "--account",
            args.auth,
            "--target-url",
            args.url,
        ]
        if not args.dry_run:
            command.append("--refresh")
        proc = subprocess.run(command, text=True, capture_output=True, check=False)
        if proc.returncode != 0:
            raise SystemExit(f"auth resolver failed: {proc.stderr.strip()[-500:]}")
        try:
            resolved = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raise SystemExit("auth resolver returned invalid JSON") from exc
        seed_info = resolved.get("auth_seed") if isinstance(resolved.get("auth_seed"), dict) else {}
        seed_path = seed_info.get("path")
        if resolved.get("status") != "ready" or not seed_path:
            raise SystemExit(f"auth resolver did not return a ready auth seed: {resolved.get('status')}")
        seed = load_owner_only_json(Path(str(seed_path)).expanduser())
        return seed, auth_seed_summary(seed, source="resolver", selector=args.auth)

    if args.auth_seed_file:
        seed = load_owner_only_json(Path(args.auth_seed_file).expanduser())
        return seed, auth_seed_summary(seed, source="auth-seed-file")

    seed = {
        "program": args.program,
        "account_label": "manual-cli",
        "session_source": "manual-cli",
        "headers": {},
        "cookies": [],
    }
    if args.header:
        for header in args.header:
            if ":" not in header:
                raise SystemExit("--header must use 'Name: value' format")
            name, value = header.split(":", 1)
            seed["headers"][name.strip()] = value.strip()
    if args.cookie:
        for cookie in args.cookie:
            seed["cookies"].extend(parse_cookie_header(cookie, args.url))
    return seed, auth_seed_summary(seed, source="manual-cli")


def remote_auth_seed_commands(project_dir: str, seed: dict | None, summary: dict[str, object], *, dry_run: bool) -> tuple[str, str]:
    if not seed:
        return "", ""
    auth_dir = f"{project_dir}/.auth"
    auth_path = f"{auth_dir}/recon-ry-auth.json"
    marker = "RECONRY_AUTH_SEED"
    body = json.dumps(seed, indent=2, sort_keys=True) + "\n"
    if dry_run:
        body = json.dumps({"redacted": True, "summary": summary}, indent=2, sort_keys=True) + "\n"
    commands = (
        f"umask 077; mkdir -p {shell_quote(auth_dir)}; "
        f"cat > {shell_quote(auth_path)} <<'{marker}'\n"
        f"{body}"
        f"{marker}\n"
        f"chmod 600 {shell_quote(auth_path)}; "
    )
    return commands, auth_path


def stage_remote_auth_seed(args: argparse.Namespace, project_dir: str, seed: dict | None, summary: dict[str, object]) -> str:
    if not seed:
        return ""
    auth_dir = f"{project_dir}/.auth"
    auth_path = f"{auth_dir}/recon-ry-auth.json"
    if args.dry_run:
        return auth_path
    command = (
        f"umask 077; mkdir -p {shell_quote(auth_dir)}; "
        f"cat > {shell_quote(auth_path)}; chmod 600 {shell_quote(auth_path)}"
    )
    subprocess.run(
        ssh_command(args.remote, Path(args.ssh_key).expanduser() if args.ssh_key else None, command),
        input=json.dumps(seed, indent=2, sort_keys=True) + "\n",
        text=True,
        check=True,
    )
    return auth_path


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run or ingest recon-ry artifacts.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    start_parser = subparsers.add_parser("start", help="Start recon-ry on Hoster and return immediately.")
    start_parser.add_argument("program")
    start_parser.add_argument("--url", required=True, help="Scoped seed URL or domain.")
    start_parser.add_argument("--profile", default="snap", help="Recon-Ry profile (default: snap; use --profile full explicitly for full scan).")
    start_parser.add_argument("--remote-project")
    start_parser.add_argument("--remote", default=DEFAULT_REMOTE)
    start_parser.add_argument("--ssh-key", default=str(DEFAULT_SSH_KEY))
    start_parser.add_argument("--rate-limit-rps", type=float, default=2.0, help="Project-local recon-ry rate limit written before start.")
    start_parser.add_argument("--timeout", type=int, default=0, help="Per-tool timeout written to rate_limit.conf (0 disables the timeout).")
    start_parser.add_argument("--allow-unscoped", action="store_true", help="Permit an approved target only when no saved scope exists; saved filters and exclusions still apply.")
    start_parser.add_argument("--auth", help="Resolve an owned account alias or PwnFox color through account-management, such as blue.")
    start_parser.add_argument("--auth-seed-file", help="Use an explicit locked-down auth seed JSON file.")
    start_parser.add_argument("--header", "--auth-header", dest="header", action="append", help="Header for supported HTTP tools; repeatable. Redacted from dry-run output. --auth-header is a compatibility alias.")
    start_parser.add_argument("--cookie", action="append", help="Manual Cookie header value for supported HTTP tools; repeatable. Redacted from dry-run output.")
    start_parser.add_argument("--very-verbose", action="store_true")
    start_parser.add_argument("--dry-run", action="store_true")
    start_parser.set_defaults(func=start_remote)

    queue_parser = subparsers.add_parser("queue", help="Queue exact-host recon sequentially from a scoped URL file.")
    queue_parser.add_argument("program")
    queue_parser.add_argument("--url-file", required=True, help="One scoped root URL/domain per line; comments and blank lines are ignored.")
    queue_parser.add_argument("--profile", default="exact-urls")
    queue_parser.add_argument("--remote-project")
    queue_parser.add_argument("--remote", default=DEFAULT_REMOTE)
    queue_parser.add_argument("--ssh-key", default=str(DEFAULT_SSH_KEY))
    queue_parser.add_argument("--rate-limit-rps", type=float, default=2.0, help="Aggregate sequential queue rate limit in requests per second.")
    queue_parser.add_argument("--timeout", type=int, default=0, help="Per-tool timeout written to each queued project (0 disables the timeout).")
    queue_parser.add_argument("--allow-unscoped", action="store_true", help="Permit approved targets only when no saved scope exists; never override saved scope.")
    queue_parser.add_argument("--auth", help="Unsupported in multi-host queue; use single-host start --profile exact-urls.")
    queue_parser.add_argument("--auth-seed-file", help="Unsupported in multi-host queue; use single-host start --profile exact-urls.")
    queue_parser.add_argument("--header", "--auth-header", dest="header", action="append", help="Unsupported in multi-host queue; use single-host start --profile exact-urls.")
    queue_parser.add_argument("--cookie", action="append", help="Unsupported in multi-host queue; use single-host start --profile exact-urls.")
    queue_parser.add_argument("--dry-run", action="store_true")
    queue_parser.set_defaults(func=queue_remote)

    ingest_parser = subparsers.add_parser("ingest", help="Import a completed recon-ry project directory.")
    ingest_parser.add_argument("program")
    ingest_parser.add_argument("--source", required=True, help="Local dir or remote spec like ryushe@hoster:/home/ryushe/bounties/acme")
    ingest_parser.add_argument("--target", help="Target slug for canonical recon path.")
    ingest_parser.add_argument("--family", default="web_bounty")
    ingest_parser.add_argument("--lane", default="web")
    ingest_parser.add_argument("--root")
    ingest_parser.add_argument("--ssh-key", default=str(DEFAULT_SSH_KEY))
    ingest_parser.add_argument("--work-dir", default="/tmp")
    ingest_parser.add_argument("--keep-fetched", action="store_true")
    ingest_parser.set_defaults(func=ingest_command)

    status_parser = subparsers.add_parser("status", help="Show remote recon-ry processes/logs.")
    status_parser.add_argument("--remote", default=DEFAULT_REMOTE)
    status_parser.add_argument("--ssh-key", default=str(DEFAULT_SSH_KEY))
    status_parser.set_defaults(func=status_remote)

    return parser


def main(argv: Iterable[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
