#!/usr/bin/env python3
"""Launch an isolated Chromium/Chrome (or CloakBrowser) instance for scoped testing."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))
from browser_lifecycle import StartupDiagnostics

STARTUP = StartupDiagnostics("launcher")
STARTUP.mark("launcher-entry")
ACCOUNT_MANAGEMENT_SCRIPTS = Path(__file__).resolve().parents[2] / "account-management" / "scripts"
if str(ACCOUNT_MANAGEMENT_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(ACCOUNT_MANAGEMENT_SCRIPTS))

import egress_timezone
from kasmvnc_session import KasmVNCSessionError
from kasmvnc_session import LISTENER_HOST as KASMVNC_LISTENER_HOST
from kasmvnc_session import start_session as start_kasmvnc_session
from kasmvnc_session import stop_session as stop_kasmvnc_session
from mitm_chromium_profile import DEFAULT_CA_CERT, DEFAULT_CERT_NAME, prepare_profile_ca
from inventory_paths import inventory_path as canonical_inventory_path


PORT_MIN = 9223
PORT_MAX = 9500
# The installed proxy-routing-policy skill owns the route table; the explicit
# override is for tests and nonstandard installs.
DEFAULT_ROUTE_TABLE = Path(os.environ.get(
    "CHROMIUM_TEST_ROUTE_TABLE", "~/.claude/skills/proxy-routing-policy/data/proxy_routes.json"
)).expanduser()
DEFAULT_HOSTER_CA_CERT = Path(
    "~/.local/state/ghost/mitm-lanes/hoster-default-8080/mitmproxy/mitmproxy-ca-cert.pem"
).expanduser()
MITM_LANE_ROOT = Path("~/.local/state/ghost/mitm-lanes").expanduser()
LOOPBACK_PROXY_HOSTS = {"127.0.0.1", "localhost", "::1"}
AUTH_SEED_REF_PREFIXES = ("auth-seed:", "auth_seed:", "file:")
AUTH_SESSION_MODES = ("browser-bound", "proxy-replayable", "hybrid", "unknown")
ANONYMOUS_PROFILE_PATTERN = re.compile(r"anon(?:[1-9][0-9]*)?$")
AUTH_RESOLVER = Path(__file__).resolve().parents[2] / "account-management" / "scripts" / "auth_resolver.py"
CHROME_BINARIES = (
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
)
# Stock Chromium is the default engine; CloakBrowser (a fingerprint-patched
# Chromium build) is an explicit per-request alternative.
BROWSER_ENGINES = ("chromium", "cloak")
DEFAULT_BROWSER_ENGINE = "chromium"
# Conventions shared with CloakBrowser's upstream wrappers, so a profile keeps
# one identity whichever launcher opens it.
CLOAK_SEED_FILE = ".cloakbrowser-seed"
CLOAK_SEED_MIN, CLOAK_SEED_MAX = 10000, 99999
# Defaults CloakBrowser's own launcher strips: --enable-automation exposes
# navigator.webdriver and SwiftShader reports a software renderer string.
CLOAK_STRIPPED_FLAGS = ("--enable-automation", "--enable-unsafe-swiftshader")
# The Pro binary refuses a session (exit 76-79) at startup or shortly after the
# CDP handshake (a seat check). Watch that window before publishing the record.
CLOAK_SETTLE_SECONDS = float(os.environ.get("CLOAKBROWSER_SETTLE_SECONDS", "5"))


def sanitize_slug(value: str) -> str:
    slug = re.sub(r"[^A-Za-z0-9_.-]+", "-", value.strip()).strip(".-")
    return slug or "default"


def requires_browser_handoff(session_mode: str) -> bool:
    """Fail closed when a record has not classified session portability."""
    return session_mode in {"browser-bound", "unknown"}


def listening_ports() -> set[int]:
    try:
        proc = subprocess.run(
            ["ss", "-ltn"],
            check=False,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
    except FileNotFoundError:
        return set()

    ports: set[int] = set()
    for line in proc.stdout.splitlines():
        for match in re.finditer(r":(\d+)\s", line):
            ports.add(int(match.group(1)))
    return ports


def can_bind_localhost(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            return False
    return True


def iter_candidate_ports(requested: int | None) -> Iterable[int]:
    if requested is not None:
        yield requested
        return
    yield from range(PORT_MIN, PORT_MAX + 1)


def pick_port(requested: int | None = None) -> int:
    if requested is not None and not PORT_MIN <= requested <= PORT_MAX:
        raise SystemExit(f"--port must be in {PORT_MIN}-{PORT_MAX}")

    used = listening_ports()
    for port in iter_candidate_ports(requested):
        if port in used:
            continue
        if can_bind_localhost(port):
            return port

    if requested is not None:
        raise SystemExit(f"requested port {requested} is not available")
    raise SystemExit(f"no free port found in {PORT_MIN}-{PORT_MAX}")


def current_runtime() -> str:
    runtime = os.environ.get("GHOST_AGENT_RUNTIME")
    if runtime:
        return runtime.strip().lower()
    return socket.gethostname().strip().lower()


def current_cgroup_text() -> str:
    """Return this process's Linux cgroup membership, or an empty string when unavailable."""
    try:
        return Path("/proc/self/cgroup").read_text()
    except OSError:
        return ""


def assert_hoster_workload_isolated(runtime: str) -> None:
    """Refuse durable Hoster launches that would leave descendants in ssh.service."""
    if runtime != "hoster":
        return
    cgroups = current_cgroup_text()
    if "ssh.service" in cgroups or "sshd.service" in cgroups:
        raise SystemExit(
            "Refusing to launch Chromium from ssh.service on Hoster. "
            "Dispatch it through the hoster-ssh user-systemd helper instead."
        )


PROVISIONER_SERVICE_ENV = "BROWSER_PROVISIONER_UNIT"


def is_provisioner_service_child() -> bool:
    """Accept only a launcher process running in its named browser service."""
    unit = os.environ.get(PROVISIONER_SERVICE_ENV, "")
    if not re.fullmatch(r"browser-[0-9a-f-]+\.service", unit):
        return False
    return unit in current_cgroup_text()


def assert_browser_launch_authorization(args: argparse.Namespace) -> None:
    """Require provisioner ownership for every real Chromium Test launch."""
    if args.dry_run or is_provisioner_service_child():
        return
    raise SystemExit(
        "Refusing direct Chromium Test launch: request the browser through "
        "browser_provisioner.py so it receives capacity admission, ownership, "
        "and terminal cleanup. Use Hermes's managed browser provider for "
        "ordinary browsing."
    )


def wait_for_browser_if_requested(process: subprocess.Popen[Any], *, supervise: bool) -> int:
    """Keep a service-owned launcher alive until its Chromium child exits."""
    return process.wait() if supervise else 0


def load_runtime_route(runtime: str) -> dict[str, str]:
    allowed_route_keys = {"browser_proxy", "lane"}
    defaults = (
        {"browser_proxy": "http://localhost:8080", "lane": "agent" if runtime == "hoster" else "ryushe"}
        if runtime in {"hoster", "ryushespc", "abommie"}
        else {"browser_proxy": "http://hoster:8080", "lane": "agent"}
    )
    if DEFAULT_ROUTE_TABLE.exists():
        try:
            data = json.loads(DEFAULT_ROUTE_TABLE.read_text())
        except json.JSONDecodeError:
            data = {}
        runtimes = data.get("runtimes") if isinstance(data, dict) else None
        if isinstance(runtimes, dict):
            route = runtimes.get(runtime)
            if isinstance(route, dict):
                # A route table may declare only a lane. Preserve the safe browser
                # proxy default rather than silently launching Chrome unproxied.
                return {
                    **defaults,
                    **{
                        str(k): str(v)
                        for k, v in route.items()
                        if v is not None and str(k) in allowed_route_keys
                    },
                }
    return defaults


def find_cached_playwright_chromium_binary() -> str | None:
    """Find a host-installed Playwright Chromium without importing Playwright.

    BBH runs from its own checkout-local virtual environment. The browser itself
    can legitimately be installed by the host's Playwright runtime, so an absent
    Python package in BBH's venv must not hide an otherwise usable local browser.
    """
    cache_root = Path.home() / ".cache" / "ms-playwright"
    candidates = [
        path
        for path in cache_root.glob("chromium-*/chrome-*/chrome")
        if path.is_file() and os.access(path, os.X_OK)
    ]
    if not candidates:
        return None
    return str(max(candidates, key=lambda path: path.stat().st_mtime))


def find_playwright_chromium_binary() -> str | None:
    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception:
        return find_cached_playwright_chromium_binary()

    try:
        with sync_playwright() as playwright:
            path = playwright.chromium.executable_path
    except Exception:
        return find_cached_playwright_chromium_binary()

    if path and Path(path).exists():
        return str(path)
    return find_cached_playwright_chromium_binary()


def find_branded_chrome() -> str | None:
    """Installed Google Chrome stable, confirmed by its own version string.

    Branded Chrome is what people run: "Google Chrome" in the UA-CH brands,
    proprietary codecs and Widevine; bot detectors flag Chromium and Chrome for
    Testing. `google-chrome` on PATH can be a Chrome-for-Testing link, which
    reports "Google Chrome for Testing" and is not accepted here.
    """
    path = shutil.which("google-chrome-stable")
    if not path:
        return None
    try:
        probe = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return path if re.match(r"\s*Google Chrome \d+\.", probe.stdout or "") else None


def find_chrome_binary(explicit: str | None = None) -> str:
    if explicit:
        path = shutil.which(explicit) if os.path.sep not in explicit else explicit
        if path and Path(path).exists():
            return str(path)
        raise SystemExit(f"Chrome binary not found: {explicit}")

    env_binary = os.environ.get("CHROMIUM_TEST_CHROME")
    if env_binary:
        return find_chrome_binary(env_binary)

    branded = find_branded_chrome()
    if branded:
        return branded

    playwright_chromium = find_playwright_chromium_binary()
    if playwright_chromium:
        return playwright_chromium

    for binary in CHROME_BINARIES:
        path = shutil.which(binary)
        if path:
            return path
    raise SystemExit("No Chromium/Chrome binary found")


def cloak_cache_dir() -> Path:
    """CloakBrowser's own cache root: CLOAKBROWSER_CACHE_DIR, else ~/.cloakbrowser."""
    custom = os.environ.get("CLOAKBROWSER_CACHE_DIR")
    return Path(custom).expanduser() if custom else Path.home() / ".cloakbrowser"


def find_cloak_binary() -> str:
    """CLOAKBROWSER_BINARY_PATH, else the newest build installed in the cache root."""
    override = os.environ.get("CLOAKBROWSER_BINARY_PATH")
    if override:
        path = Path(override).expanduser()
        if path.is_file() and os.access(path, os.X_OK):
            return str(path)
        raise SystemExit(f"CLOAKBROWSER_BINARY_PATH is not an executable file: {path}")
    root = cloak_cache_dir()
    builds = [path for path in root.glob("chromium-*/chrome") if path.is_file() and os.access(path, os.X_OK)]
    if not builds:
        raise SystemExit(
            f"CloakBrowser is not installed: no executable {root}/chromium-*/chrome "
            "(CLOAKBROWSER_CACHE_DIR or CLOAKBROWSER_BINARY_PATH select another install). "
            "Install it with the upstream `cloakbrowser install`, or use the default "
            "--browser-engine chromium.")
    return str(max(builds, key=lambda path: (
        tuple(int(part) for part in re.findall(r"\d+", path.parent.name)), path.stat().st_mtime)))


def cloak_profile_seed(profile_dir: Path, *, create: bool) -> int | None:
    """The profile's pinned fingerprint seed, in upstream's `.cloakbrowser-seed` format.

    One seed per profile keeps earned clearance cookies valid across restarts.
    A missing or corrupt file gets a new seed (a new identity); dry runs never
    write it.
    """
    path = profile_dir / CLOAK_SEED_FILE
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError):
        text = ""
    if text.isdigit() and CLOAK_SEED_MIN <= int(text) <= CLOAK_SEED_MAX:
        return int(text)
    if not create:
        return None
    import secrets

    seed = CLOAK_SEED_MIN + secrets.randbelow(CLOAK_SEED_MAX - CLOAK_SEED_MIN + 1)
    profile_dir.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f"{CLOAK_SEED_FILE}.{os.getpid()}.tmp")
    temporary.write_text(f"{seed}\n", encoding="ascii")
    os.replace(temporary, path)
    return seed


def cloak_startup_exit(proc: subprocess.Popen[Any], spawned: float) -> int | None:
    """The browser's exit code if it exits within the settle window, else None."""
    while time.monotonic() < spawned + CLOAK_SETTLE_SECONDS:
        if proc.poll() is not None:
            break
        time.sleep(0.2)
    return proc.poll()


def cloak_license_env() -> dict[str, str]:
    """The Pro license for the browser's environment, never for its receipt.

    The binary finds ~/.cloakbrowser/license.key by HOME, which a task-isolated
    profile replaces, so pass the key explicitly.
    """
    key = os.environ.get("CLOAKBROWSER_LICENSE_KEY", "").strip()
    if not key:
        try:
            key = (cloak_cache_dir() / "license.key").read_text().strip()
        except OSError:
            key = ""
    return {"CLOAKBROWSER_LICENSE_KEY": key} if key else {}


def detect_nvk_device() -> str | None:
    """Find a real Mesa NVK GPU for ANGLE/Vulkan without a host-specific ID."""
    vulkaninfo = shutil.which("vulkaninfo")
    if not vulkaninfo:
        return None
    try:
        probe = subprocess.run([vulkaninfo, "--summary"], capture_output=True,
                               text=True, timeout=4, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if probe.returncode:
        return None
    for block in re.split(r"(?m)^GPU\d+:\s*$", probe.stdout)[1:]:
        fields = dict(re.findall(r"(?m)^\s*(vendorID|deviceID|deviceType|driverName)\s*=\s*(\S+)", block))
        if (fields.get("deviceType") == "PHYSICAL_DEVICE_TYPE_DISCRETE_GPU"
                and fields.get("driverName") == "NVK"):
            vendor, device = fields.get("vendorID", ""), fields.get("deviceID", "")
            if re.fullmatch(r"0x[0-9a-fA-F]{1,4}", vendor) and re.fullmatch(r"0x[0-9a-fA-F]{1,4}", device):
                return f"{int(vendor, 16):04x}:{int(device, 16):04x}"
    return None

def browser_graphics_env(args: argparse.Namespace) -> dict[str, str]:
    device = getattr(args, "_auto_vulkan_device", None)
    return {"MESA_VK_DEVICE_SELECT": device} if device else {}


def browser_timezone_env(args: argparse.Namespace) -> dict[str, str]:
    """TZ for the browser process: by default the zone of this host's live egress.

    Resolved once per launch (see egress_timezone.py) and kept on ``args`` so the
    receipt records exactly what the browser was given.
    """
    info = getattr(args, "_timezone", None)
    if info is None:
        proxy = None if getattr(args, "no_proxy", False) else (
            getattr(args, "proxy_server", None) or os.environ.get("CHROMIUM_TEST_PROXY_SERVER"))
        mode = getattr(args, "timezone", None) or os.environ.get("CHROMIUM_TEST_TIMEZONE", "auto")
        info = args._timezone = egress_timezone.resolve(mode, proxy)
    return {"TZ": info["zone"]} if info.get("status") == "resolved" else {}


def timezone_mode(value: str) -> str:
    if value in {"auto", "system"} or egress_timezone.valid_zone(value):
        return value
    raise argparse.ArgumentTypeError("use auto, system, or an IANA zone such as America/Chicago")


def browser_engine(args: argparse.Namespace) -> str:
    return getattr(args, "browser_engine", None) or DEFAULT_BROWSER_ENGINE


def default_profile_dir(program: str, account: str) -> Path:
    return (
        artifact_base()
        / sanitize_slug(program)
        / "web"
        / "browser-profiles"
        / sanitize_slug(account)
    )


def default_ephemeral_profile_dir(program: str, run_id: str | None) -> Path:
    label = sanitize_slug(run_id or f"run-{int(time.time())}")
    return (
        artifact_base()
        / sanitize_slug(program)
        / "web"
        / "browser-profiles"
        / "runs"
        / label
    )


def run_scoped_profile(profile_dir: Path) -> bool:
    return profile_dir.parts[-3:-1] == ("browser-profiles", "runs")


def shared_base() -> Path:
    return Path(os.environ.get("HARNESS_SHARED_BASE", "~/Shared/web_bounty")).expanduser()


def artifact_base() -> Path:
    return Path(os.environ.get("HARNESS_BOUNTY_ARTIFACT_ROOT", "/mnt/bounty")).expanduser()


def account_inventory_path(program: str) -> Path:
    return canonical_inventory_path(program)


def load_account_inventory(program: str) -> dict[str, Any]:
    path = account_inventory_path(program)
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Account inventory is not valid JSON: {path}") from exc
    if not isinstance(data, dict):
        raise SystemExit(f"Account inventory must contain a JSON object: {path}")
    return data


def resolve_account_record(program: str, selector: str | None) -> dict[str, Any]:
    if not selector:
        return {"status": "none"}
    inventory = load_account_inventory(program)
    if not inventory:
        return {"status": "missing-inventory", "selector": selector}

    accounts = inventory.get("accounts", [])
    if not isinstance(accounts, list):
        accounts = []
    normalized = selector.lower()
    by_alias = {
        str(account.get("alias", "")).lower(): account
        for account in accounts
        if isinstance(account, dict) and account.get("alias")
    }

    if normalized in by_alias:
        return {
            "status": "resolved",
            "selector": selector,
            "matched_by": "alias",
            "account": by_alias[normalized],
            "inventory_path": str(account_inventory_path(program)),
        }
    for account in accounts:
        if not isinstance(account, dict):
            continue
        if str(account.get("pwnfox_color", "")).lower() == normalized:
            return {
                "status": "resolved",
                "selector": selector,
                "matched_by": "pwnfox_color",
                "account": account,
                "inventory_path": str(account_inventory_path(program)),
            }

    lanes = inventory.get("pwnfox_lanes", [])
    if isinstance(lanes, list):
        for lane in lanes:
            if not isinstance(lane, dict):
                continue
            if str(lane.get("color", "")).lower() == normalized:
                alias = str(lane.get("account", "")).lower()
                if alias in by_alias:
                    return {
                        "status": "resolved",
                        "selector": selector,
                        "matched_by": "pwnfox_lane",
                        "account": by_alias[alias],
                        "inventory_path": str(account_inventory_path(program)),
                    }
    return {"status": "not-found", "selector": selector, "inventory_path": str(account_inventory_path(program))}


def auth_seed_path_from_account(account: dict[str, Any] | None) -> Path | None:
    if not account:
        return None
    ref = account.get("auth_seed_ref") or account.get("credential_ref")
    if not ref:
        return None
    text = str(ref)
    for prefix in AUTH_SEED_REF_PREFIXES:
        if text.startswith(prefix):
            text = text[len(prefix):]
            break
    if not text.startswith(("/", "~")):
        return None
    return Path(text).expanduser()


def safe_account_resolution(resolution: dict[str, Any], auth_seed_file: Path | None) -> dict[str, Any]:
    if resolution.get("status") != "resolved":
        return {
            key: resolution.get(key)
            for key in ("status", "selector", "inventory_path")
            if resolution.get(key) is not None
        }
    account = resolution.get("account") or {}
    credential_ref = account.get("auth_seed_ref") or account.get("credential_ref")
    if credential_ref and str(credential_ref).startswith(("auth-seed:", "auth_seed:")):
        ref_type = "auth-seed"
    elif credential_ref and str(credential_ref).startswith("file:"):
        ref_type = "file"
    elif credential_ref and str(credential_ref).startswith("bitwarden:"):
        ref_type = "bitwarden"
    elif credential_ref and str(credential_ref).startswith("secret-store:"):
        ref_type = "secret-store"
    elif auth_seed_file:
        ref_type = "path"
    else:
        ref_type = "none"
    return {
        "status": "resolved",
        "selector": resolution.get("selector"),
        "matched_by": resolution.get("matched_by"),
        "inventory_path": resolution.get("inventory_path"),
        "account_alias": account.get("alias"),
        "pwnfox_color": account.get("pwnfox_color"),
        "role": account.get("role"),
        "auth_refresh_source": account.get("auth_refresh_source"),
        "auth_refresh_hint": account.get("auth_refresh_hint"),
        "auth_session_mode": resolution.get("auth_session_mode", "hybrid"),
        "credential_ref_type": ref_type,
        "auth_seed_file": str(auth_seed_file) if auth_seed_file else None,
    }


def auth_fallback_plan(
    account_resolution: dict[str, Any],
    auth_seed_file: str | None,
    auth_seed_error: str | None = None,
) -> dict[str, Any]:
    status = account_resolution.get("status")
    ref_type = account_resolution.get("credential_ref_type")
    refresh_source = account_resolution.get("auth_refresh_source")
    refresh_hint = account_resolution.get("auth_refresh_hint")
    session_mode = account_resolution.get("auth_session_mode", "hybrid")

    if status == "explicit":
        if auth_seed_error:
            return {
                "status": "blocked",
                "reason": "explicit-auth-seed-unusable",
                "next": "fix the provided auth seed path or provide a different approved auth seed",
            }
        return {"status": "ready", "source": "explicit-auth-seed"}

    if status != "resolved":
        return {
            "status": "unresolved-account",
            "reason": status or "no-account-selector",
            "next": "load account-management and register or select an owned account alias/color",
        }

    if requires_browser_handoff(session_mode):
        return {
            "status": "needs-browser-handoff",
            "account_alias": account_resolution.get("account_alias"),
            "auth_session_mode": session_mode,
            "reason": "this account session must remain in its owning browser",
            "steps": [
                "lease and provision the exact persistent browser profile",
                "publish only its loopback handoff UI through Tailscale Serve and provide the SSH-loopback fallback",
                "mark the lease awaiting-input, pause automation, then re-run the safe browser auth check after login",
            ],
        }

    if auth_seed_file and not auth_seed_error:
        return {"status": "ready", "source": "stored-auth-seed"}

    plan: dict[str, Any] = {
        "status": "needs-auth",
        "account_alias": account_resolution.get("account_alias"),
        "reason": "stored auth seed is missing or unusable" if auth_seed_error else "no stored auth seed resolved",
        "credential_ref_type": ref_type,
        "auth_refresh_source": refresh_source,
        "steps": [],
    }
    if auth_seed_error:
        plan["auth_seed_error"] = auth_seed_error

    steps: list[str] = []
    if refresh_source == "ryushe-proxy":
        detail = "try ryushe-proxy as source lookup/auth refresh for this selected account when the program record permits it"
        if refresh_hint:
            detail += f" using hint {refresh_hint}"
        steps.append(detail)
        steps.append(
            "if ryushe-proxy is unreachable or has no matching usable evidence, publish the exact browser's loopback handoff through Tailscale Serve with the SSH-loopback fallback, mark awaiting-input, and pause"
        )
        steps.append("after a usable session is established, retry active testing through the agent MITM lane")
    elif refresh_source == "secret-store":
        steps.append("try the approved secret-store reference for this selected account")
        steps.append("if secret-store auth fails or is unavailable, use bitwarden fallback")
    elif refresh_source == "manual":
        steps.append("ask Ryushe for manual auth refresh or a new auth seed for this selected account")
    else:
        if ref_type == "bitwarden":
            steps.append("load bitwarden and use the recorded Bitwarden item reference")
        elif ref_type == "secret-store":
            steps.append("load the approved secret-store workflow for this selected account")
            steps.append("if secret-store auth fails or is unavailable, use bitwarden fallback")
        else:
            steps.append("load bitwarden as fallback if a credential reference exists or Ryushe approves lookup")

    plan["steps"] = steps
    return plan


def cleanup_profile_dir(profile_dir: Path) -> dict[str, Any]:
    profile_dir = profile_dir.expanduser().resolve()
    if not profile_dir.exists():
        return {"status": "not-found", "profile_dir": str(profile_dir)}
    if not run_scoped_profile(profile_dir):
        return {"status": "refused", "profile_dir": str(profile_dir),
                "reason": "only a profile made by --ephemeral-profile (browser-profiles/runs/<run>) is disposable; "
                          "an account profile can hold a login"}
    if clear_stale_singleton(profile_dir)["status"] in {"retained", "partial"}:
        return {"status": "refused", "profile_dir": str(profile_dir),
                "reason": "a browser may still be using it; stop that browser first"}
    shutil.rmtree(profile_dir)
    return {"status": "deleted", "profile_dir": str(profile_dir)}


def auth_seed_metadata(path: str | None) -> dict[str, Any]:
    data = load_auth_seed(path)
    if data is None:
        return {"status": "none"}
    seed_path = Path(path).expanduser()
    mode = seed_path.stat().st_mode & 0o777
    safe_keys = ("account_label", "session_source", "created_at", "updated_at", "origin")
    safe = {key: str(data[key]) for key in safe_keys if data.get(key) is not None}
    return {
        "status": "loaded",
        "path": str(seed_path),
        "mode": oct(mode),
        "safe_metadata": safe,
        "secret_fields_present": sorted(
            key for key in data.keys()
            if key.lower() in {"cookies", "cookie", "authorization", "bearer", "token", "headers"}
        ),
        "cookie_count": len(data.get("cookies", [])) if isinstance(data.get("cookies"), list) else 0,
        "header_names": sorted(data.get("headers", {}).keys()) if isinstance(data.get("headers"), dict) else [],
    }


def load_auth_seed(path: str | None) -> dict[str, Any] | None:
    if not path:
        return None
    seed_path = Path(path).expanduser()
    if not seed_path.exists():
        raise SystemExit(f"Auth seed file not found: {seed_path}")
    mode = seed_path.stat().st_mode & 0o777
    if mode & 0o077:
        raise SystemExit(
            f"Auth seed file must be owner-only: {seed_path} mode={oct(mode)}; "
            "verify file ownership and contents, then set mode 0600 yourself "
            "(or provide a new owner-only seed). No permissions were changed."
        )
    try:
        data = json.loads(seed_path.read_text())
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Auth seed file is not valid JSON: {seed_path}") from exc
    if not isinstance(data, dict):
        raise SystemExit("Auth seed file must contain a JSON object")
    return data


def host_filter_from_url(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urllib.parse.urlsplit(url)
    return parsed.hostname


def maybe_refresh_auth_seed(
    args: argparse.Namespace, account: dict[str, Any] | None, seed_path: Path | None, session_mode: str
) -> tuple[Path | None, dict[str, Any] | None]:
    if not getattr(args, "auth_auto_refresh", True):
        return seed_path, None
    selector = args.account or args.account_label
    if requires_browser_handoff(session_mode):
        return seed_path, {
            "status": "not-permitted",
            "reason": "browser-bound-session-must-not-be-copied-from-ryushe-proxy",
            "auth_session_mode": session_mode,
        }
    if not selector or not account or account.get("auth_refresh_source") != "ryushe-proxy":
        return seed_path, None
    if seed_path and seed_path.exists():
        return seed_path, None
    if not AUTH_RESOLVER.exists():
        return seed_path, {"status": "missing-auth-resolver", "path": str(AUTH_RESOLVER)}

    command = [
        sys.executable,
        str(AUTH_RESOLVER),
        "refresh-from-ryushe-proxy",
        "--program",
        args.program,
        "--account",
        selector,
    ]
    host_filter = account.get("auth_host_filter") or host_filter_from_url(args.url)
    if host_filter:
        command.extend(["--host-filter", str(host_filter)])
    proc = subprocess.run(command, text=True, capture_output=True, timeout=45, check=False)
    if proc.returncode != 0:
        return seed_path, {
            "status": "auth-refresh-command-failed",
            "returncode": proc.returncode,
            "stderr": proc.stderr.strip()[-500:],
        }
    try:
        result = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return seed_path, {"status": "auth-refresh-invalid-json"}
    if result.get("status") == "refreshed":
        refreshed_path = result.get("auth_seed", {}).get("path")
        if refreshed_path:
            return Path(refreshed_path).expanduser(), {
                "status": "refreshed",
                "provenance": result.get("proxy_provenance", {}),
                "host_filter": result.get("host_filter"),
            }
    return seed_path, {
        key: result.get(key)
        for key in ("status", "host_filter", "proxy_query", "safe_next")
        if result.get(key) is not None
    }


def resolve_auth_seed_file(args: argparse.Namespace) -> tuple[str | None, dict[str, Any]]:
    if getattr(args, "task_owned", False):
        if args.auth_seed_file:
            raise SystemExit("task-owned browsers do not import inventory or auth seeds")
        return None, {"status": "task-owned", "profile_kind": "task", "auth_session_mode": "browser-bound"}
    selector = args.account or args.account_label
    if selector and ANONYMOUS_PROFILE_PATTERN.fullmatch(sanitize_slug(selector)):
        return None, {
            "status": "anonymous",
            "profile_kind": "anonymous",
            "selector": selector,
            "auth_session_mode": "hybrid",
        }
    resolution = resolve_account_record(args.program, selector)
    account = resolution.get("account") if resolution.get("status") == "resolved" else None
    inventory = load_account_inventory(args.program)
    session_mode = (account or {}).get("auth_session_mode", inventory.get("auth_session_mode", "hybrid"))
    if session_mode not in AUTH_SESSION_MODES:
        raise SystemExit(f"invalid auth_session_mode {session_mode!r}")
    resolution["auth_session_mode"] = session_mode
    if requires_browser_handoff(session_mode):
        safe = safe_account_resolution(resolution, None)
        safe["auth_auto_refresh"] = {
            "status": "not-permitted",
            "reason": "browser-bound-session-must-not-be-copied-from-ryushe-proxy",
            "auth_session_mode": session_mode,
        }
        return None, safe
    if args.auth_seed_file:
        return args.auth_seed_file, {
            "status": "explicit",
            "auth_seed_file": str(Path(args.auth_seed_file).expanduser()),
            "auth_session_mode": session_mode,
        }
    seed_path = auth_seed_path_from_account(account)
    refresh_result = None
    seed_path, refresh_result = maybe_refresh_auth_seed(args, account, seed_path, session_mode)
    safe = safe_account_resolution(resolution, seed_path)
    if refresh_result:
        safe["auth_auto_refresh"] = refresh_result
    return (str(seed_path) if seed_path else None), safe


def proxy_host_port(proxy_server: str | None) -> tuple[str | None, int | None]:
    if not proxy_server:
        return None, None
    try:
        parts = urllib.parse.urlsplit(proxy_server if "://" in proxy_server else f"http://{proxy_server}")
        return parts.hostname, parts.port
    except ValueError:
        return None, None


def lane_ca_for_proxy(proxy_server: str | None) -> Path | None:
    """CA of the one live local mitm lane serving a loopback proxy port.

    A lane counts only when mitm_lane's own state reader reports it running, its
    recorded PID is alive and something listens on its port, so a crashed
    lane's stale `running` record is never trusted.
    """
    host, port = proxy_host_port(proxy_server)
    if host not in LOOPBACK_PROXY_HOSTS or not port:
        return None
    import mitm_lane

    found = set()
    for lane in sorted(path.parent.name for path in MITM_LANE_ROOT.glob("*/state.json")):
        try:
            state = mitm_lane.read_state(MITM_LANE_ROOT, lane)
        except (OSError, ValueError):
            continue
        if (not isinstance(state, dict) or state.get("port") != port
                or state.get("status") not in {"running", "already-running"} or not state.get("ca_cert")
                or not mitm_lane.pid_alive(state.get("pid")) or mitm_lane.can_bind_localhost(port)):
            continue
        ca = Path(str(state["ca_cert"])).expanduser()
        if ca.is_file():
            found.add(ca)
    return found.pop() if len(found) == 1 else None


def resolve_mitm_ca(configured: str, proxy_server: str | None) -> tuple[Path, str]:
    """The CA to import and how it relates to the listener.

    `caller-supplied`: an explicit CA (the provisioner's task CA or --mitm-ca-cert).
    `listener-lane`: the live local lane serving that loopback port.
    `shared-lane-assumed`: the shared 8080 lane CA, by port convention only.
    `default-unmatched`: still ~/.mitmproxy, a CA no managed lane signs with.
    """
    configured_path = Path(configured).expanduser()
    if configured_path != DEFAULT_CA_CERT.expanduser():
        return configured_path, "caller-supplied"
    if not proxy_server:
        return configured_path, "default-unmatched"
    lane_ca = lane_ca_for_proxy(proxy_server)
    if lane_ca:
        return lane_ca, "listener-lane"
    host, port = proxy_host_port(proxy_server)
    if (host in {"hoster", *LOOPBACK_PROXY_HOSTS} and port == 8080
            and DEFAULT_HOSTER_CA_CERT.exists()):
        return DEFAULT_HOSTER_CA_CERT, "shared-lane-assumed"
    return configured_path, "default-unmatched"


def resolve_mitm_ca_cert(configured: str, proxy_server: str | None) -> Path:
    return resolve_mitm_ca(configured, proxy_server)[0]


def validate_extension_dirs(paths: Iterable[str] | None) -> list[dict[str, Any]]:
    """Validate unpacked extension directories for Chromium's --load-extension.

    Each entry must be an absolute path to an existing directory containing a
    manifest.json file. Returns resolved paths (Chromium derives an unpacked
    extension's ID from its resolved path) with non-secret manifest metadata,
    in request order without duplicates. Raises ValueError with a caller-
    correctable message; no arbitrary Chrome flag is accepted here.
    """
    import hashlib

    entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in paths or ():
        if not isinstance(raw, str) or not raw or not os.path.isabs(raw):
            raise ValueError(f"--load-extension needs an absolute directory path, got {raw!r}")
        resolved = os.path.realpath(raw)
        if "," in raw or "," in resolved:
            raise ValueError(f"--load-extension path must not contain a comma (Chromium splits on commas): {raw}")
        if not os.path.isdir(resolved):
            raise ValueError(f"--load-extension directory does not exist: {raw}")
        manifest = Path(resolved) / "manifest.json"
        if not manifest.is_file():
            raise ValueError(f"--load-extension directory has no manifest.json: {raw}")
        if resolved in seen:
            continue
        seen.add(resolved)
        data = manifest.read_bytes()
        entry: dict[str, Any] = {"path": resolved, "manifest_sha256": hashlib.sha256(data).hexdigest()}
        try:
            parsed = json.loads(data.decode("utf-8-sig"))
        except (UnicodeDecodeError, ValueError):
            parsed = None  # Chromium's manifest parser is more lenient; record no metadata.
        if isinstance(parsed, dict):
            for key in ("name", "version", "manifest_version"):
                if isinstance(parsed.get(key), (str, int)) and not isinstance(parsed.get(key), bool):
                    entry[key] = parsed[key]
        entries.append(entry)
    return entries


def branded_chrome_ignores_extensions(binary: str) -> bool:
    """Branded Google Chrome (137+) ignores --load-extension; Chromium/CfT do not.

    Only a positively identified branded build refuses; an unknown or failing
    version probe (for example a wrapper) is left to the caller's verification.
    """
    try:
        probe = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.SubprocessError):
        return False
    match = re.match(r"\s*Google Chrome (\d+)\.", probe.stdout or "")
    return bool(match) and int(match.group(1)) >= 137


def build_command(args: argparse.Namespace, port: int, profile_dir: Path) -> list[str]:
    cloak = browser_engine(args) == "cloak"
    engine_flags: list[str] = []
    if cloak:
        if getattr(args, "chrome_binary", None):
            raise SystemExit("--chrome-binary selects a stock executable; it cannot be combined "
                             "with --browser-engine cloak")
        chrome = find_cloak_binary()
        seed = cloak_profile_seed(profile_dir, create=not getattr(args, "dry_run", False))
        engine_flags = [f"--fingerprint={seed if seed else 'new-profile-seed'}",
                        "--fingerprint-platform=windows"]
        args._browser_engine_info = {"name": "cloak", "build": Path(chrome).parent.name,
                                     "fingerprint_seed": "profile" if seed else "created-at-launch"}
    else:
        chrome = None
        if (getattr(args, "_load_extensions", None) and not getattr(args, "chrome_binary", None)
                and not os.environ.get("CHROMIUM_TEST_CHROME")):
            # Branded Chrome 137+ ignores --load-extension; Playwright's Chromium loads it.
            chrome = find_playwright_chromium_binary()
        chrome = chrome or find_chrome_binary(args.chrome_binary)
        args._browser_engine_info = {"name": "chromium"}
    command = [
        chrome,
        *engine_flags,
        f"--remote-debugging-port={port}",
        "--remote-debugging-address=127.0.0.1",
        f"--remote-allow-origins={args.remote_allow_origins}",
        f"--user-data-dir={profile_dir}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-networking",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-component-update",
        "--disable-sync",
        "--safebrowsing-disable-auto-update",
        "--new-window",
    ]
    if not cloak:
        # A remote-debugging pipe (the provisioner's control channel) turns on
        # Blink's AutomationControlled feature, so navigator.webdriver is true.
        # Disabling the feature makes it false, as in a person's Chrome.
        # CloakBrowser patches this in its binary.
        command.append("--disable-blink-features=AutomationControlled")
    extensions = [entry["path"] for entry in getattr(args, "_load_extensions", None) or ()]
    if extensions:
        # --disable-extensions would also block command-line extensions; the
        # -except form keeps every extension other than these directories off.
        joined = ",".join(extensions)
        position = command.index("--disable-extensions")
        command[position:position + 1] = [f"--disable-extensions-except={joined}", f"--load-extension={joined}"]
    # A headed X display alone does not enable Chrome WebGL. Apply a consistent
    # default to plain binaries and shell launchers alike. Custom graphics
    # wrappers opt out explicitly instead of relying on filename/content guesses.
    if (not getattr(args, "headless", False) and
            not getattr(args, "chrome_binary", None) and
            getattr(args, "graphics_backend", "auto") == "auto"):
        # Xvfb/KasmVNC may expose only software GLX even when Nouveau's NVK
        # Vulkan driver can reach the real GPU. Probe only the ordinary headed
        # binary path; caller-selected wrappers retain their own graphics flags.
        device = None if os.environ.get("CHROMIUM_TEST_CHROME") and not cloak else detect_nvk_device()
        args._auto_vulkan_device = device
        command[1 + len(engine_flags):1 + len(engine_flags)] = [
            "--use-gl=angle", f"--use-angle={'vulkan' if device else 'gl'}",
            "--ignore-gpu-blocklist",
            "--enable-gpu-rasterization", "--enable-unsafe-swiftshader",
        ]
        if device:
            command.insert(3 + len(engine_flags), "--enable-features=Vulkan,DefaultANGLEVulkan,VulkanFromANGLE")

    proxy_server = None if getattr(args, "no_proxy", False) else args.proxy_server or os.environ.get("CHROMIUM_TEST_PROXY_SERVER")
    if getattr(args, "no_proxy", False):
        command.append("--no-proxy-server")
    elif proxy_server:
        command.append(f"--proxy-server={proxy_server}")
    if proxy_server and getattr(args, "ignore_certificate_errors", False):
        command.append("--ignore-certificate-errors")

    command.append(args.url or "about:blank")
    if cloak:
        command = [flag for flag in command if flag not in CLOAK_STRIPPED_FLAGS]
    return command


KASMVNC_CDP_READY_SECONDS = 20.0


def wait_for_cdp_page(port: int | str, timeout: float = 8.0, alive: Any = None) -> dict[str, Any] | None:
    """Wait for a page target; stop early once `alive()` reports the browser gone."""
    deadline = time.time() + timeout
    url = (port if isinstance(port, str) else f"http://127.0.0.1:{port}") + "/json/list"
    while time.time() < deadline:
        if alive is not None and not alive():
            return None
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                targets = json.loads(response.read().decode("utf-8", errors="replace"))
        except Exception:
            time.sleep(0.2)
            continue
        if isinstance(targets, list):
            for target in targets:
                if target.get("type") == "page" and target.get("webSocketDebuggerUrl"):
                    return target
        time.sleep(0.2)
    return None


class CDPConnection:
    """One CDP websocket that answers interception events while it waits."""

    def __init__(self, ws: Any, on_event: Any = None, on_reply: Any = None) -> None:
        self.ws = ws
        self.on_event = on_event
        self.on_reply = on_reply
        self.last_id = 0

    def send(self, method: str, params: dict[str, Any] | None = None) -> int:
        self.last_id += 1
        self.ws.send(json.dumps({"id": self.last_id, "method": method, "params": params or {}}))
        return self.last_id

    def call(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        call_id = self.send(method, params)
        while True:
            message = json.loads(self.ws.recv())
            if message.get("id") == call_id:
                return message
            if "method" in message and self.on_event:
                self.on_event(self, message)
            elif "id" in message and self.on_reply:
                self.on_reply(message)


def url_origin(url: Any) -> str | None:
    """Return scheme://host[:port] for an http(s) URL, without the default port."""
    if not isinstance(url, str) or not url:
        return None
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not host:
        return None
    if ":" in host:
        host = f"[{host}]"
    default_port = 443 if scheme == "https" else 80
    return f"{scheme}://{host}" + (f":{port}" if port and port != default_port else "")


def seed_header_origins(seed: dict[str, Any], target_url: str | None) -> tuple[list[str], str]:
    """Origins that may receive seed headers: the seed's own, else the target's.

    Seed headers are account material. They must never ride requests a target
    page makes to other origins (third-party APIs, CDNs, cross-origin redirects).
    """
    candidates = [seed.get("origin")]
    if seed.get("source_host"):
        candidates.append(f"https://{seed['source_host']}/")
    for cookie in seed.get("cookies") or []:
        if not isinstance(cookie, dict):
            continue
        if cookie.get("url"):
            candidates.append(cookie["url"])
        elif cookie.get("domain"):
            candidates.append(f"https://{str(cookie['domain']).lstrip('.')}/")
    origins = sorted({origin for origin in map(url_origin, candidates) if origin})
    if origins:
        return origins, "seed-origins"
    target = url_origin(target_url)
    return ([target], "target-origin") if target else ([], "no-origin")


def seed_header_continuation(
    paused: dict[str, Any], origins: Iterable[str], headers: dict[str, str]
) -> dict[str, Any]:
    """Fetch.continueRequest params: seed headers only for a request to a seed origin."""
    params: dict[str, Any] = {"requestId": paused.get("requestId")}
    request = paused.get("request") or {}
    if url_origin(request.get("url")) not in set(origins):
        return params
    replaced = {name.lower() for name in headers}
    merged = [
        {"name": str(name), "value": str(value)}
        for name, value in (request.get("headers") or {}).items()
        if str(name).lower() not in replaced
    ]
    merged += [{"name": name, "value": value} for name, value in headers.items()]
    params["headers"] = merged
    return params


SINGLETON_ARTIFACTS = ("SingletonLock", "SingletonSocket", "SingletonCookie")


def clear_stale_singleton(profile_dir: Path) -> dict[str, Any]:
    """Remove Chromium's singleton artifacts only when their owner is provably dead.

    A killed root leaves SingletonLock -> "<host>-<pid>" (plus SingletonSocket and
    SingletonCookie), and later launches on the profile fail. Remove them only
    when the lock names this host and a PID that no longer exists. Another host,
    a live (or reused) PID or an unreadable lock is retained for Chrome to refuse.
    """
    lock = profile_dir / "SingletonLock"
    if not os.path.lexists(lock):
        return {"status": "absent"}
    try:
        target = os.readlink(lock)
    except OSError:
        return {"status": "retained", "reason": "unreadable-lock"}
    host, _, pid_text = target.rpartition("-")
    if host != socket.gethostname() or not pid_text.isdigit() or int(pid_text) <= 1:
        return {"status": "retained", "reason": "not-this-host"}
    try:
        os.kill(int(pid_text), 0)
    except ProcessLookupError:
        pass
    except OSError:
        return {"status": "retained", "reason": "owner-alive"}
    else:
        return {"status": "retained", "reason": "owner-alive"}
    removed = []
    for name in SINGLETON_ARTIFACTS:
        path = profile_dir / name
        # Re-check the lock just before removal: never remove a fresh owner's files.
        if name != "SingletonLock" and os.path.lexists(lock):
            break
        try:
            if os.path.lexists(path):
                if name == "SingletonLock" and os.readlink(path) != target:
                    return {"status": "retained", "reason": "lock-changed"}
                path.unlink()
                removed.append(name)
        except OSError:
            # Replaced by a file or directory, or changed underneath us: stop
            # there and report it; never let cleanup crash the launch.
            return {"status": "partial" if removed else "retained", "reason": "artifact-changed",
                    "removed": removed}
    return {"status": "removed-stale", "removed": removed}


def refuse_displayless_fallback(reason: str) -> None:
    """--display-backend auto may fall back only to a display this process has.

    Provisioner units carry no DISPLAY, so a headed default-display Chrome there
    exits at once and leaves an opaque launch failure.
    """
    if os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"):
        return
    raise SystemExit(
        f"--display-backend auto could not use KasmVNC ({reason}) and no DISPLAY or "
        "WAYLAND_DISPLAY exists for the default headed fallback; retry the request (the "
        "provisioner picks a free KasmVNC display), or request --headless when no "
        "interactive display is needed"
    )


def apply_auth_seed_via_cdp(port: int | str, target_url: str | None, seed: dict[str, Any] | None) -> dict[str, Any]:
    if not seed:
        return {"status": "none"}
    target = wait_for_cdp_page(port)
    if not target:
        return {"status": "missing-cdp-page"}
    try:
        import websocket  # type: ignore
    except Exception as exc:
        return {"status": "missing-websocket-client", "error": str(exc)}

    headers = seed.get("headers")
    clean_headers = (
        {str(k): str(v) for k, v in headers.items()} if isinstance(headers, dict) and headers else {}
    )
    origins, header_scope = seed_header_origins(seed, target_url) if clean_headers else ([], "none")

    header_continues: set[int] = set()

    def on_event(cdp: CDPConnection, message: dict[str, Any]) -> None:
        if message.get("method") == "Fetch.requestPaused":
            # Add headers only once Fetch.enable was accepted for the seed origins.
            allowed = origins if report["extra_header_names"] else ()
            params = seed_header_continuation(message.get("params") or {}, allowed, clean_headers)
            sent = cdp.send("Fetch.continueRequest", params)
            if "headers" in params:
                header_continues.add(sent)

    def on_reply(message: dict[str, Any]) -> None:
        # Count only requests Chrome confirmed continuing with the seed headers.
        if message.get("id") in header_continues and "error" not in message:
            report["extra_header_requests"] += 1

    cookies = [c for c in seed.get("cookies") or [] if isinstance(c, dict) and c.get("name")]
    now = time.time()

    def expired(cookie: dict[str, Any]) -> bool:
        expires = cookie.get("expires")
        return isinstance(expires, (int, float)) and 0 < expires < now

    report: dict[str, Any] = {
        "cookies_offered": len(cookies),
        "cookies_applied": 0,
        "cookies_expired": sum(map(expired, cookies)),
        "extra_header_names": [],
        "extra_header_scope": header_scope,
        "extra_header_origin_count": len(origins),
        "extra_header_requests": 0,
        "navigated": False,
    }
    stage = "connect"
    ws = None
    try:
        ws = websocket.create_connection(target["webSocketDebuggerUrl"], timeout=5)
        cdp = CDPConnection(ws, on_event, on_reply)
        stage = "network-enable"
        cdp.call("Network.enable")
        if clean_headers and origins:
            stage = "fetch-enable"
            # Interception lives only as long as this session, like the
            # page-wide header override it replaces, but is origin-bound.
            enabled = cdp.call(
                "Fetch.enable",
                {"patterns": [{"urlPattern": f"{origin}/*", "requestStage": "Request"} for origin in origins]},
            )
            if "error" in enabled:
                report["extra_header_error"] = "fetch-enable-rejected"
            else:
                report["extra_header_names"] = sorted(clean_headers.keys())
        stage = "cookies"
        for cookie in cookies:
            if expired(cookie):
                continue
            params = {
                key: cookie[key]
                for key in ("name", "value", "url", "domain", "path", "secure", "httpOnly", "sameSite", "expires")
                if key in cookie
            }
            if "url" not in params and "domain" not in params and target_url:
                params["url"] = target_url
            response = cdp.call("Network.setCookie", params)
            if response.get("result", {}).get("success"):
                report["cookies_applied"] += 1
        if target_url:
            stage = "navigate"
            cdp.call("Page.navigate", {"url": target_url})
            report["navigated"] = True
        if report["extra_header_names"]:
            stage = "fetch-disable"
            cdp.call("Fetch.disable")
    except Exception as exc:
        # A CDP failure after Chrome started must still yield a receipt. Record
        # the class and stage only; messages may echo URLs or cookie values.
        return {"status": "error", "stage": stage, "error_class": type(exc).__name__, **report}
    finally:
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass
    # Seed headers count as applied only if at least one request carried them.
    headers_applied = not clean_headers or report["extra_header_requests"] > 0
    complete = (report["cookies_applied"] == report["cookies_offered"] and not report["cookies_expired"]
                and headers_applied)
    return {"status": "applied" if complete else "partial", **report}


def auth_application_next_step(application: dict[str, Any], planned: dict[str, Any]) -> dict[str, Any]:
    """A seed that did not fully apply cannot leave the launch receipt saying ready."""
    if application.get("status") in {"applied", "none", "dry-run"}:
        return planned
    return {
        "status": "verify-auth",
        "reason": f"auth-seed-{application.get('status')}",
        "next": (
            "check the principal in this browser with the app's own authenticated check before target work; "
            "if it is anonymous, refresh the seed or use the account's browser-native login"
        ),
    }


def parse_args() -> argparse.Namespace:
    if len(sys.argv) > 1 and sys.argv[1] == "cleanup-profile":
        parser = argparse.ArgumentParser(description="Delete a disposable Chromium profile directory.")
        parser.add_argument("cleanup_command")
        parser.add_argument("--profile-dir", required=True)
        parser.add_argument("--json", action="store_true")
        return parser.parse_args()

    parser = argparse.ArgumentParser(
        description="Launch an isolated Chromium/Chrome instance on a free CDP port."
    )
    parser.add_argument("program", help="Program or target slug.")
    parser.add_argument("task_arg", nargs="?", help="Requested test task label.")
    parser.add_argument("--task", dest="task_opt", help="Requested test task label.")
    parser.add_argument("--account", help="Override account/profile alias.")
    parser.add_argument("--task-owned", action="store_true", help="General-purpose isolated profile; no inventory authentication.")
    parser.add_argument("--control-socket", help="Provisioner-owned Unix socket for fenced pipe control.")
    parser.add_argument("--driving-mode", choices=("agent-driven", "manual"), default="agent-driven",
                        help="New managed browsers default to agent-driven CDP activity; reserve awaiting-input before native intervention.")
    parser.add_argument("--url", help="Initial URL to open. Defaults to about:blank.")
    parser.add_argument("--port", type=int, help=f"CDP port in {PORT_MIN}-{PORT_MAX}.")
    parser.add_argument("--profile-dir", help="Override Chrome user-data-dir.")
    parser.add_argument("--run-id", help="Agent run id for ephemeral profile naming and proxy attribution.")
    parser.add_argument("--agent-id", help="Agent id for proxy attribution.")
    parser.add_argument("--account-label", help="Stable account label for proxy attribution.")
    parser.add_argument("--session-source", help="Auth/session source label for proxy attribution.")
    parser.add_argument(
        "--auth-seed-file",
        help=(
            "Locked-down JSON auth seed file. Must be owner-only readable; secret values are never printed. "
            "If omitted, --account/--account-label may resolve an auth seed from credentials/account_inventory.json."
        ),
    )
    parser.add_argument(
        "--auth-auto-refresh",
        action=argparse.BooleanOptionalAction,
        default=True,
        help=(
            "Refresh a permitted missing auth seed through auth_resolver.py before launch (default). "
            "Existing auth seeds are retained rather than reset; use --no-auth-auto-refresh to opt out."
        ),
    )
    parser.add_argument(
        "--ephemeral-profile",
        action="store_true",
        help="Create a fresh run-scoped browser profile and include a cleanup command in output.",
    )
    parser.add_argument(
        "--proxy-server",
        help="Actual browser HTTP/SOCKS proxy listener. Defaults to the runtime route table.",
    )
    parser.add_argument("--no-proxy", action="store_true", help="Disable ambient and runtime proxy routing.")
    parser.add_argument(
        "--proxy-cert-mode",
        choices=("auto", "import", "ignore", "none"),
        default=os.environ.get("CHROMIUM_TEST_PROXY_CERT_MODE", "import"),
        help=(
            "How to handle proxy TLS interception. auto/import trust a CA in the profile; "
            "ignore adds --ignore-certificate-errors; none does neither."
        ),
    )
    parser.add_argument(
        "--mitm-ca-cert",
        default=os.environ.get("CHROMIUM_TEST_MITM_CA_CERT")
        or os.environ.get("MITMPROXY_CA_CERT")
        or str(DEFAULT_CA_CERT),
        help="CA certificate to import when --proxy-cert-mode is auto or import.",
    )
    parser.add_argument(
        "--mitm-cert-name",
        default=os.environ.get("CHROMIUM_TEST_MITM_CERT_NAME", DEFAULT_CERT_NAME),
        help="Certificate nickname for the Chromium profile NSS DB.",
    )
    parser.add_argument(
        "--remote-allow-origins",
        default=os.environ.get("CHROMIUM_TEST_REMOTE_ALLOW_ORIGINS", "*"),
        help="Value for Chromium --remote-allow-origins. Defaults to '*'.",
    )
    parser.add_argument("--browser-engine", choices=BROWSER_ENGINES, default=DEFAULT_BROWSER_ENGINE,
                        help="chromium (default) is stock Chromium; cloak is the installed CloakBrowser build.")
    parser.add_argument("--chrome-binary", help="Override Chromium/Chrome executable.")
    parser.add_argument("--timezone", type=timezone_mode,
                        default=os.environ.get("CHROMIUM_TEST_TIMEZONE", "auto"),
                        help="Browser TZ: auto (default) follows this host's live egress, so it changes when the "
                             "exit rotates; system leaves the host zone; or an explicit IANA zone.")
    parser.add_argument("--graphics-backend", choices=("auto", "external"), default="auto",
                        help="auto probes headed NVK/Vulkan and otherwise uses ANGLE/GL; external leaves graphics flags to the selected executable.")
    parser.add_argument(
        "--display-backend",
        choices=("auto", "default", "kasmvnc"),
        default="auto",
        help=(
            "Display backend. auto (the default) starts a task-owned loopback-only KasmVNC display and "
            "falls back to the caller-provided legacy display if KasmVNC is unavailable; kasmvnc requires it; "
            "default preserves the legacy display."
        ),
    )
    parser.add_argument(
        "--kasmvnc-display",
        type=int,
        default=20,
        help="Dedicated KasmVNC X display number when --display-backend kasmvnc is selected.",
    )
    parser.add_argument(
        "--kasmvnc-web-port",
        type=int,
        help="KasmVNC local HTTP port; omit to select a free loopback port.",
    )
    parser.add_argument(
        "--headless",
        action="store_true",
        help="Launch Chromium in headless mode for scripted smoke tests.",
    )
    parser.add_argument(
        "--load-extension",
        action="append",
        default=[],
        metavar="DIR",
        help=("Absolute unpacked extension directory containing manifest.json; repeatable. "
              "Replaces --disable-extensions with --disable-extensions-except for these directories."),
    )
    parser.add_argument(
        "--isolated-home",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Use a per-profile HOME so Chrome uses an isolated ~/.pki/nssdb trust store.",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print launch plan only.")

    parser.add_argument(
        "--supervise",
        action="store_true",
        help="Wait for Chromium to exit; required when this launcher is owned by a systemd service.",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON output.")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    if getattr(args, "cleanup_command", None) == "cleanup-profile":
        result = cleanup_profile_dir(Path(args.profile_dir))
        if args.json:
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            print(f"{result['status']}: {result['profile_dir']}" + (f" ({result['reason']})" if "reason" in result else ""))
        return 0 if result["status"] in {"deleted", "not-found"} else 2

    assert_browser_launch_authorization(args)
    try:
        args._load_extensions = validate_extension_dirs(args.load_extension)
    except ValueError as exc:
        raise SystemExit(str(exc))
    runtime = current_runtime()
    runtime_route = load_runtime_route(runtime)
    port = pick_port(args.port)
    task = args.task_opt or args.task_arg or "manual"
    resolved_auth_seed_file, account_resolution = resolve_auth_seed_file(args)
    auth_seed_error = None
    try:
        auth_seed_data = load_auth_seed(resolved_auth_seed_file)
        auth_seed = auth_seed_metadata(resolved_auth_seed_file)
    except SystemExit as exc:
        auth_seed_data = None
        auth_seed_error = str(exc)
        auth_seed = {
            "status": "unusable",
            "path": str(Path(resolved_auth_seed_file).expanduser()) if resolved_auth_seed_file else None,
            "error": auth_seed_error,
        }
        if not (args.json or args.dry_run):
            raise
    auth_next_step = auth_fallback_plan(account_resolution, resolved_auth_seed_file, auth_seed_error)
    if args.account_label:
        account = args.account_label
    elif auth_seed.get("safe_metadata", {}).get("account_label"):
        account = auth_seed["safe_metadata"]["account_label"]
    elif args.account:
        account = args.account
    else:
        account = f"{sanitize_slug(args.program)}-context"
    profile_dir_override = args.profile_dir
    profile_dir = (
        Path(profile_dir_override).expanduser()
        if profile_dir_override
        else default_ephemeral_profile_dir(args.program, args.run_id) if args.ephemeral_profile
        else default_profile_dir(args.program, account)
    )
    if args.no_proxy and args.proxy_server:
        raise SystemExit("--no-proxy cannot combine with --proxy-server")
    if not args.no_proxy and not args.proxy_server:
        args.proxy_server = (
            os.environ.get("CHROMIUM_TEST_PROXY_SERVER")
            or runtime_route.get("browser_proxy")
        )
    # Record the proxy Chrome actually receives, not the route default it overrode.
    runtime_route = {**runtime_route, "browser_proxy": args.proxy_server}
    if args.proxy_cert_mode == "import" and not args.proxy_server:
        raise SystemExit("--proxy-cert-mode import requires a task MITM proxy listener")
    mitm_ca_cert, mitm_ca_origin = resolve_mitm_ca(args.mitm_ca_cert, args.proxy_server)
    if not args.dry_run:
        profile_dir.mkdir(parents=True, exist_ok=True)

    cert_status: dict[str, Any] = {"status": "not-needed"}
    args.ignore_certificate_errors = False
    home_dir = profile_dir / "home" if args.isolated_home else None
    if home_dir and not args.dry_run:
        home_dir.mkdir(parents=True, exist_ok=True)
    if args.proxy_server:
        if args.proxy_cert_mode in {"auto", "import"}:
            if args.dry_run:
                cert_status = {
                    "status": "dry-run",
                    "profile_dir": str(profile_dir),
                    "home_dir": str(home_dir) if home_dir else None,
                    "ca_cert": str(mitm_ca_cert),
                    "cert_name": args.mitm_cert_name,
                    "listener_ca": mitm_ca_origin,
                }
            else:
                try:
                    cert_status = prepare_profile_ca(
                        profile_dir,
                        mitm_ca_cert,
                        args.mitm_cert_name,
                        home_dir=home_dir,
                    )
                except RuntimeError as exc:
                    cert_status = {
                        "status": "import-error",
                        "profile_dir": str(profile_dir),
                        "home_dir": str(home_dir) if home_dir else None,
                        "ca_cert": str(mitm_ca_cert),
                        "cert_name": args.mitm_cert_name,
                        "error": str(exc),
                    }
            if cert_status.get("status") != "trusted":
                if args.proxy_cert_mode == "import" and not args.dry_run:
                    raise SystemExit(
                        "Could not import proxy CA into Chromium profile: "
                        f"{cert_status.get('status')}"
                    )
                if not args.dry_run:
                    args.ignore_certificate_errors = True
            else:
                import hashlib
                cert_status["ca_sha256"] = hashlib.sha256(mitm_ca_cert.read_bytes()).hexdigest()
                cert_status["listener_ca"] = mitm_ca_origin
        elif args.proxy_cert_mode == "ignore":
            cert_status = {"status": "ignored-by-flag"}
            args.ignore_certificate_errors = True
        elif args.proxy_cert_mode == "none":
            cert_status = {"status": "disabled"}

    target_url = args.url
    if auth_seed_data and target_url:
        args.url = None
    command = build_command(args, port, profile_dir)
    args.url = target_url
    # Probe only an automatically selected binary (e.g. the google-chrome
    # fallback when Playwright Chromium is absent); explicit binaries and
    # environment wrappers are operator choices and are not executed here.
    auto_binary = (browser_engine(args) == "chromium" and not getattr(args, "chrome_binary", None)
                   and not os.environ.get("CHROMIUM_TEST_CHROME"))
    if (args._load_extensions and not args.dry_run and auto_binary
            and branded_chrome_ignores_extensions(command[0])):
        raise SystemExit("--load-extension is ignored by branded Google Chrome 137+; use Playwright "
                         "Chromium or Chrome for Testing (the launcher's default when installed)")
    # Only new headless (the full browser) loads extensions; old headless and
    # chrome-headless-shell do not. This launcher always selects new headless.
    if args.headless and "--headless=new" not in command:
        command.insert(1, "--headless=new")
    if args.control_socket:
        command = [flag for flag in command if not flag.startswith("--remote-debugging-")]
        command.insert(1, "--remote-debugging-pipe")
    result = {
        "program": args.program,
        "task": task,
        "account": account,
        "run_id": args.run_id,
        "agent_id": args.agent_id,
        "account_label": args.account_label or account,
        "session_source": args.session_source or auth_seed.get("safe_metadata", {}).get("session_source"),
        "account_resolution": account_resolution,
        "auth_seed": auth_seed,
        "auth_next_step": auth_next_step,
        "port": port,
        "cdp_url": f"http://127.0.0.1:{port}",
        "cdp_version_url": f"http://127.0.0.1:{port}/json/version",
        "profile_dir": str(profile_dir),
        "profile_lifetime": "ephemeral" if args.ephemeral_profile else "persistent",
        "cleanup_command": (
            [
                sys.argv[0],
                "cleanup-profile",
                "--profile-dir",
                str(profile_dir),
                "--json",
            ]
            if args.ephemeral_profile and run_scoped_profile(profile_dir)
            else None
        ),
        "runtime": runtime,
        "runtime_route": runtime_route,
        "mitm_proxy": {
            "status": "configured" if args.proxy_server else "missing",
            "proxy_server": args.proxy_server,
            "source": "explicit/env/route",
        },
        "proxy_server": args.proxy_server,
        "proxy_cert_mode": args.proxy_cert_mode,
        "proxy_cert_status": cert_status,
        "auth_application": {"status": "dry-run" if auth_seed_data and args.dry_run else "none"},
        "command": command,
        "browser_engine": browser_engine(args),
        "browser_engine_info": args._browser_engine_info,
        "display_backend": args.display_backend,
        "dry_run": args.dry_run,
    }
    if args._load_extensions:
        result["load_extensions"] = args._load_extensions
    if browser_engine(args) == "chromium" and (profile_dir / CLOAK_SEED_FILE).exists():
        result["profile_cloak_identity"] = True

    kasmvnc_session: dict[str, Any] | None = None
    kasmvnc_state_dir = profile_dir / "kasmvnc"
    requested_display_backend = args.display_backend
    use_kasmvnc = requested_display_backend in {"auto", "kasmvnc"} and not args.headless
    if use_kasmvnc and args.dry_run:
        kasmvnc_session = {
            "display": f":{args.kasmvnc_display}",
            "listener_host": KASMVNC_LISTENER_HOST,
            "status": "dry-run",
            "web_port": args.kasmvnc_web_port or "auto",
            "web_url": (
                f"http://{KASMVNC_LISTENER_HOST}:{args.kasmvnc_web_port}/"
                if args.kasmvnc_web_port
                else None
            ),
        }
        result["kasmvnc"] = kasmvnc_session

    STARTUP.mark("preparation", "ready")
    proc: subprocess.Popen[Any] | None = None
    bridge = None
    def spawn(command, **kwargs):
        nonlocal bridge
        kwargs["env"] = {**kwargs["env"], **browser_graphics_env(args), **browser_timezone_env(args),
                         **(cloak_license_env() if browser_engine(args) == "cloak" else {})}
        result["timezone"] = args._timezone
        if kasmvnc_session:
            # DISPLAY alone does not select X11 on Wayland hosts. Keep this
            # browser on its owned KasmVNC display, not the ambient desktop.
            command = [command[0], "--ozone-platform=x11", *command[1:]]
            result["command"] = command
        if not args.control_socket:
            return subprocess.Popen(command, **kwargs)
        with STARTUP.phase("adapter-import"):
            from browser_control import PipeBrowser
        with STARTUP.phase("spawn"):
            bridge = PipeBrowser(command, diagnostics=STARTUP, **kwargs)
        try:
            result['cdp_url'] = bridge.serve(port, args.control_socket)
            result['cdp_version_url'] = result['cdp_url'] + '/json/version'
            result['control_socket'] = args.control_socket
            result['control_mode'] = 'pipe-fenced'
            # Display transport is not the driving contract. Native input is
            # intentionally untracked: agent-driven owners must reserve a bounded
            # awaiting-input hold before occasional human intervention.
            result['driving_mode'] = args.driving_mode
            result['activity_tracking'] = args.driving_mode == 'agent-driven'
            result['activity_coverage'] = 'CDP-only' if result['activity_tracking'] else 'native-input-untracked'
        except Exception as exc:
            STARTUP.failed(exc, bridge.process.poll())
            bridge.close()
            if browser_engine(args) == "cloak":
                # The pipe-ready failure above carries no exit code; a license
                # refusal is only visible as the browser's own exit status.
                STARTUP.mark("browser-exit", "failed", exc, bridge.process.returncode)
            raise
        return bridge.process
    if not args.dry_run:
        if auth_seed_error:
            if args.json:
                print(json.dumps(result, indent=2, sort_keys=True))
            else:
                print(f"Auth seed unusable: {auth_seed_error}", file=sys.stderr)
                print("Next: " + "; ".join(auth_next_step.get("steps", [])), file=sys.stderr)
            return 2
        assert_hoster_workload_isolated(runtime)
        result["profile_singleton"] = clear_stale_singleton(profile_dir)
        if use_kasmvnc:
            try:
                kasmvnc_session = start_kasmvnc_session(
                    display=args.kasmvnc_display,
                    web_port=args.kasmvnc_web_port,
                    state_dir=kasmvnc_state_dir,
                )
            except KasmVNCSessionError as exc:
                if requested_display_backend != "auto":
                    raise
                refuse_displayless_fallback(str(exc))
                use_kasmvnc = False
                result["display_backend"] = "default"
                result["display_fallback"] = {
                    "from": "kasmvnc",
                    "to": "default",
                    "reason": str(exc),
                }
            else:
                result["display_backend"] = "kasmvnc"
                kasmvnc_session["state_dir"] = str(kasmvnc_state_dir)
                kasmvnc_session["stop_command"] = [
                    str(Path(__file__).with_name("kasmvnc_session.py")),
                    "stop",
                    "--display",
                    str(args.kasmvnc_display),
                    "--state-dir",
                    str(kasmvnc_state_dir),
                    "--json",
                ]
                result["kasmvnc"] = kasmvnc_session
        try:
            proc = spawn(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={
                    **os.environ,
                    **({"HOME": str(home_dir)} if home_dir else {}),
                    # Chromium's profile HOME may be task-isolated, while the
                    # KasmVNC X server uses the operator's Xauthority cookie.
                    **(
                        {"DISPLAY": kasmvnc_session["display"], "XAUTHORITY": str(Path.home() / ".Xauthority")}
                        if kasmvnc_session
                        else {}
                    ),
                },
                start_new_session=True,
            )
        except OSError:
            if kasmvnc_session:
                stop_kasmvnc_session(args.kasmvnc_display, kasmvnc_state_dir)
            raise
        if kasmvnc_session and requested_display_backend == "auto" and not wait_for_cdp_page(
                result['cdp_url'], timeout=KASMVNC_CDP_READY_SECONDS, alive=lambda: proc.poll() is None):
            # A GUI listener alone is not a usable KasmVNC browser session. Tear
            # down only this task's display, then retry the established Xvfb/
            # screenshot lane inherited from the caller (never an absent one).
            if bridge:
                bridge.close()
                Path(args.control_socket).unlink(missing_ok=True)
                bridge = None
            elif proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=5)
            stop_kasmvnc_session(args.kasmvnc_display, kasmvnc_state_dir)
            kasmvnc_session = None
            refuse_displayless_fallback("Chromium CDP did not become ready on the KasmVNC display")
            result.pop("kasmvnc", None)
            result["display_backend"] = "default"
            result["display_fallback"] = {
                "from": "kasmvnc",
                "to": "default",
                "reason": "Chromium CDP did not become ready on the KasmVNC display",
            }
            proc = spawn(
                command,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                env={**os.environ, **({"HOME": str(home_dir)} if home_dir else {})},
                start_new_session=True,
            )
        spawned = time.monotonic()
        time.sleep(1)
        result["pid"] = proc.pid
        if browser_engine(args) == "cloak" and (code := cloak_startup_exit(proc, spawned)) is not None:
            STARTUP.mark("browser-exit", "failed", RuntimeError("cloak browser exited"), code)
            if bridge:
                bridge.close()
                Path(args.control_socket).unlink(missing_ok=True)
            if kasmvnc_session:
                stop_kasmvnc_session(args.kasmvnc_display, kasmvnc_state_dir)
            raise SystemExit(f"CloakBrowser exited during startup with code {code} "
                             "(76 seat limit, 77 invalid license, 78 license unverified, 79 local config)")
        with STARTUP.phase("auth-application"):
            result["auth_application"] = apply_auth_seed_via_cdp(result['cdp_url'], target_url, auth_seed_data)
            result["auth_next_step"] = auth_application_next_step(result["auth_application"], auth_next_step)

    STARTUP.mark("record-publication")
    if args.json or args.dry_run:
        print(json.dumps(result, indent=2, sort_keys=True), flush=True)
    else:
        print(f"Started Chromium PID {result['pid']} on {result['cdp_url']}", flush=True)
        print(f"Profile: {profile_dir}", flush=True)
        if result["proxy_server"]:
            print(f"Browser proxy: {result['proxy_server']}", flush=True)
            print(f"Proxy cert: {cert_status['status']}", flush=True)

    STARTUP.mark("record-publication", "ready")
    if args.dry_run:
        return 0
    assert proc is not None
    if bridge:
        try:
            while proc.poll() is None:
                time.sleep(5)
        finally:
            bridge.close()
        return proc.returncode
    return wait_for_browser_if_requested(proc, supervise=args.supervise)


if __name__ == "__main__":
    STARTUP.mark("preparation")
    try:
        code = main()
    except Exception as exc:
        STARTUP.failed(exc)
        raise
    raise SystemExit(code)
