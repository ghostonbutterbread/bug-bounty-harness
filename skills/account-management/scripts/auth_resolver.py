#!/usr/bin/env python3
"""Resolve owned account auth handoffs without exposing secret values."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from typing import Any, Callable

from inventory_paths import inventory_lock, inventory_path, shared_base

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    from agents.auth_seed_health import (  # noqa: E402 - repository root is added above
        auth_check_url_warning,
        check_discriminator,
        classify_seed,
        effective_seed_status,
        iso_utc,
        liveness_from_check,
        parse_utc,
        principal_check,
        principal_replacement_conflict,
        seed_auth_material,
        seed_principal,
        seed_status_snapshot,
        utc_now,
    )
except ModuleNotFoundError as exc:  # pragma: no cover - exercised only outside a checkout
    if not str(exc.name or "").startswith("agents"):
        raise
    raise SystemExit(
        f"cannot import agents.auth_seed_health from {REPO_ROOT}; run this script via `bbh` "
        "or from a skill directory linked into a BBH checkout"
    ) from exc


DEFAULT_ROUTE_TABLE = Path(
    "/home/ryushe/projects/ai-policies/skills/proxy-routing-policy/data/proxy_routes.json"
)
DEFAULT_HOSTER_SSH_KEY = Path("/home/ryushe/.ssh/hoster")
AUTH_SEED_REF_PREFIXES = ("auth-seed:", "auth_seed:", "file:")
AUTH_SESSION_MODES = ("browser-bound", "proxy-replayable", "hybrid", "unknown")
# Recorded as out of use; an account whose lifecycle is unknown or unset still resolves.
CLOSED_LIFECYCLES = {"inactive", "suspended", "deleted"}
COOKIE_SPLIT_RE = re.compile(r";\s*")
# Replay the application's request shape rather than guessing which headers
# carry auth.  Cookies are stored separately so the replay client can attach
# them correctly; these hop-by-hop/routing headers must be regenerated locally.
REPLAY_HEADER_DENYLIST = {
    "cookie",
    "host",
    "content-length",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "x-pwnfox-color",
}
SAFE_ACCOUNT_FIELDS = (
    "alias",
    "email",
    "username",
    "user_id",
    "role",
    "tier",
    "tenant_id",
    "organization_access",
    "lifecycle",
    "browser_lease_enabled",
    "capabilities",
    "pwnfox_color",
    "credential_ref",
    "auth_seed_ref",
    "auth_refresh_source",
    "auth_refresh_hint",
    "auth_session_mode",
    "auth_check",
    "auth_check_url",
    "auth_host_filter",
    "auth_session_ttl_hours",
)
SEED_STATUS_KEYS = ("captured_at", "seed_fingerprint", "auth_material", "replayable_cookie_count", "auth_header_names")


def load_json_file(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text())
    except FileNotFoundError:
        return {}
    except json.JSONDecodeError as exc:
        raise SystemExit(f"JSON file is invalid: {path}") from exc
    if not isinstance(data, dict):
        raise SystemExit(f"JSON file must contain an object: {path}")
    return data


def load_inventory(program: str) -> dict[str, Any]:
    path = inventory_path(program)
    inventory = load_json_file(path)
    if inventory.get("status") == "retired":
        replacement = inventory.get("replaced_by", "the current canonical registry")
        raise SystemExit(f"account inventory is retired: {path}; use {replacement}")
    return inventory


def auth_session_mode(inventory: dict[str, Any], account: dict[str, Any] | None) -> str:
    """Return the account override or program default without guessing transport.

    ``auth_refresh_source`` says where auth evidence can be found. This separate
    policy says whether that material may leave its owning browser.
    """
    field = "account" if "auth_session_mode" in (account or {}) else "program"
    mode = (account or {}).get("auth_session_mode", inventory.get("auth_session_mode", "hybrid"))
    if mode not in AUTH_SESSION_MODES:
        # A value written outside the enum must not abort every resolve; treat
        # it as `unknown`, which already fails closed to the browser handoff.
        print(
            f"warning: {field} auth_session_mode {mode!r} is not one of {', '.join(AUTH_SESSION_MODES)}; "
            "treating it as 'unknown' (browser handoff); fix it with account_inventory.py",
            file=sys.stderr,
        )
        return "unknown"
    return mode


def requires_browser_handoff(session_mode: str) -> bool:
    """Fail closed when session portability is unclassified."""
    return session_mode in {"browser-bound", "unknown"}


def current_runtime(explicit: str | None = None) -> str:
    if explicit:
        return explicit.strip().lower()
    runtime = os.environ.get("GHOST_AGENT_RUNTIME")
    if runtime:
        return runtime.strip().lower()
    return socket.gethostname().strip().lower()


def route_table_path(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit).expanduser()
    return DEFAULT_ROUTE_TABLE


def load_route_table(path: Path) -> dict[str, Any]:
    data = load_json_file(path)
    data.setdefault("default_lane", "agent")
    data.setdefault("runtimes", {})
    return data


def infer_ryushe_proxy_mode(runtime: str, route: dict[str, Any]) -> str:
    configured = route.get("ryushe_proxy_mode")
    if configured:
        return str(configured)
    if runtime == "hoster":
        return "direct"
    if runtime in {"openclaw", "ghostonbread"}:
        return "hoster-ssh"
    if runtime in {"ryushespc", "abommie"}:
        return "same-host-localhost"
    return "none"


def resolve_runtime_route(args: argparse.Namespace) -> dict[str, Any]:
    runtime = current_runtime(args.runtime)
    hostname = socket.gethostname().strip().lower()
    table_path = route_table_path(args.route_table)
    table = load_route_table(table_path)
    runtimes = table.get("runtimes") if isinstance(table.get("runtimes"), dict) else {}
    route = runtimes.get(runtime) if isinstance(runtimes.get(runtime), dict) else None
    matched_by = "runtime"
    if route is None and hostname in runtimes and isinstance(runtimes[hostname], dict):
        route = runtimes[hostname]
        matched_by = "hostname"
    if route is None:
        route = {}
        matched_by = "fallback"

    mode = infer_ryushe_proxy_mode(runtime, route)
    ryushe_endpoint = route.get("ryushe_proxy_mcp")
    if not ryushe_endpoint and mode == "direct":
        ryushe_endpoint = "http://ryushespc:3333/mcp"
    elif not ryushe_endpoint and mode == "same-host-localhost":
        ryushe_endpoint = "http://localhost:3333/mcp"

    return {
        "runtime": runtime,
        "hostname": hostname,
        "matched_by": matched_by,
        "route_table": str(table_path),
        "agent_lane": route.get("lane") or table.get("default_lane") or "agent",
        "agent_proxy_server": route.get("browser_proxy") or default_agent_proxy(runtime),
        "agent_mcp": route.get("caido_mcp"),
        "ryushe_proxy_mode": mode,
        "ryushe_proxy_endpoint": ryushe_endpoint,
        "can_query_ryushe_proxy": mode in {"direct", "hoster-ssh", "same-host-localhost"},
    }


def default_agent_proxy(runtime: str) -> str:
    if runtime in {"hoster", "ryushespc", "abommie"}:
        return "http://localhost:8080"
    return "http://hoster:8080"


def safe_account_record(account: dict[str, Any]) -> dict[str, Any]:
    safe = {key: account.get(key) for key in SAFE_ACCOUNT_FIELDS if account.get(key) is not None}
    ref = account.get("auth_seed_ref") or account.get("credential_ref")
    safe["credential_ref_type"] = credential_ref_type(ref)
    return safe


def credential_ref_type(ref: Any) -> str:
    if not ref:
        return "none"
    text = str(ref)
    if text.startswith(("auth-seed:", "auth_seed:")):
        return "auth-seed"
    if text.startswith("file:"):
        return "file"
    if text.startswith("bitwarden:"):
        return "bitwarden"
    if text.startswith("secret-store:"):
        return "secret-store"
    return "reference"


def resolve_account(inventory: dict[str, Any], selector: str | None, program: str) -> dict[str, Any]:
    if not selector:
        return {"status": "none", "inventory_path": str(inventory_path(program))}
    if not inventory:
        return {"status": "missing-inventory", "selector": selector, "inventory_path": str(inventory_path(program))}

    accounts = inventory.get("accounts")
    if not isinstance(accounts, list):
        accounts = []
    normalized = selector.lower()
    by_alias = {
        str(account.get("alias", "")).lower(): account
        for account in accounts
        if isinstance(account, dict) and account.get("alias")
    }
    if normalized in {"integration-profile", "integration_profile"}:
        reserved_aliases = {"integration-profile", "integration_profile"}
        if any(str(account.get("alias", "")).lower() in reserved_aliases for account in accounts if isinstance(account, dict)):
            return {
                "status": "integration-profile-unavailable",
                "selector": selector,
                "inventory_path": str(inventory_path(program)),
            }
        profile = inventory.get("integration_profile")
        if not isinstance(profile, dict) or profile.get("status") != "active":
            return {
                "status": "integration-profile-unavailable",
                "selector": selector,
                "inventory_path": str(inventory_path(program)),
            }
        designated_alias = str(profile.get("account", ""))
        matching_accounts = [
            account
            for account in accounts
            if isinstance(account, dict) and str(account.get("alias", "")).lower() == designated_alias.lower()
        ]
        if len(matching_accounts) == 1 and matching_accounts[0].get("alias") == designated_alias and matching_accounts[0].get("lifecycle") == "active":
            return resolved_account(selector, "integration_profile", matching_accounts[0], program)
        return {
            "status": "integration-profile-unavailable",
            "selector": selector,
            "inventory_path": str(inventory_path(program)),
        }

    if normalized in by_alias:
        return resolved_account(selector, "alias", by_alias[normalized], program)

    for account in accounts:
        if isinstance(account, dict) and str(account.get("pwnfox_color", "")).lower() == normalized:
            return resolved_account(selector, "pwnfox_color", account, program)

    lanes = inventory.get("pwnfox_lanes")
    if isinstance(lanes, list):
        for lane in lanes:
            if not isinstance(lane, dict):
                continue
            if str(lane.get("color", "")).lower() != normalized:
                continue
            alias = str(lane.get("account", "")).lower()
            if alias in by_alias:
                return resolved_account(selector, "pwnfox_lane", by_alias[alias], program)

    return {"status": "not-found", "selector": selector, "inventory_path": str(inventory_path(program))}


def resolved_account(selector: str, matched_by: str, account: dict[str, Any], program: str) -> dict[str, Any]:
    return {
        "status": "resolved",
        "selector": selector,
        "matched_by": matched_by,
        "inventory_path": str(inventory_path(program)),
        "account": account,
    }


def auth_seed_path(account: dict[str, Any] | None) -> Path | None:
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


def default_auth_seed_path(program: str, account: dict[str, Any], selector: str) -> Path:
    label = str(account.get("alias") or account.get("pwnfox_color") or selector)
    label = re.sub(r"[^A-Za-z0-9_.-]+", "-", label).strip("-").lower() or "account"
    return shared_base() / program / "credentials" / "auth_seeds" / f"{label}.json"


def update_account_record(
    program: str, account_alias: str | None, mutate: Callable[[dict[str, Any]], bool]
) -> bool:
    """Apply ``mutate(account) -> changed`` to one inventory account and save atomically."""
    if not account_alias:
        return False
    path = inventory_path(program)
    with inventory_lock():
        data = load_inventory(program)
        for account in data.get("accounts", []):
            if isinstance(account, dict) and str(account.get("alias", "")) == account_alias:
                if not mutate(account):
                    return False
                break
        else:
            return False
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
            tmp_name = handle.name
        Path(tmp_name).replace(path)
        return True


def ensure_auth_seed_ref(
    program: str, account_alias: str | None, seed_path: Path, seed_status: dict[str, Any] | None = None
) -> None:
    desired = f"auth-seed:{seed_path}"

    def mutate(account: dict[str, Any]) -> bool:
        changed = account.get("auth_seed_ref") != desired
        account["auth_seed_ref"] = desired
        if seed_status is not None and account.get("auth_seed_status") != seed_status:
            account["auth_seed_status"] = seed_status
            changed = True
        return changed

    update_account_record(program, account_alias, mutate)


def record_auth_seed_status(program: str, account_alias: str | None, seed_status: dict[str, Any]) -> dict[str, Any]:
    """Persist the non-secret seed status projection after a liveness check.

    Recording is secondary to the resolution itself, so an inventory write
    failure is reported in the result instead of aborting it.
    """

    def mutate(account: dict[str, Any]) -> bool:
        account["auth_seed_status"] = seed_status
        return True

    try:
        written = update_account_record(program, account_alias, mutate)
    except (OSError, SystemExit) as exc:  # load_json_file reports invalid JSON via SystemExit
        return {"status": "error", "error_type": exc.__class__.__name__}
    return {"status": "recorded" if written else "account-not-found"}


def inspect_auth_seed(path: Path | None, required_header_names: list[str] | tuple[str, ...] = ()) -> dict[str, Any]:
    if not path:
        return {"status": "none"}
    if not path.exists():
        return {"status": "missing", "path": str(path)}
    info = path.stat()
    mode = stat.S_IMODE(info.st_mode)
    if mode & 0o077:
        return {"status": "bad-permissions", "path": str(path), "mode": oct(mode)}
    data = load_json_file(path)
    return {
        "status": "available",
        "path": str(path),
        "mode": oct(mode),
        "cookie_count": len(data.get("cookies", [])) if isinstance(data.get("cookies"), list) else 0,
        "header_names": sorted(str(k) for k in data.get("headers", {}).keys())
        if isinstance(data.get("headers"), dict)
        else [],
        "safe_metadata": {
            key: data.get(key)
            for key in ("account_label", "session_source")
            if data.get(key) is not None
        },
        **seed_status_snapshot(data, required_header_names, fingerprint=f"{info.st_mtime_ns}:{info.st_size}"),
        # Hashed identity tells only; compare with principal_check, never print identifiers.
        "principal": seed_principal(data),
    }


def seed_snapshot(seed_meta: dict[str, Any]) -> dict[str, Any] | None:
    """Inventory projection fields from an inspected seed, or None when unreadable."""
    if seed_meta.get("status") != "available":
        return None
    return {key: seed_meta.get(key) for key in SEED_STATUS_KEYS}


def observed_seed_status(
    account: dict[str, Any] | None, seed_meta: dict[str, Any], auth_check: dict[str, Any], *, declared_check: bool
) -> tuple[dict[str, Any], bool]:
    """Return the seed status this resolution observed and whether to record it.

    Only the account's declared auth check is evidence about the seed: a caller's
    one-off ``--target-url`` (for example recon's own target) may refuse the seed
    for reasons unrelated to its validity, so its result is reported, not saved.
    An inconclusive check never replaces a definitive live/expired result for the
    same capture. Without a recordable result, a changed seed snapshot (new
    capture, or no replayable material) is still recorded so inventory-only
    readers see it.
    """
    snapshot = seed_snapshot(seed_meta)
    stored_raw = (account or {}).get("auth_seed_status")
    stored = stored_raw if isinstance(stored_raw, dict) else {}
    prior = effective_seed_status(stored, snapshot)
    if snapshot is None:
        return prior, False
    liveness = liveness_from_check(auth_check) if declared_check else None
    if liveness is not None and not (
        liveness["last_verified_result"] == "unknown" and prior.get("last_verified_result") in {"live", "expired"}
    ):
        return {**snapshot, **liveness}, True
    return prior, prior != stored


def is_declared_check(account: dict[str, Any] | None, target: dict[str, str | None]) -> bool:
    """Whether the check about to run is the account's declared auth check."""
    if not target.get("url"):
        return False
    declared = auth_check_target(account, target_url=None, method_override=None)
    return check_discriminator(declared["method"], declared["url"]) == check_discriminator(target["method"], target["url"])


def load_auth_seed_values(path: Path | None) -> dict[str, Any] | None:
    if not path:
        return None
    meta = inspect_auth_seed(path)
    if meta.get("status") != "available":
        return None
    return load_json_file(path)


def cookie_header(seed: dict[str, Any]) -> str | None:
    cookies = seed.get("cookies")
    if not isinstance(cookies, list):
        return None
    pairs = []
    for cookie in cookies:
        if not isinstance(cookie, dict):
            continue
        name = cookie.get("name")
        value = cookie.get("value")
        if name is None or value is None:
            continue
        pairs.append(f"{name}={value}")
    return "; ".join(pairs) if pairs else None


AUTH_CHECK_METHODS = ("GET", "HEAD", "POST")


def auth_check_target(
    account: dict[str, Any] | None, *, target_url: str | None, method_override: str | None
) -> dict[str, str | None]:
    """Resolve a program-declared safe auth endpoint without app-specific code."""
    configured = (account or {}).get("auth_check")
    config = configured if isinstance(configured, dict) else {}
    url = target_url or config.get("url") or (account or {}).get("auth_check_url")
    method = str(method_override or config.get("method") or "GET").upper()
    if method not in AUTH_CHECK_METHODS:
        raise ValueError(f"unsupported auth check method: {method}")
    return {"url": str(url) if url else None, "method": method}


def auth_check_required_headers(account: dict[str, Any] | None) -> list[str]:
    config = (account or {}).get("auth_check")
    names = config.get("required_header_names") if isinstance(config, dict) else []
    return [str(name).lower() for name in names] if isinstance(names, list) else []


def host_filter_from_auth_target(target: dict[str, str | None]) -> str | None:
    url = target.get("url")
    if not url:
        return None
    return urllib.parse.urlsplit(url).hostname


def non_discriminating_response(headers: Any) -> str | None:
    """Name why a 2xx auth-check response cannot prove the seed is live.

    A CDN cache hit never reached the origin with our credentials, and an HTML
    document (an SPA shell, or a login page reached through a followed redirect)
    is typically served 200 whether or not the session is valid.
    """
    cache = " ".join(str(headers.get(name) or "") for name in ("cf-cache-status", "x-cache", "x-cache-status")).lower()
    if any(marker in cache for marker in ("hit", "stale", "updating")):
        return "cached-response"
    try:
        if int(str(headers.get("age") or "0").strip()) > 0:
            return "cached-response"
    except ValueError:
        pass
    if str(headers.get("content-type") or "").lower().startswith("text/html"):
        return "html-document"
    return None


def gated_auth_check(
    target: dict[str, str | None], timeout: float, seed_path: Path | None, seed_meta: dict[str, Any]
) -> dict[str, Any]:
    """Run the declared liveness check only when the seed holds replayable auth."""
    url = target.get("url")
    if url and seed_meta.get("status") == "available" and seed_meta.get("auth_material") == "absent":
        check: dict[str, Any] = {"status": "skipped", "reason": "no-replayable-auth-material", "url": url}
    else:
        check = run_auth_check(url, str(target["method"]), timeout, seed_path)
    warning = auth_check_url_warning(url)
    if warning:
        check["discriminator_warning"] = warning
    return check


def run_auth_check(url: str | None, method: str, timeout: float, seed_path: Path | None) -> dict[str, Any]:
    if not url:
        return {"status": "skipped", "reason": "no-target-url"}
    seed = load_auth_seed_values(seed_path)
    if not seed:
        return {"status": "skipped", "reason": "no-usable-auth-seed", "url": url}

    headers = {}
    if isinstance(seed.get("headers"), dict):
        headers.update({str(k): str(v) for k, v in seed["headers"].items()})
    cookie = cookie_header(seed)
    if cookie and "Cookie" not in headers:
        headers["Cookie"] = cookie

    request = urllib.request.Request(url, method=method.upper(), headers=headers)
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
    try:
        with opener.open(request, timeout=timeout) as response:
            code = int(response.status)
            result = {
                "status": "passed" if 200 <= code < 400 else "failed",
                "url": url,
                "method": method.upper(),
                "status_code": code,
            }
            reason = non_discriminating_response(response.headers) if 200 <= code < 300 else None
            if reason:
                result.update(status="inconclusive", reason=reason)
            return result
    except urllib.error.HTTPError as exc:
        return {
            "status": "failed" if exc.code in {401, 403} else "error",
            "url": url,
            "method": method.upper(),
            "status_code": exc.code,
        }
    except Exception as exc:
        return {
            "status": "error",
            "url": url,
            "method": method.upper(),
            "error_type": exc.__class__.__name__,
        }


def auth_color(account: dict[str, Any], selector: str) -> str:
    hint = str(account.get("auth_refresh_hint") or "")
    if hint.lower().startswith("pwnfox:"):
        return hint.split(":", 1)[1].strip().lower()
    if account.get("pwnfox_color"):
        return str(account["pwnfox_color"]).strip().lower()
    return selector.strip().lower()


def host_filter_from_args(args: argparse.Namespace, account: dict[str, Any] | None) -> str | None:
    explicit = getattr(args, "host_filter", None)
    if explicit:
        return explicit
    endpoint_host = host_filter_from_auth_target(
        auth_check_target(account, target_url=getattr(args, "target_url", None), method_override=getattr(args, "method", None))
    )
    if endpoint_host:
        return endpoint_host
    if account and account.get("auth_host_filter"):
        return str(account["auth_host_filter"])
    return None


def auth_check_capture_path(account: dict[str, Any] | None, args: argparse.Namespace) -> str | None:
    if getattr(args, "host_filter", None):
        return None
    url = auth_check_target(
        account, target_url=getattr(args, "target_url", None), method_override=getattr(args, "method", None)
    ).get("url")
    return urllib.parse.urlsplit(url).path if url else None


def build_pwnfox_httpql(
    color: str,
    host_filter: str | None = None,
    request_path: str | None = None,
    required_headers: list[str] | None = None,
    require_cookie: bool = False,
) -> str:
    # Match the whole header line: a bare colour also matches paths such as /redirects/.
    clauses = [f'req.raw.cont:"X-PwnFox-Color: {color}"']
    if host_filter:
        clauses.append(f'req.host.cont:"{host_filter}"')
    if request_path:
        clauses.append(f'req.path.cont:"{request_path}"')
    for header_name in required_headers or []:
        normalized = str(header_name).strip()
        if normalized and re.fullmatch(r"[A-Za-z0-9-]+", normalized):
            clauses.append(f'req.raw.cont:"{normalized.title()}:"')
    if require_cookie:
        clauses.append('req.raw.cont:"Cookie:"')
    return " AND ".join(clauses)


def mcp_call(endpoint: str, tool_name: str, arguments: dict[str, Any], timeout: float = 12.0) -> dict[str, Any]:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": arguments},
    }
    request = urllib.request.Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8", errors="replace"))
    result = data.get("result") if isinstance(data, dict) else None
    if isinstance(result, dict) and result.get("isError"):
        text = ""
        content = result.get("content")
        if isinstance(content, list) and content and isinstance(content[0], dict):
            text = str(content[0].get("text", ""))
        raise RuntimeError(text or f"MCP tool {tool_name} returned an error")
    return data


def mcp_text_json(data: dict[str, Any]) -> dict[str, Any]:
    content = data.get("result", {}).get("content")
    if not isinstance(content, list) or not content or not isinstance(content[0], dict):
        raise RuntimeError("MCP response did not contain text content")
    text = content[0].get("text")
    if not isinstance(text, str):
        raise RuntimeError("MCP response text was not a string")
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise RuntimeError("MCP response text JSON was not an object")
    return parsed


PROXY_DISCOVERY_FIELDS = ["id", "request.host", "request.path", "request.method", "request.created_at"]
STATIC_REQUEST_SUFFIXES = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".avif", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".webm", ".mp3",
)
# A wedged Caido MCP accepts TCP but never answers; these mean "unresponsive".
PROXY_UNREACHABLE_ERRORS = (TimeoutError, socket.timeout, urllib.error.URLError, ConnectionError, OSError)
PROXY_UNRESPONSIVE_NEXT = (
    "Ryushe's Caido MCP did not answer: ask Ryushe to restart Caido or its MCP server, "
    "or use the Bitwarden fallback; do not retry in a loop"
)


def request_id_from_proxy_item(item: dict[str, Any]) -> str | None:
    request = item.get("request")
    candidates = [item.get("id"), request.get("id") if isinstance(request, dict) else None]
    for candidate in candidates:
        if candidate is not None and str(candidate):
            return str(candidate)
    return None


def full_proxy_request_by_id(endpoint: str, request_id: str) -> dict[str, Any] | None:
    parsed = mcp_text_json(
        mcp_call(
            endpoint,
            "get_requests_by_ids",
            {
                "ids": [request_id],
                "fields": ["id", "request"],
                "serialization": {"include_body": False, "max_text_body_chars": 0},
            },
        )
    )
    results = parsed.get("results")
    if not isinstance(results, list):
        return None
    for result in results:
        if not isinstance(result, dict) or str(result.get("id")) != request_id:
            continue
        item = result.get("item")
        if isinstance(item, dict) and str(item.get("id")) == request_id:
            return item
    return None


def proxy_filters(
    color: str, host_filter: str | None, request_path: str | None, required_headers: list[str] | None
) -> list[str]:
    """HTTPQL filters to try in order: with a Cookie header first, then without."""
    return [
        build_pwnfox_httpql(color, host_filter, request_path, required_headers=required_headers, require_cookie=cookie)
        for cookie in (True, False)
    ]


def proxy_project_name(endpoint: str) -> str | None:
    """Name of Ryushe's active Caido project; Caido MCP reads only that project.

    A missing tool or malformed answer reads as unknown; a timeout propagates
    so a wedged MCP is reported before any history query.
    """
    try:
        info = mcp_text_json(mcp_call(endpoint, "get_project_info", {}))
    except (RuntimeError, ValueError, urllib.error.HTTPError):
        # An HTTP error answer (for example a missing tool) means the MCP is alive.
        return None
    project = info.get("project") if isinstance(info.get("project"), dict) else info
    name = project.get("name") if isinstance(project, dict) else None
    return name if isinstance(name, str) and name.strip() else None


def project_context(name: str | None, program: str) -> dict[str, Any] | None:
    if not name:
        return None
    normalized = [re.sub(r"[^a-z0-9]", "", value.lower()) for value in (name, program)]
    matches = bool(all(normalized) and (normalized[0] in normalized[1] or normalized[1] in normalized[0]))
    return {"name": name[:120], "matches_program": matches}


def list_proxy_requests(
    endpoint: str, color: str, host_filter: str | None, request_path: str | None, limit: int,
    required_headers: list[str] | None = None,
) -> list[dict[str, Any]]:
    order = {"target": "req", "field": "created_at", "direction": "desc"}
    for query in proxy_filters(color, host_filter, request_path, required_headers):
        data = mcp_call(
            endpoint,
            "list_requests",
            {
                "filter": query,
                "limit": limit,
                "order": order,
                "fields": PROXY_DISCOVERY_FIELDS,
                "serialization": {"include_body": False, "max_text_body_chars": 0},
            },
        )
        parsed = mcp_text_json(data)
        listed = parsed.get("items")
        if not isinstance(listed, list):
            continue
        full_items = []
        for listed_item in listed:
            if not isinstance(listed_item, dict):
                continue
            request_id = request_id_from_proxy_item(listed_item)
            if not request_id:
                continue
            full_item = full_proxy_request_by_id(endpoint, request_id)
            if full_item:
                full_items.append(full_item)
        if full_items:
            return full_items
    return []


def first_header(headers: dict[str, Any], name: str) -> str | None:
    for key, value in headers.items():
        if str(key).lower() != name.lower():
            continue
        if isinstance(value, list):
            return "; ".join(str(part) for part in value if part is not None)
        return str(value)
    return None


def selected_headers(headers: dict[str, Any]) -> dict[str, str]:
    selected: dict[str, str] = {}
    for key, value in headers.items():
        lower = str(key).lower()
        if lower in REPLAY_HEADER_DENYLIST:
            continue
        if isinstance(value, list):
            text = ", ".join(str(part) for part in value if part is not None)
        else:
            text = str(value)
        if text:
            selected[str(key)] = text
    return selected


def parse_cookie_header(header: str | None, request_url: str | None, host: str | None) -> list[dict[str, Any]]:
    if not header:
        return []
    cookies: list[dict[str, Any]] = []
    for part in COOKIE_SPLIT_RE.split(header):
        if not part or "=" not in part:
            continue
        name, value = part.split("=", 1)
        name = name.strip()
        if not name:
            continue
        cookie: dict[str, Any] = {
            "name": name,
            "value": value.strip(),
            "path": "/",
            "secure": True,
        }
        if request_url:
            cookie["url"] = request_url
        elif host:
            cookie["url"] = f"https://{host}/"
        cookies.append(cookie)
    return cookies


def seed_from_proxy_items(
    items: list[dict[str, Any]],
    account: dict[str, Any],
    color: str,
    program: str,
    required_headers: list[str] | None = None,
) -> dict[str, Any]:
    """Build a seed from the newest usable request of exactly this PwnFox colour.

    Static assets are skipped, and a request carrying a credential header
    (``Authorization``, a declared required header, or another auth-named
    header) is preferred over a newer one with cookies only, such as a beacon.
    """
    candidates = []
    for item in items:
        request = item.get("request")
        if not isinstance(request, dict):
            continue
        headers = request.get("headers")
        if not isinstance(headers, dict):
            continue
        if str(first_header(headers, "X-PwnFox-Color") or "").strip().lower() != color.lower():
            continue
        if urllib.parse.urlsplit(str(request.get("path") or "")).path.lower().endswith(STATIC_REQUEST_SUFFIXES):
            continue
        cookies = parse_cookie_header(first_header(headers, "Cookie"), request.get("url"), request.get("host"))
        selected = selected_headers(headers)
        names = {str(key).lower() for key in headers}
        if any(name.lower() not in names for name in (required_headers or [])):
            continue
        if not cookies and not selected:
            continue
        has_credential_header = bool(seed_auth_material({"headers": selected}, required_headers or [])["auth_header_names"])
        candidates.append((not has_credential_header, len(candidates), item, request, cookies, selected))
    if candidates:
        _, _, item, request, cookies, selected = min(candidates, key=lambda row: row[:2])
        return {
            "status": "found",
            "seed": {
                "account_label": account.get("alias"),
                "pwnfox_color": color,
                "program": program,
                "session_source": "ryushe-proxy",
                "source_request_id": request.get("id") or item.get("id"),
                "source_host": request.get("host"),
                "source_path": request.get("path"),
                "source_time": request.get("created_at") or item.get("time"),
                "cookies": cookies,
                "headers": selected,
            },
            "provenance": {
                "request_id": request.get("id") or item.get("id"),
                "host": request.get("host"),
                "path": request.get("path"),
                "time": request.get("created_at") or item.get("time"),
                "cookie_count": len(cookies),
                "header_names": sorted(selected.keys()),
                "candidates_seen": len(candidates),
            },
        }
    return {"status": "no-usable-auth-material", "items_seen": len(items)}


REMOTE_PROXY_QUERY_SCRIPT = r'''
import base64, json, socket, sys, urllib.error, urllib.request
def mcp_call(endpoint, tool_name, arguments):
    payload = {"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":tool_name,"arguments":arguments}}
    req = urllib.request.Request(endpoint, data=json.dumps(payload).encode(), headers={"Content-Type":"application/json","Accept":"application/json, text/event-stream"})
    with urllib.request.urlopen(req, timeout=12) as response:
        data = json.loads(response.read().decode("utf-8", errors="replace"))
    result = data.get("result") if isinstance(data, dict) else None
    if isinstance(result, dict) and result.get("isError"):
        content = result.get("content")
        text = content[0].get("text", "") if isinstance(content, list) and content and isinstance(content[0], dict) else ""
        raise RuntimeError(text or "MCP tool " + tool_name + " returned an error")
    return data
def text_json(data):
    content = data.get("result", {}).get("content") if isinstance(data, dict) else None
    text = content[0].get("text") if isinstance(content, list) and content and isinstance(content[0], dict) else None
    parsed = json.loads(text or "{}")
    if not isinstance(parsed, dict):
        raise RuntimeError("MCP response text JSON was not an object")
    return parsed
def project_name(endpoint):
    try:
        info = text_json(mcp_call(endpoint, "get_project_info", {}))
    except (RuntimeError, ValueError, urllib.error.HTTPError):
        return None
    project = info.get("project") if isinstance(info.get("project"), dict) else info
    name = project.get("name") if isinstance(project, dict) else None
    return name if isinstance(name, str) and name.strip() else None
def fetch(args):
    endpoint = args["endpoint"]
    project = project_name(endpoint)
    order = {"target":"req","field":"created_at","direction":"desc"}
    items = []
    for query in args["filters"]:
        data = mcp_call(endpoint, "list_requests", {"filter":query, "limit":args.get("limit", 50), "order":order, "fields":["id", "request.host", "request.path", "request.method", "request.created_at"], "serialization":{"include_body":False,"max_text_body_chars":0}})
        listed = [item for item in text_json(data).get("items", []) if isinstance(item, dict)]
        for listed_item in listed:
            request_id = listed_item.get("id") or (listed_item.get("request") or {}).get("id")
            if request_id is None:
                continue
            detail = text_json(mcp_call(endpoint, "get_requests_by_ids", {"ids":[str(request_id)], "fields":["id", "request"], "serialization":{"include_body":False,"max_text_body_chars":0}}))
            results = detail.get("results")
            for result in results if isinstance(results, list) else []:
                if not isinstance(result, dict) or str(result.get("id")) != str(request_id):
                    continue
                item = result.get("item")
                if isinstance(item, dict) and str(item.get("id")) == str(request_id):
                    items.append(item)
                    break
        if items:
            break
    return {"status":"items","items":items,"project":project}
args = json.loads(base64.b64decode(sys.argv[1]).decode())
try:
    print(json.dumps(fetch(args)))
except (socket.timeout, TimeoutError, urllib.error.URLError, ConnectionError, OSError) as exc:
    print(json.dumps({"status":"ryushe-proxy-unresponsive","error_type":exc.__class__.__name__}))
except (RuntimeError, ValueError) as exc:
    print(json.dumps({"status":"mcp-error","error":str(exc)[:300]}))
'''


def fetch_proxy_items(
    route: dict[str, Any], color: str, host_filter: str | None, request_path: str | None,
    required_headers: list[str], limit: int,
) -> dict[str, Any]:
    """Fetch candidate requests from Ryushe's proxy; ``{"status": "items", ...}`` on success."""
    mode = route.get("ryushe_proxy_mode")
    endpoint = route.get("ryushe_proxy_endpoint")
    if mode in {"direct", "same-host-localhost"}:
        if not endpoint:
            return {"status": "blocked", "reason": "missing-ryushe-proxy-endpoint"}
        try:
            project = proxy_project_name(str(endpoint))
            items = list_proxy_requests(str(endpoint), color, host_filter, request_path, limit, required_headers)
        except PROXY_UNREACHABLE_ERRORS as exc:
            return {"status": "ryushe-proxy-unresponsive", "error_type": exc.__class__.__name__}
        except (RuntimeError, ValueError) as exc:
            return {"status": "mcp-error", "error": str(exc)[:300]}
        return {"status": "items", "items": items, "project": project}
    if mode == "hoster-ssh":
        payload = {
            "endpoint": endpoint or "http://ryushespc:3333/mcp",
            "filters": proxy_filters(color, host_filter, request_path, required_headers),
            "limit": limit,
        }
        encoded = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        command = [
            "ssh",
            "-i",
            str(DEFAULT_HOSTER_SSH_KEY),
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ControlMaster=no",
            "-T",
            "ryushe@hoster",
            "python3",
            "-",
            encoded,
        ]
        try:
            proc = subprocess.run(
                command,
                input=REMOTE_PROXY_QUERY_SCRIPT,
                text=True,
                capture_output=True,
                timeout=35,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return {"status": "ryushe-proxy-unresponsive", "error_type": "TimeoutExpired"}
        if proc.returncode != 0:
            return {
                "status": "ssh-error",
                "returncode": proc.returncode,
                "stderr": proc.stderr.strip()[-500:],
            }
        try:
            result = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return {"status": "ssh-output-invalid"}
        return result if isinstance(result, dict) else {"status": "ssh-output-invalid"}
    return {"status": "blocked", "reason": "runtime-route-does-not-allow-ryushe-proxy", "ryushe_proxy_mode": mode}


def query_proxy_seed(
    route: dict[str, Any], account: dict[str, Any], color: str, program: str,
    host_filter: str | None, request_path: str | None, required_headers: list[str], limit: int,
) -> dict[str, Any]:
    fetched = fetch_proxy_items(route, color, host_filter, request_path, required_headers, limit)
    if fetched.get("status") != "items":
        return fetched
    items = fetched.get("items")
    result = seed_from_proxy_items(items if isinstance(items, list) else [], account, color, program, required_headers)
    project = project_context(fetched.get("project"), program)
    if project:
        result["proxy_project"] = project
    return result


def write_auth_seed(path: Path, seed: dict[str, Any]) -> None:
    # Do not silently replace (or chmod) an existing secret whose provenance is
    # uncertain. The operator must inspect ownership before repairing its mode.
    try:
        existing = path.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None:
        if not stat.S_ISREG(existing.st_mode) or existing.st_uid != os.getuid():
            raise SystemExit(f"Auth seed destination is not an owned regular file: {path}; inspect it and choose an owned path")
        if stat.S_IMODE(existing.st_mode) & 0o077:
            raise SystemExit(
                f"Auth seed has unsafe permissions: {path} mode={oct(stat.S_IMODE(existing.st_mode))}; "
                "verify ownership and contents, then restrict it to mode 0600 yourself before retrying"
            )
    # The writer owns the capture time; a caller re-writing loaded seed data keeps its original value.
    seed = {"captured_at": iso_utc(utc_now()), **seed}
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    tmp_name = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            tmp_name = handle.name
            # Establish permissions on the open descriptor before any secret
            # bytes are written, independent of the caller's umask.
            os.fchmod(handle.fileno(), 0o600)
            json.dump(seed, handle, indent=2, sort_keys=True)
            handle.write("\n")
        Path(tmp_name).replace(path)
    finally:
        if tmp_name is not None:
            Path(tmp_name).unlink(missing_ok=True)


def refresh_from_ryushe_proxy(args: argparse.Namespace) -> dict[str, Any]:
    """Refresh one account's seed from Ryushe's proxy.

    The new capture replaces the stored seed only when it has the requested
    colour, keeps any credential header the stored seed had, and is the same
    principal. With ``--auth-check`` (opt-in: one direct target request outside
    any task MITM) it must also pass the declared auth check first; otherwise,
    as before, it is installed unverified (``resolve --refresh`` re-checks
    afterwards unless ``--no-auth-check``).
    """
    inventory = load_inventory(args.program)
    resolution = resolve_account(inventory, args.account, args.program)
    account = resolution.get("account") if resolution.get("status") == "resolved" else None
    route = resolve_runtime_route(args)
    if not account:
        return {
            "status": "unresolved-account",
            "program": args.program,
            "account_selector": args.account,
            "account_resolution": {
                key: resolution.get(key)
                for key in ("status", "selector", "matched_by", "inventory_path")
                if resolution.get(key) is not None
            },
            "runtime_route": route,
        }
    session_mode = auth_session_mode(inventory, account)
    if requires_browser_handoff(session_mode):
        return {
            "status": "not-permitted",
            "reason": "browser-bound-session-must-not-be-copied-from-ryushe-proxy",
            "auth_session_mode": session_mode,
            "account": safe_account_record(account),
            "runtime_route": route,
            "safe_next": "provision the exact owned browser profile and use the private manual-login handoff",
        }
    if account.get("auth_refresh_source") != "ryushe-proxy":
        return {
            "status": "not-permitted",
            "reason": "account-record-does-not-permit-ryushe-proxy",
            "account": safe_account_record(account),
            "runtime_route": route,
        }
    seed_path = auth_seed_path(account) or default_auth_seed_path(args.program, account, args.account)
    color = auth_color(account, args.account)
    host_filter = host_filter_from_args(args, account)
    request_path = auth_check_capture_path(account, args)
    required_headers = auth_check_required_headers(account)
    query_result = query_proxy_seed(route, account, color, args.program, host_filter, request_path, required_headers, args.limit)
    project = query_result.get("proxy_project")

    def refused(status: str, proxy_query: dict[str, Any], next_step: str, **extra: Any) -> dict[str, Any]:
        return {
            "status": status,
            "program": args.program,
            "account_selector": args.account,
            "account": safe_account_record(account),
            "runtime_route": route,
            "proxy_query": proxy_query,
            "host_filter": host_filter,
            **extra,
            "safe_next": next_step,
        }

    if query_result.get("status") == "ryushe-proxy-unresponsive":
        return refused("ryushe-proxy-unresponsive", dict(query_result), PROXY_UNRESPONSIVE_NEXT)
    if query_result.get("status") != "found":
        next_step = "use Bitwarden fallback or generate fresh traffic in the requested PwnFox color"
        if project and not project["matches_program"]:
            next_step = (
                f"Ryushe's active Caido project is {project['name']!r}, not this program, and Caido MCP reads only "
                "the active project: ask Ryushe to switch projects (agents cannot), then retry; " + next_step
            )
        return refused("no-matching-proxy-auth", {k: v for k, v in query_result.items() if k != "seed"}, next_step)
    seed = dict(query_result["seed"])
    source_time = parse_utc(seed.get("source_time"))
    if source_time is not None and source_time <= utc_now():
        # The proxied request is when this material was last seen in use.
        seed["captured_at"] = iso_utc(source_time)
    provenance = query_result.get("provenance", {})
    material = seed_auth_material(seed, required_headers)
    if material["auth_material"] != "present":
        # Do not replace an existing seed with one that cannot authenticate.
        return refused(
            "no-matching-proxy-auth",
            {"status": "no-replayable-auth-material", "provenance": provenance},
            "generate fresh authenticated traffic in the requested PwnFox color, or use the Bitwarden fallback",
        )
    existing = load_auth_seed_values(seed_path) or {}
    if seed_auth_material(existing, required_headers)["auth_header_names"] and not material["auth_header_names"]:
        # A cookie-only capture (often a beacon on a broad host filter) would
        # silently drop the credential header the stored seed authenticates with.
        return refused(
            "no-matching-proxy-auth",
            {"status": "candidate-lacks-credential-header", "provenance": provenance},
            "narrow --host-filter to the API host that carries the credential header, or generate fresh "
            "authenticated API traffic in the requested PwnFox color; the stored seed was kept",
        )
    incoming_principal = seed_principal(seed)
    identity = principal_check(incoming_principal, account, inventory.get("accounts") or [])
    conflicts = principal_replacement_conflict(seed_principal(existing), incoming_principal)
    if (conflicts or identity["status"] == "other-alias") and not getattr(args, "replace_principal", False):
        return refused(
            "principal-mismatch",
            {"status": "different-principal", "provenance": provenance},
            "the captured session belongs to a different principal than the stored seed or this alias; the stored "
            "seed was kept. Check the PwnFox colour/lane, or rerun with --replace-principal only if this alias "
            "really changed account",
            principal_check=identity,
            principal_conflicts=conflicts,
        )
    seed.setdefault("captured_at", iso_utc(utc_now()))
    verification = verify_candidate_seed(account, seed, seed_path, args)
    if verification and verification.get("status") == "failed":
        return refused(
            "stale-source",
            {"status": "candidate-failed-auth-check", "provenance": provenance},
            "the newest proxy session is already rejected by the declared auth check; the stored seed was kept. "
            "Ask Ryushe to log in again in the requested PwnFox color, or use the Bitwarden fallback",
            auth_check=verification,
        )
    write_auth_seed(seed_path, seed)
    auth_seed = inspect_auth_seed(seed_path, required_headers)
    seed_status = seed_snapshot(auth_seed)
    if seed_status is not None and verification and liveness_from_check(verification) is not None:
        seed_status = {**seed_status, **liveness_from_check(verification)}
    ensure_auth_seed_ref(args.program, account.get("alias"), seed_path, seed_status)
    refreshed_account = {**account, "auth_seed_ref": f"auth-seed:{seed_path}", "auth_seed_status": seed_status}
    result = {
        "status": "refreshed",
        "program": args.program,
        "account_selector": args.account,
        "account": safe_account_record(refreshed_account),
        "runtime_route": route,
        "auth_seed": auth_seed,
        "auth_seed_usability": classify_seed(refreshed_account),
        "principal_check": identity,
        "proxy_provenance": provenance,
        "host_filter": host_filter,
        "safe_next": "use auth_seed.path through chromium-test/proxy-curl and keep replay on the agent MITM lane",
    }
    result["auth_check"] = verification or {
        "status": "skipped",
        "reason": "no-declared-auth-check" if getattr(args, "auth_check", False) else "auth-check-not-requested",
    }
    result["verified"] = bool(verification and verification.get("status") == "passed")
    if project:
        result["proxy_project"] = project
    return result


def verify_candidate_seed(
    account: dict[str, Any], seed: dict[str, Any], seed_path: Path, args: argparse.Namespace
) -> dict[str, Any] | None:
    """With ``--auth-check``, run the declared auth check against a not-yet-installed seed.

    Returns None unless the caller opted in and the account declares a check
    URL, so a refresh sends no target traffic by default. The candidate lives
    in a private temporary file next to the seed and is always removed.
    """
    if not getattr(args, "auth_check", False):
        return None
    target = auth_check_target(account, target_url=None, method_override=None)
    if not target["url"]:
        return None
    candidate = seed_path.with_name(f".{seed_path.name}.candidate")
    try:
        write_auth_seed(candidate, seed)
        return run_auth_check(target["url"], str(target["method"]), getattr(args, "timeout", 8.0), candidate)
    finally:
        candidate.unlink(missing_ok=True)


def proxy_refresh_plan(
    account: dict[str, Any] | None, route: dict[str, Any], auth_check: dict[str, Any], session_mode: str
) -> dict[str, Any]:
    if not account:
        return {"status": "not-applicable", "reason": "no-resolved-account"}
    if auth_check.get("status") == "passed":
        return {"status": "not-needed", "reason": "auth-check-passed"}
    if requires_browser_handoff(session_mode):
        return {
            "status": "not-permitted",
            "reason": "browser-bound-session-must-not-be-copied-from-ryushe-proxy",
            "auth_session_mode": session_mode,
        }
    if account.get("auth_refresh_source") != "ryushe-proxy":
        return {
            "status": "not-permitted",
            "reason": "account-record-does-not-permit-ryushe-proxy",
            "auth_refresh_source": account.get("auth_refresh_source"),
        }

    mode = route.get("ryushe_proxy_mode")
    if mode == "direct":
        status = "needs-adapter"
        action = "query Ryushe-proxy directly from Hoster"
    elif mode == "hoster-ssh":
        status = "needs-adapter"
        action = "run one-shot Hoster SSH proxy lookup, then close SSH"
    elif mode == "same-host-localhost":
        status = "needs-adapter"
        action = "query same-host localhost Ryushe-proxy"
    else:
        return {
            "status": "blocked",
            "reason": "runtime-route-does-not-allow-ryushe-proxy",
            "ryushe_proxy_mode": mode,
        }
    return {
        "status": status,
        "action": action,
        "ryushe_proxy_mode": mode,
        "auth_refresh_hint": account.get("auth_refresh_hint"),
        "endpoint": route.get("ryushe_proxy_endpoint"),
        "note": "Run refresh-from-ryushe-proxy or resolve --refresh to write a locked-down auth seed.",
    }


def bitwarden_plan(account: dict[str, Any] | None, auth_check: dict[str, Any], proxy_plan: dict[str, Any]) -> dict[str, Any]:
    if not account:
        return {"status": "not-applicable"}
    if auth_check.get("status") == "passed":
        return {"status": "not-needed"}
    ref = account.get("credential_ref")
    ref_type = credential_ref_type(ref)
    if ref_type == "bitwarden":
        return {
            "status": "available",
            "credential_ref_type": "bitwarden",
            "next": "load bitwarden in resolver/broker context and create or refresh a locked-down auth seed",
        }
    if proxy_plan.get("status") in {"blocked", "not-permitted", "needs-adapter"}:
        return {
            "status": "fallback-possible-with-approval",
            "credential_ref_type": ref_type,
            "next": "use Bitwarden only if a matching item is recorded or Ryushe approves lookup",
        }
    return {"status": "not-needed"}


def resolve(args: argparse.Namespace) -> dict[str, Any]:
    inventory = load_inventory(args.program)
    resolution = resolve_account(inventory, args.account, args.program)
    account = resolution.get("account") if resolution.get("status") == "resolved" else None
    route = resolve_runtime_route(args)
    session_mode = auth_session_mode(inventory, account)
    if account and str(account.get("lifecycle", "")).lower() in CLOSED_LIFECYCLES:
        return {
            "status": "account-not-active",
            "program": args.program,
            "account_selector": args.account,
            "account_resolution": {
                key: resolution.get(key)
                for key in ("status", "selector", "matched_by", "inventory_path")
                if resolution.get(key) is not None
            },
            "account": safe_account_record(account),
            "auth_session_mode": session_mode,
            "auth_source": "none",
            "auth_seed": {"status": "not-inspected", "reason": "account-not-active"},
            "auth_check": {"status": "not-run", "reason": "account-not-active"},
            "runtime_route": route,
            "safe_next": safe_next("account-not-active"),
        }
    if account and requires_browser_handoff(session_mode):
        return {
            "status": "needs-browser-handoff",
            "program": args.program,
            "account_selector": args.account,
            "account_resolution": {
                key: resolution.get(key)
                for key in ("status", "selector", "matched_by", "inventory_path")
                if resolution.get(key) is not None
            },
            "account": safe_account_record(account),
            "auth_session_mode": session_mode,
            "auth_source": "browser-owned-profile",
            "auth_seed": {"status": "not-inspected", "reason": "browser-bound-session"},
            "auth_check": {"status": "not-run", "reason": "browser-bound-session"},
            "runtime_route": route,
            "proxy_refresh": {
                "status": "not-permitted",
                "reason": "browser-bound-session-must-not-be-copied-from-ryushe-proxy",
                "auth_session_mode": session_mode,
            },
            "bitwarden": {"status": "not-applicable", "reason": "browser-bound-session"},
            "safe_next": safe_next("needs-browser-handoff"),
        }
    seed_path = auth_seed_path(account)
    required_headers = auth_check_required_headers(account)
    seed = inspect_auth_seed(seed_path, required_headers)
    target = auth_check_target(account, target_url=args.target_url, method_override=args.method)
    declared_check = is_declared_check(account, target)

    def check_seed(path: Path | None, meta: dict[str, Any]) -> dict[str, Any]:
        # The live check is a direct request to the target, outside any task MITM.
        if getattr(args, "no_auth_check", False):
            return {"status": "skipped", "reason": "no-auth-check-requested", "url": target.get("url")}
        return gated_auth_check(target, args.timeout, path, meta)

    auth_check = check_seed(seed_path, seed)
    seed_status, should_record = observed_seed_status(account, seed, auth_check, declared_check=declared_check)
    usability = seed_usability(account, seed, seed_status)
    proxy_plan = proxy_refresh_plan(account, route, auth_check, session_mode)
    if ready_without_check(seed, auth_check, usability):
        proxy_plan = {"status": "not-needed", "reason": "stored-auth-seed-available"}
    refreshed = False
    if (
        getattr(args, "refresh", False)
        and account
        and auth_check.get("status") != "passed"
        and proxy_plan.get("status") == "needs-adapter"
    ):
        refresh_result = refresh_from_ryushe_proxy(args)
        if refresh_result.get("status") == "refreshed":
            seed_path = auth_seed_path({**account, "auth_seed_ref": refresh_result["account"].get("auth_seed_ref")})
            seed = inspect_auth_seed(seed_path, required_headers)
            auth_check = check_seed(seed_path, seed)
            seed_status, should_record = observed_seed_status(account, seed, auth_check, declared_check=declared_check)
            usability = seed_usability(account, seed, seed_status)
            proxy_plan = {"status": "completed", "provenance": refresh_result.get("proxy_provenance", {})}
            refreshed = True
        else:
            proxy_plan = {**proxy_plan, "refresh_attempt": refresh_result}
    status_record = record_auth_seed_status(args.program, account.get("alias"), seed_status) if account and should_record else None
    if not declared_check and liveness_from_check(auth_check) is not None:
        # A one-off --target-url result is reported here and in auth_check only.
        status_record = {**(status_record or {"status": "not-recorded"}), "check_result": "not-recorded:one-off-check-url"}
    bw_plan = bitwarden_plan(account, auth_check, proxy_plan)

    if auth_check.get("status") == "passed":
        status = "ready"
        auth_source = "stored-auth-seed"
    elif ready_without_check(seed, auth_check, usability):
        status = "ready"
        auth_source = seed.get("safe_metadata", {}).get("session_source") or "stored-auth-seed"
    elif refreshed and seed.get("auth_material") == "present" and auth_check.get("status") != "failed":
        status = "ready"
        auth_source = "ryushe-proxy-refresh"
    elif proxy_plan.get("status") == "needs-adapter":
        status = "needs-proxy-refresh-adapter"
        auth_source = "ryushe-proxy-refresh"
    elif bw_plan.get("status") in {"available", "fallback-possible-with-approval"}:
        status = "needs-bitwarden"
        auth_source = "bitwarden"
    elif resolution.get("status") != "resolved":
        status = "unresolved-account"
        auth_source = "none"
    else:
        status = "manual-needed"
        auth_source = "manual"

    result = {
        "status": status,
        "program": args.program,
        "account_selector": args.account,
        "account_resolution": {
            key: resolution.get(key)
            for key in ("status", "selector", "matched_by", "inventory_path")
            if resolution.get(key) is not None
        },
        "account": safe_account_record(account or {}),
        "auth_session_mode": session_mode,
        "auth_source": auth_source,
        "auth_seed": seed,
        "auth_seed_usability": usability,
        "auth_check": auth_check,
        "runtime_route": route,
        "proxy_refresh": proxy_plan,
        "bitwarden": bw_plan,
        "safe_next": safe_next(status),
    }
    if status_record is not None:
        result["auth_seed_status_record"] = status_record
    if account and seed.get("status") == "available":
        identity = principal_check(seed.get("principal") or {}, account, inventory.get("accounts") or [])
        result["principal_check"] = identity
        if identity["status"] == "other-alias":
            result["warnings"] = [
                f"auth seed identity matches inventory alias(es) {', '.join(identity['matches_aliases'])}, not "
                f"{account.get('alias')!r}: the seed may hold another account's session (do not use it for a "
                "cross-account comparison), or this row duplicates that account and can be recovered through its "
                "email/credential_ref"
            ]
    return result


def seed_usability(account: dict[str, Any] | None, seed_meta: dict[str, Any], seed_status: dict[str, Any]) -> dict[str, Any]:
    """Classify the seed this resolution saw; an unreadable seed file is unusable."""
    if seed_meta.get("status") in {"missing", "bad-permissions"}:
        return {"state": "unusable", "reasons": [f"seed-file-{seed_meta['status']}"]}
    return classify_seed(account or {}, status=seed_status)


def ready_without_check(seed_meta: dict[str, Any], auth_check: dict[str, Any], usability: dict[str, Any]) -> bool:
    """Readiness when no check could discriminate auth state (no URL, or an
    inconclusive cached/HTML response): a stored seed with replayable auth is
    ready unless its recorded status already says it is stale or unusable."""
    return (
        seed_meta.get("status") == "available"
        and seed_meta.get("auth_material") == "present"
        and (
            auth_check.get("reason") in {"no-target-url", "no-auth-check-requested"}
            or auth_check.get("status") == "inconclusive"
        )
        and usability.get("state") not in {"stale", "unusable"}
    )


def safe_next(status: str) -> str:
    if status == "ready":
        return "use auth_seed.path through chromium-test/proxy-curl and keep replay on the agent MITM lane"
    if status == "needs-proxy-refresh-adapter":
        return "wire the Ryushe-proxy extraction adapter, write refreshed values to auth_seed_ref, then retry resolve"
    if status == "needs-bitwarden":
        return "load Bitwarden in resolver context and create or refresh a locked-down auth seed; do not pass plaintext credentials to agents"
    if status == "unresolved-account":
        return "load account-management and register or select an owned account alias/color"
    if status == "account-not-active":
        return "select an active owned account; if this one works again, record it with account_inventory.py add-account --lifecycle active"
    if status == "needs-browser-handoff":
        return "lease and provision the exact owned Chromium profile, publish only its loopback handoff UI with Tailscale Serve plus SSH fallback, mark awaiting-input, and pause"
    return "ask Ryushe for manual auth refresh or a safe auth-check URL"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    route = sub.add_parser("route", help="Resolve current runtime route metadata.")
    route.add_argument("--runtime")
    route.add_argument("--route-table")
    route.set_defaults(func=lambda args: resolve_runtime_route(args))

    res = sub.add_parser("resolve", help="Resolve safe account auth handoff metadata.")
    res.add_argument("--program", required=True)
    res.add_argument("--account", required=True, help="Account alias, PwnFox color, or active integration-profile.")
    res.add_argument("--target-url", help="Safe read-only URL for auth validation.")
    res.add_argument("--host-filter", help="Restrict Ryushe-proxy lookup to a host substring, such as canva.com.")
    res.add_argument("--method", choices=AUTH_CHECK_METHODS, help="Override the program-declared auth-check method.")
    res.add_argument("--timeout", type=float, default=8.0)
    res.add_argument("--limit", type=int, default=80, help="Maximum proxy requests to inspect during refresh.")
    res.add_argument("--refresh", action="store_true", help="If stored auth is not ready, refresh from approved Ryushe-proxy source.")
    res.add_argument(
        "--no-auth-check",
        action="store_true",
        help="Offline lookup: do not send the live auth-check request to the target (it bypasses any task MITM); "
        "readiness then comes from seed material and recorded status.",
    )
    res.add_argument("--runtime")
    res.add_argument("--route-table")
    res.set_defaults(func=resolve)

    refresh = sub.add_parser("refresh-from-ryushe-proxy", help="Refresh one account/color auth seed from approved Ryushe-proxy traffic.")
    refresh.add_argument("--program", required=True)
    refresh.add_argument("--account", required=True, help="Account alias, PwnFox color, or active integration-profile.")
    refresh.add_argument("--target-url", help="Safe URL used only to derive a host filter when --host-filter is omitted.")
    refresh.add_argument("--host-filter", help="Restrict Ryushe-proxy lookup to a host substring, such as canva.com.")
    refresh.add_argument("--limit", type=int, default=80, help="Maximum proxy requests to inspect.")
    refresh.add_argument(
        "--auth-check",
        action="store_true",
        help="Opt in: verify the captured session with the declared auth check (one direct target request, "
        "outside any task MITM) and keep the stored seed if it fails. Off by default.",
    )
    refresh.add_argument("--timeout", type=float, default=8.0, help="Timeout for the --auth-check request.")
    refresh.add_argument(
        "--replace-principal",
        action="store_true",
        help="Allow replacing a stored seed whose identity differs from the captured session.",
    )
    refresh.add_argument("--runtime")
    refresh.add_argument("--route-table")
    refresh.set_defaults(func=refresh_from_ryushe_proxy)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    result = args.func(args)
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
