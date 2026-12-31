#!/usr/bin/env python3
"""Non-secret owned account/resource inventory for bug bounty agent handoffs."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from inventory_paths import inventory_lock, inventory_path, program_key

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

try:
    from agents.account_burn import burn_status, burn_summary, is_ryushes_own  # noqa: E402 - repository root is added above
    from agents.auth_seed_health import auth_check_url_warning, classify_seed  # noqa: E402
    from agents.scope_puller import recorded_origin, scopes_root  # noqa: E402
except ModuleNotFoundError as exc:  # pragma: no cover - exercised only outside a checkout
    if not str(exc.name or "").startswith("agents"):
        raise
    raise SystemExit(
        f"cannot import {exc.name} from {REPO_ROOT}; run this script via `bbh` "
        "or from a skill directory linked into a BBH checkout"
    ) from exc


SCHEMA_VERSION = 6
AUTH_SESSION_MODES = ("browser-bound", "proxy-replayable", "hybrid", "unknown")
LINK_STATUSES = ("linked", "unlinked", "unknown")
INTEGRATION_STATUSES = ("connected", "disconnected", "unknown")
INTEGRATION_PROFILE_STATUSES = ("active", "inactive", "unknown")
# The researcher email each platform issues. Which exact address to use is email-access-policy's call.
PLATFORM_EMAIL_DOMAINS = {
    "bugcrowd": "bugcrowdninja.com",
    "hackerone": "wearehackerone.com",
    "intigriti": "intigriti.me",
    "yeswehack": "yeswehack.ninja",
}
LEGACY_LIFECYCLE_MIGRATIONS = {"live": "active"}
# Applied only when add-account creates an alias; updates keep stored values.
ADD_ACCOUNT_CREATE_DEFAULTS = {"lifecycle": "unknown", "destructible": "unknown", "source": "manual"}
FORBIDDEN_HINTS = (
    "password",
    "passwd",
    "cookie",
    "bearer ",
    "authorization:",
    "token",
    "secret",
    "api_key",
    "apikey",
    "private key",
    "reset link",
    "recovery code",
)
SECRET_VALUE_PATTERN = re.compile(
    r"\b[a-z0-9_-]*(?:passwords?|passwds?|cookies?|tokens?|secrets?|api[_-]?keys?|"
    r"private[_\s-]?keys?|reset[_\s-]?links?|recovery[_\s-]?codes?|authorization)[a-z0-9_-]*\b(?:\s*\[[^\]]*\])*[\"']?\s*[:=]\s*[\"']?\S+"
    r"|\bheaders?(?:\s*\[[^\]]*\])+\s*[:=]\s*\S+|\bheaders?\s*=\s*\S+|\bheaders?[\"']?\s*:\s*[\{\[]"
    r"|\bbearer\s+(?!of\b)\S+"
    r"|-----BEGIN [A-Z ]*PRIVATE KEY-----",
    re.IGNORECASE,
)

TRIGGER_WORD_SPLIT = re.compile(r"[\s:=\[\"']")

LEGACY_PWNFOX_COLOR_FILTER = 'req.raw.cont:"X-PwnFox-Color" AND req.raw.cont:"{color}"'
PWNFOX_CONFIG = {
    "header_name": "X-PwnFox-Color",
    "header_value_format": "lowercase color string",
    "caido_httpql_presence_filter": 'req.raw.cont:"X-PwnFox-Color"',
    # The whole header line: a bare colour also matches paths such as /redirects/.
    "caido_httpql_color_filter_template": 'req.raw.cont:"X-PwnFox-Color: {color}"',
    "observed_values": [],
}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def blank_inventory(program: str) -> dict[str, Any]:
    program = program_key(program)
    now = utc_now()
    return {
        "schema_version": SCHEMA_VERSION,
        "program": program,
        "auth_session_mode": "hybrid",
        "created_at": now,
        "updated_at": now,
        "accounts": [],
        "primary_idor_accounts": [],
        "integration_profile": None,
        "resources": [],
        "pwnfox_lanes": [],
        "proxy_identity": {
            "pwnfox": dict(PWNFOX_CONFIG),
        },
        "notes": [
            "Non-secret owned-account inventory. Do not store passwords, cookies, tokens, reset links, API keys, or private request bodies here."
        ],
    }


def load_inventory(program: str) -> dict[str, Any]:
    program = program_key(program)
    path = inventory_path(program)
    if not path.exists():
        return blank_inventory(program)
    with path.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise SystemExit(f"account inventory must be a JSON object: {path}")
    if data.get("status") == "retired":
        replacement = data.get("replaced_by", "the current canonical registry")
        raise SystemExit(f"account inventory is retired: {path}; use {replacement}")
    version = data.get("schema_version", 1)
    if version in (1, 2, 3, 4, 5):
        # Older schemas lacked lifecycle/lease/session-transport policy fields.
        # Preserve records while making safe defaults visible on the next save.
        for account in data.get("accounts", []):
            if not isinstance(account, dict):
                continue
            account.setdefault("role", "unknown")
            account.setdefault("tier", "unknown")
            account.setdefault("lifecycle", "unknown")
            account.setdefault("browser_lease_enabled", False)
            account.setdefault("organization_access", [])
            account.setdefault("linked_logins", [])
            account.setdefault("integrations", [])
        data.setdefault("auth_session_mode", "hybrid")
        data["schema_version"] = SCHEMA_VERSION
    elif version != SCHEMA_VERSION:
        raise SystemExit(f"unsupported account inventory schema version {version}: {path}")
    data.setdefault("program", program)
    data.setdefault("auth_session_mode", "hybrid")
    if data["auth_session_mode"] not in AUTH_SESSION_MODES:
        raise SystemExit(f"invalid auth_session_mode {data['auth_session_mode']!r}")
    data.setdefault("accounts", [])
    data.setdefault("primary_idor_accounts", [])
    data.setdefault("integration_profile", None)
    data.setdefault("resources", [])
    data.setdefault("pwnfox_lanes", [])
    data.setdefault("proxy_identity", {})
    data["proxy_identity"].setdefault("pwnfox", dict(PWNFOX_CONFIG))
    for key, value in PWNFOX_CONFIG.items():
        data["proxy_identity"]["pwnfox"].setdefault(key, value)
    if data["proxy_identity"]["pwnfox"].get("caido_httpql_color_filter_template") == LEGACY_PWNFOX_COLOR_FILTER:
        data["proxy_identity"]["pwnfox"]["caido_httpql_color_filter_template"] = PWNFOX_CONFIG["caido_httpql_color_filter_template"]
    data.setdefault("notes", [])
    normalized_aliases: set[str] = set()
    for account in data["accounts"]:
        if not isinstance(account, dict):
            raise SystemExit("account inventory accounts must contain JSON objects")
        normalized_alias = str(account.get("alias", "")).lower()
        if normalized_alias in {"integration-profile", "integration_profile"}:
            raise SystemExit("account alias integration-profile is reserved for the designated integration profile")
        if normalized_alias in normalized_aliases:
            raise SystemExit("account aliases must be unique without regard to case")
        normalized_aliases.add(normalized_alias)
        account.setdefault("linked_logins", [])
        account.setdefault("integrations", [])
    if not isinstance(data["primary_idor_accounts"], list) or not all(isinstance(alias, str) for alias in data["primary_idor_accounts"]):
        raise SystemExit("primary_idor_accounts must be a list of account aliases")
    known_aliases = {str(account.get("alias", "")).lower() for account in data["accounts"]}
    if len({alias.lower() for alias in data["primary_idor_accounts"]}) != len(data["primary_idor_accounts"]):
        raise SystemExit("primary_idor_accounts must not repeat an account alias")
    if any(alias.lower() not in known_aliases for alias in data["primary_idor_accounts"]):
        raise SystemExit("primary_idor_accounts must reference existing owned account aliases")
    profile = data["integration_profile"]
    if profile is not None:
        if not isinstance(profile, dict) or not profile.get("account"):
            raise SystemExit("integration_profile must be null or an object with an account alias")
        if profile.get("status", "active") not in INTEGRATION_PROFILE_STATUSES:
            raise SystemExit(f"invalid integration_profile status {profile.get('status')!r}")
        profile.setdefault("status", "active")
    return data


def save_inventory(program: str, data: dict[str, Any]) -> Path:
    program = program_key(program)
    path = inventory_path(program)
    path.parent.mkdir(parents=True, exist_ok=True)
    data["program"] = program
    data["schema_version"] = SCHEMA_VERSION
    data["updated_at"] = utc_now()

    with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent, delete=False) as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")
        tmp_name = handle.name
    Path(tmp_name).replace(path)
    return path


def reject_secretish(values: dict[str, Any]) -> None:
    for key, value in values.items():
        if value is None:
            continue
        text = str(value).lower()
        # Prose and seed *references* may name auth concepts or .tokens.json
        # without containing credentials. Reject actual assignment/header forms.
        if key in {"notes", "source", "auth_refresh_hint", "auth_seed_ref", "destructible_reason"}:
            match = SECRET_VALUE_PATTERN.search(unquote(text))
            # Name the trigger without echoing any value: the word before the separator.
            word = TRIGGER_WORD_SPLIT.split(match.group(0), maxsplit=1)[0][:40] if match else ""
            trigger = f"a credential-assignment form starting {word!r} at character {match.start()}" if match else None
        else:
            hint = next((hint for hint in FORBIDDEN_HINTS if hint in text), None)
            trigger = f"the word {hint.strip()!r} at character {text.index(hint)}" if hint else None
        if trigger:
            raise SystemExit(
                f"refusing to store possible secret material in field {key!r}: matched {trigger}; "
                "reword that part (this field stores non-secret metadata only)"
            )


def compact_record(values: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in values.items() if value not in (None, "")}


def parse_organization_access(values: list[str] | None) -> list[dict[str, str]] | None:
    """Parse repeatable ORG[:TIER[:PLAN]] records without storing secrets."""
    if not values:
        return None
    records: list[dict[str, str]] = []
    for value in values:
        parts = value.split(":", 2)
        if not parts[0]:
            raise SystemExit("--organization-access requires ORG[:TIER[:PLAN]]")
        record = {"organization": parts[0]}
        if len(parts) > 1 and parts[1]:
            record["tier"] = parts[1]
        if len(parts) > 2 and parts[2]:
            record["plan"] = parts[2]
        records.append(record)
    return records


def upsert(items: list[dict[str, Any]], record: dict[str, Any], keys: tuple[str, ...]) -> str:
    now = utc_now()
    for item in items:
        if all(str(item.get(key, "")) == str(record.get(key, "")) for key in keys):
            item.update(record)
            item["updated_at"] = now
            return "updated"
    record.setdefault("created_at", now)
    record["updated_at"] = now
    items.append(record)
    return "added"


def cmd_migrate_lifecycle(args: argparse.Namespace) -> int:
    """Rewrite recognized legacy account lifecycles to canonical values."""
    data = load_inventory(args.program)
    changes: list[dict[str, str]] = []
    for account in data["accounts"]:
        lifecycle = account.get("lifecycle")
        if not isinstance(lifecycle, str):
            continue
        canonical = LEGACY_LIFECYCLE_MIGRATIONS.get(lifecycle.lower())
        if canonical is None:
            continue
        changes.append({"alias": str(account.get("alias", "")), "from": lifecycle, "to": canonical})
        if not args.dry_run:
            account["lifecycle"] = canonical

    path = inventory_path(args.program)
    if changes and not args.dry_run:
        path = save_inventory(args.program, data)
    result = {
        "status": "dry-run" if args.dry_run else "migrated" if changes else "no-changes",
        "program": program_key(args.program),
        "path": str(path),
        "changes": changes,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


def program_platform(program: str) -> str | None:
    """The platform the program's saved scope records, or None when it doesn't say."""
    return recorded_origin(scopes_root() / program_key(program))[0]


def signup_email_line(program: str) -> str:
    """Which email domain a new account on this program should use."""
    platform = program_platform(program)
    if platform is None:
        return (
            f"Platform: not recorded in {scopes_root() / program_key(program)}; "
            "find out which one it is before signing up an account (pullscope)"
        )
    domain = PLATFORM_EMAIL_DOMAINS.get(platform)
    if domain is None:
        return f"Platform: {platform}; no signup email is set for it. Check the program's testing-policy.md, else ask Ryushe and log the answer there (email-access-policy)"
    return f"Platform: {platform}; sign up accounts with an @{domain} email unless the program's rules name another (email-access-policy)"


def wrong_platform_email_warning(program: str, email: str | None) -> str | None:
    platform = program_platform(program) if email else None
    domain = PLATFORM_EMAIL_DOMAINS.get(platform or "")
    if domain is None or email.strip().lower().endswith(f"@{domain}"):
        return None
    return (
        f"{program} is on {platform}, but {email} isn't an @{domain} address. Recorded anyway; "
        "use the platform's own email for the next account unless the program's rules say otherwise (email-access-policy)"
    )


def cmd_init(args: argparse.Namespace) -> int:
    data = load_inventory(args.program)
    path = save_inventory(args.program, data)
    print(path)
    print(signup_email_line(args.program))
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    path = inventory_path(args.program)
    if not path.exists():
        raise SystemExit(f"no account inventory at {path}; check the program name, or create it with `init {args.program}`")
    data = load_inventory(args.program)
    if args.json:
        for account in data["accounts"]:
            account["can_burn"], account["can_burn_why"] = burn_status(account)
        print(json.dumps(data, indent=2, sort_keys=True))
        return 0

    print(f"Path: {path}")
    print(signup_email_line(args.program))
    print(f"Accounts: {len(data.get('accounts', []))}")
    for line in burn_summary(data["accounts"]):
        print(line)
    profile = data.get("integration_profile")
    if profile:
        print(f"Integration profile: {profile.get('account')} ({profile.get('status')})")
    if data["primary_idor_accounts"]:
        print("Primary IDOR accounts: " + ", ".join(data["primary_idor_accounts"]))
    for account in data.get("accounts", []):
        parts = [
            account.get("alias", ""),
            account.get("email") or account.get("username") or "",
            f"user_id={account.get('user_id')}" if account.get("user_id") else "",
            f"role={account.get('role')}" if account.get("role") else "",

            f"pwnfox={account.get('pwnfox_color')}" if account.get("pwnfox_color") else "",
            burn_label(account),
            seed_state_label(account),
        ]
        print("  - " + " ".join(part for part in parts if part))
    print(f"Resources: {len(data.get('resources', []))}")
    for resource in data.get("resources", []):
        parts = [
            resource.get("type", ""),
            resource.get("id", ""),
            f"name={resource.get('name')}" if resource.get("name") else "",
            f"owner={resource.get('owner')}" if resource.get("owner") else "",
            f"cleanup={resource.get('cleanup_needed')}" if resource.get("cleanup_needed") else "",
        ]
        print("  - " + " ".join(part for part in parts if part))
    print(f"PwnFox lanes: {len(data.get('pwnfox_lanes', []))}")
    pwnfox = data.get("proxy_identity", {}).get("pwnfox", {})
    if pwnfox:
        print(f"PwnFox header: {pwnfox.get('header_name')}")
        print(f"PwnFox presence filter: {pwnfox.get('caido_httpql_presence_filter')}")
    for lane in data.get("pwnfox_lanes", []):
        print(f"  - {lane.get('color')} -> {lane.get('account')}")
    return 0


def burn_label(account: dict[str, Any]) -> str:
    answer, why = burn_status(account)
    return f"can_burn={answer}" + (f" ({why})" if why else "")


def seed_state_label(account: dict[str, Any]) -> str:
    """Planning-time auth-seed usability, from non-secret inventory metadata only."""
    verdict = classify_seed(account)
    if verdict["state"] == "none":
        return ""
    return f"seed={verdict['state']}({','.join(verdict['reasons'])})"


def positive_hours(value: str) -> float:
    try:
        hours = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected a positive number of hours") from exc
    if not hours > 0 or hours == float("inf"):
        raise argparse.ArgumentTypeError("expected a positive number of hours")
    return hours


def cmd_add_account(args: argparse.Namespace) -> int:
    if args.alias.lower() in {"integration-profile", "integration_profile"}:
        raise SystemExit("account alias integration-profile is reserved for the designated integration profile")
    warning = auth_check_url_warning(args.auth_check_url)
    if warning:
        print(f"warning: {warning}", file=sys.stderr)
    email_warning = wrong_platform_email_warning(args.program, args.email)
    if email_warning:
        print(f"warning: {email_warning}", file=sys.stderr)
    if args.destructible == "no" and not args.destructible_reason:
        raise SystemExit("--destructible no needs --destructible-reason: nearly every account can be burned, so say what makes this one hard to replace")
    values = compact_record(
        {
            "alias": args.alias,
            "email": args.email,
            "username": args.username,
            "user_id": args.user_id,
            "role": args.role,

            "tier": args.tier,
            "tenant_id": args.tenant_id,
            "organization_access": parse_organization_access(args.organization_access),
            "lifecycle": args.lifecycle,
            "browser_lease_enabled": (None if args.browser_lease_enabled is None else args.browser_lease_enabled == "yes"),
            "capabilities": args.capability or None,
            "credential_ref": args.credential_ref,
            "auth_seed_ref": args.auth_seed_ref,
            "auth_refresh_source": args.auth_refresh_source,
            "auth_refresh_hint": args.auth_refresh_hint,
            "auth_session_mode": args.auth_session_mode,
            "auth_check_url": args.auth_check_url,
            "auth_host_filter": args.auth_host_filter,
            "auth_session_ttl_hours": args.auth_session_ttl_hours,
            "pwnfox_color": args.pwnfox_color,
            "destructible": args.destructible,
            "destructible_reason": args.destructible_reason,
            "source": args.source,
            "notes": args.notes,
        }
    )
    reject_secretish(values)
    data = load_inventory(args.program)
    normalized_alias = args.alias.lower()
    if any(
        str(account.get("alias", "")).lower() == normalized_alias and account.get("alias") != args.alias
        for account in data["accounts"]
    ):
        raise SystemExit("account aliases must be unique without regard to case")
    existing = next((account for account in data["accounts"] if account.get("alias") == args.alias), None)
    if args.destructible == "yes" and not args.destructible_reason and is_ryushes_own(args.email or (existing or {}).get("email")):
        raise SystemExit("this is one of Ryushe's own addresses (plain, +1 or +2): pass --destructible-reason with who allowed it or which program limit leaves no other")
    if existing is not None and args.destructible and not args.destructible_reason:
        existing.pop("destructible_reason", None)  # it explained the old label
    # Update only what was passed: omitted flags keep stored values, and
    # auth_check merges per key so a method-only update keeps its URL and
    # required_header_names. Defaults apply when the alias is first created.
    auth_check = compact_record({"url": args.auth_check_url, "method": args.auth_check_method})
    if existing is None:
        values = {**ADD_ACCOUNT_CREATE_DEFAULTS, **values, "auth_check": {"method": "GET", **auth_check}}
    else:
        if auth_check:
            stored_check = existing.get("auth_check")
            values["auth_check"] = {**(stored_check if isinstance(stored_check, dict) else {}), **auth_check}
        # Recorded capture/verification metadata belongs to one seed; repointing drops it.
        if args.auth_seed_ref and existing.get("auth_seed_ref") != args.auth_seed_ref:
            existing.pop("auth_seed_status", None)
    action = upsert(data["accounts"], values, ("alias",))
    account_by_alias(data, args.alias).setdefault("linked_logins", [])
    account_by_alias(data, args.alias).setdefault("integrations", [])
    if args.pwnfox_color is not None:
        assign_pwnfox_color(
            data, account_by_alias(data, args.alias), args.pwnfox_color, source=args.source or values.get("source")
        )
    path = save_inventory(args.program, data)
    print(f"{action} account {args.alias} in {path}")
    return 0


def cmd_set_auth_session_mode(args: argparse.Namespace) -> int:
    data = load_inventory(args.program)
    data["auth_session_mode"] = args.auth_session_mode
    path = save_inventory(args.program, data)
    print(f"set auth_session_mode={args.auth_session_mode} in {path}")
    return 0


def cmd_set_primary_idor_accounts(args: argparse.Namespace) -> int:
    data = load_inventory(args.program)
    aliases = [account_by_alias(data, alias)["alias"] for alias in args.account]
    if len({alias.lower() for alias in aliases}) != len(aliases):
        raise SystemExit("primary IDOR accounts must not repeat an alias")
    data["primary_idor_accounts"] = aliases
    path = save_inventory(args.program, data)
    print(f"set primary IDOR accounts in {path}: {', '.join(aliases)}")
    return 0


def account_by_alias(data: dict[str, Any], alias: str) -> dict[str, Any]:
    if alias.lower() in {"integration-profile", "integration_profile"}:
        profile = data.get("integration_profile")
        if not isinstance(profile, dict) or profile.get("status") != "active":
            raise SystemExit("integration profile is not configured and active for this program")
        alias = str(profile["account"])
    profile = data.get("integration_profile")
    profile_alias = str(profile.get("account", "")) if isinstance(profile, dict) else ""
    for account in data["accounts"]:
        if account.get("alias") == alias:
            if alias == profile_alias and account.get("lifecycle") != "active":
                raise SystemExit("integration profile account must have lifecycle active")
            return account
    raise SystemExit(f"unknown account alias {alias!r}; add the owned account first")


def assign_pwnfox_color(data: dict[str, Any], account: dict[str, Any], color: str, **details: Any) -> str:
    """Give ``color`` to one account and take it from any other; an empty color clears the account's own.

    Readers look at an account's ``pwnfox_color`` before ``pwnfox_lanes`` and a
    refresh follows its ``pwnfox:`` hint, so all three have to change together.
    """
    color = color.strip().lower()
    alias = account["alias"]
    if not color:
        account.pop("pwnfox_color", None)
        data["pwnfox_lanes"] = [
            lane for lane in data["pwnfox_lanes"] if str(lane.get("account", "")).lower() != alias.lower()
        ]
        return "cleared"
    for other in data["accounts"]:
        if other is account:
            continue
        if str(other.get("pwnfox_color", "")).lower() == color:
            other.pop("pwnfox_color")
        if str(other.get("auth_refresh_hint", "")).lower() == f"pwnfox:{color}":
            other.pop("auth_refresh_hint")
    account["pwnfox_color"] = color
    return upsert(data["pwnfox_lanes"], compact_record({"color": color, "account": alias, **details}), ("color",))


def cmd_link_login(args: argparse.Namespace) -> int:
    """Record one non-secret sign-in identity linked to an owned account."""
    values = compact_record(
        {
            "provider": args.provider,
            "identity": args.identity,
            "status": args.status,
            "source": args.source,
            "notes": args.notes,
        }
    )
    reject_secretish(values)
    data = load_inventory(args.program)
    account = account_by_alias(data, args.account)
    action = upsert(account["linked_logins"], values, ("provider", "identity"))
    save_inventory(args.program, data)
    print(f"{action} linked login {args.provider}:{args.identity} for account {args.account}")
    return 0


def cmd_add_integration(args: argparse.Namespace) -> int:
    """Record one non-secret connected integration for an owned account."""
    values = compact_record(
        {
            "provider": args.provider,
            "integration_id": args.integration_id,
            "external_account": args.external_account,
            "status": args.status,
            "capabilities": args.capability or None,
            "source": args.source,
            "notes": args.notes,
        }
    )
    reject_secretish(values)
    data = load_inventory(args.program)
    account = account_by_alias(data, args.account)
    action = upsert(account["integrations"], values, ("provider", "integration_id"))
    save_inventory(args.program, data)
    print(f"{action} integration {args.provider}:{args.integration_id} for account {args.account}")
    return 0


def cmd_set_integration_profile(args: argparse.Namespace) -> int:
    """Designate an existing owned account as this program's central integration profile."""
    if args.account.lower() in {"integration-profile", "integration_profile"}:
        raise SystemExit("set-integration-profile requires an existing concrete account alias")
    data = load_inventory(args.program)
    account = account_by_alias(data, args.account)
    if account.get("lifecycle") != "active":
        raise SystemExit("integration profile account must have lifecycle active")
    values = compact_record(
        {
            "account": args.account,
            "status": args.status,
            "source": args.source,
            "notes": args.notes,
        }
    )
    reject_secretish(values)
    data["integration_profile"] = values
    path = save_inventory(args.program, data)
    print(f"set integration profile to account {args.account} ({args.status}) in {path}")
    return 0


def cmd_add_resource(args: argparse.Namespace) -> int:
    values = compact_record(
        {
            "type": args.type,
            "id": args.id,
            "name": args.name,
            "owner": args.owner,
            "url": args.url,
            "pwnfox_color": args.pwnfox_color,
            "run_id": args.run_id,
            "session_id": args.session_id,
            "cleanup_needed": args.cleanup_needed,
            "destructible": args.destructible,
            "source": args.source,
            "notes": args.notes,
        }
    )
    reject_secretish(values)
    data = load_inventory(args.program)
    action = upsert(data["resources"], values, ("type", "id"))
    path = save_inventory(args.program, data)
    print(f"{action} resource {args.type}:{args.id} in {path}")
    return 0


def cmd_link_pwnfox(args: argparse.Namespace) -> int:
    values = compact_record(
        {
            "color": args.color.lower(),
            "account": args.account,
            "source": args.source,
            "notes": args.notes,
        }
    )
    reject_secretish(values)
    data = load_inventory(args.program)
    account = account_by_alias(data, args.account)
    action = assign_pwnfox_color(data, account, args.color, source=args.source, notes=args.notes)
    observed = data["proxy_identity"]["pwnfox"].setdefault("observed_values", [])
    color = args.color.strip().lower()
    if color and color not in observed:
        observed.append(color)
        observed.sort()
    path = save_inventory(args.program, data)
    print(f"{action} PwnFox lane {color} in {path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    from agents.cli_parser import AgentParser
    parser = AgentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    init = sub.add_parser("init", help="Create or normalize an inventory file.")
    init.add_argument("program")
    init.set_defaults(func=cmd_init)

    migrate_lifecycle = sub.add_parser("migrate-lifecycle", help="Rewrite recognized legacy account lifecycle values to canonical values.")
    migrate_lifecycle.add_argument("program")
    migrate_lifecycle.add_argument("--dry-run", action="store_true", help="Report recognized lifecycle rewrites without changing the inventory.")
    migrate_lifecycle.set_defaults(func=cmd_migrate_lifecycle)

    show = sub.add_parser("show", aliases=["list"], help="Show non-secret inventory summary.")
    show.add_argument("program")
    show.add_argument("--json", action="store_true")
    show.set_defaults(func=cmd_show)

    account = sub.add_parser("add-account", help="Add or update an owned test account record.")
    account.add_argument("program")
    account.add_argument("--alias", required=True)
    account.add_argument("--email")
    account.add_argument("--username")
    account.add_argument("--user-id")
    account.add_argument("--role")

    account.add_argument("--tier", choices=("admin", "user", "unknown"), help="Global principal tier; admin is the canonical owner-equivalent tier.")
    account.add_argument("--tenant-id")
    account.add_argument("--organization-access", action="append", help="Repeatable non-secret ORG[:TIER[:PLAN]] access record for this program.")
    account.add_argument("--lifecycle", choices=("active", "inactive", "suspended", "deleted", "unknown"), help="Non-secret account lifecycle state (unknown when a new account omits it; only active is leasable).")
    account.add_argument("--browser-lease-enabled", choices=("yes", "no"), help="Whether this account may be offered to browser_profile_lease.py.")
    account.add_argument("--capability", action="append", help="Repeatable non-secret permission/resource label, e.g. org-member or shared-org:owned-team.")
    account.add_argument("--credential-ref")
    account.add_argument(
        "--auth-seed-ref",
        help="Non-secret pointer to a locked-down auth seed, for example auth-seed:/absolute/path.json.",
    )
    account.add_argument(
        "--auth-refresh-source",
        choices=("none", "ryushe-proxy", "manual", "secret-store"),
        help="Approved fallback source for refreshing stale account auth. Never stores secret values.",
    )
    account.add_argument(
        "--auth-refresh-hint",
        help="Non-secret hint for locating the account in the approved refresh source, such as pwnfox:blue.",
    )
    account.add_argument(
        "--auth-session-mode",
        choices=AUTH_SESSION_MODES,
        help="Account override for whether session material may leave its owning browser.",
    )
    account.add_argument(
        "--auth-check-url",
        help=(
            "Safe read-only URL used by auth_resolver.py to check whether this account is logged in. "
            "It must respond differently by auth state (401 or a structured auth error when logged out); "
            "a cached page or SPA shell that returns 200 either way is not a liveness check."
        ),
    )
    account.add_argument(
        "--auth-session-ttl-hours",
        type=positive_hours,
        help=(
            "Declared session lifetime from auth-contract.md. Seeds older than this read as stale, "
            "and a live check stays current for this long (default 24h when undeclared)."
        ),
    )
    account.add_argument(
        "--auth-check-method",
        choices=("GET", "HEAD", "POST"),
        help="Method the application's safe auth endpoint actually uses; stored as a reusable program auth-check contract (GET when a new account omits it).",
    )
    account.add_argument(
        "--auth-host-filter",
        help="Non-secret host substring used to constrain Ryushe-proxy auth lookup, such as canva.com.",
    )
    account.add_argument("--pwnfox-color", help="Color this account owns from now on; it is taken from any other account. Pass '' to clear it.")
    account.add_argument("--destructible", choices=("yes", "no", "unknown"), help="Rarely needed: accounts can be burned unless the address is Ryushe's own. \"no\" needs a reason.")
    account.add_argument("--destructible-reason", help="Why this account is kept, or who allowed burning one of Ryushe's own.")
    account.add_argument("--source", help="manual when a new account omits it; an update keeps the stored value.")
    account.add_argument("--notes")
    account.set_defaults(func=cmd_add_account)

    session_mode = sub.add_parser("set-auth-session-mode", help="Set the program default session transport policy.")
    session_mode.add_argument("program")
    session_mode.add_argument("auth_session_mode", choices=AUTH_SESSION_MODES)
    session_mode.set_defaults(func=cmd_set_auth_session_mode)

    idor_accounts = sub.add_parser("set-primary-idor-accounts", help="Set the ordered normal accounts agents should check first for IDOR/BOLA work.")
    idor_accounts.add_argument("program")
    idor_accounts.add_argument("--account", action="append", required=True, help="Existing owned account alias; repeat in preferred order.")
    idor_accounts.set_defaults(func=cmd_set_primary_idor_accounts)

    linked_login = sub.add_parser("link-login", help="Add or update a non-secret login identity linked to an owned account.")
    linked_login.add_argument("program")
    linked_login.add_argument("--account", required=True, help="Owned account alias in this inventory.")
    linked_login.add_argument("--provider", required=True, help="Login provider, e.g. google, github, or discord.")
    linked_login.add_argument("--identity", required=True, help="Non-secret provider handle, email, or opaque identifier approved for handoff.")
    linked_login.add_argument("--status", choices=LINK_STATUSES, default="linked")
    linked_login.add_argument("--source", default="manual")
    linked_login.add_argument("--notes")
    linked_login.set_defaults(func=cmd_link_login)

    integration = sub.add_parser("add-integration", help="Add or update a non-secret integration connected to an owned account.")
    integration.add_argument("program")
    integration.add_argument("--account", required=True, help="Owned account alias in this inventory.")
    integration.add_argument("--provider", required=True, help="Integration provider, e.g. github, slack, or discord.")
    integration.add_argument("--integration-id", required=True, help="Non-secret integration, installation, workspace, or connection identifier.")
    integration.add_argument("--external-account", help="Linked social/account handle or opaque ID, when approved for handoff.")
    integration.add_argument("--status", choices=INTEGRATION_STATUSES, default="connected")
    integration.add_argument("--capability", action="append", help="Repeatable non-secret granted capability label, e.g. repo:read.")
    integration.add_argument("--source", default="manual")
    integration.add_argument("--notes")
    integration.set_defaults(func=cmd_add_integration)

    integration_profile = sub.add_parser("set-integration-profile", help="Designate an existing owned account as this program's integration profile.")
    integration_profile.add_argument("program")
    integration_profile.add_argument("--account", required=True, help="Existing owned account alias; this account's email/identities remain unchanged.")
    integration_profile.add_argument("--status", choices=INTEGRATION_PROFILE_STATUSES, default="active")
    integration_profile.add_argument("--source", default="manual")
    integration_profile.add_argument("--notes")
    integration_profile.set_defaults(func=cmd_set_integration_profile)

    resource = sub.add_parser("add-resource", help="Add or update an owned resource/object record.")
    resource.add_argument("program")
    resource.add_argument("--type", required=True)
    resource.add_argument("--id", required=True)
    resource.add_argument("--name")
    resource.add_argument("--owner")
    resource.add_argument("--url")
    resource.add_argument("--pwnfox-color")
    resource.add_argument("--run-id")
    resource.add_argument("--session-id")
    resource.add_argument("--cleanup-needed", choices=("yes", "no", "unknown"), default="unknown")
    resource.add_argument("--destructible", choices=("yes", "no", "unknown"), default="unknown")
    resource.add_argument("--source", default="manual")
    resource.add_argument("--notes")
    resource.set_defaults(func=cmd_add_resource)

    lane = sub.add_parser("link-pwnfox", help="Give a PwnFox color to an owned account; it is taken from any other account.")
    lane.add_argument("program")
    lane.add_argument("--color", required=True)
    lane.add_argument("--account", required=True)
    lane.add_argument("--source", default="manual")
    lane.add_argument("--notes")
    lane.set_defaults(func=cmd_link_pwnfox)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "show":
        return args.func(args)
    with inventory_lock():
        return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
