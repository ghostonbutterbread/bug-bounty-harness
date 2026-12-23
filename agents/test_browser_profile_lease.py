#!/usr/bin/env python3
"""Focused regression tests for the persistent Chromium profile lease helper."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "skills" / "chromium-test" / "scripts" / "browser_profile_lease.py"


def load_module():
    spec = importlib.util.spec_from_file_location("browser_profile_lease", SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_inventory(shared: Path) -> None:
    path = shared / "demo" / "credentials" / "account_inventory.json"
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "program": "demo",
                "accounts": [
                    {
                        "alias": "green-owner",
                        "pwnfox_color": "green",
                        "role": "owner",
                        "tenant_id": "owned-team",
                        "capabilities": ["org-owner", "shared-org:demo-team"],
                        "lifecycle": "active",
                        "browser_lease_enabled": True,
                        "auth_seed_ref": "auth-seed:/private/green.json",
                    },
                    {
                        "alias": "pink-member",
                        "pwnfox_color": "pink",
                        "role": "member",
                        "capabilities": ["org-member", "shared-org:demo-team"],
                        "lifecycle": "active",
                        "browser_lease_enabled": True,
                    },
                    {
                        "alias": "gray-disabled",
                        "pwnfox_color": "gray",
                        "role": "member",
                        "browser_lease_enabled": False,
                    },
                ],
                "resources": [
                    {"type": "organization", "id": "demo-team", "owner": "green-owner"},
                    {"type": "project", "id": "p1", "owner": "green-owner"},
                ],
                "primary_idor_accounts": ["pink-member"],
            }
        )
    )


def args(module, state: Path, command: str, **values):
    parser = module.build_parser()
    argv = ["--state-dir", str(state), command]
    if command == "acquire":
        argv.extend([values.pop("program", "demo"), values.pop("account")])
    elif command == "status":
        argv.append(values.pop("program", "demo"))
        if account := values.pop("account", None):
            argv.extend(["--account", account])
        if tier := values.pop("tier", None):
            argv.extend(["--tier", tier])
    for key, value in values.items():
        flag = "--" + key.replace("_", "-")
        if value is True:
            argv.append(flag)
        elif value is not False and value is not None:
            argv.extend([flag, str(value)])
    return parser.parse_args(argv)


def test_color_selector_leases_one_persistent_program_account_profile(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    monkeypatch.setattr(module, 'default_mount_available', lambda: True)
    monkeypatch.setattr(module.os, 'access', lambda path, mode: True)

    result = module.cmd_acquire(
        args(module, state, "acquire", account="green", agent_id="agent-a", run_id="run-a", purpose="auth-map")
    )

    assert result["status"] == "leased"
    assert result["account"]["alias"] == "green-owner"
    assert result["account"]["capabilities"] == ["org-owner", "shared-org:demo-team"]
    assert result["account"]["owned_resource_count"] == 2
    assert result["account"]["auth_seed_configured"] is True
    assert "/private/green.json" not in json.dumps(result)
    assert result["lease"]["profile_dir"].endswith("demo/web/browser-profiles/legacy-global/green-owner")
    assert result["lease"]["profile_dir"].startswith("/mnt/bounty/")
    assert result["launch"]["account"] == "green-owner"


def test_recorded_default_profile_refuses_unmounted_shadow(monkeypatch, tmp_path):
    module = load_module()
    state = tmp_path / "state"
    monkeypatch.setenv("HARNESS_BOUNTY_ARTIFACT_ROOT", str(tmp_path / "custom"))
    acquire = args(module, state, "acquire", account="anon", agent_id="a", run_id="one", purpose="test")
    first = module.cmd_acquire(acquire)
    module.cmd_release(args(module, state, "release", lease_id=first["lease"]["lease_id"],
                            agent_id="a", disposition="completed", profile_health="healthy"))
    with module.connect(state / "browser_profile_leases.sqlite") as conn:
        conn.execute("UPDATE browser_profile_leases SET profile_dir=?", ("/mnt/bounty/demo/web/browser-profiles/legacy-global/anon",))
    monkeypatch.setattr(module.os.path, "ismount", lambda path: False)
    result = module.cmd_acquire(args(module, state, "acquire", account="anon", agent_id="b", run_id="two", purpose="test"))
    assert result["status"] == "profile-unavailable"
    assert "/mnt/bounty" in result["next"]


def test_new_profile_uses_private_local_fallback_when_default_unmounted(monkeypatch, tmp_path):
    module = load_module()
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.delenv('HARNESS_BOUNTY_ARTIFACT_ROOT', raising=False)
    monkeypatch.setattr(module, 'default_mount_available', lambda: False)
    result = module.cmd_acquire(args(module, tmp_path / 'state', 'acquire', account='anon',
                                     agent_id='a', run_id='one', purpose='test'))
    assert result['status'] == 'leased'
    path = Path(result['lease']['profile_dir'])
    root = tmp_path / '.local/bounty/browser-runtime'
    assert path.is_relative_to(root / 'demo')
    assert root.stat().st_mode & 0o777 == 0o700


def test_released_profile_reuses_recorded_custom_root_after_configuration_change(monkeypatch, tmp_path):
    module = load_module()
    state = tmp_path / 'state'
    monkeypatch.setenv('HARNESS_BOUNTY_ARTIFACT_ROOT', str(tmp_path / 'first'))
    first = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='a', run_id='one', purpose='test'))
    module.cmd_release(args(module, state, 'release', lease_id=first['lease']['lease_id'],
                            agent_id='a', disposition='completed', profile_health='healthy'))
    monkeypatch.setenv('HARNESS_BOUNTY_ARTIFACT_ROOT', str(tmp_path / 'second'))
    second = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='b', run_id='two', purpose='test'))
    assert second['status'] == 'leased'
    assert second['lease']['profile_dir'] == first['lease']['profile_dir']


def test_old_fallback_profile_remains_at_recorded_path(monkeypatch, tmp_path):
    module = load_module()
    state = tmp_path / 'state'
    monkeypatch.setenv('HOME', str(tmp_path))
    old_root = tmp_path / '.local/share/ghost/browser-runtime'
    monkeypatch.setenv('HARNESS_BOUNTY_ARTIFACT_ROOT', str(old_root))
    first = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='a', run_id='one', purpose='test'))
    assert first['status'] == 'leased'
    old_profile = Path(first['lease']['profile_dir'])
    old_profile.mkdir(parents=True)
    marker = old_profile / 'fixture'
    marker.write_text('retain')
    module.cmd_release(args(module, state, 'release', lease_id=first['lease']['lease_id'],
                            agent_id='a', disposition='completed', profile_health='healthy'))
    monkeypatch.delenv('HARNESS_BOUNTY_ARTIFACT_ROOT')
    monkeypatch.setattr(module, 'default_mount_available', lambda: False)
    second = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='b', run_id='two', purpose='test'))
    assert second['status'] == 'leased'
    assert Path(second['lease']['profile_dir']) == old_profile
    assert marker.read_text() == 'retain'
    assert not module.fallback_base().exists()


def test_fallback_identity_stays_on_fallback_after_mount_returns(monkeypatch, tmp_path):
    module = load_module()
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.delenv('HARNESS_BOUNTY_ARTIFACT_ROOT', raising=False)
    monkeypatch.setattr(module, 'default_mount_available', lambda: False)
    state = tmp_path / 'state'
    first = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='a', run_id='one', purpose='test', instance_key='slot'))
    module.cmd_release(args(module, state, 'release', lease_id=first['lease']['lease_id'],
                            agent_id='a', disposition='completed', profile_health='healthy'))
    monkeypatch.setattr(module, 'default_mount_available', lambda: True)
    monkeypatch.setattr(module.os, 'access', lambda path, mode: True)
    second = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='b', run_id='two', purpose='test', instance_key='slot'))
    assert second['status'] == 'leased'
    assert second['lease']['profile_dir'] == first['lease']['profile_dir']


def test_network_or_unmounted_default_mount_is_not_usable(monkeypatch):
    module = load_module()
    monkeypatch.setattr(module.os.path, 'ismount', lambda path: True)
    monkeypatch.setattr(module, 'local_filesystem', lambda path: False)
    assert not module.default_mount_available()
    monkeypatch.setattr(module.os.path, 'ismount', lambda path: False)
    monkeypatch.setattr(module, 'local_filesystem', lambda path: True)
    assert not module.default_mount_available()


def test_new_profile_falls_back_from_shared_custom_root(monkeypatch, tmp_path):
    module = load_module()
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setenv('HARNESS_SHARED_BASE', str(tmp_path / 'shared'))
    monkeypatch.setenv('HARNESS_BOUNTY_ARTIFACT_ROOT', str(tmp_path / 'shared' / 'artifacts'))
    result = module.cmd_acquire(args(module, tmp_path / 'state', 'acquire', account='anon',
                                     agent_id='a', run_id='one', purpose='test'))
    assert result['status'] == 'leased'
    assert Path(result['lease']['profile_dir']).is_relative_to(module.fallback_base())


def test_unprivate_fallback_directory_is_not_used(monkeypatch, tmp_path):
    module = load_module()
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.delenv('HARNESS_BOUNTY_ARTIFACT_ROOT', raising=False)
    monkeypatch.setattr(module, 'default_mount_available', lambda: False)
    root = module.fallback_base()
    root.mkdir(parents=True, mode=0o755)
    root.chmod(0o755)
    result = module.cmd_acquire(args(module, tmp_path / 'state', 'acquire', account='anon',
                                     agent_id='a', run_id='one', purpose='test'))
    assert result['status'] == 'profile-unavailable'
    assert root.stat().st_mode & 0o777 == 0o755


def test_recorded_default_profile_reused_when_mount_is_local(monkeypatch, tmp_path):
    module = load_module()
    state = tmp_path / 'state'
    monkeypatch.setenv('HARNESS_BOUNTY_ARTIFACT_ROOT', str(tmp_path / 'custom'))
    first = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='a', run_id='one', purpose='test'))
    module.cmd_release(args(module, state, 'release', lease_id=first['lease']['lease_id'],
                            agent_id='a', disposition='completed', profile_health='healthy'))
    recorded = '/mnt/bounty/demo/web/browser-profiles/legacy-global/anon'
    with module.connect(state / 'browser_profile_leases.sqlite') as conn:
        conn.execute('UPDATE browser_profile_leases SET profile_dir=?', (recorded,))
    monkeypatch.setattr(module, 'default_mount_available', lambda: True)
    monkeypatch.setattr(module, 'local_filesystem', lambda path: True)
    second = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='b', run_id='two', purpose='test'))
    assert second['status'] == 'leased'
    assert second['lease']['profile_dir'] == recorded


def test_shared_base_defaults_to_canonical_web_bounty(monkeypatch):
    module = load_module()
    monkeypatch.delenv("HARNESS_SHARED_BASE", raising=False)

    assert module.shared_base() == Path.home() / "Shared" / "web_bounty"


def test_locked_profile_returns_explicit_safe_alternatives_without_switching(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    first = module.cmd_acquire(
        args(module, state, "acquire", account="green", agent_id="agent-a", run_id="run-a", purpose="auth-map")
    )
    second = module.cmd_acquire(
        args(module, state, "acquire", account="green", agent_id="agent-b", run_id="run-b", purpose="idor")
    )

    assert first["status"] == "leased"
    assert second["status"] == "locked"
    assert second["lease"]["owner_agent_id"] == "agent-a"
    assert [item["alias"] for item in second["available_alternatives"]] == ["pink-member"]
    assert "lease_id" not in second["available_alternatives"][0]
    assert [(row["color"], row["status"]) for row in second["color_availability"]] == [
        ("gray", "unavailable"),
        ("green", "locked"),
        ("pink", "available"),
    ]


def test_idor_status_prioritizes_primary_accounts_and_reports_all_current_pwnfox_colors(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    module.cmd_acquire(args(module, state, "acquire", account="green", agent_id="agent-a", run_id="run-a", purpose="owner-flow"))

    result = module.cmd_status(args(module, state, "status", idor=True))

    assert result["status"] == "ok"
    assert [(row["account"]["alias"], row["status"]) for row in result["primary_idor_accounts"]] == [("pink-member", "available")]
    assert [(row["color"], row["status"]) for row in result["color_availability"]] == [
        ("gray", "unavailable"),
        ("green", "locked"),
        ("pink", "available"),
    ]


def test_pwnfox_blue_is_an_exact_locked_browser_lane_without_auto_fallback(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    inventory_path = shared / "demo" / "credentials" / "account_inventory.json"
    inventory = json.loads(inventory_path.read_text())
    inventory["accounts"][0]["alias"] = "blue-primary"
    inventory["accounts"][0]["pwnfox_color"] = "blue"
    inventory["resources"][0]["owner"] = "blue-primary"
    inventory["resources"][1]["owner"] = "blue-primary"
    inventory_path.write_text(json.dumps(inventory))
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    first = module.cmd_acquire(
        args(module, state, "acquire", account="blue", agent_id="agent-a", run_id="run-a", purpose="swagger-lab")
    )
    second = module.cmd_acquire(
        args(module, state, "acquire", account="blue", agent_id="agent-b", run_id="run-b", purpose="swagger-lab")
    )

    assert first["status"] == "leased"
    assert first["account"]["alias"] == "blue-primary"
    assert second["status"] == "locked"
    assert second["lease"]["account_alias"] == "blue-primary"
    assert [row["alias"] for row in second["available_alternatives"]] == ["pink-member"]
    assert second["lease"]["account_alias"] != "pink-member"


def test_same_account_can_lease_distinct_auth_domains_with_isolated_profiles(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    storefront = module.cmd_acquire(
        args(
            module, state, "acquire", account="green", auth_domain="storefront.example.test",
            agent_id="agent-a", run_id="run-a", purpose="storefront-auth",
        )
    )
    video_gp = module.cmd_acquire(
        args(
            module, state, "acquire", account="green", auth_domain="videogp.example.test",
            agent_id="agent-b", run_id="run-b", purpose="videogp-auth",
        )
    )
    duplicate = module.cmd_acquire(
        args(
            module, state, "acquire", account="green", auth_domain="storefront.example.test",
            agent_id="agent-c", run_id="run-c", purpose="storefront-auth",
        )
    )

    assert storefront["status"] == "leased"
    assert video_gp["status"] == "leased"
    assert storefront["lease"]["auth_domain"] == "storefront.example.test"
    assert video_gp["lease"]["auth_domain"] == "videogp.example.test"
    assert storefront["lease"]["profile_dir"] != video_gp["lease"]["profile_dir"]
    assert duplicate["status"] == "locked"
    assert duplicate["lease"]["auth_domain"] == "storefront.example.test"


def test_status_uses_explicit_or_inventory_auth_domain_for_lock_checks(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    inventory_path = shared / "demo" / "credentials" / "account_inventory.json"
    inventory = json.loads(inventory_path.read_text())
    inventory["accounts"][0]["auth_host_filter"] = "login.example.test"
    inventory_path.write_text(json.dumps(inventory))
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    lease = module.cmd_acquire(
        args(module, state, "acquire", account="green", agent_id="agent-a", run_id="run-a", purpose="auth-map")
    )
    inferred = module.cmd_status(args(module, state, "status", account="green"))
    explicit = module.cmd_status(
        args(module, state, "status", account="green", auth_domain="login.example.test")
    )

    assert lease["lease"]["auth_domain"] == "login.example.test"
    assert inferred["status"] == "locked"
    assert explicit["status"] == "locked"


def test_legacy_active_lease_blocks_new_auth_domain_until_released(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    legacy = module.cmd_acquire(
        args(module, state, "acquire", account="green", agent_id="agent-a", run_id="run-a", purpose="legacy-auth")
    )
    with module.connect(state / "browser_profile_leases.sqlite") as conn:
        conn.execute("UPDATE browser_profile_leases SET auth_domain=NULL WHERE lease_id=?", (legacy["lease"]["lease_id"],))
        conn.commit()
    requested = module.cmd_acquire(
        args(
            module, state, "acquire", account="green", auth_domain="videogp.example.test",
            agent_id="agent-b", run_id="run-b", purpose="videogp-auth",
        )
    )

    assert legacy["status"] == "leased"
    assert requested["status"] == "locked"
    assert requested["lease"]["auth_domain"] == module.DEFAULT_LEGACY_AUTH_DOMAIN


def test_same_owner_renews_and_release_makes_profile_available(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    first = module.cmd_acquire(
        args(module, state, "acquire", account="pink", agent_id="agent-a", run_id="run-a", purpose="role-check")
    )
    again = module.cmd_acquire(
        args(module, state, "acquire", account="pink", agent_id="agent-a", run_id="run-a", purpose="role-check")
    )
    waiting = module.cmd_renew(
        args(module, state, "renew", lease_id=first["lease"]["lease_id"], agent_id="agent-a", work_state="awaiting-input")
    )
    released = module.cmd_release(
        args(module, state, "release", lease_id=first["lease"]["lease_id"], agent_id="agent-a", disposition="completed", profile_health="healthy")
    )
    status = module.cmd_status(args(module, state, "status", account="pink"))

    assert again["status"] == "already-owned"
    assert again["lease"]["lease_id"] == first["lease"]["lease_id"]
    assert waiting["lease"]["work_state"] == "awaiting-input"
    assert released["status"] == "released"
    assert released["lease"]["profile_health"] == "healthy"
    assert status["status"] == "available"
    assert status["last_release"]["profile_health"] == "healthy"


def test_nonhealthy_release_keeps_primary_idor_profile_and_color_unavailable(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    lease = module.cmd_acquire(
        args(module, state, "acquire", account="pink", agent_id="agent-a", run_id="run-a", purpose="idor")
    )
    module.cmd_release(
        args(module, state, "release", lease_id=lease["lease"]["lease_id"], agent_id="agent-a", disposition="completed", profile_health="needs-refresh")
    )

    role_status = module.cmd_status(args(module, state, "status", idor=True))
    account_status = module.cmd_status(args(module, state, "status", account="pink"))
    reacquire = module.cmd_acquire(
        args(module, state, "acquire", account="pink", agent_id="agent-b", run_id="run-b", purpose="idor")
    )
    recovery = module.cmd_acquire(
        args(module, state, "acquire", account="pink", agent_id="agent-b", run_id="refresh-b", purpose="profile-refresh", recover_profile=True)
    )

    assert role_status["primary_idor_accounts"][0]["status"] == "unavailable"
    assert [row for row in role_status["color_availability"] if row["color"] == "pink"][0]["status"] == "unavailable"
    assert account_status["status"] == "account-unavailable"
    assert account_status["last_release"]["profile_health"] == "needs-refresh"
    assert reacquire["status"] == "account-unavailable"
    assert recovery["status"] == "leased"


def test_color_availability_includes_lane_only_mapping(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    inventory_path = shared / "demo" / "credentials" / "account_inventory.json"
    inventory = json.loads(inventory_path.read_text())
    inventory["accounts"][1].pop("pwnfox_color")
    inventory["pwnfox_lanes"] = [{"color": "pink", "account": "pink-member"}]
    inventory_path.write_text(json.dumps(inventory))
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    result = module.cmd_status(args(module, state, "status", idor=True))

    assert [(row["color"], row["alias"], row["status"]) for row in result["color_availability"]] == [
        ("gray", "gray-disabled", "unavailable"),
        ("green", "green-owner", "available"),
        ("pink", "pink-member", "available"),
    ]


def test_global_tiers_map_owner_to_admin_and_anonymous_lists_durable_slots(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    admins = module.cmd_status(args(module, state, "status", tier="admin"))
    anonymous = module.cmd_status(args(module, state, "status", anonymous=True))
    legacy_anonymous = module.cmd_status(args(module, state, "status", tier="anonymous"))

    assert admins["status"] == "ok"
    assert [row["account"]["alias"] for row in admins["accounts"]] == ["green-owner"]
    assert admins["accounts"][0]["account"]["tier"] == "admin"
    assert anonymous["status"] == "ok"
    assert anonymous["profile_kind"] == "anonymous"
    assert legacy_anonymous == anonymous
    assert [(row["alias"], row["status"]) for row in anonymous["profiles"]] == [
        ("anon", "available"),
        ("anon1", "available"),
        ("anon2", "available"),
    ]


def test_legacy_live_inventory_lifecycle_remains_leasable_during_migration(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    inventory_path = shared / "demo" / "credentials" / "account_inventory.json"
    inventory = json.loads(inventory_path.read_text())
    inventory["accounts"][0]["lifecycle"] = "live"
    inventory_path.write_text(json.dumps(inventory))
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    result = module.cmd_acquire(
        args(module, state, "acquire", account="green", agent_id="agent-a", run_id="run-a", purpose="legacy-live")
    )

    assert result["status"] == "leased"
    assert result["account"]["lifecycle"] == "live"


def test_anonymous_slot_is_persistent_exclusive_and_does_not_need_inventory(monkeypatch, tmp_path):
    module = load_module()
    state = tmp_path / "state"
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "missing-shared"))

    first = module.cmd_acquire(
        args(module, state, "acquire", account="anon2", agent_id="agent-a", run_id="run-a", purpose="anonymous-cart")
    )
    second = module.cmd_acquire(
        args(module, state, "acquire", account="anon2", agent_id="agent-b", run_id="run-b", purpose="anonymous-cart")
    )
    module.cmd_release(
        args(module, state, "release", lease_id=first["lease"]["lease_id"], agent_id="agent-a", disposition="completed", profile_health="healthy")
    )
    status = module.cmd_status(args(module, state, "status", account="anon2"))

    assert first["status"] == "leased"
    assert first["account"]["profile_kind"] == "anonymous"
    assert first["launch"]["profile_mode"] == "persistent-anonymous-profile"
    assert first["lease"]["profile_dir"].endswith("demo/web/browser-profiles/legacy-global/anon2")
    assert second["status"] == "locked"
    assert second["lease"]["owner_agent_id"] == "agent-a"
    assert status["status"] == "available"


def test_status_probes_the_registered_loopback_browser_without_returning_cdp(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    acquired = module.cmd_acquire(
        args(module, state, "acquire", account="pink", agent_id="agent-a", run_id="run-a", purpose="role-check")
    )
    with module.connect(state / "browser_profile_leases.sqlite") as conn:
        conn.execute(
            "UPDATE browser_profile_leases SET cdp_url=?, browser_status='not-started' WHERE lease_id=?",
            ("http://127.0.0.1:9222", acquired["lease"]["lease_id"]),
        )
        conn.commit()
    monkeypatch.setattr(module, "local_cdp_version", lambda _: {"status": "ready", "browser": "Chromium", "protocol_version": "1.3"})

    result = module.cmd_status(args(module, state, "status", account="pink"))

    assert result["status"] == "locked"
    assert result["lease"]["browser_status"] == "running"
    assert result["browser_probe"]["status"] == "ready"
    assert "cdp_url" not in json.dumps(result)


def test_disabled_inventory_account_cannot_be_leased_or_suggested(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    result = module.cmd_acquire(
        args(module, state, "acquire", account="gray", agent_id="agent-a", run_id="run-a", purpose="role-check")
    )

    assert result["status"] == "account-unavailable"
    assert result["account"]["browser_lease_enabled"] is False
    assert [item["alias"] for item in result["available_alternatives"]] == ["green-owner", "pink-member"]


def test_unavailable_account_still_reports_its_active_lease(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    acquired = module.cmd_acquire(
        args(module, state, "acquire", account="green", agent_id="agent-a", run_id="run-a", purpose="auth-map")
    )
    inventory_path = shared / "demo" / "credentials" / "account_inventory.json"
    inventory = json.loads(inventory_path.read_text())
    inventory["accounts"][0]["browser_lease_enabled"] = False
    inventory_path.write_text(json.dumps(inventory))

    status = module.cmd_status(args(module, state, "status", account="green"))

    assert status["status"] == "account-unavailable"
    assert status["lease"]["lease_id"] == acquired["lease"]["lease_id"]
    assert status["lease"]["owner_agent_id"] == "agent-a"


def test_register_browser_rejects_non_loopback_cdp(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    lease = module.cmd_acquire(
        args(module, state, "acquire", account="pink", agent_id="agent-a", run_id="run-a", purpose="role-check")
    )

    try:
        module.local_cdp_version("http://hoster:9222")
    except SystemExit as exc:
        assert "loopback" in str(exc)
    else:
        raise AssertionError("non-loopback CDP endpoint was accepted")

    assert lease["status"] == "leased"


def test_recorded_shared_profile_is_never_relocated_or_leased(monkeypatch, tmp_path):
    module = load_module()
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setattr(module, 'local_filesystem', lambda path: True)
    monkeypatch.setenv('HARNESS_BOUNTY_ARTIFACT_ROOT', str(tmp_path / 'local'))
    state = tmp_path / 'state'
    first = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='a', run_id='one', purpose='test'))
    module.cmd_release(args(module, state, 'release', lease_id=first['lease']['lease_id'], agent_id='a', disposition='completed', profile_health='healthy'))
    recorded = str(tmp_path / 'Shared/demo/profile')
    with module.connect(state / 'browser_profile_leases.sqlite') as conn:
        conn.execute('UPDATE browser_profile_leases SET profile_dir=?', (recorded,))
    result = module.cmd_acquire(args(module, state, 'acquire', account='anon', agent_id='b', run_id='two', purpose='test'))
    assert result['status'] == 'profile-unavailable'
    with module.connect(state / 'browser_profile_leases.sqlite') as conn:
        assert conn.execute('SELECT profile_dir FROM browser_profile_leases').fetchone()[0] == recorded


def test_unavailable_account_reports_the_gate_that_actually_blocks_it(monkeypatch, tmp_path):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    inventory_path = shared / "demo" / "credentials" / "account_inventory.json"
    inventory = json.loads(inventory_path.read_text())
    inventory["accounts"] += [
        {"alias": "teal-new", "pwnfox_color": "teal", "lifecycle": "unknown", "browser_lease_enabled": True},
        {"alias": "plum-unset", "pwnfox_color": "plum", "lifecycle": "active"},
    ]
    inventory_path.write_text(json.dumps(inventory))

    new_status = module.cmd_status(args(module, state, "status", account="teal"))
    new_acquire = module.cmd_acquire(
        args(module, state, "acquire", account="teal", agent_id="agent-a", run_id="run-a", purpose="signup"))
    unset = module.cmd_acquire(
        args(module, state, "acquire", account="plum", agent_id="agent-a", run_id="run-a", purpose="signup"))
    lease = module.cmd_acquire(
        args(module, state, "acquire", account="pink", agent_id="agent-a", run_id="run-a", purpose="idor"))
    module.cmd_release(args(module, state, "release", lease_id=lease["lease"]["lease_id"], agent_id="agent-a",
                            disposition="completed", profile_health="needs-cleanup"))
    unhealthy = module.cmd_status(args(module, state, "status", account="pink"))

    for result in (new_status, new_acquire):
        assert result["status"] == "account-unavailable"
        assert result["reason"] == "lifecycle-unknown"
        assert "--task-owned" in result["next"] and "health clearance" not in result["next"]
    assert unset["reason"] == "browser-lease-unset"
    assert "--browser-lease-enabled yes" in unset["next"]
    assert unhealthy["reason"] == "last-release-needs-cleanup"
    assert "--recover-profile" in unhealthy["next"]


@pytest.mark.parametrize("record,reason", [
    ({"lifecycle": "suspended", "browser_lease_enabled": True}, "lifecycle-not-leasable"),
    ({"lifecycle": "deleted", "browser_lease_enabled": True}, "lifecycle-not-leasable"),
    ({"lifecycle": "inactive"}, "lifecycle-not-leasable"),
    ({"lifecycle": "active", "browser_lease_enabled": False}, "browser-lease-disabled"),
    ({"lifecycle": "unknown", "browser_lease_enabled": False}, "browser-lease-disabled"),
])
def test_recorded_owner_decisions_are_never_offered_as_self_service(monkeypatch, tmp_path, record, reason):
    module = load_module()
    shared = tmp_path / "shared"
    state = tmp_path / "state"
    write_inventory(shared)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    inventory_path = shared / "demo" / "credentials" / "account_inventory.json"
    inventory = json.loads(inventory_path.read_text())
    inventory["accounts"].append({"alias": "rust-closed", "pwnfox_color": "rust", **record})
    inventory_path.write_text(json.dumps(inventory))

    status = module.cmd_status(args(module, state, "status", account="rust"))
    acquire = module.cmd_acquire(
        args(module, state, "acquire", account="rust", agent_id="agent-a", run_id="run-a", purpose="check"))

    for result in (status, acquire):
        assert result["status"] == "account-unavailable"
        assert result["reason"] == reason
        assert "deliberately not leasable" in result["next"]
        assert "do not change its inventory record" in result["next"]
        assert "--lifecycle active" not in result["next"]
        assert "--browser-lease-enabled yes" not in result["next"]


def write_domain_inventory(shared: Path) -> None:
    write_inventory(shared)
    path = shared / "demo" / "credentials" / "account_inventory.json"
    inventory = json.loads(path.read_text())
    inventory["accounts"][0]["auth_host_filter"] = "app.demo.test"
    inventory["accounts"][1]["auth_host_filter"] = "admin.demo.test"
    path.write_text(json.dumps(inventory))


def test_availability_lists_check_each_account_in_its_own_auth_domain(monkeypatch, tmp_path):
    module = load_module()
    state = tmp_path / "state"
    write_domain_inventory(tmp_path / "shared")
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    module.cmd_acquire(args(module, state, "acquire", account="green", agent_id="agent-a", run_id="run-a", purpose="check"))

    overview = module.cmd_status(args(module, state, "status"))
    missing = module.cmd_status(args(module, state, "status", account="nosuch"))
    other = module.cmd_status(args(module, state, "status", account="pink"))
    refused = module.cmd_acquire(
        args(module, state, "acquire", account="green", agent_id="agent-b", run_id="run-b", purpose="check"))

    assert {row["color"]: row["status"] for row in overview["color_availability"]} == {
        "gray": "unavailable", "green": "locked", "pink": "available"}
    assert refused["status"] == "locked"
    assert refused["color_availability"] == overview["color_availability"]
    for result in (overview, missing, other, refused):
        assert [item["alias"] for item in result["available_alternatives"]] == ["pink-member"]


def test_status_answers_while_another_command_holds_the_write_lock(monkeypatch, tmp_path, capsys):
    module = load_module()
    state = tmp_path / "state"
    write_inventory(tmp_path / "shared")
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    module.cmd_status(args(module, state, "status"))
    real_connect = module.sqlite3.connect
    monkeypatch.setattr(module.sqlite3, "connect", lambda db: real_connect(db, timeout=0.05))
    holder = real_connect(state / "browser_profile_leases.sqlite", isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        assert module.main(["--state-dir", str(state), "status", "demo", "--account", "green"]) == 0
        assert json.loads(capsys.readouterr().out)["status"] == "available"
        acquire = ["--state-dir", str(state), "acquire", "demo", "green", "--agent-id", "a", "--run-id", "r", "--purpose", "p"]
        assert module.main(acquire) == 2
        assert json.loads(capsys.readouterr().out)["status"] == "busy"
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    assert module.main(acquire) == 0


def test_acquire_exits_nonzero_when_it_granted_no_lease(monkeypatch, tmp_path, capsys):
    module = load_module()
    state = tmp_path / "state"
    write_inventory(tmp_path / "shared")
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))

    def run(command, account, agent="agent-b"):
        argv = ["--state-dir", str(state), command, "demo"]
        argv += (["--account", account] if command == "status" else
                 [account, "--agent-id", agent, "--run-id", "run", "--purpose", "check"])
        code = module.main(argv)
        return json.loads(capsys.readouterr().out)["status"], code

    assert run("acquire", "green", "agent-a") == ("leased", 0)
    assert run("acquire", "green", "agent-a") == ("already-owned", 0)
    for account, status in (("green", "locked"), ("nosuch", "account-not-found"), ("gray", "account-unavailable")):
        assert run("acquire", account) == (status, 2)
        assert run("status", account) == (status, 0)
