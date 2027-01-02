from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest


def load_inventory_module():
    root = Path(__file__).resolve().parents[1]
    script = root / "skills" / "account-management" / "scripts" / "account_inventory.py"
    return load_module("account_inventory", script)


def load_module(name: str, script: Path):
    if str(script.parent) not in sys.path:
        sys.path.insert(0, str(script.parent))
    spec = importlib.util.spec_from_file_location(name, script)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_non_secret_auth_prose_and_seed_filename_are_accepted(tmp_path, monkeypatch):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    assert module.main([
        "add-account", "demo", "--alias", "blue",
        "--auth-seed-ref", "auth-seed:/synthetic/sessions.tokens.json",
        "--auth-refresh-hint", "The access token is handled elsewhere; public client ID is non-secret.",
        "--notes", "No cookies are stored here; refresh through the approved browser.",
    ]) == 0
    account = module.load_inventory("demo")["accounts"][0]
    assert account["auth_seed_ref"].endswith("sessions.tokens.json")
    assert "access token" in account["auth_refresh_hint"]


@pytest.mark.parametrize("field,value", [
    ("notes", "password=synthetic-secret-value"),
    ("auth_refresh_hint", "Authorization: Bearer synthetic-credential-value"),
    ("auth_seed_ref", "auth-seed:/synthetic/seed.json?token=synthetic-secret-value"),
    ("source", "Cookie: sid=synthetic-session-value"),
    ("notes", '{"access_token": "synthetic-secret-value"}'),
    ("auth_refresh_hint", '{"client_secret": "synthetic-secret-value"}'),
    ("notes", "refreshToken=synthetic-secret-value"),
    ("notes", "clientSecret: synthetic-secret-value"),
    ("auth_refresh_hint", "tokens=synthetic-secret-value"),
    ("auth_seed_ref", "auth-seed:/synthetic/seed.json?accessToken=synthetic-secret-value"),
    ("auth_seed_ref", "auth-seed:/synthetic/seed.json?sessionCookie=synthetic-secret-value"),
    ("notes", 'passwords["primary"] = "synthetic-value"'),
    ("source", 'tokens["access"] = "synthetic-value"'),
    ("auth_refresh_hint", 'headers["Cookie"] = "sid=synthetic-value"'),
    ("auth_seed_ref", 'auth-seed:/synthetic/ref?headers["Authorization"]=synthetic-value'),
    ("notes", 'cookies["sid"]["value"] = "synthetic-value"'),
    ("auth_seed_ref", "auth-seed:/synthetic/seed.json?token[]=synthetic-value"),
    ("auth_seed_ref", "auth-seed:/synthetic/seed.json?token%5B%5D=synthetic-value"),
    ("notes", 'headers = {"Authorization": "Basic synthetic-value"}'),
    ("notes", 'Authorization = "Basic synthetic-value"'),
    ("auth_refresh_hint", "authorization=synthetic-value"),
    ("auth_seed_ref", "auth-seed:/synthetic/seed.json?Authorization=synthetic-value"),
    ("notes", 'authorization["default"] = "Basic synthetic-value"'),
    ("auth_seed_ref", "auth-seed:/synthetic/seed.json?authorization%5Bdefault%5D=synthetic-value"),
    ("notes", 'headers = [("Authorization", "Basic synthetic-value")]'),
    ("notes", '{"headers":[{"name":"Authorization","value":"Basic synthetic-value"}]}'),
    ("notes", '{"headers":[["Authorization","Basic synthetic-value"]]}'),
    ("auth_refresh_hint", '{"headers":{"Authorization":"Basic synthetic-value"}}'),
    ("notes", "secret_access_key=synthetic-value"),
    ("source", "password_value=synthetic-value"),
    ("auth_refresh_hint", "api_key_value=synthetic-value"),
    ("auth_seed_ref", "auth-seed:/synthetic/seed.json?token_value=synthetic-value"),
])
def test_non_secret_fields_still_reject_credential_values(field, value):
    module = load_inventory_module()
    with pytest.raises(SystemExit, match="refusing to store possible secret material") as raised:
        module.reject_secretish({field: value})
    # PC-20260927-193428-461b9c0b: the refusal names its trigger but never the value.
    assert "matched " in str(raised.value) and "at character" in str(raised.value)
    assert "synthetic" not in str(raised.value)


def test_secret_guard_names_the_trigger_word():
    module = load_inventory_module()
    with pytest.raises(SystemExit, match=r"starting 'password' at character 12") as raised:
        module.reject_secretish({"notes": "mail relay; password=synthetic-value"})
    assert "synthetic-value" not in str(raised.value)
    with pytest.raises(SystemExit, match=r"the word 'token' at character 0"):
        module.reject_secretish({"role": "token-holder"})
    module.reject_secretish({"notes": "operator-relayed mailbox for verification mail"})


def test_auth_vocabulary_in_plain_prose_is_not_an_assignment():
    module = load_inventory_module()
    module.reject_secretish({"notes": "The bearer of this note does not store credentials."})


def test_all_account_consumers_use_one_normalized_program_inventory_path(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    shared = tmp_path / "shared"
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    inventory = load_inventory_module()
    resolver = load_module(
        "auth_resolver_program_path",
        root / "skills" / "account-management" / "scripts" / "auth_resolver.py",
    )
    chromium = load_module(
        "chromium_program_path",
        root / "skills" / "chromium-test" / "scripts" / "chromium_test.py",
    )
    lease = load_module(
        "lease_program_path",
        root / "skills" / "chromium-test" / "scripts" / "browser_profile_lease.py",
    )

    expected = shared / "acme-platform" / "credentials" / "account_inventory.json"
    assert inventory.inventory_path("Acme Platform") == expected
    assert resolver.inventory_path("Acme Platform") == expected
    assert chromium.account_inventory_path("Acme Platform") == expected
    assert lease.inventory_path("Acme Platform") == expected
    assert "/web/credentials/" not in str(chromium.account_inventory_path("Acme Platform"))


def test_linked_login_and_integration_are_non_secret_account_ledger_records(tmp_path, monkeypatch, capsys):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))

    assert module.main(["add-account", "demo", "--alias", "primary"]) == 0
    assert module.main(
        [
            "link-login", "demo", "--account", "primary", "--provider", "google",
            "--identity", "ryushe+primary@example.com", "--source", "browser",
        ]
    ) == 0
    assert module.main(
        [
            "add-integration", "demo", "--account", "primary", "--provider", "github",
            "--integration-id", "installation-123", "--external-account", "owned-test-org",
            "--capability", "repo:read", "--source", "browser",
        ]
    ) == 0

    inventory = json.loads((tmp_path / "shared" / "demo" / "credentials" / "account_inventory.json").read_text())
    account = inventory["accounts"][0]
    assert inventory["schema_version"] == 6
    assert account["linked_logins"][0]["provider"] == "google"
    assert account["linked_logins"][0]["status"] == "linked"
    assert account["integrations"][0]["external_account"] == "owned-test-org"
    assert account["integrations"][0]["capabilities"] == ["repo:read"]
    assert "token" not in capsys.readouterr().out.lower()


def test_v4_inventory_migrates_with_empty_link_and_integration_lists(tmp_path, monkeypatch):
    module = load_inventory_module()
    shared = tmp_path / "shared"
    path = shared / "demo" / "credentials" / "account_inventory.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"schema_version": 4, "accounts": [{"alias": "primary"}]}))
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    inventory = module.load_inventory("demo")

    assert inventory["schema_version"] == 6
    assert inventory["accounts"][0]["linked_logins"] == []
    assert inventory["accounts"][0]["integrations"] == []


def test_migrate_lifecycle_rewrites_only_recognized_legacy_values(tmp_path, monkeypatch, capsys):
    module = load_inventory_module()
    shared = tmp_path / "shared"
    path = shared / "demo" / "credentials" / "account_inventory.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({
        "schema_version": 6,
        "program": "demo",
        "accounts": [
            {"alias": "blue", "lifecycle": "live"},
            {"alias": "green", "lifecycle": "active"},
            {"alias": "unknown", "lifecycle": "legacy-custom"},
        ],
    }))
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    assert module.main(["migrate-lifecycle", "demo", "--dry-run"]) == 0
    dry_run = json.loads(capsys.readouterr().out)
    assert dry_run["status"] == "dry-run"
    assert dry_run["changes"] == [{"alias": "blue", "from": "live", "to": "active"}]
    assert json.loads(path.read_text())["accounts"][0]["lifecycle"] == "live"

    assert module.main(["migrate-lifecycle", "demo"]) == 0
    migrated = json.loads(capsys.readouterr().out)
    inventory = json.loads(path.read_text())
    assert migrated["status"] == "migrated"
    assert inventory["accounts"][0]["lifecycle"] == "active"
    assert inventory["accounts"][1]["lifecycle"] == "active"
    assert inventory["accounts"][2]["lifecycle"] == "legacy-custom"

    assert module.main(["migrate-lifecycle", "demo"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "no-changes"


def test_account_and_ledger_upserts_preserve_existing_linked_records(tmp_path, monkeypatch):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))

    assert module.main(["add-account", "demo", "--alias", "primary", "--role", "member"]) == 0
    assert module.main(
        ["link-login", "demo", "--account", "primary", "--provider", "google", "--identity", "owned@example.test"]
    ) == 0
    assert module.main(
        ["add-integration", "demo", "--account", "primary", "--provider", "github", "--integration-id", "install-7", "--capability", "repo:read"]
    ) == 0

    assert module.main(["add-account", "demo", "--alias", "primary", "--role", "owner"]) == 0
    assert module.main(
        ["add-integration", "demo", "--account", "primary", "--provider", "github", "--integration-id", "install-7", "--status", "disconnected"]
    ) == 0

    inventory = module.load_inventory("demo")
    account = inventory["accounts"][0]
    assert account["role"] == "owner"
    assert account["linked_logins"][0]["identity"] == "owned@example.test"
    assert account["integrations"][0]["status"] == "disconnected"
    assert account["integrations"][0]["capabilities"] == ["repo:read"]


def test_primary_idor_accounts_are_stored_and_visible_in_human_inventory_show(tmp_path, monkeypatch, capsys):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))

    assert module.main(["add-account", "demo", "--alias", "pink"]) == 0
    assert module.main(["set-primary-idor-accounts", "demo", "--account", "pink"]) == 0
    assert module.main(["show", "demo"]) == 0

    output = capsys.readouterr().out
    assert "Primary IDOR accounts: pink" in output


def test_integration_profile_resolves_to_its_designated_owned_account(tmp_path, monkeypatch):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))

    assert module.main(["add-account", "demo", "--alias", "social-hub", "--lifecycle", "active"]) == 0
    assert module.main(
        ["set-integration-profile", "demo", "--account", "social-hub", "--source", "browser"]
    ) == 0
    assert module.main(
        [
            "add-integration", "demo", "--account", "integration-profile", "--provider", "discord",
            "--integration-id", "guild-owned-test", "--external-account", "owned-discord-profile",
        ]
    ) == 0

    inventory = module.load_inventory("demo")
    assert inventory["schema_version"] == 6
    assert inventory["integration_profile"]["account"] == "social-hub"
    assert inventory["accounts"][0]["integrations"][0]["provider"] == "discord"


def test_integration_profile_requires_an_active_non_reserved_owned_account(tmp_path, monkeypatch):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))

    assert module.main(["add-account", "demo", "--alias", "inactive", "--lifecycle", "inactive"]) == 0
    try:
        module.main(["set-integration-profile", "demo", "--account", "inactive"])
    except SystemExit as exc:
        assert "lifecycle active" in str(exc)
    else:
        raise AssertionError("inactive account was accepted as integration profile")

    try:
        module.main(["add-account", "demo", "--alias", "integration-profile"])
    except SystemExit as exc:
        assert "reserved" in str(exc)
    else:
        raise AssertionError("reserved integration-profile alias was accepted")

    assert module.main(["add-account", "demo", "--alias", "social-hub", "--lifecycle", "active"]) == 0
    try:
        module.main(["add-account", "demo", "--alias", "SOCIAL-HUB", "--lifecycle", "active"])
    except SystemExit as exc:
        assert "unique without regard to case" in str(exc)
    else:
        raise AssertionError("case-insensitive duplicate alias was accepted")



def test_add_account_warns_on_static_auth_check_url_and_records_declared_ttl(tmp_path, monkeypatch, capsys):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))

    assert module.main(["add-account", "demo", "--alias", "blue", "--auth-check-url", "https://app.example.test/",
                        "--auth-session-ttl-hours", "168"]) == 0
    warned = capsys.readouterr().err
    assert module.main(["add-account", "demo", "--alias", "cyan", "--auth-check-url", "https://api.example.test/v1/me"]) == 0
    quiet = capsys.readouterr().err

    assert "static or cacheable document" in warned
    assert quiet == ""
    accounts = {a["alias"]: a for a in module.load_inventory("demo")["accounts"]}
    assert accounts["blue"]["auth_session_ttl_hours"] == 168.0
    assert "auth_session_ttl_hours" not in accounts["cyan"]


@pytest.mark.parametrize("hours", ["0", "-1", "nan", "inf", "soon"])
def test_add_account_rejects_non_positive_ttl(tmp_path, monkeypatch, hours):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))

    with pytest.raises(SystemExit):
        module.main(["add-account", "demo", "--alias", "blue", "--auth-session-ttl-hours", hours])


def test_show_lists_seed_usability_without_live_traffic(tmp_path, monkeypatch, capsys):
    module = load_inventory_module()
    shared = tmp_path / "shared"
    path = shared / "demo" / "credentials" / "account_inventory.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"schema_version": 6, "program": "demo", "accounts": [
        {"alias": "legacy", "auth_seed_ref": "auth-seed:/synthetic/legacy.json"},
        {"alias": "empty", "auth_seed_ref": "auth-seed:/synthetic/empty.json",
         "auth_seed_status": {"captured_at": None, "auth_material": "absent"}},
        {"alias": "dead", "auth_seed_ref": "auth-seed:/synthetic/dead.json",
         "auth_seed_status": {"auth_material": "present", "last_verified_result": "expired",
                              "last_verified_reason": "http-401", "last_verified_at": "2026-11-24T00:00:00+00:00"}},
        {"alias": "browser-only"},
    ]}))
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))

    assert module.main(["show", "demo"]) == 0

    lines = {line.split()[1]: line for line in capsys.readouterr().out.splitlines() if line.startswith("  - ")}
    assert "seed=unverified(no-recorded-seed-status)" in lines["legacy"]
    assert "seed=unusable(no-replayable-auth-material)" in lines["empty"]
    assert "seed=stale(last-check-expired:http-401)" in lines["dead"]
    assert "seed=" not in lines["browser-only"]



def test_repointing_auth_seed_ref_drops_previous_seed_status(tmp_path, monkeypatch):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    assert module.main(["add-account", "demo", "--alias", "blue", "--auth-seed-ref", "auth-seed:/synthetic/old.json"]) == 0
    data = module.load_inventory("demo")
    data["accounts"][0]["auth_seed_status"] = {"auth_material": "present", "last_verified_result": "expired"}
    module.save_inventory("demo", data)

    assert module.main(["add-account", "demo", "--alias", "blue", "--role", "member"]) == 0
    assert "auth_seed_status" in module.load_inventory("demo")["accounts"][0]
    assert module.main(["add-account", "demo", "--alias", "blue", "--auth-seed-ref", "auth-seed:/synthetic/old.json"]) == 0
    assert "auth_seed_status" in module.load_inventory("demo")["accounts"][0]
    assert module.main(["add-account", "demo", "--alias", "blue", "--auth-seed-ref", "auth-seed:/synthetic/new.json"]) == 0
    assert "auth_seed_status" not in module.load_inventory("demo")["accounts"][0]


def test_add_account_update_keeps_stored_values_for_omitted_flags(tmp_path, monkeypatch):
    # PC-20261126-192619-9d867da2: a capability-only or notes-only update must not
    # reset destructible/source to argparse defaults or drop the auth_check URL.
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    assert module.main([
        "add-account", "demo", "--alias", "blue", "--destructible", "no", "--destructible-reason", "only paid plan",
        "--source", "operator",
        "--lifecycle", "active", "--auth-check-url", "https://app.example.test/api/me",
        "--auth-check-method", "POST",
    ]) == 0
    inventory_file = module.inventory_path("demo")
    data = json.loads(inventory_file.read_text())
    data["accounts"][0]["auth_check"]["required_header_names"] = ["x-csrf"]
    inventory_file.write_text(json.dumps(data))

    assert module.main(["add-account", "demo", "--alias", "blue", "--capability", "org-member"]) == 0
    assert module.main(["add-account", "demo", "--alias", "blue", "--notes", "fixture note"]) == 0
    assert module.main(["add-account", "demo", "--alias", "blue", "--auth-check-method", "GET"]) == 0

    account = module.load_inventory("demo")["accounts"][0]
    assert account["destructible"] == "no"
    assert account["source"] == "operator"
    assert account["lifecycle"] == "active"
    assert account["capabilities"] == ["org-member"]
    assert account["auth_check"] == {
        "url": "https://app.example.test/api/me", "method": "GET", "required_header_names": ["x-csrf"],
    }


def test_add_account_create_defaults_lifecycle_unknown(tmp_path, monkeypatch):
    # PC-20261208-223356-bcf93ea3: a new alias without --lifecycle stored null.
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    assert module.main(["add-account", "demo", "--alias", "green"]) == 0
    account = module.load_inventory("demo")["accounts"][0]
    assert account["lifecycle"] == "unknown"
    assert account["destructible"] == "unknown"
    assert account["source"] == "manual"
    assert account["auth_check"] == {"method": "GET"}


@pytest.mark.parametrize("move", [
    ["link-pwnfox", "demo", "--color", "blue", "--account", "attacker"],
    ["add-account", "demo", "--alias", "attacker", "--pwnfox-color", "Blue"],
])
def test_moving_a_pwnfox_color_changes_the_owner_every_reader_sees(tmp_path, monkeypatch, move):
    module = load_inventory_module()
    scripts = Path(__file__).resolve().parents[1] / "skills"
    resolver = load_module("resolver_color_move", scripts / "account-management" / "scripts" / "auth_resolver.py")
    lease = load_module("lease_color_move", scripts / "chromium-test" / "scripts" / "browser_profile_lease.py")
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    assert module.main(["add-account", "demo", "--alias", "victim", "--pwnfox-color", "blue",
                        "--auth-refresh-hint", "pwnfox:blue"]) == 0
    assert module.main(["add-account", "demo", "--alias", "attacker"]) == 0

    assert module.main(move) == 0

    data = module.load_inventory("demo")
    victim = next(account for account in data["accounts"] if account["alias"] == "victim")
    assert [(lane["color"], lane["account"]) for lane in data["pwnfox_lanes"]] == [("blue", "attacker")]
    assert "pwnfox_color" not in victim and "auth_refresh_hint" not in victim
    assert resolver.resolve_account(data, "blue", "demo")["account"]["alias"] == "attacker"
    assert lease.resolve_account("demo", "blue")[0]["alias"] == "attacker"


def test_link_pwnfox_refuses_an_unknown_account_and_empty_color_clears_it(tmp_path, monkeypatch):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    assert module.main(["add-account", "demo", "--alias", "victim", "--pwnfox-color", "blue"]) == 0

    with pytest.raises(SystemExit, match="unknown account alias 'typo'"):
        module.main(["link-pwnfox", "demo", "--color", "blue", "--account", "typo"])
    assert module.load_inventory("demo")["pwnfox_lanes"][0]["account"] == "victim"

    assert module.main(["add-account", "demo", "--alias", "victim", "--role", "member"]) == 0
    assert module.load_inventory("demo")["accounts"][0]["pwnfox_color"] == "blue"
    assert module.main(["add-account", "demo", "--alias", "victim", "--pwnfox-color", ""]) == 0
    data = module.load_inventory("demo")
    assert "pwnfox_color" not in data["accounts"][0] and data["pwnfox_lanes"] == []


@pytest.mark.parametrize("writer", ["account_inventory", "auth_resolver"])
def test_a_write_that_overlaps_another_keeps_both_changes(tmp_path, monkeypatch, writer):
    module = load_inventory_module()
    script = Path(module.__file__)
    resolver = load_module("resolver_overlap", script.with_name("auth_resolver.py"))
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    assert module.main(["add-account", "demo", "--alias", "blue"]) == 0
    started = []

    def overlap():
        """Start a second writer after the first one loaded, and give it time to finish if nothing stops it."""
        started.append(subprocess.Popen([sys.executable, str(script), "add-account", "demo", "--alias", "green"],
                                        stdout=subprocess.DEVNULL))
        try:
            started[0].wait(timeout=1.5)
        except subprocess.TimeoutExpired:
            pass

    if writer == "account_inventory":
        save = module.save_inventory
        monkeypatch.setattr(module, "save_inventory", lambda *args: (overlap(), save(*args))[1])
        assert module.main(["add-account", "demo", "--alias", "blue", "--role", "owner"]) == 0
    else:
        assert resolver.update_account_record("demo", "blue", lambda row: (overlap(), row.update(role="owner"))[0] is None)

    assert started[0].wait(timeout=30) == 0
    accounts = {row["alias"]: row for row in module.load_inventory("demo")["accounts"]}
    assert set(accounts) == {"blue", "green"} and accounts["blue"]["role"] == "owner"


@pytest.mark.parametrize("flags", [[], ["--json"]])
def test_show_says_when_there_is_no_inventory(tmp_path, monkeypatch, capsys, flags):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    with pytest.raises(SystemExit, match="no account inventory at .*/demo-typo/credentials/"):
        module.main(["show", "demo-typo", *flags])
    assert capsys.readouterr().out == ""
    assert not (tmp_path / "shared").exists()

    assert module.main(["init", "demo"]) == 0
    assert module.main(["show", "demo", *flags]) == 0


def scoped_program(tmp_path, monkeypatch, platform):
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "web_bounty"))
    if platform is not None:
        base = tmp_path / "scopes" / "demo"
        base.mkdir(parents=True)
        (base / "rules-of-engagement.json").write_text(json.dumps({"platform": platform}))
    return load_inventory_module()


@pytest.mark.parametrize("platform,domain", [
    ("bugcrowd", "bugcrowdninja.com"),
    ("hackerone", "wearehackerone.com"),
    ("intigriti", "intigriti.me"),
    ("YesWeHack", "yeswehack.ninja"),
])
def test_signup_email_follows_the_recorded_platform(tmp_path, monkeypatch, capsys, platform, domain):
    module = scoped_program(tmp_path, monkeypatch, platform)
    for command in ("init", "show"):
        assert module.main([command, "demo"]) == 0
        assert f"Platform: {platform.lower()}; sign up accounts with an @{domain} email" in capsys.readouterr().out
    assert module.main(["add-account", "demo", "--alias", "own", "--email", f"tester@{domain.upper()}"]) == 0
    assert "warning" not in capsys.readouterr().err


@pytest.mark.parametrize("email", ["tester@bugcrowdninja.com", "tester@notyeswehack.ninja", "tester@yeswehack.ninja.example"])
def test_add_account_warns_on_another_platforms_email_but_still_records_it(tmp_path, monkeypatch, capsys, email):
    module = scoped_program(tmp_path, monkeypatch, "yeswehack")
    assert module.main(["add-account", "demo", "--alias", "blue", "--email", email]) == 0
    assert f"demo is on yeswehack, but {email} isn't an @yeswehack.ninja address" in capsys.readouterr().err
    assert module.load_inventory("demo")["accounts"][0]["email"] == email
    assert module.main(["add-account", "demo", "--alias", "blue", "--role", "admin"]) == 0
    assert "warning" not in capsys.readouterr().err


@pytest.mark.parametrize("platform,said", [
    (None, "Platform: not recorded in"),
    ("local-lab", "Platform: local-lab; no signup email is set for it"),
])
def test_unknown_platform_is_said_and_never_guessed(tmp_path, monkeypatch, capsys, platform, said):
    module = scoped_program(tmp_path, monkeypatch, platform)
    assert module.main(["init", "demo"]) == 0
    assert said in capsys.readouterr().out
    assert module.main(["add-account", "demo", "--alias", "blue", "--email", "tester@bugcrowdninja.com"]) == 0
    assert "warning" not in capsys.readouterr().err


def test_show_json_stays_plain_json(tmp_path, monkeypatch, capsys):
    module = scoped_program(tmp_path, monkeypatch, "yeswehack")
    module.main(["init", "demo"])
    capsys.readouterr()
    assert module.main(["show", "demo", "--json"]) == 0
    json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("record,answer", [
    ({"email": "ryushe+ai1@bugcrowdninja.com"}, "yes"),
    ({"email": "ryushe+ai1@bugcrowdninja.com", "destructible": "no"}, "yes"),
    ({"email": "ryushe+10@wearehackerone.com", "destructible": "unknown"}, "yes"),
    ({"email": "ryushe+ai1@bugcrowdninja.com", "destructible": "no", "destructible_reason": "only paid plan"}, "no"),
    ({"email": "Ryushe@intigriti.me", "destructible": "yes"}, "no"),
    ({"email": "ryushe+1@bugcrowdninja.com", "destructible": "yes"}, "no"),
    ({"email": "ryushe+2@intigriti.me"}, "yes"),
    ({"email": "ryushe+2@bugcrowdninja.com", "destructible": "no"}, "yes"),
    ({"email": "ryushe+2@intigriti.me", "destructible": "no", "destructible_reason": "signup is closed"}, "no"),
    ({"email": "ryushepwn@gmail.com"}, "no"),
    ({"email": "ryushe+victim1@bugcrowdninja.com"}, "yes"),
    # Two of the four issued addresses are kept, so the record has to say which one this is.
    ({"email": "tester@yeswehack.ninja", "destructible": "yes"}, "check"),
    ({"email": "tester@yeswehack.ninja", "destructible": "yes", "destructible_reason": "one of the two to burn"}, "yes"),
    ({"email": "ryushe+1@bugcrowdninja.com", "destructible": "yes", "destructible_reason": "program allows two"}, "yes"),
    ({"destructible": "yes (operator approval 2026-12-23: 'use it')"}, "yes"),
    ({"destructible": "yes"}, "yes"),
    ({"destructible": "no"}, "check"),
    ({"email": "[in the vault]"}, "check"),
    # Older records keep the address under the linked login. That one was missed once.
    ({"linked_logins": [{"provider": "email", "identity": "ryushe+1@wearehackerone.com"}]}, "no"),
    ({"email": "[in the vault]", "linked_logins": [{"provider": "email", "identity": "ryushe@intigriti.me"}]}, "no"),
    ({"destructible": "no", "linked_logins": [{"provider": "email", "identity": "ryushe+ai1@intigriti.me"}]}, "yes"),
    ({"email": "ryushe+ai1@intigriti.me", "linked_logins": [{"provider": "google", "identity": "ryushepwn@gmail.com"}]}, "yes"),
    ({}, "check"),
])
def test_most_accounts_can_be_burned_and_ryushes_own_cannot(record, answer):
    assert load_inventory_module().burn_status(record)[0] == answer


def test_show_says_which_accounts_a_test_may_lose(tmp_path, monkeypatch, capsys):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    module.main(["init", "demo"])
    capsys.readouterr()
    module.main(["show", "demo"])
    assert "none on record. Sign one up with an approved address (create-account) instead of skipping the test" in capsys.readouterr().out
    for alias, email in (("main", "ryushe@intigriti.me"), ("spare", "ryushe+tmp@intigriti.me"), ("old", "ryushe+tmp2@intigriti.me")):
        assert module.main(["add-account", "demo", "--alias", alias, "--email", email,
                            "--lifecycle", "inactive" if alias == "old" else "active"]) == 0
    module.main(["add-account", "demo", "--alias", "unnamed"])
    capsys.readouterr()
    module.main(["show", "demo"])
    said = capsys.readouterr().out
    assert "Can be burned (delete, lock out, change for good): spare\n" in said
    assert "Check first: unnamed" in said and "login changes): main\n" in said
    module.main(["show", "demo", "--json"])
    assert {a["alias"]: a["can_burn"] for a in json.loads(capsys.readouterr().out)["accounts"]}["main"] == "no"
    assert "can_burn" not in module.inventory_path("demo").read_text(), "worked out on reading, never stored"


def test_keeping_an_account_or_burning_ryushes_own_needs_a_reason(tmp_path, monkeypatch):
    module = load_inventory_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    add = ["add-account", "demo", "--alias", "blue", "--email", "ryushe+1@bugcrowdninja.com"]
    with pytest.raises(SystemExit, match="needs --destructible-reason"):
        module.main([*add, "--destructible", "no"])
    with pytest.raises(SystemExit, match="for using, not losing"):
        module.main([*add, "--destructible", "yes"])
    assert module.main([*add, "--destructible", "yes", "--destructible-reason", "program allows two accounts"]) == 0
    assert module.burn_status(module.load_inventory("demo")["accounts"][0]) == ("yes", "program allows two accounts")
    # A later label without a reason can't lean on the old one.
    assert module.main(["add-account", "demo", "--alias", "blue", "--destructible", "unknown"]) == 0
    assert module.burn_status(module.load_inventory("demo")["accounts"][0])[0] == "no"
