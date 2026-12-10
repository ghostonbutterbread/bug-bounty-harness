"""Offline provisioner receipt/UX regressions: temp state, no systemd units, browsers or sockets."""
import json
import sys

import pytest

from agents.test_task_proxy_reclaim import load


def invoke(monkeypatch, m, argv):
    monkeypatch.setattr(sys, "argv", ["browser_provisioner.py", *argv])
    with pytest.raises(SystemExit) as exc:
        m.main()
    return exc.value.code


@pytest.mark.parametrize("account,reason,forbids_revival", [
    ({"alias": "fixture", "lifecycle": "suspended", "browser_lease_enabled": True}, "lifecycle-not-leasable", True),
    ({"alias": "fixture", "lifecycle": "active", "browser_lease_enabled": False}, "browser-lease-disabled", True),
    ({"alias": "fixture", "lifecycle": "unknown"}, "lifecycle-unknown", False),
])
def test_account_unavailable_names_reason_and_next_step(monkeypatch, tmp_path, capsys, account, reason,
                                                       forbids_revival):
    m = load(monkeypatch, tmp_path)
    import browser_profile_lease as profiles
    monkeypatch.setattr(profiles, "resolve_account", lambda *_: (account, {"resources": []}))
    monkeypatch.setattr(m, "maintain", lambda _: None)
    code = invoke(monkeypatch, m, ["start", "demo", "fixture", "--agent-id", "agent", "--run-id", "run",
                                   "--purpose", "test", "--proxy", "none"])
    result = json.loads(capsys.readouterr().out)
    assert code == 2 and result["status"] == "account-unavailable"
    assert result["reason"] == reason and result["account"]["alias"] == "fixture"
    assert result["next"] == profiles.ineligibility(account, None)[1]
    if forbids_revival:  # never tell agents to reactivate a recorded owner decision
        assert "do not change its inventory record" in result["next"]
        assert "--lifecycle active" not in result["next"]


def test_request_validation_names_every_bad_flag_at_once(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "request", lambda _args: pytest.fail("invalid request must not run"))
    code = invoke(monkeypatch, m, ["request", "demo", "fixture", "--agent-id", "agent", "--run-id", "run",
                                   "--purpose", "test", "--instance-key", "LaneB2", "--idle-seconds", "7200"])
    err = capsys.readouterr().err
    assert code == 2
    assert "--instance-key 'LaneB2'" in err and "lowercase" in err
    assert "--idle-seconds 7200" in err and "1 and 7199" in err


def test_idle_seconds_help_states_range_and_default(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    assert invoke(monkeypatch, m, ["request", "--help"]) == 0
    text = " ".join(capsys.readouterr().out.split())
    assert "1-7199 (default 300)" in text and "lowercase letters" in text


def test_launch_receipt_carries_preflight_and_sanitized_auth_outcome(monkeypatch, tmp_path):
    m = load(monkeypatch, tmp_path)
    info = {"cdp_url": "http://127.0.0.1:1/secret", "auth_seed": {"status": "loaded", "path": "/seed"},
            "auth_application": {"status": "missing-cdp-page", "error": "secret"},
            "proxy_cert_status": {"status": "trusted", "ca_sha256": "ab" * 32, "ca_cert": "/ca.pem"}}
    receipt = m.launch_receipt(info, "/profiles/demo")
    assert receipt == {"profile_dir": "/profiles/demo",
                       "proxy_cert_status": {"status": "trusted", "ca_sha256": "ab" * 32},
                       "auth_application": {"status": "missing-cdp-page"},
                       "auth_warning": "auth-seed-resolved-but-not-applied"}
    applied = dict(info, auth_application={"status": "applied", "cookies_applied": 3, "navigated": True,
                                           "extra_header_names": ["x"]})
    assert "auth_warning" not in m.launch_receipt(applied, "/p")
    assert m.launch_receipt(applied, "/p")["auth_application"] == {"status": "applied", "cookies_applied": 3,
                                                                    "navigated": True}


@pytest.mark.parametrize("info,request_args,expected", [
    ({"graphics_backend": "external"}, {"graphics_backend": "auto"}, "graphics-backend-mismatch"),
    ({"launch_recipe": {"graphics_backend": "external"}}, {"graphics_backend": "auto"}, "graphics-backend-mismatch"),
    ({"display_backend": "kasmvnc"}, {"graphics_backend": "auto", "display_backend": "default"}, "display-mode-mismatch"),
    # Browsers launched before this change: launcher-resolved display, request auto/omitted.
    ({"display_backend": "kasmvnc", "launch_recipe": {"display_backend": None}},
     {"graphics_backend": "auto", "display_backend": "auto"}, None),
    ({"display_backend": "default"}, {"graphics_backend": "auto"}, None),
    ({"display_backend": "default", "launch_recipe": {"display_backend": "auto"}},
     {"graphics_backend": "auto", "display_backend": "default"}, None),
    ({}, {"graphics_backend": "external", "display_backend": "kasmvnc"}, None),  # unknown record
])
def test_reuse_compares_recorded_backends(monkeypatch, tmp_path, info, request_args, expected):
    import argparse
    m = load(monkeypatch, tmp_path)
    assert m.backend_mismatch(info, argparse.Namespace(**request_args)) == expected
