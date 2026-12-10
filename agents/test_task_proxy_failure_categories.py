"""Offline task-proxy failure-category and pool-wait regressions; fake units, temp DB, no sockets."""
import argparse
import json
import sys

import pytest

from agents.test_task_proxy_reclaim import load, proxy


def start_mocks(monkeypatch, m):
    monkeypatch.setattr(m, "port_open", lambda _: False)
    monkeypatch.setattr(m, "unit_identity", lambda _: "fixture")
    monkeypatch.setattr(m, "mitm_runtime", lambda: ("/fixture/mitmdump", "/fixture/python"))
    monkeypatch.setattr(m, "_capture_local_private_path", lambda _: True)
    monkeypatch.setattr(m, "select_task_capture", lambda program, lane, root, state: (root / "flows.mitm", {"fixture": 1}))
    monkeypatch.setattr(m, "verify_task_capture", lambda _row: None)
    monkeypatch.setattr(m.subprocess, "run", lambda *_a, **_k: argparse.Namespace(returncode=0, stdout="", stderr=""))
    return argparse.Namespace(agent_id="agent", run_id="run", program="demo", account="fixture", purpose="test")


def test_full_pool_is_a_retryable_wait(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    args = start_mocks(monkeypatch, m)
    monkeypatch.setattr(m, "port_open", lambda _: True)  # every pool port answers
    monkeypatch.setattr(m, "DEFAULT_STORE", tmp_path / "absent.sqlite")
    with pytest.raises(SystemExit):
        m.start_proxy(m.db(), args)
    result = json.loads(capsys.readouterr().out)
    assert (result["status"], result["retryable"], result["retry_after_seconds"]) == ("proxy-unavailable", True, 60)


def test_request_waits_on_a_full_pool_then_succeeds(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    monkeypatch.setattr(m, "maintain", lambda _: None)
    monkeypatch.setattr(m.time, "sleep", lambda _s: None)
    replies = [{"status": "proxy-unavailable", "retryable": True, "retry_after_seconds": 1},
               {"status": "started", "browser_id": "b"}]
    monkeypatch.setattr(m.subprocess, "run", lambda *_a, **_k: argparse.Namespace(
        returncode=0, stdout=json.dumps(replies.pop(0)), stderr=""))
    from agents.test_browser_provisioner import start_args
    args = start_args()
    args.wait_seconds = 120
    with pytest.raises(SystemExit):
        m.request(args)
    result = json.loads(capsys.readouterr().out)
    assert (result["status"], result["attempts"]) == ("started", 2)


@pytest.mark.parametrize("active,listening,short,category", [
    (False, True, False, "port-bound"), (False, False, False, "unit-exited"),
    (True, False, False, "listener-not-ready"), (True, True, False, "ca-timeout"),
    (False, False, True, "capture-disk-full")])
def test_startup_failure_category(monkeypatch, tmp_path, active, listening, short, category):
    m = load(monkeypatch, tmp_path)
    c = proxy(m, tmp_path)
    monkeypatch.setattr(m, "unit_active", lambda _: active)
    monkeypatch.setattr(m, "port_open", lambda _: listening)
    monkeypatch.setattr(m, "capture_space_short", lambda _p: short)
    assert m.proxy_startup_category(m.proxy_row(c, argparse.Namespace(agent_id="agent", run_id="run"))) == category


def test_short_capture_space_refuses_before_dispatch(monkeypatch, tmp_path):
    m = load(monkeypatch, tmp_path)
    args = start_mocks(monkeypatch, m)
    monkeypatch.setattr(m, "unit_active", lambda _: False)
    monkeypatch.setattr(m, "capture_space_short", lambda _p: True)
    monkeypatch.setattr(m.subprocess, "run", lambda *_a, **_k: pytest.fail("no dispatch with a full disk"))
    with pytest.raises(m.ProxyStartupError) as exc:
        m.start_proxy(m.db(), args)
    assert exc.value.category == "capture-disk-full"
    assert m.proxy_row(m.db(), args) is None  # reservation rolled back
