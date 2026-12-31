"""Safety alerts that failed are sent again, and one that can't be sent is never reported as sent."""

import json

import pytest

from scripts import safety_incident as si

A, B, C = (f"SI-{letter * 32}" for letter in "abc")


@pytest.fixture
def lane(tmp_path, monkeypatch):
    monkeypatch.setattr(si.time, "sleep", lambda _: None)
    monkeypatch.setenv(si.WEBHOOK_ENV, "https://discord.com/api/webhooks/1/x")
    monkeypatch.setattr(si, "_shared_root", lambda: tmp_path)
    folder = tmp_path / "web_bounty/shop/web/safety_incidents"
    folder.mkdir(parents=True)

    def write(incidents, receipts):
        rows = [{"incident_id": i, "category": "other", "program": "shop", "family": "web_bounty", "lane": "web",
                 "timestamp": "2026-12-07T00:00:00Z", "severity": "high", "run_id": "r"} for i in incidents]
        (folder / "events.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
        (folder / "notifications.jsonl").write_text(
            "".join(json.dumps({"incident_id": i, "state": s}) + "\n" for i, s in receipts))

    return write


def answers(monkeypatch, *states):
    tried = []
    states = list(states)

    def notify(self, incident_id):
        tried.append(incident_id)
        return {"state": states.pop(0)}

    monkeypatch.setattr(si.SafetyIncidentStore, "notify", notify)
    return tried


def test_only_failed_alerts_are_sent_again(lane, monkeypatch, capsys):
    lane([A, B, C], [(A, "pending"), (A, "http-403"), (B, "http-403"), (B, "sent")])  # C was recorded without an alert
    tried = answers(monkeypatch, "sent")
    assert si.main(["retry"]) == 0
    assert tried == [A] and "1 of 1" in capsys.readouterr().err


def test_an_alert_that_keeps_failing_is_named_and_fails_the_command(lane, monkeypatch, capsys):
    lane([A], [(A, "http-403")])
    answers(monkeypatch, "http-403", "http-403")
    assert si.main(["retry"]) == 1
    assert f"tell Ryushe in chat: {A} (http-403)" in capsys.readouterr().err


def test_a_timeout_is_not_repeated_straight_away(lane, monkeypatch):
    lane([A], [(A, "http-403")])
    assert len(answers(monkeypatch, "delivery-unknown")) == 0
    tried = answers(monkeypatch, "delivery-unknown")
    assert si.main(["retry"]) == 1 and tried == [A]


def test_dry_run_sends_nothing(lane, monkeypatch, capsys):
    lane([A], [(A, "http-403")])
    tried = answers(monkeypatch)
    assert si.main(["retry", "--dry-run"]) == 0
    assert tried == [] and "1 alerts never arrived" in capsys.readouterr().out


def test_without_a_webhook_the_backlog_is_reported_not_dropped(lane, monkeypatch, capsys):
    lane([A], [(A, "http-403")])
    monkeypatch.setenv(si.WEBHOOK_ENV, "")
    assert si.main(["retry"]) == 1
    assert "1 safety alerts still haven't arrived" in capsys.readouterr().err


def test_recording_keeps_trying_its_own_alert_then_the_older_ones(lane, monkeypatch, tmp_path):
    lane([B, A], [(B, "http-403"), (A, "http-403")])
    tried = answers(monkeypatch, "http-500", "sent", "sent", "sent")
    monkeypatch.setattr(si, "provider_main", lambda command: 1)
    assert si._record_with_retries(["record", "--run-id", "r"], tmp_path) == 0
    assert tried[:2] == [A, A] and B in tried


def test_nothing_recorded_means_nothing_retried(lane, monkeypatch, tmp_path):
    lane([A], [(A, "http-403")])
    tried = answers(monkeypatch)
    monkeypatch.setattr(si, "provider_main", lambda command: 2)
    assert si._record_with_retries(["record"], tmp_path) == 2 and tried == []
