"""Owner-gated control-url regression: temp manager DB, fake unit identity; no browser starts."""
import json
import sys

import pytest

from agents.test_task_proxy_reclaim import load


def test_control_url_is_owner_gated(monkeypatch, tmp_path, capsys):
    m = load(monkeypatch, tmp_path)
    launch = tmp_path / "rec.json"
    launch.write_text(json.dumps({"cdp_url": "http://127.0.0.1:9333/devtools/browser/generation",
                                  "unit_invocation": "inv"}))
    c = m.db()
    c.execute("insert into browsers values(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
              ("lease", "bid", "demo", "fixture", "default", "agent", "run", "test", "browser-bid",
               str(tmp_path / "p"), str(launch), "running", 0, 1, 1, 1))
    c.commit()
    monkeypatch.setattr(m, "canonical_owner", lambda row, **_k: True)
    monkeypatch.setattr(m, "unit_active", lambda _u: True)
    monkeypatch.setattr(m, "unit_identity", lambda _u: "inv")

    def call(**overrides):
        args = dict(lease_id="lease", agent_id="agent", run_id="run") | overrides
        monkeypatch.setattr(sys, "argv", ["browser_provisioner.py", "control-url",
                                          *sum((["--" + k.replace("_", "-"), v] for k, v in args.items()), [])])
        with pytest.raises(SystemExit) as exc:
            m.main()
        return exc.value.code, json.loads(capsys.readouterr().out)

    code, result = call(run_id="other-run")
    assert (code, result) == (2, {"status": "not-owner"})
    monkeypatch.setattr(m, "unit_identity", lambda _u: "replaced")
    code, result = call()
    assert code == 2 and result["status"] == "control-unverified" and "cdp_url" not in result
    monkeypatch.setattr(m, "unit_identity", lambda _u: "inv")
    code, result = call()
    assert code == 0 and result["cdp_url"].endswith("/devtools/browser/generation")

