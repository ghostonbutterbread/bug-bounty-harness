"""analyze_endpoint.py: no request secret reaches disk, every body shape is read, analyst text survives."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "skills/analyze-endpoint/scripts/analyze_endpoint.py"
spec = importlib.util.spec_from_file_location("analyze_endpoint", SCRIPT)
ae = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ae)

HEAD = "Host: app.example.com\nCookie: sid=COOKIESECRET1; theme=dark\n"


def _run(tmp_path: Path, raw: str) -> Path:
    request = tmp_path / "request.raw"
    request.write_text(raw, encoding="utf-8")
    assert ae.main(["demo", str(request), "--base", str(tmp_path / "base")]) == 0
    return next((tmp_path / "base").rglob("contract.json")).parent


def _blob(folder: Path) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in folder.iterdir())


def _form(body: str, query: str = "") -> str:
    return (f"POST /reset{query} HTTP/1.1\n{HEAD}Referer: https://app.example.com/r?token=REFSECRET1#frag=FRAGSECRET1\n"
            f"X-Vendor-Ticket: HEADERSECRET1\nContent-Type: application/x-www-form-urlencoded\n\n{body}")


def test_no_request_secret_is_written(tmp_path):
    folder = _run(tmp_path, _form(
        "password=hunter&otp=123456&blob=BODYSECRET1&role=admin&user_id=42",
        "?token=QUERYSECRET1&ref=ODDSECRET99&next=/x&back=https://user:URLSECRET1@app.example.com/p?t=NESTSECRET1"))
    blob = _blob(folder)
    for secret in ("COOKIESECRET1", "REFSECRET1", "FRAGSECRET1", "HEADERSECRET1", "hunter", "123456", "BODYSECRET1",
                   "QUERYSECRET1", "ODDSECRET99", "URLSECRET1", "NESTSECRET1"):
        assert secret not in blob, secret
    assert "secret_values_saved" not in blob
    params = json.loads((folder / "parameters.json").read_text())
    assert params["body.role"]["observed_examples"] == ["admin"]  # plain words stay useful
    assert params["body.password"]["observed_examples"][0]["length"] == 6
    replay = (folder / "replay.md").read_text()
    assert "role=admin" in replay and "password=<FRESH_PASSWORD_LANE>" in replay and "token=<TOKEN>" in replay


def test_path_token_is_a_parameter_not_text(tmp_path):
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.PATHSECRET1"
    folder = _run(tmp_path, f"GET /invite/{jwt} HTTP/1.1\n{HEAD}\n")
    assert "PATHSECRET1" not in _blob(folder)
    assert json.loads((folder / "contract.json").read_text())["identity"]["route_template"] == "/invite/{invite_id}"


def test_nested_json_secret_and_late_array_items(tmp_path):
    body = json.dumps({"credentials": {"value": "opensesame"}, "items": [{"id": 1}] * 4 + [{"id": 5, "discount": True}]})
    folder = _run(tmp_path, f"POST /cart HTTP/1.1\n{HEAD}Content-Type: application/json\n\n{body}")
    assert "opensesame" not in _blob(folder)
    assert "body.items[].discount" in json.loads((folder / "parameters.json").read_text())
    schema = json.loads((folder / "contract.json").read_text())["request_shape"]["body_schema"]
    assert schema["items"] == [{"id": "number", "discount": "boolean"}]


def test_multipart_fields_are_read(tmp_path):
    body = ('--BB\nContent-Disposition: form-data; name="title"\n\nMULTISECRET1\n'
            '--BB\nContent-Disposition: form-data; name="doc"; filename="private-name.pdf"\n'
            'Content-Type: application/pdf\n\nFILESECRET1\n--BB--\n')
    folder = _run(tmp_path, f"POST /up HTTP/1.1\n{HEAD}Content-Type: multipart/form-data; boundary=BB\n\n{body}")
    params = json.loads((folder / "parameters.json").read_text())
    assert {"body.title", "body.doc"} <= set(params)
    blob = _blob(folder)
    assert not [s for s in ("MULTISECRET1", "FILESECRET1", "private-name") if s in blob]
    assert "-F 'doc=@<DOC_FILE>'" in blob


def test_unparsed_body_is_reported_and_not_stored(tmp_path, capsys):
    folder = _run(tmp_path, f"POST /soap HTTP/1.1\n{HEAD}Content-Type: text/xml\n\n<a>XMLSECRET1</a>")
    assert "XMLSECRET1" not in _blob(folder)
    assert "body not parsed" in capsys.readouterr().err


def test_second_run_adds_and_never_overwrites_analyst_text(tmp_path, capsys):
    folder = _run(tmp_path, _form("role=admin"))
    (folder / "notes.md").write_text("analyst notes\n")
    (folder / "replay.md").write_text("analyst replay\n")
    contract = json.loads((folder / "contract.json").read_text())
    contract["state_change"]["description"] = "resets the password"
    contract["analyst_extra"] = "keep me"
    contract["source"]["referer"] = "https://app.example.com/r?token=OLDSECRET1"  # what older versions wrote
    (folder / "contract.json").write_text(json.dumps(contract))
    params = json.loads((folder / "parameters.json").read_text())
    params["body.role"].update(meaning="target role", required=True)
    params["header.Referer"]["observed_examples"] = ["https://app.example.com/r?token=OLDSECRET1"]
    (folder / "parameters.json").write_text(json.dumps(params))

    assert _run(tmp_path, _form("role=owner&plan=pro")) == folder
    assert (folder / "notes.md").read_text() == "analyst notes\n"
    assert (folder / "replay.md").read_text() == "analyst replay\n"
    assert "kept the existing" in capsys.readouterr().err
    contract = json.loads((folder / "contract.json").read_text())
    assert contract["state_change"]["description"] == "resets the password" and contract["analyst_extra"] == "keep me"
    assert contract["source"]["observation_count"] == 2 and "plan" in contract["request_shape"]["body_schema"]
    params = json.loads((folder / "parameters.json").read_text())
    assert params["body.role"]["meaning"] == "target role" and params["body.role"]["required"] is True
    assert params["body.role"]["observed_examples"] == ["admin", "owner"] and "body.plan" in params
    assert len((folder / "observations.jsonl").read_text().splitlines()) == 2
    assert "OLDSECRET1" not in _blob(folder)


def test_broken_contract_is_not_replaced(tmp_path):
    folder = _run(tmp_path, _form("role=admin"))
    (folder / "contract.json").write_text("{half")
    with pytest.raises(SystemExit):
        _run(tmp_path, _form("role=admin"))
    assert (folder / "contract.json").read_text() == "{half"
