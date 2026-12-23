"""An SSRF escalation needs the internal service's own content, compared with a dead address."""
import json
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agents import ssrf_escalation as ssrf  # noqa: E402

APP = "https://app.example/fetch?lang=en&url="
NORMAL = '<html>Preview unavailable. <ul class="items"></ul></html>'


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    """Run the CLI against a fake app: ``answers`` maps an internal target to (status, body) or an exception."""
    scope = tmp_path / "scopes/acme"
    scope.mkdir(parents=True)
    (scope / "in-scope.txt").write_text("app.example\n")
    monkeypatch.setattr(ssrf.ScopeValidator, "SCOPES_BASE", tmp_path / "scopes")
    monkeypatch.setattr(ssrf.ScopeValidator, "LEGACY_RECON_BASE", tmp_path / "legacy")
    monkeypatch.setattr(ssrf, "BASE_OUTPUT", tmp_path / "out")

    class Free:
        """No waiting; the pace itself has a test of its own."""
        def wait_for_host(self, _host): ...
        def adapt_to_response(self, _resp): ...
    monkeypatch.setattr(ssrf, "create_http_limiter", lambda _program: Free())

    def go(answers=None, *args, normal=(200, NORMAL), url=APP):
        sent = []

        def reply(target):
            sent.append(target)
            answer = (answers or {}).get(target, normal)
            if isinstance(answer, Exception):
                raise answer
            return httpx.Response(answer[0], text=answer[1])
        monkeypatch.setattr(ssrf.httpx, "get", lambda u, **_k: reply(parse_qs(urlsplit(u).query)["url"][0]))
        monkeypatch.setattr(ssrf.httpx, "post", lambda _u, data, **_k: reply(data["url"]))
        code = ssrf.main(["--program", "acme", "--ssrf-url", url, "--rate-limit", "0", *args])
        reports = sorted((tmp_path / "out").rglob("*.json"))
        report = json.loads(reports[-1].read_text()) if reports else None
        return code, report, sent, capsys.readouterr()
    return go


@pytest.mark.parametrize("normal", [(200, NORMAL), (400, "bad url"), (429, "slow down"), (403, "")])
def test_the_apps_own_answer_confirms_nothing(run, normal):
    code, report, _sent, out = run(normal=normal)
    assert (code, report["confirmed_count"], report["environment_detected"]) == (0, 0, [])
    assert "or this SSRF is blind" in out.out


def test_words_the_app_already_shows_are_not_the_service(run):
    docs = '"ApiVersion" "MinAPIVersion" "initialized": "sealed": "standby": +PONG "kind": "List" "apiVersion" "items"'
    code, report, _sent, _out = run(normal=(200, docs))
    assert (code, report["confirmed_count"]) == (0, 0)
    # The app echoes the address it could not fetch, so every answer differs only by that.
    echoing = {target: (200, f"cannot fetch {target}") for _name, target in ssrf.ENVIRONMENT_TARGETS}
    echoing.update({target: (200, f"cannot fetch {target}") for target in ssrf.DEAD_TARGETS})
    assert set(run(echoing)[1]["environment"].values()) == {ssrf.SAME}


ROLES = "http://169.254.169.254/latest/meta-data/iam/security-credentials/"
SERVICES = [
    ("aws_metadata", "Critical", {
        "http://169.254.169.254/latest/meta-data/": (200, "ami-id\nami-launch-index\niam/\ninstance-id"),
        ROLES: (200, "web-role\n"),
        ROLES + "web-role": (200, '{"AccessKeyId": "EXAMPLE", "SecretAccessKey": "EXAMPLE"}')}),
    ("gcp_metadata", "Critical", {
        "http://metadata.google.internal/computeMetadata/v1/": (200, "instance/\noslogin/\nproject/\n"),
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token":
            (200, '{"access_token":"EXAMPLE","expires_in":1,"token_type":"Bearer"}')}),
    ("kubernetes", "Critical", {
        "https://kubernetes.default.svc/api/v1/namespaces":
            (200, '{"kind":"NamespaceList","apiVersion":"v1","items":[]}')}),
    ("redis", "High", {
        "http://localhost:6379/": (502, "bad reply: -ERR wrong number of arguments for 'get' command"),
        "dict://localhost:6379/INFO": (200, "# Server\r\nredis_version:7.2.0\r\n")}),
    # The app wraps what it fetched in its own JSON.
    ("docker", "Critical", {
        "http://localhost:2375/version": (200, json.dumps({"body": '{"ApiVersion":"1.41","MinAPIVersion":"1.12"}'}))}),
    ("vault", "Medium", {
        "http://localhost:8200/v1/sys/health": (503, '{"initialized":true,"sealed":true,"standby":true}')}),
]


@pytest.mark.parametrize(("name", "severity", "answers"), SERVICES, ids=[row[0] for row in SERVICES])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_the_services_own_content_is_confirmed(run, name, severity, answers, method):
    code, report, _sent, _out = run(answers, "--method", method)
    confirmed = [(path["name"], path["severity"]) for path in report["paths_attempted"] if path["success"]]
    assert (code, confirmed) == (0, [(name, severity)])


def test_a_service_that_answers_with_a_refusal_is_reached_not_escalated(run):
    refusal = '{"kind":"Status","apiVersion":"v1","reason":"Forbidden"}'
    _code, report, _sent, _out = run({"https://kubernetes.default.svc/api/v1/namespaces": (403, refusal),
                                      "http://localhost:6379/": (200, "-NOAUTH Authentication required.")})
    assert report["environment_detected"] == ["kubernetes_api", "redis"] and report["confirmed_count"] == 0
    steps = {path["name"]: " ".join(path["escalation_steps"]) for path in report["paths_attempted"]}
    assert "API itself answered" in steps["kubernetes"] and "Redis itself answered" in steps["redis"]


def test_dry_run_only_detects(run):
    code, report, sent, _out = run(SERVICES[0][2], "--dry-run")
    assert code == 0 and report["environment_detected"] == ["aws_metadata"] and report["paths_attempted"] == []
    assert len(sent) == len(ssrf.DEAD_TARGETS) + len(ssrf.ENVIRONMENT_TARGETS)


def test_exit_codes_say_how_much_was_measured(run):
    down = {target: httpx.ReadTimeout("x") for target in ssrf.DEAD_TARGETS}
    code, report, _sent, out = run(down)
    assert code == 1 and "NOT MEASURED" in out.out and report["environment_detected"] == []
    code, report, _sent, out = run({"http://localhost:9200/": httpx.ReadError("reset")})
    assert code == 3 and "INCOMPLETE - no answer for elasticsearch" in out.out
    assert report["environment"]["elasticsearch"] == "not measured: ReadError"


def test_an_endpoint_outside_the_saved_scope_gets_no_request(run):
    code, report, sent, out = run(url="https://other.example/fetch?url=")
    assert (code, report, sent) == (2, None, []) and "NOT in scope" in out.err


def test_a_second_run_the_same_day_keeps_the_first_report(run, tmp_path):
    run()
    run()
    assert len(list((tmp_path / "out").rglob("*.json"))) == len(list((tmp_path / "out").rglob("*.md"))) == 2


def test_every_probe_waits_for_the_program_pace(run, monkeypatch):
    waits = []

    class Limiter:
        def wait_for_host(self, host):
            waits.append(host)

        def adapt_to_response(self, _resp):
            waits.append("seen")
    monkeypatch.setattr(ssrf, "create_http_limiter", lambda program: Limiter() if program == "acme" else None)
    sent = run()[2]
    assert waits == ["app.example", "seen"] * len(sent)
