"""A login saved from the lane's browser works in another browser after Nebula drops."""
import contextlib
import http.server
import importlib.util
import io
import json
from pathlib import Path
import shutil
import socket
import subprocess
import threading
from unittest import mock
import urllib.request

import pytest

from test_nebula_disconnect_lock import wait_until

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('hold_lane', ROOT / 'skills/nebula-browser-lane/scripts/hold_lane.py')
hold_lane = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(hold_lane)

LOGIN = {'cookies': [{'name': 'sid', 'value': 'secret-cookie', 'domain': 'app.test', 'path': '/'},
                     {'name': 'cf_clearance', 'value': 'edge', 'domain': 'app.test', 'path': '/'},
                     {'name': '_px3', 'value': 'edge', 'domain': 'app.test', 'path': '/'}],
         'origins': [{'origin': 'https://app.test', 'localStorage': [{'name': 'token', 'value': 'secret-token'}]}]}

HOME = json.dumps({'status': 'ok', 'cdp_url': 'http://127.0.0.1:1/home'})


class FakeContext:
    pages = ()

    def __init__(self, state=None, cookies=()):
        self.state, self.present, self.loaded = state, list(cookies), None

    def new_page(self):
        return mock.Mock()

    def storage_state(self, indexed_db):
        if isinstance(self.state, Exception):
            raise self.state
        return json.loads(json.dumps(self.state))

    def cookies(self):
        return self.present

    def set_storage_state(self, state):
        self.loaded = state


@pytest.fixture
def lane(tmp_path, monkeypatch):
    receipt = tmp_path / 'lease.json'
    receipt.write_text(json.dumps({'generation': 'g', 'socket': 's', 'browser_id': 'a' * 32, 'slot': 1,
                                   'cdp_url': 'http://127.0.0.1:9333'}))
    monkeypatch.setattr(hold_lane, 'control', lambda *_args: 0)

    def use(context):
        browser = type('Browser', (), {'contexts': [context]})()
        monkeypatch.setattr(hold_lane, 'attach', lambda _url: contextlib.nullcontext(browser))
        monkeypatch.setattr('sys.stdin', io.StringIO(HOME))
        return context
    return receipt, tmp_path, tmp_path / f"login-{'a' * 32}.json", use


def test_saved_login_is_private_and_leaves_edge_clearance_behind(lane, capsys):
    receipt, directory, copy, use = lane
    use(FakeContext(LOGIN))
    assert hold_lane.save_login(receipt, directory) == 0
    assert copy.stat().st_mode & 0o777 == 0o600
    assert [c['name'] for c in json.loads(copy.read_text())['cookies']] == ['sid']
    home = use(FakeContext())
    assert hold_lane.load_login(receipt, directory) == 0
    assert home.loaded == json.loads(copy.read_text())
    output = capsys.readouterr()
    assert 'check which account is signed in' in output.out
    assert 'secret' not in output.out + output.err


def test_a_lost_lease_never_copies_the_next_holders_login(lane, monkeypatch):
    receipt, directory, copy, _use = lane
    monkeypatch.setattr(hold_lane, 'control', lambda *_args: 1)
    monkeypatch.setattr(hold_lane, 'attach', lambda _url: pytest.fail('attached without the lease'))
    assert hold_lane.save_login(receipt, directory) == 1 and not copy.exists()


def test_a_failed_or_empty_save_keeps_the_earlier_copy(lane, capsys):
    receipt, directory, copy, use = lane
    use(FakeContext(LOGIN))
    assert hold_lane.save_login(receipt, directory) == 0
    before = copy.read_text()
    use(FakeContext(RuntimeError('secret-cookie')))
    assert hold_lane.save_login(receipt, directory) == 1
    use(FakeContext({'cookies': [], 'origins': []}))
    assert hold_lane.save_login(receipt, directory) == 1
    assert copy.read_text() == before
    error = capsys.readouterr().err
    assert 'the earlier copy is kept' in error and 'sign in first' in error and 'secret' not in error


def test_load_refuses_a_browser_it_was_not_given(lane, monkeypatch, capsys):
    receipt, directory, copy, _use = lane
    copy.write_text(json.dumps(LOGIN))
    monkeypatch.setattr('sys.stdin', io.StringIO('{"status": "not-owner"}'))
    monkeypatch.setattr(hold_lane, 'attach', lambda _url: pytest.fail('attached without a control URL'))
    assert hold_lane.load_login(receipt, directory) == 1
    assert 'control-url' in capsys.readouterr().err


def test_load_never_wipes_a_browser_in_use_and_says_when_nothing_was_saved(lane, capsys):
    receipt, directory, copy, use = lane
    use(FakeContext())
    assert hold_lane.load_login(receipt, directory) == 1
    assert 'no login was saved' in capsys.readouterr().err
    copy.write_text(json.dumps(LOGIN))
    busy = use(FakeContext(cookies=[{'name': 'other'}]))
    assert hold_lane.load_login(receipt, directory) == 1 and busy.loaded is None
    assert 'already has cookies' in capsys.readouterr().err


class App(http.server.BaseHTTPRequestHandler):
    """Signed in only with both the cookie and the page-storage token."""
    hits = 0

    def do_GET(self):
        type(self).hits += 1
        cookie = 'sid=yes' in (self.headers.get('Cookie') or '')
        body = f"<title>{'cookie' if cookie else 'anonymous'}</title>".encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html')
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        pass


@contextlib.contextmanager
def chrome(profile):
    """A Chrome started on its own, as the lane starts Nebula's."""
    pytest.importorskip('patchright.sync_api')
    binary = next(filter(None, map(shutil.which, ('google-chrome-stable', 'chromium', 'chromium-browser'))), None)
    if binary is None:
        pytest.skip('no Chrome or Chromium installed')
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    process = subprocess.Popen([binary, '--headless=new', '--no-sandbox', f'--user-data-dir={profile}',
                                f'--remote-debugging-port={port}', '--no-first-run', 'about:blank'],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def ready():
        try:
            return urllib.request.urlopen(f'http://127.0.0.1:{port}/json/version', timeout=1).status == 200
        except OSError:
            return False
    try:
        wait_until(ready)
        yield f'http://127.0.0.1:{port}'
    finally:
        process.terminate()
        process.wait(timeout=10)


def test_a_real_login_survives_the_move(tmp_path, monkeypatch):
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), App)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    site = f'http://127.0.0.1:{server.server_port}/'
    receipt = tmp_path / 'lease.json'
    monkeypatch.setattr(hold_lane, 'control', lambda *_args: 0)
    try:
        with chrome(tmp_path / 'nebula') as url:
            receipt.write_text(json.dumps({'generation': 'g', 'socket': 's', 'browser_id': 'b' * 32,
                                           'slot': 1, 'cdp_url': url}))
            with hold_lane.attach(url) as browser:
                page = browser.contexts[0].pages[0]
                page.goto(site)
                page.evaluate("document.cookie='sid=yes;max-age=600'; localStorage.token='page-token'")
                page.evaluate('window.unsaved = 1')
            # A new attach, so the signed-in tab was already open: Nebula's normal case.
            before = App.hits
            assert hold_lane.save_login(receipt, tmp_path) == 0
            assert App.hits == before, 'saving must not send the site anything'
            with hold_lane.attach(url) as browser:
                pages = browser.contexts[0].pages
                assert len(pages) == 1 and pages[0].evaluate('window.unsaved') == 1, 'the tab is left as it was'
        with chrome(tmp_path / 'home') as url:
            monkeypatch.setattr('sys.stdin', io.StringIO(json.dumps({'status': 'ok', 'cdp_url': url})))
            assert hold_lane.load_login(receipt, tmp_path) == 0
            with hold_lane.attach(url) as browser:
                page = browser.contexts[0].pages[0]
                page.goto(site)
                assert page.title() == 'cookie'
                assert page.evaluate('localStorage.token') == 'page-token'
    finally:
        server.shutdown()
