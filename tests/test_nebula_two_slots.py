"""Two Nebula lane slots: auto selection, legacy coexistence, per-slot state and port. Offline fakes only."""
import importlib.util
import json
from pathlib import Path
import socket
import subprocess
import sys

import pytest

from test_nebula_abandoned_lock_regression import invoke
from test_nebula_browser_isolation import setup_fake_systemd
from test_nebula_disconnect_lock import ROOT, fixture_env, line_with_timeout, stop

HELPER = ROOT / 'skills/nebula-browser-lane/scripts/hold_lane.py'


def load_helper():
    spec = importlib.util.spec_from_file_location('nebula_hold_lane', HELPER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def hold(env, receipt, *extra):
    launcher = Path(env['HOME']) / 'checkout/scripts/bbh'
    return subprocess.Popen([sys.executable, str(launcher), 'skills/nebula-browser-lane/scripts/hold_lane.py',
                             '--receipt', str(receipt), '--timeout', '30', *extra],
                            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, start_new_session=True)


def test_slot_layout_keeps_slot_one_as_the_original_lane(monkeypatch, tmp_path):
    helper = load_helper()
    monkeypatch.setenv('XDG_STATE_HOME', str(tmp_path))
    assert helper.SLOTS == (1, 2)
    assert (helper.slot_port(1), helper.slot_port(2)) == (9333, 9334)
    assert (helper.slot_lock(1), helper.slot_lock(2)) == ('/tmp/nebula-lane.lock', '/tmp/nebula-lane.lock.2')
    assert helper.state_dir(1) == tmp_path / 'nebula-lane'
    assert helper.state_dir(2) == tmp_path / 'nebula-lane/slot-2'
    assert helper.receipt_slot({'generation': 'g', 'socket': 's'}) == 1
    assert helper.receipt_slot({'slot': 2}) == 2
    with pytest.raises(ValueError):
        helper.receipt_slot({'slot': 3})


def test_auto_hold_fills_slot_one_then_two_then_refuses(tmp_path):
    env = fixture_env(tmp_path)
    first = second = third = None
    try:
        first = hold(env, tmp_path / 'first.json')
        line = line_with_timeout(first)
        assert line.startswith('nebula lane lock held (slot 1, cdp http://127.0.0.1:9333'), line
        second = hold(env, tmp_path / 'second.json')
        line = line_with_timeout(second)
        assert line.startswith('nebula lane lock held (slot 2, cdp http://127.0.0.1:9334'), line
        receipt = json.loads((tmp_path / 'second.json').read_text())
        assert receipt['slot'] == 2 and receipt['cdp_url'] == 'http://127.0.0.1:9334'
        third = hold(env, tmp_path / 'third.json')
        _, err = third.communicate(timeout=10)
        assert third.returncode != 0
        assert 'slot 1 unavailable; trying slot 2' in err and err.count('locked') == 2, err
        assert first.poll() is None and second.poll() is None
    finally:
        for process in (first, second, third):
            if process is not None:
                stop(process)


def test_auto_hold_skips_a_slot_whose_browser_port_is_still_in_use(tmp_path):
    env = fixture_env(tmp_path)
    newcomer = refused = pinned = None
    with socket.socket() as leftover:
        leftover.bind(('127.0.0.1', int(env['FIXTURE_PORT'])))
        leftover.listen()
        try:
            newcomer = hold(env, tmp_path / 'new.json')
            assert line_with_timeout(newcomer).startswith('nebula lane lock held (slot 2')
            refused = hold(env, tmp_path / 'refused.json')
            _, err = refused.communicate(timeout=10)
            assert refused.returncode != 0 and 'earlier browser still uses remote CDP port 9333' in err, err
            # Its owner can still take the slot by name to clean it up.
            pinned = hold(env, tmp_path / 'pinned.json', '--slot', '1')
            assert line_with_timeout(pinned).startswith('nebula lane lock held (slot 1')
        finally:
            for process in (newcomer, refused, pinned):
                if process is not None:
                    stop(process)


def test_explicit_slot_does_not_fall_through(tmp_path):
    env = fixture_env(tmp_path)
    owner = contender = None
    try:
        owner = hold(env, tmp_path / 'owner.json', '--slot', '2')
        assert line_with_timeout(owner).startswith('nebula lane lock held (slot 2')
        contender = hold(env, tmp_path / 'contender.json', '--slot', '2')
        _, err = contender.communicate(timeout=10)
        assert contender.returncode != 0 and 'locked' in err and 'trying slot' not in err
    finally:
        for process in (owner, contender):
            if process is not None:
                stop(process)


def test_legacy_holder_on_original_lock_leaves_slot_two_usable(tmp_path):
    env = fixture_env(tmp_path)
    legacy = subprocess.Popen(['flock', '-n', env['FIXTURE_LOCK'], 'sh', '-c', 'exec cat >/dev/null'],
                              env=env, stdin=subprocess.PIPE)
    newcomer = None
    try:
        newcomer = hold(env, tmp_path / 'new.json')
        assert line_with_timeout(newcomer).startswith('nebula lane lock held (slot 2')
        assert legacy.poll() is None
    finally:
        if newcomer is not None:
            stop(newcomer)
        legacy.stdin.close()
        legacy.wait(timeout=5)


def test_slot_two_receipt_keeps_its_own_handoff_state(tmp_path):
    env = fixture_env(tmp_path)
    receipt = tmp_path / 'slot2.json'
    owner = hold(env, receipt, '--slot', '2')
    state = Path(env['XDG_STATE_HOME']) / 'nebula-lane'
    try:
        assert line_with_timeout(owner).startswith('nebula lane lock held (slot 2')
        assert invoke(env, 'begin-handoff', '--receipt', str(receipt)).returncode == 0
        assert (state / 'slot-2/handoff.json').exists() and not (state / 'handoff.json').exists()
        assert invoke(env, 'complete-handoff', '--receipt', str(receipt)).returncode == 0
        assert not (state / 'slot-2/handoff.json').exists()
        assert invoke(env, 'release', '--receipt', str(receipt)).returncode == 0
        owner.communicate(timeout=10)
    finally:
        stop(owner)


def test_slot_two_browser_uses_its_own_port_and_window_title(tmp_path):
    env = setup_fake_systemd(tmp_path)
    fake = tmp_path / 'bin/systemd-run'
    text = fake.read_text()
    needle = "int(os.environ['FIXTURE_PORT'])"
    assert text.count(needle) == 1
    # Bind the port the browser was told to use, so a wrong slot port never verifies.
    fake.write_text(text.replace(needle, "int(next(a.split('=')[1] for a in json.loads(open(sys.argv[1]).read()) "
                                         "if a.startswith('--remote-debugging-port=')))")
                    .replace('listener = "import socket,os,time;', 'listener = "import json,socket,os,sys,time;')
                    .replace('[sys.executable, \'-c\', listener]',
                             '[sys.executable, \'-c\', listener, str(root / (unit + \'.args\'))]'))
    receipt = tmp_path / 'slot2.json'
    owner = hold(env, receipt, '--slot', '2')
    try:
        assert line_with_timeout(owner).startswith('nebula lane lock held (slot 2')
        started = invoke(env, 'browser-start', '--receipt', str(receipt))
        assert started.returncode == 0, started.stderr
        args = json.loads(next((tmp_path / 'units').glob('*.args')).read_text())
        assert f"--remote-debugging-port={int(env['FIXTURE_PORT']) + 1}" in args
        assert '--window-name=Nebula lane 2' in args
        assert invoke(env, 'browser-stop', '--receipt', str(receipt)).returncode == 0
    finally:
        stop(owner)
