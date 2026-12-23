"""Offline historical positional-order repair and fail-closed apply tests."""
import json
import sqlite3
import sys
import threading
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).resolve().parents[1] / 'skills' / 'chromium-test' / 'scripts'
sys.path.insert(0, str(SCRIPTS))
import browser_manager_row_repair as repair


def fixture(tmp_path, count=5):
    state = tmp_path / 'browser_provisioner.sqlite'
    lease_path = tmp_path / 'browser_profile_leases.sqlite'
    with sqlite3.connect(state) as c:
        c.execute('CREATE TABLE browsers (lease_id TEXT PRIMARY KEY,browser_id TEXT UNIQUE NOT NULL,program TEXT NOT NULL,account TEXT NOT NULL,agent_id TEXT NOT NULL,run_id TEXT NOT NULL,purpose TEXT NOT NULL,unit TEXT NOT NULL,profile_dir TEXT NOT NULL,launch_file TEXT NOT NULL,state TEXT NOT NULL,tab_count INTEGER NOT NULL DEFAULT 0,last_activity REAL NOT NULL,created REAL NOT NULL,updated REAL NOT NULL,auth_domain TEXT NOT NULL DEFAULT "legacy-global")')
        c.execute('CREATE TABLE lifecycle (lease_id TEXT PRIMARY KEY, metadata TEXT NOT NULL)')
    with sqlite3.connect(lease_path) as c:
        c.execute('CREATE TABLE browser_profile_leases (lease_id TEXT PRIMARY KEY,program TEXT,account_alias TEXT,auth_domain TEXT,owner_agent_id TEXT,owner_run_id TEXT,purpose TEXT,profile_dir TEXT,status TEXT,service_unit TEXT)')
    manager_conn = sqlite3.connect(state)
    lease_conn = sqlite3.connect(lease_path)
    for n in range(count):
        bid, lid = f'bid-{n}', f'lid-{n}'
        program = 'neon' if n != 4 else 'other'
        account = 'blue' if n < 3 or n == 4 else 'green'
        profile = tmp_path / ('profile-' + bid)
        profile.mkdir()
        launch = tmp_path / (bid + '.launch.json')
        launch.write_text(json.dumps({'instance_id': bid, 'profile_dir': str(profile), 'agent_id': 'agent',
                                      'run_id': 'run', 'program': program, 'task': 'purpose',
                                      'account_label': account, 'cdp_url': 'http://127.0.0.1:55555'}))
        manager_conn.execute('INSERT INTO browsers VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',
                             (lid, bid, program, account, 'domain', 'agent', 'run', 'purpose',
                              'browser-' + bid, str(profile), str(launch), 'running', 0, 1., 1., 1.))
        lease_conn.execute('INSERT INTO browser_profile_leases VALUES (?,?,?,?,?,?,?,?,?,?)',
                           (lid, program, account, 'domain', 'agent', 'run', 'purpose', str(profile), 'released', 'browser-' + bid))
    manager_conn.commit(); manager_conn.close()
    lease_conn.commit(); lease_conn.close()
    backup = tmp_path / 'backup'
    backup.mkdir(mode=0o700)
    return state, backup


def quiet(row, receipt, lease, metadata, conn):
    repair.runtime_quiescent(row, receipt, lease, metadata, conn)


@pytest.fixture
def runtime(monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, 'run', lambda *a, **kw: subprocess.CompletedProcess(a, 0, 'ActiveState=inactive\nLoadState=not-found\nMainPID=0\nControlGroup=\n', ''))
    monkeypatch.setattr(repair, 'no_profile_process', lambda *a: None)
    import socket
    monkeypatch.setattr(socket, 'create_connection', lambda *a, **kw: (_ for _ in ()).throw(ConnectionRefusedError()))


def apply(state, backup, plan, **kw):
    return repair.run(state, 'neon', 'blue', apply=True, plan_hash=plan['plan_hash'],
                      confirmed=True, backup_dir=backup, **kw)


def test_exact_selector_and_partial_quarantine(tmp_path, runtime):
    state, backup = fixture(tmp_path)
    leases = tmp_path / 'browser_profile_leases.sqlite'
    with sqlite3.connect(leases) as c:
        c.execute("UPDATE browser_profile_leases SET status='active' WHERE lease_id='lid-1'")
        c.execute("UPDATE browser_profile_leases SET status='expired' WHERE lease_id='lid-2'")
    (tmp_path / 'bid-0.launch.json').unlink()  # no receipt; independent evidence
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 2 and plan['blocked_count'] == 1
    assert 'missing' in plan['evidence'].values()
    assert repair.run(state, 'neon', 'green')['candidate_count'] == 1
    assert repair.run(state, 'other', 'blue')['candidate_count'] == 1
    result = apply(state, backup, plan)
    assert result['applied_count'] == 2 and result['blocked_count'] == 1
    with sqlite3.connect(state) as c:
        assert c.execute("SELECT count(*) FROM browsers WHERE program='neon' AND account='blue' AND state='stopped'").fetchone()[0] == 2
        assert c.execute("SELECT count(*) FROM browsers WHERE tab_count='running'").fetchone()[0] == 3
    assert len(list(backup.iterdir())) == 2
    for p, a in [('blue', 'blue'), ('neon', 'green'), ('other', 'blue')]:
        with pytest.raises(repair.Refused, match='plan-changed'):
            repair.run(state, p, a, apply=True, plan_hash=plan['plan_hash'], confirmed=True, backup_dir=backup)
    with pytest.raises(repair.Refused, match='plan-changed'):
        apply(state, backup, plan)


def test_excluded_row_change_invalidates_full_cohort_plan(tmp_path, runtime):
    state, backup = fixture(tmp_path)
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET status='active' WHERE lease_id='lid-1'")
    plan = repair.run(state, 'neon', 'blue', probe=repair.runtime_quiescent)
    assert plan['candidate_count'] == 2 and plan['blocked_count'] == 1
    assert plan['observed_count'] == 3
    with sqlite3.connect(state) as c:
        c.execute("UPDATE browsers SET created=created+1 WHERE lease_id='lid-1'")
    refreshed = repair.run(state, 'neon', 'blue', probe=repair.runtime_quiescent)
    assert refreshed['candidate_count'] == plan['candidate_count']
    assert refreshed['blocked'] == plan['blocked']
    assert refreshed['plan_hash'] != plan['plan_hash']
    with pytest.raises(repair.Refused, match='plan-changed'):
        apply(state, backup, plan)
    with sqlite3.connect(state) as c:
        assert c.execute("SELECT count(*) FROM browsers WHERE state='stopped'").fetchone()[0] == 0


def test_blocker_reason_change_invalidates_full_cohort_plan(tmp_path, runtime):
    state, backup = fixture(tmp_path)
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET status='active' WHERE lease_id='lid-1'")
    plan = repair.run(state, 'neon', 'blue', probe=repair.runtime_quiescent)
    (tmp_path / 'profile-bid-1' / 'SingletonLock').touch()
    # The active lease still blocks before the lock probe; change to another
    # terminal-but-blocked reason while the other candidates remain the same.
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET status='released' WHERE lease_id='lid-1'")
    refreshed = repair.run(state, 'neon', 'blue', probe=repair.runtime_quiescent)
    assert refreshed['candidate_count'] == plan['candidate_count']
    assert refreshed['observed_count'] == plan['observed_count']
    assert refreshed['blocked'] != plan['blocked']
    assert refreshed['plan_hash'] != plan['plan_hash']
    with pytest.raises(repair.Refused, match='plan-changed'):
        apply(state, backup, plan)


def test_sparse_receipt_conflict_and_owner_ambiguity(tmp_path, runtime, monkeypatch):
    state, backup = fixture(tmp_path)
    receipt = tmp_path / 'bid-0.launch.json'
    receipt.write_text(json.dumps({'agent_id': 'other'}))
    sparse = tmp_path / 'bid-1.launch.json'
    sparse.write_text(json.dumps({'program': 'neon'}))
    (tmp_path / 'bid-2.launch.json').unlink()
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 2 and list(plan['blocked'].values()) == ['receipt-conflict']
    assert list(plan['evidence'].values()) == ['sparse', 'missing']
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET status='active' WHERE lease_id='lid-1'")
    with pytest.raises(repair.Refused, match='plan-changed'):
        apply(state, backup, plan)
    assert repair.run(state, 'neon', 'blue')['candidate_count'] == 1


def test_runtime_rejects_process_lock_and_unknown_cdp(tmp_path, runtime, monkeypatch):
    state, backup = fixture(tmp_path)
    plan = repair.run(state, 'neon', 'blue')
    monkeypatch.setattr(repair, 'no_profile_process', lambda *a: (_ for _ in ()).throw(repair.Refused('profile-process-present')))
    with pytest.raises(repair.Refused, match='plan-changed'):
        apply(state, backup, plan)
    monkeypatch.setattr(repair, 'no_profile_process', lambda *a: None)
    (tmp_path / 'profile-bid-0' / 'SingletonLock').touch()
    with pytest.raises(repair.Refused, match='plan-changed'):
        apply(state, backup, plan)
    (tmp_path / 'profile-bid-0' / 'SingletonLock').unlink()
    import socket
    monkeypatch.setattr(socket, 'create_connection', lambda *a, **kw: (_ for _ in ()).throw(TimeoutError()))
    with pytest.raises(repair.Refused, match='plan-changed'):
        apply(state, backup, plan)


def test_second_snapshot_failure_cleanup_and_retry(tmp_path, runtime, monkeypatch):
    state, backup = fixture(tmp_path, 1)
    plan = repair.run(state, 'neon', 'blue')
    original = repair.snapshot
    calls = []
    def fail_second(source, destination):
        calls.append(destination)
        if len(calls) == 2:
            raise OSError('injected second snapshot failure')
        return original(source, destination)
    monkeypatch.setattr(repair, 'snapshot', fail_second)
    with pytest.raises(OSError, match='second snapshot'):
        apply(state, backup, plan)
    assert not list(backup.iterdir())
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite', timeout=0.2) as c:
        c.execute("UPDATE browser_profile_leases SET status='released' WHERE lease_id='lid-0'")
    monkeypatch.setattr(repair, 'snapshot', original)
    assert apply(state, backup, plan)['applied_count'] == 1


def test_rollback_retry_and_row_race(tmp_path, runtime):
    state, backup = fixture(tmp_path, 2)
    plan = repair.run(state, 'neon', 'blue')
    def fault(conn, raw):
        if raw['lease_id'] == 'lid-1':
            raise RuntimeError('injected')
    with pytest.raises(RuntimeError, match='injected'):
        apply(state, backup, plan, before_update=fault)
    with sqlite3.connect(state) as c:
        assert c.execute("SELECT count(*) FROM browsers WHERE tab_count='running'").fetchone()[0] == 2
    assert apply(state, backup, plan)['applied_count'] == 2


def test_process_scan_detects_exact_profile(tmp_path):
    import subprocess
    profile = str(tmp_path / 'profile')
    proc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)',
                             '--user-data-dir=' + profile])
    try:
        with pytest.raises(repair.Refused, match='profile-process-present'):
            repair.no_profile_process(profile, {})
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def test_other_profile_owner_quarantined(tmp_path):
    state, _ = fixture(tmp_path, 1)
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute('INSERT INTO browser_profile_leases VALUES (?,?,?,?,?,?,?,?,?,?)',
                  ('other-lease', 'neon', 'blue', 'domain', 'other', 'other', 'other',
                   str(tmp_path / 'profile-bid-0'), 'active', 'other-unit'))
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 0
    assert list(plan['blocked'].values()) == ['profile-other-owner']


def test_active_unit_blocks(tmp_path, monkeypatch):
    state, _ = fixture(tmp_path, 1)
    import subprocess
    monkeypatch.setattr(subprocess, 'run', lambda *a, **kw: subprocess.CompletedProcess(a, 0, 'active\n', ''))
    with repair.open_db(state) as c:
        c.execute('ATTACH DATABASE ? AS lease', (str(tmp_path / 'browser_profile_leases.sqlite'),))
        candidates, blocked, evidence = repair.inspect(c, 'neon', 'blue', probe=repair.runtime_quiescent)
    assert not candidates and list(blocked.values()) == ['unit-active-or-unknown']

def test_shared_profile_expired_history_does_not_hide_released_candidate(tmp_path, runtime):
    state, backup = fixture(tmp_path, 3)
    leases = tmp_path / 'browser_profile_leases.sqlite'
    with sqlite3.connect(state) as c, sqlite3.connect(leases) as l:
        profile = str(tmp_path / 'profile-bid-0')
        c.execute("UPDATE browsers SET launch_file=? WHERE lease_id='lid-1'", (profile,))
        c.execute("UPDATE browsers SET launch_file=? WHERE lease_id='lid-2'", (profile,))
        l.execute("UPDATE browser_profile_leases SET profile_dir=?, status='expired', purpose='different' WHERE lease_id='lid-1'", (profile,))
        l.execute("UPDATE browser_profile_leases SET profile_dir=?, status='active' WHERE lease_id='lid-2'", (profile,))
    (tmp_path / 'bid-1.launch.json').unlink()
    (tmp_path / 'bid-2.launch.json').unlink()
    # Active owner is untouched; expired row is separately quarantined for identity mismatch.
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 0
    assert sorted(plan['blocked'].values()) == ['lease-conflict', 'lease-not-terminal', 'profile-other-owner']
    with sqlite3.connect(leases) as l, sqlite3.connect(state) as c:
        l.execute("UPDATE browser_profile_leases SET profile_dir=? WHERE lease_id='lid-2'", (str(tmp_path / 'profile-bid-2'),))
        c.execute("UPDATE browsers SET launch_file=? WHERE lease_id='lid-2'", (str(tmp_path / 'profile-bid-2'),))
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 1
    assert sorted(plan['blocked'].values()) == ['lease-conflict', 'lease-not-terminal']
    assert apply(state, backup, plan)['applied_count'] == 1

def test_released_null_service_unit_requires_manager_and_receipt_identity(tmp_path, runtime):
    state, backup = fixture(tmp_path, 2)
    leases = tmp_path / 'browser_profile_leases.sqlite'
    with sqlite3.connect(leases) as c:
        c.execute('UPDATE browser_profile_leases SET service_unit=NULL')
    receipt = tmp_path / 'bid-1.launch.json'
    data = json.loads(receipt.read_text())
    data['unit'] = 'browser-wrong'
    receipt.write_text(json.dumps(data))
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 1
    assert list(plan['blocked'].values()) == ['receipt-conflict']
    assert apply(state, backup, plan)['applied_count'] == 1

def test_backup_pair_excludes_concurrent_canonical_writer(tmp_path, runtime, monkeypatch):
    state, backup = fixture(tmp_path, 1)
    plan = repair.run(state, 'neon', 'blue')
    original = repair.snapshot
    attempted = threading.Event()
    completed = threading.Event()
    writer = []
    def between(source, destination):
        original(source, destination)
        if source == state:
            def write():
                attempted.set()
                try:
                    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite', timeout=0.2) as c:
                        c.execute("UPDATE browser_profile_leases SET purpose='raced' WHERE lease_id='lid-0'")
                    writer.append('committed')
                except sqlite3.OperationalError:
                    writer.append('locked')
                completed.set()
            thread = threading.Thread(target=write)
            thread.start()
            assert attempted.wait(2) and completed.wait(2)
            thread.join()
    monkeypatch.setattr(repair, 'snapshot', between)
    assert apply(state, backup, plan)['applied_count'] == 1
    assert writer == ['locked']
    with sqlite3.connect(backup.joinpath(next(p.name for p in backup.iterdir() if p.name.endswith('.lease.sqlite')))) as c:
        assert c.execute("SELECT purpose FROM browser_profile_leases WHERE lease_id='lid-0'").fetchone()[0] == 'purpose'

def test_nonnull_canonical_unit_mismatch_quarantined(tmp_path):
    state, _ = fixture(tmp_path, 1)
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET service_unit='browser-wrong' WHERE lease_id='lid-0'")
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 0
    assert list(plan['blocked'].values()) == ['lease-conflict']

def test_expired_shared_profile_is_candidate_but_not_competing_owner(tmp_path):
    state, _ = fixture(tmp_path, 2)
    profile = str(tmp_path / 'profile-bid-0')
    with sqlite3.connect(state) as c:
        c.execute("UPDATE browsers SET launch_file=? WHERE lease_id='lid-1'", (profile,))
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET profile_dir=?, status='expired' WHERE lease_id='lid-1'", (profile,))
    (tmp_path / 'bid-1.launch.json').unlink()
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 2
    assert not plan['blocked']

def test_idle_stopped_is_normalized_only_after_terminal_proof(tmp_path, runtime):
    state, backup = fixture(tmp_path, 1)
    with sqlite3.connect(state) as c:
        c.execute("UPDATE browsers SET state='idle-stopped' WHERE lease_id='lid-0'")
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET status='expired' WHERE lease_id='lid-0'")
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 0 and list(plan['blocked'].values()) == ['unknown-malformed-row']
    # The legacy idle state has ordinary, non-shifted columns.
    with sqlite3.connect(state) as c:
        c.execute('UPDATE browsers SET auth_domain=?,agent_id=?,run_id=?,purpose=?,unit=?,profile_dir=?,launch_file=?,state=?,tab_count=?,last_activity=?,created=?,updated=? WHERE lease_id=?',
                  ('domain','agent','run','purpose','browser-bid-0',str(tmp_path/'profile-bid-0'),str(tmp_path/'bid-0.launch.json'),'idle-stopped',0,1.,1.,1.,'lid-0'))
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 1 and not plan['blocked']
    assert apply(state, backup, plan)['applied_count'] == 1
    with sqlite3.connect(state) as c:
        assert c.execute("SELECT state,profile_dir FROM browsers WHERE lease_id='lid-0'").fetchone() == ('stopped',str(tmp_path/'profile-bid-0'))

def test_expired_row_with_active_unit_refuses_apply(tmp_path, monkeypatch):
    state, backup = fixture(tmp_path, 1)
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET status='expired' WHERE lease_id='lid-0'")
    plan = repair.run(state, 'neon', 'blue')
    import subprocess
    monkeypatch.setattr(subprocess, 'run', lambda *a, **kw: subprocess.CompletedProcess(a, 0, 'active\n', ''))
    with pytest.raises(repair.Refused, match='plan-changed'):
        apply(state, backup, plan)

def test_active_physical_alias_owner_quarantines_candidate(tmp_path):
    state, _ = fixture(tmp_path, 1)
    alias = tmp_path / 'other-program-alias'
    alias.symlink_to(tmp_path / 'profile-bid-0', target_is_directory=True)
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute('INSERT INTO browser_profile_leases VALUES (?,?,?,?,?,?,?,?,?,?)',
                  ('other', 'other-program', 'blue', 'domain', 'agent', 'run', 'purpose', str(alias), 'active', 'browser-other'))
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 0 and list(plan['blocked'].values()) == ['profile-other-owner']

def test_expired_live_profile_process_via_alias_blocks(tmp_path):
    import subprocess
    profile = tmp_path / 'profile'
    profile.mkdir()
    alias = tmp_path / 'alias'
    alias.symlink_to(profile, target_is_directory=True)
    proc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)', '--user-data-dir=' + str(alias)])
    try:
        with pytest.raises(repair.Refused, match='profile-process-present'):
            repair.no_profile_process(str(profile), {})
    finally:
        proc.terminate()
        proc.wait(timeout=5)

def test_shifted_idle_stopped_projection_is_reconstructed_then_normalized(tmp_path, runtime):
    state, backup = fixture(tmp_path, 1)
    # The displaced original state lands in tab_count in the old layout.
    with sqlite3.connect(state) as c:
        c.execute("UPDATE browsers SET tab_count='idle-stopped' WHERE lease_id='lid-0'")
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 1
    assert apply(state, backup, plan)['applied_count'] == 1
    with sqlite3.connect(state) as c:
        row = c.execute("SELECT profile_dir,state,tab_count FROM browsers WHERE lease_id='lid-0'").fetchone()
        assert row == (str(tmp_path / 'profile-bid-0'), 'stopped', 0)

def test_legacy_null_domain_idle_row_requires_matching_identity(tmp_path, runtime):
    state, backup = fixture(tmp_path, 1)
    with sqlite3.connect(state) as c:
        c.execute("UPDATE browsers SET auth_domain='legacy-global',state='idle-stopped' WHERE lease_id='lid-0'")
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET auth_domain=NULL,status='expired' WHERE lease_id='lid-0'")
    assert repair.run(state, 'neon', 'blue')['candidate_count'] == 0
    # Rebuild the ordinary non-shifted legacy row with a canonical null domain.
    with sqlite3.connect(state) as c:
        c.execute('UPDATE browsers SET agent_id=?,run_id=?,purpose=?,unit=?,profile_dir=?,launch_file=?,state=?,tab_count=?,last_activity=?,created=?,updated=? WHERE lease_id=?',
                  ('agent','run','purpose','browser-bid-0',str(tmp_path/'profile-bid-0'),str(tmp_path/'bid-0.launch.json'),'idle-stopped',0,1.,1.,1.,'lid-0'))
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 1 and not plan['blocked']
    assert apply(state, backup, plan)['applied_count'] == 1

def test_incomplete_systemd_show_is_unknown(tmp_path, runtime, monkeypatch):
    state, backup = fixture(tmp_path, 1)
    plan = repair.run(state, 'neon', 'blue')
    import subprocess
    monkeypatch.setattr(subprocess, 'run', lambda *a, **kw: subprocess.CompletedProcess(a, 0, 'ActiveState=inactive\nLoadState=not-found\n', ''))
    with pytest.raises(repair.Refused, match='plan-changed'):
        apply(state, backup, plan)

def test_legacy_null_domain_active_unknown_profile_quarantines_idle_row(tmp_path):
    state, _ = fixture(tmp_path, 1)
    with sqlite3.connect(state) as c:
        c.execute('UPDATE browsers SET auth_domain=?,agent_id=?,run_id=?,purpose=?,unit=?,profile_dir=?,launch_file=?,state=?,tab_count=?,last_activity=?,created=?,updated=? WHERE lease_id=?',
                  ('legacy-global','agent','run','purpose','browser-bid-0',str(tmp_path/'profile-bid-0'),str(tmp_path/'bid-0.launch.json'),'idle-stopped',0,1.,1.,1.,'lid-0'))
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute("UPDATE browser_profile_leases SET auth_domain=NULL WHERE lease_id='lid-0'")
        c.execute('INSERT INTO browser_profile_leases VALUES (?,?,?,?,?,?,?,?,?,?)',
                  ('unobserved', 'neon', 'blue', None, 'peer', 'run', 'purpose',
                   str(tmp_path / 'missing-alias'), 'active', 'browser-unobserved'))
    plan = repair.run(state, 'neon', 'blue')
    assert plan['candidate_count'] == 0
    assert list(plan['blocked'].values()) == ['profile-other-owner']


def dead_row(tmp_path, *, state='running', lease='released', expires_at=1., updated=1., receipt=None):
    """One ordinary (not shifted) row whose browser never got as far as `stopped`."""
    db, backup = fixture(tmp_path, 1)
    profile, launch = tmp_path / 'profile-bid-0', tmp_path / 'bid-0.launch.json'
    with sqlite3.connect(db) as c:
        c.execute('UPDATE browsers SET auth_domain=?,agent_id=?,run_id=?,purpose=?,unit=?,profile_dir=?,launch_file=?,'
                  'state=?,tab_count=0,last_activity=1,created=1,updated=? WHERE lease_id=?',
                  ('domain', 'agent', 'run', 'purpose', 'browser-bid-0', str(profile), str(launch), state, updated, 'lid-0'))
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        c.execute('ALTER TABLE browser_profile_leases ADD COLUMN expires_at REAL')
        c.execute('UPDATE browser_profile_leases SET status=?,expires_at=?', (lease, expires_at))
    launch.write_text('' if receipt is None else json.dumps(receipt))
    return db, backup, profile


def other_boot(pid=4242):
    import socket
    return {'pid': pid, 'start': '1', 'boot': 'an-earlier-boot', 'node': socket.gethostname()}


@pytest.mark.parametrize('row', [
    dict(receipt={'pid': 4242, 'process_identity': other_boot()}),       # identity from another boot
    dict(receipt={'pid': 4242}, lease='active'),                         # never registered; lease ran out
    dict(state='starting'),                                              # launcher died, receipt is empty
])
def test_row_of_a_proven_dead_browser_becomes_stopped(tmp_path, runtime, row):
    state, backup, profile = dead_row(tmp_path, **row)
    if row.get('receipt'):
        import socket
        (profile / 'SingletonLock').symlink_to(f'{socket.gethostname()}-4242')
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        lease = c.execute('SELECT * FROM browser_profile_leases').fetchall()
    with sqlite3.connect(state) as c:
        before = c.execute('SELECT * FROM browsers').fetchone()
    plan = repair.run(state, 'neon', 'blue', probe=repair.runtime_quiescent)
    assert (plan['candidate_count'], plan['blocked']) == (1, {})
    assert list(plan['evidence'].values()) == [row.get('state', 'running')]
    assert apply(state, backup, plan)['applied_count'] == 1
    with sqlite3.connect(state) as c:
        after = c.execute('SELECT * FROM browsers').fetchone()
    assert [new for old, new in zip(before, after) if old != new] == ['stopped']
    with sqlite3.connect(tmp_path / 'browser_profile_leases.sqlite') as c:
        assert c.execute('SELECT * FROM browser_profile_leases').fetchall() == lease


def test_row_without_proof_of_death_is_left_alone(tmp_path, runtime):
    import os, socket, time
    from browser_lifecycle import process_identity
    alive = {'pid': os.getpid(), 'process_identity': process_identity(os.getpid())}
    now = time.time()
    lock = f'{socket.gethostname()}-4242'
    cases = [
        (dict(lease='active', expires_at=now + 600, receipt={'process_identity': other_boot()}), None, 'lease-not-terminal'),
        (dict(receipt=alive), None, 'browser-death-unproven'),
        (dict(updated=now, receipt={'pid': 4242}), None, 'browser-death-unproven'),   # same boot, no identity
        (dict(updated=now, state='starting'), None, 'browser-death-unproven'),
        (dict(receipt={'process_identity': {**other_boot(), 'node': 'another-node'}}), None, 'browser-death-unproven'),
        (dict(receipt={'pid': 7, 'process_identity': other_boot(7)}), lock, 'profile-lock-present'),
        (dict(receipt={'pid': 4242, 'process_identity': other_boot()}), 'another-node-4242', 'profile-lock-present'),
    ]
    for n, (row, link, reason) in enumerate(cases):
        root = tmp_path / str(n)
        root.mkdir()
        state, backup, profile = dead_row(root, **row)
        if link:
            (profile / 'SingletonLock').symlink_to(link)
        plan = repair.run(state, 'neon', 'blue', probe=repair.runtime_quiescent)
        assert (plan['candidate_count'], list(plan['blocked'].values())) == (0, [reason]), (n, row)
        with pytest.raises(repair.Refused, match='plan-changed'):
            apply(state, backup, plan)
        with sqlite3.connect(state) as c:
            assert c.execute('SELECT state FROM browsers').fetchone()[0] == row.get('state', 'running')


@pytest.mark.parametrize('holder,blocked', [
    ('alive', None), ('dead', 'cdp-active-or-unknown'), ('other-port', 'cdp-active-or-unknown'),
    ('same-profile', 'cdp-active-or-unknown'), ('nobody', 'cdp-active-or-unknown')])
def test_open_port_blocks_unless_a_live_browser_is_recorded_on_it(tmp_path, runtime, monkeypatch, holder, blocked):
    """CDP ports are handed out again, so a dead browser's port is often another one's by now."""
    import os, socket
    from browser_lifecycle import process_identity
    url = 'http://127.0.0.1:9223/secret'
    state, _, profile = dead_row(tmp_path, receipt={'pid': 4242, 'process_identity': other_boot(), 'cdp_url': url})
    monkeypatch.setattr(socket, 'create_connection', lambda *a, **kw: socket.socket())
    if holder != 'nobody':
        launch = tmp_path / 'live.launch.json'
        launch.write_text(json.dumps({
            'process_identity': other_boot() if holder == 'dead' else process_identity(os.getpid()),
            'cdp_url': 'http://127.0.0.1:' + ('9224' if holder == 'other-port' else '9223') + '/own'}))
        with sqlite3.connect(state) as c:
            c.execute("INSERT INTO browsers SELECT 'live','live','other','other',agent_id,run_id,purpose,'browser-live',"
                      "?,?,'running',0,1,1,1,auth_domain FROM browsers",
                      (str(profile if holder == 'same-profile' else tmp_path / 'live-profile'), str(launch)))
    plan = repair.run(state, 'neon', 'blue', probe=repair.runtime_quiescent)
    assert list(plan['blocked'].values()) == ([blocked] if blocked else [])
    assert plan['candidate_count'] == (0 if blocked else 1)


def test_reused_pid_of_a_dead_browser_does_not_block(tmp_path, monkeypatch):
    import subprocess
    monkeypatch.setattr(subprocess, 'run', lambda *a, **kw: subprocess.CompletedProcess(
        a, 0, 'ActiveState=inactive\nLoadState=not-found\nMainPID=0\nControlGroup=\n', ''))
    import os
    bystander = os.getppid()
    state, _, profile = dead_row(tmp_path, receipt={'pid': bystander, 'process_identity': other_boot(bystander)})
    assert repair.run(state, 'neon', 'blue', probe=repair.runtime_quiescent)['candidate_count'] == 1
    proc = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)', '--user-data-dir=' + str(profile)])
    try:
        plan = repair.run(state, 'neon', 'blue', probe=repair.runtime_quiescent)
        assert list(plan['blocked'].values()) == ['profile-process-present']
    finally:
        proc.terminate()
        proc.wait(timeout=5)
