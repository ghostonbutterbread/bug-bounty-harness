#!/usr/bin/env python3
"""Hold the Nebula lock/tunnel with an explicitly renewed lease."""
import argparse
import fcntl
import json
import math
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import signal
import socket
import subprocess
import sys
import time
from urllib.parse import urlsplit


# Shown wherever a dropped lane first surfaces; SKILL.md has the full rule.
OFFLINE_HINT = ('if Nebula is offline (`ssh -o BatchMode=yes -o ConnectTimeout=5 nebula true` fails twice), '
                'carry on from your usual machine')


class Stopped(Exception):
    pass


def stop_signal(_signum, _frame):
    raise Stopped()


# Two independent slots. Slot 1 is the original lane (same lock, port and state
# directory as before), so holders started by older code stay mutually exclusive
# with it. Each slot holds one agent or one team; a team never takes a second.
SLOTS = (1, 2)


def state_dir(slot=1):
    root = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local/state')
    directory = root / 'nebula-lane'
    if slot != 1:
        directory = directory / f'slot-{slot}'
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    return directory


def slot_port(slot):
    """Remote CDP port of a slot; the SSH forward binds the same local port."""
    return 9332 + slot


def slot_lock(slot):
    return '/tmp/nebula-lane.lock' if slot == 1 else f'/tmp/nebula-lane.lock.{slot}'


def receipt_slot(receipt):
    """Slot a receipt belongs to; receipts from before slots are slot 1."""
    slot = receipt.get('slot', 1)
    if slot not in SLOTS:
        raise ValueError('invalid lease receipt slot')
    return slot


def lock_state(directory):
    fd = os.open(directory / 'coordination.lock', os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(fd)
        raise
    return fd


def lock_operation(directory):
    fd = os.open(directory / 'operation.lock', os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        os.close(fd)
        raise
    return fd


def sync_dir(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as out:
        json.dump(data, out)
        out.flush()
        os.fsync(out.fileno())
    sync_dir(path.parent)


def read_receipt(path):
    with open(path, encoding='utf-8') as src:
        data = json.load(src)
    if not isinstance(data, dict) or not isinstance(data.get('generation'), str) or not isinstance(data.get('socket'), str):
        raise ValueError('invalid lease receipt')
    return data


def read_line(conn):
    """One line from a socket. Not makefile(): creating its reader discards a
    stop signal that arrives just then, and the caller waits as if none came."""
    data = b''
    while b'\n' not in data and len(data) < 4096:
        chunk = conn.recv(4096)
        if not chunk:
            break
        data += chunk
    return data.partition(b'\n')[0]


def control(action, receipt_path, directory):
    receipt = read_receipt(receipt_path)
    sent = False
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            # The holder syncs to disk before some answers, so leave it time on a busy host.
            client.settimeout(10)
            client.connect('\0' + receipt['socket'])
            sent = True
            client.sendall((json.dumps({'generation': receipt['generation'], 'action': action}) + '\n').encode())
            response = json.loads(read_line(client))
        print(response['message'], file=sys.stdout if response['ok'] else sys.stderr)
        return 0 if response['ok'] else 1
    except (OSError, ValueError, KeyError):
        # A durable reservation survives the supervisor. Only explicit completion
        # by the receipt owner may clear it, under the same coordination lock.
        if action == 'complete-handoff':
            try:
                fd = lock_state(directory)
            except BlockingIOError:
                print('lane owner state is ambiguous; defer', file=sys.stderr)
                return 1
            try:
                marker = directory / 'handoff.json'
                try:
                    reservation = read_receipt(marker)
                except (OSError, ValueError, json.JSONDecodeError):
                    print('no matching recoverable handoff; re-acquire after reconciliation', file=sys.stderr)
                    return 1
                if reservation != receipt:
                    print('handoff generation mismatch; defer', file=sys.stderr)
                    return 1
                marker.unlink()
                sync_dir(directory)
                print('handoff completed after holder loss; re-acquire before lane work')
                return 0
            finally:
                os.close(fd)
        if sent:
            print('the lane holder gave no answer; outcome unknown; pause lane work and renew '
                  'before continuing or re-acquiring', file=sys.stderr)
            return 1
        print(f'lease unavailable or expired; stop lane work and re-acquire; {OFFLINE_HINT}', file=sys.stderr)
        return 1


# Exits 74 only when something listens on the slot's CDP port. SO_REUSEADDR
# ignores connections that a stopped browser left in TIME_WAIT.
PORT_BUSY = 74
REMOTE_PORT_CHECK = r'''
import errno, socket, sys
PORT = 9333
probe = socket.socket()
probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    probe.bind(('127.0.0.1', PORT + int(sys.argv[1]) - 1))
except OSError as exc:
    sys.exit(74 if exc.errno == errno.EADDRINUSE else 0)
'''


REMOTE_BROWSER = r'''
import errno, fcntl, os, socket, subprocess, sys, time
from pathlib import Path

PORT = 9333
args = sys.argv[1:]
slot = int(args.pop(0)) if len(args) == 4 else 1
action, browser_id, operation_id = args
PORT += slot - 1
unit = 'nebula-lane-' + browser_id + '.service'
runtime = '/run/user/' + str(os.getuid())
env = dict(os.environ, DISPLAY=':0', XDG_RUNTIME_DIR=runtime,
           DBUS_SESSION_BUS_ADDRESS='unix:path=' + runtime + '/bus')

def systemctl(*args):
    return subprocess.run(['systemctl', '--user', *args], env=env,
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

def property_value(name):
    result = systemctl('show', unit, '--property=' + name, '--value')
    if result.returncode:
        raise RuntimeError('cannot inspect exact user unit: ' + result.stderr.strip())
    return result.stdout.strip()

def active():
    return property_value('ActiveState')

# The generation lock orders every start against every stop, including delayed
# SSH continuations. Never remove these locks or tombstones while a command can
# arrive. A stopped browser ID cannot be restarted; acquire a fresh receipt.
lanes = Path.home() / 'AI' / 'nebula-lane'
locks = lanes / 'browser-generations'
locks.mkdir(mode=0o700, parents=True, exist_ok=True)
for parent in (locks.parent, locks.parent.parent, Path.home()):
    directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
generation_lock = open(locks / (browser_id + '.lock'), 'a')
fcntl.flock(generation_lock, fcntl.LOCK_EX)
tombstone = locks / (browser_id + '.stopped')
if action == 'start' and tombstone.exists():
    raise RuntimeError('browser generation stopped; acquire a new lease')

if action == 'stop':
    # Fence a start even when no systemd unit has yet been created.
    with open(tombstone, 'a') as fence:
        fence.flush()
        os.fsync(fence.fileno())
    directory_fd = os.open(locks, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory_fd)
    finally:
        os.close(directory_fd)
    # A delayed duplicate must never stop a browser after a retry has succeeded.
    # Keep the per-operation completion receipt permanently, under the lane tree.
    operations = Path.home() / 'AI' / 'nebula-lane' / 'stop-operations'
    operations.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Persist any newly created lane directories before acknowledging a stop.
    for parent in (operations.parent, operations.parent.parent, Path.home()):
        directory_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    with open(operations / (operation_id + '.lock'), 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        done = operations / (operation_id + '.done')
        if not done.exists():
            load = property_value('LoadState')
            if load != 'not-found':
                if load != 'loaded':
                    raise RuntimeError('cannot verify exact unit load state: ' + load)
                result = systemctl('stop', unit)
                if result.returncode:
                    # A transient unit can disappear between inspection and stop.
                    if property_value('LoadState') != 'not-found':
                        raise RuntimeError('cannot stop exact user unit: ' + result.stderr.strip())
                else:
                    state = active()
                    if state not in ('inactive', 'failed'):
                        raise RuntimeError('unit still not inactive: ' + state)
            with open(done, 'x') as receipt:
                receipt.write(browser_id + '\n')
                receipt.flush()
                os.fsync(receipt.fileno())
        # A prior attempt may have died after creating the receipt but before
        # syncing it. Re-sync on every successful reply, including duplicates.
        with open(done, 'rb') as receipt:
            os.fsync(receipt.fileno())
        directory_fd = os.open(operations, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    print('exact browser unit stopped; profile retained')
    sys.exit(0)

with socket.socket() as probe:
    probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        probe.bind(('127.0.0.1', PORT))
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE:
            print('remote CDP port busy; stale cleanup or owner reconciliation required', file=sys.stderr)
            sys.exit(73)  # Confirmed before starting a browser; no uncertain start.
        raise RuntimeError('remote CDP bind check failed: ' + str(exc)) from exc
profile = Path.home() / 'AI' / 'nebula-lane' / 'runs' / browser_id / 'chrome-profile'
profile.mkdir(parents=True, exist_ok=True)
command = ['systemd-run', '--user', '--unit=' + unit,
           '--setenv=DISPLAY=:0', '--setenv=XDG_RUNTIME_DIR=' + runtime,
           '--setenv=DBUS_SESSION_BUS_ADDRESS=unix:path=' + runtime + '/bus',
           '--', '/usr/bin/google-chrome-stable', '--user-data-dir=' + str(profile),
           '--remote-debugging-address=127.0.0.1', '--remote-debugging-port=' + str(PORT),
           '--remote-allow-origins=*', '--no-first-run', '--no-default-browser-check',
           '--window-name=Nebula lane ' + str(slot), '--start-maximized', 'about:blank']
result = subprocess.run(command, env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
if result.returncode:
    raise RuntimeError('browser unit start failed; exact cleanup may be required: ' + result.stderr.strip())
for _ in range(50):
    if active() == 'active':
        with socket.socket() as probe:
            probe.settimeout(0.2)
            if probe.connect_ex(('127.0.0.1', PORT)) == 0:
                print('browser unit active and CDP available; profile retained at ' + str(profile))
                sys.exit(0)
    time.sleep(0.1)
raise RuntimeError('browser startup not verified; exact browser-stop cleanup required')
'''


def running_marker(directory, receipt):
    """Present from a verified browser start until its verified stop."""
    return directory / f"browser-running-{receipt['browser_id']}.json"


def browser_unstopped(directory, receipt):
    """Whether this receipt's browser runs, or may run after an unknown start."""
    if running_marker(directory, receipt).exists():
        return True
    try:
        return json.loads((directory / 'browser-start.json').read_text()) == receipt
    except (OSError, ValueError):
        return False


def receipt_browser_id(receipt):
    browser_id = receipt.get('browser_id')
    if not isinstance(browser_id, str) or not re.fullmatch(r'[0-9a-f]{32}', browser_id):
        raise ValueError('receipt lacks valid browser_id; legacy browser requires owner reconciliation')
    return browser_id


# Edge clearance belongs to the IP and browser that earned it; carried to
# another machine it only gets that browser blocked.
CLEARANCE_COOKIES = ('cf_clearance', '__cf_bm', 'aws-waf-token', 'datadome', '_abck', 'bm_sz', 'ak_bmsc', '_px')


def login_copy(directory, receipt):
    """Private copy of this browser's login, for carrying on elsewhere if Nebula drops."""
    return directory / f'login-{receipt_browser_id(receipt)}.json'


def attach(cdp_url):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'chromium-test/scripts'))
    from browser_provisioner import attach as attach_browser
    return attach_browser(cdp_url)


def read_login(context):
    """Cookies plus the page storage of every site open in a tab."""
    # storage_state() covers only sites loaded since we attached, and the lane's
    # tabs were open before that. Load each site's address in a spare tab that
    # answers every request itself, so the site is neither reloaded nor contacted.
    urls = [urlsplit(frame.url) for page in context.pages for frame in page.frames]
    tab = context.new_page()
    try:
        tab.route('**/*', lambda route: route.fulfill(content_type='text/html', body='<html></html>'))
        for site in sorted({f'{url.scheme}://{url.netloc}/' for url in urls if url.scheme in ('http', 'https')}):
            tab.goto(site)
        return context.storage_state(indexed_db=True)
    finally:
        tab.close()


def login_size(state):
    return f"{len(state['cookies'])} cookies, page storage for {len(state['origins'])} sites"


def save_login(receipt_path, directory):
    receipt = read_receipt(receipt_path)
    path = login_copy(directory, receipt)
    # Renewing proves this lease still owns the port, so the copy can never be
    # the login of whoever holds the slot next.
    if control('renew', receipt_path, directory):
        return 1
    try:
        with attach(receipt['cdp_url']) as browser:
            state = read_login(browser.contexts[0])
    except Stopped:
        raise
    except Exception as exc:  # the browser library's own errors; their text can quote page data
        kept = 'the earlier copy is kept' if path.exists() else 'there is no earlier copy'
        print(f'login not saved ({type(exc).__name__} while reading the Nebula browser); {kept}', file=sys.stderr)
        return 1
    state['cookies'] = [c for c in state['cookies'] if not c['name'].startswith(CLEARANCE_COOKIES)]
    if not state['cookies'] and not state['origins']:
        print('login not saved: this browser has no cookies or page storage; sign in first', file=sys.stderr)
        return 1
    fresh = path.with_suffix('.tmp')
    fresh.unlink(missing_ok=True)
    write_private(fresh, state)
    os.replace(fresh, path)
    sync_dir(directory)
    print(f'login saved ({login_size(state)})')
    return 0


def load_login(receipt_path, directory):
    """Put the saved login into the home browser; its `control-url` output is on stdin."""
    path = login_copy(directory, read_receipt(receipt_path))
    try:
        cdp_url = json.loads(sys.stdin.read())['cdp_url']
    except (ValueError, KeyError, TypeError):
        print("login not loaded: pipe in the home browser's `control-url` output, with status ok", file=sys.stderr)
        return 1
    try:
        state = json.loads(path.read_text())
    except FileNotFoundError:
        print('no login was saved for this lease; sign in at home', file=sys.stderr)
        return 1
    try:
        with attach(cdp_url) as browser:
            context = browser.contexts[0]
            # Loading replaces everything the browser holds.
            if context.cookies():
                print('login not loaded: this browser already has cookies, and loading would wipe them; '
                      'use a fresh chromium-test browser', file=sys.stderr)
                return 1
            context.set_storage_state(state)
    except Stopped:
        raise
    except Exception as exc:
        print(f'login not loaded ({type(exc).__name__}); retry in a fresh chromium-test browser, '
              'or sign in at home', file=sys.stderr)
        return 1
    print(f'login loaded ({login_size(state)}); open the app and check which account is signed in '
          'before doing anything else')
    return 0


def browser(action, receipt_path, directory):
    receipt = read_receipt(receipt_path)
    browser_id = receipt_browser_id(receipt)
    try:
        operation_gate = lock_operation(directory)
    except BlockingIOError:
        print('browser operation busy; wait and retry', file=sys.stderr)
        return 1
    marker = directory / 'browser-stop.json'
    start_marker = directory / 'browser-start.json'
    try:
        if (directory / 'handoff.json').exists():
            print('human handoff reserved; complete it before browser operations', file=sys.stderr)
            return 1
        if start_marker.exists():
            try:
                pending_start = json.loads(start_marker.read_text())
                if pending_start != receipt:
                    raise ValueError('different receipt')
            except (OSError, ValueError, TypeError):
                print('browser start outcome unknown; original receipt and owner reconciliation required', file=sys.stderr)
                return 1
            if action != 'browser-stop':
                print('browser start outcome unknown; retry exact-receipt browser-stop first', file=sys.stderr)
                return 1
        operation_id = '-'
        new_marker = False
        if marker.exists():
            try:
                pending = json.loads(marker.read_text())
                operation_id = pending['operation_id']
                if pending['receipt'] != receipt or not re.fullmatch(r'[0-9a-f]{32}', operation_id):
                    raise ValueError('different receipt')
            except (OSError, ValueError, KeyError, TypeError):
                print('browser stop outcome unknown; original receipt and owner reconciliation required', file=sys.stderr)
                return 1
            if action != 'browser-stop':
                print('browser stop outcome unknown; retry exact-receipt browser-stop first', file=sys.stderr)
                return 1
        elif action == 'browser-stop':
            operation_id = secrets.token_hex(16)
            write_private(marker, {'receipt': receipt, 'operation_id': operation_id})
            new_marker = True
        if action == 'browser-start':
            if control('renew', receipt_path, directory):
                return 1
            write_private(start_marker, receipt)
        remote = shlex.join(['python3', '-c', REMOTE_BROWSER, str(receipt_slot(receipt)),
                             'start' if action == 'browser-start' else 'stop', browser_id, operation_id])
        try:
            ssh = subprocess.Popen(['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5',
                                    'nebula', remote])
        except OSError:
            # No SSH process was created. A pre-existing uncertain operation,
            # however, still needs its original retry and must remain reserved.
            if new_marker:
                marker.unlink()
                sync_dir(directory)
            if action == 'browser-start':
                start_marker.unlink()
                sync_dir(directory)
            raise
        try:
            try:
                code = ssh.wait(timeout=15)
            except subprocess.TimeoutExpired:
                print('browser SSH timed out; outcome unknown; exact browser-stop cleanup required', file=sys.stderr)
                return 1
        finally:
            if ssh.poll() is None:
                ssh.terminate()
                try:
                    ssh.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    ssh.kill()
                    ssh.wait()
        if action == 'browser-start' and code == 73:
            # Remote command positively reported a busy port before starting a
            # browser. This is not an ambiguous lost-reply outcome.
            start_marker.unlink()
            sync_dir(directory)
            return 1
        if code:
            print('browser operation failed; outcome unknown; reconcile exact cleanup', file=sys.stderr)
            return 1
        if action == 'browser-stop':
            running_marker(directory, receipt).unlink(missing_ok=True)
            login_copy(directory, receipt).unlink(missing_ok=True)
            if start_marker.exists():
                start_marker.unlink()
                sync_dir(directory)
            marker.unlink()
            sync_dir(directory)
        else:
            if not running_marker(directory, receipt).exists():
                write_private(running_marker(directory, receipt), receipt)
            if control('renew', receipt_path, directory):
                print('lease lost during browser start; do not attach; exact browser-stop cleanup required', file=sys.stderr)
                return 1
            start_marker.unlink()
            sync_dir(directory)
        return 0
    finally:
        os.close(operation_gate)


def serve(child, listener, receipt, directory, timeout):
    deadline = time.monotonic() + timeout
    handoff = False
    marker = directory / 'handoff.json'
    with selectors.DefaultSelector() as selector:
        selector.register(listener, selectors.EVENT_READ, 'control')
        selector.register(child.stdout, selectors.EVENT_READ, 'ssh')
        while True:
            remaining = None if handoff else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                print('nebula lane lease expired; stop lane work and re-acquire', file=sys.stderr)
                return 0
            for key, _ in selector.select(remaining):
                if key.data == 'ssh':
                    data = os.read(child.stdout.fileno(), 4096)
                    if not data:
                        print(f'nebula lane SSH ended; stop lane work and re-acquire; {OFFLINE_HINT}', file=sys.stderr)
                        return 1
                    continue
                conn, _ = listener.accept()
                with conn:
                    conn.settimeout(0.25)
                    try:
                        request = json.loads(read_line(conn))
                        now = time.monotonic()
                        if not handoff and now >= deadline:
                            ok, message = False, 'lease expired; re-acquire'
                        elif request.get('generation') != receipt['generation']:
                            ok, message = False, 'stale generation; re-acquire'
                        elif request.get('action') == 'renew' and not handoff:
                            deadline = now + timeout
                            ok, message = True, 'lease renewed'
                        elif request.get('action') == 'begin-handoff' and not handoff:
                            try:
                                op_gate = lock_operation(directory)
                            except BlockingIOError:
                                ok, message = False, 'browser operation busy; retry handoff after cleanup'
                            else:
                                try:
                                    if any((directory / name).exists() for name in ('browser-start.json', 'browser-stop.json')):
                                        ok, message = False, 'browser operation outcome unknown; retry exact-receipt browser-stop before handoff'
                                    else:
                                        write_private(marker, receipt)
                                        handoff = True
                                        ok, message = True, 'handoff reserved; ask the human now'
                                finally:
                                    os.close(op_gate)
                        elif request.get('action') == 'complete-handoff' and handoff:
                            marker.unlink()
                            sync_dir(directory)
                            handoff = False
                            deadline = time.monotonic() + timeout
                            ok, message = True, 'handoff completed; lease renewed'
                        elif request.get('action') == 'release' and not handoff and browser_unstopped(directory, receipt):
                            ok, message = False, 'browser still running; run browser-stop with this receipt, then release'
                        elif request.get('action') == 'release' and not handoff:
                            conn.sendall(b'{"ok":true,"message":"lease released"}\n')
                            return 0
                        else:
                            ok, message = False, 'operation unavailable in current state; complete handoff or re-acquire'
                        conn.sendall((json.dumps({'ok': ok, 'message': message}) + '\n').encode())
                    except (OSError, ValueError, AttributeError):
                        # A disconnected client must not terminate the holder.
                        continue


def hold(slot, args):
    """Acquire one slot and serve its lease. Returns (exit code, served)."""
    child = None
    listener = None
    gate = None
    operation_gate = None
    directory = state_dir(slot)
    port = slot_port(slot)
    try:
        try:
            gate = lock_state(directory)
        except BlockingIOError:
            print('nebula lane locked; defer', file=sys.stderr)
            return 1, False
        try:
            operation_gate = lock_operation(directory)
        except BlockingIOError:
            print('browser operation busy; retry acquisition after cleanup', file=sys.stderr)
            return 1, False
        if any((directory / name).exists() for name in ('browser-start.json', 'browser-stop.json')):
            print('browser operation outcome unknown; retry exact-receipt browser-stop before acquisition', file=sys.stderr)
            return 1, False
        if (directory / 'handoff.json').exists():
            print('nebula lane has an unresolved human handoff; defer', file=sys.stderr)
            return 1, False
        receipt = {'generation': secrets.token_hex(32), 'socket': 'nebula-lane-' + secrets.token_hex(24),
                   'browser_id': secrets.token_hex(16), 'slot': slot,
                   'cdp_url': f'http://127.0.0.1:{port}'}
        receipt_path = args.receipt or directory / ('lease-' + secrets.token_hex(16) + '.json')
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        listener.bind('\0' + receipt['socket'])
        listener.listen(8)
        token = 'nebula-lane-ready-' + secrets.token_hex(16)
        inner = f"printf '%s\\n' {shlex.quote(token)}; exec cat >/dev/null"
        if not args.slot:
            # Choosing for the caller: a slot whose port an earlier browser still
            # holds cannot start one. A pinned slot is taken anyway, so its
            # owner can reconcile it.
            inner = f"python3 -c {shlex.quote(REMOTE_PORT_CHECK)} {slot}; [ $? -ne {PORT_BUSY} ] || exit {PORT_BUSY}; {inner}"
        remote = f'flock -n -E 73 {slot_lock(slot)} sh -c ' + shlex.quote(inner)
        command = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'ExitOnForwardFailure=yes',
                   '-o', 'ServerAliveInterval=30', '-o', 'ServerAliveCountMax=3',
                   '-L', f'{port}:127.0.0.1:{port}', 'nebula', remote]
        child = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert child.stdout is not None
        deadline = time.monotonic() + 15
        buffer = b''
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            while time.monotonic() < deadline:
                if not selector.select(deadline - time.monotonic()):
                    break
                data = os.read(child.stdout.fileno(), 4096)
                if not data:
                    try:
                        code = child.wait(timeout=0.5)
                    except subprocess.TimeoutExpired:
                        print('nebula lane SSH closed readiness output; defer', file=sys.stderr)
                        return 1, False
                    if code == 73:
                        print('nebula lane locked; defer', file=sys.stderr)
                    elif code == PORT_BUSY:
                        print(f'an earlier browser still uses remote CDP port {port}; its owner must run browser-stop '
                              'with the old receipt; defer', file=sys.stderr)
                    else:
                        print(f'nebula lane SSH failed before readiness (exit {code}); connection or local forwarding port {port} may have failed; defer; {OFFLINE_HINT}', file=sys.stderr)
                    return 1, False
                buffer += data
                if len(buffer) > 65536:
                    print('nebula lane unexpected SSH output; defer', file=sys.stderr)
                    return 1, False
                if token.encode() in buffer.splitlines():
                    write_private(receipt_path, receipt)
                    os.close(operation_gate)
                    operation_gate = None
                    print(f'nebula lane lock held (slot {slot}, cdp {receipt["cdp_url"]}, ssh pid {child.pid}); '
                          f'receipt {receipt_path}', flush=True)
                    return serve(child, listener, receipt, directory, args.timeout), True
        print(f'nebula lane readiness timed out; defer; {OFFLINE_HINT}', file=sys.stderr)
        return 1, False
    finally:
        if child is not None:
            if child.stdin is not None:
                child.stdin.close()
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
            if child.stdout is not None:
                child.stdout.close()
        if listener is not None:
            listener.close()
        if operation_gate is not None:
            os.close(operation_gate)
        if gate is not None:
            os.close(gate)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', nargs='?', choices=['hold', 'renew', 'begin-handoff', 'complete-handoff', 'release', 'browser-start', 'browser-stop', 'save-login', 'load-login'], default='hold')
    parser.add_argument('--receipt', type=Path, help='private run-specific receipt; required for control commands')
    parser.add_argument('--timeout', type=float, default=900, help='seconds since explicit renewal (default: 900)')
    parser.add_argument('--slot', type=int, choices=SLOTS,
                        help='hold only this slot (default: the first free of 1, 2); control commands follow the receipt')
    args = parser.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        parser.error('--timeout must be positive and finite')
    if args.action != 'hold' and args.receipt is None:
        parser.error('--receipt is required for control commands')
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, stop_signal)
    try:
        if args.action != 'hold':
            directory = state_dir(receipt_slot(read_receipt(args.receipt)))
            if args.action in ('browser-start', 'browser-stop'):
                return browser(args.action, args.receipt, directory)
            if args.action == 'save-login':
                return save_login(args.receipt, directory)
            if args.action == 'load-login':
                return load_login(args.receipt, directory)
            return control(args.action, args.receipt, directory)
        slots = [args.slot] if args.slot else list(SLOTS)
        for index, slot in enumerate(slots):
            code, served = hold(slot, args)
            if served or index == len(slots) - 1:
                return code
            print(f'nebula lane slot {slot} unavailable; trying slot {slots[index + 1]}', file=sys.stderr, flush=True)
        return 1
    except Stopped:
        if args.action == 'hold':
            return 0
        print('operation interrupted; outcome unknown; inspect state and reconcile before continuing', file=sys.stderr)
        return 1
    except (OSError, ValueError) as exc:
        print(f'nebula lane operation failed: {exc}; defer', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())