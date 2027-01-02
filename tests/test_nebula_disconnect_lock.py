"""Offline process-level tests; the SSH boundary is a local pipe transport."""
import os
from pathlib import Path
import select
import shutil
import socket
import signal
import subprocess
import sys
import time


# Hang guard only: holders start several interpreters, slowly on a loaded host.
READY_TIMEOUT = 30
ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / "skills/nebula-browser-lane/scripts/hold_lane.py"


def fixture_env(tmp_path):
    checkout = tmp_path / "checkout"
    (checkout / "scripts").mkdir(parents=True)
    (checkout / "skills/nebula-browser-lane/scripts").mkdir(parents=True)
    (checkout / ".venv/bin").mkdir(parents=True)
    for name in ("bbh", "bbh.py", "memory_limit.py"):
        shutil.copy2(ROOT / "scripts" / name, checkout / "scripts" / name)
    shutil.copy2(HELPER, checkout / "skills/nebula-browser-lane/scripts/hold_lane.py")
    (checkout / ".venv/bin/python").symlink_to(sys.executable)
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    # No system PATH fallback: a broken/missing fake ssh must never invoke a
    # host SSH binary. Link only the utilities the offline fixture needs.
    (bindir / 'python3').symlink_to(sys.executable)
    for command in ('flock', 'sh', 'cat', 'sleep', 'true', 'touch'):
        executable = shutil.which(command)
        assert executable is not None
        (bindir / command).symlink_to(executable)
    ssh = bindir / "ssh"
    ssh.write_text('''#!/usr/bin/env python3
import os, selectors, subprocess, sys
command = sys.argv[-1].replace('/tmp/nebula-lane.lock', os.environ['FIXTURE_LOCK'])
command = command.replace('PORT = 9333', 'PORT = ' + os.environ['FIXTURE_PORT'])
remote = subprocess.Popen(['/bin/sh', '-c', command], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
sel = selectors.DefaultSelector()
sel.register(sys.stdin.buffer, selectors.EVENT_READ, 'input')
sel.register(remote.stdout, selectors.EVENT_READ, 'output')
while sel.get_map():
    for key, _ in sel.select():
        data = os.read(key.fileobj.fileno(), 4096)
        if not data:
            sel.unregister(key.fileobj)
            if key.data == 'input':
                remote.stdin.close()
            else:
                # EOF can precede poll() observing exit; waiting avoids leaving
                # the selector stuck forever on the still-open SSH stdin.
                sys.exit(remote.wait())
            continue
        if key.data == 'input':
            os.write(remote.stdin.fileno(), data)
        else:
            os.write(1, data)
    if remote.poll() is not None:
        break
sys.exit(remote.wait())
''')
    ssh.chmod(0o755)
    env = {"PATH": str(bindir), "HOME": str(tmp_path),
           "XDG_STATE_HOME": str(tmp_path / "state"),
           "XDG_CONFIG_HOME": str(tmp_path / "config"),
           "XDG_DATA_HOME": str(tmp_path / "data"),
           "XDG_CACHE_HOME": str(tmp_path / "cache"),
           "TMPDIR": str(tmp_path), "FIXTURE_LOCK": str(tmp_path / "lock"),
           "FIXTURE_PORT": str(free_slot_ports())}
    return env


def free_slot_ports():
    """A port whose successor is free too, standing in for 9333 and 9334: a real lane may use those here."""
    while True:
        with socket.socket() as first, socket.socket() as second:
            first.bind(('127.0.0.1', 0))
            port = first.getsockname()[1]
            try:
                second.bind(('127.0.0.1', port + 1))
            except (OSError, OverflowError):
                continue
            return port


def start(env):
    assert HELPER.is_file(), "SSH-disconnect-safe lane holder is not implemented"
    launcher = Path(env["HOME"]) / "checkout/scripts/bbh"
    # Pinned to the original lane: these tests check one slot's exclusion.
    return subprocess.Popen([sys.executable, str(launcher),
                             "skills/nebula-browser-lane/scripts/hold_lane.py", "--slot", "1"], env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, start_new_session=True)


def line_with_timeout(process):
    assert select.select([process.stdout], [], [], READY_TIMEOUT)[0], "holder did not report readiness"
    return process.stdout.readline()


def available(env):
    return subprocess.run(["flock", "-n", env["FIXTURE_LOCK"], "true"],
                          env=env, check=False).returncode == 0


def wait_until(predicate):
    deadline = time.monotonic() + READY_TIMEOUT
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    assert predicate(), "timed out waiting for fixture state"


def stop(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=5)


def test_ssh_disconnect_releases_lock_while_caller_stays_alive(tmp_path):
    env = fixture_env(tmp_path)
    holder = start(env)
    try:
        ready = line_with_timeout(holder)
        assert ready.startswith("nebula lane lock held"), ready
        ssh_pid = int(ready.split("ssh pid ")[1].split(")")[0])
        assert not available(env)
        os.kill(ssh_pid, signal.SIGKILL)
        holder.wait(timeout=5)
        wait_until(lambda: available(env))
        assert holder.returncode != 0
        assert "carry on from your usual machine" in holder.stderr.read()
    finally:
        stop(holder)


def test_unreachable_nebula_sends_the_agent_home(tmp_path):
    env = fixture_env(tmp_path)
    (tmp_path / "bin/ssh").write_text(
        "#!/bin/sh\necho 'ssh: connect to host nebula port 22: Connection timed out' >&2\nexit 255\n")
    holder = start(env)
    try:
        stdout, stderr = holder.communicate(timeout=READY_TIMEOUT)
        assert holder.returncode != 0 and not stdout
        assert "SSH failed before readiness (exit 255)" in stderr
        assert "carry on from your usual machine" in stderr
    finally:
        stop(holder)


def test_conflict_does_not_disturb_existing_owner(tmp_path):
    env = fixture_env(tmp_path)
    owner = start(env)
    contender = None
    try:
        assert line_with_timeout(owner).startswith("nebula lane lock held")
        contender = start(env)
        stdout, stderr = contender.communicate(timeout=5)
        assert contender.returncode != 0
        assert not stdout
        assert "nebula lane locked; defer" in stderr
        assert "usual machine" not in stderr  # a busy slot is not an offline Nebula
        assert owner.poll() is None
        assert not available(env)
    finally:
        if contender is not None:
            stop(contender)
        stop(owner)


def test_legacy_flock_holder_blocks_new_holder(tmp_path):
    env = fixture_env(tmp_path)
    legacy = subprocess.Popen(["flock", "-n", env["FIXTURE_LOCK"], "sh", "-c",
                               "printf 'ready\\n'; exec sleep infinity"],
                              stdout=subprocess.PIPE,
                              text=True, env=env, start_new_session=True)
    contender = None
    try:
        assert line_with_timeout(legacy) == "ready\n"
        contender = start(env)
        stdout, stderr = contender.communicate(timeout=5)
        assert contender.returncode != 0 and not stdout
        assert "nebula lane locked; defer" in stderr
        assert legacy.poll() is None and not available(env)
    finally:
        if contender is not None:
            stop(contender)
        stop(legacy)


def test_new_holder_blocks_legacy_flock_holder(tmp_path):
    env = fixture_env(tmp_path)
    owner = start(env)
    try:
        assert line_with_timeout(owner).startswith("nebula lane lock held")
        legacy = subprocess.run(["flock", "-n", env["FIXTURE_LOCK"], "true"], env=env)
        assert legacy.returncode != 0
        assert owner.poll() is None and not available(env)
    finally:
        stop(owner)


def test_occupied_forward_port_reports_ambiguous_failure(tmp_path):
    env = fixture_env(tmp_path)
    ssh = tmp_path / "bin/ssh"
    ssh.write_text('''#!/usr/bin/env python3
import os, socket, sys
# The fixture redirects the requested forward to an isolated occupied port.
forward = sys.argv[sys.argv.index('-L') + 1]
if forward != '9333:127.0.0.1:9333':
    print('unexpected forward: ' + forward, file=sys.stderr)
    sys.exit(98)
s = socket.socket()
try:
    s.bind(('127.0.0.1', int(os.environ['FIXTURE_PORT'])))
except OSError as exc:
    print('local forwarding bind failed: ' + str(exc), file=sys.stderr)
    sys.exit(255)
sys.exit(99)
''')
    with socket.socket() as occupied:
        occupied.bind(('127.0.0.1', 0))
        occupied.listen()
        env['FIXTURE_PORT'] = str(occupied.getsockname()[1])
        holder = start(env)
        try:
            stdout, stderr = holder.communicate(timeout=5)
            assert holder.returncode != 0 and not stdout
            assert 'forward' in stderr.lower() and 'port' in stderr.lower()
            assert 'locked' not in stderr.lower()
            assert not Path(env['FIXTURE_LOCK']).exists()
        finally:
            stop(holder)


def test_closed_ssh_stdout_before_readiness_does_not_hang(tmp_path):
    env = fixture_env(tmp_path)
    ssh = tmp_path / "bin/ssh"
    ssh.write_text("#!/bin/sh\necho $$ > \"$HOME/ssh-pid\"\nexec 1>&-\nexec sleep 60\n")
    holder = start(env)
    try:
        try:
            result = holder.wait(timeout=3)
        except subprocess.TimeoutExpired:
            raise AssertionError("holder hung after SSH closed readiness output") from None
        assert result != 0
        ssh_pid = int((tmp_path / "ssh-pid").read_text())
        try:
            os.kill(ssh_pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("holder left its failed SSH child alive")
    finally:
        stop(holder)


def test_terminated_helper_does_not_leave_pipe_holder(tmp_path):
    env = fixture_env(tmp_path)
    holder = start(env)
    try:
        ready = line_with_timeout(holder)
        assert ready.startswith("nebula lane lock held"), ready
        holder.kill()
        holder.wait(timeout=5)
        wait_until(lambda: available(env))
    finally:
        stop(holder)


def test_stopping_helper_reaps_its_ssh_and_releases_lock(tmp_path):
    env = fixture_env(tmp_path)
    holder = start(env)
    try:
        ready = line_with_timeout(holder)
        assert ready.startswith("nebula lane lock held"), ready
        ssh_pid = int(ready.split("ssh pid ")[1].split(")")[0])
        holder.terminate()
        assert holder.wait(timeout=5) == 0
        wait_until(lambda: available(env))
        try:
            os.kill(ssh_pid, 0)
        except ProcessLookupError:
            pass
        else:
            raise AssertionError("helper left its SSH child alive")
    finally:
        stop(holder)
