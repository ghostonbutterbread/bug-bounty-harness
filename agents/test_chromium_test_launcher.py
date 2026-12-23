from __future__ import annotations

import argparse
import builtins
import importlib.util
import json
import os
import re
import ssl
import subprocess
import sys
from pathlib import Path

import pytest


def load_launcher_module():
    root = Path(__file__).resolve().parents[1]
    launcher = root / "skills" / "chromium-test" / "scripts" / "chromium_test.py"
    spec = importlib.util.spec_from_file_location("chromium_test_launcher", launcher)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_finds_playwright_cache_through_real_lookup_when_playwright_is_unavailable(monkeypatch, tmp_path):
    module = load_launcher_module()
    executable = tmp_path / ".cache" / "ms-playwright" / "chromium-1223" / "chrome-linux64" / "chrome"
    executable.parent.mkdir(parents=True)
    executable.write_text("#!/bin/sh\n")
    executable.chmod(0o755)
    monkeypatch.setattr(module.Path, "home", lambda: tmp_path)
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    monkeypatch.setattr(module, "find_branded_chrome", lambda: None)

    original_import = builtins.__import__

    def deny_playwright_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "playwright" or name.startswith("playwright."):
            raise ImportError("playwright unavailable in the BBH runtime")
        return original_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", deny_playwright_import)

    assert module.find_chrome_binary() == str(executable)


def authorize_provisioner_child(monkeypatch, module) -> None:
    monkeypatch.setattr(module, "is_provisioner_service_child", lambda: True)
    # A provisioner child runs in its own user-manager unit, never ssh.service, so
    # the Hoster isolation check must not read the cgroup of the shell running pytest.
    monkeypatch.setattr(
        module,
        "current_cgroup_text",
        lambda: "0::/user.slice/user-1000.slice/user@1000.service/app.slice/browser-fixture.service\n",
    )


def test_manual_handoff_policy_requires_recorded_kasm_failure_and_trusted_ca():
    root = Path(__file__).resolve().parents[1]
    policy = (root / "skills" / "chromium-test" / "SKILL.md").read_text()
    normalized = " ".join(policy.split())

    assert "`--display-backend auto`" in policy
    assert "KasmVNC is unavailable or its required CDP readiness check fails" in normalized
    assert "`display_fallback`" in policy
    assert "`proxy_cert_mode: import`" in policy
    assert "`proxy_cert_status.status: trusted`" in policy
    assert "Ryushe explicitly approves that exception" not in policy


def test_chromium_skill_does_not_advertise_shared_profiles():
    root = Path(__file__).resolve().parents[1]
    policy = (root / "skills" / "chromium-test" / "SKILL.md").read_text()
    assert '$HARNESS_SHARED_BASE/<program>/ghost/chromium-test/profiles/<account>' not in policy
    assert '$HARNESS_SHARED_BASE/{program}/ghost/chromium-test/profiles/' not in policy
    assert "lease-recorded profile path" in policy


def test_chromium_skill_routes_network_mount_profiles_without_gpu_workaround(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[1]
    policy = (root / "skills" / "chromium-test" / "SKILL.md").read_text()
    normalized = " ".join(policy.split())
    assert "findmnt -T" in policy
    assert "CIFS/SMB" in policy
    assert "HARNESS_BOUNTY_ARTIFACT_ROOT" in policy
    assert "per-request" in normalized
    assert "Hoster" in policy
    assert "named persistent" in normalized
    assert "do not diagnose this as a GPU problem" in normalized

    preflight = re.search(
        r"### Profile filesystem preflight.*?```bash\n(.*?)\n```", policy, re.S
    )
    assert preflight is not None
    # Execute the documented shell, with only findmnt stubbed so the test is
    # independent of whether the CI node has a network mount.
    mockbin = tmp_path / "bin"
    mockbin.mkdir()
    fake_findmnt = mockbin / "findmnt"
    fake_findmnt.write_text(
        "#!/bin/sh\n"
        "case \"$2\" in\n"
        "  \"$MOCK_NETWORK_ROOT\"|\"$MOCK_NETWORK_ROOT\"/*) printf 'cifs\\n' ;;\n"
        "  \"$MOCK_UNKNOWN_ROOT\") printf 'mysteryfs\\n' ;;\n"
        "  \"$MOCK_FAILED_ROOT\") exit 1 ;;\n"
        "  *) printf 'ext4\\n' ;;\n"
        "esac\n"
    )
    fake_findmnt.chmod(0o755)
    network_root = tmp_path / "network"
    network_root.mkdir()
    unknown_root = tmp_path / "unknown"
    unknown_root.mkdir()
    failed_root = tmp_path / "failed-lookup"
    failed_root.mkdir()
    local_root = tmp_path / "local"
    local_root.mkdir()
    symlink_to_network = local_root / "profile-link"
    symlink_to_network.symlink_to(network_root, target_is_directory=True)
    dangling = local_root / "dangling"
    dangling.symlink_to(tmp_path / "absent", target_is_directory=True)
    monkeypatch.setenv("PATH", f"{mockbin}:{os.environ['PATH']}")
    monkeypatch.setenv("MOCK_NETWORK_ROOT", str(network_root))
    monkeypatch.setenv("MOCK_UNKNOWN_ROOT", str(unknown_root))
    monkeypatch.setenv("MOCK_FAILED_ROOT", str(failed_root))

    def check(profile_path, *, final=False):
        env = {**os.environ, "HARNESS_BOUNTY_ARTIFACT_ROOT": str(profile_path),
               "CHROMIUM_PROFILE_PROBE": str(profile_path)}
        if final:
            env["CHROMIUM_PROFILE_PROBE"] = str(profile_path)
            env["HARNESS_BOUNTY_ARTIFACT_ROOT"] = str(local_root)
        return subprocess.run(
            ["bash", "-e", "-c", preflight.group(1)],
            env=env, text=True, capture_output=True,
        )

    # New local root: nearest existing ancestor is a provisional PASS.
    local = check(local_root / "not-yet-created" / "browser-runtime")
    assert local.returncode == 0, local.stderr
    assert f"PASS: local profile filesystem (ext4) at {local_root}" in local.stdout
    # Final owner-record path: a CIFS mount or symlink to it must stop usage.
    for path in (network_root, network_root / "new-profile", symlink_to_network):
        failed = check(path, final=True)
        assert failed.returncode != 0, (path, failed.stdout, failed.stderr)
        assert "FAIL: profile filesystem cifs" in failed.stderr
        assert "PASS:" not in failed.stdout
    for path, reason in ((unknown_root, "mysteryfs"),
                         (failed_root, "cannot identify"),
                         (dangling, "unresolved profile symlink")):
        failed = check(path, final=True)
        assert failed.returncode != 0, (path, failed.stdout, failed.stderr)
        assert "FAIL:" in failed.stderr and reason in failed.stderr

    assert "require a PASS on that actual path" in normalized
    assert "nonzero exit" in normalized
    preflight_guidance = policy.split("### Profile filesystem preflight on the browser node", 1)[1].split("\n## ", 1)[0]
    assert "--url about:blank" in preflight_guidance
    assert "before navigating to any target URL" in " ".join(preflight_guidance.split())
    workflow = policy.split("## Workflow", 1)[1].split("\n## ", 1)[0]
    assert "--url about:blank" in workflow
    assert "post-creation filesystem check" in workflow


def test_chromium_skill_preflight_on_real_local_and_cifs_mounts(tmp_path):
    root = Path(__file__).resolve().parents[1]
    policy = (root / "skills" / "chromium-test" / "SKILL.md").read_text()
    preflight = re.search(
        r"### Profile filesystem preflight.*?```bash\n(.*?)\n```", policy, re.S
    )
    assert preflight is not None
    local_fs = subprocess.check_output(
        ["findmnt", "-T", str(tmp_path), "-o", "FSTYPE", "-n"], text=True
    ).strip()
    if local_fs not in {"ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "zfs"}:
        pytest.skip(f"local test path uses unverified filesystem {local_fs}")

    def run(path):
        return subprocess.run(
            ["bash", "-e", "-c", preflight.group(1)],
            env={**os.environ, "CHROMIUM_PROFILE_PROBE": str(path)},
            text=True, capture_output=True,
        )

    local = run(tmp_path)
    assert local.returncode == 0 and "PASS: local profile filesystem" in local.stdout
    mount = Path("/mnt/bounty")
    if mount.is_mount():
        mount_fs = subprocess.check_output(
            ["findmnt", "-T", str(mount), "-o", "FSTYPE", "-n"], text=True
        ).strip()
        if mount_fs in {"cifs", "smb3"}:
            network = run(mount)
            assert network.returncode != 0
            assert f"FAIL: profile filesystem {mount_fs}" in network.stderr


def test_anonymous_profile_skips_account_inventory_and_auth_seed_resolution():
    module = load_launcher_module()

    seed_path, resolution = module.resolve_auth_seed_file(
        argparse.Namespace(account="anon1", account_label=None)
    )

    assert seed_path is None
    assert resolution == {
        "status": "anonymous",
        "profile_kind": "anonymous",
        "selector": "anon1",
        "auth_session_mode": "hybrid",
    }


def test_build_command_includes_remote_allow_origins(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    args = argparse.Namespace(
        chrome_binary=None,
        proxy_server=None,
        remote_allow_origins="*",
        url="https://target.example/",
    )

    command = module.build_command(args, 9223, Path("/tmp/chromium-profile"))

    assert "--remote-debugging-address=127.0.0.1" in command
    assert "--remote-allow-origins=*" in command
    assert command[-1] == "https://target.example/"


def test_headed_default_exposes_webgl_flags_without_wrapper(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module, "detect_nvk_device", lambda: None)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    args = argparse.Namespace(chrome_binary=None, headless=False, no_proxy=True,
                              proxy_server=None, remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert all(flag in command for flag in (
        "--use-gl=angle", "--use-angle=gl", "--ignore-gpu-blocklist",
        "--enable-gpu-rasterization", "--enable-unsafe-swiftshader"))

def test_headed_default_selects_probed_nvk_without_wrapper(monkeypatch):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/chrome")
    monkeypatch.setattr(module, "detect_nvk_device", lambda: "10de:1b82")
    args = argparse.Namespace(chrome_binary=None, headless=False, no_proxy=True,
                              proxy_server=None, remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert command[0] == "/chrome"
    assert "--use-angle=vulkan" in command
    assert "--enable-features=Vulkan,DefaultANGLEVulkan,VulkanFromANGLE" in command
    assert "--use-angle=gl" not in command
    assert module.browser_graphics_env(args) == {"MESA_VK_DEVICE_SELECT": "10de:1b82"}

def test_nvk_probe_excludes_software_and_other_drivers(monkeypatch):
    module = load_launcher_module()
    class Result:
        returncode = 0
        stdout = ("GPU0:\n\tvendorID = 0x10005\n\tdeviceID = 0x0000\n"
                  "\tdeviceType = PHYSICAL_DEVICE_TYPE_CPU\n\tdriverName = llvmpipe\n"
                  "GPU1:\n\tvendorID = 0x10de\n\tdeviceID = 0x1b82\n"
                  "\tdeviceType = PHYSICAL_DEVICE_TYPE_DISCRETE_GPU\n\tdriverName = NVK\n")
    monkeypatch.setattr(module.shutil, "which", lambda binary: "/usr/bin/vulkaninfo")
    monkeypatch.setattr(module.subprocess, "run", lambda *a, **kw: Result())
    assert module.detect_nvk_device() == "10de:1b82"
    Result.stdout = Result.stdout.replace("driverName = NVK", "driverName = llvmpipe")
    assert module.detect_nvk_device() is None

def test_nvk_probe_timeout_falls_back_to_gl(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module.shutil, "which", lambda binary: "/usr/bin/vulkaninfo")
    def timeout(*_a, **_kw):
        raise module.subprocess.TimeoutExpired("vulkaninfo", 4)
    monkeypatch.setattr(module.subprocess, "run", timeout)
    assert module.detect_nvk_device() is None

def test_external_and_headless_modes_do_not_probe_nvk(monkeypatch):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/chrome")
    monkeypatch.setattr(module, "detect_nvk_device", lambda: (_ for _ in ()).throw(AssertionError("probe")))
    for headless, backend in ((True, "auto"), (False, "external")):
        args = argparse.Namespace(chrome_binary=None, headless=headless,
                                  graphics_backend=backend, no_proxy=True,
                                  proxy_server=None, remote_allow_origins="*", url=None)
        command = module.build_command(args, 9223, Path("/profile"))
        assert "--use-angle=vulkan" not in command
        assert module.browser_graphics_env(args) == {}


def test_headless_command_does_not_force_headed_gl_backend(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    args = argparse.Namespace(chrome_binary=None, headless=True, no_proxy=True,
                              proxy_server=None, remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert "--use-angle=gl" not in command


def test_explicit_binary_wrapper_overrides_ambient_gl_backend(monkeypatch):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: explicit or "/usr/bin/chromium")
    args = argparse.Namespace(chrome_binary="/custom/vulkan-wrapper", headless=False,
                              no_proxy=True, proxy_server=None, remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert command[0] == "/custom/vulkan-wrapper"
    assert "--use-angle=gl" not in command


def test_environment_selected_plain_chrome_still_gets_headed_gl_flags(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setenv("CHROMIUM_TEST_CHROME", "/usr/bin/chromium")
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    args = argparse.Namespace(chrome_binary=None, headless=False, no_proxy=True,
                              proxy_server=None, remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert "--use-angle=gl" in command


def test_environment_plain_shell_launcher_gets_headed_gl_flags(monkeypatch, tmp_path):
    module = load_launcher_module()
    script = tmp_path / "chrome-entry"
    script.write_text("#!/bin/sh\nexec /usr/bin/chromium \"$@\"\n")
    script.chmod(0o755)
    monkeypatch.setenv("CHROMIUM_TEST_CHROME", str(script))
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: str(script))
    args = argparse.Namespace(chrome_binary=None, headless=False, no_proxy=True,
                              proxy_server=None, remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert "--use-gl=angle" in command and "--use-angle=gl" in command


def test_extensionless_environment_script_preserves_vulkan_backend(monkeypatch, tmp_path):
    module = load_launcher_module()
    script = tmp_path / "chrome-vulkan"
    script.write_text("#!/bin/sh\nexec /usr/bin/chromium --use-angle=vulkan \"$@\"\n")
    script.chmod(0o755)
    monkeypatch.setenv("CHROMIUM_TEST_CHROME", str(script))
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: str(script))
    args = argparse.Namespace(chrome_binary=None, graphics_backend="external", headless=False,
                              no_proxy=True, proxy_server=None, remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert "--use-angle=gl" not in command


def test_explicit_external_graphics_backend_preserves_custom_executable(monkeypatch):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_CHROME", raising=False)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/custom/chrome-vulkan")
    args = argparse.Namespace(chrome_binary=None, graphics_backend="external", headless=False,
                              no_proxy=True, proxy_server=None, remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert "--use-angle=gl" not in command


def test_explicit_graphics_wrapper_keeps_its_backend(monkeypatch, tmp_path):
    module = load_launcher_module()
    script = tmp_path / "vulkan-wrapper"
    script.write_text("#!/bin/sh\nexec /usr/bin/chromium --use-angle=vulkan \"$@\"\n")
    script.chmod(0o755)
    monkeypatch.setenv("CHROMIUM_TEST_CHROME", str(script))
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: str(script))
    args = argparse.Namespace(chrome_binary=None, graphics_backend="external", headless=False,
                              no_proxy=True, proxy_server=None, remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert command[0] == str(script)
    assert "--use-angle=gl" not in command


def test_explicit_no_proxy_overrides_ambient_route(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setenv("CHROMIUM_TEST_PROXY_SERVER", "http://127.0.0.1:8080")
    args = argparse.Namespace(chrome_binary=None, no_proxy=True, proxy_server=None,
                              remote_allow_origins="*", url=None)
    command = module.build_command(args, 9223, Path("/profile"))
    assert "--no-proxy-server" in command
    assert not any(flag.startswith("--proxy-server=") for flag in command)


def load_mitm_profile_module():
    root = Path(__file__).resolve().parents[1] / "skills/chromium-test/scripts/mitm_chromium_profile.py"
    spec = importlib.util.spec_from_file_location("mitm_profile_cleanup", root)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def fake_nss_nickname(monkeypatch, module, certificates):
    """One nickname holding `certificates` (DER), with certutil -L/-D/-A semantics."""
    def run(args):
        if "-L" in args:
            if not certificates:
                return argparse.Namespace(returncode=255, stdout="", stderr="Could not find cert: mitmproxy")
            text = "".join(ssl.DER_cert_to_PEM_cert(der) for der in certificates) if "-a" in args else "mitmproxy"
            return argparse.Namespace(returncode=0, stdout=text, stderr="")
        if "-D" in args:
            certificates.pop()
        if "-A" in args:
            certificates.append(ssl.PEM_cert_to_DER_cert(Path(args[args.index("-i") + 1]).read_text()))
        return argparse.Namespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(module, "certutil_path", lambda: "/bin/certutil")
    monkeypatch.setattr(module, "has_nss_db", lambda _: True)
    monkeypatch.setattr(module, "run_certutil", run)


def test_matching_ca_removal_skips_replaced_nickname(monkeypatch, tmp_path):
    module = load_mitm_profile_module()
    ca = tmp_path / "ca.pem"
    ca.write_text(ssl.DER_cert_to_PEM_cert(b"task-a"))
    store = [b"task-b"]
    fake_nss_nickname(monkeypatch, module, store)
    module.remove_matching_ca(tmp_path, ca)
    assert store == [b"task-b"]
    store[:] = [b"task-a"]
    module.remove_matching_ca(tmp_path, ca)
    assert store == []


@pytest.mark.parametrize("order", [["task-a", "task-b"], ["task-b", "task-a"]])
def test_matching_ca_removal_handles_several_certs_under_one_nickname(monkeypatch, tmp_path, order):
    module = load_mitm_profile_module()
    ca = tmp_path / "ca.pem"
    ca.write_text(ssl.DER_cert_to_PEM_cert(b"task-a"))
    store = [name.encode() for name in order]
    fake_nss_nickname(monkeypatch, module, store)

    module.remove_matching_ca(tmp_path, ca)

    # Only this task's CA goes; the other task's trust stays under the nickname.
    assert store == [b"task-b"]


def test_matching_ca_removal_with_real_certutil_duplicate_nickname(tmp_path):
    import shutil as _shutil
    if not _shutil.which("certutil"):
        pytest.skip("certutil unavailable")
    pytest.importorskip("cryptography")
    import datetime
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    def ca_pem():
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "mitmproxy")])
        now = datetime.datetime.now(datetime.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=1))
                .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                .sign(key, hashes.SHA256()))
        return cert.public_bytes(serialization.Encoding.PEM).decode()

    module = load_mitm_profile_module()
    profile = tmp_path / "profile"
    mine, other = tmp_path / "mine.pem", tmp_path / "other.pem"
    mine.write_text(ca_pem())
    other.write_text(ca_pem())
    certutil = _shutil.which("certutil")
    module.ensure_nss_db(profile, certutil)
    module.import_certificate(profile, other, certutil, "mitmproxy")
    module.import_certificate(profile, mine, certutil, "mitmproxy")
    assert len(module.nickname_certificates(profile, certutil, "mitmproxy")) == 2

    module.remove_matching_ca(profile, mine)

    remaining = module.nickname_certificates(profile, certutil, "mitmproxy")
    assert remaining == [ssl.PEM_cert_to_DER_cert(other.read_text())]


def test_build_command_allows_custom_remote_allow_origins(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    args = argparse.Namespace(
        chrome_binary=None,
        proxy_server=None,
        remote_allow_origins="http://127.0.0.1:9223",
        url=None,
    )

    command = module.build_command(args, 9223, Path("/tmp/chromium-profile"))

    assert "--remote-allow-origins=http://127.0.0.1:9223" in command
    assert command[-1] == "about:blank"


def test_build_command_proxy_does_not_ignore_cert_by_default(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    args = argparse.Namespace(
        chrome_binary=None,
        proxy_server="http://127.0.0.1:8081",
        remote_allow_origins="*",
        url=None,
    )

    command = module.build_command(args, 9223, Path("/tmp/chromium-profile"))

    assert "--proxy-server=http://127.0.0.1:8081" in command
    assert "--ignore-certificate-errors" not in command


def test_build_command_allows_explicit_cert_ignore(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    args = argparse.Namespace(
        chrome_binary=None,
        proxy_server="http://127.0.0.1:8081",
        remote_allow_origins="*",
        url=None,
        ignore_certificate_errors=True,
    )

    command = module.build_command(args, 9223, Path("/tmp/chromium-profile"))

    assert "--ignore-certificate-errors" in command


def test_prepare_profile_ca_reports_missing_certutil(monkeypatch, tmp_path):
    module = load_launcher_module()
    monkeypatch.setitem(module.prepare_profile_ca.__globals__, "certutil_path", lambda: None)

    result = module.prepare_profile_ca(tmp_path, tmp_path / "mitmproxy-ca-cert.pem")

    assert result["status"] == "missing-certutil"


def test_auto_cert_mode_falls_back_to_explicit_ignore_when_import_unavailable(
    monkeypatch, tmp_path, capsys
):
    module = load_launcher_module()
    monkeypatch.setattr(module, "detect_nvk_device", lambda: None)
    authorize_provisioner_child(monkeypatch, module)
    launched = {}

    class FakeProcess:
        pid = 12345

    def fake_popen(command, **kwargs):
        launched["command"] = command
        launched["env"] = kwargs.get("env", {})
        return FakeProcess()

    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "prepare_profile_ca", lambda *args, **kwargs: {"status": "missing-certutil"})
    monkeypatch.setattr(module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "smoke",
            "--profile-dir",
            str(tmp_path / "profile"),
            "--proxy-server",
            "http://127.0.0.1:8081",
            "--proxy-cert-mode",
            "auto",
            "--display-backend",
            "default",
            "--json",
        ],
    )

    assert module.main() == 0

    result = json.loads(capsys.readouterr().out)
    assert result["proxy_cert_status"]["status"] == "missing-certutil"
    assert "--ignore-certificate-errors" in launched["command"]


def test_import_mode_rejects_browser_launch_without_a_proxy_listener(monkeypatch, tmp_path):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_PROXY_SERVER", raising=False)
    monkeypatch.delenv("CHROMIUM_TEST_PROXY_CERT_MODE", raising=False)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "current_runtime", lambda: "unrouted")
    monkeypatch.setattr(module, "load_runtime_route", lambda _runtime: {})
    monkeypatch.setattr(
        sys,
        "argv",
        ["chromium_test.py", "demo", "smoke", "--dry-run", "--json"],
    )

    try:
        module.main()
    except SystemExit as exc:
        assert "requires a task MITM proxy listener" in str(exc)
    else:
        raise AssertionError("Expected import mode to reject a browser launch without a proxy")


def test_real_launch_requires_provisioner_ownership(monkeypatch, capsys):
    module = load_launcher_module()
    popen_called = False
    monkeypatch.delenv("BROWSER_PROVISIONER_LAUNCH", raising=False)

    def fake_popen(*_args, **_kwargs):
        nonlocal popen_called
        popen_called = True
        raise AssertionError("direct launch must fail before Chromium starts")

    monkeypatch.setattr(module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(sys, "argv", ["chromium_test.py", "demo", "smoke", "--json"])

    try:
        module.main()
    except SystemExit as exc:
        assert "browser_provisioner.py" in str(exc)
    else:
        raise AssertionError("Expected direct browser launch to be rejected")
    assert popen_called is False


def test_unlisted_agent_cannot_forge_provisioner_service_environment(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setenv("BROWSER_PROVISIONER_UNIT", "browser-11111111-1111-1111-1111-111111111111.service")
    monkeypatch.setattr(module, "current_cgroup_text", lambda: "0::/user.slice/user-1000.slice/user@1000.service/app.slice/other.service\n")

    try:
        module.assert_browser_launch_authorization(argparse.Namespace(dry_run=False))
    except SystemExit as exc:
        assert "browser_provisioner.py" in str(exc)
    else:
        raise AssertionError("Expected forged provisioner service environment to be rejected")


def test_dry_run_remains_available_without_a_provisioner(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(
        sys,
        "argv",
        ["chromium_test.py", "demo", "smoke", "--dry-run", "--json"],
    )

    assert module.main() == 0
    assert json.loads(capsys.readouterr().out)["dry_run"] is True


def test_launcher_defaults_to_required_proxy_ca_import(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    monkeypatch.delenv("CHROMIUM_TEST_PROXY_CERT_MODE", raising=False)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "current_runtime", lambda: "ghostonbread")
    monkeypatch.setattr(
        sys,
        "argv",
        ["chromium_test.py", "demo", "smoke", "--dry-run", "--json"],
    )

    assert module.main() == 0

    result = json.loads(capsys.readouterr().out)
    assert result["proxy_cert_mode"] == "import"


def test_import_cert_mode_fails_closed_when_import_unavailable(monkeypatch, tmp_path):
    module = load_launcher_module()
    authorize_provisioner_child(monkeypatch, module)
    popen_called = False

    def fake_popen(*_args, **_kwargs):
        nonlocal popen_called
        popen_called = True
        raise AssertionError("Chromium should not launch when required CA import fails")

    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "prepare_profile_ca", lambda *args, **kwargs: {"status": "missing-certutil"})
    monkeypatch.setattr(module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "smoke",
            "--profile-dir",
            str(tmp_path / "profile"),
            "--proxy-server",
            "http://127.0.0.1:8081",
            "--proxy-cert-mode",
            "import",
        ],
    )

    try:
        module.main()
    except SystemExit as exc:
        assert "Could not import proxy CA" in str(exc)
    else:
        raise AssertionError("Expected SystemExit when required CA import fails")
    assert popen_called is False


def test_ephemeral_profile_dry_run_includes_cleanup_command(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "smoke",
            "--run-id",
            "run-123",
            "--ephemeral-profile",
            "--dry-run",
            "--json",
        ],
    )

    assert module.main() == 0

    result = json.loads(capsys.readouterr().out)
    assert result["profile_lifetime"] == "ephemeral"
    assert result["profile_dir"].endswith("/demo/web/browser-profiles/runs/run-123")
    assert result["profile_dir"].startswith("/mnt/bounty/")
    assert result["cleanup_command"][1] == "cleanup-profile"
    assert result["cleanup_command"][-2].endswith("/demo/web/browser-profiles/runs/run-123")


@pytest.mark.parametrize("folder,lock,status", [
    ("demo/web/browser-profiles/runs/run-123", None, "deleted"),
    ("demo/web/browser-profiles/runs/run-123", "dead", "deleted"),
    ("demo/web/browser-profiles/runs/run-123", "alive", "refused"),
    ("demo/web/browser-profiles/example.com/primary", None, "refused"),
    ("projects/notes", None, "refused"),
])
def test_cleanup_deletes_only_a_run_profile_no_browser_uses(monkeypatch, tmp_path, capsys, folder, lock, status):
    module = load_launcher_module()
    profile = tmp_path / folder
    profile.mkdir(parents=True)
    (profile / "Cookies").write_text("session")
    if lock:
        pid = os.getpid() if lock == "alive" else 2 ** 22 + 1  # above the largest possible PID
        (profile / "SingletonLock").symlink_to(f"{module.socket.gethostname()}-{pid}")
    monkeypatch.setattr(sys, "argv", ["chromium_test.py", "cleanup-profile", "--profile-dir", str(profile), "--json"])
    code = module.main()
    result = json.loads(capsys.readouterr().out)
    assert (result["status"], code) == (status, 0 if status == "deleted" else 2)
    assert (profile / "Cookies").exists() == (status == "refused")
    assert bool(result.get("reason")) == (status == "refused")


def test_ephemeral_launch_in_a_chosen_folder_offers_no_cleanup_command(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(sys, "argv", ["chromium_test.py", "demo", "smoke", "--ephemeral-profile", "--dry-run",
                                      "--profile-dir", str(tmp_path / "chosen"), "--json"])
    assert module.main() == 0
    assert json.loads(capsys.readouterr().out)["cleanup_command"] is None


def test_launcher_defaults_to_mitm_route_only(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "current_runtime", lambda: "ghostonbread")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "smoke",
            "--dry-run",
            "--json",
        ],
    )

    assert module.main() == 0

    result = json.loads(capsys.readouterr().out)
    dumped = json.dumps(result)
    assert result["proxy_server"] == "http://hoster:8080"
    assert "--proxy-server=http://hoster:8080" in result["command"]
    assert result["mitm_proxy"]["status"] == "configured"
    assert "mcp_url" not in result
    assert "caido_profile" not in result
    assert "caido" not in dumped.lower()
    assert "mcp" not in dumped.lower()


def test_auth_seed_requires_owner_only_permissions(tmp_path):
    module = load_launcher_module()
    seed = tmp_path / "auth.json"
    seed.write_text(json.dumps({"account_label": "qa-user", "cookie": "secret-cookie"}))
    os.chmod(seed, 0o644)

    try:
        module.auth_seed_metadata(str(seed))
    except SystemExit as exc:
        assert "verify file ownership and contents" in str(exc)
        assert "mode 0600" in str(exc)
        assert seed.stat().st_mode & 0o777 == 0o644
    else:
        raise AssertionError("Expected loose auth seed permissions to be rejected")


def test_auth_seed_metadata_does_not_return_secret_values(tmp_path):
    module = load_launcher_module()
    seed = tmp_path / "auth.json"
    seed.write_text(
        json.dumps(
            {
                "account_label": "qa-user",
                "session_source": "manual-refresh",
                "cookie": "session=secret-cookie",
                "authorization": "Bearer secret-token",
            }
        )
    )
    os.chmod(seed, 0o600)

    result = module.auth_seed_metadata(str(seed))

    dumped = json.dumps(result)
    assert result["status"] == "loaded"
    assert result["safe_metadata"]["account_label"] == "qa-user"
    assert "cookie" in result["secret_fields_present"]
    assert "authorization" in result["secret_fields_present"]
    assert "secret-cookie" not in dumped
    assert "secret-token" not in dumped


def test_auth_seed_dry_run_starts_blank_before_secret_navigation(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    seed = tmp_path / "auth.json"
    seed.write_text(
        json.dumps(
            {
                "account_label": "qa-user",
                "session_source": "smoke",
                "cookies": [
                    {
                        "name": "session",
                        "value": "secret-cookie",
                        "domain": "portswigger.net",
                        "path": "/",
                        "secure": True,
                    }
                ],
                "headers": {"Authorization": "Bearer secret-token"},
            }
        )
    )
    os.chmod(seed, 0o600)
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(tmp_path / "shared"))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "smoke",
            "--auth-seed-file",
            str(seed),
            "--url",
            "https://portswigger.net/web-security/os-command-injection/lab-simple",
            "--dry-run",
            "--json",
        ],
    )

    assert module.main() == 0

    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["account"] == "qa-user"
    assert result["session_source"] == "smoke"
    assert result["auth_seed"]["cookie_count"] == 1
    assert result["auth_seed"]["header_names"] == ["Authorization"]
    assert result["auth_application"]["status"] == "dry-run"
    assert result["command"][-1] == "about:blank"
    assert "secret-cookie" not in output
    assert "secret-token" not in output


def test_account_color_resolves_locked_down_auth_seed(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    shared = tmp_path / "shared"
    seed_dir = tmp_path / "secure-auth"
    seed_dir.mkdir()
    seed = seed_dir / "blue.json"
    seed.write_text(
        json.dumps(
            {
                "account_label": "blue-primary",
                "session_source": "manual-refresh",
                "cookies": [
                    {
                        "name": "session",
                        "value": "secret-cookie",
                        "domain": "target.example",
                        "path": "/",
                    }
                ],
                "headers": {"Authorization": "Bearer secret-token"},
            }
        )
    )
    os.chmod(seed, 0o600)
    inventory = shared / "demo" / "credentials" / "account_inventory.json"
    inventory.parent.mkdir(parents=True)
    inventory.write_text(
        json.dumps(
            {
                "program": "demo",
                "accounts": [
                    {
                        "alias": "blue-primary",
                        "pwnfox_color": "blue",
                        "role": "user",
                        "credential_ref": f"auth-seed:{seed}",
                        "auth_refresh_source": "ryushe-proxy",
                        "auth_refresh_hint": "pwnfox:blue",
                    }
                ],
                "pwnfox_lanes": [{"color": "blue", "account": "blue-primary"}],
            }
        )
    )
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "smoke",
            "--account",
            "blue",
            "--url",
            "https://target.example/app",
            "--dry-run",
            "--json",
        ],
    )

    assert module.main() == 0

    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["account"] == "blue-primary"
    assert result["account_resolution"]["status"] == "resolved"
    assert result["account_resolution"]["matched_by"] == "pwnfox_color"
    assert result["account_resolution"]["account_alias"] == "blue-primary"
    assert result["account_resolution"]["credential_ref_type"] == "auth-seed"
    assert result["account_resolution"]["auth_refresh_source"] == "ryushe-proxy"
    assert result["account_resolution"]["auth_refresh_hint"] == "pwnfox:blue"
    assert result["auth_seed"]["status"] == "loaded"
    assert result["auth_seed"]["cookie_count"] == 1
    assert result["command"][-1] == "about:blank"
    assert "secret-cookie" not in output
    assert "secret-token" not in output


def test_missing_account_auth_seed_returns_fallback_plan(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    shared = tmp_path / "shared"
    missing_seed = tmp_path / "secure-auth" / "blue.json"
    inventory = shared / "demo" / "credentials" / "account_inventory.json"
    inventory.parent.mkdir(parents=True)
    inventory.write_text(
        json.dumps(
            {
                "program": "demo",
                "accounts": [
                    {
                        "alias": "blue-primary",
                        "pwnfox_color": "blue",
                        "credential_ref": f"auth-seed:{missing_seed}",
                        "auth_refresh_source": "ryushe-proxy",
                        "auth_refresh_hint": "pwnfox:blue",
                    }
                ],
                "pwnfox_lanes": [{"color": "blue", "account": "blue-primary"}],
            }
        )
    )
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "smoke",
            "--account",
            "blue",
            "--no-auth-auto-refresh",
            "--dry-run",
            "--json",
        ],
    )

    assert module.main() == 0

    result = json.loads(capsys.readouterr().out)
    assert result["auth_seed"]["status"] == "unusable"
    assert result["auth_next_step"]["status"] == "needs-auth"
    assert result["auth_next_step"]["auth_refresh_source"] == "ryushe-proxy"
    assert "try ryushe-proxy" in result["auth_next_step"]["steps"][0]
    assert any("Tailscale Serve" in step for step in result["auth_next_step"]["steps"])
    assert any("agent MITM lane" in step for step in result["auth_next_step"]["steps"])


def test_browser_bound_program_skips_seed_injection_and_requests_handoff(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    shared = tmp_path / "shared"
    seed = tmp_path / "secure-auth" / "blue.json"
    seed.parent.mkdir()
    seed.write_text(json.dumps({"account_label": "blue-primary", "cookies": [{"name": "sid", "value": "secret"}]}))
    os.chmod(seed, 0o600)
    inventory = shared / "demo" / "credentials" / "account_inventory.json"
    inventory.parent.mkdir(parents=True)
    inventory.write_text(
        json.dumps(
            {
                "auth_session_mode": "browser-bound",
                "accounts": [
                    {
                        "alias": "blue-primary",
                        "pwnfox_color": "blue",
                        "auth_seed_ref": f"auth-seed:{seed}",
                        "auth_refresh_source": "ryushe-proxy",
                    }
                ],
            }
        )
    )
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "manual login",
            "--account",
            "blue",
            "--auth-seed-file",
            str(seed),
            "--dry-run",
            "--json",
        ],
    )

    assert module.main() == 0

    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["account_resolution"]["auth_session_mode"] == "browser-bound"
    assert result["auth_seed"]["status"] == "none"
    assert result["auth_next_step"]["status"] == "needs-browser-handoff"
    assert result["auth_application"]["status"] == "none"
    assert "secret" not in output


def test_missing_account_auth_seed_auto_refreshes_with_resolver(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    shared = tmp_path / "shared"
    refreshed_seed = tmp_path / "secure-auth" / "blue.json"
    inventory = shared / "demo" / "credentials" / "account_inventory.json"
    inventory.parent.mkdir(parents=True)
    inventory.write_text(
        json.dumps(
            {
                "program": "demo",
                "accounts": [
                    {
                        "alias": "blue-primary",
                        "pwnfox_color": "blue",
                        "auth_refresh_source": "ryushe-proxy",
                        "auth_refresh_hint": "pwnfox:blue",
                    }
                ],
            }
        )
    )

    def fake_run(command, **_kwargs):
        refreshed_seed.parent.mkdir(parents=True)
        refreshed_seed.write_text(json.dumps({"account_label": "blue-primary", "cookies": []}))
        os.chmod(refreshed_seed, 0o600)
        return module.subprocess.CompletedProcess(
            command,
            0,
            stdout=json.dumps(
                {
                    "status": "refreshed",
                    "auth_seed": {"path": str(refreshed_seed)},
                    "proxy_provenance": {"request_id": 123, "cookie_count": 0},
                    "host_filter": "example.test",
                }
            ),
            stderr="",
        )

    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    monkeypatch.setattr(module.subprocess, "run", fake_run)
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "smoke",
            "--account",
            "blue",
            "--url",
            "https://app.example.test/account",
            "--dry-run",
            "--json",
        ],
    )

    assert module.main() == 0

    result = json.loads(capsys.readouterr().out)
    assert result["account_resolution"]["auth_auto_refresh"]["status"] == "refreshed"
    assert result["auth_seed"]["status"] == "loaded"
    assert result["auth_seed"]["path"] == str(refreshed_seed)


def test_bitwarden_account_ref_returns_bitwarden_fallback_plan(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    shared = tmp_path / "shared"
    inventory = shared / "demo" / "credentials" / "account_inventory.json"
    inventory.parent.mkdir(parents=True)
    inventory.write_text(
        json.dumps(
            {
                "program": "demo",
                "accounts": [
                    {
                        "alias": "cyan-primary",
                        "pwnfox_color": "cyan",
                        "credential_ref": "bitwarden:demo-cyan-primary",
                    }
                ],
            }
        )
    )
    monkeypatch.setenv("HARNESS_SHARED_BASE", str(shared))
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py",
            "demo",
            "smoke",
            "--account",
            "cyan",
            "--dry-run",
            "--json",
        ],
    )

    assert module.main() == 0

    result = json.loads(capsys.readouterr().out)
    assert result["account_resolution"]["credential_ref_type"] == "bitwarden"
    assert result["auth_seed"]["status"] == "none"
    assert result["auth_next_step"]["status"] == "needs-auth"
    assert result["auth_next_step"]["steps"] == [
        "load bitwarden and use the recorded Bitwarden item reference"
    ]


def test_hoster_default_proxy_prefers_synced_hoster_ca(monkeypatch, tmp_path):
    module = load_launcher_module()
    synced_ca = tmp_path / "mitmproxy-ca-cert.pem"
    synced_ca.write_text("fake-ca")
    monkeypatch.setattr(module, "DEFAULT_HOSTER_CA_CERT", synced_ca)

    result = module.resolve_mitm_ca_cert(
        str(module.DEFAULT_CA_CERT),
        "http://hoster:8080",
    )

    assert result == synced_ca


def test_explicit_mitm_ca_is_not_overridden_for_hoster_proxy(monkeypatch, tmp_path):
    module = load_launcher_module()
    synced_ca = tmp_path / "synced-ca.pem"
    explicit_ca = tmp_path / "explicit-ca.pem"
    synced_ca.write_text("synced")
    explicit_ca.write_text("explicit")
    monkeypatch.setattr(module, "DEFAULT_HOSTER_CA_CERT", synced_ca)

    result = module.resolve_mitm_ca_cert(str(explicit_ca), "http://hoster:8080")

    assert result == explicit_ca


def test_hoster_launch_rejects_ssh_service_cgroup(monkeypatch):
    module = load_launcher_module()
    monkeypatch.setattr(module, "current_cgroup_text", lambda: "0::/system.slice/ssh.service/session-42.scope")

    try:
        module.assert_hoster_workload_isolated("hoster")
    except SystemExit as exc:
        assert "hoster-ssh" in str(exc)
    else:
        raise AssertionError("Hoster Chromium launch was allowed from ssh.service")


def test_supervise_browser_waits_for_the_recorded_chromium_process():
    module = load_launcher_module()

    class FakeProcess:
        def wait(self):
            return 7

    assert module.wait_for_browser_if_requested(FakeProcess(), supervise=True) == 7
    assert module.wait_for_browser_if_requested(FakeProcess(), supervise=False) == 0


def load_kasmvnc_session_module():
    root = Path(__file__).resolve().parents[1]
    helper = root / "skills" / "chromium-test" / "scripts" / "kasmvnc_session.py"
    spec = importlib.util.spec_from_file_location("kasmvnc_session", helper)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_kasmvnc_start_uses_dedicated_display_loopback_and_requested_web_port(monkeypatch, tmp_path):
    module = load_kasmvnc_session_module()
    monkeypatch.setattr(module, "can_bind_localhost", lambda _port: True)
    launched = {}

    def fake_popen(command, **kwargs):
        launched["command"] = command
        class FakeProcess:
            def poll(self):
                return None
            def terminate(self):
                return None
        return FakeProcess()

    monkeypatch.setattr(module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(module, "wait_for_web_listener", lambda _port: True)
    monkeypatch.setattr(module, "server_executable", lambda: "vncserver")

    result = module.start_session(display=20, web_port=8463, state_dir=tmp_path)

    assert launched["command"] == [
        "vncserver",
        ":20",
        "-geometry",
        "1400x900",
        "-depth",
        "24",
        "-noxstartup",
        "-fg",
        "-interface",
        "127.0.0.1",
        "-websocketPort",
        "8463",
        "-AcceptCutText",
        "1",
        "-SendCutText",
        "1",
        "-DLP_ClipAcceptMax",
        "1048576",
        "-DLP_ClipSendMax",
        "1048576",
    ]
    assert result["display"] == ":20"
    assert result["web_url"] == "http://127.0.0.1:8463/"
    assert result["listener_host"] == "127.0.0.1"
    assert (tmp_path / "display-20.json").exists()


def test_kasmvnc_status_reports_only_a_live_loopback_web_listener(monkeypatch, tmp_path):
    module = load_kasmvnc_session_module()
    state = tmp_path / "display-20.json"
    state.write_text(json.dumps({"display": 20, "web_port": 8463}))
    monkeypatch.setattr(module, "can_connect_localhost", lambda port: port == 8463)

    result = module.session_status(display=20, state_dir=tmp_path)

    assert result == {
        "display": ":20",
        "listener_host": "127.0.0.1",
        "status": "ready",
        "web_port": 8463,
        "web_url": "http://127.0.0.1:8463/",
    }


def test_kasmvnc_start_reports_a_clean_error_when_vncserver_is_not_installed(monkeypatch, tmp_path):
    module = load_kasmvnc_session_module()
    monkeypatch.setattr(module, "can_bind_localhost", lambda _port: True)

    def missing_vncserver(*_args, **_kwargs):
        raise FileNotFoundError("vncserver")

    monkeypatch.setattr(module.subprocess, "Popen", missing_vncserver)

    try:
        module.start_session(display=20, web_port=8463, state_dir=tmp_path)
    except module.KasmVNCSessionError as exc:
        assert str(exc) == "KasmVNC executable was not found (kasmvncserver or vncserver)"
    else:
        raise AssertionError("Expected a clean KasmVNC startup error")


@pytest.mark.parametrize("own_server_runs", [True, False])
def test_kasmvnc_failed_start_kills_only_its_own_display(monkeypatch, tmp_path, own_server_runs):
    module = load_kasmvnc_session_module()
    killed, terminated = [], []

    class Server:
        # The real server exits at once with "already running" when someone else has the display.
        def poll(self):
            return None if own_server_runs else 255

        def terminate(self):
            terminated.append(True)

    monkeypatch.setattr(module, "can_bind_localhost", lambda _port: True)
    monkeypatch.setattr(module, "wait_for_web_listener", lambda _port: False)
    monkeypatch.setattr(module.subprocess, "Popen", lambda *_a, **_k: Server())
    monkeypatch.setattr(module.subprocess, "run", lambda command, **_k: killed.append(command[1:]))
    with pytest.raises(module.KasmVNCSessionError, match="did not open" if own_server_runs else "already"):
        module.start_session(display=20, web_port=8463, state_dir=tmp_path)
    assert killed == ([["-kill", ":20"]] if own_server_runs else [])
    assert len(terminated) == own_server_runs


def test_kasmvnc_stop_leaves_a_display_it_has_no_record_of(monkeypatch, tmp_path, capsys):
    module = load_kasmvnc_session_module()
    monkeypatch.setattr(module.subprocess, "run", lambda *_a, **_k: pytest.fail("not this helper's display"))
    monkeypatch.setattr(sys, "argv", ["kasmvnc_session.py", "stop", "--display", "20",
                                             "--state-dir", str(tmp_path), "--json"])
    assert module.main() == 2
    result = json.loads(capsys.readouterr().out)
    assert result["status"] == "not-recorded" and str(tmp_path) in result["detail"]


def test_default_backend_starts_kasmvnc_and_passes_display_to_chromium(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    monkeypatch.setattr(module, "detect_nvk_device", lambda: None)
    authorize_provisioner_child(monkeypatch, module)
    launched = {}

    class FakeProcess:
        pid = 12345

    def fake_popen(command, **kwargs):
        launched["command"] = command
        launched["env"] = kwargs["env"]
        return FakeProcess()

    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "prepare_profile_ca", lambda *args, **kwargs: {"status": "trusted"})
    monkeypatch.setattr(module, "start_kasmvnc_session", lambda **kwargs: {
        "display": ":20",
        "listener_host": "127.0.0.1",
        "status": "ready",
        "web_port": 8463,
        "web_url": "http://127.0.0.1:8463/",
    })
    monkeypatch.setattr(module.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(module, "wait_for_cdp_page", lambda *args, **kwargs: {"type": "page"})
    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py", "demo", "manual", "--profile-dir", str(tmp_path / "profile"),
            "--kasmvnc-display", "20", "--kasmvnc-web-port", "8463", "--json",
        ],
    )

    assert module.main() == 0

    result = json.loads(capsys.readouterr().out)
    assert launched["env"]["DISPLAY"] == ":20"
    assert "--ozone-platform=x11" in launched["command"]
    assert "--ozone-platform=x11" in result["command"]
    assert result["display_backend"] == "kasmvnc"
    assert result["kasmvnc"]["web_url"] == "http://127.0.0.1:8463/"
    assert result["cdp_url"] == "http://127.0.0.1:9444"


def test_auto_backend_falls_back_to_legacy_display_when_kasmvnc_is_unavailable(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    monkeypatch.setattr(module, "detect_nvk_device", lambda: None)
    monkeypatch.setenv("DISPLAY", ":99")
    authorize_provisioner_child(monkeypatch, module)

    class FakeProcess:
        pid = 12345

    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "prepare_profile_ca", lambda *args, **kwargs: {"status": "trusted"})
    monkeypatch.setattr(
        module,
        "start_kasmvnc_session",
        lambda **kwargs: (_ for _ in ()).throw(module.KasmVNCSessionError("vncserver executable was not found")),
    )
    monkeypatch.setattr(module.subprocess, "Popen", lambda *args, **kwargs: FakeProcess())
    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(
        sys,
        "argv",
        ["chromium_test.py", "demo", "manual", "--profile-dir", str(tmp_path / "profile"), "--json"],
    )

    assert module.main() == 0

    result = json.loads(capsys.readouterr().out)
    assert result["display_backend"] == "default"
    assert result["display_fallback"] == {
        "from": "kasmvnc",
        "to": "default",
        "reason": "vncserver executable was not found",
    }
    assert "kasmvnc" not in result


def displayless_launcher(monkeypatch, tmp_path):
    module = load_launcher_module()
    monkeypatch.setattr(module, "detect_nvk_device", lambda: None)
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    authorize_provisioner_child(monkeypatch, module)
    monkeypatch.setattr(module, "find_chrome_binary", lambda explicit=None: "/usr/bin/chromium")
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "prepare_profile_ca", lambda *args, **kwargs: {"status": "trusted"})
    monkeypatch.setattr(module.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(sys, "argv", [
        "chromium_test.py", "demo", "manual", "--profile-dir", str(tmp_path / "profile"), "--json"])
    return module


def test_auto_backend_refuses_default_fallback_without_a_display(monkeypatch, tmp_path):
    module = displayless_launcher(monkeypatch, tmp_path)
    spawned = []
    monkeypatch.setattr(module, "start_kasmvnc_session", lambda **kwargs: (_ for _ in ()).throw(
        module.KasmVNCSessionError("KasmVNC display :20 did not open 127.0.0.1:8464")))
    monkeypatch.setattr(module.subprocess, "Popen", lambda *args, **kwargs: spawned.append(args))

    with pytest.raises(SystemExit) as refused:
        module.main()

    assert "no DISPLAY or WAYLAND_DISPLAY" in str(refused.value)
    assert "did not open" in str(refused.value)
    assert spawned == []


def test_auto_backend_cdp_timeout_without_display_stops_kasmvnc_and_refuses(monkeypatch, tmp_path):
    module = displayless_launcher(monkeypatch, tmp_path)
    events = []

    class FakeProcess:
        pid = 12345

        def poll(self):
            return None

        def terminate(self):
            events.append("terminate")

        def wait(self, timeout=None):
            return 0

    def fake_popen(command, **kwargs):
        events.append(("spawn", kwargs["env"].get("DISPLAY")))
        return FakeProcess()

    waits = []
    monkeypatch.setattr(module, "start_kasmvnc_session", lambda **kwargs: {
        "display": ":20", "listener_host": "127.0.0.1", "status": "ready",
        "web_port": 8463, "web_url": "http://127.0.0.1:8463/"})
    monkeypatch.setattr(module, "stop_kasmvnc_session", lambda display, state: events.append("stop-kasmvnc"))
    monkeypatch.setattr(module, "wait_for_cdp_page",
                        lambda url, timeout=8.0, alive=None: waits.append((timeout, alive())) or None)
    monkeypatch.setattr(module.subprocess, "Popen", fake_popen)

    with pytest.raises(SystemExit) as refused:
        module.main()

    assert "CDP did not become ready" in str(refused.value)
    assert waits == [(module.KASMVNC_CDP_READY_SECONDS, True)]
    assert events == [("spawn", ":20"), "terminate", "stop-kasmvnc"]


def test_wait_for_cdp_page_stops_when_the_browser_exits():
    module = load_launcher_module()
    assert module.wait_for_cdp_page("http://127.0.0.1:9", timeout=30, alive=lambda: False) is None


def test_kasmvnc_is_not_started_when_auth_validation_blocks_browser_launch(monkeypatch, tmp_path, capsys):
    module = load_launcher_module()
    authorize_provisioner_child(monkeypatch, module)
    kasmvnc_started = False

    def fake_start(**_kwargs):
        nonlocal kasmvnc_started
        kasmvnc_started = True
        raise AssertionError("KasmVNC should not start before auth validation succeeds")

    missing_seed = tmp_path / "missing-auth.json"
    monkeypatch.setattr(module, "pick_port", lambda requested=None: 9444)
    monkeypatch.setattr(module, "start_kasmvnc_session", fake_start)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "chromium_test.py", "demo", "manual", "--profile-dir", str(tmp_path / "profile"),
            "--auth-seed-file", str(missing_seed), "--display-backend", "kasmvnc", "--json",
        ],
    )

    assert module.main() == 2

    assert kasmvnc_started is False
    assert json.loads(capsys.readouterr().out)["auth_seed"]["status"] == "unusable"


class FakeSeedPage:
    """Scripted CDP page target: Page.navigate loads the listed request URLs."""

    def __init__(self, request_urls=(), cookie_success=True, failing=()):
        self.sent, self.inbox, self.closed = [], [], False
        self.request_urls = list(request_urls)
        self.cookie_success = cookie_success
        self.failing = set(failing)

    def send(self, text):
        message = json.loads(text)
        self.sent.append(message)
        intercepting = any(m["method"] == "Fetch.enable" for m in self.sent) and "Fetch.enable" not in self.failing
        if message["method"] == "Page.navigate" and intercepting:
            for index, url in enumerate(self.request_urls):
                self.inbox.append({"method": "Fetch.requestPaused", "params": {
                    "requestId": f"r{index}",
                    "request": {"url": url, "headers": {"Accept": "*/*", "authorization": "page-value"}},
                }})
        if message["method"] in self.failing:
            self.inbox.append({"id": message["id"], "error": {"code": -32000, "message": "fixture refusal"}})
            return
        result = {"success": self.cookie_success} if message["method"] == "Network.setCookie" else {}
        self.inbox.append({"id": message["id"], "result": result})

    def recv(self):
        return json.dumps(self.inbox.pop(0))

    def close(self):
        self.closed = True

    def methods(self):
        return [message["method"] for message in self.sent]

    def continued(self):
        return {m["params"]["requestId"]: m["params"] for m in self.sent if m["method"] == "Fetch.continueRequest"}


def fake_seed_page(monkeypatch, module, page):
    monkeypatch.setattr(module, "wait_for_cdp_page", lambda port, timeout=8.0: {"webSocketDebuggerUrl": "ws://fixture"})
    monkeypatch.setitem(sys.modules, "websocket", argparse.Namespace(create_connection=lambda url, timeout: page))


def test_auth_seed_headers_reach_only_the_seed_origin(monkeypatch):
    module = load_launcher_module()
    page = FakeSeedPage([
        "https://app.example.test/home",
        "https://search.third-party.test/q",
        "https://app.example.test.evil.test/x",
        "http://app.example.test/insecure",
    ])
    fake_seed_page(monkeypatch, module, page)
    seed = {
        "cookies": [{"name": "sid", "value": "cookie-fixture", "url": "https://app.example.test/login"}],
        "headers": {"Authorization": "Bearer header-fixture", "X-Research": "id-fixture"},
    }

    result = module.apply_auth_seed_via_cdp("http://127.0.0.1:9", "https://app.example.test/home", seed)

    assert "Network.setExtraHTTPHeaders" not in page.methods()
    enable = next(m for m in page.sent if m["method"] == "Fetch.enable")
    assert enable["params"]["patterns"] == [{"urlPattern": "https://app.example.test/*", "requestStage": "Request"}]
    continued = page.continued()
    same_origin = {header["name"]: header["value"] for header in continued["r0"]["headers"]}
    assert same_origin == {"Accept": "*/*", "Authorization": "Bearer header-fixture", "X-Research": "id-fixture"}
    # Cross-origin, look-alike and scheme-changed requests continue untouched.
    assert continued["r1"] == {"requestId": "r1"}
    assert continued["r2"] == {"requestId": "r2"}
    assert continued["r3"] == {"requestId": "r3"}
    assert page.methods()[-1] == "Fetch.disable" and page.closed
    assert result["extra_header_scope"] == "seed-origins"
    assert result["extra_header_origin_count"] == 1
    assert result["extra_header_requests"] == 1 and result["status"] == "applied"
    assert result["extra_header_names"] == ["Authorization", "X-Research"]
    assert "fixture" not in json.dumps(result)


def test_auth_seed_headers_without_seed_origin_bind_to_target_origin_only(monkeypatch):
    module = load_launcher_module()
    page = FakeSeedPage(["https://lab.example.test/", "https://cdn.example.test/app.js"])
    fake_seed_page(monkeypatch, module, page)

    result = module.apply_auth_seed_via_cdp(
        "http://127.0.0.1:9", "https://lab.example.test/", {"headers": {"X-Research": "id-fixture"}})

    assert result["extra_header_scope"] == "target-origin"
    assert result["extra_header_requests"] == 1
    assert "headers" in page.continued()["r0"]
    assert page.continued()["r1"] == {"requestId": "r1"}


def test_auth_seed_headers_with_no_origin_are_not_applied(monkeypatch):
    module = load_launcher_module()
    page = FakeSeedPage()
    fake_seed_page(monkeypatch, module, page)

    result = module.apply_auth_seed_via_cdp("http://127.0.0.1:9", None, {"headers": {"X-Research": "id-fixture"}})

    assert result["extra_header_scope"] == "no-origin"
    assert result["extra_header_names"] == []
    assert result["status"] == "partial" and result["extra_header_requests"] == 0
    assert not {"Fetch.enable", "Network.setExtraHTTPHeaders"} & set(page.methods())


def test_auth_seed_cdp_timeout_returns_sanitized_error_receipt(monkeypatch):
    module = load_launcher_module()

    class TimeoutPage(FakeSeedPage):
        def send(self, text):
            message = json.loads(text)
            if message["method"] == "Network.setCookie":
                self.sent.append(message)
                raise TimeoutError("timed out setting cookie-fixture for https://app.example.test/?t=secret")
            super().send(text)

    page = TimeoutPage()
    fake_seed_page(monkeypatch, module, page)
    seed = {"cookies": [{"name": "sid", "value": "cookie-fixture", "url": "https://app.example.test/"}]}

    result = module.apply_auth_seed_via_cdp("http://127.0.0.1:9", "https://app.example.test/", seed)

    assert result["status"] == "error"
    assert result["stage"] == "cookies" and result["error_class"] == "TimeoutError"
    assert result["cookies_offered"] == 1 and result["cookies_applied"] == 0
    assert page.closed
    assert "fixture" not in json.dumps(result) and "secret" not in json.dumps(result)


def test_auth_seed_reports_partial_when_cookies_fail_or_expired(monkeypatch):
    module = load_launcher_module()
    page = FakeSeedPage(cookie_success=False)
    fake_seed_page(monkeypatch, module, page)
    seed = {"cookies": [
        {"name": "live", "value": "v", "url": "https://app.example.test/", "expires": 4102444800},
        {"name": "old", "value": "v", "url": "https://app.example.test/", "expires": 1000},
        {"name": "session", "value": "v", "url": "https://app.example.test/", "expires": -1},
    ]}

    result = module.apply_auth_seed_via_cdp("http://127.0.0.1:9", "https://app.example.test/", seed)

    assert result["status"] == "partial"
    assert (result["cookies_offered"], result["cookies_applied"], result["cookies_expired"]) == (3, 0, 1)
    # The expired cookie is never sent to the browser.
    assert [m["params"]["name"] for m in page.sent if m["method"] == "Network.setCookie"] == ["live", "session"]
    step = module.auth_application_next_step(result, {"status": "ready", "source": "stored-auth-seed"})
    assert step["status"] == "verify-auth" and step["reason"] == "auth-seed-partial"
    applied = {"status": "applied"}
    assert module.auth_application_next_step(applied, {"status": "ready"}) == {"status": "ready"}


def singleton_profile(tmp_path, owner):
    profile = tmp_path / "profile"
    profile.mkdir()
    os.symlink(owner, profile / "SingletonLock")
    os.symlink(str(tmp_path / "gone" / "SingletonSocket"), profile / "SingletonSocket")
    os.symlink("1234567890", profile / "SingletonCookie")
    return profile


def dead_pid():
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    return proc.pid


def test_stale_singleton_from_dead_local_pid_is_removed(tmp_path):
    module = load_launcher_module()
    profile = singleton_profile(tmp_path, f"{module.socket.gethostname()}-{dead_pid()}")

    result = module.clear_stale_singleton(profile)

    assert result == {"status": "removed-stale",
                      "removed": ["SingletonLock", "SingletonSocket", "SingletonCookie"]}
    assert not any(os.path.lexists(profile / name) for name in module.SINGLETON_ARTIFACTS)


@pytest.mark.parametrize("owner,reason", [
    ("live", "owner-alive"),
    ("other-host", "not-this-host"),
    ("garbage", "not-this-host"),
])
def test_singleton_with_live_or_foreign_owner_is_retained(tmp_path, owner, reason):
    module = load_launcher_module()
    target = {"live": f"{module.socket.gethostname()}-{os.getpid()}",
              "other-host": f"another-node-{dead_pid()}", "garbage": "not-a-lock"}[owner]
    profile = singleton_profile(tmp_path, target)

    assert module.clear_stale_singleton(profile) == {"status": "retained", "reason": reason}
    assert all(os.path.lexists(profile / name) for name in module.SINGLETON_ARTIFACTS)


def test_singleton_check_on_clean_profile(tmp_path):
    module = load_launcher_module()
    assert module.clear_stale_singleton(tmp_path) == {"status": "absent"}


def write_lane(root, name, port, status="running", pid=None):
    lane = root / name
    (lane / "mitmproxy").mkdir(parents=True)
    ca = lane / "mitmproxy" / "mitmproxy-ca-cert.pem"
    ca.write_text(f"{name}-ca")
    (lane / "state.json").write_text(json.dumps(
        {"port": port, "status": status, "ca_cert": str(ca), "pid": os.getpid() if pid is None else pid}))
    return ca


@pytest.fixture
def listening_port():
    import socket as _socket
    with _socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        yield server.getsockname()[1]


def free_port():
    import socket as _socket
    with _socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


@pytest.mark.parametrize("host", ["http://127.0.0.1:{}", "http://localhost:{}/", "127.0.0.1:{}"])
def test_default_ca_resolves_to_the_live_listener_lane_ca(monkeypatch, tmp_path, host, listening_port):
    module = load_launcher_module()
    monkeypatch.setattr(module, "MITM_LANE_ROOT", tmp_path)
    monkeypatch.setattr(module, "DEFAULT_HOSTER_CA_CERT", tmp_path / "absent.pem")
    lane_ca = write_lane(tmp_path, "task-lane", listening_port)
    write_lane(tmp_path, "stopped-lane", listening_port, status="stopped")
    write_lane(tmp_path, "crashed-lane", listening_port, pid=dead_pid())

    resolved = module.resolve_mitm_ca(str(module.DEFAULT_CA_CERT), host.format(listening_port))

    assert resolved == (lane_ca, "listener-lane")
    assert module.resolve_mitm_ca_cert(str(module.DEFAULT_CA_CERT), host.format(listening_port)) == lane_ca


def test_stale_running_lane_records_are_not_trusted(monkeypatch, tmp_path, listening_port):
    module = load_launcher_module()
    monkeypatch.setattr(module, "MITM_LANE_ROOT", tmp_path)
    monkeypatch.setattr(module, "DEFAULT_HOSTER_CA_CERT", tmp_path / "absent.pem")
    closed = free_port()
    write_lane(tmp_path, "crashed", listening_port, pid=dead_pid())   # port open, PID dead
    write_lane(tmp_path, "port-closed", closed)                       # PID alive, nothing listening
    default = str(module.DEFAULT_CA_CERT)

    for port in (listening_port, closed):
        assert module.resolve_mitm_ca(default, f"http://127.0.0.1:{port}") == (
            module.DEFAULT_CA_CERT.expanduser(), "default-unmatched")


def test_default_ca_without_a_single_listener_lane_is_reported_unmatched(monkeypatch, tmp_path, listening_port):
    module = load_launcher_module()
    monkeypatch.setattr(module, "MITM_LANE_ROOT", tmp_path)
    monkeypatch.setattr(module, "DEFAULT_HOSTER_CA_CERT", tmp_path / "absent.pem")
    write_lane(tmp_path, "one", listening_port)
    write_lane(tmp_path, "two", listening_port)
    default = str(module.DEFAULT_CA_CERT)

    for proxy in (f"http://127.0.0.1:{listening_port}", "http://proxy.example.test:8085"):
        assert module.resolve_mitm_ca(default, proxy) == (module.DEFAULT_CA_CERT.expanduser(), "default-unmatched")
    explicit = tmp_path / "explicit.pem"
    assert module.resolve_mitm_ca(str(explicit), f"http://127.0.0.1:{listening_port}") == (explicit, "caller-supplied")


def test_loopback_default_port_falls_back_to_the_assumed_shared_lane_ca(monkeypatch, tmp_path):
    module = load_launcher_module()
    monkeypatch.setattr(module, "MITM_LANE_ROOT", tmp_path / "no-lanes")
    shared = tmp_path / "shared-ca.pem"
    shared.write_text("shared")
    monkeypatch.setattr(module, "DEFAULT_HOSTER_CA_CERT", shared)

    for proxy in ("http://127.0.0.1:8080", "http://hoster:8080"):
        assert module.resolve_mitm_ca(str(module.DEFAULT_CA_CERT), proxy) == (shared, "shared-lane-assumed")


def test_singleton_cleanup_survives_replaced_artifacts(monkeypatch, tmp_path):
    module = load_launcher_module()
    owner = f"{module.socket.gethostname()}-{dead_pid()}"
    profile = tmp_path / "profile"
    profile.mkdir()
    os.symlink(owner, profile / "SingletonLock")
    (profile / "SingletonSocket").mkdir()  # a directory entry where a symlink was expected

    assert module.clear_stale_singleton(profile) == {
        "status": "partial", "reason": "artifact-changed", "removed": ["SingletonLock"]}
    assert (profile / "SingletonSocket").is_dir()

    os.symlink(owner, profile / "SingletonLock")
    real_readlink, calls = module.os.readlink, []

    def replaced_after_check(path):
        calls.append(path)
        if len(calls) > 1:
            raise OSError(22, "Invalid argument")  # now a regular file
        return real_readlink(path)

    monkeypatch.setattr(module.os, "readlink", replaced_after_check)
    assert module.clear_stale_singleton(profile) == {
        "status": "retained", "reason": "artifact-changed", "removed": []}
    assert os.path.lexists(profile / "SingletonLock")


@pytest.mark.parametrize("case", ["fetch-enable-rejected", "continue-rejected", "no-matching-request"])
def test_seed_headers_that_reached_no_request_are_not_reported_applied(monkeypatch, case):
    module = load_launcher_module()
    page = {
        "fetch-enable-rejected": FakeSeedPage(["https://app.example.test/"], failing={"Fetch.enable"}),
        "continue-rejected": FakeSeedPage(["https://app.example.test/"], failing={"Fetch.continueRequest"}),
        "no-matching-request": FakeSeedPage(["https://cdn.other.test/app.js"]),
    }[case]
    fake_seed_page(monkeypatch, module, page)
    seed = {"source_host": "app.example.test", "headers": {"Authorization": "Bearer header-fixture"}}

    result = module.apply_auth_seed_via_cdp("http://127.0.0.1:9", "https://app.example.test/", seed)

    assert result["status"] == "partial" and result["extra_header_requests"] == 0
    if case == "fetch-enable-rejected":
        assert result["extra_header_error"] == "fetch-enable-rejected"
        assert result["extra_header_names"] == []
    step = module.auth_application_next_step(result, {"status": "ready", "source": "stored-auth-seed"})
    assert step["status"] == "verify-auth"
    assert "fixture" not in json.dumps(result)
