from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SKILL = ROOT / "skills/nebula-browser-lane/SKILL.md"
REGISTRY = ROOT / "SKILL_REGISTRY.md"


def _bash_blocks(text: str) -> str:
    parts: list[str] = []
    capture = False
    for line in text.splitlines():
        if line.startswith("```bash"):
            capture = True
            continue
        if capture and line.startswith("```"):
            capture = False
            continue
        if capture:
            parts.append(line)
    return "\n".join(parts)


def test_nebula_lane_replaces_portafort_facts() -> None:
    text = SKILL.read_text(encoding="utf-8")
    assert "name: nebula-browser-lane" in text
    assert "portafort" not in text.lower()
    assert "192.168.0.146" not in text
    assert "google-chrome-stable" in text
    assert "100.124.250.25" in text
    assert "nebula_ed25519" in text
    assert "SHA256:F0GSROTz2q14wRX9TxfuRyRGEQTmRg+uIERSMrgAJnM" in text
    assert "/tmp/nebula-lane.lock" in text
    assert "bbh skills/nebula-browser-lane/scripts/hold_lane.py" in text
    assert "nebula lane lock held" in text
    assert "900 seconds" in text
    assert 'begin-handoff' in text and 'complete-handoff' in text
    assert 'In-flight SSH/CDP commands are not detected' in text
    assert 'not converted' in text
    assert "ssh -f" not in _bash_blocks(text)
    assert 'systemd-run --user' in text
    assert 'journalctl --user' in text
    assert 'systemctl --user stop "$unit"' in text
    assert 'not atomic proof' in " ".join(text.split())
    assert 'pkill' not in _bash_blocks(text)
    assert 'rm -rf' not in _bash_blocks(text)
    joined = " ".join(text.split())
    assert "does not replace `chromium-handoff`" in joined
    assert "Do not drop Mullvad or evade rate controls; egress rotation follows rule 2 below." in joined
    assert "except to beat a 429 cooldown or an active `operator_review`" in joined
    assert "It does not route here" not in text
    assert "$HOME/AI/nebula-lane/runs/<browser_id>/chrome-profile" in text
    assert "DISPLAY=:0" in text
    assert "mullvad_exit_ip: true" in text
    assert "Firefox is off-limits" in text
    assert "Do not copy the private key" in text
    assert "BEGIN OPENSSH PRIVATE KEY" not in text
    assert "skills/nebula-browser-lane/SKILL.md" in REGISTRY.read_text(encoding="utf-8")


def test_offline_nebula_sends_agents_back_to_their_usual_machine() -> None:
    text = SKILL.read_text(encoding="utf-8")
    assert "**If Nebula goes offline,**" in "\n".join(text.splitlines()[:25])
    section = text.split("### If Nebula goes offline, come back to your usual machine", 1)[1]
    section = " ".join(section.split("\n### ", 1)[0].split())
    assert "don't wait for Nebula and don't end the run" in section
    assert "`chromium-test` browser" in section
    assert "load-login --receipt" in section and "control-url" in section
    assert "Sign in again only if there's no copy" in section
    assert "other stop on the target still holds" in section
    assert "Don't run it while Nebula is offline" in section
    saving = text.split("### Save the login while Nebula is up", 1)[1].split("\n### ", 1)[0]
    assert "save-login --receipt" in saving and "`browser-bound`" in saving


def test_description_is_quoted_and_index_sized() -> None:
    lines = SKILL.read_text(encoding="utf-8").splitlines()
    description = next(line for line in lines if line.startswith("description:"))
    assert description.startswith('description: "')
    assert description.endswith('"')
    body = description.removeprefix('description: "').removesuffix('"')
    assert body == "Captcha/login on Nebula after harness GPU fails."
    assert len(body) <= 60


def test_systemd_launch_documents_ten_and_fifteen_minute_leases() -> None:
    text = SKILL.read_text(encoding="utf-8")
    blocks = _bash_blocks(text)
    assert '--timeout 600' in blocks
    assert '--timeout 900' in text
    assert 'do not shorten it for ordinary work' not in text
    helper = (ROOT / 'skills/nebula-browser-lane/scripts/hold_lane.py').read_text()
    assert 'observed-activity lease' not in helper


def test_browser_workflow_uses_generation_owned_cli() -> None:
    text = SKILL.read_text(encoding="utf-8")
    blocks = _bash_blocks(text)
    assert 'browser-start --receipt "$receipt"' in blocks
    assert 'browser-stop --receipt "$receipt"' in blocks
    assert 'google-chrome-stable --user-data-dir' not in blocks
    assert 'fail-closed partial recovery' in text
