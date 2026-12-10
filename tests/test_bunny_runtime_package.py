"""Discovery contracts for the canonical Bunny roles (no model calls)."""
from pathlib import Path

from agents.skill_text import norm as _skn

ROOT = Path(__file__).resolve().parents[1]


def test_role_instructions_are_read_before_workers_act():
    text = _skn((ROOT / "skills/bunny/references/dispatch.md").read_text())
    assert "read the canonical role file" in text
    assert "before acting" in text


def test_collaborative_workers_confirm_role_and_mode_before_target_actions():
    text = _skn((ROOT / "skills/bunny/references/dispatch.md").read_text())
    assert "selected checkout's bunny-collaborative" in text
    assert "wait for Bunny's go-ahead" in text
    assert "before any target action" in text
    assert "For a completion-only worker" in text
    assert "do not claim Bunny confirmed it before the action" in text
    assert "model/provider and applicable approval gate before live work" in text
    assert "If those gates cannot be verified" in text


def test_verifier_and_reporter_are_spawned_only_when_needed():
    text = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    assert "bunny-verifier for a credible candidate" in text
    assert "bunny-reporter after verified evidence" in text


def test_collaborative_routes_dispatch_through_owning_bunny_skill():
    text = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    assert "bunny skill's references/dispatch.md" in text
    assert "../bunny/references/dispatch.md" not in text


def test_router_loads_dispatch_only_for_collaborative_mode():
    router = _skn((ROOT / "skills/bunny/SKILL.md").read_text())
    assert "Before collaborative dispatch, load [Bunny team dispatch]" in router


def test_router_loads_the_team_dispatch_contract():
    bunny = ROOT / "skills/bunny"
    router = _skn((bunny / "SKILL.md").read_text())
    assert "(references/dispatch.md)" in router
    dispatch = bunny / "references/dispatch.md"
    assert dispatch.is_file()
    flat = _skn(dispatch.read_text())
    for phrase in [
        "ordinary subagent tools",
        "do not build or require a harness-specific",
        "Bunny talks with recon",
        "Bunny talks with the hunter",
        "Recon and the hunter talk with each other",
        "Bunny relays",
    ]:
        assert phrase in flat
    # Identifier guards read raw: normalised text strips underscores, so a
    # normalised haystack would never match these needles and the guards would
    # pass vacuously.
    raw = dispatch.read_text()
    assert "PI_SUBAGENT_EXTRA_AGENT_DIRS" not in raw
    assert "subagent({" not in raw


def test_dispatch_does_not_load_collaborative_roles_for_offhand_workers():
    text = _skn((ROOT / "skills/bunny/references/dispatch.md").read_text()).lower()
    assert "explicit offhand" in text
    assert "ordinary scoped workers" in text
    assert "do not launch these collaborative role files" in text


def test_dispatch_does_not_prescribe_a_harness():
    text = _skn((ROOT / "skills/bunny/references/dispatch.md").read_text())
    assert "current harness" in text
    assert "ordinary subagent tools" in text


def test_store_handoff_is_pointer_based_and_acknowledged():
    text = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    for phrase in ["Pointer handoffs", "recipient acknowledges", "read-back", "existing stores", "do not copy"]:
        assert phrase in text


def test_team_messages_are_direct_with_explicit_relay_fallback():
    text = _skn((ROOT / "skills/bunny/references/dispatch.md").read_text())
    assert "Recon and the hunter talk with each other" in text
    assert "Bunny relays" in text
    normalized = " ".join(text.split())
    assert "relay the actual message promptly" in normalized
    assert "verify the exact evidence pointer" in normalized


def test_operations_and_evidence_ownership_stay_separate():
    text = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    assert "Coordinator-owned operational support" in text
    assert "Bunny owns provisioning" in text
    assert "same-principal separate browsers" in text
    assert "two approved accounts" in text
    assert "one persistent team browser" in text
    assert "used by one worker at a time" in text
    assert "owner-driver relay" in text
    assert "unrelated productive work" in text
    assert "Evidence authorship stays with the producer" in text
    assert "not an implicit surface-lease transfer" in text


def test_investigative_runs_keep_worker_autonomy():
    text = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    assert "does not expand authority" in text


def test_continuity_keeps_the_investigator_and_distinguishes_stop_causes():
    text = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    for phrase in ["A new question", "same investigator", "harness deadline", "provider/process failure", "new segment ID"]:
        assert phrase in text
    role = _skn((ROOT / "agents/bunny-hunter.md").read_text())
    assert "choose and revise your investigative theory" in role


def test_hunter_recon_context_rotation_keeps_evidence_and_ownership():
    text = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    dispatch = _skn((ROOT / "skills/bunny/references/dispatch.md").read_text())
    for phrase in (
        "second observed compaction", "third observed compaction",
        "fresh hunter or recon worker", "across revivals",
        "separate Attempt stream", "read back the exact pointers",
        "acknowledges", "confirmed exit", "one active controller",
        "does not reset", "missing compaction telemetry",
        "Preassign the successor's agent/run identity",
        "untransferred branches remain private",
        "ACKs its branch ID in the private channel",
        "public evidence-pointer ACK alone does not verify private pickup",
        "delegate immediately changes the ledger owner",
        "delegated but unacknowledged",
        "authorized reclaim path",
        "return its exact private grant",
        "no routine re-provisioning follows a compaction",
        "never pretend a surface ACK grants browser control",
        "do not repeatedly rotate unmeasured replacements",
        "context-rotated successor, preserving the count",
    ):
        assert phrase in text
    assert "compaction count and source" in dispatch
    assert "offhand" in dispatch


def test_blunt_challenge_is_not_followed_by_motivational_disclaimers():
    text = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    assert "Do not append a motivational disclaimer" in text
    assert "internal evidence rule" in text


def test_claude_code_workers_address_main_and_relay_peers():
    # A subagent's SendMessage resolves only "main"; a role or peer name is unreachable.
    dispatch = _skn((ROOT / "skills/bunny/references/dispatch.md").read_text())
    for phrase in ("Under Claude Code, address main", "resolves only main",
                   'Checkpoints: SendMessage to "main"; peer messages go through the coordinator relay',
                   "retries it to main"):
        assert phrase in dispatch
    collaborative = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    assert "under Claude Code a worker's SendMessage reaches only main" in collaborative


def test_coordinator_checks_packet_premises_before_dispatch():
    text = _skn((ROOT / "skills/bunny/references/dispatch.md").read_text())
    section = text.split("## Before dispatch: check the packet's premises", 1)[1].split("## Team communication", 1)[0]
    for phrase in (
        "bbh agents/blockers.py --family <family> --lane <lane> check --program <program>",  # recorded edge deny was dispatched onto
        "Known blockers: none",
        "points at a captured request",  # auth field names were missing
        "field names",
        "agent-readable under email-access-policy",  # mail tests went to an unreadable inbox
        "operator-relayed",
        "Every pointer opened",  # reuse script named by a colliding filename
        "Reuse: line as a repository- or lane-relative path plus a one-line purpose",
        "never a bare filename",
        "test -s <lane>/attempts/runs/<stream-id>/attempts.jsonl",  # mapper stream never written
        "lists an item whose runid, or one of whose sources[].runid values, is the mapper run",
        "skills/chromium-test/scripts/proxystore.py query",
        "handoff is unackable",
        "quotes the status and submission fields verbatim",  # stale finding state relayed
        "me_ledger.py get".replace("_", ""),
        "re-reads that record before acting",
    ):
        assert phrase in section, phrase


def test_shared_fixture_settings_stay_session_scoped():
    # A sibling's ALTER ROLE preload setting locked every lane out at connect time.
    text = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    for phrase in ("Shared fixtures:", "settings at session scope only",
                   "never ALTER ROLE/ALTER DATABASE/ALTER SYSTEM",
                   "reaches every sibling's next connection",
                   "coordinator fixture lease or a per-worker fixture, a revert after use"):
        assert phrase in text, phrase


def test_segment_end_runs_a_names_only_retained_capability_sweep():
    collaborative = _skn((ROOT / "skills/bunny-collaborative/SKILL.md").read_text())
    assert "(references/retained-capability-sweep.md)" in collaborative
    sweep = _skn((ROOT / "skills/bunny-collaborative/references/retained-capability-sweep.md").read_text())
    for phrase in ("rg -l --hidden --binary", "prints paths only", "SQLite stores and other binary files", "X-Amz-Signature=", "--key canonicalroot",
                   "proofs/", "do not edit or delete them in bulk", "his decision",
                   "matched, redacted, kept as proof, and left for the operator", "Never record a value"):
        assert phrase in sweep, phrase
