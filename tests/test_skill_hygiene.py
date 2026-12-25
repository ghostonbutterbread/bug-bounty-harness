"""Structural guards for the skill corpus.

These assert shape rather than wording, so a rewrite that preserves routing
does not need a test edit. They are the counterpart to the ~555 prose-fragment
assertions elsewhere in this suite: those pin specific sentences, many of which
encode safety boundaries and are deliberate. Nothing here replaces them.

The size guard is a ratchet: it records the current worst case and fails only
on regression, so the corpus can shrink but not grow.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SKILLS = ROOT / "skills"
BUDGET = Path(__file__).with_name("skill_size_budget.json")

SKILL_FILES = sorted(p for p in SKILLS.glob("*/SKILL.md"))
NAMES = {p.parent.name for p in SKILL_FILES}
CLASS_SKILLS = ROOT / "agents" / "class-skills.json"

# Skills owned outside this tree. Add a name only when it is genuinely owned elsewhere.
EXTERNAL_SKILLS = {
    # AI Policies repository
    "general-security-testing-policy", "live-testing-policy", "program-testing-policy",
    "bug-bounty-approach", "browser-session-policy", "attempt-recording-policy",
    "injection-testing-policy", "waf-live-policy", "http-status-live-policy",
    "idor-live-policy", "race-live-policy", "payment-testing-policy",
    "account-testing-policy", "email-access-policy", "captcha-policy",
    "hypothesis-live-testing", "hypothesis-expansion-policy", "impact-fit-policy",
    "impact-escalation", "class-derivation-policy", "hunt-orchestration-policy",
    "assumption-testing", "technology-research", "business-logic-modeling",
    "information-disclosure-policy", "electron-live-testing-policy",
    "desktop-mobile-amplifier-policy", "poc-tooling-policy",
    "triager-first-poc-authoring", "recon-corpus-write-policy",
    "bounty-directory-structure-policy", "resource-safety-policy",
    "social-integration-policy", "public-forums", "safe-fetch",
    "proxy-routing-policy", "surface-expansion", "policy-authoring", "cloudflare-waf",
    # installed from other sources
    "bunny-report-and-triage", "hoster-ssh", "script-manager",
    "agent-network", "web-data-source-analysis", "mail", "bitwarden",
    "brainstorm", "second-opinion",
}


def frontmatter(text: str) -> dict[str, str]:
    if not text.startswith("---\n"):
        return {}
    block = text.split("---", 2)[1]
    out = {}
    for line in block.splitlines():
        if ":" in line and not line.startswith(" "):
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip().strip('"')
    return out


def test_every_skill_has_a_name_matching_its_directory():
    """A mismatch makes one of the two invocation paths dead."""
    bad = []
    for p in SKILL_FILES:
        name = frontmatter(p.read_text(encoding="utf-8")).get("name")
        if name != p.parent.name:
            bad.append(f"{p.parent.name}: frontmatter name={name!r}")
    assert not bad, "name/directory mismatch:\n  " + "\n  ".join(bad)


def test_every_skill_has_a_description():
    missing = [p.parent.name for p in SKILL_FILES
               if not frontmatter(p.read_text(encoding="utf-8")).get("description")]
    assert not missing, f"no description (never selected): {missing}"


def test_backticked_skill_references_resolve():
    """A load directive naming a skill that does not exist is a silent no-op.

    Cross-repo policy names and CLI subcommands are excluded by EXTERNAL_SKILLS;
    add to it only when the name is genuinely owned elsewhere.
    """
    dangling: dict[str, set[str]] = {}
    for p in SKILL_FILES:
        text = p.read_text(encoding="utf-8")
        for m in re.finditer(r"load `(/?[a-z][a-z0-9-]{3,})`", text, re.I):
            ref = m.group(1).lstrip("/")
            if ref in NAMES or ref in EXTERNAL_SKILLS or ref == p.parent.name:
                continue
            dangling.setdefault(p.parent.name, set()).add(ref)
    assert not dangling, "load directives naming no known skill:\n  " + "\n  ".join(
        f"{k}: {sorted(v)}" for k, v in sorted(dangling.items()))


def test_class_skill_table_names_resolve():
    """Bunny packets load the class sets in agents/class-skills.json; a dangling name is a silent no-op."""
    classes = json.loads(CLASS_SKILLS.read_text(encoding="utf-8"))["classes"]
    dangling, owners = [], {}
    for name, spec in classes.items():
        assert spec.get("technique") or spec.get("policy"), f"{name}: names no policy or technique"
        for key in ("lanes", "situational"):
            assert all(isinstance(v, str) and v for v in spec.get(key, {}).values()), f"{name}.{key}: needs a 'when'"
        for key in ("policy", "technique", "lanes", "situational", "escalation"):
            dangling += [f"{name}.{key}: {skill}" for skill in spec.get(key, [])
                         if skill not in NAMES and skill not in EXTERNAL_SKILLS]
        assert "impact-escalation" in spec.get("escalation", []), f"{name}: escalation lacks impact-escalation"
        for label in [name, *spec.get("aliases", [])]:
            assert owners.setdefault(label, name) == name, f"alias {label!r} belongs to {owners[label]} and {name}"
    assert not dangling, "class-skills.json names no known skill:\n  " + "\n  ".join(dangling)


def test_reference_paths_resolve():
    """Resolve locally, then anywhere under skills/, per the owner-attributed
    convention ("load Hunter Loop's `references/x.md`")."""
    # owned by general-security-testing-policy in the AI Policies repository and
    # cited here by owner name, so they cannot resolve inside this tree
    cross_repo = {
        "references/testing-posture.md",
        "references/opening-and-knowledge.md",
        "references/obstacle-classification.md",
        "references/finding-capture-and-goal-mode.md",
        "references/conclusion-provenance.md",
        "references/boundaries.md",
        "references/rate-and-evidence.md",
        "references/permission-decision-log.md",
        "references/safety-incident-response.md",
        "references/operating-details.md",
        "references/authenticated-coverage.md",
        "references/status-cards.md",
    }
    bad = []
    for p in sorted(SKILLS.rglob("*.md")):
        text = p.read_text(encoding="utf-8", errors="replace")
        for ref in re.findall(r"`(references/[^`\s<]+\.md)`", text):
            if ref in cross_repo:
                continue
            if (p.parent / ref).is_file() or list(SKILLS.glob(f"*/{ref}")):
                continue
            bad.append(f"{p.relative_to(ROOT)}: {ref}")
        for ref in re.findall(r"`(skills/[^`\s<]+\.md)`", text):
            if (ROOT / ref).is_file() or "Supersedes" in text:
                continue
            bad.append(f"{p.relative_to(ROOT)}: {ref}")
    assert not bad, "unresolvable reference paths:\n  " + "\n  ".join(bad)


def test_a_skill_cites_its_own_references_from_its_own_folder():
    """An agent reads a skill from a target lane, where ``skills/<name>/references/x.md`` doesn't exist.

    Location declarations keep the full path. ``js`` says its paths start at the BBH root, and
    ``xss/references/waf-evasion.md`` has its wording pinned by agents/test_xss_waf_adaptive_skill.py.
    """
    allowed = {"js/SKILL.md", "xss/references/waf-evasion.md"}
    bad = []
    for p in sorted(SKILLS.rglob("*.md")):
        rel = p.relative_to(SKILLS)
        own = f"skills/{rel.parts[0]}/references/"
        bad += [f"{rel}:{number}" for number, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1)
                if re.search(rf"{re.escape(own)}[^`\s]+\.md", line) and rel.as_posix() not in allowed
                and not re.search(r"canonical path:|supersedes", line, re.I)]
    assert not bad, "cite as references/<file>.md:\n  " + "\n  ".join(bad)


# A reference nothing points at is invisible in practice: agents reach one only by
# following a pointer from SKILL.md, or from another reference they already loaded.
# test_reference_paths_resolve checks that a cited path exists; this checks the
# other direction, that an existing file is cited from somewhere reachable.
UNLINKED_BY_DESIGN = {
    # Deprecated redirect stub, deliberately unreferenced so nothing routes back to it.
    "huge-ingest/references/bounty-storage-lanes.md",
}


def test_every_reference_is_reachable_from_its_skill():
    """Walk SKILL.md -> references -> their references; nothing may be stranded.

    The corpus uses a two-tier shape on purpose (SKILL.md names a topic
    reference, the topic reference names its leaves), so reachability is
    transitive rather than a flat "must appear in SKILL.md" rule.
    """
    stranded = []
    for skill in sorted(SKILLS.iterdir()):
        entry = skill / "SKILL.md"
        if not entry.is_file():
            continue
        refs = {p.relative_to(skill).as_posix(): p
                for p in skill.rglob("references/**/*.md")}
        if not refs:
            continue
        seen: set[str] = set()
        frontier = [entry]
        while frontier:
            text = frontier.pop().read_text(encoding="utf-8", errors="replace")
            for rel, path in refs.items():
                if rel in seen:
                    continue
                leaf = Path(rel).name
                if rel in text or f"/{leaf}" in text or f"`{leaf}`" in text:
                    seen.add(rel)
                    frontier.append(path)
        stranded += [f"{skill.name}/{rel}" for rel in sorted(set(refs) - seen)
                     if f"{skill.name}/{rel}" not in UNLINKED_BY_DESIGN]
    assert not stranded, (
        "reference files no loaded path points at, so no agent will open them; "
        "cite each from its SKILL.md or from a reference that is itself "
        "reachable:\n  " + "\n  ".join(stranded))


# Guidance that hardcodes one machine's home breaks on every other host, and
# policy-authoring makes portable paths an explicit authoring boundary. Cite a
# documented variable (HARNESS_SHARED_BASE, HARNESS_WORDLISTS), a home-anchored
# path, or the command that prints a concrete root -- for storage that is
# `bbh agents/storage_resolver.py <program> --lane <lane>`.
MACHINE_HOME = re.compile(r"/home/[a-z][a-z0-9_-]*/")
# Empty on purpose: the corpus is clean. A remote host's own layout is written
# as "<hoster-home>/..." (a placeholder the agent substitutes), "~" where a
# remote shell expands it, or "$HOME" inside a command that runs there.
MACHINE_HOME_ALLOWED: set[str] = set()


def test_skill_docs_do_not_hardcode_one_machines_home():
    offenders = []
    for p in sorted(SKILLS.rglob("*.md")):
        rel = p.relative_to(SKILLS).as_posix()
        if rel in MACHINE_HOME_ALLOWED:
            continue
        for number, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if MACHINE_HOME.search(line):
                offenders.append(f"{rel}:{number}: {line.strip()[:90]}")
    assert not offenders, (
        "skill docs pin one machine's home; use a documented variable, a "
        "home-anchored path, or the resolver command:\n  " + "\n  ".join(offenders))


# `python3 -m pytest` runs whatever ambient interpreter is first on PATH, which
# on Hoster and in Hermes has no pytest or bounty_core. Skill docs name the
# checkout interpreter: `.venv/bin/python -m pytest` or the `uv run --python
# .venv/bin/python --with pytest python -m pytest` form.
BARE_PYTEST = re.compile(r"(?<![\w/.-])python3? -m pytest")


def test_skill_docs_do_not_run_pytest_with_the_ambient_python():
    offenders = []
    for p in sorted(SKILLS.rglob("*.md")):
        for number, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if BARE_PYTEST.search(line) and "uv " not in line:
                offenders.append(f"{p.relative_to(SKILLS).as_posix()}:{number}: {line.strip()[:90]}")
    assert not offenders, (
        "skill docs run pytest with the ambient python; use .venv/bin/python -m pytest "
        "or uv run --python .venv/bin/python --with pytest python -m pytest:\n  "
        + "\n  ".join(offenders))


# Evidence, notes and findings go to their owning stores (data-store-guidance):
# Attempts, MapStore, Bounty Notes, Program Docs, the ledger. A SKILL.md that tells
# agents to write under a legacy `<program>/ghost/<class>/` directory splits
# evidence away from them. Allowed only where the text documents something other
# than an agent write destination.
LEGACY_GHOST_PATH = re.compile(r"/ghost/")
LEGACY_GHOST_ALLOWED = {
    # Reads a legacy directory for compatibility; new contracts go to the resolved lane.
    "analyze-endpoint",
    # Documents where agents/retard_collaboration.py itself writes its output.
    "retard_collaboration",
}


def test_skills_do_not_route_writes_to_legacy_ghost_paths():
    offenders = []
    for p in SKILL_FILES:
        if p.parent.name in LEGACY_GHOST_ALLOWED:
            continue
        for number, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if LEGACY_GHOST_PATH.search(line):
                offenders.append(f"{p.parent.name}:{number}: {line.strip()[:90]}")
    assert not offenders, (
        "SKILL.md routes evidence to a legacy ghost/ path; use the owning store from "
        "data-store-guidance (Attempts, /map-store, /bounty-notes, /docs, /ledger):\n  "
        + "\n  ".join(offenders))


def test_playbook_citations_carry_the_resolver():
    """A repo-root `prompts/x.md` does not resolve from an agent's cwd, which is a
    target lane -- the read fails and the agent proceeds without the playbook.

    `bbh --print-command <repo-relative-path>` resolves it from the selected
    checkout, so a skill that cites a playbook must also name that command. The
    whole SKILL.md is in context when the Skill tool loads it, so one mention per
    skill reaches every citation in it; this does not require one per reference.
    """
    bad = []
    for p in sorted(SKILLS.glob("*/SKILL.md")):
        text = p.read_text(encoding="utf-8", errors="replace")
        if not re.search(r"`prompts/[a-z0-9][a-z0-9-]*\.md`", text):
            continue
        if "Supersedes" in text:
            continue
        if "bbh --print-command" not in text:
            bad.append(str(p.relative_to(ROOT)))
    assert not bad, (
        "skill cites a playbook by repo-root path but never names the resolver;\n"
        "add `bbh --print-command` at the citation:\n  " + "\n  ".join(bad)
    )


def test_skill_size_does_not_regress():
    """Ratchet: SKILL.md may shrink, not grow past its recorded worst case.

    Regenerate deliberately with:
        python -c "import json,pathlib;p=pathlib.Path('skills');\
print(json.dumps({q.parent.name:len(q.read_text().splitlines()) \
for q in sorted(p.glob('*/SKILL.md'))},indent=2))" > tests/skill_size_budget.json
    """
    if not BUDGET.is_file():
        pytest.skip("no recorded budget yet")
    budget = json.loads(BUDGET.read_text())
    grew = []
    for p in SKILL_FILES:
        name = p.parent.name
        now = len(p.read_text(encoding="utf-8").splitlines())
        cap = budget.get(name)
        if cap is not None and now > cap:
            grew.append(f"{name}: {now} lines, budget {cap}")
    assert not grew, (
        "SKILL.md grew past its budget; move depth into references/ or update "
        "tests/skill_size_budget.json deliberately:\n  " + "\n  ".join(grew))


def test_no_two_skills_share_a_near_identical_trigger():
    """Two skills whose descriptions are near-duplicates will mis-select."""
    def toks(s: str) -> set[str]:
        stop = {"use","when","the","a","an","and","or","for","to","of","in","on",
                "with","that","this","its","it","is","are","be","from","into","by"}
        return {w for w in re.findall(r"[a-z][a-z-]{2,}", s.lower())} - stop

    descs = {p.parent.name: frontmatter(p.read_text(encoding="utf-8")).get("description", "")
             for p in SKILL_FILES}
    names = sorted(descs)
    collisions = []
    for i, a in enumerate(names):
        ta = toks(descs[a])
        if len(ta) < 5:
            continue
        for b in names[i + 1:]:
            tb = toks(descs[b])
            if len(tb) < 5:
                continue
            j = len(ta & tb) / len(ta | tb)
            if j >= 0.60:
                collisions.append(f"{a} / {b}: jaccard {j:.2f}")
    assert not collisions, (
        "descriptions too similar to select between:\n  " + "\n  ".join(collisions))


# Each skill links back near its top to the policy it belongs to, worded by kind
# (policy-authoring, "Policy links in the opening"). The AI Policies lint checks
# the policy side.
#
# Pair: the rules for this skill's own activity; load them now.
TECHNIQUE_POLICY_PAIRS = {
    "payment-testing": ["payment-testing-policy"],
    "waf": ["waf-live-policy"],
    "idor": ["idor-live-policy"],
    "access-control": ["idor-live-policy"],
    "electron": ["electron-live-testing-policy"],
    "race": ["race-live-policy"],
    **{name: ["injection-testing-policy"] for name in ("xss", "sqli", "ssrf", "lfi", "ssti", "rce")},
    "credential-exposure-validation": ["information-disclosure-policy"],
    "403": ["http-status-live-policy"],
    "business-logic": ["business-logic-modeling"],
}
# Policy: a tool, store, or mode loads the policy that decides when and how it is used.
SKILL_OWNING_POLICY = {
    "account-management": ["account-testing-policy"],
    "account-registry": ["account-testing-policy"],
    "url-ingest": ["recon-corpus-write-policy"],
    "public-artifacts": ["public-forums"],
    "chromium-test": ["browser-session-policy"],
    "live-map": ["browser-session-policy"],
    "agent-proxy": ["proxy-routing-policy"],
    "pwnfox": ["proxy-routing-policy"],
    "caido": ["proxy-routing-policy"],
    "pullscope": ["program-testing-policy"],
    "temporary-email": ["email-access-policy"],
    "mullvad": ["captcha-policy"],
    "nebula-browser-lane": ["captcha-policy"],
    "chromium-handoff": ["captcha-policy"],
    "bunny": ["hunt-orchestration-policy"],
    "hunter-loop": ["hunt-orchestration-policy"],
    "vulnerability-patch-research": ["technology-research"],
    "agent-audit": ["attempt-recording-policy"],
}
# Next: a policy that applies after this skill's work, at a named moment.
SKILL_NEXT_POLICY = {
    "electron": ["desktop-mobile-amplifier-policy"],
    "android-adb": ["desktop-mobile-amplifier-policy"],
    "apk-testing": ["desktop-mobile-amplifier-policy"],
}
PAIR_OPENING_LINES = 40
LOAD_POLICY = r"(load|read)\b[^.;]*`/?{policy}`"
NEXT_POLICY = r"(before|after|once|when)\b[^.;]*load\b[^.;]*`/?{policy}`"


def _opening_paragraphs(skill: str) -> list[str]:
    path = SKILLS / skill / "SKILL.md"
    assert path.is_file(), f"linked skill is gone: {skill}"
    lines = path.read_text(encoding="utf-8").splitlines()[:PAIR_OPENING_LINES]
    return re.split(r"\n\s*\n", "\n".join(lines))


def _missing_links(table: dict[str, list[str]], pattern: str, *, pair_label_ok: bool) -> list[str]:
    missing = []
    for skill, policies in sorted(table.items()):
        paragraphs = _opening_paragraphs(skill)
        for policy in policies:
            rx = re.compile(pattern.format(policy=re.escape(policy)), re.I | re.S)
            hits = [part for part in paragraphs if rx.search(part)]
            if not hits:
                missing.append(f"{skill} -> {policy}")
            elif not pair_label_ok and all("**Pair:**" in part for part in hits):
                missing.append(f"{skill} -> {policy} (labelled **Pair:**, but it is not a pair)")
    return missing


def test_technique_skills_tell_agents_to_load_their_policy_in_the_opening():
    """A Pair line that only names the policy was skipped in the Juice Shop lab run."""
    missing = _missing_links(TECHNIQUE_POLICY_PAIRS, LOAD_POLICY, pair_label_ok=True)
    assert not missing, (
        f"technique skill does not tell agents to load its policy in its first "
        f"{PAIR_OPENING_LINES} lines:\n  " + "\n  ".join(missing))


def test_tools_and_stores_tell_agents_to_load_their_owning_policy():
    missing = _missing_links(SKILL_OWNING_POLICY, LOAD_POLICY, pair_label_ok=False)
    assert not missing, (
        f"skill does not tell agents to load the policy that owns it (as **Policy:**) in its first "
        f"{PAIR_OPENING_LINES} lines:\n  " + "\n  ".join(missing))


def test_next_policies_are_loaded_at_a_named_moment():
    missing = _missing_links(SKILL_NEXT_POLICY, NEXT_POLICY, pair_label_ok=False)
    assert not missing, (
        f"skill does not say when to load its next policy in its first "
        f"{PAIR_OPENING_LINES} lines:\n  " + "\n  ".join(missing))


DESCRIPTION_MAX_CHARS = 120  # omp shows <=100 verbatim; policy-authoring caps at 120


def test_descriptions_fit_the_discovery_limit():
    """omp rewrites a description over 100 characters; Claude drops long ones first."""
    long = []
    for p in SKILL_FILES:
        description = " ".join(frontmatter(p.read_text(encoding="utf-8")).get("description", "").split())
        if len(description) > DESCRIPTION_MAX_CHARS:
            long.append(f"{p.parent.name}: {len(description)} characters")
    assert not long, (
        f"descriptions over {DESCRIPTION_MAX_CHARS} characters (aim for 100):\n  " + "\n  ".join(long))
