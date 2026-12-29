#!/usr/bin/env python3
"""Create explicit, policy-neutral routing briefs for `/goal` bug-bounty runs.

This utility does not contact targets, choose payloads, or launch agents. It
classifies an explicitly requested goal and writes the small routing state that
an orchestrator or agent can use to select existing BBH skills and artifacts.

Examples:
    bbh scripts/goal_router.py plan --program example --objective "Find a new vulnerability"
    bbh scripts/goal_router.py init --program example --objective "Assess XSS in preview" \
        --class xss --url https://app.example/preview --run-dir /tmp/example-goal
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents.coverage_store import FileLock
from agents.storage_resolver import normalize_family, normalize_lane
from agents.surface_coverage import SurfaceCoverageStore, _plain, _prose


MODES = {
    "broad-program",
    "focused-surface",
    "technology-review",
    "continuation",
    "revalidation",
}
REVALIDATION_WORDS = ("retest", "revalidate", "revalidation", "repass", "old issue", "old lead", "previously tested")
CONTINUATION_WORDS = ("continue", "resume", "warm lead", "hot lead", "roadblock", "stuck")
TECHNOLOGY_WORDS = (
    "technology",
    "implementation",
    "library",
    "framework",
    "dompurify",
    "sanitizer",
    "parser",
    "render path",
    "source code",
    "javascript",
)
# An objective that asks for a vulnerability is a hunt, whatever library or old work it also mentions.
HUNT = re.compile(
    r"\bhunt(?:ing)?\b|\b(?:find|discover|uncover|look for|search for|get|gain|reach|achieve|prove|escalate|exploit|"
    r"test|assess|audit)\b[^.;]*\b(?:vulnerabilit(?:y|ies)|vulns?|bugs?|xss|ato|account takeover|idor|bola|ssrf|ssti|"
    r"sqli|sql injection|csrf|lfi|xxe|rce|race condition|access control)\b"
)
SKIPPED = re.compile(
    r"\b(?:skip(?:ping)?|avoid(?:ing)?|ignor(?:e|ing)|exclud(?:e|ing)|except|without|not|don't|never|instead of|"
    r"rather than)\b[^.;,:]*"
)
CLASS_SKILLS = {
    "access-control": "access-control",
    "ai": "ai-tester",
    "ai-security": "ai-tester",
    "auth": "ato",
    "csrf": "csrf",
    "dom-xss": "dom-xss",
    "idor": "idor",
    "lfi": "lfi",
    "race": "race",
    "ssrf": "ssrf",
    "ssti": "ssti",
    "sqli": "sqli",
    "xss": "xss",
}
BASE_SKILLS = ["bug-goals", "general-security-testing-policy", "live-testing-policy", "coverage"]
RETRIEVAL_CAPABILITIES = [
    "map-store-target-facts",
    "research-map",
    "preview-mcp",
    "official-docs-and-source",
    "independent-web-research",
]


def iso_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def normalized(text: str | None) -> str:
    return re.sub(r"\s+", " ", (text or "").lower()).strip()


def contains_any(text: str, terms: tuple[str, ...]) -> bool:
    return any(term in text for term in terms)


def classify_goal(*, objective: str, url: str | None = None, vulnerability_class: str | None = None) -> str:
    """Classify only an explicit `/goal`; normal agent work never calls this.

    Revalidation and technology review drop the lead backlog and the done-gate, so a
    hunt never lands there: what it says to skip is not its goal, and when it both
    hunts and retests, the one named first is the goal.
    """
    goal = SKIPPED.sub(" ", normalized(objective))
    hunt = HUNT.search(goal)
    text = " ".join((goal, normalized(url), normalized(vulnerability_class)))
    retest = min((text.find(word) for word in REVALIDATION_WORDS if word in text), default=None)
    if retest is not None and not (hunt and hunt.start() < retest):
        return "revalidation"
    if contains_any(text, CONTINUATION_WORDS):
        return "continuation"
    if contains_any(text, TECHNOLOGY_WORDS) and not vulnerability_class and not hunt:
        return "technology-review"
    if url or vulnerability_class:
        return "focused-surface"
    return "broad-program"


def unique(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def mode_skills(mode: str, vulnerability_class: str | None) -> list[str]:
    if mode == "broad-program":
        skills = BASE_SKILLS + [
            "hunter-loop",
            "hunt-orchestration-policy",
            "recon",
            "live-map",
            "hunter-memory",
            "hypothesis-expansion-policy",
        ]
    elif mode == "focused-surface":
        skills = BASE_SKILLS + ["live-map", "hunter-memory", "hypothesis-expansion-policy"]
    elif mode == "technology-review":
        skills = BASE_SKILLS + ["js", "live-map", "hypothesis-expansion-policy"]
    elif mode == "continuation":
        skills = BASE_SKILLS + ["hunter-memory", "map-store", "hypothesis-expansion-policy"]
    elif mode == "revalidation":
        skills = BASE_SKILLS + ["map-store", "hunter-memory"]
    else:
        raise ValueError(f"unknown goal mode: {mode}")
    class_skill = CLASS_SKILLS.get(normalized(vulnerability_class))
    return unique(skills + ([class_skill] if class_skill else []))


LEAD_BACKLOG_POLICY = {
    "broad-program": "ranked-leads-worked-first",
    "focused-surface": "ranked-leads-worked-first",
    "continuation": "ranked-leads-worked-first",
}
UNLOCKED_GADGET_STEP = (
    "Work the plan's unlocked_gadgets first, before close-to-bug gadgets and the lead backlog: each waiting "
    "gadget has something we already have feeding a needed capability (a gadget, a finding:<FID> or a bypassed "
    "control:<id>). Re-observe every step on the live app, confirm the matched grants/requires in the real actor, "
    "origin and consumer, and prove the joined chain end to end; a word match is a candidate, not proof. Record "
    "the outcome with map_store.py chain-result (proven, or dead with what would reopen it) so the next run does "
    "not redo it. A folded entry is several guesses that share one missing host: settle that host first, and "
    "never work its chains one by one."
)
LEAD_BACKLOG_STEP = (
    "After the plan's unlocked_gadgets and close-to-bug gadgets, work its ranked lead backlog: re-observe each "
    "lead's surface on the live app and send its recorded next discriminator (or record why it was not sent), "
    "then take the live-map handoff for each worked lead's class, then map fresh surface; a lead is worked, "
    "never only read."
)


def collect_lead_backlog(*, program: str, vulnerability_class: str | None = None, url: str | None = None,
                         root: Path | None = None, family: str = "web_bounty", lane: str = "web",
                         limit: int = 10) -> dict[str, Any]:
    """Ranked public leads the run works first. Reads MapStore only; never contacts a target."""
    from urllib.parse import urlsplit

    from agents.leads import class_of, impact_of, open_leads
    from agents.map_store import MapStore
    vuln_class = normalized(vulnerability_class) or ""
    host = urlsplit(url if "://" in url else "//" + url).netloc.lower() if url else ""
    try:
        store = MapStore(program, family=family, lane=lane, root=root, create=False)
        leads = open_leads(store, vuln_class)
        if host:  # a focused goal works only the backlog that touches its named surface's host
            leads = [entry for entry in leads if urlsplit(str(entry.get("url", ""))).netloc.lower() == host]
    except Exception as exc:  # the plan must still print when the lead store is unavailable
        return {"applicable": True, "total_open": 0, "shown": [], "limit": limit,
                "unavailable": f"{type(exc).__name__}: {exc}"[:200]}
    return {
        "applicable": True,
        "total_open": len(leads),
        "limit": limit,
        "scope": {"class": vuln_class or "all", "host": host or "all", "family": family, "lane": lane},
        "shown": [
            {"status": entry.get("status"), "class": class_of(entry, vuln_class), "impact": impact_of(entry),
             "surface": entry.get("surface", ""), "url": entry.get("url", ""), "title": entry.get("title", ""),
             "lead_id": entry.get("path", "")}
            for entry in leads[:limit]
        ],
        "order": "active before candidate before needs_recheck; impact high, medium, untagged, low",
        "how_to_work": (
            "Re-observe the surface on the live app, send the lead's recorded next discriminator or record why it "
            "was not sent, and give the lead a /leads disposition before the run ends; a needs_recheck lead is "
            "operator-blocked: check its wake condition and reopen it only if the prerequisite is now met. "
            "bbh agents/leads.py search --program <program> --rank prints the full ranked list."
        ),
    }


CLOSE_TAG = "close-to-bug"
CLOSE_GADGET_STEP = (
    "After the plan's unlocked_gadgets, work its close-to-bug gadgets before the lead backlog: re-observe each "
    "on the live app, run its remaining link's test, and close it out as close_gadgets.how_to_work says before "
    "the run ends."
)
# A finding ID in this harness is "D" plus digits, so a gadget whose own title leads with one
# has already been promoted into a finding and is no longer one link from a bug.
PROMOTED_TITLE = re.compile(r"^\s*(D\d+)\b", re.IGNORECASE)
PROMOTED_TAG = re.compile(r"^finding-(linked|d\d+)$", re.IGNORECASE)


def _close_tag_event(entry: dict[str, Any]) -> dict[str, Any]:
    """The latest in-place change that added close-to-bug; empty when it was set by a write."""
    for event in reversed(entry.get("tag_history") or []):
        if isinstance(event, dict) and CLOSE_TAG in (event.get("added") or []):
            return event
    return {}


def _days_since(stamp: str) -> int | None:
    try:
        then = datetime.fromisoformat(stamp.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return max(0, (datetime.now(timezone.utc) - then).days)


def collect_close_gadgets(*, program: str, vulnerability_class: str | None = None, url: str | None = None,
                          root: Path | None = None, family: str = "web_bounty", lane: str = "web",
                          limit: int = 10) -> dict[str, Any]:
    """Gadgets tagged close-to-bug, oldest tag first. Reads MapStore only; never contacts a target.

    A focused goal keeps those filed under its class (MapStore surface or a tag) or on its host,
    like the lead backlog. Entries carrying the tag without ``gadget`` are listed as drift.
    """
    from urllib.parse import urlsplit

    from agents.map_store import MapStore, UNTRIED_LINE
    vuln_class = normalized(vulnerability_class) or ""
    host = urlsplit(url if "://" in url else "//" + url).netloc.lower() if url else ""
    try:
        store = MapStore(program, family=family, lane=lane, root=root, create=False)
        tagged = store.query(tags=[CLOSE_TAG])
    except Exception as exc:  # the plan must still print when MapStore is unavailable
        return {"applicable": True, "total": 0, "shown": [], "not_gadget": [], "promoted": [],
                "limit": limit, "unavailable": f"{type(exc).__name__}: {exc}"[:200]}

    def tags_of(entry: dict[str, Any]) -> set[str]:
        return {normalized(str(tag)) for tag in entry.get("tags", [])}

    if vuln_class:
        tagged = [e for e in tagged if vuln_class == normalized(e.get("surface")) or vuln_class in tags_of(e)]
    if host:
        tagged = [e for e in tagged if urlsplit(str(e.get("url", ""))).netloc.lower() == host]

    def promoted_by(entry: dict[str, Any]) -> str:
        """Why this entry is already a finding, or empty when it is still one link away."""
        for tag in entry.get("tags", []):
            if PROMOTED_TAG.match(str(tag).strip()):
                return f"tagged {str(tag).strip()}"
        match = PROMOTED_TITLE.match(str(entry.get("title", "")))
        return f"title names finding {match.group(1).upper()}" if match else ""

    rows, promoted = [], []
    for entry in tagged:
        if "gadget" not in tags_of(entry):
            continue
        reason = promoted_by(entry)
        if reason:
            promoted.append({"path": entry.get("path", ""), "title": entry.get("title", ""),
                             "promoted_by": reason})
            continue
        event = _close_tag_event(entry)
        tagged_at = str(event.get("timestamp") or entry.get("timestamp") or "")
        remaining = str(event.get("reason") or "")
        if not remaining:
            match = UNTRIED_LINE.search(store.read_obs(str(entry.get("path", ""))) or "")
            remaining = match.group(1).strip() if match else ""
        rows.append({
            "class": entry.get("surface", ""), "status": entry.get("status", ""), "url": entry.get("url", ""),
            "title": entry.get("title", ""), "gadget_path": entry.get("path", ""), "tagged_at": tagged_at,
            "days_tagged": _days_since(tagged_at), "remaining_link": remaining[:400],
            **{key: entry[key] for key in ("needs", "gives") if entry.get(key)},
        })
    rows.sort(key=lambda row: row["tagged_at"])
    return {
        "applicable": True,
        "total": len(rows),
        "limit": limit,
        "scope": {"class": vuln_class or "all", "host": host or "all", "family": family, "lane": lane},
        "shown": rows[:limit],
        "order": "oldest tag first",
        "not_gadget": [
            {"path": e.get("path", ""), "title": e.get("title", "")}
            for e in tagged if "gadget" not in tags_of(e)
        ],
        "promoted": promoted,
        "how_to_work": (
            "Work these before the lead backlog. Re-observe the gadget on the live app first; if it no longer "
            "reproduces, mark it needs_recheck (map_store.py update-status) with what changed and remove the tag. "
            "Then run the remaining link's test. Negative: rewrite the gadget's promotion record with the result; "
            "the rewrite drops the tag unless you pass it again. Positive: get it verified and record the finding, "
            "then remove the tag (map_store.py tag --remove close-to-bug). Not runnable this run: leave the tag and "
            "say why in the handoff. No remaining link recorded: read the gadget and write its promotion record first. "
            "A not_gadget entry carries the tag without the gadget tag, so the board skips it: rewrite it as a gadget "
            "or remove the tag. A promoted entry already became a finding and the tag outlived it: remove the tag "
            "(map_store.py tag --remove close-to-bug) rather than reworking submitted work."
        ),
    }


def collect_unlocked_gadgets(*, program: str, vulnerability_class: str | None = None, url: str | None = None,
                             root: Path | None = None, family: str = "web_bounty", lane: str = "web",
                             limit: int = 10) -> dict[str, Any]:
    """Complete gadget chains whose needed capabilities are supplied. Reads MapStore only."""
    from urllib.parse import urlsplit

    from agents.gadget_chain import class_filter_value, fold_guesses
    from agents.map_store import MapStore, door_line
    vuln_class = normalized(vulnerability_class) or ""
    host = (urlsplit(url if "://" in url else "//" + url).hostname or "").lower() if url else ""
    try:
        store = MapStore(program, family=family, lane=lane, root=root, create=False)
        rows = store.unlocked_chains(vuln_class=vuln_class or None, host=host or None)
    except Exception as exc:
        return {"applicable": True, "total": 0, "limit": limit, "shown": [],
                "scope": {"class": class_filter_value(vuln_class) or "", "host": host or "all",
                          "family": family, "lane": lane},
                "unavailable": f"{type(exc).__name__}: {exc}"[:200]}
    listed, folded = fold_guesses(rows)
    compact = []
    for row in listed[:limit]:
        compact.append({
            "class": row.get("surface", ""),
            "classes": row.get("classes", []),
            "status": row.get("status", ""),
            "url": row.get("url", ""),
            "title": row.get("title", ""),
            "headline": row.get("headline", ""),
            "gadget_path": row.get("path", ""),
            "needs": row.get("needs", []),
            "gives": row.get("gives", []),
            "adds": row.get("gain", []),
            "host_confirmed": bool(row.get("host_confirmed")),
            "suppliers": row.get("suppliers", []),
            "chain": [step["path"] for step in row.get("steps", [])] + [row.get("path", "")],
            **({"ruled_out_before": row["ruled_out_before"]} if row.get("ruled_out_before") else {}),
        })
    return {
        "applicable": True,
        "total": len(rows),
        "limit": limit,
        "scope": {"class": class_filter_value(vuln_class) or "", "host": host or "all",
                  "family": family, "lane": lane},
        "at_a_glance": [door_line(number, row) for number, row in enumerate(listed[:limit], 1)],
        "shown": compact,
        "folded": [{**{key: card[key] for key in ("path", "title", "terms", "why")}, "chains": len(card["chains"])}
                   for card in folded[:3]],
        "order": "host-confirmed first, then best payoff, shortest chain, newest supplier",
        "how_to_work": UNLOCKED_GADGET_STEP,
    }


def work_first_plan(plan: dict[str, Any]) -> dict[str, Any]:
    """The plan as printed: what to work first on top, then every field in name order.

    A plan runs to 45 KB and agents read it through ``head``, which used to end
    before the unlocked chains.
    """
    unlocked, close, leads = (plan.get(key) or {} for key in ("unlocked_gadgets", "close_gadgets", "leads_backlog"))
    first: dict[str, Any] = {}
    if unlocked.get("applicable"):
        first["work_first"] = {
            "1_unlocked_gadgets": unlocked.get("at_a_glance") or [unlocked.get("unavailable") or "none"],
            "2_close_gadgets": [row.get("title", "") for row in close.get("shown") or []] or ["none"],
            "3_leads_backlog": f"{len(leads.get('shown') or [])} ranked leads below",
        }
    return {**first, **json.loads(json.dumps(plan, sort_keys=True))}


def build_plan(*, program: str, objective: str, url: str | None = None, vulnerability_class: str | None = None,
               lead_root: Path | None = None, lead_family: str = "web_bounty",
               lead_lane: str = "web") -> dict[str, Any]:
    if not program.strip():
        raise ValueError("program is required")
    if not objective.strip():
        raise ValueError("objective is required")
    mode = classify_goal(objective=objective, url=url, vulnerability_class=vulnerability_class)
    artifact_kind = "hunter-loop" if mode == "broad-program" else "attempts"
    if mode == "continuation":
        artifact_kind = "hunter-memory"
    if mode == "revalidation":
        artifact_kind = "revalidation"
    return {
        "program": program.strip(),
        "objective": objective.strip(),
        "url": url.strip() if url else None,
        "vulnerability_class": normalized(vulnerability_class) or None,
        "mode": mode,
        "skills": mode_skills(mode, vulnerability_class),
        "capabilities": RETRIEVAL_CAPABILITIES,
        "run_artifact_kind": artifact_kind,
        "historical_material": "primary" if mode == "revalidation" else "targeted-after-fresh-observation",
        "lead_backlog_policy": LEAD_BACKLOG_POLICY.get(mode, "not-applicable"),
        "unlocked_gadgets": (
            collect_unlocked_gadgets(program=program.strip(), vulnerability_class=vulnerability_class, url=url,
                                     root=lead_root, family=lead_family, lane=lead_lane)
            if mode in LEAD_BACKLOG_POLICY else {"applicable": False, "total": 0, "shown": []}
        ),
        "close_gadgets": (
            collect_close_gadgets(program=program.strip(), vulnerability_class=vulnerability_class, url=url,
                                  root=lead_root, family=lead_family, lane=lead_lane)
            if mode in LEAD_BACKLOG_POLICY else {"applicable": False, "total": 0, "shown": [], "not_gadget": []}
        ),
        "leads_backlog": (
            collect_lead_backlog(program=program.strip(), vulnerability_class=vulnerability_class, url=url,
                                 root=lead_root, family=lead_family, lane=lead_lane)
            if mode in LEAD_BACKLOG_POLICY else {"applicable": False, "total_open": 0, "shown": []}
        ),
        "opening_contract": opening_contract(mode),
        "completion_contract": completion_contract(mode),
        "checkpoint_contract": (
            "At a goal pivot and before a negative stop, read the class/lane Coverage brief "
            "and source-attributed surface inventory; choose deepen, explore, map, unblock, "
            "or bounded-stop with named residuals. Before a vulnerability-hunt stop, ask "
            "whether unexamined surface would still move the objective and load the owning "
            "skill named in the completion contract. The parent owns this decision in solo "
            "and coordinated runs. A bounded stop is not goal completion."
        ),
        "research_contract": [
            "Use target observation and internal surface synthesis before broad retrieval when sufficient evidence exists.",
            "MapStore is available but must not be queried until a concrete current surface and decision question exist.",
            "MapStore then answers target-specific facts, tested state, coverage, and durable constraints for that question.",
            "ResearchMap, Preview MCP, official source material, and independent web research provide cited mechanisms or technology understanding, not target facts.",
            "Before closing a plausible line with no next discriminator, use the research escalation appropriate to the observed technology or mechanism.",
            *(["The unlocked chains, close-to-bug gadgets and ranked public lead backlog carried in this plan are the one exception to the query rule: an unlocked chain is worked by proving its supplied link, a gadget is worked by testing its remaining link, a lead is worked through /leads by testing, and none is used in place of observation."] if mode in LEAD_BACKLOG_POLICY else []),
        ],
    }


def opening_contract(mode: str) -> list[str]:
    contracts = {
        "broad-program": [
            "Verify scope and account context.",
            UNLOCKED_GADGET_STEP,
            CLOSE_GADGET_STEP,
            LEAD_BACKLOG_STEP,
            "Perform enough cold recon/live mapping to name meaningful current surfaces and collect fresh observations.",
            "Select one surface plus lens before specialist depth.",
            "Use Hunter Loop as the parent hunt cadence and Hunt Orchestration as an optional coordination overlay.",
            "A strong current signal may be pursued immediately and as deeply as justified; incomplete mapping is not a reason to interrupt it.",
        ],
        "focused-surface": [
            "Verify scope and map the named surface's normal workflow.",
            "Work the plan's unlocked_gadgets, close-to-bug gadgets and ranked leads that touch the named surface first, in that order (re-observe, prove the supplied chain or run the gadget's remaining link or send the lead's recorded next discriminator), then continue the workflow map; one on another class or surface waits for a broad run.",
            "Identify input, transformations, consumers, and impact boundary.",
            "Use class methodology only after the current context is understood.",
        ],
        "technology-review": [
            "Identify the exact implementation, version, configuration, and call sites.",
            "Compare source/runtime behavior with the relevant browser, server, or framework consumer.",
            "Turn implementation understanding into bounded hypotheses.",
        ],
        "continuation": [
            "Read the active Hunter Memory/attempt context and restate the missing chain edge.",
            "Preserve warm/hot continuity and choose a distinct next discriminator.",
            "Once that chain closes or pauses, work the plan's unlocked_gadgets, then its close-to-bug gadgets (re-observe, run the remaining link), then its ranked lead backlog (re-observe, send the recorded next discriminator) before fresh mapping.",
        ],
        "revalidation": [
            "Read prior evidence and current scope/policy before replaying.",
            "Establish a fresh baseline and record changes as current evidence.",
        ],
    }
    return contracts[mode]


HUNT_DONE_SURFACE = [
    "Read pressure state before closing: warm or hot means continue the chain and skip this gate; cold or exhausted makes this gate required.",
    "At cold or exhausted, load the owning skill rather than running a new sweep: surface-expansion for another consumer, API, parameter, or JavaScript corpus; live-map when the runtime map is thin; technology-research when an observed component could change the next decision; bypass when a filter, parser, or access control stopped the path, or waf when that skill's trigger applies; access-control or assumption-testing when an auth, role, or client-claimed rule the goal could depend on is untested.",
    "At cold or exhausted this gate must return either one named direction now under test, or a specific reason each direction is unavailable on this program; no further surface was found is not such a reason, and a packet budget, rotation, or time limit explains a pause rather than a closure.",
    "A goal to find a vulnerability means a new one: a bug already in our ledger or reports when the goal started does not complete it, unless the goal is about that bug.",
    "A find that is likely a duplicate or impractical does not complete the goal: log it, write a quick report, and keep hunting for something more novel (bug-goals, Found a bug? Check whether it ends the goal).",
    "Only verified fulfillment completes the goal; otherwise record a bounded stop with the residual and wake condition. Do not reopen a locally exhausted lane without a new wake condition.",
]


def completion_contract(mode: str) -> list[str]:
    if mode == "broad-program":
        return [
            "Before a broad negative or exhaustion conclusion, ask: is there more to map?",
            "Reconcile unvisited or unexercised normal UI/browser behavior, relevant client or JavaScript capabilities, authorized task-MITM feature traffic, available role/auth states, and material consumer families.",
            "Record unavailable UI, missing access, failed auth recovery, or absent authorized task-MITM traffic as coverage gaps, not evidence of exhaustion.",
            "This reconciliation does not reopen a locally exhausted lane without a new wake condition or interrupt a warm/hot chain.",
            *HUNT_DONE_SURFACE,
        ]
    if mode in {"focused-surface", "continuation"}:
        return list(HUNT_DONE_SURFACE)
    return []


STORAGE_HINT = ("family/lane are storage coordinates (family web_bounty or binaries; lane such as "
                "web or api); put a vulnerability class in --class")


def storage_coordinates(family: str, lane: str) -> tuple[str, str]:
    """Normalize a storage family/lane the way Coverage will, or explain the mistake."""
    try:
        return normalize_family(family), normalize_lane(lane)
    except ValueError as exc:
        raise ValueError(f"{exc}; {STORAGE_HINT}") from exc


def run_directory(value: Path) -> Path:
    """Return an absolute run directory outside this checkout, or refuse."""
    path = value.expanduser()
    if not path.is_absolute():
        raise ValueError(
            f"--run-dir must be an absolute path; {str(value)!r} would resolve against the current "
            "directory. Use the lane's run directory, for example "
            "\"$(bbh agents/storage_resolver.py <program> --lane <lane> --key canonical_root)/_runs/<run-id>\""
        )
    path = path.resolve()
    if path == REPO_ROOT or REPO_ROOT in path.parents:
        raise ValueError(f"--run-dir must not be inside the BBH checkout ({REPO_ROOT}); "
                         "goal state belongs under the program's storage")
    return path


def initialize_run(plan: dict[str, Any], run_dir: Path, *, family: str | None = None,
                   lane: str | None = None) -> Path:
    """Write routing state only; durable app facts belong in existing stores."""
    if bool(family) != bool(lane):
        raise ValueError("family and lane must be supplied together")
    if family and lane:
        # Checkpoints hand these to Coverage as storage coordinates, so a value
        # Coverage rejects would bind a run that can never checkpoint.
        family, lane = storage_coordinates(family, lane)
    run_dir.mkdir(parents=True, exist_ok=True)
    state = {
        "created_at": iso_now(),
        **plan,
        "current_surface": None,
        "current_lens": None,
        "fresh_observations": [],
        "active_hypotheses": [],
        "retrieval_decision": "unselected",
        "retrieval_reason": None,
        "next_discriminator": None,
        "pressure": "cold",
        "checkpoints": [],
    }
    if family and lane:
        state["family"] = family
        state["lane"] = lane
    path = run_dir / "goal-state.json"
    content = json.dumps(state, indent=2, sort_keys=True) + "\n"
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=run_dir,
                                         prefix=".goal-state-", delete=False) as handle:
            temp_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.link(temp_path, path)  # Publish atomically; fail rather than replace an existing run.
    except FileExistsError as exc:
        raise ValueError("goal run already initialized; resume it instead of replacing history") from exc
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
    return path


def record_checkpoint(
    run_dir: Path, *, family: str, lane: str, decision: str, reason: str,
    next_step: str, root: Path | None = None, vulnerability_class: str | None = None,
    host: str | None = None, remaining: list[str] | None = None,
    inventory_refs: list[str] | None = None,
) -> dict[str, Any]:
    """Record a goal-parent decision from existing coverage, never a verdict about a target."""
    state_path = run_dir / "goal-state.json"
    if not state_path.is_file():
        raise ValueError("initialize an explicit goal run before checkpointing")
    state = json.loads(state_path.read_text(encoding="utf-8"))
    family, lane = storage_coordinates(family, lane)
    rebound_from = None
    if state.get("family") or state.get("lane"):
        try:
            bound = storage_coordinates(state.get("family") or "", state.get("lane") or "")
        except ValueError:
            # Before init validated them, a run could be bound to a value no
            # store accepts (a vulnerability class); that binding never named a
            # store, so rebind it to these coordinates instead of wedging the run.
            rebound_from = {"family": state.get("family"), "lane": state.get("lane")}
            state["family"], state["lane"] = bound = family, lane
        if bound != (family, lane):
            raise ValueError("checkpoint family/lane must match the initialized run")
    if decision not in {"deepen", "explore", "map", "unblock", "bounded-stop"}:
        raise ValueError("decision must be deepen, explore, map, unblock, or bounded-stop")
    goal_class = state.get("vulnerability_class")
    class_name = normalized(vulnerability_class) or goal_class
    if goal_class and class_name != goal_class:
        raise ValueError("checkpoint class must match the focused goal class")
    if decision == "bounded-stop" and host:
        raise ValueError("bounded-stop must not hide other hosts behind a host filter")
    if decision == "bounded-stop" and not goal_class and class_name:
        raise ValueError("broad goal bounded-stop must not hide other classes behind a class filter")
    reason = _prose(reason, "reason", required=True)
    next_step = _prose(next_step, "next_step", required=True)
    remaining = [_prose(item, "remaining", required=True) for item in (remaining or [])]
    inventory_refs = [_plain(item, "inventory_ref", required=True) for item in (inventory_refs or [])]
    if decision == "bounded-stop" and not (remaining or inventory_refs):
        raise ValueError("bounded-stop requires remaining unknowns or a checked inventory reference")
    store = SurfaceCoverageStore(state["program"], family=family, lane=lane, root_override=root)
    brief = store.brief(class_name=class_name, host=host, limit=10)
    unfiltered = store.brief(limit=1) if class_name or host else brief
    open_count = sum(brief["counts"].get(status, 0) for status in
                     ("no_assessment", "in_progress", "blocked", "stale"))
    if decision == "bounded-stop" and (open_count or not brief["total"]) and not remaining:
        raise ValueError("bounded-stop requires remaining unknowns for open or missing Coverage")
    unclassified = brief["unclassified_surfaces"]
    if decision == "bounded-stop" and unclassified and not remaining:
        raise ValueError(
            f"bounded-stop requires remaining unknowns: {unclassified} mapped surface(s) have no vulnerability-class "
            f"question, so nobody has decided what to test there. List them with bbh agents/coverage.py brief "
            f"--program {state['program']} --family {family} --lane {lane} --unclassified, then add the questions that "
            "apply with coverage.py discover --class-name, or say in --remaining what stays open and why")
    items = [
        {key: row[key] for key in ("surface_id", "class_name", "status", "host", "kind", "surface_key",
                                   "input_key", "consumer", "source_ref", "reason", "reopen_when")}
        for row in brief["items"]
    ]
    receipt = {
        "recorded_at": iso_now(), "program": state["program"], "family": family,
        "lane": lane, "class_name": class_name, "host": host,
        "inventory_state": ("missing" if not store.path.exists() else
                            "empty" if not unfiltered["total"] and not unfiltered["unclassified_surfaces"] else
                            "no_matching_questions" if not brief["total"] else "mapped"),
        "coverage": {"counts": brief["counts"], "total": brief["total"],
                     "items": items, "next_offset": brief["next_offset"],
                     "unclassified_surfaces": brief["unclassified_surfaces"],
                     "unfiltered_total": unfiltered["total"]},
        "inventory_refs": inventory_refs, "decision": decision, "reason": reason,
        "next_step": next_step, "remaining": remaining,
        "goal_outcome": "paused_bounded" if decision == "bounded-stop" else "in_progress",
        "eligible_goal_complete": False,
    }
    if rebound_from:
        receipt["rebound_from"] = rebound_from
    # One atomic run-state file owns the checkpoint history; Coverage owns target truth.
    with FileLock(run_dir / "goal-state.json.lock"):
        # Read again under the lock: another worker's checkpoint may have landed since.
        state = json.loads(state_path.read_text(encoding="utf-8"))
        if rebound_from:
            state["family"], state["lane"] = family, lane
        state["last_checkpoint"] = receipt
        state.setdefault("checkpoints", []).append(receipt)
        temp_path = None
        try:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=run_dir,
                                             prefix=".goal-state-", delete=False) as handle:
                temp_path = Path(handle.name)
                handle.write(json.dumps(state, indent=2, sort_keys=True) + "\n")
            os.replace(temp_path, state_path)
        finally:
            if temp_path is not None:
                temp_path.unlink(missing_ok=True)
    return receipt


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subcommands = parser.add_subparsers(dest="command", required=True)
    for name, help_text in (("plan", "Print a goal-routing plan"), ("init", "Create a small goal-run routing state")):
        command = subcommands.add_parser(name, help=help_text)
        command.add_argument("--program", required=True)
        command.add_argument("--objective", required=True)
        command.add_argument("--url")
        command.add_argument("--class", dest="vulnerability_class")
        command.add_argument("--root", type=Path, help="Explicit shared root for the lead store, for isolated fixtures")
        command.add_argument("--family", help="Storage family, web_bounty or binaries (default web_bounty), not a "
                             "vulnerability class (use --class); on init, also binds the run to that family")
        command.add_argument("--lane", help="Storage lane such as web or api (default web); on init, also binds "
                             "the run to that lane")
        if name == "init":
            command.add_argument("--run-dir", type=Path, required=True,
                                 help="Absolute run directory under the program's storage, outside the BBH checkout")
    checkpoint = subcommands.add_parser("checkpoint", help="Record a goal-parent Coverage continuation decision")
    checkpoint.add_argument("--run-dir", type=Path, required=True)
    checkpoint.add_argument("--family", required=True, help="Storage family the run was initialized with")
    checkpoint.add_argument("--lane", required=True, help="Storage lane the run was initialized with")
    checkpoint.add_argument("--root", type=Path, help="Explicit local storage root, for isolated fixtures")
    checkpoint.add_argument("--class", dest="vulnerability_class")
    checkpoint.add_argument("--host")
    checkpoint.add_argument("--decision", required=True,
                            choices=("deepen", "explore", "map", "unblock", "bounded-stop"))
    checkpoint.add_argument("--reason", required=True)
    checkpoint.add_argument("--next-step", required=True)
    checkpoint.add_argument("--remaining", action="append", default=[])
    checkpoint.add_argument("--inventory-ref", action="append", default=[])
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        return run(args)
    except ValueError as exc:
        print(f"goal_router: {exc}", file=sys.stderr)
        return 2


def run(args: argparse.Namespace) -> int:
    if args.command == "checkpoint":
        print(json.dumps(record_checkpoint(
            args.run_dir.expanduser().resolve(), family=args.family, lane=args.lane,
            root=args.root, vulnerability_class=args.vulnerability_class, host=args.host,
            decision=args.decision, reason=args.reason, next_step=args.next_step,
            remaining=args.remaining, inventory_refs=args.inventory_ref,
        ), indent=2, sort_keys=True))
        return 0
    plan = build_plan(
        program=args.program,
        objective=args.objective,
        url=args.url,
        vulnerability_class=args.vulnerability_class,
        lead_root=args.root,
        lead_family=args.family or "web_bounty",
        lead_lane=args.lane or "web",
    )
    if args.command == "init":
        path = initialize_run(plan, run_directory(args.run_dir),
                              family=args.family, lane=args.lane)
        print(path)
    else:
        print(json.dumps(work_first_plan(plan), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
