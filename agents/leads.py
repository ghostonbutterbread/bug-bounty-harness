#!/usr/bin/env python3
"""Create, search, and lifecycle-update public MapStore lead projections."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agents.map_store import MapStore

VALID_LEAD_STATUSES = {"active", "candidate", "needs_recheck", "stale", "archived", "failed"}

VALID_IMPACTS = ("high", "medium", "low")
OPEN_LEAD_STATUSES = ("active", "candidate", "needs_recheck")
STATUS_RANK = {"active": 0, "candidate": 1, "needs_recheck": 2}
IMPACT_RANK = {"high": 0, "medium": 1, None: 2, "low": 3}


def impact_of(entry: dict) -> str | None:
    """The impact-<level> tag, or None for an untagged lead."""
    for tag in entry.get("tags", []):
        text = str(tag).lower()
        if text.startswith("impact-") and text[len("impact-"):] in VALID_IMPACTS:
            return text[len("impact-"):]
    return None


KNOWN_CLASSES = frozenset({
    "access-control", "ai", "ai-security", "auth", "csrf", "dom-xss", "idor", "lfi", "race", "ssrf", "ssti",
    "sqli", "xss", "ato", "account-takeover", "upload", "open-redirect", "redirect", "xxe", "cors", "rce",
    "business-logic", "information-disclosure",
})


def class_of(entry: dict, vuln_class: str = "") -> str:
    """The lead's class label. MapStore stores tags sorted, so the class filter wins when it
    names a tag, then a known class tag, else every non-`lead`, non-impact tag is listed."""
    tags = [str(tag) for tag in entry.get("tags", [])
            if str(tag).lower() != "lead" and not str(tag).lower().startswith("impact-")]
    if vuln_class and vuln_class in tags:
        return vuln_class
    known = [tag for tag in tags if tag in KNOWN_CLASSES]
    return known[0] if known else ",".join(tags)


def rank_key(entry: dict) -> tuple[int, int]:
    return (STATUS_RANK.get(entry.get("status", ""), 9), IMPACT_RANK[impact_of(entry)])


def open_leads(store: MapStore, vuln_class: str = "", statuses: tuple[str, ...] | list[str] = OPEN_LEAD_STATUSES) -> list[dict]:
    """Leads with the given statuses (open ones by default) in goal-opening order."""
    tags = ["lead"] + ([vuln_class] if vuln_class else [])
    return sorted(store.query(tags=tags, statuses=list(statuses)), key=rank_key)


def summary_lines(leads: list[dict], vuln_class: str = "") -> list[str]:
    by_status: dict[str, int] = {}
    by_class: dict[str, int] = {}
    for lead in leads:
        by_status[lead.get("status", "")] = by_status.get(lead.get("status", ""), 0) + 1
        label = class_of(lead, vuln_class) or "untagged"
        by_class[label] = by_class.get(label, 0) + 1
    parts = ", ".join(f"{name} {by_status.get(name, 0)}" for name in OPEN_LEAD_STATUSES)
    classes = ", ".join(f"{name} {count}" for name, count in sorted(by_class.items(), key=lambda item: (-item[1], item[0])))
    return [
        f"open leads: {len(leads)} ({parts})",
        f"needs you (needs_recheck): {by_status.get('needs_recheck', 0)}",
        f"by class: {classes or 'none'}",
    ]


def build_lead_body(*, observed_basis: str, candidate_chain: str, exact_unknown: str,
                    next_discriminator: str, blocker: str, wake_condition: str,
                    evidence_refs: list[str]) -> str:
    return "\n".join((
        "Lead:",
        f"- Observed basis: {observed_basis}",
        f"- Candidate chain: {candidate_chain}",
        f"- Exact unknown: {exact_unknown}",
        f"- Blocker: {blocker or 'none'}",
        f"- Next discriminator: {next_discriminator}",
        f"- Wake condition: {wake_condition or 'none'}",
        f"- Evidence: {', '.join(evidence_refs) or 'none'}",
    )) + "\n"


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    subs = p.add_subparsers(dest="command", required=True)
    def common(s: argparse.ArgumentParser) -> None:
        s.add_argument("--program", required=True); s.add_argument("--family", default="web_bounty")
        s.add_argument("--lane", default="web"); s.add_argument("--root", default=None)
    create = subs.add_parser("create", help="Create an evidence-backed public lead")
    common(create); create.add_argument("--class", dest="vuln_class", required=True); create.add_argument("--surface", required=True)
    create.add_argument("--title", required=True); create.add_argument("--url", default=""); create.add_argument("--scope", default="url")
    create.add_argument("--observed-basis", required=True); create.add_argument("--candidate-chain", required=True)
    create.add_argument("--exact-unknown", required=True); create.add_argument("--next-discriminator", required=True)
    create.add_argument("--blocker", default=""); create.add_argument("--wake-condition", default="")
    create.add_argument("--impact", choices=VALID_IMPACTS, default=None,
                       help="Distance to a meaningful trust boundary; stored as the impact-<level> tag so goal plans can rank the lead")
    create.add_argument("--evidence-ref", action="append", required=True); create.add_argument("--tag", action="append", default=[])
    create.add_argument("--agent", default="ghost"); create.add_argument("--run-id", default=None); create.add_argument("--status", default="candidate")
    create.add_argument("--relative-id", action="store_true", help="Print the portable MapStore-relative Lead ID instead of the legacy absolute path")
    create.add_argument("--control", action="append", default=[],
                        help="Control ID (controls.py) this lead asks how to get past; repeat; the lead appears on that control's card")
    search = subs.add_parser("search", help="Search public leads")
    common(search); search.add_argument("--class", dest="vuln_class", default=""); search.add_argument("--status", default="active,candidate,needs_recheck")
    search.add_argument("--rank", action="store_true",
                       help="List leads in goal-opening order (active before candidate before needs_recheck; impact high, medium, untagged, low) with an impact column; --status still filters")
    summary = subs.add_parser("summary", help="Count open leads by status and class for /status")
    common(summary); summary.add_argument("--class", dest="vuln_class", default="")
    status = subs.add_parser("update-status", help="Update a lead lifecycle status")
    common(status); status.add_argument("--path", required=True); status.add_argument("--status", required=True); status.add_argument("--reason", required=True); status.add_argument("--agent", default="ghost")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    store = MapStore(args.program, family=args.family, lane=args.lane, root=args.root, create=True)
    store.init()
    if args.command == "create":
        for control_id in args.control:
            if "control" not in store.behavior_detail(control_id).get("kinds", []):
                raise ValueError(f"{control_id} is an application behavior, not a control; use controls.py record")
        tags = ["lead", args.vuln_class, *args.tag]
        if args.impact:
            tags.append(f"impact-{args.impact}")
        path = store.write(url=args.url, surface=args.surface,
            body=build_lead_body(observed_basis=args.observed_basis, candidate_chain=args.candidate_chain,
                exact_unknown=args.exact_unknown, next_discriminator=args.next_discriminator,
                blocker=args.blocker, wake_condition=args.wake_condition, evidence_refs=args.evidence_ref),
            scope=args.scope, tags=tags, agent=args.agent, run_id=args.run_id, title=args.title, status=args.status,
            behaviors=args.control)
        print(path.relative_to(store.maps_root).as_posix() if args.relative_id else path); return 0
    if args.command == "search":
        leads = open_leads(store, args.vuln_class, args.status.split(",")) if args.rank else \
            store.query(tags=["lead"] + ([args.vuln_class] if args.vuln_class else []),
                        statuses=args.status.split(","))
        for lead in leads:
            impact = f"\t{impact_of(lead) or '-'}" if args.rank else ""
            print(f"{lead['status']}\t{lead.get('surface','')}\t{lead.get('title','')}\t{lead.get('path','')}{impact}")
        return 0
    if args.command == "summary":
        for line in summary_lines(open_leads(store, args.vuln_class), args.vuln_class):
            print(line)
        return 0
    if args.status not in VALID_LEAD_STATUSES:
        raise ValueError(f"invalid lead status: {args.status}; use one of {sorted(VALID_LEAD_STATUSES)}")
    entry = next(
        (
            item
            for item in store.query(include_archived=True)
            if "lead" in item.get("tags", [])
            and (
                item.get("path") == args.path
                or str(store.maps_root / item.get("path", "")) == args.path
            )
        ),
        None,
    )
    if entry is None:
        raise ValueError("update-status requires a MapStore lead path")
    updated = store.update_status(path=entry["path"], status=args.status, reason=args.reason, agent=args.agent)
    print(updated["path"]); return 0


if __name__ == "__main__":
    raise SystemExit(main())
