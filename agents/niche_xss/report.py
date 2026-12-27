"""Turn signals into something an agent can act on in one read."""
from __future__ import annotations

import dataclasses
import json
import re
import shlex
from collections import Counter
from urllib.parse import urlsplit

from . import attack_page, private
from .cards import CARDS
from .hunt import Signal, top
from .replay import EVALS_READ

HAVE = {
    "runs": "script runs in the replay, under the page's own CSP",
    "csp": "script would run, but this page's CSP stops it",
    "raw": "your HTML arrives unescaped; no payload ran yet",
    "reaches": "your value gets there; script not shown",
    "cleaned": "it is written as HTML after a cleaner removed the payload",
    "crash": "it reaches the sink, but polluting this page crashes it first",
    "lead": "seen in the recording; not tested",
    "told": "the page sent this to a window we made up, without checking who is there",
    "encoded": "it arrives percent-encoded",
    "saved": "the page saves your value; nothing seen reading it into a sink",
    "inside": "your value lands inside an address, but not where it can pick the scheme or host",
    "escaped": "it arrives escaped",
}
NEED = {
    "own-account": "a way for one user to set this value", "one-click": "the victim opens your link or page",
    "html-injection": "any HTML injection on this page, even a sanitized one", "prototype-pollution": "a link, message or JSON that pollutes the prototype",
    "cookie-write": "something that writes this key from a link, message or sibling host", "victim-action": "the victim types, pastes, drops or picks a file",
}
TRY = {"runs": "RUNS", "csp": "BLOCKED BY CSP", "raw": "RAW HTML", "reaches": "REACHES", "cleaned": "CLEANED", "crash": "CRASHES FIRST", "told": "TELLS STRANGERS", "lead": "LEAD", "saved": "SAVED", "inside": "INSIDE A URL", "encoded": "ENCODED", "escaped": "ESCAPED"}
# When the status itself decides the next step, it beats the card's first suggestion.
BY_STATUS = {
    "crash": "Open the crashing line. Look for a route, button or build that reaches the sink without it; the payload and the sink are already good.",
    "csp": "Only CSP is left. Check this report for a jsonp, base-tag, cached-nonce or open-policy signal, load csp-bypass, and see which hosts the policy trusts.",
    "cleaned": "Don't fight the cleaner. Compare what survives (explain shows it) with what this and other pages read: ids, names, data attributes.",
}
STRONG = ("runs", "csp", "raw", "reaches")


def have(s: Signal) -> str:
    return "script runs with the page's CSP switched off; what the policy would do was not checked" if s.evidence.get("policy_off") else HAVE[s.status]
SHOWN = 5


def needs(s: Signal) -> str:
    card = CARDS[s.niche]
    if s.evidence.get("needs_word"):
        return s.evidence["needs_word"]
    if s.niche in ("clean-then-edit", "wrong-escape", "template", "path-traversal"):    # these depend on where the text came in
        if s.source.startswith(("localStorage", "sessionStorage", "cookie ")):
            return "cookie-write"
        return "one-click" if s.source.startswith(("?", "#", "path ", "message ", "window.name", "document.referrer")) else "own-account"
    return card.needs


def first_stack(s: Signal) -> str:
    """The line of page code that did it."""
    return top(s.evidence.get("stack"))


def block(n: int, s: Signal, tool: str, saved: str) -> list[str]:
    card, host = CARDS[s.niche], urlsplit(s.where).hostname or ""
    lines = [f"{n}. [{s.id}] {TRY[s.status]} - {card.name}", f"   {s.title}" + (f"  ({first_stack(s)})" if first_stack(s) else ""),
             f"   HAVE  {have(s)}" + (f": {', '.join(s.evidence['blocked_by'])}" if s.evidence.get("blocked_by") else "")]
    if s.evidence.get("invented"):
        lines.append(f"   GUESS nobody recorded {s.evidence['invented']}, so we made up its answer from the fields the code reads. Look at the real one first"
                     + (": it must leave this field out" if s.niche == "proto-gadget" else ": does it have this field, and who writes it?"))
    if s.evidence.get("echo"):
        lines.append(f"   GUESS the server printed the value of {s.evidence['echo']} into the page, and we took it to escape < \" ' the usual way. Send those characters once and compare")
    if s.evidence.get("also"):
        lines.append(f"   ALSO  {s.evidence['also']}")
    if s.evidence.get("read_by"):
        lines.append(f"   WHO   {s.evidence['read_by']} reads it, so the page's code never names it")
    for key, word in (("in_frame", "FRAME"), ("sandboxed", "NOTE ")):
        if s.evidence.get(key):
            lines.append(f"   {word} {s.evidence[key]}")
    if s.evidence.get("said"):
        lines.append(f"   SAID  {s.evidence['said'][:220]}  (sent to {s.evidence['target']})")
    for what, how in (s.evidence.get("answer") or {}).items():
        lines.append(f"   ANSWER {what} {how}")
    if s.evidence.get("lists_only"):
        lines.append("   ONLY  lists get the name. It counts where the code reads a missing field from a list, like an API that answers [] when it expected an object")
    if s.evidence.get("crash"):
        lines.append(f"   STOP  {s.evidence['crash']}")
    if s.evidence.get("line"):
        lines.append(f"   OVER  {s.evidence['line']}")
    if s.evidence.get("in_worker"):
        lines.append(f"   WHERE {s.evidence['in_worker']}")
    if s.evidence.get("shape"):
        lines.append(f"   SHAPE {s.evidence['origin']}, sent as {s.evidence['as']}: {re.sub(r'zqm[0-9]+x(<zqi>)?', 'YOUR_TEXT', s.evidence['shape'])[:220]}")
    if s.evidence.get("times"):
        lines.append(f"   TIMES the page only acts now and then, so send it about {s.evidence['times']} times")
    if s.poc:
        lines.append(f"   LINK  {s.poc[:400]}" + ("   (put your own value back where it says REDACTED)" if private.GONE in s.poc else ""))
    elif s.evidence.get("payload"):
        lines.append(f"   USED  {s.evidence['payload'][:200]}")
    if s.evidence.get("needs_step", "").startswith("click on"):
        lines.append(f"   WHEN  after a {s.evidence['needs_step']}")
    elif s.evidence.get("fires") == "load":
        lines.append("   WHEN  as soon as the page loads, no click on it needed")
    if s.evidence.get("before"):
        lines.append(f"   BEFORE {s.evidence['before']}")
    if s.combines:
        lines += [f"   JOIN  {c}" for c in s.combines[:3]]
    if attack_page.possible(s):
        lines.append(f"   PAGE  {tool} page {s.id} --from {shlex.quote(saved)} > attack.html   (a ready page to host that does this)")
    joined = s.niche == "proto-gadget" and s.combines and s.status != "crash"
    lines.append(f"   NEED  {'nothing more: JOIN has the other half' if joined else NEED[needs(s)]}" + (f"; {s.evidence['mapstore']}" if s.evidence.get("mapstore") else ""))
    lines.append(f"   NEXT  {'Put this name and payload into the JOIN link and open it in the real browser.' if joined else BY_STATUS.get(s.status, card.next[0])}")
    if s.status not in ("lead", "encoded", "told") and s.source and s.niche != "path-traversal":
        lines.append(f"   TRY   {tool} try {s.id} --from {shlex.quote(saved)} {'--name OPTION ' if s.niche == 'proto-writer' else ''}--payload '...'   (offline, no traffic)")
    return lines + [f"   host {host}"] if n == 0 else lines


def shareable(signals: list[Signal]) -> list[Signal]:
    """Copies with account data and tokens cut out, safe to print and to leave in a shared folder."""
    return [Signal(**private.clean(dataclasses.asdict(s))) for s in signals]


def headline(signals: list[Signal], coverage: dict) -> str:
    counts = {k: sum(s.status == k for s in signals) for k in HAVE}
    said = [f"{counts['runs']} run script"]
    for key, words in (("csp", "stopped only by CSP"), ("raw", "raw HTML"), ("reaches", "reach a sink"), ("crash", "stopped by a crash"), ("told", "private data told to strangers"), ("lead", "leads")):
        if counts[key]:
            said.append(f"{counts[key]} {words}")
    return "niche_xss: " + ", ".join(said) + f" | {coverage['replays']} offline replays, nothing sent to the target after recording"


def problems(coverage: dict) -> list[str]:
    """What makes a quiet result mean less than it seems to."""
    out = []
    if coverage.get("stages_not_run"):
        out.append(f"the run was cut short; never tested: {', '.join(coverage['stages_not_run'])}. Run it again with more time or in the background")
    out += coverage.get("recording_gaps", [])
    live, replay = coverage["nodes"]["live"], coverage["nodes"]["replay"]
    if live and replay and replay < 0.6 * live:
        out.append(f"the replay drew {replay} elements where the live page had {live}, so parts of the app never started")
    if sum(coverage["failed_replays"].values()):
        out.append(f"{sum(coverage['failed_replays'].values())} of {coverage['replays']} replays failed: {coverage['failed_replays']}")
    if coverage.get("eval_floods"):
        out.append(f"the page runs eval over and over at {', '.join(coverage['eval_floods'][:3])}, and only the first {EVALS_READ} pieces of code were read each time")
    if coverage.get("no_csp"):
        out.append("this run switched the page's CSP off, so nothing here was checked against it. Run it again without --no-csp")
    elif coverage.get("own_code_blocked"):
        out.append("the page's own CSP stops some of its own scripts, so that code never ran and wasn't tested. Add --no-csp to see what it would do where the policy is missing")
    if coverage.get("named_missing"):
        out.append(f"this page never had a function called {', '.join(coverage['named_missing'])}, so nothing was measured for it. Check the name, and the state the page was recorded in")
    if coverage.get("named_quiet"):
        out.append(f"nothing of ours reached {', '.join(coverage['named_quiet'])}. A call made by the same script that defines the function, before that script ends, can't be seen: read that script by hand")
    if coverage.get("trap_trouble"):
        out.append(f"watching what the page reads upset it, and we couldn't tell which name did that, so options read after that point may be missing: {'; '.join(coverage['trap_trouble'][:2])}")
    if coverage.get("trap_failures"):
        out.append(f"{coverage['trap_failures']} of {coverage['trap_runs']} learning runs failed, so options and globals were missed")
    if coverage["unanswered_requests"]:
        out.append(f"{len(coverage['unanswered_requests'])} requests had no recorded answer, so what they feed was tested with made-up answers or not at all")
    if coverage["bodies_missing_from_capture"]:
        out.append(f"{coverage['bodies_missing_from_capture']} responses in the capture have no body")
    if coverage.get("message_shapes_left"):
        out.append(f"{coverage['message_shapes_left']} message shapes were left untried")
    if coverage["broke_the_page_alone"]:
        out.append(f"{len(coverage['broke_the_page_alone'])} planted values break this page by themselves, so what they reach after that is unknown (report.md names them)")
    if (coverage.get("clicks") or {}).get("skipped"):
        out.append(f"{coverage['clicks']['skipped']} buttons were not pressed in time")
    return out


def summary(signals: list[Signal], questions: list[str], coverage: dict, tool: str, saved: str, program: str | None = None) -> str:
    program = f" --program {program}" if program else ""
    lines = [headline(signals, coverage), ""]
    listed = (*STRONG, "cleaned", "crash", "told", "lead")
    top = [s for s in signals if s.status in listed]
    solid = sum(s.status != "lead" for s in top)
    full = min(SHOWN, solid) or SHOWN       # page facts get one line each, unless they are all there is
    near = Counter(TRY[s.status] for s in signals if s.status not in listed)
    if top:
        lines.append("START HERE")
        for n, s in enumerate(top[:full], 1):
            lines += block(n, s, tool, saved)
        if len(top) > full:
            lines += ["", f"ALSO ({len(top) - full} more)"] + [f"   [{s.id}] {TRY[s.status]} {s.title[:150]}" for s in top[full:full + 15]]
            if len(top) > full + 15:
                lines.append(f"   showing {full + 15} of {len(top)}; all of them are in {saved}/report.md")
    else:
        lines.append("No signal. That covers only what this recording loaded; it does not mean the page is safe.")
    if near:
        lines += ["", f"NEAR MISSES in report.md: {', '.join(f'{n} {k.lower()}' for k, n in near.most_common())}"]
    if questions:
        lines += ["", "QUESTIONS THIS PAGE RAISES"] + [f"   - {q}" for q in questions[:6]]
    weak = problems(coverage)
    if weak:
        lines += ["", "WHAT WEAKENS THIS RESULT"] + [f"   - {w}" for w in weak]
    lines += ["", f"Why each one matters: {tool} explain <id> --from {shlex.quote(saved)}",
              f"After you try one live:  {tool} verdict <id> worked|failed|blocked --from {shlex.quote(saved)}{program} --why '...'"]
    best = f"top: [{top[0].id}] {TRY[top[0].status]} {top[0].title[:140]}" if top else "top: no signal"
    return "\n".join([*lines, best])


def explain(s: Signal | None, niche: str) -> str:
    c = CARDS[niche]
    lines = [c.name, "", c.idea, "", f"Why people miss it: {c.missed}", "", "What to try:"] + [f"  {i}. {t}" for i, t in enumerate(c.next, 1)]
    lines += ["", f"Drop it when: {c.dead}", f"Chain words: needs {c.needs}, gives {c.gives}"]
    if c.learn:
        lines += ["Read more: " + ", ".join(c.learn)]
    if s:
        lines += ["", f"This one [{s.id}]: {s.title}", f"  {have(s)}"]
        lines += [f"  {k}: {v if isinstance(v, str) else json.dumps(v)}" for k, v in s.evidence.items() if v and k not in ("strings", "gaps")]
        strings, gaps = s.evidence.get("strings") or [], s.evidence.get("gaps") or {}
        lines += [f"  string: {name}" + (f" = {gaps[name]}" if name in gaps else "") for name in strings[:20]] + ([f"  showing 20 of {len(strings)} strings; all of them are in signals.json"] if len(strings) > 20 else [])
        lines += [f"  joins with {j}" for j in s.combines] + ([f"  link: {s.poc}"] if s.poc else [])
    return "\n".join(lines)


def markdown(signals: list[Signal], questions: list[str], coverage: dict, full: str) -> str:
    lines = ["# Niche XSS report", "", headline(signals, coverage), "",
             "Everything here was seen in an offline replay. Confirm in a real browser before calling it a finding.",
             f"Account data and tokens are cut out here ({private.GONE} or …). The full version stays on this machine: {full}", ""]
    for s in signals:
        lines += [f"## [{s.id}] {TRY[s.status]}: {s.title}", "", "```text", explain(s, s.niche), "```", ""]
    read = coverage.get("unset_options_read") or []
    if read:
        lines += ["## Unset options this page reads", "", "Pollution can set any of these. The line is where the page looked for it.", ""]
        lines += [f"- `{r['name']}` {r['at'] or '(line unknown)'}{' - reaches a sink' if r['reached_a_sink'] else ''}" for r in read] + [""]
    coverage = {k: v for k, v in coverage.items() if k != "unset_options_read"}
    lines += ["## Questions", ""] + [f"- {q}" for q in questions] + ["", "## Coverage", "", "```json", json.dumps(coverage, indent=1), "```", ""]
    return "\n".join(lines)


def gadget(s: Signal, program: str) -> tuple[list[str], str]:
    """The MapStore write that saves this as a gadget: (arguments, body for stdin)."""
    card, host = CARDS[s.niche], urlsplit(s.where).hostname or ""
    at = lambda word: word if word in ("one-click", "own-account", "victim-action", "other") else f"{word}@{host}"  # noqa: E731
    ready = "ready" if s.status == "runs" else "deferred"
    body = "\n".join([
        f"{s.title} on {s.where}.", "", card.idea, "", f"Offline replay result: {have(s)}.",
        *([f"Code: {first_stack(s)}"] if first_stack(s) else []), *([f"Message shape: {s.evidence['shape']} ({s.evidence['origin']})"] if s.evidence.get("shape") else []),
        "", "Capability:", f"- grants: {card.gives} on {host} ({s.sink or card.name})", f"- requires: {NEED[needs(s)]}",
        "- crosses: attacker-content->victim-browser", f"- chain_status: {ready}", f"- chain_watch: {NEED[needs(s)]}",
        "- tried: offline replay only (niche_xss.py), live not tested", f"- untried: {card.next[0]}", "- blocked: none known", ""])
    return (["write", "--program", program, "--surface", "xss", "--url", s.where.split("?")[0], "--title", f"{card.name}: {s.source or s.title}"[:110],
             "--tags", f"gadget,xss,{s.niche}", "--needs", at(needs(s)), "--gives", at(card.gives), "--body-stdin"], body)
