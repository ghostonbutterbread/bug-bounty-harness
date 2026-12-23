"""Suppliers the chain matcher counts besides gadgets: findings and bypassed controls.

Both become read-only entries shaped like a gadget (``path`` is ``finding:<FID>``
or ``control:<id>``), so ``gadget_chain`` treats every supplier the same way.
Nothing here writes to a store.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable, Iterator
from pathlib import Path
from urllib.parse import urlsplit

from agents.finding_visibility import is_confirmed_finding
from agents.vuln_classes import _class_key, class_labels

# Only classes whose name is the capability. "idor", "access-control", "upload" or "ato" name a kind of bug,
# not what it hands over (an ATO-class finding may be a session that outlives a reset), so those need a gadget.
FINDING_GIVES = {"xss": "xss", "ssrf": "ssrf", "csrf": "csrf", "rce": "rce", "lfi": "file-read",
                 "open-redirect": "redirect"}
# Aliases of those classes that name a bug with other outcomes: an XXE may only read a file.
NOT_THE_CAPABILITY = {"xxe", "deserialization", "null-byte"}
# A finding in any other state was archived, patched, merged or never proven.
LIVE_FINDING_STATUSES = ("active", "confirmed")
_BARE_HOST = re.compile(r"^\W*((?:[a-z0-9-]+\.)+[a-z][a-z0-9-]+)(?=[/:\s?#]|$)", re.I)


def _finding_host(finding: dict, known_hosts: set[str]) -> str:
    """The host the finding lives on, or empty when the ledger does not say.

    A URL is taken as written. A bare name counts only when the program's
    MapStore has seen that host, because ledger file fields also hold names such
    as ``main.js``.
    """
    current = finding.get("current") if isinstance(finding.get("current"), dict) else {}
    for field in ("url", "asset", "file"):
        text = str(finding.get(field) or current.get(field) or "").strip()
        found = re.search(r"https?://[^\s<>\"']+", text)
        if found:
            try:
                host = (urlsplit(found.group()).hostname or "").lower()
            except ValueError:
                host = ""
            if host:
                return host
        bare = _BARE_HOST.match(text)
        if bare and bare.group(1).lower() in known_hosts:
            return bare.group(1).lower()
    return ""


def class_gives(class_name: object) -> str | None:
    """The chain word a finding's class hands over, or None when the class only names a kind of bug."""
    key = _class_key(str(class_name or ""))
    return None if key in NOT_THE_CAPABILITY else FINDING_GIVES.get(class_labels().get(key, key))


def _live_findings(ledger_file: Path, known_hosts: Iterable[str]) -> Iterator[tuple[dict, str, str, str]]:
    """``(finding, class, capability, host)`` for each finding we still have; the host may be empty."""
    try:
        findings = json.loads(ledger_file.read_text(encoding="utf-8")).get("findings")
    except (OSError, ValueError, AttributeError):
        return
    labels, hosts = class_labels(), {host.lower() for host in known_hosts if host}
    for finding in findings if isinstance(findings, list) else []:
        if not isinstance(finding, dict) or not finding.get("fid"):
            continue
        key = _class_key(str(finding.get("class_name") or ""))
        gives = class_gives(finding.get("class_name"))
        submission = finding.get("submission") if isinstance(finding.get("submission"), dict) else {}
        closed = submission.get("state") in ("dropped", "submitted-closed") and submission.get("result") != "duplicate"
        tier = str(finding.get("review_tier") or finding.get("tier") or "").upper()
        if (not gives or closed or tier.startswith("DORMANT")
                or str(finding.get("status") or "").lower() not in LIVE_FINDING_STATUSES):
            continue
        yield finding, labels.get(key, key), gives, _finding_host(finding, hosts)


def _title(finding: dict) -> str:
    return f"{finding['fid']} " + " ".join(str(finding.get("title") or finding.get("type") or "finding").split())


def finding_suppliers(ledger_file: Path, known_hosts: Iterable[str]) -> list[dict]:
    """Live findings whose class names a capability, placed on their host.

    A finding with no host is left out, because it would match every host as a
    guess; ``findings_without_host`` names those. A dropped or closed finding is
    out too, unless it was a duplicate, which still works. Log a gadget when a
    finding gives more than its class says.
    """
    return [{
        "path": f"finding:{finding['fid']}", "title": _title(finding), "source": "finding",
        "confirmed": is_confirmed_finding(finding), "surface": label, "tags": ["gadget"],
        "status": "active", "url": f"https://{host}/", "needs": [], "gives": [f"{gives}@{host}"],
        "timestamp": str(finding.get("first_seen") or ""),
    } for finding, label, gives, host in _live_findings(ledger_file, known_hosts) if host]


def findings_without_host(ledger_file: Path, known_hosts: Iterable[str]) -> list[dict]:
    """Live findings that would supply a chain if the ledger said which host they are on."""
    return [{"path": f"finding:{finding['fid']}", "title": _title(finding), "gives": gives}
            for finding, _label, gives, host in _live_findings(ledger_file, known_hosts) if not host]
