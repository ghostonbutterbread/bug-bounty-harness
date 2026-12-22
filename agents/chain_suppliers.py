"""Suppliers the chain matcher counts besides gadgets: findings and bypassed controls.

Both become read-only entries shaped like a gadget (``path`` is ``finding:<FID>``
or ``control:<id>``), so ``gadget_chain`` treats every supplier the same way.
Nothing here writes to a store.
"""
from __future__ import annotations

import json
import re
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import urlsplit

from agents.finding_visibility import is_confirmed_finding
from agents.vuln_classes import _class_key, class_labels

# Only classes whose name is the capability. "idor", "access-control", "upload" or "ato" name a kind of bug,
# not what it hands over (an ATO-class finding may be a session that outlives a reset), so those need a gadget.
FINDING_GIVES = {"xss": "xss", "ssrf": "ssrf", "csrf": "csrf", "rce": "rce", "lfi": "file-read",
                 "open-redirect": "redirect"}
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


def finding_suppliers(ledger_file: Path, known_hosts: Iterable[str]) -> list[dict]:
    """Live findings whose class names a capability, placed on their host.

    A finding with no host is left out: it would match every host as a guess. A
    dropped finding is left out too, unless it was dropped as a duplicate, which
    still works. Log a gadget when a finding gives more than its class says.
    """
    try:
        findings = json.loads(ledger_file.read_text(encoding="utf-8")).get("findings") or []
    except (OSError, ValueError, AttributeError):
        return []
    labels, hosts, out = class_labels(), {host.lower() for host in known_hosts if host}, []
    for finding in findings:
        if not isinstance(finding, dict) or not finding.get("fid"):
            continue
        key = _class_key(str(finding.get("class_name") or ""))
        gives = FINDING_GIVES.get(labels.get(key, key))
        submission = finding.get("submission") if isinstance(finding.get("submission"), dict) else {}
        dropped = submission.get("state") == "dropped" and submission.get("result") != "duplicate"
        tier = str(finding.get("review_tier") or finding.get("tier") or "").upper()
        if (not gives or dropped or tier.startswith("DORMANT")
                or str(finding.get("status") or "").lower() not in LIVE_FINDING_STATUSES):
            continue
        host = _finding_host(finding, hosts)
        if not host:
            continue
        title = " ".join(str(finding.get("title") or finding.get("type") or "finding").split())
        out.append({
            "path": f"finding:{finding['fid']}", "title": f"{finding['fid']} {title}", "source": "finding",
            "confirmed": is_confirmed_finding(finding), "surface": labels.get(key, key), "tags": ["gadget"],
            "status": "active", "url": f"https://{host}/", "needs": [], "gives": [f"{gives}@{host}"],
            "timestamp": str(finding.get("first_seen") or ""),
        })
    return out
