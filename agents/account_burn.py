"""May a test delete, lock or lose this account? The rule is account-testing-policy's; this answers it for a record.

Nearly every account we own can be burned. Kept: ryushe@, ryushe+1 and ryushe+2, and accounts
whose record says why. A bare "no" or "yes" from an older record isn't a reason. Kept accounts
can still be used for testing; they just can't be lost.
"""

from __future__ import annotations

import re
from typing import Any

# Only four of these were issued to us, and email-access-policy says which two can be burned.
ISSUED = "@yeswehack.ninja"
RYUSHES_OWN = re.compile(r"ryushe(?:pwn)?(?:\+0*[12])?@[^@\s]+", re.IGNORECASE)
_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")
_LABEL = re.compile(r"\s*(yes|no|true|false)\b[\s:(-]*(.*?)\)?\s*", re.IGNORECASE | re.DOTALL)
GONE = ("inactive", "suspended", "deleted", "disabled")


def is_ryushes_own(email: object) -> bool:
    return bool(RYUSHES_OWN.fullmatch(str(email or "").strip()))


def login_addresses(account: dict[str, Any]) -> list[str]:
    """The recorded email, else any address the account logs in with (older records keep it there)."""
    email = str(account.get("email") or "").strip()
    if _EMAIL.fullmatch(email):
        return [email]
    linked = [link.get("identity") for link in account.get("linked_logins") or [] if isinstance(link, dict)]
    return [text for value in (account.get("username"), *linked) if _EMAIL.fullmatch(text := str(value or "").strip())]


def uses_ryushes_own(account: dict[str, Any]) -> bool:
    return any(is_ryushes_own(address) for address in login_addresses(account))


def burn_status(account: dict[str, Any]) -> tuple[str, str]:
    """``("yes" | "no" | "check", why)``; ``check`` means the record can't settle it yet."""
    match = _LABEL.fullmatch(str(account.get("destructible") or ""))
    marked = {"true": "yes", "false": "no"}.get(match[1].lower(), match[1].lower()) if match else ""
    # Some older records carry the reason inside the label: "yes (Ryushe approved ...)".
    reason = str(account.get("destructible_reason") or (match[2] if match else "")).strip()
    if marked and reason:
        return marked, reason
    if uses_ryushes_own(account):
        return "no", "ryushe@, +1 and +2 are for using, not losing"
    if any(address.lower().endswith(ISSUED) for address in login_addresses(account)):
        return "check", "two of our YesWeHack addresses are kept: see email-access-policy, then record which this is"
    if marked != "yes" and not login_addresses(account):
        return "check", "no email on record, so make sure it isn't ryushe@, +1 or +2"
    return "yes", ""


def burn_summary(accounts: list[dict[str, Any]]) -> list[str]:
    """What a test that needs an account it can lose should use, and what to do when there is none."""
    live = [a for a in accounts if str(a.get("lifecycle") or "").lower() not in GONE]
    names: dict[str, list[str]] = {"yes": [], "no": [], "check": []}
    for account in live:
        names[burn_status(account)[0]].append(str(account.get("alias") or "?"))
    lines = []
    if names["yes"]:
        lines.append("Can be burned (delete, lock out, change for good): " + ", ".join(names["yes"]))
    else:
        lines.append("Can be burned: none on record. Sign one up with an approved address (create-account) instead of skipping the test")
    if names["check"]:
        lines.append("Check first: " + ", ".join(names["check"]) + " (each line below says why)")
    if names["no"]:
        lines.append("Keep (no deleting, lockouts or login changes): " + ", ".join(names["no"]))
    return lines
