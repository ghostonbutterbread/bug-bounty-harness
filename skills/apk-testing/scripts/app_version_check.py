#!/usr/bin/env python3
"""Compare the mobile app build you have with the one in the store today.

    bbh skills/apk-testing/scripts/app_version_check.py com.example.app --serial 127.0.0.1:5555
    bbh skills/apk-testing/scripts/app_version_check.py com.example.app --have 2.385.0
    bbh skills/apk-testing/scripts/app_version_check.py 336353151 --have 9.3.0

The last line is the verdict: CURRENT (exit 0), OUTDATED (exit 3) or UNKNOWN
(exit 4). UNKNOWN means nothing was proven, never that the build is current.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import urllib.error
import urllib.parse
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path
from typing import Callable, Sequence

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from agents import scope_inventory as store  # noqa: E402 - repository root is added above

EXIT = {"CURRENT": 0, "OUTDATED": 3, "UNKNOWN": 4}
# Google Play, and Aurora Store, which downloads from Google Play.
STORE_INSTALLERS = {"com.android.vending", "com.aurora.store"}
# The version sits in the page's embedded data, not in its visible text.
PLAY_VERSION = re.compile(r'\[\[\["(\d[^"\\]{0,63})"\]\]')

Runner = Callable[[Sequence[str]], "subprocess.CompletedProcess[str]"]


class CheckError(Exception):
    """Something needed for the comparison could not be read."""


@dataclass
class Build:
    version: str | None = None
    code: str | None = None
    day: date | None = None  # installed on (yours) or updated on (store)
    installer: str | None = None


def _run(args: Sequence[str]) -> "subprocess.CompletedProcess[str]":
    return subprocess.run(list(args), capture_output=True, text=True, errors="replace", timeout=30, check=False)


def installed_build(package: str, serial: str, run: Runner = _run) -> Build:
    try:
        proc = run(["adb", "-s", serial, "shell", "dumpsys", "package", package])
    except FileNotFoundError as error:
        raise CheckError("adb is not installed on this host; pass --have <version> instead") from error
    except subprocess.TimeoutExpired as error:
        raise CheckError(f"adb timed out on {serial}; check the tunnel with the android-adb skill") from error
    if proc.returncode != 0:
        raise CheckError(f"adb failed on {serial}: {(proc.stderr or proc.stdout).strip()[:200] or 'no output'}")

    def field(pattern: str) -> str | None:
        # The first match is the live package; a preinstalled older copy is listed after it.
        match = re.search(pattern, proc.stdout)
        return match.group(1).strip() if match else None

    version = field(r"versionName=(\S+)")
    if version is None:
        raise CheckError(f"{package} is not installed on {serial}")
    updated = field(r"lastUpdateTime=(\d{4}-\d{2}-\d{2})")
    installer = field(r"installerPackageName=(\S+)")
    return Build(version, field(r"versionCode=(\d+)"), date.fromisoformat(updated) if updated else None,
                 None if installer == "null" else installer)


def store_build(app: str, *, ios: bool, country: str) -> Build:
    try:
        return _ios_build(app, country) if ios else _play_build(app, country)
    except urllib.error.HTTPError as error:
        hint = f"; not in the '{country}' store? try --country" if error.code == 404 else ""
        raise CheckError(f"store page for {app} answered HTTP {error.code}{hint}") from error
    except (OSError, ValueError) as error:
        raise CheckError(f"could not read the store page for {app} (country {country}): {error}") from error


def _play_build(package: str, country: str) -> Build:
    query = urllib.parse.urlencode({"id": package, "hl": "en_US", "gl": country.upper()})
    _status, _headers, body = store.http_request(f"https://play.google.com/store/apps/details?{query}")
    text = body.decode("utf-8", errors="replace")
    updated = store.PLAY_UPDATED.search(text)
    if not updated:
        raise ValueError("no 'Updated on' text on the Play page")
    version = PLAY_VERSION.search(text)
    return Build(store.clean_release_value(version.group(1), store.VERSION_MAX) if version else None,
                 day=datetime.strptime(updated.group(1), "%b %d, %Y").date())


def _ios_build(app: str, country: str) -> Build:
    key = "id" if app.isdigit() else "bundleId"
    query = urllib.parse.urlencode({key: app, "country": country})
    signal, version = store.fetch_release_signal("itunes_lookup", f"https://itunes.apple.com/lookup?{query}")
    released = re.search(r"\d{4}-\d{2}-\d{2}(?=T)", signal)
    return Build(version, day=date.fromisoformat(released.group()) if released else None)


def _numbers(version: str) -> tuple[int, ...]:
    parts = [int(part) for part in re.findall(r"\d+", version)]
    while parts and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def judge(have: Build, latest: Build) -> tuple[str, str]:
    if have.version and latest.version:
        mine, theirs = _numbers(have.version), _numbers(latest.version)
        if mine == theirs:
            return "CURRENT", "same version as the store"
        if mine > theirs:
            return "CURRENT", "newer than the store page shows (staged rollout or beta); say so in your notes"
        return "OUTDATED", f"the store has {latest.version}"
    if not (have.day and latest.day):
        return "UNKNOWN", "the store page shows no version, and there is no install date to compare"
    if have.day < latest.day:
        return "OUTDATED", f"the store page shows no version, but the app was updated {latest.day}, after your install"
    if have.day > latest.day and have.installer in STORE_INSTALLERS:
        return "CURRENT", "the store page shows no version, but you installed from the store after its last update"
    return "UNKNOWN", "the store page shows no version, and your install date doesn't settle it"


def describe(label: str, build: Build, verb: str) -> str:
    text = f"{label} {build.version or 'version not shown'}"
    if build.code:
        text += f" (versionCode {build.code})"
    if build.day:
        text += f", {verb} {build.day}"
    if build.installer:
        text += f" from {build.installer}"
    return text


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("app", help="Android package, App Store number, or iOS bundle id with --ios")
    have = parser.add_mutually_exclusive_group(required=True)
    have.add_argument("--serial", help="read the installed Android build from this adb device")
    have.add_argument("--have", metavar="VERSION", help="the version you have, for an APK on disk or an iOS app")
    parser.add_argument("--ios", action="store_true", help="treat the app as an iOS bundle id")
    parser.add_argument("--country", default="us", help="store country, for regional apps (default: us)")
    args = parser.parse_args(argv)
    args.ios = args.ios or args.app.isdigit()
    if not (args.app.isdigit() or store.PACKAGE_ID.fullmatch(args.app)):
        parser.error(f"not a package, bundle id or App Store number: {args.app}")
    if not re.fullmatch(r"[A-Za-z]{2}", args.country):
        parser.error("--country takes a two-letter code such as nl")
    if args.ios and args.serial:
        parser.error("--serial reads Android devices only; pass --have <version> for iOS")
    return args


def main(argv: Sequence[str] | None = None, run: Runner = _run) -> int:
    args = parse_args(argv)
    try:
        have = installed_build(args.app, args.serial, run) if args.serial else Build(args.have)
        print(describe("have: ", have, "installed"))
        latest = store_build(args.app, ios=args.ios, country=args.country)
        print(describe("store:", latest, "updated"))
        verdict, reason = judge(have, latest)
    except CheckError as error:
        verdict, reason = "UNKNOWN", str(error)
    print(f"{verdict}: {reason} (checked {date.today()})")
    return EXIT[verdict]


if __name__ == "__main__":
    sys.exit(main())
