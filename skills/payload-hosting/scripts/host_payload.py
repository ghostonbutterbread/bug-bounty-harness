#!/usr/bin/env python3
"""host_payload.py — publish, remove, or list PoC payload files on a GitHub Pages host.

This is the helper for the BBH "payload-hosting" skill. It gives a finding's
proof-of-concept a stable, public, https-served URL that a reviewer can open with
nothing to set up, using a researcher-owned GitHub Pages repo (default: `poc-host`).

It contains hosting logic only. It knows nothing about any particular finding,
program, target, or report beyond the path it is told to build.

Path convention (one directory per finding):

    <repo>/<FID>-<fl>/<name>   ->   https://<owner>.github.io/<repo>/<FID>-<fl>/<name>

  <FID>  the finding / report id (must be path-safe: A-Z a-z 0-9 . _ -)
  <fl>   first + last letter of the normalized (lowercased, non-alphanumeric
         stripped) program name, as a human-readable program hint
  <name> the payload file name, kept short and basic (e.g. m.js); defaults to
         the local file's basename

Design notes / why GitHub Pages:
  * A public https page generally cannot load a PoC file from a local server:
    an https origin is blocked from loading an http://127.0.0.1 subresource by
    mixed-content rules, and Chromium additionally refuses a public origin's
    request into the loopback address space (local/private-network-access). Many
    targets' CSP also allow a bare `https:` source and no `http:`. So the payload
    must live on a public https host with a browser-trusted certificate.
  * Pages hosts any file type, not just JavaScript. It serves files with correct
    content-types and no `X-Content-Type-Options: nosniff`, which matters when the
    file must execute as script: a .js arrives as `application/javascript;
    charset=utf-8` and runs, where raw.githubusercontent.com / raw gist URLs serve
    `text/plain` with `nosniff` and a browser refuses to execute them.

Transport is the authenticated `gh` CLI (must already be `gh auth login`-ed).
Standard library only; no third-party packages; no secrets in this file.

Examples:
    host_payload.py --program acme --fid F07 --file ./m.js
    host_payload.py --program acme --fid F07 --file ./proof.html --as i.html
    host_payload.py --program acme --fid F07 --as m.js --remove
    host_payload.py --program acme --fid F07 --list
"""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

DEFAULT_REPO = "poc-host"

# Bounded Pages-build poll.
POLL_TIMEOUT_SECS = 120
POLL_INTERVAL_SECS = 5

# Content-types that a browser will execute as script.
SCRIPT_CT_HINTS = ("javascript", "ecmascript")


# --------------------------------------------------------------------------- #
# gh transport
# --------------------------------------------------------------------------- #
def gh(args, body=None, check=True):
    """Run `gh <args>`; optionally pipe a JSON request body on stdin.

    Returns (returncode, stdout, stderr). Raises SystemExit if gh is missing, or
    on a non-zero exit when check=True.
    """
    cmd = ["gh"] + args
    try:
        proc = subprocess.run(
            cmd,
            input=body,
            text=True,
            capture_output=True,
        )
    except FileNotFoundError:
        die("the `gh` CLI was not found on PATH. Install GitHub CLI and run `gh auth login`.")
    if check and proc.returncode != 0:
        die("gh command failed: {}\n{}".format(" ".join(cmd), proc.stderr.strip()))
    return proc.returncode, proc.stdout, proc.stderr


def gh_json(args, body=None, check=True):
    rc, out, err = gh(args, body=body, check=check)
    if rc != 0:
        return rc, None
    try:
        return rc, json.loads(out) if out.strip() else None
    except json.JSONDecodeError:
        die("could not parse gh JSON output for: {}".format(" ".join(args)))


def default_owner():
    _, data = gh_json(["api", "user"])
    login = (data or {}).get("login")
    if not login:
        die("could not determine the GitHub account from `gh api user`. Is `gh` authenticated?")
    return login


# --------------------------------------------------------------------------- #
# Path / naming
# --------------------------------------------------------------------------- #
def program_fl(program):
    """first+last letter of the normalized program name.

    Normalize = lowercase, keep only [a-z0-9]. A 1-char result is doubled so the
    hint is always 2 chars (e.g. 'x' -> 'xx'). Empty after normalization is an
    error (the caller passed a program name with no alphanumerics).
    """
    norm = re.sub(r"[^a-z0-9]", "", program.lower())
    if not norm:
        die("program name {!r} has no alphanumeric characters; cannot derive a hint.".format(program))
    return norm[0] + norm[-1]


SAFE_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")


def safe_segment(value, label):
    """Validate one path segment: no slashes, whitespace, or '..' traversal."""
    v = value.strip()
    if not v or not SAFE_SEGMENT.match(v) or v in (".", ".."):
        die("{} {!r} is not path-safe; use only letters, digits, '.', '_', '-'.".format(label, value))
    return v


def build_rel_path(program, fid, name):
    fid_s = safe_segment(fid, "FID")
    name_s = safe_segment(name, "file name")
    return "{}-{}/{}".format(fid_s, program_fl(program), name_s)


def build_dir_path(program, fid):
    fid_s = safe_segment(fid, "FID")
    return "{}-{}".format(fid_s, program_fl(program))


def pages_url(owner, repo, rel_path):
    return "https://{}.github.io/{}/{}".format(owner, repo, rel_path)


# --------------------------------------------------------------------------- #
# Secret heuristic
# --------------------------------------------------------------------------- #
SECRET_PATTERNS = [
    ("private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Stripe secret key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{10,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Authorization: Bearer header", re.compile(r"(?i)authorization\s*[:=]\s*['\"]?bearer\s+[A-Za-z0-9._\-]{10,}")),
    ("secret-like assignment",
     re.compile(r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret|"
                r"session[_-]?id|cookie)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
]


def scan_for_secrets(data_bytes):
    """Return a list of (label, matched-snippet) for anything that looks secret."""
    try:
        text = data_bytes.decode("utf-8", errors="replace")
    except Exception:
        return []
    hits = []
    for label, pat in SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            snippet = m.group(0)
            if len(snippet) > 60:
                snippet = snippet[:57] + "..."
            hits.append((label, snippet))
    return hits


# --------------------------------------------------------------------------- #
# Public URL verification (bounded poll)
# --------------------------------------------------------------------------- #
def _fetch(url):
    """GET url. Returns (status, content-type, body-bytes). status 0 on network error."""
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "poc-host-verify"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, (resp.headers.get("Content-Type") or ""), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, (e.headers.get("Content-Type") if e.headers else "") or "", b""
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, "", b""


def verify_published(url, expected_bytes, require_script):
    """Poll url until it serves 200 with the expected bytes, then check content-type.

    Fails loudly (exits non-zero) if the build never serves the new content within
    the timeout. When require_script is true (the hosted file must execute as a
    <script>), it also fails if the served content-type is not one a browser will
    run as script. For any other file type the served bytes are the proof and the
    content-type is reported, not enforced. Never returns success for a URL it did
    not actually confirm.
    """
    deadline = time.monotonic() + POLL_TIMEOUT_SECS
    last = "no response yet"
    first = True
    while True:
        status, ctype, body = _fetch(url)
        if status == 200 and body == expected_bytes:
            if require_script and not any(h in ctype.lower() for h in SCRIPT_CT_HINTS):
                die("published, but {} serves content-type {!r}, which a browser will not execute "
                    "as script. Expected an application/javascript (or similar) type.".format(url, ctype))
            return ctype
        if status == 200 and body != expected_bytes:
            last = "200 but stale/mismatched content (CDN not yet updated)"
        elif status == 0:
            last = "network error / not reachable"
        else:
            last = "HTTP {}".format(status)
        if time.monotonic() >= deadline:
            die("timed out after {}s waiting for {} to serve the new payload (last: {}). "
                "The Pages build may still be running or Pages may not be enabled for this repo."
                .format(POLL_TIMEOUT_SECS, url, last))
        if first:
            print("waiting for GitHub Pages build ({})...".format(last), file=sys.stderr)
            first = False
        time.sleep(POLL_INTERVAL_SECS)


# --------------------------------------------------------------------------- #
# Contents API operations
# --------------------------------------------------------------------------- #
def get_sha(owner, repo, path):
    """Return the blob sha of path, or None if it does not exist."""
    rc, data = gh_json(["api", "repos/{}/{}/contents/{}".format(owner, repo, path)], check=False)
    if rc != 0 or data is None:
        return None
    if isinstance(data, list):
        die("path {!r} is a directory, not a file.".format(path))
    return data.get("sha")


def put_file(owner, repo, path, data_bytes):
    """Create or update path with data_bytes via the contents API. Returns public info."""
    sha = get_sha(owner, repo, path)
    payload = {
        "message": "poc-host: {} {}".format("update" if sha else "publish", path),
        "content": base64.b64encode(data_bytes).decode("ascii"),
    }
    if sha:
        payload["sha"] = sha
    gh(["api", "-X", "PUT", "repos/{}/{}/contents/{}".format(owner, repo, path),
        "--input", "-"], body=json.dumps(payload))
    return "updated" if sha else "created"


def delete_file(owner, repo, path):
    sha = get_sha(owner, repo, path)
    if sha is None:
        die("nothing to remove: {!r} is not hosted in {}/{}.".format(path, owner, repo))
    payload = {"message": "poc-host: remove {}".format(path), "sha": sha}
    gh(["api", "-X", "DELETE", "repos/{}/{}/contents/{}".format(owner, repo, path),
        "--input", "-"], body=json.dumps(payload))


def list_dir(owner, repo, path):
    """Return a list of file names under path, or [] if the directory does not exist."""
    rc, data = gh_json(["api", "repos/{}/{}/contents/{}".format(owner, repo, path)], check=False)
    if rc != 0 or data is None:
        return []
    if isinstance(data, dict):
        return [data.get("name")]
    return [item.get("name") for item in data]


# --------------------------------------------------------------------------- #
# Modes
# --------------------------------------------------------------------------- #
def do_publish(args, owner, repo):
    if not args.file:
        die("--file is required when publishing.")
    if not os.path.isfile(args.file):
        die("local file not found: {}".format(args.file))
    name = args.as_name or os.path.basename(args.file)
    with open(args.file, "rb") as fh:
        data = fh.read()
    if not data:
        die("refusing to host an empty file: {}".format(args.file))

    hits = scan_for_secrets(data)
    if hits:
        print("REFUSING TO PUBLISH: {} looks like it contains secrets/credentials:".format(args.file),
              file=sys.stderr)
        for label, snippet in hits:
            print("  - {}: {}".format(label, snippet), file=sys.stderr)
        if not args.allow_flagged:
            die("A hosted payload must never contain secrets, credentials, tokens, or PII. "
                "If this is a false positive, re-run with --allow-flagged after a human review.")
        print("--allow-flagged set: publishing despite the above (human-reviewed).", file=sys.stderr)

    rel = build_rel_path(args.program, args.fid, name)
    url = pages_url(owner, repo, rel)
    action = put_file(owner, repo, rel, data)
    print("{} {}/{}/{}".format(action, owner, repo, rel), file=sys.stderr)
    # A .js (or .mjs/.cjs) must be served as executable script to load via
    # <script>; any other file type just needs its bytes served intact.
    require_script = os.path.splitext(name)[1].lower() in (".js", ".mjs", ".cjs")
    ctype = verify_published(url, data, require_script)
    print("verified live ({}):".format(ctype), file=sys.stderr)
    print(url)


def do_remove(args, owner, repo):
    name = args.as_name or (os.path.basename(args.file) if args.file else None)
    if not name:
        die("--remove needs the hosted file name: pass --as <name> (or --file <path>).")
    rel = build_rel_path(args.program, args.fid, name)
    delete_file(owner, repo, rel)
    print("removed {}/{}/{}".format(owner, repo, rel), file=sys.stderr)
    # Git has no empty directories: once the last file is deleted the finding
    # directory ceases to exist. Report whether anything remains.
    remaining = list_dir(owner, repo, build_dir_path(args.program, args.fid))
    if remaining:
        print("remaining in {}: {}".format(build_dir_path(args.program, args.fid),
                                            ", ".join(sorted(remaining))), file=sys.stderr)
    else:
        print("finding directory {} is now empty and gone.".format(
            build_dir_path(args.program, args.fid)), file=sys.stderr)


def do_list(args, owner, repo):
    dir_path = build_dir_path(args.program, args.fid)
    names = list_dir(owner, repo, dir_path)
    if not names:
        print("no hosted files under {}/{}/{}".format(owner, repo, dir_path), file=sys.stderr)
        return
    for n in sorted(names):
        print(pages_url(owner, repo, "{}/{}".format(dir_path, n)))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def die(msg):
    print("error: {}".format(msg), file=sys.stderr)
    sys.exit(1)


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="host_payload.py",
        description="Publish, remove, or list a PoC payload on a GitHub Pages host.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Default mode publishes --file. Use --remove to delete, --list to list.",
    )
    p.add_argument("--program", required=True, help="program name (used only to derive the path hint)")
    p.add_argument("--fid", required=True, help="finding / report id (path-safe segment)")
    p.add_argument("--file", help="local path of the payload to publish (or identify for --remove)")
    p.add_argument("--as", dest="as_name", metavar="NAME",
                   help="hosted file name, kept short/basic e.g. m.js (default: basename of --file)")
    p.add_argument("--owner", help="GitHub account (default: `gh api user` login)")
    p.add_argument("--repo", default=DEFAULT_REPO, help="Pages repo (default: %(default)s)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--remove", action="store_true", help="delete a hosted file")
    mode.add_argument("--list", dest="list_mode", action="store_true",
                      help="list a finding's hosted files")
    p.add_argument("--allow-flagged", action="store_true",
                   help="publish even if the secret scan flags the file (human-reviewed)")
    return p.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    owner = args.owner or default_owner()
    repo = args.repo
    if args.list_mode:
        do_list(args, owner, repo)
    elif args.remove:
        do_remove(args, owner, repo)
    else:
        do_publish(args, owner, repo)


if __name__ == "__main__":
    main()
