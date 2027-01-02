# BBH command launcher

`bbh` is the lane-safe command form for **migrated** repository-owned BBH
script invocations in a skill. Give it the script's repository-relative path;
it resolves the physical location of `scripts/bbh` and runs that path from the
same checkout. A migrated command therefore cannot load from one checkout and
run a tool from another through an absolute path or `HARNESS_ROOT` fallback.

Legacy skills still contain direct relative or `the active BBH checkout` commands. They
are not covered by this guarantee and must be migrated before being treated as
lane-safe.

## Commands

```bash
bbh scripts/append_attempt.py --program <program> --lane <lane> --run-id <run-id> --timestamp-now --json '<attempt-json-object>'
bbh agents/manual_hunter.py <program> --lane <lane> ...
bbh agents/me_ledger.py <command> --program <program> --family <family> --lane <lane> ...
bbh agents/url_ingest.py <arguments>
bbh scripts/recon_bus.py <arguments>
bbh scripts/tool_run.py <arguments>
bbh scripts/safety_incident.py --program <program> --lane <lane> --profile <absolute-path-to-context/target_profile.json> record --producer <producer> --run-id <run-id> --category <category> --severity <unknown|low|medium|high|critical> --action <action> --subject <subject> --impact <impact> --containment <containment> [--no-notify]
```

The Attempts command appends one deliberate-test record through the canonical
`agents.attempts.append_attempt` writer of this checkout; see
[`attempt-recording-contract.md`](attempt-recording-contract.md) for the stdin
heredoc form and field contract. Use it instead of a system-Python import,
a hand-built `PYTHONPATH`, or a hand-appended JSONL line.

The safety incident command forwards to pinned Bounty Core. Record promptly
after stopping/containing an unsafe action, with factual, non-secret fields;
`--no-notify` records without a Discord delivery attempt. The provider defaults
severity to `unknown` for older callers; choose an observed urgency level for
colored Discord embeds. It prints the saved ID and short action to the terminal
before attempting delivery. The profile must be
the actual selected lane's `context/target_profile.json`; its program, family,
lane, location and canonical root must agree with the command. The client derives
the shared base from that profile and never falls back to `~/Shared`, cwd, or an
environment variable. Supply `--family` for non-web families; optional `--root`
must resolve to the same lane. For local verification use a disposable profile
and shared base with `--no-notify`. This explicit reporting
channel does not intercept requests, detect incidents, or stop actions for you.
Only this CLI loads a fallback credential: when `DISCORD_SAFETY_WEBHOOK_URL` is
unset, it reads `$HOME/.config/bounty-core/safety-webhook-url` after profile
validation. Provision the per-host file outside the repository, owned by the
running user, as a regular non-symlink file with owner-only permissions
(mode 0600 recommended). Its contents must be a single Discord webhook URL,
optionally ending in one newline. Do not put the URL in a command,
Shared artifact, Git, or incident fields. An explicit environment setting wins,
including an empty one. If the file is absent, invalid, or insecure, the CLI
warns generically without printing it; `record` still persists and returns the
provider's `not-configured` receipt and exit status 1. Inspect the incident ID
before retrying `notify`, which can duplicate an ambiguous delivery.
See [`scripts/README.md`](../scripts/README.md) for its mutation boundary.

`bbh --class <class> --program <program> [--url <page>]` lists the scripts for one
vulnerability class, the program's own helpers included, with what each does, when
to use it and the command to start it. It is `scripts/legwork.py table --class`.

`bbh --find <words>` searches every runnable script in the checkout by job and
prints its path, purpose, subcommands and owning skill; `bbh --list` prints them
all, and `--json` works with both. Scripts that no skill or index names come
last under their own heading: read the code before relying on one. An empty
result means no script's description uses those words, not that no such script
exists, so try another word before writing a new one.

`bbh curl <curl arguments>` runs curl after its turn in the queue that task proxies
and scripts share, so the program's rate limit is kept without thinking about it. With
several URLs or a `[1-9]` range it adds curl's own `--rate`. It can't see the answer, so
a 429 it gets doesn't hold the site for others. Exit 75 means nothing was sent because
the program's requests for today are used up. Scripts need nothing: see
[`pace_requests.py`](../scripts/README.md).

`bbh --root` prints the selected checkout. `bbh --print-command <path>` prints
the resolved path of an existing repository-owned file without running it; this
diagnostic may resolve non-executable files such as a playbook. It does not
assert that the path is executable.

`bbh` runs only repository-relative paths. A missing path or a bare tool name
gets a "did you mean" pointer when a script of that name exists under
`agents/`, `scripts/` or `skills/*/scripts/`. For a script outside the checkout,
such as a scratchpad helper, the absolute-path error prints the form to use
instead: `PYTHONPATH=<root> <root>/.venv/bin/python <path>`. A plain `python3`
cannot import the pinned `bounty_core`, so run BBH tools through `bbh`.

## Adding a runnable BBH skill

1. In the skill, reference the repository-owned script as
   `bbh <repository-relative-script-path> ...`.
2. Do not add a launcher registry entry, absolute checkout path, or
   `the active BBH checkout` fallback.
3. Use normal relative links for skill-local reference files. Normal `bbh`
   dispatch runs only supported repository-owned executables; use the read-only
   `--print-command` diagnostic to locate another repository-owned file.

Reference-only skills need no command entry.

## Lane activation

The launcher intentionally does not use `HARNESS_ROOT`. Install or symlink the
`bbh` launcher from the selected lane's checkout into that lane's command path;
use `./setup.sh --install-dispatchers` when that command path is selected. A
beta agent's `bbh` must resolve to the beta checkout; a stable agent's `bbh`
must resolve to the stable checkout. The command is then identical in both
lanes.

`HARNESS_SHARED_BASE` remains the resolver for external shared program data.

## Dependency check and automatic repair

Before dispatching a Python tool, `bbh` checks for an executable
`.venv/bin/python` and runs the dependency check below. If the interpreter is
missing (and `setup.sh` is present in this checkout, with no linked `.venv`),
`bbh` runs `./setup.sh --install-python-deps` once automatically, keeps tool
stdout clean, prints short progress on stderr, and then dispatches. For
`agents/js_analyzer.py` it also probes `tree_sitter` and
`tree_sitter_javascript` first and repairs a missing parser module the same
way; on a populated checkout venv it also probes `bounty_core` and
`tree_sitter`. `BBH_AUTO_REPAIR=0` disables automatic repair;
`BBH_SKIP_DEP_CHECK=1` skips both the drift and module checks. A linked shared
`.venv` is never written through. If a missing interpreter cannot be repaired,
the command exits 2 with the installer command; a failed repair of an existing
environment prints the installer tail and warning on stderr.

`./setup.sh --install-python-deps` records the sha256 of `requirements.txt` in
`.venv/.bbh-requirements.sha256` after a successful install. When that record
exists, the launcher compares hashes and warns only when the manifest content
changed since the install; the fix is to rerun the installer (or let the
automatic repair above do it for a local venv).

A linked worktree whose `.venv` is a symlink to another checkout's environment
shares that environment. The installer refuses to install through the link, and
the launcher compares the worktree's manifest with the record (or, without one,
with the linked checkout's `requirements.txt`). When they differ, it tells you to
replace the link with a worktree-local venv rather than to rerun the installer.

Without the record (an environment installed before the record existed, or one
restored by hand), the launcher falls back to comparing the manifest's
modification time with the site-packages of the venv's own Python version (from
`pyvenv.cfg`; a leftover `lib/python3.12` next to an active `lib/python3.11` is
ignored). That is a screen, not proof of drift: a fresh checkout or a restored
environment may trigger it even if revisions match. For the pinned Bounty Core
revision, compare the manifest with the installed VCS commit:

```bash
root="$(bbh --root)"
"$root/.venv/bin/python" -c 'import importlib.metadata as m,json; d=m.distribution("bounty-core"); u=json.loads(d.read_text("direct_url.json")); print(u.get("vcs_info",{}).get("commit_id","unknown"))'
```

Read `requirements.txt` in that same root and compare its pinned revision.
An absent distribution or missing VCS metadata needs investigation rather than
being treated as a match. A matching Bounty Core revision does not establish
that every other dependency matches; compare the relevant installed packages
with the manifest too. If the actual environment is mismatched, run the
checkout's documented installer from that root:

```bash
(cd "$(bbh --root)" && ./setup.sh --install-python-deps)
```

The mtime warning persists after a manual comparison because only the installer
records verification; one installer run replaces the screen with the hash check.
`BBH_SKIP_DEP_CHECK=1` suppresses the check for an individual invocation; it is
not proof that the environment is current.
