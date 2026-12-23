# Bug Bounty Harness

Multi-agent bug bounty hunting framework. Supports XSS, IDOR, SQLi, SSRF, fuzzing, and recon.

---

## Quick Start

```bash
# First time setup (creates BBH directories and dependencies)
./setup.sh --init

# Project the selected BBH lane to configured agent runtimes
aiskillsync sync --profile security

# Show current config
./setup.sh --config

# Install the lane-safe BBH command launcher
./setup.sh --install-dispatchers
```

Repository-owned tools invoked from skills use
`bbh <repository-relative-script-path> ...`; see
[docs/bbh-launcher.md](docs/bbh-launcher.md).

### Program initialization

Before an agent starts a new or stale program, pull scope and initialize the
canonical Shared and mounted-artifact lanes:

```bash
bbh scripts/program_init.py example --platform bugcrowd --lane web

# Add APK storage when the program has a mobile surface.
bbh scripts/program_init.py example --platform bugcrowd --lane web --lane apk

# Use only when scope must be imported manually; the manifest records this state.
bbh scripts/program_init.py example --skip-scope
```

The command is idempotent and never deletes existing program state. It creates
the Bounty Core Shared layout, recon seeds from pulled scope, and a non-secret
`/mnt/bounty/<program>/` artifact library. Use `--dry-run` to preview paths.

---

## ResearchMap

ResearchMap is the local CLI for a synced, Markdown-authoritative portable AppSec
research corpus. It complements target-specific MapStore observations: use it to
retrieve cited mechanisms and code signals when a plausible surface needs fresh
hypotheses.

```bash
bbh scripts/research_map.py init
bbh scripts/research_map.py validate
bbh scripts/research_map.py index
bbh scripts/research_map.py query --terms "sanitizer svg" --class xss
```

The default corpus is `~/notes/appsec/research/`; the SQLite index is generated
locally from Markdown cards. Cards have a deliberately high admission bar: one
narrow, cited technology-specific vector (for example, an endpoint/header or
parser differential), its recognition signals, a small discriminating check,
and its limits. Broad methodology, tool descriptions, architecture guidance,
and mindset material belong outside ResearchMap. See [docs/research-map.md](docs/research-map.md).

## Patch research

BBH owns [`vulnerability-patch-research`](skills/vulnerability-patch-research/SKILL.md):
an observed open-source component/version and reachable feature start bounded
known-CVE and initially independent release-diff lanes alongside recon. When a
local proof could be destructive, use a disposable, task-owned Docker instance
or stronger VM, preserve evidence, then verify exact cleanup; see its
[`disposable-local-proof` reference](skills/vulnerability-patch-research/references/disposable-local-proof.md).
Local proof does not authorize destructive testing of a live target or public
PoC publication.

## Explicit `/goal` runs

The explicit `/goal` workflow is opt-in: `goal_router.py` classifies the stated
bug-bounty objective and
selects a broad-program, focused-surface, technology-review, continuation, or
revalidation route without changing ordinary agent behavior.

```bash
bbh scripts/goal_router.py plan --program example --objective "Find a new vulnerability"
bbh scripts/goal_router.py init --program example --objective "Assess preview for XSS" \
  --class xss --run-dir /tmp/example-goal
```

See [docs/goal-runs.md](docs/goal-runs.md).

---

## Automated Recon

Scheduled reconnaissance, queue orchestration, authenticated FFUF/Arjun execution,
and smart-fuzzing automation live in the dedicated private repository:

```text
https://github.com/ghostonbutterbread/auto-recon
```

Bug Bounty Harness remains the general-purpose research and testing harness.

### JavaScript module status

The JavaScript module is currently **artifact-only**. It prepares local packet,
brainstorm, and MapStore-candidate artifacts, but is intentionally disconnected
from `zero_day_team` and does not invoke a deep-recon/runtime agent path.

---

## Configuration

Paths are configured via `config.env` or environment variables.

**Note:** `config.env` is gitignored. Copy `config.env.example` to create your own.

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `HARNESS_ROOT` | Compatibility setting; setup always derives the BBH repository root from its own location | Auto-detected |
| `HARNESS_SHARED_BASE` | Canonical shared bounty root, including Recon Bus aggregate reads and writes. Saved scope moves with it: `scopes/` and `bounty_recon/` sit next to this folder | `~/Shared/web_bounty` |
| `HARNESS_WORDLISTS` | Wordlists (SecLists and other discovery lists) | `/usr/share/wordlists` |


### Setup (First Time)

```bash
./setup.sh --init
# This creates config.env from config.env.example
# Then edit config.env with your paths
```

### Override with Environment

```bash
HARNESS_SHARED_BASE=/custom/shared ./setup.sh --config
```

---

## Available Skills

| Skill | Command | Description |
|-------|---------|-------------|
| **xss** | `/xss {program}` | Cross-Site Scripting |
| **idor** | `/idor {program}` | Insecure Direct Object Reference |
| **sqli** | `/sqli {program}` | SQL Injection |
| **ssrf** | `/ssrf {program}` | Server-Side Request Forgery |
| **fuzz** | `/fuzz {program}` | Web fuzzing / directory enumeration |
| **recon** | `/recon {program}` | Reconnaissance / endpoint discovery |
| **bounty-storage** | `/bounty-storage` | Route Shared, mounted artifacts, and scratch safely |
| **huge-ingest** | `/huge-ingest {program} {input-or-run-id}` | Manifest and packetize large artifact datasets |

---

## Architecture

```
bug_bounty_harness/
├── config.env              # Config (edit for your paths)
├── setup.sh               # Setup script
├── prompts/               # Playbooks (shared source of truth)
├── skills/                # Canonical skill source; Aiskillsync projects it externally
├── shared/
    └── knowledge-template.md
```

---

## For Agents

### Bootstrap Any Agent

Start with `agents/index.md`, then load the shared policy chain and the one BBH
skill selected by the immediate task. `INSTRUCTIONS.md` is a compatibility
pointer, not a p...[truncated]
### Skill Index

See `SKILL_REGISTRY.md` for:
- All available skills
- How to invoke each
- Config options
- How to create new skills
- Which template to use for executable harness modules vs RAG-style skills

### Agent Workflow

1. Load the policy chain and inspect scope/account context.
2. Make fresh observations on one bounded surface.
3. Query MapStore only with a concrete dedupe, fact, coverage, or gadget questi...[truncated]
---

## Projecting Skills

```bash
aiskillsync sync --profile security --dry-run
aiskillsync sync --profile security
```

BBH owns canonical `skills/` and the lane-safe `bbh` dispatcher. Aiskillsync
owns provider/profile projection, selected lanes, managed symlink reconciliation,
and destination conflict handling. Do not use BBH to copy provider skill trees.

---

## File Locations

| Purpose | Location |
|---------|----------|
| Program knowledge | `{HARNESS_SHARED_BASE}/{program}/ghost/knowledge.md` |
| XSS findings | `{HARNESS_SHARED_BASE}/{program}/ghost/skills/xss/findings.md` |
| IDOR findings | `{HARNESS_SHARED_BASE}/{program}/ghost/skills/idor/findings.md` |
| SQLi findings | `{HARNESS_SHARED_BASE}/{program}/ghost/skills/sqli/findings.md` |
| SSRF findings | `{HARNESS_SHARED_BASE}/{program}/ghost/skills/ssrf/findings.md` |
| Fuzz findings | `{HARNESS_SHARED_BASE}/{program}/ghost/skills/fuzz/findings.md` |
| Recon findings | `{HARNESS_SHARED_BASE}/{program}/ghost/skills/recon/findings.md` |

---

## Creating New Skills

1. Read `SKILL_TEMPLATE.md` and choose a track.
2. For executable helpers, follow `SCRIPT_POLICY.md`; for live-action harness
   behavior, also use `docs/executable-harness-template.md`.
3. For RAG-style skills, use `docs/rag-skill-template.md`.
4. For router skills that hand off to child lanes, also use `docs/skill-tree-handoff-template.md`.
5. Create the lean skill wrapper: `skills/{name}/SKILL.md`.
6. Put verbose method in `prompts/{name}-playbook.md` or lane-specific `references/`.
7. Put standalone skill helpers in `skills/{name}/scripts/`. Add importable
   harness runtime code to a responsibility-owned `agents/` package only when
   the skill needs shared runtime implementation.
8. Add the skill or module to `SKILL_REGISTRY.md`.
9. Run the configured Aiskillsync profile sync and verify its dry-run becomes a no-op.

See `SKILL_TEMPLATE.md` for the template chooser.

## Directory Conventions

BBH code is being cleaned up incrementally. New reusable implementation code
should live in responsibility-owned packages under `agents/`. Update in-repo
imports to canonical package paths and delete old flat wrappers when tests and
review show no known consumers remain. Keep temporary shims only for known
public compatibility needs. See `docs/directory-conventions.md` before moving
modules or adding new harness helpers.

---

## Tools

| Tool | Purpose |
|------|---------|
| `screenshot_tool.py` | Batch screenshot URLs |
| `browser_block_fix.py` | Bypass Akamai/Cloudflare |
| `url_probe.py` | Probe URLs for liveness |
| `payload_mutator.py` | Generate WAF bypass payloads |

---

*For detailed architecture, see SPEC.md*
