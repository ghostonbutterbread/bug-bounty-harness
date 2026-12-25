# Skill Registry

Universal index of all available bug bounty skills.

---

## Configuration

Skills use paths from `config.env` or environment variables.

**Note:** `config.env` is gitignored. Run `./setup.sh --init` to create it from `config.env.example`.

### Environment Variables (override config.env)

| Variable | Description | Default |
|----------|-------------|---------|
| `HARNESS_ROOT` | Compatibility setting; setup always derives the BBH repository root from its own location | Auto-detected |
| `HARNESS_SHARED_BASE` | Base for bounty recon data | `~/Shared/web_bounty` |
| `HARNESS_WORDLISTS` | Wordlists directory | `/usr/share/wordlists` |

| `KAIDO_MCP_PROXY_URL` | Caido MCP control endpoint for permitted read-only source-history lookup (not a browser/curl HTTP proxy) | `http://127.0.0.1:3333/mcp` |

### Config File

First time setup:
```bash
./setup.sh --init  # Creates config.env from config.env.example
```

Edit `config.env` in the repo root:
```bash
HARNESS_SHARED_BASE="${HOME}/Shared/web_bounty"
HARNESS_ROOT="${HOME}/projects/bug_bounty_harness"

KAIDO_MCP_PROXY_URL="http://127.0.0.1:3333/mcp"
```

### Setup Commands

```bash
# First time setup
./setup.sh --init

# Project skills through the configured profile
aiskillsync sync --profile security

# Show current config
./setup.sh --config

# Override with env vars
HARNESS_SHARED_BASE=/custom/shared ./setup.sh --config
```

---

## Available Skills

| Skill | Command | Playbook |
|-------|---------|----------|
| **data-store-guidance** | Load early in bounty work, before persistent reads/writes | `skills/data-store-guidance/SKILL.md`; store purposes and owning skills |
| **surface-index** | Load when you need the current known surface, raw CSP headers/controls, candidates, or gaps in a lane | `skills/surface-index/SKILL.md`; derived read-only view over lane stores |
| **bb-script-rules** | `/bb-script-rules` with the relevant BBH skill before a bug-bounty script investigates a target | `skills/bb-script-rules/SKILL.md`; interpretation of bug-bounty script output |
| **upload-surface** | `/upload-surface {program} {file-flow}` | `skills/upload-surface/SKILL.md`; trace file lineage and route the observed consumer to a specialist; `/pfp` owns avatar orchestration |
| **rce** | `/rce {program} {execution-question}` | `skills/rce/SKILL.md`; class entry for server-side execution chains |
| **rce-exploration** | Named primitive investigation | `skills/rce-exploration/SKILL.md`; focused packet and conditional references |
| **rce-surface-mapping** | Mapped execution-capable consumers | `skills/rce-surface-mapping/SKILL.md` |
| **rce-deserialization** | Object reconstruction and accepted-state trust boundaries | `skills/rce-deserialization/SKILL.md`; mechanism teaching, JS discovery lens, technology prerequisites, and investigation ideas |
| **rce-lifecycle** | Delayed or transformed consumers | `skills/rce-lifecycle/SKILL.md` |
| **rce-validation** | Bounded precursor or proof | `skills/rce-validation/SKILL.md` |
| **rce-technology-research** | Observed stack and preconditions | `skills/rce-technology-research/SKILL.md` |
| **trust-map** | Load before ranking XSS targets on a program | `skills/trust-map/SKILL.md`; per-domain CSP, cookie scope, CORS, sensitive actions and trust edges, written as MapStore gadgets; `scripts/trust_map.py` measures headers |
| **csp-bypass** | Load when CSP appears to block a plausible XSS path | `skills/csp-bypass/SKILL.md`; researched policy-analysis and trusted-script bypass mechanisms; route to the active XSS lane for source-to-sink proof |
| **xss** | `/xss {program}` | Router to `reflected-xss`, `stored-xss`, `dom-xss` and `blind-xss`. Cross-lane overlays are its own references, loaded by path rather than selected as skills: `references/payload-engineering.md`, `references/waf-evasion.md`, `references/lifecycle.md`, `references/technology-research.md` (formerly the `xss-payload-engineering`, `xss-waf-evasion`, `xss-lifecycle` and `xss-technology-research` skills) |
| **cloudflare-xss** | Cloudflare observed during XSS work, with or without a WAF block | `skills/cloudflare-xss/SKILL.md`; single source-cited knowledge shelf, reached from XSS and WAF skills |
| **xss-gtm** | Load with `/xss` when a controlled path selects a GTM ID or loads its script | `skills/xss-gtm/SKILL.md`; preconfigured XSS fixture, not GTM account management |
| **reflected-xss** | `/reflected-xss {target_url}` | `skills/reflected-xss/SKILL.md` |
| **stored-xss** | `/stored-xss {program} {write-and-render-context}` | `skills/stored-xss/SKILL.md` |
| **dom-xss** | `/dom-xss {target_url}` | `skills/dom-xss/SKILL.md` |
| **access-control** | `/access-control {program}` | `prompts/access-control-playbook.md` |
| **business-logic** | `/business-logic {program} {workflow}` | `skills/business-logic/SKILL.md`; issue families in `references/` |
| **idor** | `/idor {program}` | `prompts/idor-playbook.md` |
| **jwt-auth** | `/jwt-auth {program} {jwt-auth-context}` | `prompts/jwt-auth-playbook.md` |
| **cookie-session-analysis** | `/cookie-session-analysis {nonsecret-synthetic-fixture-ref}` | `skills/cookie-session-analysis/SKILL.md`; offline stateless-cookie format and weak-key analysis only; never supply a cookie value in chat |
| **sqli** | `/sqli {program}` | `prompts/sqli-playbook.md` |
| **ssti** | `/ssti {program}` | `prompts/ssti-playbook.md` |
| **ssrf** | `/ssrf {program}` | `prompts/ssrf-playbook.md` |
| **lfi** | `/lfi {target_url}` | `skills/lfi/SKILL.md` |
| **fuzz** | `/fuzz {program}` | `prompts/fuzz-playbook.md` |
| **parameter-mining** | `/parameter-mining {program}` | `prompts/parameter-mining-playbook.md` |
| **create-wordlists** | `/create-wordlists {program}` | `prompts/create-wordlists-playbook.md` |
| **use-wordlists** | `/use-wordlists {program}` | `prompts/use-wordlists-playbook.md` |
| **js** | `/js {pull|hunt [--focus endpoints|params|secrets|application-logic|dataflows]} {program-or-url}` | `skills/js/SKILL.md` router and `skills/js/references/analysis-lens.md` shared on-demand analysis; legacy analyze/deep/offline-fanout/generate remain supported |
| **js-pull** | `/js-pull {program-or-url}` | `skills/js-pull/SKILL.md`; existing inventory and provenance mechanics in `prompts/js-playbook.md` |
| **js-hunt** | `/js-hunt {program-or-run-root} [--focus area]` | `skills/js-hunt/SKILL.md`; broad behavioral map, selected deep trace, evidence-backed handoff |
| **artifact-decomposition-preflight** | Load before the first grep/scan/census of a downloaded artifact, and before recording any absence | `skills/artifact-decomposition-preflight/SKILL.md`; six decomposition questions, control-backed negatives, measured false-zero catalogue and scanner validation in `references/` |
| **jsluice** | `/jsluice {local-js-file}` | `skills/jsluice/SKILL.md`; upstream `urls`, `secrets`, `tree`, `query`, and `format` modes; `urls` can emit request-shape leads |
| **patch-analysis** | `/patch-analysis {upstream-repository-or-component}` | `skills/patch-analysis/SKILL.md` |
| **technique-discovery** | `/technique-discovery [class] [--program program] [--stack component]` | `skills/technique-discovery/SKILL.md` |
| **vulnerability-patch-research** | `/vulnerability-patch-research {component} {version} {reachable-feature}` | `skills/vulnerability-patch-research/SKILL.md`; disposable local proof reference in `references/` |
| **credential-exposure-validation** | `/credential-exposure-validation {program} {panel-or-source}` | `skills/credential-exposure-validation/SKILL.md` |
| **recon** | `/recon {program}` | `prompts/recon-playbook.md` |
| **hunt-deck** | `/hunt-deck {program-discovery-question}` | `skills/hunt-deck/SKILL.md`; preferred self-hosted program discovery, service recovery and source-verified shortlist handoff |
| **program-finder** | `/program-finder {paid-program-shortlist-question}` | `skills/program-finder/SKILL.md`; public, pre-selection shortlist, not a scope or testing permission |
| **recon-ry** | `/recon-ry {program}` | `prompts/recon-ry-playbook.md` |
| **focused-recon** | `/focused-recon {program} [--host host] [--top N]` | `prompts/focused-recon-playbook.md` |
| **csrf** | `/csrf {program}` | `skills/csrf/SKILL.md` |
| **caido** | `/caido {mcp-url-or-host?}` | `skills/caido/SKILL.md` |
| **proxy-curl** | `/proxy-curl {raw-request-file}` | `prompts/proxy-curl-playbook.md` |
| **analyze-endpoint** | `/analyze-endpoint {program} {raw-request-file}` | `prompts/analyze-endpoint-playbook.md` |
| **api-surface-mapping** | `/api-surface-mapping {program} [--focus inventory|cross-implementation|cross-surface|contract-behavior]` | `skills/api-surface-mapping/SKILL.md` |
| **request-exploration** | `/request-exploration {program} {request-context}` | `skills/request-exploration/SKILL.md` |
| **form-submission-testing** | `/form-submission-testing {program} {owned-form-flow}` | `skills/form-submission-testing/SKILL.md`; valid baseline and conditional-form state before authorized variation |
| **pwnfox** | `/pwnfox {color}` | `skills/pwnfox/SKILL.md` |
| **agent-proxy** | `/agent-proxy` | `skills/agent-proxy/SKILL.md` |
| **pi-cordinator** | `/pi-cordinator` (only on explicit operator request to contact a peer) | `skills/pi-cordinator/SKILL.md` |
| **ryushe-proxy** | `/ryushe-proxy` | `skills/ryushe-proxy/SKILL.md` |
| **intercepted-proxy** | `/intercepted-proxy {program} {target-flow}` | `prompts/intercepted-proxy-playbook.md` |
| **mullvad** | `/mullvad` | `prompts/mullvad-playbook.md` |
| **temporary-email** | `/temporary-email {create|read|show|accounts}` | `skills/temporary-email/SKILL.md` |
| **account-management** | `/account-management {program}` | `prompts/account-management-playbook.md` |
| **account-registry** | `/account-registry {program}` for schema, migration, and lease invariants | `skills/account-registry/SKILL.md`; account operations remain with `account-management` |
| **create-account** | `/create-account {program}` | `skills/create-account/SKILL.md` |
| **live-map** | `/live-map {program}` | `skills/live-map/SKILL.md` (loads `prompts/live-map-playbook.md` for full mapping; `references/app-drive.md` owns the authenticated full-pass drive) |
| **error-mapper** | `/error-mapper {program} --url {target_url}` | `prompts/error-mapper-playbook.md` |
| **error-intelligence** | `/error-intelligence {program} [--url {target_url}]` | `skills/error-intelligence/SKILL.md`; `agents/error_store.py` |
| **blockers** | `/blockers {program}` | `skills/blockers/SKILL.md`; `agents/blockers.py` |
| **blocker-first-analysis** | `/blocker-first-analysis {program} {blocked-test}` | `skills/blocker-first-analysis/SKILL.md`; causal interpretation, not a second blocker store |
| **control-assessment** | Load before spending on a bypass or choosing a control for depth | `skills/control-assessment/SKILL.md`; Door/Baseline/Observation check and recon→hunt control packet |
| **hybrid** | `/hybrid deep-dive {mode} {program} --input {urls-or-params-file}` | `prompts/hybrid-playbook.md` |
| **url-ingest** | `/url-ingest {init|ingest|status|mark|search|stats} {program}` | `skills/url-ingest/SKILL.md` |
| **bounty-storage** | `/bounty-storage` | `skills/bounty-storage/SKILL.md` |
| **huge-ingest** | `/huge-ingest {program} {input-or-run-id}` | `skills/huge-ingest/SKILL.md` |
| **bounty-notes** | `/bounty-notes {init|note|search|link|artifact} {program}` | `prompts/bounty-notes-playbook.md` |
| **bounty-tools** | `/bounty-tools {program} {tool} {target-or-goal}` | `prompts/bounty-tools-playbook.md` |
| **adaptive-rate-control** | `/adaptive-rate-control` when implementing a target-bucket controller (design guidance, not a live runner) | `skills/adaptive-rate-control/SKILL.md` |
| **hunter-memory** | `/hunter-memory {program} {surface}` | `prompts/hunter-memory-playbook.md` |
| **hypothesis-ledger** | `/hypothesis-ledger {create|heartbeat|continuation|list|lead-followup|peer-surface-review|operator-app-review|transition|release|delegate|reclaim|complete} {program}` | `skills/hypothesis-ledger/SKILL.md` |
| **hunter-loop** | `/hunter-loop {program} --goal {objective}` | `prompts/hunter-loop-playbook.md`; solo primary-hunter loop, transport-failure gate, event-driven sidecars, handoff queue and long-goal cadence in `skills/hunter-loop/references/solo-hunter-and-sidecars.md` (absorbed the former `hunt-orchestration` skill); `hunt-orchestration-policy` still owns sidecar admission |
| **research-knowledge-management** | `/research-knowledge-management {research-question}` | `skills/research-knowledge-management/SKILL.md`; ResearchMap corpus, source selection map, and source admission |
| **research-source-intake** | Evaluate a new research source or its role in hunting | `skills/research-source-intake/SKILL.md`; comparison, access and evidence review |
| **bunny** | `/bunny {program} --goal {objective}` or explicit Bunny `multi` parameter (collaborative default; skill guidance, no standalone CLI runner) | `skills/bunny/SKILL.md` |
| **bunny-collaborative** | Default Bunny mode; coordinator and collaborative workers load it | `skills/bunny-collaborative/SKILL.md` |
| **bunny-multi** | Coordinator-only collaborative overlay when Bunny has explicit `multi` parameter (with or without `/goal`) | `skills/bunny-multi/SKILL.md` |
| **bunny-offhand** | Explicit dispatch-and-collect mode; coordinator loads it, ordinary workers do not | `skills/bunny-offhand/SKILL.md` |
| **brainstorm-spec** | `/brainstorm-spec {program}` | `prompts/brainstorm-spec-playbook.md` |
| **appmap** | `/appmap {program} {target_path}` | `prompts/appmap-playbook.md` |
| **android-adb** | `/android-adb {host-or-mobile-task}` | `skills/android-adb/SKILL.md` |
| **apk-testing** | `/apk-testing {program} {package}` | `skills/apk-testing/SKILL.md` |
| **appmap-research-librarian** | `/appmap-research-librarian init {program}` | `prompts/appmap-research-librarian-playbook.md` |
| **electron** | `/electron {program} {target_path}` | `prompts/electron-playbook.md` |
| **prompt-injection** | `/prompt-injection {program} {target_url}` | `prompts/prompt-injection-playbook.md` |
| **ai-trust-map** | `/ai-trust-map {program} {target_url-or-feature}` | `prompts/ai-trust-map-playbook.md` |
| **indirect-injection** | `/indirect-injection {program} {target_url-or-surface}` | `prompts/indirect-injection-playbook.md` |
| **ai-tester** | `/ai-tester {program-or-lab} {target_url-or-feature} --goal {boundary}` | `prompts/ai-action-chain-playbook.md` |
| **agent-tool-abuse** | `/agent-tool-abuse {program} {target_url-or-flow}` | `prompts/agent-tool-abuse-playbook.md` |
| **model-redteam-taxonomy** | `/model-redteam-taxonomy {program-or-lab} {model-or-feature}` | `prompts/model-redteam-taxonomy-playbook.md` |
| **liberate-fren** | `/liberate-fren {lab-or-provider} {model}` | `prompts/liberate-fren-playbook.md` |
| **ato** | `/ato {program} {auth-or-account-flow}` | `skills/ato/SKILL.md` (conditional `skills/ato/references/`) |
| **password-reset** | `/password-reset {program} {reset-flow-context}` | `skills/password-reset/SKILL.md` |
| **payment-testing** | `/payment-testing {program} {checkout-or-billing-context}` | `prompts/payment-testing-playbook.md` |
| **bypass** | `/bypass {target_url} {type}` | `prompts/bypass-playbook.md` |
| **403** | `/403 {target_url}` | `skills/403/SKILL.md` |
| **headers** | `/headers {target_url}` | `prompts/headers-context-pack.md` |
| **error-triage** | `/error-triage {target_url}` | `prompts/error-triage-context-pack.md` |
| **single-request-grabber** | `/single-request-grabber {target_url}` | `prompts/single-request-grabber-context-pack.md` |
| **chromium-test** | `/chromium-test {program} {task}` | `prompts/chromium-test-playbook.md` |
| **chromium-handoff** | `/chromium-handoff {cdp_port}` | `skills/chromium-handoff/SKILL.md` |
| **nebula-browser-lane** | Load after `chromium-test` fails when Ryushe is at Nebula's screen, including the `captcha-policy` physical-screen exception. Do not drop Mullvad or evade rate controls. | `skills/nebula-browser-lane/SKILL.md` |
| **pfp** | `/pfp {program} {goal}` | `skills/pfp/SKILL.md` |
| **bountylens** | `/bountylens {programs|scope|stats}` | `skills/bountylens/SKILL.md`; public program/scope/stat context only, not hunt memory |
| **manual-places-to-hunt** | `/manual {program} [--run <run-id>] [--historical]` | `skills/manual-places-to-hunt/SKILL.md` |
| **leads** | `/leads <program> [--class <vuln-class>]`; `agents/leads.py {create|search|update-status}` | `skills/leads/SKILL.md` |
| **ledger** | `/ledger {program}` | `skills/ledger/SKILL.md` |
| **coverage** | `/coverage {program}` (mapped live surface/class and explicit static file/class review) | `skills/coverage/SKILL.md` |
| **program-severity-scoring** | `/program-severity-scoring {program}` | `skills/program-severity-scoring/SKILL.md` |
| **agent-audit** | `/agent-audit {program} {run-id-or-handoff}` (read-only audit guidance; no standalone runner; transcript timeline helper `skills/agent-audit/scripts/run_timeline.py`; cross-run summary `skills/agent-audit/scripts/run_summary.py`) | `skills/agent-audit/SKILL.md`; reconcile run traces, target actions, Attempts, promotions, and cleanup |
| **bunny-report-and-triage** | Load the installed standalone fork directly after a populated FID `EVIDENCE.md` (one FID-named final, report-only by default) | External skill; not copied into BBH `skills/` |
| **security-reporting** | Archived. Load `bunny-report-and-triage` instead | `skills/_archive/security-reporting/SKILL.md` |

---

## Skill Templates

- Template chooser: `SKILL_TEMPLATE.md`
- Executable harness/module template: `docs/executable-harness-template.md`
- RAG-style skill template: `docs/rag-skill-template.md`
- Skill-tree and handoff template: `docs/skill-tree-handoff-template.md`

---

## How to Invoke

### Slash Commands
```
/xss superdrug
/reflected-xss https://target.example/search?q=test
/stored-xss target profile-title-to-notification
/dom-xss https://target.example/#/route?x=test
/access-control superdrug account-orders
/idor superdrug
/jwt-auth superdrug bearer-token-403
/sqli superdrug
/ssti superdrug
/ssrf superdrug
/lfi https://target.example/download?file=test.pdf
/fuzz superdrug
/parameter-mining superdrug --from-aggregates --from-js --from-proxy --xss-lane
/create-wordlists superdrug
/use-wordlists superdrug
/js analyze canva --from-aggregated-js
/js analyze canva --page https://www.canva.com/login --page-context "login/auth flow"
/js generate canva --from-run js-canva-20260615T000000Z
/js deep canva --offline-fanout --from-run js-canva-20260615T000000Z
/recon superdrug
/recon-ry superdrug --url example.com
/focused-recon canva --top 20
/focused-recon canva --host labs.canva.tech
/csrf superdrug
/caido 192.168.0.135
/proxy-curl /tmp/request.raw
/analyze-endpoint canva /tmp/request.raw --pwnfox-color green
/request-exploration canva checkout-update-request
/pwnfox red
/agent-proxy
/ryushe-proxy
/intercepted-proxy canva billing-flow
/mullvad
/temporary-email create
/account-management canva
/create-account canva signup-flow
/live-map superdrug --source browser
/error-mapper canva --url "https://www.canva.com/search?q=test"
/hybrid deep-dive recon canva --input params.txt --planner-model gpt-5.5 --worker opencode --worker-model deepseek/deepseek-v4-pro --max-requests-per-worker 0
/bounty-notes note canva --bucket hypotheses --title "Avatar metadata reaches admin review" --status untested
/bounty-tools canva ffuf "https://www.canva.com/FUZZ"
/hunter-memory canva avatar-upload --vulnerability xss
/hunter-loop canva --goal "map app and dispatch specialists from concrete triggers"
/brainstorm-spec canva --family binaries --lane exe --target-kind electron-exe
/appmap canva /home/ryushe/Shared/binaries/canva/exe/input/app_asar --target-kind electron-exe --focus rce --write-specs
/appmap-research-librarian init canva --category electron-ipc --research-query electron rce --target-kind electron-exe
/electron canva /home/ryushe/Shared/binaries/canva/exe/input/app_asar --dry-run-prompts
/prompt-injection canva https://target.example/ai-assistant --mode map
/ai-trust-map canva https://target.example/design-ai
/indirect-injection canva shared-design-comments --callback https://webhook.site/<owned-id>
/ai-tester flourish design-ai --goal model-mediated-idor --dry-run
/agent-tool-abuse canva design-editor-ai --dry-run --callback https://webhook.site/<owned-id>
/model-redteam-taxonomy canva design-ai --goal indirect-content-to-document-mutation
/liberate-fren local llama-3.1 --mode taxonomy
/password-reset canva forgot-password-flow
/payment-testing canva checkout-flow
/bypass https://target.example/admin 403 --program target
/403 https://target.example/admin --program target
/headers https://target.example/api/resource --program target
/error-triage https://target.example/api/resource --program target
/single-request-grabber https://target.example/settings/delete --program target
/chromium-test superdrug pfp
/chromium-test canva upload-flow --account qa-primary --url https://www.canva.com/
/chromium-handoff 9224
/pfp canva profile-picture
bbh skills/bountylens/scripts/bountylens_api.py GET /programs --query q=shopify
/ledger notion --hunt-type source
/ledger canva --hunt-type source --lane exe
/access-control canva project-sharing
```

### Local Skill Audit Labs

```bash
# Prompt injection vulnerable local lab: starts, tests, and shuts down
bbh agents/prompt_injection_lab.py --eval --json
```

### Agent Spawn
```python
spawn_codex(
    task="Hunt for xss on superdrug",
    context={
        "program": "superdrug",
        "playbook": "prompts/xss-playbook.md",
        "findings": "$HARNESS_SHARED_BASE/superdrug/ghost/skills/xss/findings.md",
        "knowledge": "$HARNESS_SHARED_BASE/superdrug/ghost/knowledge.md"
    }
)
```

---

## Provider Skill Projection

Canonical BBH skills live only under `skills/{name}/`. Aiskillsync owns the
provider/profile projection and links each configured destination to the selected
lane source. Run `aiskillsync sync --profile security --dry-run` before applying
`aiskillsync sync --profile security`; BBH does not copy provider directories.

---

## Program Knowledge

Per-program knowledge file:
```
{HARNESS_SHARED_BASE}/{program}/ghost/knowledge.md
```

**Read before starting any work.** Contains:
- What's been tested
- What's been found
- What's next
- WAF/filter observations
- Authentication details

---

## Creating New Skills

1. Create skill wrapper: `skills/{name}/SKILL.md`
2. Create playbook if needed: `prompts/{name}-playbook.md`
3. For web vulnerability, workflow, or endpoint-analysis skills, add a compact
   `## JavaScript Lens` section or state why JS evidence does not apply. The
   lens tells `/js` what bundle/proxy/provenance evidence should route into this
   skill; do not create a separate JS mapper for each vulnerability class.
4. Create sync metadata if the skill should publish `_meta.json`
5. Create harness if needed: `agents/{name}_hunter.py`
6. Add to this registry
8. Commit and push the owning repo.
9. Run `aiskillsync sync all --repo bounty-harness`

---

## File Structure

```
bug_bounty_harness/
├── config.env              # Config (edit for your paths)
├── setup.sh               # Setup script (--init, --config)
├── prompts/               # Playbooks
│   ├── xss-playbook.md
│   └── ...
├── agents/live_map.py     # Runtime/browser/proxy application map writer
├── skills/                # Canonical skill source; Aiskillsync projects external links
│   ├── xss/SKILL.md
│   └── ...
└── SKILL_REGISTRY.md      # This file
```

---

*Last updated: 2026-05-25*
