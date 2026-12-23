#!/usr/bin/env python3
"""Initialize canonical Shared and mounted-artifact lanes for a bounty program.

The initializer is deliberately idempotent: it creates missing directories and
front-door metadata but never removes or overwrites existing program state.
Scope is required by default; pass either ``--platform`` (to pull it) or
``--skip-scope`` (to record that the program needs a manual scope source).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

# Direct execution sets sys.path to scripts/, not the harness root.
HARNESS_ROOT = Path(__file__).resolve().parents[1]
if str(HARNESS_ROOT) not in sys.path:
    sys.path.insert(0, str(HARNESS_ROOT))

from agents.artifact_root import preflight_artifact_paths, resolve_artifact_root
from agents.scope_puller import UNPARSED_EXCLUSIONS_EXIT, canonical_program_slug, run_pull
from agents.scope_seed_files import recon_seed_lines, scopes_base
from agents.scope_manager import ScopeManager
from agents.storage_resolver import (
    BINARIES_FAMILY,
    WEB_FAMILY,
    canonical_program,
    ensure_layout,
    normalize_program,
    resolve_storage,
)

LANE_FAMILIES = {
    "web": WEB_FAMILY,
    "api": WEB_FAMILY,
    "apk": BINARIES_FAMILY,
    "exe": BINARIES_FAMILY,
    "mac": BINARIES_FAMILY,
}


# Matches the documented agent rule: pull only when the saved scope is 7+ days old.
SCOPE_REFRESH_DAYS = 7


def _mkdirs(paths: Iterable[Path], *, dry_run: bool) -> list[str]:
    created: list[str] = []
    for path in paths:
        if not path.exists():
            created.append(str(path))
            if not dry_run:
                path.mkdir(parents=True, exist_ok=True)
    return created


def _write_once(path: Path, text: str, *, dry_run: bool) -> bool:
    if path.exists():
        return False
    if not dry_run:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return True


def _artifact_paths(program: str, lane: str, root: Path) -> list[Path]:
    program_root = root / program
    if lane in {"web", "api"}:
        surface = program_root / lane
        return [
            surface / "recon" / "fuzzing",
            surface / "recon" / "subdomains" / "runs",
            program_root / "web" / "recon" / "js" / "_library" / "downloads",
            program_root / "web" / "recon" / "js" / "_library" / "sourcemaps",
            program_root / "web" / "recon" / "js" / "_library" / "chunks",
            surface / "recon" / "pages",
            surface / "recon" / "api",
            surface / "screenshots" / "admin",
            surface / "screenshots" / "auth",
            surface / "screenshots" / "billing",
            surface / "screenshots" / "settings",
            surface / "screenshots" / "unknown",
            surface / "screenshots" / "runs",
            surface / "proxy" / "flows",
            surface / "proxy" / "har",
            surface / "proxy" / "runs",
            surface / "videos",
            surface / "cdp-traces",
            surface / "reports-heavy",
        ]
    surface = program_root / lane
    return [
        surface / "static" / "decompile",
        surface / "static" / "jadx" / "runs",
        surface / "static" / "apktool",
        surface / "dynamic" / "traces",
        surface / "dynamic" / "frida",
        surface / "dynamic" / "screenshots",
        surface / "runs",
        surface / "reports-heavy",
    ]


def _shared_lane_paths(layout) -> list[Path]:
    paths = [
        layout.recon_root / "_meta",
        layout.recon_root / "_archive",
        layout.lane_root / "findings",
        layout.lane_root / "scripts",
    ]
    return [path for path in paths if path is not None]


def _read_scope(program: str) -> tuple[set[str], set[str]]:
    scope = ScopeManager(program)
    return scope.domains, scope.urls


def _preserve_existing(paths: Iterable[Path]) -> dict[Path, bytes]:
    """Keep Bounty Core's create-only setup from replacing curated files."""
    return {path: path.read_bytes() for path in paths if path.exists()}


def _restore_existing(saved: dict[Path, bytes]) -> None:
    for path, content in saved.items():
        path.write_bytes(content)


def _seed_recon_files(recon_root: Path, domains: set[str], urls: set[str], *, dry_run: bool) -> dict[str, int]:
    url_lines, wild_lines = recon_seed_lines(domains, urls)
    seeds = {
        "urls": len(url_lines),
        "wildcards": len(wild_lines),
    }
    for name, lines in (("urls.txt", url_lines), ("wild.txt", wild_lines)):
        body = "\n".join(lines) + ("\n" if lines else "")
        _write_once(recon_root / name, body, dry_run=dry_run)
    return seeds

def _collection_handoff(
    program: str,
    domains: set[str],
    urls: set[str],
    *,
    mode: str,
    include_docs: bool,
    artifact_root: Path,
    artifact_host: str,
    auth_alias: str | None = None,
) -> dict[str, object]:
    """Stable dependency packets for an agent coordinator, not scanner commands."""
    # The authenticated app drive is part of the full baseline, so it is a full
    # stage rather than an implicit extra inside JS acquisition.
    seeds, wildcards = recon_seed_lines(domains, urls)
    scope = {"source": "saved platform scope", "domains": sorted(domains),
             "urls": sorted(urls), "url_seeds": seeds, "wildcard_seeds": wildcards}

    def packet(key: str, owner: str, depends_on: list[str], task: str, output: str) -> dict[str, object]:
        return {"id": key, "owner": owner, "depends_on": depends_on,
                "status": "pending-scope-rate-review" if not depends_on else "pending-prerequisites",
                "task": task, "expected_receipt": output}

    stages = [packet("full-recon", "/recon", [],
                     "Inspect comparable baseline freshness and scope first. Reuse a verified current baseline, run a targeted delta for a named gap, or run all eligible /recon baseline lanes if missing or stale. For explicit full, do not silently downgrade collection. Assess request-level destinations and aggregate rate across workers; Recon-Ry owns archive promotion. Publish scope-checked new page/host discoveries to the JS worker without waiting for the entire broad run.",
                     "Completed comparable baseline/reuse or delta receipt with manifests, scope/rate decision, gaps and completed Recon-Ry receipt when launched")]
    if mode in {"full", "api", "params"}:
        account = f" Approved owned account alias: {auth_alias}." if auth_alias else (
            " No approved owned account alias is recorded yet: start the unauthenticated drive, then ask Ryushe once for the login step.")
        stages.append(packet(
            "app-drive", "/live-map + browser-session-policy", [],
            "Read skills/live-map/references/app-drive.md, then start the authenticated app drive on this host: unauthenticated exploration first, then the approved owned account. Drive normal navigation and stateful flows (auth, account, profile, settings, search, cart/checkout, upload/import/export, invite/member, notifications, admin surfaces reachable to the account) so the client builds its own routes, lazy chunks and API/GraphQL calls, and record routes, flows, inputs, objects and auth boundaries through /live-map. Do not blindly invoke state-changing operations, and do not run class tests here."
            + account +
            " Principal hosts are the saved exact URL/page seeds plus the main authenticated origin of each in-scope domain; add any host recon/JS/API evidence shows carrying real app routes, and record remaining hosts as a ranked per-host drive queue with named triggers. Record each principal host's drive receipt or the reason it could not be driven; a dashboard load is not a receipt.",
            "Per-host drive receipt: host, account alias/role, auth states, mapped flows with request sequences, observed API/GraphQL shapes, blockers, and the ranked undriven-host queue"))
    stages.append(packet("js-url-acquisition", "/js-pull", [] if mode == "full" else ["full-recon"],
                         "For full, start beside /recon on approved seeds within a shared rate budget and consume newly validated scoped page/host URLs as they arrive; for focused modes, first ensure a usable /recon receipt. Use the existing JS inventory with --library-root set to storage.js_library_root, --integration-index-root to storage.js_integration_index_root, and --output-root to a run directory under storage.js_run_parent; keep bodies and run output out of Shared. Reuse current content-addressed JS or fetch missing/stale scoped scripts, including runtime chunks and bounded source maps. A page/flow with no JS is an explicit negative coverage receipt, not a blocker to mapping other evidence. Do not mistake URL inventory for downloaded or reviewed JS.",
                         "JS URL/content-hash and page/flow provenance, failures, no-JS surfaces and bounded collection checkpoint/coverage gaps"))
    if mode in {"full", "api", "params"}:
        stages.append(packet("katana-endpoints", "/bounty-tools + /focused-recon", ["js-url-acquisition"],
                             "After the JS checkpoint, run bounded scoped Katana -jc on approved page/JS inputs if request-level redirects/rate and resources permit; check installed help, preserve raw source-attributed output. Record a skipped receipt if unsafe or unavailable. Do not duplicate Recon-Ry archives.",
                             "Raw Katana manifest and candidates or explicit skip reason"))
    if include_docs:
        stages.append(packet("public-docs", "/recon-docs → /docs", [],
                             "Discover bounded public program/product/developer documentation from provider-compliant sources. Docs are source claims, not target scope or server behavior; quarantine third-party and out-of-scope links.",
                             "Source-attributed docs and reviewed topics or explicit skip reason"))
    if mode in {"full", "api", "params"}:
        api_dependencies = ["js-url-acquisition", "katana-endpoints"]
        if mode != "full":
            api_dependencies.insert(0, "full-recon")
        if include_docs:
            api_dependencies.append("public-docs")
        stages.append(packet("api-mapping", "/api-surface-mapping", api_dependencies,
                             "Reconcile scoped JS/source declarations, authorized runtime requests and completed docs/spec receipts into API operations and context. In full mode, begin from approved initial seeds and the JS checkpoint while broad /recon continues; refresh affected operation records if later recon discoveries change the surface before final reconciliation. A no-JS receipt permits runtime/spec mapping; do not invoke candidate operations as a discovery test.",
                             "Attributed API operation map, declared versus observed distinctions and bounded evidence-linked handoffs; final refresh after any material later recon discovery"))
    if mode == "full":
        stages.append(packet("api-reconciliation", "/js-pull + /api-surface-mapping", ["full-recon", "api-mapping"],
                             "Compare final /recon discoveries to the API-map input manifests. Refresh affected JS/API operation records where a new scoped surface is material, or record no change with evidence. Keep the full baseline completion distinct from the earlier API mapping checkpoint.",
                             "Final recon-to-API diff and refreshed operation/JS input pointers or evidence-backed no-change receipt"))
    if mode in {"full", "params"}:
        dependencies = ["full-recon", "js-url-acquisition", "api-reconciliation" if mode == "full" else "api-mapping"]
        if include_docs:
            dependencies.append("public-docs")
        stages.append(packet("parameter-mining", "/parameter-mining", dependencies,
                             "Correlate query/path/body/header/form/GraphQL fields with specific scoped routes and operations from recon, JS request builders, API map, runtime observations and docs. Distinguish observed from declared or name-only candidates; do not automatically fuzz or claim server acceptance. Reuse current evidence and fill bounded gaps.",
                             "Source-attributed parameter/operation records, confidence, unresolved fields and coverage gaps"))
    sources = [str(stage["id"]) for stage in stages]
    stages.extend([
        packet("recon-bus-promotion", "/recon-corpus-write-policy + Recon Bus", sources,
               "At each completed producer checkpoint, scope-check and promote reusable full URLs, parameterized URLs, JavaScript URLs, hosts and content paths through Recon Bus append or promote-run; preserve raw manifests, provenance and quarantine. Recon Bus URL promotion probes new URLs by default: include those requests in the aggregate rate budget and enforce request-level destination/redirect containment, or deliberately use record-only --liveness unknown / --no-probe until authorized. Query canonical aggregate for downstream input. This final receipt reconciles all selected producer promotions; never hand-edit aggregates or repeat Recon-Ry's archive promotion. Name-only field vocabulary stays in attributed parameter artifacts until tied to an eligible URL/route.",
               "Per-producer and final Recon Bus promotion receipts/counts, source references and quarantined candidates"),
        packet("url-ingest-review", "/url-ingest", ["recon-bus-promotion"],
               "Review promoted URL sets and prior per-lane coverage; hand off bounded next packets without marking collection as testing.",
               "URL Ingest queue/coverage receipt and remaining gaps"),
    ])
    return {"schema_version": 2, "program": program, "mode": mode, "auth_alias": auth_alias,
            "execution_boundary": "plan-only; this CLI does not spawn Hermes subagents or make target requests",
            "scope": scope,
            "storage": {"artifact_root": str(artifact_root / program),
                        "artifact_host": artifact_host,
                        "js_run_parent": str(artifact_root / program / "web" / "recon" / "js"),
                        "js_library_root": str(artifact_root / program / "web" / "recon" / "js" / "_library"),
                        "js_integration_index_root": str(artifact_root / program / "web" / "intel" / "integrations")},
            "gates": ["Read published program scope and rules, saved scope and permitted aggregate rate budget before dispatch.",
                      "Apply general-security-testing-policy, program-testing-policy and live-testing-policy before traffic; owning skills govern accounts, browsers, tools and writes.",
                      "Wildcard/shared IP/archive/docs do not authorize a destination; enforce restricted origins/paths at request time or defer broad active scanning.",
                      "Stop on challenge, repeated 429, instability, scope ambiguity or unavailable rate authorization."],
            "completion_rule": "Every selected producer needs an evidence-backed completed/reused/skipped or blocked receipt; dependencies wait for completion, not launch. Scope-filtered Recon Bus promotion and URL review are required. A pending/blocked stage means this mode is not complete.",
            "stages": stages}


def initialize_program(
    program: str,
    *,
    lanes: list[str],
    shared_root: Path,
    artifact_root: Path,
    platform: str | None,
    skip_scope: bool,
    dry_run: bool,
    mode: str = "basic",
    include_docs: bool | None = None,
    auth_alias: str | None = None,
) -> dict[str, object]:
    slug = canonical_program_slug(program) if platform else normalize_program(program)
    artifact_root = artifact_root.expanduser().absolute()
    artifact_host = socket.gethostname()
    if platform and skip_scope:
        raise ValueError("--platform and --skip-scope cannot be used together")
    if not platform and not skip_scope:
        raise ValueError("scope is required: provide --platform or explicitly use --skip-scope")
    if mode not in {"basic", "full", "js", "api", "params"}:
        raise ValueError("mode must be basic, full, js, api or params")
    if include_docs and mode == "basic":
        raise ValueError("--include-docs requires a non-basic mode")
    if include_docs is None:
        include_docs = mode in {"full", "api", "params"}
    if auth_alias is not None and (mode == "basic" or not (auth_alias or "").strip()):
        raise ValueError("--auth requires a non-basic mode and a non-empty account alias")
    auth_alias = auth_alias.strip() if isinstance(auth_alias, str) else None
    if mode != "basic" and (skip_scope or not platform):
        raise ValueError(f"{mode} mode requires --platform and saved scope; --skip-scope is not eligible")
    if mode != "basic" and not any(lane in {"web", "api"} for lane in lanes):
        raise ValueError(f"{mode} mode requires a web or api lane")
    # The scope tools use one scopes folder. Reject an alternate layout before
    # the network pull rather than claiming its scope is aligned.
    if mode != "basic" and shared_root.expanduser().resolve() != scopes_base().parent.resolve():
        raise ValueError(f"--shared-root is not supported with non-basic initialization: scope pull and reads use {scopes_base()}")
    # A program with no tree yet gets one under its own name, not under an alias of it.
    if not any((shared_root / family / slug).is_dir() for family in (WEB_FAMILY, BINARIES_FAMILY)):
        slug = canonical_program(slug, scopes_base=shared_root / "scopes")

    # Existing initialization pointers are write-once. Do not create a second
    # artifact tree while those pointers still identify a different root.
    checked_lanes = list(lanes)
    if any(lane in {"web", "api"} for lane in lanes):
        checked_lanes = list(dict.fromkeys([*lanes, "web", "api"]))
    for lane in checked_lanes:
        existing_layout = resolve_storage(slug, family=LANE_FAMILIES[lane], lane=lane,
                                          root_override=shared_root, create=False)
        existing_manifest = existing_layout.recon_root / "_meta" / "program-init.json"
        if existing_manifest.exists():
            try:
                recorded = json.loads(existing_manifest.read_text(encoding="utf-8"))
                previous_root = recorded.get("artifact_root")
            except (OSError, ValueError, AttributeError) as exc:
                raise ValueError(f"cannot verify existing artifact root in {existing_manifest}: {exc}") from exc
            selected_root = artifact_root / slug / lane
            if not isinstance(previous_root, str) or not previous_root:
                raise ValueError(f"cannot verify existing artifact root in {existing_manifest}; preserve and reconcile it before initialization")
            if Path(previous_root).expanduser().resolve() != selected_root.expanduser().resolve():
                raise ValueError(f"artifact root differs from existing {existing_manifest}; preserve and reconcile the existing pointer before selecting {selected_root}")

    if not dry_run:
        destinations = [path for lane in lanes for path in _artifact_paths(slug, lane, artifact_root)]
        preflight_artifact_paths(artifact_root, *destinations)

    warnings: list[str] = []
    if platform and not dry_run:
        # Refresh through the puller's saved-origin path: an existing scope dir
        # is re-pulled from the source URL it recorded, and a fresh one is left
        # alone. Deriving the URL from the slug fetches the wrong page whenever
        # the platform's own handle differs from it, and a failed refresh must
        # keep the saved grant rather than discard the layout.
        code = run_pull(program, platform, use_api=False, release_check=True,
                        if_older_than=SCOPE_REFRESH_DAYS)
        if code == UNPARSED_EXCLUSIONS_EXIT:
            warnings.append("scope saved, but an exclusion in it could not be turned into a rule and is not enforced; "
                            "read the scope pull output above before testing")
        elif code != 0:
            raise RuntimeError("scope pull failed; no program layout was created")

    scope_state = "skipped" if skip_scope else "not pulled" if dry_run else "pulled"
    if mode != "basic" and dry_run:
        scope_state = "saved"
    domains, urls = _read_scope(slug) if not dry_run else (set(), set())
    if mode != "basic" and dry_run:
        # Dry runs do not pull scope, but must still have an existing saved grant.
        domains, urls = _read_scope(slug)
    if mode != "basic" and not (domains or urls):
        raise ValueError(f"{mode} mode requires non-empty saved scope; no layout or handoff created")
    handoff = _collection_handoff(slug, domains, urls, mode=mode, include_docs=include_docs, artifact_root=artifact_root, artifact_host=artifact_host, auth_alias=auth_alias) if mode != "basic" else None
    created: list[str] = []
    refreshed: list[str] = []
    shared_lanes: dict[str, str] = {}
    artifact_host_receipts: dict[str, str] = {}

    for lane in lanes:
        layout = resolve_storage(
            slug,
            family=LANE_FAMILIES[lane],
            lane=lane,
            root_override=shared_root,
            create=False,
        )
        protected_paths = [
            layout.context_root / "target_profile.json",
            layout.context_root / "me_context.md",
            layout.recon_root / "urls.txt",
            layout.recon_root / "wild.txt",
        ]
        if not dry_run:
            preserved = _preserve_existing(protected_paths)
            ensure_layout(layout)
            _restore_existing(preserved)
        created.extend(_mkdirs(_shared_lane_paths(layout), dry_run=dry_run))
        shared_lanes[lane] = str(layout.lane_root)

        if lane in {"web", "api"}:
            seeds = _seed_recon_files(layout.recon_root, domains, urls, dry_run=dry_run)
        else:
            seeds = {"urls": 0, "wildcards": 0}
        created.extend(_mkdirs(_artifact_paths(slug, lane, artifact_root), dry_run=dry_run))

        manifest = {
            "program": slug,
            "lane": lane,
            "scope_state": scope_state,
            "scope_domains": len(domains),
            "scope_urls": len(urls),
            "recon_seeds": seeds,
            "artifact_root": str(artifact_root / slug / lane),
            "artifact_host": artifact_host,
            "initialized_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        }
        manifest_path = layout.recon_root / "_meta" / "program-init.json"
        if _write_once(manifest_path, json.dumps(manifest, indent=2) + "\n", dry_run=dry_run):
            created.append(str(manifest_path))
        # A tiny host-qualified receipt describes this host's selected path;
        # it does not replace the original map or claim global currency.
        host_record = {"program": slug, "lane": lane, "artifact_host": artifact_host,
                       "artifact_root": str(artifact_root / slug / lane)}
        if lane in {"web", "api"}:
            host_record["js_library_root"] = str(artifact_root / slug / "web" / "recon" / "js" / "_library")
        host_key = hashlib.sha256(json.dumps(host_record, sort_keys=True).encode()).hexdigest()
        host_receipt = layout.recon_root / "_meta" / "artifact-hosts" / f"{host_key}.json"
        if _write_once(host_receipt, json.dumps(host_record, indent=2, sort_keys=True) + "\n", dry_run=dry_run):
            created.append(str(host_receipt))
        artifact_host_receipts[lane] = str(host_receipt)
        artifact_map = layout.recon_root / "artifact-map.md"
        if artifact_map.exists():
            warnings.append(f"existing artifact map preserved at {artifact_map}; verify its pointers for this host using {host_receipt}")
        js_library = (
            f"JavaScript library (shared with web lane): `{artifact_root / slug / 'web' / 'recon' / 'js' / '_library'}`\n\n"
            if lane == "api" else ""
        )
        if _write_once(
            artifact_map,
            f"# {slug} {lane} artifact map\n\n"
            f"Heavy non-secret artifacts on `{artifact_host}`: `{artifact_root / slug / lane}`\n\n"
            f"{js_library}"
            "Update machine-readable per-artifact maps when a persistent corpus is created.\n",
            dry_run=dry_run,
        ):
            created.append(str(artifact_map))

    handoff_path = None
    if handoff is not None:
        handoff_lane = "web" if "web" in lanes else "api"
        handoff_root = shared_root / WEB_FAMILY / slug / handoff_lane / "recon" / "_meta"
        handoff_path = handoff_root / ("full-recon-handoff.json" if mode == "full" else f"init-{mode}-handoff.json")
        body = json.dumps(handoff, indent=2, sort_keys=True) + "\n"
        if not handoff_path.exists():
            if not dry_run:
                handoff_path.write_text(body, encoding="utf-8")
            created.append(str(handoff_path))
        elif handoff_path.read_text(encoding="utf-8") != body:
            if not dry_run:
                handoff_path.write_text(body, encoding="utf-8")
            refreshed.append(str(handoff_path))

    result = {
        "program": slug,
        "lanes": shared_lanes,
        "artifact_root": str(artifact_root / slug),
        "artifact_host": artifact_host,
        "artifact_host_receipts": artifact_host_receipts,
        "warnings": warnings,
        "scope_state": scope_state,
        "scope_domains": len(domains),
        "scope_urls": len(urls),
        "created": created,
        "refreshed": refreshed,
        "dry_run": dry_run,
    }
    if handoff is not None:
        result["mode"] = mode
        result["handoff_path"] = str(handoff_path)
        result["handoff"] = handoff
    return result


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("program", help="Program slug or platform handle")
    scope = parser.add_mutually_exclusive_group()
    scope.add_argument("--platform", choices=["hackerone", "bugcrowd", "intigriti"], help="Pull published scope from this platform")
    scope.add_argument("--skip-scope", action="store_true", help="Initialize only and record that a manual scope source is still required")
    parser.add_argument("--lane", dest="lanes", choices=sorted(LANE_FAMILIES), action="append", help="Initialize a surface lane (repeatable; defaults to web)")
    parser.add_argument("--mode", choices=["basic", "full", "js", "api", "params"], default="basic", help="Basic bootstrap (default), or an agent-facing recon + discovery handoff (CLI does not dispatch)")
    parser.add_argument("--include-docs", action="store_true", default=None, help="Bounded public docs; included by default in full, api and params")
    parser.add_argument("--auth", dest="auth_alias", help="Approved owned-account alias for the authenticated app drive (never a raw credential)")
    parser.add_argument("--shared-root", type=Path, default=None, help="Shared base root (default: the folder above HARNESS_SHARED_BASE, or ~/Shared)")
    parser.add_argument("--artifact-root", type=Path, default=None, help="Non-secret artifact root (default: BOUNTY_ARTIFACT_ROOT or /mnt/bounty)")
    parser.add_argument("--dry-run", action="store_true", help="Show the initialization plan without creating files")
    parser.add_argument("--json", action="store_true", help="Print the result as JSON")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        result = initialize_program(
            args.program,
            lanes=args.lanes or ["web"],
            shared_root=(args.shared_root or scopes_base().parent).expanduser(),
            artifact_root=(args.artifact_root or resolve_artifact_root()).expanduser(),
            platform=args.platform,
            skip_scope=args.skip_scope,
            dry_run=args.dry_run,
            mode=args.mode,
            include_docs=args.include_docs,
            auth_alias=args.auth_alias,
        )
    except (RuntimeError, ValueError) as exc:
        print(f"error: {exc}")
        return 2
    except OSError as exc:
        # Scope file reads (ScopeFileReadError, caught by base class so module
        # identity does not matter), scope pulls (network) and layout writes.
        print(f"error: could not read or fetch scope, or write program files: {exc}")
        print("hint: fix the cause above (file permissions/content or network), then retry")
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"{'Would initialize' if result['dry_run'] else 'Initialized'} {result['program']} (scope {result['scope_state']})")
        for lane, path in result["lanes"].items():
            print(f"  Shared {lane}: {path}")
        print(f"  Artifacts: {result['artifact_root']} (on {result['artifact_host']})")
        receipts, warnings = result["artifact_host_receipts"], result["warnings"]
        assert isinstance(receipts, dict) and isinstance(warnings, list)
        for lane, receipt in receipts.items():
            print(f"  {lane} host receipt: {receipt}")
        for warning in warnings:
            print(f"  Warning: {warning}")
        label = "Planned" if result["dry_run"] else "Created"
        print(f"  {label}: {len(result['created'])} path(s)")
        print(f"  {'Would refresh' if result['dry_run'] else 'Refreshed'}: {len(result['refreshed'])} path(s)")
        if result.get("handoff_path"):
            print(f"  Pending {result['mode']} handoff: {result['handoff_path']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
