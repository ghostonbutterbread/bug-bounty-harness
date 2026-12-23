"""Passive/offline-first recon asset intelligence graph builder."""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import re
import socket
import sys
import urllib.request
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, TextIO
from urllib.parse import urlparse

_AGENT_DIR = Path(__file__).resolve().parents[1]
if str(_AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(_AGENT_DIR))



from bounty_core.recon import start_run, write_manifest
from scope_validator import ScopeValidator, _ScopeEntry, _extract_host, _ip_or_none

from .models import AssetGraphRecord, EvidenceSource, GraphEdge, make_graph_id, utc_now
from .record_store import BATCH_RECORDS, RecordStore


KNOWN_TEXT_FILES = {
    "alive.txt",
    "all_urls.txt",
    "domains.txt",
    "hosts.txt",
    "in-scope.txt",
    "ips.txt",
    "jsfiles.txt",
    "out-of-scope.txt",
    "scope.txt",
    "subdomains.txt",
    "urls.txt",
    "wild.txt",
}
KNOWN_JSON_SUFFIXES = {".json", ".jsonl", ".ndjson"}
MAX_JSON_FILE_BYTES = 1_000_000
MAX_LINE_CHARS = 16_000_000  # a file without line breaks is one endless line
# What this module and surface_map write below the recon root. An earlier run's
# output is not evidence, and its scope labels can be old.
OWN_OUTPUT_DIRS = {"asset-intel", "surface-map"}


@dataclass(slots=True)
class AssetIntelligenceConfig:
    program: str
    target: str
    family: str = "web_bounty"
    lane: str = "web"
    root: str | Path | None = None
    input_paths: list[Path] = field(default_factory=list)
    run_id: str | None = None
    offline: bool = True
    allow_network: bool = False
    run_date: str | None = None


@dataclass(slots=True)
class IngestStats:
    files_seen: int = 0
    files_parsed: int = 0
    files_skipped: int = 0
    files_not_read: list[str] = field(default_factory=list)
    lines_not_read: int = 0
    local_records_seen: int = 0
    records_written: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "files_seen": self.files_seen,
            "files_parsed": self.files_parsed,
            "files_skipped": self.files_skipped,
            "files_not_read": len(self.files_not_read),
            "lines_not_read": self.lines_not_read,
            "local_records_seen": self.local_records_seen,
            "records_written": self.records_written,
        }


class AssetIntelligenceGraph:
    """Graph with deterministic dedupe and conservative scope labels."""

    def __init__(self, program: str, target: str) -> None:
        self.program = program
        self.target = normalize_domain(target) or target
        self.records = RecordStore(order=lambda item: (item.kind, item.normalized_value))
        self._hosts_added: set[tuple[str, str | None, str | None]] = set()
        self._has_observations = False
        self._late_exclusion = False
        self.in_scope_patterns: list[str] = []
        self.out_of_scope_patterns: list[str] = []
        # Exclusions as ScopeValidator parses them, so a URL path deny covers
        # every scheme, query and path continuation, and the bare host.
        self._exclusion_rules: dict[str, _ScopeEntry] = {}

    def add_scope_pattern(self, value: str, *, in_scope: bool) -> None:
        if not in_scope and (rule := clean_line(value)) and rule not in self._exclusion_rules:
            self._exclusion_rules[rule] = _ScopeEntry(rule, exclusion=True)
            self._late_exclusion = self._late_exclusion or self._has_observations
        normalized = normalize_scope_pattern(value)
        if not normalized:
            return
        bucket = self.in_scope_patterns if in_scope else self.out_of_scope_patterns
        if normalized not in bucket:
            bucket.append(normalized)
        granted = in_scope and ("*" in value or self.classify_scope(value) != "out-of-scope")
        record = record_from_value(
            value,
            source=EvidenceSource(
                name="scope",
                source_type="local-scope",
                field="in_scope" if in_scope else "out_of_scope",
            ),
            scope_status="in-scope" if granted else "out-of-scope",
            labels=["scope-entry"],
        )
        if record:
            self.add_record(record)

    def classify_scope(self, value: str) -> str:
        if not value:
            return "unknown"
        host = scope_host(value)
        kind = infer_kind(str(value))
        # Like ScopeValidator, an unparseable URL/host may name any excluded
        # host. Non-host records (entities, fingerprints) are not affected.
        if not host and self.out_of_scope_patterns and kind in {"url", "domain"}:
            return "out-of-scope"
        if any(scope_matches(pattern, value, host) for pattern in self.out_of_scope_patterns):
            return "out-of-scope"
        if kind in {"url", "domain", "ip"}:
            scheme, separator, rest = str(value).strip().partition("://")
            target = f"{scheme.lower()}://{rest}" if separator else scheme  # schemes are case-insensitive
            rule_host = _extract_host(target)
            address = _ip_or_none(rule_host)
            if any(rule._match(target, rule_host, address, exclusion=True) for rule in self._exclusion_rules.values()):
                return "out-of-scope"
        if any(scope_matches(pattern, value, host) for pattern in self.in_scope_patterns):
            return "in-scope"
        target = self.target.lower()
        if host and target and (host == target or host.endswith(f".{target}")):
            return "needs-human-review"
        return "unknown"

    def add_record(self, record: AssetGraphRecord) -> AssetGraphRecord:
        if record.scope_status == "unknown":
            record.scope_status = self.classify_scope(record.value)
        return self.records.add(record)

    def add_value(
        self,
        value: str,
        *,
        source: EvidenceSource,
        kind_hint: str | None = None,
        labels: list[str] | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> AssetGraphRecord | None:
        record = record_from_value(
            value,
            source=source,
            kind_hint=kind_hint,
            labels=labels,
            metadata=metadata,
            scope_status=self.classify_scope(value),
        )
        if not record:
            return None
        self._has_observations = True
        if record.kind == "url" and (host := normalize_domain(record.value)):
            # The edge is the only link to the URL. A list of URLs on the host
            # record made every further URL on that host slower.
            record.edges.append(
                GraphEdge(
                    relation="hosted-on-domain",
                    source_id=record.graph_id,
                    target_id=make_graph_id("domain", host),
                    confidence=0.9,
                )
            )
            seen = (host, source.path or source.name, source.field)
            if seen not in self._hosts_added:
                if len(self._hosts_added) >= BATCH_RECORDS:
                    self._hosts_added.clear()  # only saves work: a host added again merges
                self._hosts_added.add(seen)
                self.add_value(host, source=source, kind_hint="domain", labels=["derived-from-url"])
        return self.add_record(record)

    def iter_records(self) -> Iterator[AssetGraphRecord]:
        """Every record, sorted by kind and value."""
        for record in self.records:
            # An exclusion found halfway through the input also holds for what came before it.
            if self._late_exclusion and self.classify_scope(record.value) == "out-of-scope":
                record.scope_status = "out-of-scope"
            yield record

    def sorted_records(self) -> list[AssetGraphRecord]:
        return list(self.iter_records())


class PassiveProvider:
    """Optional passive provider interface. Providers must fail closed."""

    name = "passive-provider"

    def collect(self, graph: AssetIntelligenceGraph) -> list[AssetGraphRecord]:
        return []


class DNSPassiveProvider(PassiveProvider):
    """Stdlib DNS hook. Only runs when network is explicitly enabled."""

    name = "dns-stdlib"

    def collect(self, graph: AssetIntelligenceGraph) -> list[AssetGraphRecord]:
        try:
            infos = socket.getaddrinfo(graph.target, None, proto=socket.IPPROTO_TCP)
        except OSError:
            return []
        records: list[AssetGraphRecord] = []
        source = EvidenceSource(name=self.name, source_type="passive-network")
        for info in infos:
            address = info[4][0]
            record = record_from_value(address, source=source, kind_hint="ip", scope_status="needs-human-review")
            if record:
                records.append(record)
        return records


class RDAPPassiveProvider(PassiveProvider):
    """Minimal RDAP hook for future online runs. Offline tests do not use it."""

    name = "rdap-arin"

    def collect(self, graph: AssetIntelligenceGraph) -> list[AssetGraphRecord]:
        url = f"https://rdap.org/domain/{graph.target}"
        req = urllib.request.Request(url, headers={"Accept": "application/rdap+json"})
        try:
            with urllib.request.urlopen(req, timeout=10) as response:
                payload = json.loads(response.read().decode("utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            return []
        source = EvidenceSource(name=self.name, source_type="passive-network", path=url)
        records: list[AssetGraphRecord] = []
        for nameserver in payload.get("nameservers") or []:
            host = nameserver.get("ldhName") if isinstance(nameserver, dict) else None
            if host:
                record = record_from_value(host, source=source, kind_hint="domain", labels=["nameserver"])
                if record:
                    records.append(record)
        return records


class CTLogPassiveProvider(PassiveProvider):
    """Explicit placeholder for future CT log adapters."""

    name = "ct-log-stub"

    def collect(self, graph: AssetIntelligenceGraph) -> list[AssetGraphRecord]:
        return []


def run_asset_intelligence(config: AssetIntelligenceConfig) -> Path:
    graph = AssetIntelligenceGraph(config.program, config.target)
    stats = IngestStats()

    # Only the program's saved scope can grant. A file that is merely named
    # in-scope.txt, or an in_scope list in a tool's JSON, is an observation.
    base = shared_base(config)
    scope = ScopeValidator(config.program, scopes_base=base / "scopes", legacy_recon_base=base / "bounty_recon")
    for entry in scope._out_of_scope:
        graph.add_scope_pattern(entry.raw, in_scope=False)
    for entry in scope._entries:
        graph.add_scope_pattern(entry.raw, in_scope=True)

    input_paths = config.input_paths or [path for path in default_input_paths(config) if path.exists()]
    for path in input_paths:
        ingest_local_path(path.expanduser(), graph, stats)
    report_not_read(stats)

    if config.allow_network and not config.offline:
        for provider in (DNSPassiveProvider(), RDAPPassiveProvider(), CTLogPassiveProvider()):
            for record in provider.collect(graph):
                graph.add_record(record)

    run = start_run(
        tool="asset-intel",
        target=config.target,
        program=config.program,
        family=config.family,
        lane=config.lane,
        date=config.run_date,
        run_id=config.run_id,
        root_override=config.root,
    )
    run.command_path.write_text(build_command_note(config, input_paths), encoding="utf-8")
    run.stdout_path.write_text("", encoding="utf-8")
    run.stderr_path.write_text("", encoding="utf-8")

    jsonl_path = run.run_dir / "asset_graph.jsonl"
    md_path = run.run_dir / "asset_graph.md"
    scope_counts = write_jsonl(jsonl_path, graph.iter_records(), lambda record: record.scope_status)
    stats.records_written = sum(scope_counts.values())
    write_markdown(md_path, graph.iter_records(), config, scope_counts)

    manifest = {
        "finished_at": utc_now(),
        "exit_code": 0,
        "mode": "offline" if config.offline else "passive",
        "allow_network": bool(config.allow_network and not config.offline),
        "inputs": [str(path) for path in input_paths],
        "files_not_read": stats.files_not_read,
        "artifact_files": [str(jsonl_path), str(md_path)],
        "raw_files": [],
        "parsed_files": [str(jsonl_path), str(md_path)],
        "counts": {
            "raw_records": stats.local_records_seen,
            "parsed_records": stats.records_written,
            "promotion_candidates": 0,
            "promoted_findings": 0,
            "asset_graph_records": stats.records_written,
            **stats.to_dict(),
        },
        "promotion_policy": "No finding ledger writes. Asset graph records are recon leads only.",
        "next_builder_contract": {
            "jsonl": str(jsonl_path),
            "record_key": ["kind", "normalized_value"],
            "scope_statuses": ["in-scope", "out-of-scope", "needs-human-review", "unknown"],
        },
    }
    return write_manifest(run, manifest)


def report_not_read(stats: Any) -> None:
    for path in stats.files_not_read:
        print(f"not read: {path}", file=sys.stderr)
    if stats.lines_not_read:
        print(f"not read: {stats.lines_not_read} line(s) with no usable JSON, URL, host or address", file=sys.stderr)


def local_files(path: Path, stats: Any) -> Iterator[Path]:
    """The path itself, or every file below it except what earlier runs of these tools wrote.

    A path that is missing, closed or not a regular file is named in ``files_not_read``.
    """
    if path.is_file():
        yield path
        return

    def not_read(error: OSError) -> None:
        stats.files_not_read.append(f"{error.filename} ({error.strerror})")

    for folder, subfolders, names in os.walk(path, onerror=not_read):
        subfolders[:] = sorted(set(subfolders) - OWN_OUTPUT_DIRS)
        yield from (found for name in sorted(names) if (found := Path(folder, name)).is_file())


def read_lines(handle: TextIO, stats: Any) -> Iterator[str]:
    """Each line; one over MAX_LINE_CHARS is passed over in pieces and counted as not read."""
    while line := handle.readline(MAX_LINE_CHARS):
        if len(line) < MAX_LINE_CHARS or line.endswith("\n"):
            yield line
            continue
        stats.lines_not_read += 1
        while (rest := handle.readline(MAX_LINE_CHARS)) and not rest.endswith("\n"):
            pass


def ingest_local_path(path: Path, graph: AssetIntelligenceGraph, stats: IngestStats) -> None:
    for candidate in local_files(path, stats):
        ingest_local_file(candidate, graph, stats)


def ingest_local_file(path: Path, graph: AssetIntelligenceGraph, stats: IngestStats) -> None:
    stats.files_seen += 1
    name = path.name.lower()
    suffix = path.suffix.lower()
    if name not in KNOWN_TEXT_FILES and suffix not in KNOWN_JSON_SUFFIXES:
        stats.files_skipped += 1
        return
    # Line files are read line by line at any size; a .json file has to be parsed whole.
    if suffix == ".json" and path.stat().st_size > MAX_JSON_FILE_BYTES:
        stats.files_not_read.append(f"{path} (over {MAX_JSON_FILE_BYTES} bytes)")
        return
    try:
        handle = path.open(encoding="utf-8", errors="ignore")
    except OSError as exc:
        stats.files_not_read.append(f"{path} ({exc.strerror})")
        return
    with handle:
        ingest_local_handle(handle, path, graph, stats)


def ingest_local_handle(handle: TextIO, path: Path, graph: AssetIntelligenceGraph, stats: IngestStats) -> None:
    name = path.name.lower()
    suffix = path.suffix.lower()
    stats.files_parsed += 1
    source = EvidenceSource(name=path.name, path=str(path), observed_at=utc_now())
    if name in {"out-of-scope.txt"}:
        for line in read_lines(handle, stats):
            value = clean_line(line)
            if value:
                graph.add_scope_pattern(value, in_scope=False)
                stats.local_records_seen += 1
        return
    if suffix == ".jsonl" or suffix == ".ndjson":
        for line in read_lines(handle, stats):
            value = clean_line(line)
            if not value:
                continue
            try:
                payload = json.loads(value)
            except json.JSONDecodeError:
                stats.lines_not_read += 1
                continue
            stats.local_records_seen += ingest_json_payload(payload, graph, source)
        return
    if suffix == ".json":
        try:
            payload = json.load(handle)
        except json.JSONDecodeError:
            stats.files_not_read.append(f"{path} (not valid JSON)")
            return
        stats.local_records_seen += ingest_json_payload(payload, graph, source)
        return
    for line in read_lines(handle, stats):
        value = clean_line(line)
        if not value:
            continue
        if graph.add_value(value, source=source):
            stats.local_records_seen += 1
        else:
            stats.lines_not_read += 1


def ingest_json_payload(payload: Any, graph: AssetIntelligenceGraph, source: EvidenceSource) -> int:
    count = 0
    if isinstance(payload, list):
        for item in payload:
            count += ingest_json_payload(item, graph, source)
        return count
    if not isinstance(payload, dict):
        return 0

    if isinstance(payload.get("in_scope"), list):
        for value in payload["in_scope"]:
            if graph.add_value(str(value), source=source):
                count += 1
    if isinstance(payload.get("out_of_scope"), list):
        for value in payload["out_of_scope"]:
            graph.add_scope_pattern(str(value), in_scope=False)
            count += 1

    field_map = {
        "url": "url",
        "urls": "url",
        "domain": "domain",
        "domains": "domain",
        "host": "domain",
        "hosts": "domain",
        "subdomain": "domain",
        "subdomains": "domain",
        "ip": "ip",
        "ips": "ip",
        "asn": "asn",
        "asns": "asn",
        "netblock": "netblock",
        "netblocks": "netblock",
        "provider": "provider",
        "providers": "provider",
        "service": "service",
        "services": "service",
        "name": None,
        "value": None,
    }
    explicit_kind = payload.get("kind") or payload.get("type")
    for field_name, kind in field_map.items():
        if field_name not in payload:
            continue
        values = payload[field_name] if isinstance(payload[field_name], list) else [payload[field_name]]
        for value in values:
            source_with_field = EvidenceSource(
                name=source.name,
                source_type=source.source_type,
                path=source.path,
                field=field_name,
                observed_at=source.observed_at,
            )
            if graph.add_value(
                str(value),
                source=source_with_field,
                kind_hint=kind or str(explicit_kind or ""),
                metadata={"json_field": field_name},
            ):
                count += 1
    return count


def record_from_value(
    value: str,
    *,
    source: EvidenceSource,
    kind_hint: str | None = None,
    labels: list[str] | None = None,
    metadata: dict[str, Any] | None = None,
    scope_status: str = "unknown",
) -> AssetGraphRecord | None:
    raw = clean_line(value)
    if not raw:
        return None
    kind = normalize_kind(kind_hint) or infer_kind(raw)
    if not kind:
        return None
    normalized = normalize_value(raw, kind)
    if not normalized:
        return None
    display = raw if kind == "url" else normalized
    return AssetGraphRecord(
        kind=kind,
        value=display,
        normalized_value=normalized,
        graph_id=make_graph_id(kind, normalized),
        scope_status=scope_status,
        sources=[source],
        confidence=0.85 if source.source_type.startswith("local") else 0.55,
        labels=labels or [],
        metadata=metadata or {},
    )


def shared_base(config: AssetIntelligenceConfig) -> Path:
    return Path(config.root).expanduser() if config.root else Path.home() / "Shared"


def default_input_paths(config: AssetIntelligenceConfig) -> list[Path]:
    paths: list[Path] = []
    base = shared_base(config)
    if config.root:
        paths.extend(
            [
                base / "scopes" / config.program,
                base / "bounty_recon" / config.program,
                base / "web_bounty" / config.program / config.lane / "recon",
            ]
        )
    else:
        home = Path.home()
        paths.extend(
            [
                home / "Shared" / "scopes" / config.program,
                home / "Shared" / "bounty_recon" / config.program,
                home / "Shared" / "web_bounty" / config.program / config.lane / "recon",
            ]
        )
    return list(dict.fromkeys(paths))


def write_jsonl(path: Path, records: Iterable[Any], group: Callable[[Any], str]) -> dict[str, int]:
    """Write one row per record; returns how many there are per group."""
    counts: dict[str, int] = {}
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record.to_dict(), sort_keys=True) + "\n")
            counts[group(record)] = counts.get(group(record), 0) + 1
    return counts


def write_markdown(path: Path, records: Iterable[AssetGraphRecord], config: AssetIntelligenceConfig,
                   counts: dict[str, int]) -> None:
    lines = [
        f"# Asset Intelligence Graph: {config.target}",
        "",
        f"- Program: {config.program}",
        f"- Mode: {'offline' if config.offline else 'passive'}",
        f"- Records: {sum(counts.values())}",
        f"- In scope: {counts.get('in-scope', 0)}",
        f"- Needs review: {counts.get('needs-human-review', 0)}",
        f"- Unknown: {counts.get('unknown', 0)}",
        f"- Out of scope: {counts.get('out-of-scope', 0)}",
        "",
        "## Records",
        "",
    ]
    with path.open("w", encoding="utf-8", errors="backslashreplace") as handle:
        handle.write("\n".join(lines) + "\n")
        for record in records:
            handle.write(f"- `{record.kind}` `{record.value}` - {record.scope_status}\n")


def build_command_note(config: AssetIntelligenceConfig, input_paths: list[Path]) -> str:
    return "\n".join(
        [
            f"program={config.program}",
            f"target={config.target}",
            f"family={config.family}",
            f"lane={config.lane}",
            f"offline={config.offline}",
            f"allow_network={config.allow_network}",
            "inputs:",
            *[f"- {path}" for path in input_paths],
            "",
        ]
    )


def clean_line(value: str) -> str:
    line = str(value or "").strip()
    if not line or line.startswith("#"):
        return ""
    if " #" in line:
        line = line.split(" #", 1)[0].strip()
    return line.strip().strip(",")


def infer_kind(value: str) -> str | None:
    lower = value.lower().strip()
    if lower.startswith(("http://", "https://")):
        return "url"
    if re.fullmatch(r"as\d+", lower):
        return "asn"
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        pass
    try:
        ipaddress.ip_network(value, strict=False)
        return "netblock"
    except ValueError:
        pass
    if is_probable_domain(value):
        return "domain"
    return None


def normalize_kind(value: str | None) -> str | None:
    if not value:
        return None
    kind = str(value).strip().lower().replace("_", "-")
    aliases = {
        "host": "domain",
        "hostname": "domain",
        "subdomain": "domain",
        "ip-address": "ip",
        "cidr": "netblock",
        "cert": "certificate",
        "certificate-san": "certificate",
        "cloud": "provider",
    }
    return aliases.get(kind, kind) if aliases.get(kind, kind) in {
        "asn",
        "certificate",
        "domain",
        "entity",
        "ip",
        "netblock",
        "provider",
        "service",
        "url",
    } else None


def normalize_value(value: str, kind: str) -> str:
    if kind == "url":
        try:
            parsed = urlparse(value)
            parsed.hostname  # raises for a broken authority such as http://[x
        except ValueError:
            return ""
        if not parsed.scheme or not parsed.netloc:
            return ""
        netloc = parsed.netloc.lower()
        path = parsed.path or "/"
        query = f"?{parsed.query}" if parsed.query else ""
        return f"{parsed.scheme.lower()}://{netloc}{path}{query}"
    if kind == "domain":
        return normalize_domain(value)
    if kind == "asn":
        digits = re.sub(r"[^0-9]", "", value)
        return f"AS{digits}" if digits else ""
    if kind == "ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return ""
    if kind == "netblock":
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            return ""
    return value.strip().lower()


def normalize_domain(value: str) -> str:
    host = host_from_value(value)
    if not host:
        return ""
    host = host.lower().strip(".")
    if host.startswith("*."):
        host = host[2:]
    return host


def normalize_scope_pattern(value: str) -> str:
    raw = clean_line(value).lower()
    if raw.startswith(("http://", "https://")):
        try:
            return urlparse(raw).geturl().rstrip("/")
        except ValueError:
            return ""
    if raw.startswith("*."):
        return raw
    try:
        return str(ipaddress.ip_network(raw, strict=False))
    except ValueError:
        return normalize_domain(raw)


def host_from_value(value: str) -> str:
    raw = str(value or "").strip()
    if raw.lower().startswith(("http://", "https://")):
        try:
            return (urlparse(raw).hostname or "").lower()
        except ValueError:
            return ""
    return raw.split("/", 1)[0].split(":", 1)[0].lower().strip(".")


def is_probable_domain(value: str) -> bool:
    host = host_from_value(value)
    return bool(re.fullmatch(r"(\*\.)?[a-z0-9][a-z0-9.-]*\.[a-z]{2,}", host, flags=re.I))


def scope_host(value: str) -> str:
    """Host for a scope label via ScopeValidator's parser; "" if ambiguous.

    A bare value is also read as an http authority so ``host:port`` keeps its
    host while ``evil.test?x=.target.com`` labels as ``evil.test``. A
    wildcard-shaped value labels by its base, as ``normalize_domain`` does.
    """
    raw = str(value or "").strip()
    if raw.startswith("*."):
        raw = raw[2:]
    scheme, separator, rest = raw.partition("://")
    if separator:
        raw = f"{scheme.lower()}://{rest}"  # schemes are case-insensitive
    return _extract_host(raw) or ("" if "://" in raw else _extract_host(f"http://{raw}"))


@lru_cache(maxsize=4096)
def _network(pattern: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(pattern, strict=False)
    except ValueError:
        return None


def scope_matches(pattern: str, value: str, host: str | None = None) -> bool:
    """``host`` is ``scope_host(value)`` when the caller already has it."""
    if host is None:
        host = scope_host(value)
    if not host:
        return False
    raw = str(value or "").strip().lower().rstrip("/")
    pattern = pattern.lower().rstrip("/")
    if not pattern:
        return False
    if pattern.startswith(("http://", "https://")):
        return raw == pattern or raw.startswith(f"{pattern}/")
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith(f".{base}")
    network, address = _network(pattern), _ip_or_none(host)
    if network is not None and address is not None:
        return address in network
    return host == pattern


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build a passive recon asset intelligence graph.")
    parser.add_argument("program")
    parser.add_argument("--target", required=True, help="Target domain or asset label.")
    parser.add_argument("--family", default="web_bounty")
    parser.add_argument("--lane", default="web")
    parser.add_argument("--root", help="Canonical shared storage root override.")
    parser.add_argument("--input", action="append", dest="inputs", help="Local file or directory to ingest.")
    parser.add_argument("--run-id")
    parser.add_argument("--offline", action="store_true", default=False, help="Disable network providers.")
    parser.add_argument("--allow-network", action="store_true", help="Opt in to passive network providers.")
    parser.add_argument("--json", action="store_true", help="Print the written manifest JSON.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    offline = bool(args.offline or not args.allow_network)
    config = AssetIntelligenceConfig(
        program=args.program,
        target=args.target,
        family=args.family,
        lane=args.lane,
        root=args.root,
        input_paths=[Path(value) for value in args.inputs or []],
        run_id=args.run_id,
        offline=offline,
        allow_network=bool(args.allow_network),
    )
    manifest_path = run_asset_intelligence(config)
    if args.json:
        print(manifest_path.read_text(encoding="utf-8"), end="")
    else:
        print(manifest_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
