#!/usr/bin/env python3
"""CLI for the derived Surface Index."""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
from pathlib import Path

from agents.storage_resolver import resolve_storage

from . import query as q
from .schema import SCHEMA_VERSION


def _add_target_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--program", default=None, help="Program slug; resolves the lane root with --lane/--family.")
    parser.add_argument("--family", default="web_bounty", help="Family (default web_bounty).")
    parser.add_argument("--lane", default="web", help="Lane (default web).")
    parser.add_argument(
        "--root",
        default=None,
        help="Explicit lane root without --program; with --program, a shared-root override.",
    )


def _resolve_root(args) -> str:
    if args.program:
        layout = resolve_storage(
            args.program,
            family=args.family,
            lane=args.lane,
            root_override=args.root,
            create=False,
        )
        return str(layout.lane_root)
    return str(Path(args.root or ".").resolve())


def _print_json(obj):
    print(json.dumps(obj, indent=2, ensure_ascii=False, sort_keys=False))


def _packet_md(data: dict) -> str:
    loc = data.get("location", {})
    lines = [
        f"# Surface packet: `{loc.get('location_id')}`",
        "",
        f"- kind: `{loc.get('kind')}`",
        f"- host: `{loc.get('host')}`",
        f"- service: `{loc.get('service')}`",
        f"- operation: `{loc.get('operation')}`",
        f"- method: `{loc.get('method')}`",
        f"- path: `{loc.get('path')}`",
        f"- write_capable: `{loc.get('write_capable')}` side_effect: `{loc.get('side_effect')}`",
        f"- confidence: `{loc.get('confidence')}` ({loc.get('confidence_basis')})",
        "",
        f"## Fields ({len(data.get('fields') or [])})",
    ]
    for f in data.get("fields") or []:
        lines.append(f"- `{f.get('name')}` [{f.get('location_kind')}] shape={f.get('value_shape')} source={f.get('source')} hints={f.get('hints')}")
    if data.get("edges"):
        lines += ["", f"## Edges ({len(data['edges'])})"]
        for e in data["edges"]:
            lines.append(f"- {e.get('src_kind')}:{e.get('src_id')} --{e.get('relation')}--> {e.get('dst_kind')}:{e.get('dst_id')} ({e.get('confidence')})")
    if data.get("observations"):
        lines += ["", f"## Observations ({len(data['observations'])})"]
        for o in data["observations"][:20]:
            lines.append(f"- {o.get('timestamp')} {o.get('surface')} {o.get('status')} {o.get('title')} ({o.get('url')})")
    if data.get("coverage_surfaces"):
        lines += ["", f"## Coverage surfaces ({len(data['coverage_surfaces'])})"]
        for s in data["coverage_surfaces"][:20]:
            lines.append(f"- {s.get('surface_id')} {s.get('surface_key')} consumer={s.get('consumer')} assessments={[(a.get('class_name'), a.get('status')) for a in s.get('assessments') or []]}")
    if data.get("gaps"):
        lines += ["", "## Gaps"]
        for g in data["gaps"][:20]:
            lines.append(f"- `{g.get('kind')}` ({g.get('source_id')}): {g.get('reason')}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="surface_index", description="Derived vulnerability-neutral Surface Index")
    sub = ap.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="Build the index from canonical stores")
    _add_target_args(b)
    b.add_argument("--out")
    b.add_argument("--no-export", action="store_true")
    b.add_argument("--no-latest", action="store_true")

    qp = sub.add_parser("query", help="Query a vulnerability-class view")
    _add_target_args(qp)
    qp.add_argument("--index")
    qp.add_argument("--view", choices=["general", "xss", "idor", "ssrf", "csrf", "redirect", "injection"], default="general")
    qp.add_argument("--kind")
    qp.add_argument("--host")
    qp.add_argument("--text")
    qp.add_argument("--field")
    qp.add_argument("--write-capable", action="store_true")
    qp.add_argument("--has-fields", action="store_true")
    qp.add_argument("--limit", type=int, default=50)
    qp.add_argument("--field-limit", type=int, default=20)
    qp.add_argument("--details", action="store_true", help="include verbose source details instead of compact fields")
    qp.add_argument("--no-refresh", action="store_true", help="use the current LATEST snapshot without rebuilding")
    qp.add_argument("--format", choices=["json", "md"], default="json")
    qp.add_argument("--json", action="store_true", help="alias for --format json")

    pp = sub.add_parser("packet", help="Show one joined location packet")
    _add_target_args(pp)
    pp.add_argument("--index")
    pp.add_argument("--location-id")
    pp.add_argument("--seed")
    pp.add_argument("--limit", type=int, default=100)
    pp.add_argument("--no-refresh", action="store_true", help="use the current LATEST snapshot without rebuilding")
    pp.add_argument("--format", choices=["json", "md"], default="json")
    pp.add_argument("--json", action="store_true", help="alias for --format json")

    bp = sub.add_parser("brief", help="Show the index brief")
    _add_target_args(bp)
    bp.add_argument("--index")
    bp.add_argument("--no-refresh", action="store_true", help="use the current LATEST snapshot without rebuilding")
    bp.add_argument("--json", action="store_true")

    sp = sub.add_parser("sources", help="List source statuses")
    _add_target_args(sp)
    sp.add_argument("--index")
    sp.add_argument("--json", action="store_true", help="JSON output (default)")

    return ap


def main(argv=None) -> int:
    ap = build_parser()
    args = ap.parse_args(argv)
    try:
        if args.command == "build":
            from .build import build_index
            root = _resolve_root(args)
            res = build_index(
                root=root,
                out_dir=args.out,
                program=args.program,
                export_jsonl=not args.no_export,
                update_latest=not args.no_latest,
            )
            _print_json(res)
            return 0
        if args.command == "query":
            index = q.ensure_index(_resolve_root(args), args.index, refresh=not args.no_refresh)
            data = q.query_locations(
                index,
                view=args.view,
                kind=args.kind,
                host=args.host,
                text=args.text,
                field=args.field,
                write_capable=args.write_capable,
                has_fields=args.has_fields,
                limit=args.limit,
                field_limit=args.field_limit,
                include_details=args.details,
            )
            if args.format == "md" and not args.json:
                print(q._md_query(data))
            else:
                _print_json(data)
            return 0
        if args.command == "packet":
            index = q.ensure_index(_resolve_root(args), args.index, refresh=not args.no_refresh)
            data = q.packet(index, location_id=args.location_id, seed=args.seed, limit=args.limit)
            if args.format == "md" and not args.json:
                print(_packet_md(data))
            else:
                _print_json(data)
            return 0
        if args.command == "brief":
            index = q.ensure_index(_resolve_root(args), args.index, refresh=not args.no_refresh)
            if args.json:
                _print_json(q.brief(index))
            else:
                print(q.brief_markdown(index))
            return 0
        if args.command == "sources":
            root = _resolve_root(args)
            if args.index:
                index = q.resolve_index(root, args.index)
            else:
                index = None
                try:
                    if (Path(root) / "recon/surface_index/LATEST").exists():
                        index = q.resolve_index(root, None)
                except FileNotFoundError:
                    index = None
            rows = q.list_sources(index, root)
            _print_json(rows)
            return 0
        ap.error("unknown command")
    except (FileNotFoundError, KeyError, ValueError, OSError, sqlite3.Error) as exc:
        print(f"surface_index: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
