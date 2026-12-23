---
name: sync-reports
description: "Use to sync reports or import findings from report directories into the Ghost pipeline."
---
# /sync-reports skill

Import vulnerabilities from Ryushe's working reports into the Ghost pipeline.

## Usage

```bash
/sync-reports <program>
```

Example:

```bash
/sync-reports notion
```

Harness CLI:

```bash
bbh agents/sync_reports.py notion --lane web --verbose
```

## What it does

1. Scans `~/source/{program}/reports/`, then `report/`, then any `*reports*` directory for markdown report files.
2. Parses each file for vulnerabilities.
3. Deduplicates against the ledger.
4. Imports new findings into the shared pipeline. A finding without a `File:` or `URL:` is listed under `Not imported` and the command exits 1. It also exits 1 when there is no reports folder to read.
5. If no reports exist and `--write-reports-from-memory` is set, asks Codex to write reports from memory first.

## Options

- `--lane` - Required: the lane the findings go to (`web`, `api`, `apk`, `exe` or `mac`).
- `--source-dir` - Override the reports directory.
- `--write-reports-from-memory` - If no reports exist, use Codex to write them from memory first.
- `--verbose` - Show detailed output.

## Harness

```text
agents/sync_reports.py
```
