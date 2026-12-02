# 403 Playbook

Use this after `/403` classifies the lane or when writing a report.

## Safety Boundary

- In-scope route or host with a concrete observed `403`.
- Never aimed at a specific other user's object.
- Change one variable per request so each delta is attributable.
- Stop before destructive actions on non-owned resources or non-owned data.

## Method

1. Capture direct baseline denial.
2. Capture intended-role or approved-account comparison when available.
3. Walk each applicable lane from `prompts/403-context-pack.md`.
4. Apply each lane's full mutation set.
5. Compare status, redirect target, body length, route-specific content, response headers, and side effects.
6. Minimize any working mutation.

## Primary Harness

```bash
bbh agents/bypass_harness.py --target https://target.example/admin \
  --type 403 --program target --concurrency 5 --rps 1
```

Set `--rps` to the program rate; use the default rate when the program states none.

## Report Fields

- full target URL
- scope rule used
- baseline `403` request/response
- resource ownership decision
- loaded lane/reference pack
- successful mutation and why it differs
- minimized reproducible request
- affected account/role/object boundary
- security impact
- raw artifacts path
