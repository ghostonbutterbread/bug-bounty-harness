# Coverage Queue SQL

Use when the JS library exists and you're building the review queue from
`js_info.sqlite`. `/js-hunt` says how to read the results; `/js-pull` defines
the statuses.

Tier 1, no observations for this content:

```sql
SELECT DISTINCT a.js_url, a.sha256 FROM js_url_aliases a
WHERE NOT EXISTS (SELECT 1 FROM js_observations o WHERE o.sha256 = a.sha256);
```

Tier 2, observed but with no deep-review claim. This includes `swept`,
`triaged`, legacy `observed`, and unrecognized statuses:

```sql
SELECT DISTINCT a.js_url, a.sha256 FROM js_url_aliases a
WHERE EXISTS (SELECT 1 FROM js_observations o WHERE o.sha256 = a.sha256)
  AND NOT EXISTS (
    SELECT 1 FROM js_observations o WHERE o.sha256 = a.sha256
      AND o.status IN ('deep_reviewed', 'exhausted')
  );
```

Adopted scripts (moved in from old run folders) that nobody has reviewed and whose address we never
recorded. Neither tier lists them, because both go by address. `local_copy` is where each one came from:

```sql
SELECT f.sha256, f.artifact_path, min(p.artifact_path) AS came_from FROM js_files f
JOIN js_artifacts p ON p.sha256 = f.sha256 AND p.artifact_type = 'local_copy'
WHERE NOT EXISTS (SELECT 1 FROM js_url_aliases a WHERE a.sha256 = f.sha256)
  AND NOT EXISTS (SELECT 1 FROM js_observations o WHERE o.sha256 = f.sha256)
GROUP BY f.sha256;
```

Unrecognized statuses, run separately from both tiers:

```sql
SELECT DISTINCT a.js_url, a.sha256, o.status FROM js_url_aliases a
JOIN js_observations o ON o.sha256 = a.sha256
WHERE o.status IS NULL OR o.status NOT IN
  ('swept', 'triaged', 'deep_reviewed', 'exhausted');
```
