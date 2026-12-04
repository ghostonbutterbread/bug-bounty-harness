# Stack-Informed Parameter and Field Discovery

Use for `params` mode on a known endpoint, or when an analyzed request may have
hidden sibling fields. Derive candidates from the target before reaching for a
generic list. These are patterns to think with, not a checklist: if the stack
or app vocabulary suggests another discovery vector, try it. Pacing, depth,
scope, and stop rules stay with the main `fuzz` skill.

## 1. Fingerprint the stack

Check headers (`Server`, `X-Powered-By`, `CF-Ray`), body patterns, error-page
signatures, favicon hashes, JS file names, and similar signals.

- Django CSRF tokens → `csrfmiddlewaretoken`, `next`, `format`, `fields`.
- Express plus `__callback`/`jsonp` in JS → `callback`, `jsonp`, `_method`.
- Rails `authenticity_token` inputs → `utf8`, `commit`, `_method`, `format`.
- Next.js `__NEXT_DATA__` or `_next` paths → `__nextDefaultLocale`,
  `__nextLocale`, `amp`.
- GraphQL (`__schema` introspection or `/graphql`) → field names from the
  schema or already-observed queries.

## 2. Reuse naming conventions

From observed requests: REST path shapes, GraphQL fields, query keys, JSON key
style (camelCase or snake_case), and header naming.

- `/users/{id}` suggests `userId`, `user_id`, `user`, `uid` elsewhere.
- `customer_email` and `customer_name` suggest `customer_phone`,
  `customer_role`, `customer_credit`.
- Kebab-case query keys (`?sort-by=date`) call for kebab-case variants.

## 3. Extract app vocabulary

From mapped UI and JavaScript: feature names, internal terms, admin or debug
labels.

- An "Early Access" toggle → `early_access`, `beta`, `feature_flag`, `eap`, `preview`.
- JS naming `impersonate`, `masquerade`, `sudo` → add them.
- "Invalid plan type" → `plan`, `plan_type`, `plan_id`, `subscription`, `tier`.
- `debugMode`, `isDev`, `isSandbox`, `mockUser` → exact names plus case variants.

## 4. Build the targeted list

- Framework params: Rails `authenticity_token`, Django `csrfmiddlewaretoken`,
  Express `__callback`, Laravel `_token`, Spring `_csrf`.
- Admin/debug switches: `debug`, `preview`, `dev`, `test`, `admin`, `sudo`,
  `impersonate`, `internal`, `mock`.
- Feature flags: `beta`, `early_access`, `experimental`, `lab`, `hidden`.
- Authorization fields: `isAdmin`, `isStaff`, `role`, `permission`, `scope`,
  `entitlement`.
- The stack's casing: snake_case for Python, camelCase for JS, PascalCase for .NET.

Save a reusable pack with `/create-wordlists`.

## 5. Probe, then widen

Start with the derived set at the program rate, then widen when the first wave
gives signal without blocks:

```bash
ffuf -w targeted.txt -u 'https://target.example/api/endpoint?FUZZ=test' \
  -mc 200,201,301,302,401,403 -rate 3 -c -v
```

## 6. Hand discoveries to `/request-exploration`

For each discovered parameter, vary values there: boolean flips, types,
encodings, behavior. Example: `?debug=true` returns a stack trace and
`?debug=false` does not → try `1`, `yes`, `on`, `TRUE`, `%74rue`, `[true]`.

Record stack signals, list rationale, discovered parameters, and observed
behavior. Never record passwords, cookies, bearer tokens, or private data.
