# PFP child lanes

What this is for: what each `pfp` child lane gets: when it's reachable, the minimum scout, the mutation families to try, its limits, and the skill that owns the deeper work. Hand a child only its own section.

Contents: Upload and file parsing · SSRF (URL import) · XSS (render surfaces) · IDOR, storage and CDN · WAF and filters · Race

## Upload and file parsing (owner: `upload-surface`; `lfi` for path behavior)

Use when the app accepts local image bytes, file names, paths, MIME types, metadata, crop inputs or server-side transforms.

- **Minimum scout:** extension versus MIME mismatch; metadata kept or stripped; filename reflected or normalized; whether a server-side transform makes a new file or CDN variant; path-like input accepted anywhere in the crop/import/update flow.
- **Mutation families:** extension/MIME mismatch; magic bytes versus declared content type; filename normalization; parser/transcoder behavior; metadata handling; oversized dimensions or unusual image structure; archive/polyglot behavior only when the application shows parser ambiguity.
- **Queue on:** the LFI/file-upload lane (`upload-surface`, then `lfi`) when file-path behavior shows up; XSS when metadata or a filename renders; WAF when filtering or normalization is the main behavior.
- **Limits:** no malware and no disruptive parser stress tests. Test path markers only as safe read indicators, and don't escalate without approval. Route separate owned social posts through `public-artifacts` for reuse and cleanup; route forms, community posts and broadcast submissions through `public-forums`. An owned profile image staying visible isn't a stop condition by itself.
- **Notes:** the file-upload XSS note says EXIF metadata can become XSS when it's displayed unsanitized.

## SSRF: URL import (owner: `ssrf`)

Use when the feature imports an image from a URL, fetches a remote avatar, proxies external media, renders a preview server-side, or syncs an avatar from another source.

- **Minimum scout:** an owned callback URL; a redirect from an owned domain to the owned callback; a blocked private-IP canary only when policy allows; record whether response content, status, timing or only the outbound interaction is visible.
- **Mutation families,** starting from owned callback/canary behavior: direct outbound fetch; redirect follow; parser/allowlist behavior; DNS behavior; IP and hostname normalization; scheme restrictions; header behavior; response reflection versus blind fetch.
- **Notes:** the SSRF note calls out profile image loaders as a common SSRF source; redirect behavior and blind timing are good early classifiers. Expand with the pfp research terms only when the fetch path supports it.

## XSS: render surfaces (owner: `xss`)

Use when a filename, metadata, image URL, profile display field, error message, crop/preview error or CDN URL renders back into a page.

- **Minimum scout:** identify the exact render context before choosing a payload; check the owned profile page, settings, crop modal, team member list and private owned workspace cards; verify in the browser once context detection supports it.
- **Mutation and exploration families:** benign EXIF/title/comment metadata markers; filename and extension markers; MIME/content-type comparator uploads; SVG/HTML-like file handling only when the app accepts it and policy permits; crop/preview/error-message reflection; CDN/profile image URL reflection.
- **Owned render locations to check after upload:** profile page; profile settings; comment/post/profile card preview; notifications or activity feeds involving owned accounts only; team/workspace/member avatar lists in owned/private workspaces; the crop/preview modal. Open the shared ones as a second owned account too, since another viewer can get a different variant or context.
- Prefer context detection and browser verification, and use proxy/request history to find where the marker travels. Don't spam public render surfaces.

## IDOR, storage and CDN (owner: `idor`)

Use when avatar object IDs, profile IDs, crop IDs, storage keys, delete/update endpoints, or presigned upload/finalize steps appear.

- **Minimum scout:** compare two owned accounts; mutate only owned IDs first; check whether delete/update/finalize accepts another owned account's object; stop before accessing non-owned data.
- **Mutation families:** two-owned-account read comparison; `internalUrl` and original-media flag comparison; storage key/version swap between owned accounts; finalize/import/update/delete authorization across owned resources; stale CDN/cache object behavior after an owned delete or replace.
- **Limits:** compare only owned accounts/resources unless Ryushe approves more. Capture minimal evidence and stop on non-owned data.
- **Notes:** the IDOR note says profile image GUIDs can leak through public profile source or filenames even when they aren't directly enumerable.

## WAF and filters (owner: `waf`)

Use when blocks, normalizers, CDN transformations, MIME filters, URL or extension allowlists, or parser differentials decide the behavior.

- **Minimum scout:** one accepted baseline; one rejected comparator; record the exact normalization point; keep concurrency low and owned-resource only.
- **Mutation families:** accepted versus rejected shapes; server/client mismatch; transform before validation; validation before redirect; CDN cache or resize differences.

## Race (owner: `race`)

Use when replace/delete/crop/finalize/update order changes the final avatar state or storage object.

- **Minimum scout:** one accepted baseline; one rejected comparator; record the exact normalization point; keep concurrency low and owned-resource only.
- **Mutation families:** upload versus import/finalize ordering; crop versus replace ordering; delete versus session cache invalidation; repeated update of two owned images.
- **Limits:** keep total requests at or under the live policy cap unless Ryushe approves more. Use only owned resources.
