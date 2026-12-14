# PFP research terms

What this is for: search terms and technique families for expanding a `pfp` branch once the profile-picture flow shows behavior that needs it. They're starting points for research, not a fixed payload list.

## URL import / SSRF

- avatar URL import SSRF; image proxy SSRF; media fetcher SSRF; URL preview SSRF; remote image resize SSRF
- server-side image fetch redirect bypass; redirect validation order; URL parser confusion; host allowlist bypass
- DNS rebinding; DNS pinning behavior
- IP address representation; IPv4 decimal/octal/hex notation; IPv6 mapped IPv4; localhost alias behavior
- cloud metadata reachability; cloud metadata block; container metadata reachability
- HTTP request smuggling through fetcher; header injection in server-side fetch
- blind callback; blind SSRF interaction proof

## Upload / image parser

- image upload parser differential; MIME sniffing bypass; magic byte mismatch; content-type validation bypass
- extension normalization; filename canonicalization
- image transcoding security; EXIF metadata preservation; SVG upload script handling; polyglot image upload
- ImageMagick delegate behavior; libvips image processing; ExifTool metadata parsing
- malformed image dimension handling; oversized image processing; crop/resize parameter tampering
- path traversal marker; file read marker

## XSS / rendering

- stored XSS in image metadata; avatar filename XSS; SVG stored XSS
- profile image URL reflection; CDN URL reflected XSS; unsafe image error rendering; image onerror rendering behavior
- profile card rendering XSS; DOM sink from profile avatar URL
- HTML attribute context injection; JavaScript string context injection
- CSP interaction with uploaded media

## Storage / CDN / object behavior

- predictable avatar storage key; profile image IDOR; profile image access control
- pre-signed upload authorization; object overwrite authorization; delete avatar IDOR
- CDN cache poisoning avatar; stale avatar cache; image transformation cache key; CDN cache key
- tenant-isolated media storage; private media public URL

## Auth / workflow / race

- avatar update race; profile image replace race; crop then delete race
- pre-signed upload reuse; upload finalize authorization
- owned account avatar sharing; profile visibility propagation
- notification/avatar render surface; workspace member avatar render surface

## WAF / filter / evasion families

- file upload WAF bypass; MIME allowlist bypass; extension blacklist bypass
- URL allowlist filter evasion; SSRF filter bypass; image proxy URL normalization
- CDN media validation bypass; request header normalization; security filter parser differential
