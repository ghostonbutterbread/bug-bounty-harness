# Error behavior signals

## Research basis

OWASP WSTG-ERRH-01 recommends identifying expected input points and types, then comparing focused unexpected data and edge cases. Errors can reveal internal APIs, service boundaries, versions, paths, and control weaknesses. Error Intelligence also considers success bodies and redirects; an HTTP error status is not required for an observed error.

OWASP WSTG-ERRH-02 lists malformed, empty, overlong, or non-alphanumeric input, unauthenticated access to internal pages, and bypassed workflow assumptions as ways stack traces may appear. A stack trace is useful follow-up evidence, not a vulnerability by itself.

OWASP's Error Handling Cheat Sheet recommends generic public errors and detailed server-side diagnostics. An input-specific 5xx or response differential is a signal to understand the handling path, not proof of security impact.

## Reading an error

- **Evidence:** stable differential, parser family, safe header or correlation ID, client exception, or service boundary.
- **Hypothesis input:** bounded question about control ordering, ownership, parsing, integration, or client/server divergence.
- **Insufficient alone:** one-off exception, generic edge page, or implementation disclosure without a demonstrated security consequence.

Follow the parent skill's scope, noise, redaction, and store-admission rules; these source notes do not authorize additional requests.

## gRPC-web status lives in the trailer frame

A gRPC-web response usually returns HTTP 200 whatever the call's outcome. Its
body is a sequence of frames, each a 1-byte flag, a 4-byte big-endian length and
that many bytes of payload. A flag with the high bit set (`0x80`) marks the
trailer frame, whose payload is header-style lines such as `grpc-status: 7` and
`grpc-message: ...`. Decode `application/grpc-web-text` from base64 first.

- Read `grpc-status` and `grpc-message` from the trailer frame of the decoded body.
- Use response headers for them only on a trailers-only response, which carries
  no data frames.
- If neither the trailer frame nor the headers carry `grpc-status`, the outcome
  is unknown, not success. Classifying on headers alone labels every error
  response as success.

## Sources

- OWASP WSTG-ERRH-01: https://owasp.org/www-project-web-security-testing-guide/v42/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling
- OWASP WSTG-ERRH-02: https://owasp.org/www-project-web-security-testing-guide/v41/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/02-Testing_for_Stack_Traces
- OWASP Error Handling Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Error_Handling_Cheat_Sheet.html
- gRPC-web protocol (frame layout and trailers): https://github.com/grpc/grpc/blob/master/doc/PROTOCOL-WEB.md
