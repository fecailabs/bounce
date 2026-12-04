# Changelog

## 0.3.0

- Added an optional single same-origin redirect hop (`-follow`): when a vector produces a
  same-origin 30x, bounce follows it once and re-checks the next hop's Location and body,
  catching two-stage open redirects.

## 0.2.0

- The host matcher now browser-normalises the authority before comparing: it decodes
  encoded slashes and backslashes, strips encoded tabs and whitespace, and truncates at a
  null byte. This fixes false negatives where bounce emitted encoded-slash, encoded-
  backslash and encoded-tab vectors but could not recognise them when they succeeded.
- Added optional redirect parameter-name fuzzing (`-fuzz-names`) that injects a built-in
  list of common redirect parameter names even when they are absent from the URL.
- Added detection of redirects driven by the `Refresh` response header.
- Added `data:` and `javascript:` scheme vectors for redirect-to-XSS, reported distinctly.
- Added double-encoded, unicode full-width-slash, null-byte and extra encoding vectors.
- Expanded the client-side redirect sink list and recorded the response status on findings.

## 0.1.0

Initial release.

- Open redirect detection across query and body parameters.
- Twenty redirect bypass vectors covering absolute, scheme-relative, backslash, malformed
  scheme, userinfo, encoded-slash, whitespace and fragment variations.
- A random canary host per run, with host extraction from the Location header compared to
  the canary rather than a naive substring, so path-only reflections do not false-positive.
- Client-side redirect detection for meta refresh and JavaScript location sinks.
- Selectable parameters, custom canary, repeatable headers, cookies, method override,
  proxy and insecure TLS.
- Concurrent scanning with per-worker delay.
- Human-readable and JSON output.
