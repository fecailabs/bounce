# Changelog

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
