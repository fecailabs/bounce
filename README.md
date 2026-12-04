# bounce

A fast, dependency-free open redirect scanner. bounce injects a unique canary host through
twenty redirect bypass vectors into every query and body parameter, then confirms a finding
by extracting the redirect's host from the `Location` header — or from a client-side
redirect sink — and comparing it to the canary, rather than matching a bare substring.

## Features

- Open redirect detection across query and body parameters.
- Twenty bypass vectors: absolute `https://`/`http://`, scheme-relative `//`, multi-slash,
  backslash (`/\`, `\/`, `\\`), malformed scheme (`https:/`, `https:\\`), userinfo
  (`https://target@canary`), encoded slash, trailing whitespace, and fragment and query
  terminators.
- Host-based confirmation: the redirect target's host must equal the canary, so a canary
  appearing only in the path or query does not false-positive. The matcher browser-
  normalises the authority — decoding encoded slashes and backslashes, stripping encoded
  tabs and whitespace, and truncating at a null byte — so encoded bypass vectors are
  recognised when they succeed.
- Optional redirect parameter-name fuzzing (`-fuzz-names`): injects a built-in list of
  common redirect parameter names (`next`, `url`, `return`, `dest`, ...) even when the URL
  has no parameters.
- Detection of `Refresh`-header redirects and of `data:`/`javascript:` scheme redirects
  (redirect-to-XSS), reported distinctly from `Location`-header redirects.
- Client-side redirect detection for `meta http-equiv="refresh"` and JavaScript
  `location` sinks, reported at medium confidence.
- A random canary host per run, or a custom one with `-canary`.
- Selectable parameters, repeatable headers, cookies, method override, proxy, insecure
  TLS, concurrency and per-worker delay.
- Human-readable and JSON output.
- A single static binary with no third-party dependencies.

## Install

```bash
go install github.com/fecailabs/bounce@latest
```

Or build from source:

```bash
git clone https://github.com/fecailabs/bounce
cd bounce
go build -o bounce .
```

## Usage

```bash
bounce "https://target.example/login?next=/home&lang=en"
```

Read targets from standard input:

```bash
cat urls.txt | bounce
```

### Options

| Flag | Description |
| --- | --- |
| `-d` | Request body; enables POST parameter testing |
| `-X` | HTTP method override |
| `-H` | Custom header, repeatable |
| `-b` | Cookie header |
| `-p` | Comma-separated parameters to test (default: all) |
| `-canary` | Canary host to redirect to (default: a random sentinel) |
| `-c` | Concurrent requests (default 30) |
| `-t` | Per-request timeout in seconds (default 10) |
| `-delay` | Milliseconds between requests per worker |
| `-k` | Skip TLS certificate verification |
| `-proxy` | HTTP or SOCKS proxy URL |
| `-a` | User-Agent |
| `-json` | Write results as JSON |
| `-o` | Write output to a file |
| `-nc` | Disable coloured output |
| `-q` | Suppress the banner |
| `-version` | Print the version and exit |

## Scope

bounce is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.

## License

MIT, see [LICENSE](LICENSE).
