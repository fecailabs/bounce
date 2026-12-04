# Contributing

Contributions are welcome. Please open an issue to discuss significant changes before
sending a pull request.

## Development

```bash
go build ./...
go test ./...
go vet ./...
gofmt -l .
```

`gofmt -l .` must print nothing and `go vet ./...` must pass before a pull request.

## Structure

- `internal/cli` parses flags, standard input and targets.
- `internal/httpx` is the HTTP client; it does not follow redirects, so the `Location`
  header is observable.
- `internal/payload` builds a random canary host and the redirect bypass vectors.
- `internal/detect` extracts the redirect host from the `Location` header or a client-side
  redirect sink and compares it to the canary.
- `internal/scan` injects vectors across query and body parameters.
- `internal/output` renders human-readable and JSON findings.

Add a redirect bypass vector in `internal/payload`, and cover the host-extraction logic in
`internal/detect` with a test.

## Scope

bounce is for authorised security testing and research. Only test applications you own or
are explicitly permitted to assess.
