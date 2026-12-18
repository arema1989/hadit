# hadit

`hadit` reads a list of URLs and checks the security headers that browsers rely on. It was built as a small learning project around Go's `net/http` client, table-driven tests, and JSON output.

## What it checks

- `Content-Security-Policy`
- `Strict-Transport-Security`
- `X-Content-Type-Options`
- `X-Frame-Options`
- `Referrer-Policy`
- `Permissions-Policy`

Each present header adds one point. The maximum score is six.

## Usage

Put one URL per line in a text file. Blank lines and lines starting with `#` are ignored.

```text
https://status.internal
https://docs.internal
```

Run the auditor with a minimum acceptable score:

```sh
go run . urls.txt --min-score 3
```

The command prints a JSON array. Exit code `0` means every URL met the threshold, `1` means at least one URL scored lower, and `2` means the input or flags were invalid.

## Edge cases

- Redirects are followed by the default HTTP client.
- A network or parsing error is reported in the JSON item with score `0`.
- Header names are matched case-insensitively by `net/http`.
- The tool checks header presence only; it does not grade policy quality.
- Very large response bodies are not read after headers are available.

## Development

```sh
go test ./...
go vet ./...
```

The project uses only the Go standard library. Add new checks by extending the rule table in `audit/audit.go` and covering both present and missing headers in tests.
