# Contributing to pay-kit

Thanks for considering a contribution. This project is a collection of pure Go
payment-protocol primitives; small, well-tested packages are preferred over
large feature layers.

## Opening an issue

- Use the bug or feature request templates in `.github/ISSUE_TEMPLATE/`.
- For protocol questions, cite the relevant section of `docs/CONTRACT.md` or a
  vector in `docs/vectors/`.
- Do not report security vulnerabilities in public issues; see
  [SECURITY.md](SECURITY.md).

## Pull requests

1. Fork or branch from `main`.
2. Keep the change focused; avoid unrelated refactors.
3. Add or update tests for every behavior change.
4. Run the local gates below.
5. Fill in the pull request template, including test commands and results.

## Development environment

- Go 1.26 or newer.
- No network access is needed to run tests. Dependencies are the standard
  library plus `golang.org/x/text` for NFC normalization.

## Local gates

```bash
gofmt -l .                          # must print nothing
go vet ./...
go test -race ./...
go mod tidy
git diff --exit-code go.mod go.sum  # no module drift
```

Optional vulnerability scan:

```bash
go install golang.org/x/vuln/cmd/govulncheck@latest
govulncheck ./...
```

## Adding or changing protocol vectors

1. Add the frozen input and expected output to the relevant JSON file under
   `docs/vectors/` (for example `perpay-signature-vectors.json` or
   `qr-vectors.json`). Do not rewrite existing vectors; append new ones or add a
   new file.
2. If library tests need to read the vector, copy the file into
   `internal/vectors/` (byte-identical). `testkit` checks that the two copies
   match.
3. Add positive tests against the vector, and negative tests for tampering,
   out-of-range timestamps, malformed encodings, duplicate parameters, and
   overflow where applicable.
4. Update `docs/CONTRACT.md` with the protocol rule or detail. Keep the boundary
   statement unchanged.
5. Update `CHANGELOG.md` under `Unreleased` when behavior changes.

## Code style

- `gofmt` formatting is mandatory.
- Every exported identifier has a godoc comment.
- Errors are typed values with stable codes; messages must not leak secrets,
  signatures, or caller-provided values.
- Prefer pure functions and explicit inputs (time, occupied sets, random
  source) over hidden state.
- No panics in library code; return errors instead.
- Do not add `net/http` servers, database access, templates, or business
  entities.

## Commits and sign-off

- Use clear, imperative commit subjects. Reference issues when relevant.
- By contributing you agree that your contribution is licensed under the MIT
  License and you certify the Developer Certificate of Origin (DCO) by adding
  a `Signed-off-by:` trailer to your commits:

```text
Signed-off-by: Your Name <you@example.com>
```

- Add the trailer with `git commit -s`.

## Code of Conduct

Participation is governed by [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)
(Contributor Covenant 2.1).
