# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-31

### Changed

- `amount`: tail slots are now signed `-10..+10` cents relative to the base amount
  (`MinTailSlot=-10`, `MaxTailSlot=10`, `TailSlotCount=21`). `AssignCandidate`
  scans negative offsets first (`-1..-MaxOffset`), then slot 0 when
  `AllowZeroOffset` is set, then positives (`+1..+MaxOffset`); offsets that would
  push payable outside `1..MaxPayableCents` are skipped; `MaxOffsetZeroOnly` is now
  `-1000` (outside the signed range) and `MaxOffset` must be `1..10`.
- `webhook.ParseEvent`: `payable_amount_cents` must be `>= 1` only (the previous
  `payable >= requested` rule rejected negative-tail / lucky-red-packet orders);
  `received_amount_cents >= 0` and `requested_amount_cents >= 1` are unchanged.
- `NextSlot` keeps the `BaseCents=1` shorthand (negatives are impossible at base 1,
  so it yields `+1..+10`).

## [0.1.0] - 2026-12-29

Initial release of the atomic payment primitives kit.

### Added

- `sign`: `PERPAY-HMAC-SHA256` v1 request signing, verification, target
  canonicalization, nonce generation, configurable clock skew.
- `webhook`: `perpay:webhook:v1` signature, strict ACK encode/decode, event
  payload parsing with unknown-field capture.
- `epay`: EasyPay V1 (MD5) and V2 (RSA-SHA256) parsing, signing, verification,
  notification construction and whitelist validation, yuan/cents conversion.
- `amount`: integer-cent validation, tail-slot allocation with cooldowns,
  fixed/random/weighted channel selection.
- `qr`: collection-code payload validation, full QR encoder (byte mode,
  versions 1-40, ECC L/M/Q/H), deterministic SVG rendering.
- `channel`: adapter contracts for static-QR reconciler and merchant trade
  gateway channels, capability matrix, code registry.
- `ledger`: balanced journal validation, idempotency keys, money formatting.
- `testkit`: embedded frozen vectors and assertion helpers.
- Public documentation: README, CONTRIBUTING, CODE_OF_CONDUCT, SECURITY, and
  CI workflows for formatting, vet, race tests, module drift, CodeQL, and
  releases.
- `internal/boundary`: AST/dependency gate asserted by `go test ./...` (no
  HTTP server/client imports, no SQL/database access, no `main` packages, no
  `.sql` files).

### Fixed
- `qr`: `Mask=-1` (auto) stays auto when `MaskSet` is false; `LaunchURL` test
  pins `!*'()` literal escaping against Go `QueryEscape`.
- `epay`: `ValidateCreate` enforces the `MaxFormBytes` bound on `name` again
  (documented truncation-length guard).
- `ledger`: tests cover C1 control characters in idempotency keys.
- `webhook`: header name matching is ASCII-only case folding (no Unicode
  folding such as U+017F matching `s`).

- `epay`: `AssertTimestamp` rejects out-of-range server clocks and compares
  with clamped bounds (no int64 overflow); `TruncateName` replaces invalid
  UTF-8 with U+FFFD; `ValidateCreate` rejects whitespace-only names, invalid
  UTF-8 and control characters; `ValidateCallbackURL` rejects internal
  whitespace and userinfo; `MaxURLBytes` is enforced on every parse path.
- `qr`: non-zero `EncodeOptions.Mask` selects that pattern without requiring
  `MaskSet`; `LaunchURL` uses JavaScript-compatible `encodeURIComponent`
  escaping (leaves `!*'()` literal) matching PerPay.
- `ledger`: `ValidateIdempotencyKey` rejects C1 control characters.
- `webhook`: `HeadersFromMap` / new `HeadersFromValues` clear conflicting
  duplicate headers so verification fails closed instead of depending on map
  iteration order; `Verify` enforces the 32-byte minimum secret like
  `Sign`; timestamp range is bounded (1..`MaxTimestampMs`, `Sign` rejects 0)
  and the clock window uses overflow-free range comparison; `DecodeAck`
  reports malformed UUIDs uniformly as `INVALID_ACK`; `ParseEvent` rejects
  duplicate keys at any nesting depth (including `event_details`) and null
  numeric fields; `Sign` validates attempt range consistently.
- `epay`: `SigningContentValues` formats all scalar numbers like JavaScript
  `String(number)` (1e20, 1e-10, float32, `MinInt64`, `uint64`, `json.Number`),
  rejects NaN/Inf; callback URL rules align with PerPay (`return_url` matching
  `out_trade_no` accepted, path `&` rejected with or without query, leading `&`
  query rejected, `MaxURLBytes=4096` enforced, `MaxFormBytes` aligned to 16 KiB);
  C1 control characters rejected; invalid UTF-8 keys rejected by `Encode`,
  `SigningContent`, `SignV1` and `ValidateParam`.
- `amount`: `AssignCandidate` checks `Occupied[Slot(0)]` for slot 0;
  `MaxOffsetZeroOnly` expresses zero-offset-only ranges compatibly;
  `ChannelOrder` returns input order matching its documentation.
- `qr`: zero-value ECC defaults to M (`ECCLow..ECCHigh` renumbered 1..4,
  `ECCDefault`); payload rejects Unicode whitespace (`\s`, NBSP, Zs, BOM) and
  C1 controls; `LaunchURLForPayload` canonicalizes query per PerPay.
- `channel`: zero-value `Registry.Register` lazily initializes its map.
- `testkit`/tests/docs: fixed tautological assertions, strengthened vector type
  test, corrected `docs/CONTRACT.md` claims (3 QR golden cases, empty detail
  behavior).
- CI/release: `release.yml` `dry_run` takes effect, pre-release gates run
  `gofmt`, `go vet`, `go test -race -count=1` and `go mod tidy` drift; CI runs
  ubuntu and windows only (`-count=1`), avoiding best-effort macOS queue
  cancellations that turned runs red.
