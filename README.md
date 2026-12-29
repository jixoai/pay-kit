# pay-kit — atomic payment primitives for Go

`github.com/jixoai/pay-kit` is a **pay-dev-kit**: a set of pure, stateless Go
packages that implement payment protocol primitives. It is deliberately **not**
an application framework: there is no HTTP server, no database schema, no
pages, and no application/channel/business-entity model. Assemble these
building blocks into your own service.

## Install

```bash
go get github.com/jixoai/pay-kit@latest
```

Requires Go 1.26 or newer. The only non-standard dependency is
`golang.org/x/text` (Unicode NFC normalization for request targets).

## Packages

| Package | Responsibility |
|---|---|
| `sign` | Native API request signing/verification (`PERPAY-HMAC-SHA256` v1) |
| `webhook` | Outbound webhook signing (`perpay:webhook:v1`), ACK document, event payload |
| `epay` | EasyPay V1 (MD5) and V2 (RSA-SHA256) parameters, signatures, notifications, money |
| `amount` | Integer-cent validation, tail-slot allocation with cooldowns, channel selection |
| `qr` | Collection-code payload validation and deterministic QR/SVG rendering |
| `channel` | Adapter contracts and code registry for payment channels |
| `ledger` | Integer-cent double-entry bookkeeping primitives |
| `testkit` | Frozen protocol vectors and assertion helpers |

Frozen vectors live in `docs/vectors/` and are embedded for `testkit`.

## Minimal examples

### `sign` — native API request signature

```go
secret, _ := base64.RawURLEncoding.DecodeString(secretBase64URL) // at least 32 bytes
nonce, _ := sign.NewNonce()
auth, err := sign.Sign(sign.SignInput{
    Secret:    secret,
    Method:    "POST",
    Target:    "/v1/orders?order_id=A-1",
    Body:      body,
    ClientID:  "client_test_01",
    Timestamp: strconv.FormatInt(time.Now().Unix(), 10),
    Nonce:     nonce,
})
// Send the five X-PerPay-* headers; verify with sign.Verify.
```

### `webhook` — inbound notification signature

```go
verified, err := webhook.Verify(webhook.VerifyInput{
    Secret:  webhookSecret,
    Headers: webhook.HeadersFromMap(requestHeaders),
    Body:    rawBody, // exact bytes, never re-serialized
}, webhook.WithVerificationTime(time.Now()))
ack, err := webhook.NewAck(verified.EventID, verified.DeliveryID)
payload, err := webhook.EncodeAck(ack)
```

### `epay` — EasyPay V1/V2

```go
params, err := epay.Parse(r.URL.RawQuery, body, false)
cents, err := epay.MoneyToCents(params["money"])
ok := epay.VerifyV1(params, merchantKey) // V2: epay.VerifyV2(params, publicKey)

result, err := epay.VerifyNotify(params, epay.ProtocolV2, "", platformPublicKey, time.Now(), nil)
```

### `amount` — tail slots and channel choice

```go
alloc, err := amount.AssignCandidate(amount.AssignInput{
    BaseCents: 1000,
    Occupied:  acquiredSlots, // map[amount.Slot]amount.SlotState
    Now:       time.Now(),
})
channel, err := amount.SelectChannel(amount.ModeWeighted, weights, rng)
```

### `qr` — collection codes

```go
payload, err := qr.ValidatePayload(raw) // qr.alipay.com links and alipays:// launch URLs
svg, err := qr.RenderCollectionCodeSVG(raw, qr.SVGOptions{ECC: qr.ECCMedium})
```

### `channel` — adapter contracts

```go
type MyChannel struct{}
// Implement channel.StaticQRReconciler or channel.MerchantTradeGateway.
registry := channel.NewRegistry()
err := registry.Register(channel.Adapter{Channel: ch, Reconciler: ch})
```

### `ledger` — double-entry primitives

```go
err := ledger.ValidateJournal([]ledger.Entry{
    {Account: "cash", Debit: 1003},
    {Account: "revenue", Credit: 1000},
    {Account: "fee", Credit: 3},
})
key, err := ledger.ValidateIdempotencyKey("shop-1001")
```

## Compatibility and security notes

- **Vectors are the oracle.** Signature and notification behavior follows the
  frozen vectors in `docs/vectors/`. Changing a protocol rule requires new
  vectors and tests while keeping existing vectors passing.
- **Constant-time checks.** HMAC signatures are compared with `hmac.Equal`;
  EasyPay V1 MD5 and EasyPay notification signatures use
  `crypto/subtle.ConstantTimeCompare`.
- **Integer cents everywhere.** Amounts are `int64` cents internally; decimal
  yuan strings exist only at protocol boundaries and are parsed without
  floating point.
- **Strict parsing.** Duplicate parameters, invalid UTF-8, non-NFC targets,
  boundary violations, and overflow are rejected rather than normalized
  loosely.
- **No network or storage.** These packages perform no I/O and hold no
  per-request state. Replay detection and persistence belong to the caller.

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md)
for development setup, gates, vector workflow, and commit conventions, and
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community expectations.

## License

MIT. See [LICENSE](LICENSE) and [docs/NOTICE.md](docs/NOTICE.md) for upstream
attribution to PerPay.
