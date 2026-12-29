// Package webhook implements the outbound webhook signature protocol
// (perpay:webhook:v1), the strict four-field ACK document, and the
// perpay:outbox-event:v2 payload parser.
//
// The signing text is seven lines joined by LF with no trailing newline:
//
//	perpay:webhook:v1
//	<key-id>
//	<Unix milliseconds>
//	<delivery-id>
//	<event-id>
//	<attempt>
//	<lowercase hex SHA-256 of the exact body>
//
// The resulting header value is "v1=" plus 64 lowercase hex characters. This
// package is pure and stateless; it performs no I/O.
package webhook

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Protocol constants.
const (
	// ProtocolVersion is the numeric value of X-PerPay-Webhook-Version.
	ProtocolVersion = "1"
	// SignatureDomain is the first line of the signing text.
	SignatureDomain = "perpay:webhook:v1"
	// SignaturePrefix prefixes every signature value.
	SignaturePrefix = "v1="

	// HeaderVersion carries the protocol version ("1").
	HeaderVersion = "X-PerPay-Webhook-Version"
	// HeaderKeyID carries the signing key UUID.
	HeaderKeyID = "X-PerPay-Webhook-Key-Id"
	// HeaderTimestamp carries Unix milliseconds.
	HeaderTimestamp = "X-PerPay-Webhook-Timestamp"
	// HeaderDeliveryID carries the delivery UUID.
	HeaderDeliveryID = "X-PerPay-Webhook-Delivery-Id"
	// HeaderEventID carries the event UUID.
	HeaderEventID = "X-PerPay-Webhook-Event-Id"
	// HeaderAttempt carries the positive attempt number.
	HeaderAttempt = "X-PerPay-Webhook-Attempt"
	// HeaderSignature carries "v1=<64 lowercase hex>".
	HeaderSignature = "X-PerPay-Webhook-Signature"

	// AckSchema is the exact schema value of the ACK document.
	AckSchema = "perpay:webhook-ack:v1"
	// EventSchema is the exact schema value of the v2 event payload.
	EventSchema = "perpay:outbox-event:v2"
	// AckContentType is the required HTTP content type for an ACK response.
	AckContentType = "application/json"

	// DefaultMaxClockSkew is the default timestamp tolerance.
	DefaultMaxClockSkew = 5 * time.Minute
	// MaxClockSkew is the largest tolerance a verifier may accept.
	MaxClockSkew = 5 * time.Minute
	// MinSecretBytes is the minimum signing secret length.
	MinSecretBytes = 32
	// SignatureHexLength is the hex length of the HMAC-SHA256 digest.
	SignatureHexLength = 64
	// MaxAttempt is the largest accepted attempt number.
	MaxAttempt = 999999999
	// MinTimestampMs is the smallest accepted Unix millisecond timestamp (1).
	MinTimestampMs int64 = 1
	// MaxTimestampMs is the largest accepted Unix millisecond timestamp
	// (9999-12-31T23:59:59.999Z), keeping clock arithmetic overflow-free.
	MaxTimestampMs int64 = 253402300799999
)

// Event types carried by the v2 payload.
const (
	// EventPaymentConfirmed signals that a payment was confirmed.
	EventPaymentConfirmed = "PAYMENT_CONFIRMED"
	// EventPaymentDisputed signals that a confirmed payment was reversed.
	EventPaymentDisputed = "PAYMENT_DISPUTED"
	// EventRefundUpdated is retained for historical compatibility only; new
	// refund markers do not emit notifications.
	EventRefundUpdated = "REFUND_UPDATED"
)

// IsKnownEventType reports whether eventType is one of the three defined
// event types.
func IsKnownEventType(eventType string) bool {
	switch eventType {
	case EventPaymentConfirmed, EventPaymentDisputed, EventRefundUpdated:
		return true
	default:
		return false
	}
}

// ErrorCode identifies a protocol failure without carrying request values.
type ErrorCode string

// Error codes.
const (
	CodeInvalidVersion           ErrorCode = "INVALID_VERSION"
	CodeInvalidKeyID             ErrorCode = "INVALID_KEY_ID"
	CodeInvalidTimestamp         ErrorCode = "INVALID_TIMESTAMP"
	CodeTimestampOutOfRange      ErrorCode = "TIMESTAMP_OUT_OF_RANGE"
	CodeInvalidDeliveryID        ErrorCode = "INVALID_DELIVERY_ID"
	CodeInvalidEventID           ErrorCode = "INVALID_EVENT_ID"
	CodeInvalidAttempt           ErrorCode = "INVALID_ATTEMPT"
	CodeInvalidSignature         ErrorCode = "INVALID_SIGNATURE"
	CodeInvalidSecret            ErrorCode = "INVALID_SECRET"
	CodeInvalidBody              ErrorCode = "INVALID_BODY"
	CodeInvalidVerificationClock ErrorCode = "INVALID_VERIFICATION_CLOCK"
	CodeInvalidJSON              ErrorCode = "INVALID_JSON"
	CodeInvalidAck               ErrorCode = "INVALID_ACK"
	CodeInvalidEvent             ErrorCode = "INVALID_EVENT"
	CodeUnknownKeyID             ErrorCode = "UNKNOWN_KEY_ID"
)

// ErrorCategory groups failures for upper layers.
type ErrorCategory string

// Error categories distinguish format, time, signature, and document shape.
const (
	CategoryFormat    ErrorCategory = "format"
	CategoryTime      ErrorCategory = "time"
	CategorySignature ErrorCategory = "signature"
	CategoryDocument  ErrorCategory = "document"
)

// Error is the typed error returned by this package. Messages never include
// the secret, signature, or other caller-supplied values.
type Error struct {
	Code    ErrorCode
	Message string
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("webhook:%s: %s", e.Code, e.Message)
}

// Category returns the semantic category of the error.
func (e *Error) Category() ErrorCategory {
	switch e.Code {
	case CodeTimestampOutOfRange, CodeInvalidVerificationClock:
		return CategoryTime
	case CodeInvalidSignature:
		return CategorySignature
	case CodeInvalidJSON, CodeInvalidAck, CodeInvalidEvent:
		return CategoryDocument
	default:
		return CategoryFormat
	}
}

// Is supports errors.Is by code.
func (e *Error) Is(target error) bool {
	var other *Error
	if errors.As(target, &other) {
		return e.Code == other.Code
	}
	return false
}

func newError(code ErrorCode, message string) *Error {
	return &Error{Code: code, Message: message}
}

// Headers carries the seven webhook request header values.
type Headers struct {
	Version    string
	KeyID      string
	Timestamp  string
	DeliveryID string
	EventID    string
	Attempt    string
	Signature  string
}

// HeadersFromMap extracts webhook headers from a single-valued map. Keys are
// matched case-insensitively as exact ASCII header names (no string folding
// beyond ASCII), and values are not trimmed. If a map contains the same
// header more than once under differently-cased keys the result is
// ambiguous: all conflicting fields are cleared so Verify fails closed
// instead of accepting whichever entry iteration exposed last. Callers with
// multi-valued headers (http.Header) should use HeadersFromValues.
func HeadersFromMap(values map[string]string) Headers {
	return headersFromPairs(func(yield func(string, string) bool) {
		for key, value := range values {
			if !yield(key, value) {
				return
			}
		}
	})
}

// HeadersFromValues extracts webhook headers from a multi-valued header map
// such as http.Header. Header names are matched case-insensitively and each
// field must have exactly one value across all matching keys; zero or
// multiple values yield an empty field so Verify fails closed.
func HeadersFromValues(values map[string][]string) Headers {
	return headersFromPairs(func(yield func(string, string) bool) {
		for key, list := range values {
			for _, value := range list {
				if !yield(key, value) {
					return
				}
			}
		}
	})
}

// asciiEqualFold compares ASCII header names case-insensitively without
// Unicode folding (so a non-ASCII rune can never match an ASCII header name).
func asciiEqualFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'a' <= ca && ca <= 'z' {
			ca -= 'a' - 'A'
		}
		if 'a' <= cb && cb <= 'z' {
			cb -= 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}

func headersFromPairs(iter func(func(string, string) bool)) Headers {
	want := [...]string{
		HeaderVersion, HeaderKeyID, HeaderTimestamp, HeaderDeliveryID,
		HeaderEventID, HeaderAttempt, HeaderSignature,
	}
	var got [7]string
	var seen [7]int
	iter(func(key, value string) bool {
		for i, name := range want {
			if asciiEqualFold(key, name) {
				seen[i]++
				if seen[i] > 1 {
					got[i] = ""
				} else {
					got[i] = value
				}
			}
		}
		return true
	})
	for i := range seen {
		if seen[i] != 1 {
			got[i] = ""
		}
	}
	return Headers{
		Version:    got[0],
		KeyID:      got[1],
		Timestamp:  got[2],
		DeliveryID: got[3],
		EventID:    got[4],
		Attempt:    got[5],
		Signature:  got[6],
	}
}

// Sign computes the v1=<hex> signature for the signing text. secret must
// contain at least 32 bytes; keyID, deliveryID and eventID must be lowercase
// UUID v4 values; timestampMs must be a positive Unix millisecond value in
// MinTimestampMs..MaxTimestampMs; attempt must be in 1..MaxAttempt.
func Sign(secret []byte, keyID string, timestampMs int64, deliveryID, eventID string, attempt int, body []byte) (string, error) {
	if err := validateSecret(secret); err != nil {
		return "", err
	}
	canonical, err := canonicalSigningText(keyID, timestampMs, deliveryID, eventID, attempt, body)
	if err != nil {
		return "", err
	}
	return signCanonical(secret, canonical)
}

// Signer binds a key ID and secret for repeated signing.
type Signer struct {
	KeyID  string
	Secret []byte
}

// Sign computes the signature for this signer and the supplied delivery data.
func (s Signer) Sign(timestampMs int64, deliveryID, eventID string, attempt int, body []byte) (string, error) {
	return Sign(s.Secret, s.KeyID, timestampMs, deliveryID, eventID, attempt, body)
}

// Verified describes a webhook that passed header, signature, and clock checks.
type Verified struct {
	KeyID      string
	Timestamp  int64
	DeliveryID string
	EventID    string
	Attempt    int
	BodySHA256 string
	Signature  string
}

// VerifyInput contains the supplied headers, exact body bytes, and secret.
type VerifyInput struct {
	Secret  []byte
	Headers Headers
	Body    []byte
}

// VerifyOption configures clock validation.
type VerifyOption func(*verifyOptions) error

type verifyOptions struct {
	now     time.Time
	skew    time.Duration
	hasSkew bool
}

// WithVerificationTime sets the verification clock. Without it, time.Now is used.
func WithVerificationTime(now time.Time) VerifyOption {
	return func(o *verifyOptions) error {
		if now.IsZero() {
			return newError(CodeInvalidVerificationClock, "verification time must not be zero")
		}
		o.now = now
		return nil
	}
}

// RequireClockSkew sets the accepted absolute difference between the signed
// millisecond timestamp and the verification clock. It must be a whole number
// of seconds between zero and five minutes.
func RequireClockSkew(skew time.Duration) VerifyOption {
	return func(o *verifyOptions) error {
		if skew < 0 || skew > MaxClockSkew || skew%time.Second != 0 {
			return newError(CodeInvalidVerificationClock, "clock skew must be a whole number of seconds from 0 to 300")
		}
		o.skew = skew
		o.hasSkew = true
		return nil
	}
}

// Verify validates header format, the HMAC signature (constant time via
// hmac.Equal), and the timestamp window. Signature verification happens
// before the window check so a tampered timestamp is reported as a signature
// failure.
func Verify(input VerifyInput, opts ...VerifyOption) (Verified, error) {
	if err := validateSecret(input.Secret); err != nil {
		return Verified{}, err
	}
	options := verifyOptions{now: time.Now(), skew: DefaultMaxClockSkew}
	for _, opt := range opts {
		if err := opt(&options); err != nil {
			return Verified{}, err
		}
	}
	if options.skew < 0 || options.skew > MaxClockSkew || options.skew%time.Second != 0 {
		return Verified{}, newError(CodeInvalidVerificationClock, "clock skew must be a whole number of seconds from 0 to 300")
	}
	return verifyWithOptions(input, options)
}

func verifyWithOptions(input VerifyInput, options verifyOptions) (Verified, error) {
	h := input.Headers
	if h.Version != ProtocolVersion {
		return Verified{}, newError(CodeInvalidVersion, "unsupported webhook protocol version")
	}
	keyID, err := validateUUIDv4(h.KeyID, CodeInvalidKeyID, "key ID")
	if err != nil {
		return Verified{}, err
	}
	deliveryID, err := validateUUIDv4(h.DeliveryID, CodeInvalidDeliveryID, "delivery ID")
	if err != nil {
		return Verified{}, err
	}
	eventID, err := validateUUIDv4(h.EventID, CodeInvalidEventID, "event ID")
	if err != nil {
		return Verified{}, err
	}
	timestamp, err := parseTimestamp(h.Timestamp)
	if err != nil {
		return Verified{}, err
	}
	attempt, err := parseAttempt(h.Attempt)
	if err != nil {
		return Verified{}, err
	}
	supplied, err := decodeSignature(h.Signature)
	if err != nil {
		return Verified{}, err
	}
	canonical, err := canonicalSigningText(keyID, timestamp, deliveryID, eventID, attempt, input.Body)
	if err != nil {
		return Verified{}, err
	}
	bodySHA256 := hashBody(input.Body)
	mac := hmac.New(sha256.New, input.Secret)
	_, _ = mac.Write([]byte(canonical))
	if !hmac.Equal(mac.Sum(nil), supplied) {
		return Verified{}, newError(CodeInvalidSignature, "webhook signature is invalid")
	}
	if err := validateTimestampWindow(timestamp, options.now, options.skew); err != nil {
		return Verified{}, err
	}
	return Verified{
		KeyID:      keyID,
		Timestamp:  timestamp,
		DeliveryID: deliveryID,
		EventID:    eventID,
		Attempt:    attempt,
		BodySHA256: bodySHA256,
		Signature:  h.Signature,
	}, nil
}

// Verifier verifies webhooks against a set of keyed secrets, supporting key
// rotation by X-PerPay-Webhook-Key-Id.
type Verifier struct {
	// Secrets maps key ID (UUID v4) to a secret of at least 32 bytes.
	Secrets map[string][]byte
	// Now, when non-nil, overrides time.Now for clock validation.
	Now func() time.Time
	// ClockSkew bounds the timestamp difference; zero means DefaultMaxClockSkew.
	ClockSkew time.Duration
}

// Verify verifies the input using the secret registered for its key ID.
func (v Verifier) Verify(headers Headers, body []byte) (Verified, error) {
	secret, ok := v.Secrets[headers.KeyID]
	if !ok {
		// Validate the key ID format first so a malformed header is reported
		// as a format error rather than as a lookup miss.
		if _, err := validateUUIDv4(headers.KeyID, CodeInvalidKeyID, "key ID"); err != nil {
			return Verified{}, err
		}
		return Verified{}, newError(CodeUnknownKeyID, "no webhook secret is configured for this key ID")
	}
	if err := validateSecret(secret); err != nil {
		return Verified{}, err
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	skew := v.ClockSkew
	if skew == 0 {
		skew = DefaultMaxClockSkew
	}
	if skew < 0 || skew > MaxClockSkew || skew%time.Second != 0 {
		return Verified{}, newError(CodeInvalidVerificationClock, "clock skew must be a whole number of seconds from 0 to 300")
	}
	return verifyWithOptions(VerifyInput{Secret: secret, Headers: headers, Body: body}, verifyOptions{now: now, skew: skew, hasSkew: true})
}

func canonicalSigningText(keyID string, timestampMs int64, deliveryID, eventID string, attempt int, body []byte) (string, error) {
	keyID, err := validateUUIDv4(keyID, CodeInvalidKeyID, "key ID")
	if err != nil {
		return "", err
	}
	deliveryID, err = validateUUIDv4(deliveryID, CodeInvalidDeliveryID, "delivery ID")
	if err != nil {
		return "", err
	}
	eventID, err = validateUUIDv4(eventID, CodeInvalidEventID, "event ID")
	if err != nil {
		return "", err
	}
	if timestampMs < MinTimestampMs || timestampMs > MaxTimestampMs {
		return "", newError(CodeInvalidTimestamp, "timestamp must be a positive Unix millisecond value")
	}
	if attempt < 1 || attempt > MaxAttempt {
		return "", newError(CodeInvalidAttempt, "attempt must be a positive integer")
	}
	return strings.Join([]string{
		SignatureDomain,
		keyID,
		strconv.FormatInt(timestampMs, 10),
		deliveryID,
		eventID,
		strconv.Itoa(attempt),
		hashBody(body),
	}, "\n"), nil
}

func signCanonical(secret []byte, canonical string) (string, error) {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(canonical))
	return SignaturePrefix + hex.EncodeToString(mac.Sum(nil)), nil
}

func validateSecret(secret []byte) error {
	if len(secret) < MinSecretBytes {
		return newError(CodeInvalidSecret, "webhook signing secret must contain at least 32 bytes")
	}
	return nil
}

func validateUUIDv4(value string, code ErrorCode, label string) (string, error) {
	if len(value) != 36 {
		return "", newError(code, label+" must be a lowercase UUID v4")
	}
	for i := 0; i < len(value); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if value[i] != '-' {
				return "", newError(code, label+" must be a lowercase UUID v4")
			}
			continue
		}
		b := value[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return "", newError(code, label+" must be a lowercase UUID v4")
		}
	}
	if value[14] != '4' {
		return "", newError(code, label+" must be a lowercase UUID v4")
	}
	if !strings.ContainsRune("89ab", rune(value[19])) {
		return "", newError(code, label+" must be a lowercase UUID v4")
	}
	return value, nil
}

func parseTimestamp(value string) (int64, error) {
	if len(value) < 1 || len(value) > 19 || value[0] < '1' || value[0] > '9' {
		return 0, newError(CodeInvalidTimestamp, "timestamp must be canonical Unix milliseconds")
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, newError(CodeInvalidTimestamp, "timestamp must be canonical Unix milliseconds")
		}
	}
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < MinTimestampMs || n > MaxTimestampMs {
		return 0, newError(CodeInvalidTimestamp, "timestamp is outside the supported range")
	}
	return n, nil
}

func parseAttempt(value string) (int, error) {
	if len(value) < 1 || len(value) > 9 || value[0] < '1' || value[0] > '9' {
		return 0, newError(CodeInvalidAttempt, "attempt must be a positive canonical integer")
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return 0, newError(CodeInvalidAttempt, "attempt must be a positive canonical integer")
		}
	}
	n, err := strconv.Atoi(value)
	if err != nil || n < 1 || n > MaxAttempt {
		return 0, newError(CodeInvalidAttempt, "attempt is outside the supported range")
	}
	return n, nil
}

func decodeSignature(value string) ([]byte, error) {
	if !strings.HasPrefix(value, SignaturePrefix) {
		return nil, newError(CodeInvalidSignature, "signature must be v1= plus 64 lowercase hex characters")
	}
	hexPart := value[len(SignaturePrefix):]
	if len(hexPart) != SignatureHexLength {
		return nil, newError(CodeInvalidSignature, "signature must be v1= plus 64 lowercase hex characters")
	}
	for i := 0; i < len(hexPart); i++ {
		b := hexPart[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return nil, newError(CodeInvalidSignature, "signature must be v1= plus 64 lowercase hex characters")
		}
	}
	decoded, err := hex.DecodeString(hexPart)
	if err != nil {
		return nil, newError(CodeInvalidSignature, "signature must be v1= plus 64 lowercase hex characters")
	}
	return decoded, nil
}

func hashBody(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func validateTimestampWindow(timestampMs int64, now time.Time, skew time.Duration) error {
	if timestampMs < MinTimestampMs || timestampMs > MaxTimestampMs {
		return newError(CodeTimestampOutOfRange, "signed timestamp falls outside the accepted clock window")
	}
	nowSeconds := now.Unix()
	// MaxTimestampMs/1000 is the highest whole second whose millisecond
	// representation still fits in the supported range.
	if nowSeconds < 0 || nowSeconds > MaxTimestampMs/1000 {
		return newError(CodeInvalidVerificationClock, "verification clock is outside the supported range")
	}
	nowMs := nowSeconds*1000 + int64(now.Nanosecond()/1e6)
	if nowMs < 0 || nowMs > MaxTimestampMs {
		return newError(CodeInvalidVerificationClock, "verification clock is outside the supported range")
	}
	skewMs := skew.Milliseconds()
	// Both values are in [1, MaxTimestampMs], so the subtraction below cannot
	// overflow int64.
	if timestampMs > nowMs {
		if timestampMs-nowMs > skewMs {
			return newError(CodeTimestampOutOfRange, "signed timestamp falls outside the accepted clock window")
		}
	} else if nowMs-timestampMs > skewMs {
		return newError(CodeTimestampOutOfRange, "signed timestamp falls outside the accepted clock window")
	}
	return nil
}

// Ack is the strict four-field webhook acknowledgement document.
type Ack struct {
	Schema     string `json:"schema"`
	Ack        bool   `json:"ack"`
	EventID    string `json:"event_id"`
	DeliveryID string `json:"delivery_id"`
}

// NewAck constructs a valid ACK for the given event and delivery UUIDs.
func NewAck(eventID, deliveryID string) (Ack, error) {
	eventID, err := validateUUIDv4(eventID, CodeInvalidEventID, "event ID")
	if err != nil {
		return Ack{}, err
	}
	deliveryID, err = validateUUIDv4(deliveryID, CodeInvalidDeliveryID, "delivery ID")
	if err != nil {
		return Ack{}, err
	}
	return Ack{Schema: AckSchema, Ack: true, EventID: eventID, DeliveryID: deliveryID}, nil
}

// EncodeAck renders the exact deterministic 4-field JSON document.
func EncodeAck(ack Ack) ([]byte, error) {
	if ack.Schema != AckSchema || !ack.Ack {
		return nil, newError(CodeInvalidAck, "ACK must use schema perpay:webhook-ack:v1 and ack=true")
	}
	if _, err := validateUUIDv4(ack.EventID, CodeInvalidEventID, "event ID"); err != nil {
		return nil, err
	}
	if _, err := validateUUIDv4(ack.DeliveryID, CodeInvalidDeliveryID, "delivery ID"); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(ack)
	if err != nil {
		return nil, newError(CodeInvalidAck, "ACK cannot be encoded")
	}
	return encoded, nil
}

// DecodeAck parses and strictly validates an ACK document: valid UTF-8, a
// single JSON object with exactly schema, ack, event_id and delivery_id, no
// duplicate keys, no trailing data, schema=perpay:webhook-ack:v1, ack=true,
// and UUID v4 identifiers.
func DecodeAck(body []byte) (Ack, error) {
	fields, err := decodeStrictObject(body)
	if err != nil {
		return Ack{}, err
	}
	if len(fields) != 4 {
		return Ack{}, newError(CodeInvalidAck, "ACK must contain exactly schema, ack, event_id and delivery_id")
	}
	for _, required := range []string{"schema", "ack", "event_id", "delivery_id"} {
		if _, ok := fields[required]; !ok {
			return Ack{}, newError(CodeInvalidAck, "ACK is missing a required field")
		}
	}
	var ack Ack
	if err := json.Unmarshal(fields["schema"], &ack.Schema); err != nil {
		return Ack{}, newError(CodeInvalidAck, "ACK schema must be a string")
	}
	if err := json.Unmarshal(fields["ack"], &ack.Ack); err != nil {
		return Ack{}, newError(CodeInvalidAck, "ACK ack must be a boolean")
	}
	if err := json.Unmarshal(fields["event_id"], &ack.EventID); err != nil {
		return Ack{}, newError(CodeInvalidAck, "ACK event_id must be a string")
	}
	if err := json.Unmarshal(fields["delivery_id"], &ack.DeliveryID); err != nil {
		return Ack{}, newError(CodeInvalidAck, "ACK delivery_id must be a string")
	}
	if ack.Schema != AckSchema {
		return Ack{}, newError(CodeInvalidAck, "ACK schema must be perpay:webhook-ack:v1")
	}
	if !ack.Ack {
		return Ack{}, newError(CodeInvalidAck, "ACK ack must be true")
	}
	if _, err := validateUUIDv4(ack.EventID, CodeInvalidEventID, "event ID"); err != nil {
		return Ack{}, newError(CodeInvalidAck, "ACK event_id must be a lowercase UUID v4")
	}
	if _, err := validateUUIDv4(ack.DeliveryID, CodeInvalidDeliveryID, "delivery ID"); err != nil {
		return Ack{}, newError(CodeInvalidAck, "ACK delivery_id must be a lowercase UUID v4")
	}
	return ack, nil
}

// Event is the parsed perpay:outbox-event:v2 payload. Unknown fields are
// collected in Unknown rather than rejected, so newer senders remain readable.
type Event struct {
	Schema               string                     `json:"schema"`
	EventID              string                     `json:"event_id"`
	EventType            string                     `json:"event_type"`
	FinancialOperationID string                     `json:"financial_operation_id"`
	OrderID              string                     `json:"order_id"`
	MerchantOrderNo      string                     `json:"merchant_order_no"`
	ProductName          string                     `json:"product_name"`
	Note                 *string                    `json:"note"`
	RequestedAmountCents int64                      `json:"requested_amount_cents"`
	PayableAmountCents   int64                      `json:"payable_amount_cents"`
	ReceivedAmountCents  int64                      `json:"received_amount_cents"`
	Currency             string                     `json:"currency"`
	PaymentStatus        string                     `json:"payment_status"`
	PaymentBasis         string                     `json:"payment_basis"`
	RefundStatus         string                     `json:"refund_status"`
	EventDetails         map[string]json.RawMessage `json:"event_details"`
	OrderVersion         int64                      `json:"order_version"`
	OccurredAt           int64                      `json:"occurred_at"`
	Unknown              map[string]json.RawMessage `json:"-"`
}

var knownEventFields = map[string]struct{}{
	"schema": {}, "event_id": {}, "event_type": {}, "financial_operation_id": {},
	"order_id": {}, "merchant_order_no": {}, "product_name": {}, "note": {},
	"requested_amount_cents": {}, "payable_amount_cents": {}, "received_amount_cents": {},
	"currency": {}, "payment_status": {}, "payment_basis": {}, "refund_status": {},
	"event_details": {}, "order_version": {}, "occurred_at": {},
}

// ParseEvent decodes a perpay:outbox-event:v2 body. Unknown extension fields
// are ignored into Event.Unknown. Unknown event types are accepted and can be
// detected with IsKnownEventType for forward compatibility.
func ParseEvent(body []byte) (Event, error) {
	fields, err := decodeStrictObject(body)
	if err != nil {
		return Event{}, err
	}
	known := make(map[string]json.RawMessage, len(fields))
	unknown := make(map[string]json.RawMessage)
	for key, raw := range fields {
		if _, ok := knownEventFields[key]; ok {
			known[key] = raw
		} else {
			unknown[key] = raw
		}
	}
	for key, raw := range known {
		if key == "note" {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return Event{}, newError(CodeInvalidEvent, "event fields other than note must not be null")
		}
	}
	for _, required := range []string{
		"requested_amount_cents", "payable_amount_cents", "received_amount_cents",
		"order_version", "occurred_at",
	} {
		if _, ok := known[required]; !ok {
			return Event{}, newError(CodeInvalidEvent, "event payload is missing a required numeric field")
		}
	}
	normalized, err := json.Marshal(known)
	if err != nil {
		return Event{}, newError(CodeInvalidEvent, "event payload cannot be decoded")
	}
	var event Event
	if err := json.Unmarshal(normalized, &event); err != nil {
		return Event{}, newError(CodeInvalidEvent, "event payload has invalid field types")
	}
	event.Unknown = unknown
	if event.Schema != EventSchema {
		return Event{}, newError(CodeInvalidEvent, "event schema must be perpay:outbox-event:v2")
	}
	if _, err := validateUUIDv4(event.EventID, CodeInvalidEventID, "event ID"); err != nil {
		return Event{}, newError(CodeInvalidEvent, "event_id must be a lowercase UUID v4")
	}
	if event.EventType == "" {
		return Event{}, newError(CodeInvalidEvent, "event_type must be non-empty")
	}
	if _, err := validateUUIDv4(event.OrderID, CodeInvalidEvent, "order ID"); err != nil {
		return Event{}, newError(CodeInvalidEvent, "order_id must be a lowercase UUID v4")
	}
	if event.MerchantOrderNo == "" {
		return Event{}, newError(CodeInvalidEvent, "merchant_order_no must be non-empty")
	}
	if event.Currency != "CNY" {
		return Event{}, newError(CodeInvalidEvent, "currency must be CNY")
	}
	if event.RequestedAmountCents < 1 || event.PayableAmountCents < event.RequestedAmountCents ||
		event.ReceivedAmountCents < 0 || event.OrderVersion < 1 || event.OccurredAt < 0 {
		return Event{}, newError(CodeInvalidEvent, "event amounts or versions are out of range")
	}
	return event, nil
}

// decodeStrictObject parses a single UTF-8 JSON object into raw fields,
// rejecting invalid UTF-8, non-object data, duplicate keys, and trailing data.
func decodeStrictObject(body []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(body) {
		return nil, newError(CodeInvalidJSON, "body must be valid UTF-8 JSON")
	}
	if err := scanDuplicateKeys(json.NewDecoder(bytes.NewReader(body)), 1); err != nil {
		return nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	token, err := decoder.Token()
	if err != nil {
		return nil, newError(CodeInvalidJSON, "body must be a single JSON object")
	}
	if delim, ok := token.(json.Delim); !ok || delim != '{' {
		return nil, newError(CodeInvalidJSON, "body must be a single JSON object")
	}
	fields := make(map[string]json.RawMessage)
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, newError(CodeInvalidJSON, "body contains an invalid object key")
		}
		key, ok := keyToken.(string)
		if !ok {
			return nil, newError(CodeInvalidJSON, "body contains a non-string object key")
		}
		if _, duplicate := fields[key]; duplicate {
			return nil, newError(CodeInvalidJSON, "body contains a duplicate object key")
		}
		var raw json.RawMessage
		if err := decoder.Decode(&raw); err != nil {
			return nil, newError(CodeInvalidJSON, "body contains an invalid value")
		}
		fields[key] = raw
	}
	if _, err := decoder.Token(); err != nil {
		return nil, newError(CodeInvalidJSON, "body object is not terminated")
	}
	var trailing any
	if err := decoder.Decode(&trailing); err == nil {
		return nil, newError(CodeInvalidJSON, "body contains trailing data")
	} else if !errors.Is(err, io.EOF) {
		return nil, newError(CodeInvalidJSON, "body contains trailing data")
	}
	return fields, nil
}

// maxJSONDepth bounds recursive JSON scanning.
const maxJSONDepth = 64

// scanDuplicateKeys walks one JSON value recursively and rejects duplicate
// object keys at every nesting depth (including event_details). Type and shape
// checks are performed by decodeStrictObject afterwards.
func scanDuplicateKeys(decoder *json.Decoder, depth int) error {
	if depth > maxJSONDepth {
		return newError(CodeInvalidJSON, "body exceeds the maximum nesting depth")
	}
	token, err := decoder.Token()
	if err != nil {
		return newError(CodeInvalidJSON, "body contains an invalid value")
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return newError(CodeInvalidJSON, "body contains an invalid object key")
			}
			key, ok := keyToken.(string)
			if !ok {
				return newError(CodeInvalidJSON, "body contains a non-string object key")
			}
			if _, duplicate := seen[key]; duplicate {
				return newError(CodeInvalidJSON, "body contains a duplicate object key")
			}
			seen[key] = struct{}{}
			if err := scanDuplicateKeys(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil {
			return newError(CodeInvalidJSON, "body object is not terminated")
		}
		if closingDelim, ok := closing.(json.Delim); !ok || closingDelim != '}' {
			return newError(CodeInvalidJSON, "body object is not terminated")
		}
	case '[':
		for decoder.More() {
			if err := scanDuplicateKeys(decoder, depth+1); err != nil {
				return err
			}
		}
		closing, err := decoder.Token()
		if err != nil {
			return newError(CodeInvalidJSON, "body array is not terminated")
		}
		if closingDelim, ok := closing.(json.Delim); !ok || closingDelim != ']' {
			return newError(CodeInvalidJSON, "body array is not terminated")
		}
	default:
		return newError(CodeInvalidJSON, "body contains an invalid value")
	}
	return nil
}
