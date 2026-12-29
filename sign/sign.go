// Package sign implements the native API request signature protocol
// (PERPAY-HMAC-SHA256 v1).
//
// The protocol signs a canonical, ASCII-only origin-form request target, the
// uppercase HTTP method, a canonical Unix-second timestamp, a 32-byte base64url
// nonce, the client ID, and the SHA-256 of the exact body bytes. The signing
// text is eight lines joined by LF with no trailing newline:
//
//	PERPAY-HMAC-SHA256
//	v1
//	<UPPERCASE METHOD>
//	<canonical target>
//	<Unix seconds>
//	<base64url nonce>
//	<client ID>
//	<lowercase hex SHA-256 of body>
//
// This package is pure and stateless. It performs no I/O and holds no replay
// cache; callers that need replay protection must store nonces after a
// successful verification and may return ErrNonceReplayed.
package sign

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Protocol constants.
const (
	// SignatureVersion is the only supported signature version.
	SignatureVersion = "v1"
	// SignatureDomain is the first line of the signing text.
	SignatureDomain = "PERPAY-HMAC-SHA256"

	// HeaderClientID carries the client ID.
	HeaderClientID = "X-PerPay-Client-Id"
	// HeaderTimestamp carries canonical Unix seconds.
	HeaderTimestamp = "X-PerPay-Timestamp"
	// HeaderNonce carries the 32-byte unpadded base64url nonce.
	HeaderNonce = "X-PerPay-Nonce"
	// HeaderSignatureVersion carries the signature version ("v1").
	HeaderSignatureVersion = "X-PerPay-Signature-Version"
	// HeaderSignature carries the 64-character lowercase hex HMAC.
	HeaderSignature = "X-PerPay-Signature"

	// DefaultMaxClockSkew is the default accepted time difference.
	DefaultMaxClockSkew = 5 * time.Minute
	// MaxClockSkew is the largest clock skew a verifier may accept.
	MaxClockSkew = 5 * time.Minute

	// MinSecretBytes is the minimum HMAC secret length.
	MinSecretBytes = 32
	// NonceBytes is the raw nonce length.
	NonceBytes = 32
	// NonceLength is the canonical base64url nonce length.
	NonceLength = 43
	// SignatureLength is the lowercase hex HMAC length.
	SignatureLength = 64

	// MaxTargetBytes bounds the raw target.
	MaxTargetBytes = 8 * 1024
	// MaxQueryParameters bounds the query parameter count.
	MaxQueryParameters = 128
)

// ErrorCode identifies a protocol failure without carrying request values.
type ErrorCode string

// Error codes. Format errors can be returned before any cryptographic work;
// signature errors cover mismatches; time errors cover clock windows.
const (
	CodeUnsupportedVersion       ErrorCode = "UNSUPPORTED_VERSION"
	CodeInvalidMethod            ErrorCode = "INVALID_METHOD"
	CodeInvalidTarget            ErrorCode = "INVALID_TARGET"
	CodeInvalidClientID          ErrorCode = "INVALID_CLIENT_ID"
	CodeInvalidTimestamp         ErrorCode = "INVALID_TIMESTAMP"
	CodeTimestampOutOfRange      ErrorCode = "TIMESTAMP_OUT_OF_RANGE"
	CodeInvalidNonce             ErrorCode = "INVALID_NONCE"
	CodeInvalidSignature         ErrorCode = "INVALID_SIGNATURE"
	CodeInvalidSecret            ErrorCode = "INVALID_SECRET"
	CodeInvalidBody              ErrorCode = "INVALID_BODY"
	CodeInvalidVerificationClock ErrorCode = "INVALID_VERIFICATION_CLOCK"
	CodeNonceReplayed            ErrorCode = "NONCE_REPLAYED"
)

// ErrorCategory groups failures for upper layers.
type ErrorCategory string

// Error categories distinguish format, time, signature, and replay semantics.
const (
	CategoryFormat    ErrorCategory = "format"
	CategoryTime      ErrorCategory = "time"
	CategorySignature ErrorCategory = "signature"
	CategoryReplay    ErrorCategory = "replay"
)

// Error is the typed error returned by this package. Messages never include
// the secret, signature, or other caller-supplied values.
type Error struct {
	Code    ErrorCode
	Message string
}

// Error implements error.
func (e *Error) Error() string {
	return fmt.Sprintf("sign:%s: %s", e.Code, e.Message)
}

// Category returns the semantic category of the error.
func (e *Error) Category() ErrorCategory {
	switch e.Code {
	case CodeTimestampOutOfRange, CodeInvalidVerificationClock:
		return CategoryTime
	case CodeInvalidSignature:
		return CategorySignature
	case CodeNonceReplayed:
		return CategoryReplay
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

// ErrNonceReplayed is returned by callers that detect a reused nonce. The
// stateless verifier never returns it itself.
var ErrNonceReplayed = &Error{Code: CodeNonceReplayed, Message: "request nonce was already used"}

func newError(code ErrorCode, message string) *Error {
	return &Error{Code: code, Message: message}
}

// Authentication is the set of five API authentication values.
type Authentication struct {
	Version   string
	ClientID  string
	Timestamp string
	Nonce     string
	Signature string
}

// SignInput contains the exact request material to sign.
type SignInput struct {
	Secret    []byte
	Method    string
	Target    string
	Body      []byte
	ClientID  string
	Timestamp string // canonical Unix seconds, e.g. "1786708800"
	Nonce     string // 32 random bytes as unpadded base64url (43 chars)
}

// Verified describes a request that passed signature and clock validation.
type Verified struct {
	Version         string
	ClientID        string
	Timestamp       int64
	Nonce           string
	Method          string
	CanonicalTarget string
	BodySHA256      string
}

// Sign returns the authentication values for the given request.
func Sign(input SignInput) (Authentication, error) {
	if err := validateSecret(input.Secret); err != nil {
		return Authentication{}, err
	}
	material, err := canonicalizeRequest(requestMaterial{
		method:    input.Method,
		target:    input.Target,
		body:      input.Body,
		clientID:  input.ClientID,
		timestamp: input.Timestamp,
		nonce:     input.Nonce,
	})
	if err != nil {
		return Authentication{}, err
	}
	mac := hmac.New(sha256.New, input.Secret)
	_, _ = mac.Write(material.payload)
	signature := hex.EncodeToString(mac.Sum(nil))
	return Authentication{
		Version:   SignatureVersion,
		ClientID:  material.clientID,
		Timestamp: material.timestampText,
		Nonce:     material.nonce,
		Signature: signature,
	}, nil
}

// VerifyInput contains the exact request material and supplied authentication.
type VerifyInput struct {
	Secret         []byte
	Method         string
	Target         string
	Body           []byte
	Authentication Authentication
}

// VerifyOption configures clock and verification-time behavior.
type VerifyOption func(*verifyOptions) error

type verifyOptions struct {
	now     time.Time
	hasNow  bool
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
		o.hasNow = true
		return nil
	}
}

// RequireClockSkew sets the accepted absolute time difference between the
// signed timestamp and the verification clock. The duration must be a whole
// number of seconds between zero and five minutes. Without it, the default is
// five minutes.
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

// Verify validates request authentication and returns the verified material.
// The HMAC comparison is constant time (hmac.Equal). The supplied signature
// format is validated before the MAC, and the timestamp window is checked
// after the MAC succeeds.
func Verify(input VerifyInput, opts ...VerifyOption) (Verified, error) {
	if err := validateSecret(input.Secret); err != nil {
		return Verified{}, err
	}
	if input.Authentication.Version != SignatureVersion {
		return Verified{}, newError(CodeUnsupportedVersion, "unsupported signature version")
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

	material, err := canonicalizeRequest(requestMaterial{
		method:    input.Method,
		target:    input.Target,
		body:      input.Body,
		clientID:  input.Authentication.ClientID,
		timestamp: input.Authentication.Timestamp,
		nonce:     input.Authentication.Nonce,
	})
	if err != nil {
		return Verified{}, err
	}
	supplied, err := decodeSignature(input.Authentication.Signature)
	if err != nil {
		return Verified{}, err
	}
	mac := hmac.New(sha256.New, input.Secret)
	_, _ = mac.Write(material.payload)
	expected := mac.Sum(nil)
	if !hmac.Equal(expected, supplied) {
		return Verified{}, newError(CodeInvalidSignature, "request signature is invalid")
	}

	if err := validateTimestampWindow(material.timestamp, options.now, options.skew); err != nil {
		return Verified{}, err
	}
	return Verified{
		Version:         SignatureVersion,
		ClientID:        material.clientID,
		Timestamp:       material.timestamp,
		Nonce:           material.nonce,
		Method:          material.method,
		CanonicalTarget: material.canonicalTarget,
		BodySHA256:      material.bodySHA256,
	}, nil
}

// CanonicalizeTarget validates and canonicalizes an origin-form request target.
func CanonicalizeTarget(target string) (string, error) {
	if len(target) == 0 {
		return "", newError(CodeInvalidTarget, "request target must be non-empty")
	}
	if len(target) > MaxTargetBytes {
		return "", newError(CodeInvalidTarget, "request target is too long")
	}
	if !isASCII(target) {
		return "", newError(CodeInvalidTarget, "request target must be ASCII without a fragment")
	}
	if target[0] != '/' || strings.HasPrefix(target, "//") || strings.ContainsRune(target, '#') {
		return "", newError(CodeInvalidTarget, "request target must use origin-form with a single leading slash")
	}

	rawPath := target
	var rawQuery string
	hasQuery := false
	if marker := strings.IndexByte(target, '?'); marker >= 0 {
		rawPath = target[:marker]
		rawQuery = target[marker+1:]
		hasQuery = true
	}
	canonicalPath, err := canonicalizePath(rawPath)
	if err != nil {
		return "", err
	}
	if !hasQuery {
		return canonicalPath, nil
	}
	if len(rawQuery) == 0 {
		return "", newError(CodeInvalidTarget, "an empty query marker is not canonical")
	}
	canonicalQuery, err := canonicalizeQuery(rawQuery)
	if err != nil {
		return "", err
	}
	return canonicalPath + "?" + canonicalQuery, nil
}

// NewNonce returns a fresh 32-byte random nonce encoded as unpadded base64url.
func NewNonce() (string, error) {
	var raw [NonceBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("sign: generate nonce: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

type requestMaterial struct {
	method    string
	target    string
	body      []byte
	clientID  string
	timestamp string
	nonce     string
}

type canonicalRequest struct {
	method          string
	canonicalTarget string
	clientID        string
	timestampText   string
	timestamp       int64
	nonce           string
	bodySHA256      string
	payload         []byte
}

func canonicalizeRequest(input requestMaterial) (canonicalRequest, error) {
	method, err := canonicalizeMethod(input.method)
	if err != nil {
		return canonicalRequest{}, err
	}
	canonicalTarget, err := CanonicalizeTarget(input.target)
	if err != nil {
		return canonicalRequest{}, err
	}
	clientID, err := validateClientID(input.clientID)
	if err != nil {
		return canonicalRequest{}, err
	}
	timestampText, timestamp, err := parseTimestamp(input.timestamp)
	if err != nil {
		return canonicalRequest{}, err
	}
	nonce, err := validateNonce(input.nonce)
	if err != nil {
		return canonicalRequest{}, err
	}
	bodySHA256 := hashBody(input.body)
	payload := strings.Join([]string{
		SignatureDomain,
		SignatureVersion,
		method,
		canonicalTarget,
		timestampText,
		nonce,
		clientID,
		bodySHA256,
	}, "\n")
	return canonicalRequest{
		method:          method,
		canonicalTarget: canonicalTarget,
		clientID:        clientID,
		timestampText:   timestampText,
		timestamp:       timestamp,
		nonce:           nonce,
		bodySHA256:      bodySHA256,
		payload:         []byte(payload),
	}, nil
}

func canonicalizeMethod(method string) (string, error) {
	if len(method) == 0 || len(method) > 32 {
		return "", newError(CodeInvalidMethod, "HTTP method must be a valid ASCII token")
	}
	for i := 0; i < len(method); i++ {
		if !isTokenByte(method[i]) {
			return "", newError(CodeInvalidMethod, "HTTP method must be a valid ASCII token")
		}
	}
	return strings.ToUpper(method), nil
}

func canonicalizePath(rawPath string) (string, error) {
	if rawPath == "/" {
		return rawPath, nil
	}
	if len(rawPath) == 0 || strings.HasSuffix(rawPath, "/") {
		return "", newError(CodeInvalidTarget, "non-root paths must not end with a slash")
	}
	rawSegments := strings.Split(rawPath[1:], "/")
	for _, segment := range rawSegments {
		if len(segment) == 0 {
			return "", newError(CodeInvalidTarget, "path must not contain empty segments")
		}
	}
	canonicalSegments := make([]string, len(rawSegments))
	for i, rawSegment := range rawSegments {
		if !isPathSegment(rawSegment) {
			return "", newError(CodeInvalidTarget, "path contains a character outside the RFC 3986 path segment set")
		}
		if err := rejectPercentEncodedPathReservedCharacters(rawSegment); err != nil {
			return "", err
		}
		decoded, err := decodePercentEncoded(rawSegment, "path segment")
		if err != nil {
			return "", err
		}
		if decoded == "." || decoded == ".." {
			return "", newError(CodeInvalidTarget, "path dot segments are not accepted")
		}
		if strings.Contains(decoded, "/") || strings.Contains(decoded, "\\") {
			return "", newError(CodeInvalidTarget, "encoded path separators are not accepted")
		}
		canonicalSegments[i] = percentEncode(decoded, pathSegmentBytes)
	}
	return "/" + strings.Join(canonicalSegments, "/"), nil
}

func rejectPercentEncodedPathReservedCharacters(rawSegment string) error {
	for index := 0; index < len(rawSegment); index++ {
		if rawSegment[index] != '%' || index+2 >= len(rawSegment) {
			continue
		}
		encodedByte, ok := parseHexPair(rawSegment[index+1], rawSegment[index+2])
		if !ok {
			return newError(CodeInvalidTarget, "path segment contains an invalid percent escape")
		}
		if encodedByte < 0x80 && !isUnreserved(encodedByte) {
			return newError(CodeInvalidTarget, "ASCII path reserved characters must not be percent-encoded")
		}
		index += 2
	}
	return nil
}

func canonicalizeQuery(rawQuery string) (string, error) {
	rawPairs := strings.Split(rawQuery, "&")
	if len(rawPairs) > MaxQueryParameters {
		return "", newError(CodeInvalidTarget, "query has too many parameters")
	}
	for _, pair := range rawPairs {
		if len(pair) == 0 {
			return "", newError(CodeInvalidTarget, "query must not contain empty parameters")
		}
	}
	seenNames := make(map[string]struct{}, len(rawPairs))
	pairs := make([]queryPair, 0, len(rawPairs))
	for _, rawPair := range rawPairs {
		separator := strings.IndexByte(rawPair, '=')
		if separator <= 0 || separator != strings.LastIndexByte(rawPair, '=') {
			return "", newError(CodeInvalidTarget, "each query parameter must contain exactly one equals delimiter")
		}
		rawName := rawPair[:separator]
		rawValue := rawPair[separator+1:]
		if !isQueryComponent(rawName) || !isQueryComponent(rawValue) {
			return "", newError(CodeInvalidTarget, "query names and values must use unreserved characters or percent-encoded UTF-8")
		}
		decodedName, err := decodePercentEncoded(rawName, "query name")
		if err != nil {
			return "", err
		}
		decodedValue, err := decodePercentEncoded(rawValue, "query value")
		if err != nil {
			return "", err
		}
		name := percentEncode(decodedName, unreservedBytes)
		value := percentEncode(decodedValue, unreservedBytes)
		if _, exists := seenNames[name]; exists {
			return "", newError(CodeInvalidTarget, "duplicate query parameter names are not accepted")
		}
		seenNames[name] = struct{}{}
		pairs = append(pairs, queryPair{name: name, value: value})
	}
	sortPairs(pairs)
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.name + "=" + p.value
	}
	return strings.Join(parts, "&"), nil
}

type queryPair struct {
	name  string
	value string
}

func sortPairs(pairs []queryPair) {
	// Insertion sort keeps this helper dependency-free and stable; query lists
	// are bounded to 128 entries.
	for i := 1; i < len(pairs); i++ {
		current := pairs[i]
		j := i - 1
		for j >= 0 && (pairs[j].name > current.name ||
			(pairs[j].name == current.name && pairs[j].value > current.value)) {
			pairs[j+1] = pairs[j]
			j--
		}
		pairs[j+1] = current
	}
}

func decodePercentEncoded(raw string, label string) (string, error) {
	for index := 0; index < len(raw); index++ {
		if raw[index] != '%' {
			continue
		}
		if index+2 >= len(raw) {
			return "", newError(CodeInvalidTarget, label+" contains an invalid percent escape")
		}
		if _, ok := parseHexPair(raw[index+1], raw[index+2]); !ok {
			return "", newError(CodeInvalidTarget, label+" contains an invalid percent escape")
		}
		index += 2
	}
	decodedBytes := make([]byte, 0, len(raw))
	for index := 0; index < len(raw); index++ {
		if raw[index] == '%' {
			b, _ := parseHexPair(raw[index+1], raw[index+2])
			decodedBytes = append(decodedBytes, b)
			index += 2
			continue
		}
		decodedBytes = append(decodedBytes, raw[index])
	}
	if !utf8.Valid(decodedBytes) {
		return "", newError(CodeInvalidTarget, label+" is not valid percent-encoded UTF-8")
	}
	decoded := string(decodedBytes)
	for _, r := range decoded {
		if r <= 0x1f || r == 0x7f {
			return "", newError(CodeInvalidTarget, label+" must not contain control characters")
		}
	}
	if !norm.NFC.IsNormalString(decoded) {
		return "", newError(CodeInvalidTarget, label+" must use NFC-normalized Unicode")
	}
	return decoded, nil
}

func percentEncode(value string, allowed [128]bool) string {
	var builder strings.Builder
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b < 0x80 && allowed[b] {
			builder.WriteByte(b)
			continue
		}
		const hexDigits = "0123456789ABCDEF"
		builder.WriteByte('%')
		builder.WriteByte(hexDigits[b>>4])
		builder.WriteByte(hexDigits[b&0x0f])
	}
	return builder.String()
}

func validateClientID(clientID string) (string, error) {
	if len(clientID) < 3 || len(clientID) > 64 {
		return "", newError(CodeInvalidClientID, "client ID must be 3 to 64 URL-safe ASCII characters")
	}
	first := clientID[0]
	if !(first >= 'A' && first <= 'Z') && !(first >= 'a' && first <= 'z') && !(first >= '0' && first <= '9') {
		return "", newError(CodeInvalidClientID, "client ID must be 3 to 64 URL-safe ASCII characters")
	}
	for i := 1; i < len(clientID); i++ {
		b := clientID[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
			b == '.' || b == '_' || b == '-' {
			continue
		}
		return "", newError(CodeInvalidClientID, "client ID must be 3 to 64 URL-safe ASCII characters")
	}
	return clientID, nil
}

func parseTimestamp(timestamp string) (string, int64, error) {
	if len(timestamp) < 10 || len(timestamp) > 12 || timestamp[0] < '1' || timestamp[0] > '9' {
		return "", 0, newError(CodeInvalidTimestamp, "timestamp must be canonical Unix time in whole seconds")
	}
	var seconds int64
	for i := 0; i < len(timestamp); i++ {
		b := timestamp[i]
		if b < '0' || b > '9' {
			return "", 0, newError(CodeInvalidTimestamp, "timestamp must be canonical Unix time in whole seconds")
		}
		seconds = seconds*10 + int64(b-'0')
	}
	return timestamp, seconds, nil
}

func validateNonce(nonce string) (string, error) {
	if len(nonce) != NonceLength {
		return "", newError(CodeInvalidNonce, "nonce must be an unpadded base64url encoding of exactly 32 bytes")
	}
	for i := 0; i < len(nonce); i++ {
		b := nonce[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-' {
			continue
		}
		return "", newError(CodeInvalidNonce, "nonce must be an unpadded base64url encoding of exactly 32 bytes")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(nonce)
	if err != nil || len(decoded) != NonceBytes || base64.RawURLEncoding.EncodeToString(decoded) != nonce {
		return "", newError(CodeInvalidNonce, "nonce is not canonical base64url")
	}
	return nonce, nil
}

func hashBody(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func validateSecret(secret []byte) error {
	if len(secret) < MinSecretBytes {
		return newError(CodeInvalidSecret, "HMAC secret must contain at least 32 bytes")
	}
	return nil
}

func decodeSignature(signature string) ([]byte, error) {
	if len(signature) != SignatureLength {
		return nil, newError(CodeInvalidSignature, "signature must contain exactly 64 lowercase hexadecimal characters")
	}
	for i := 0; i < len(signature); i++ {
		b := signature[i]
		if (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') {
			continue
		}
		return nil, newError(CodeInvalidSignature, "signature must contain exactly 64 lowercase hexadecimal characters")
	}
	decoded, err := hex.DecodeString(signature)
	if err != nil {
		return nil, newError(CodeInvalidSignature, "signature must contain exactly 64 lowercase hexadecimal characters")
	}
	return decoded, nil
}

func validateTimestampWindow(timestamp int64, now time.Time, skew time.Duration) error {
	nowSeconds := now.Unix()
	if nowSeconds < 0 {
		return newError(CodeInvalidVerificationClock, "verification clock is outside the supported range")
	}
	diff := nowSeconds - timestamp
	if diff < 0 {
		diff = -diff
	}
	if diff > int64(skew/time.Second) {
		return newError(CodeTimestampOutOfRange, "signed timestamp falls outside the accepted clock window")
	}
	return nil
}

func isUnreserved(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') ||
		b == '-' || b == '.' || b == '_' || b == '~'
}

func isTokenByte(b byte) bool {
	if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') {
		return true
	}
	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	default:
		return false
	}
}

func isPathSegmentChar(b byte) bool {
	if isUnreserved(b) {
		return true
	}
	switch b {
	case '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', ':', '@', '%':
		return true
	default:
		return false
	}
}

func isPathSegment(raw string) bool {
	for i := 0; i < len(raw); i++ {
		if !isPathSegmentChar(raw[i]) {
			return false
		}
	}
	return len(raw) > 0
}

func isQueryComponent(raw string) bool {
	for i := 0; i < len(raw); i++ {
		if !isUnreserved(raw[i]) && raw[i] != '%' {
			return false
		}
	}
	return true
}

func parseHexPair(hi, lo byte) (byte, bool) {
	h, ok := hexValue(hi)
	if !ok {
		return 0, false
	}
	l, ok := hexValue(lo)
	if !ok {
		return 0, false
	}
	return h<<4 | l, true
}

func hexValue(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	case b >= 'A' && b <= 'F':
		return b - 'A' + 10, true
	default:
		return 0, false
	}
}

func isASCII(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] > 0x7f {
			return false
		}
	}
	return true
}

var (
	unreservedBytes  [128]bool
	pathSegmentBytes [128]bool
)

func init() {
	for b := 0; b < 128; b++ {
		unreservedBytes[b] = isUnreserved(byte(b))
		pathSegmentBytes[b] = isPathSegmentChar(byte(b))
	}
}
