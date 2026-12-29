package epay

import (
	"crypto"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"strings"
	"time"
	"unicode/utf8"
)

// SignV1 computes the V1 MD5 signature: MD5(signingContent + key) as 32
// lowercase hex characters. key must be non-empty.
func SignV1(params Params, key string) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	content, err := signingContentV1(params)
	if err != nil {
		return "", err
	}
	return PrependKeyMD5(content, key)
}

// PrependKeyMD5 computes MD5(content + key) as lowercase hex. It is exported
// for callers that need to sign precomputed content.
func PrependKeyMD5(content, key string) (string, error) {
	if err := validateKey(key); err != nil {
		return "", err
	}
	sum := md5.Sum([]byte(content + key))
	return hex.EncodeToString(sum[:]), nil
}

// validateKey requires a non-empty, valid UTF-8 merchant key.
func validateKey(key string) error {
	if key == "" {
		return newError(CodeInvalidKey, "merchant key is not configured")
	}
	if !utf8.ValidString(key) {
		return newError(CodeInvalidKey, "merchant key must be valid UTF-8")
	}
	return nil
}

// VerifyV1 checks a V1 signature. The supplied sign must be exactly 32
// lowercase hex characters; if sign_type is present it must be "MD5". The
// comparison is constant time.
func VerifyV1(params Params, key string) bool {
	sign, ok := params["sign"]
	if !ok || len(sign) != 32 || !isLowerHex(sign) {
		return false
	}
	if signType, present := params["sign_type"]; present && signType != "MD5" {
		return false
	}
	expected, err := SignV1(params, key)
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(sign), []byte(expected)) == 1
}

// AssertTimestamp checks the 10-digit Unix-second timestamp in params
// against now within ±300 seconds (inclusive).
func AssertTimestamp(params Params, now time.Time) error {
	timestamp, ok := params["timestamp"]
	if !ok || len(timestamp) != 10 {
		return newError(CodeInvalidTimestamp, "timestamp must be a 10-digit Unix second value")
	}
	for i := 0; i < len(timestamp); i++ {
		if timestamp[i] < '0' || timestamp[i] > '9' {
			return newError(CodeInvalidTimestamp, "timestamp must be a 10-digit Unix second value")
		}
	}
	seconds := int64(0)
	for i := 0; i < len(timestamp); i++ {
		seconds = seconds*10 + int64(timestamp[i]-'0')
	}
	// Compare as a closed interval to avoid signed overflow on extreme clocks
	// (e.g. time.Unix(math.MinInt64, 0)): reject out-of-range clocks and
	// compute bounds with clamping so the +/-300 second window always holds.
	nowUnix := now.Unix()
	const maxClock = int64(253402300799) // 9999-12-31T23:59:59Z; well above any 10-digit timestamp
	if nowUnix < -maxClock || nowUnix > maxClock {
		return newError(CodeInvalidTimestamp, "server clock is outside the supported range")
	}
	earliest := nowUnix - 300
	latest := nowUnix + 300
	if seconds < earliest || seconds > latest {
		return newError(CodeInvalidTimestamp, "timestamp differs from the server clock by more than 300 seconds")
	}
	return nil
}

// ParseRSAPrivateKey parses a PEM or single-line base64 PKCS#1 or PKCS#8
// RSA private key and requires at least 2048 bits.
func ParseRSAPrivateKey(value string) (*rsa.PrivateKey, error) {
	block, err := parseKeyMaterial(value, "PRIVATE KEY")
	if err != nil {
		return nil, err
	}
	der := block.Bytes
	if key, err := x509.ParsePKCS1PrivateKey(der); err == nil {
		if key.N.BitLen() < 2048 {
			return nil, newError(CodeInvalidKey, "RSA key must be at least 2048 bits")
		}
		return key, nil
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, newError(CodeInvalidKey, "RSA private key is invalid")
	}
	key, ok := parsed.(*rsa.PrivateKey)
	if !ok || key.N.BitLen() < 2048 {
		return nil, newError(CodeInvalidKey, "RSA private key must be RSA with at least 2048 bits")
	}
	return key, nil
}

// ParseRSAPublicKey parses a PEM or single-line base64 PKIX or PKCS#1 RSA
// public key and requires at least 2048 bits.
func ParseRSAPublicKey(value string) (*rsa.PublicKey, error) {
	block, err := parseKeyMaterial(value, "PUBLIC KEY")
	if err != nil {
		return nil, err
	}
	der := block.Bytes
	if parsed, err := x509.ParsePKIXPublicKey(der); err == nil {
		key, ok := parsed.(*rsa.PublicKey)
		if !ok || key.N.BitLen() < 2048 {
			return nil, newError(CodeInvalidKey, "RSA public key must be RSA with at least 2048 bits")
		}
		return key, nil
	}
	if key, err := x509.ParsePKCS1PublicKey(der); err == nil {
		if key.N.BitLen() < 2048 {
			return nil, newError(CodeInvalidKey, "RSA key must be at least 2048 bits")
		}
		return key, nil
	}
	return nil, newError(CodeInvalidKey, "RSA public key is invalid")
}

func parseKeyMaterial(value, defaultLabel string) (*pem.Block, error) {
	trimmed := strings.TrimSpace(value)
	if trimmed == "" {
		return nil, newError(CodeInvalidKey, "RSA key is empty")
	}
	if !strings.Contains(trimmed, "-----BEGIN") {
		if !validBase64(trimmed) {
			return nil, newError(CodeInvalidKey, "RSA key must be PEM or single-line base64")
		}
		wrapped := "-----BEGIN " + defaultLabel + "-----\n" + wrapBase64(trimmed) + "\n-----END " + defaultLabel + "-----"
		trimmed = wrapped
	}
	block, _ := pem.Decode([]byte(trimmed))
	if block == nil {
		return nil, newError(CodeInvalidKey, "RSA key is not valid PEM")
	}
	return block, nil
}

func wrapBase64(value string) string {
	var builder strings.Builder
	for i := 0; i < len(value); i += 64 {
		if i > 0 {
			builder.WriteByte('\n')
		}
		end := i + 64
		if end > len(value) {
			end = len(value)
		}
		builder.WriteString(value[i:end])
	}
	return builder.String()
}

func validBase64(value string) bool {
	if value == "" {
		return false
	}
	for i := 0; i < len(value); i++ {
		b := value[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '+' || b == '/' || b == '=' {
			continue
		}
		return false
	}
	return true
}

// SignV2 computes the V2 RSA-SHA256 signature (PKCS#1 v1.5) over the V2
// signing content and returns standard base64.
func SignV2(params Params, key *rsa.PrivateKey) (string, error) {
	if key == nil || key.N == nil || key.N.BitLen() < 2048 {
		return "", newError(CodeInvalidKey, "RSA private key must be at least 2048 bits")
	}
	content, err := signingContentV2(params)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(content))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", newError(CodeInvalidKey, "RSA signing failed")
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

// SignV2Values signs a mixed scalar response map (skipping objects/arrays).
func SignV2Values(values Signable, key *rsa.PrivateKey) (string, error) {
	if key == nil || key.N == nil || key.N.BitLen() < 2048 {
		return "", newError(CodeInvalidKey, "RSA private key must be at least 2048 bits")
	}
	content, err := SigningContentValues(values, ProtocolV2)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256([]byte(content))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		return "", newError(CodeInvalidKey, "RSA signing failed")
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

// VerifyV2 verifies a V2 RSA-SHA256 signature. If sign_type is present it
// must be "RSA". The base64 must be canonical standard encoding (no raw
// URL alphabet, no whitespace).
func VerifyV2(params Params, key *rsa.PublicKey) bool {
	sign, ok := params["sign"]
	if !ok {
		return false
	}
	if signType, present := params["sign_type"]; present && signType != "RSA" {
		return false
	}
	if !validBase64(sign) {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(sign)
	if err != nil || base64.StdEncoding.EncodeToString(signature) != sign {
		return false
	}
	if key == nil || key.N == nil || key.N.BitLen() < 2048 {
		return false
	}
	content, err := signingContentV2(params)
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(content))
	return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) == nil
}

// VerifyV2Values verifies a V2 signature over a mixed scalar response map.
func VerifyV2Values(values Signable, key *rsa.PublicKey) bool {
	signValue, ok := values["sign"].(string)
	if !ok {
		return false
	}
	if signType, present := values["sign_type"]; present && signType != "RSA" {
		return false
	}
	if !validBase64(signValue) {
		return false
	}
	signature, err := base64.StdEncoding.DecodeString(signValue)
	if err != nil || base64.StdEncoding.EncodeToString(signature) != signValue {
		return false
	}
	if key == nil || key.N == nil || key.N.BitLen() < 2048 {
		return false
	}
	content, err := SigningContentValues(values, ProtocolV2)
	if err != nil {
		return false
	}
	digest := sha256.Sum256([]byte(content))
	return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) == nil
}

func isLowerHex(value string) bool {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f')) {
			return false
		}
	}
	return true
}

// MoneyToCents parses an EasyPay yuan string to integer cents. Accepted form:
// "0|[1-9][0-9]*" with an optional "." and 1-2 digits; the value must be at
// least 0.01 yuan (1 cent) and at most 9,999,999,998 cents. Leading zeros,
// signs, whitespace, exponents, and more than two decimal places are rejected.
func MoneyToCents(value string) (int64, error) {
	if len(value) == 0 || len(value) > 32 {
		return 0, newError(CodeInvalidMoney, "money must be a non-negative yuan string with at most two decimals")
	}
	wholeEnd := len(value)
	if dot := strings.IndexByte(value, '.'); dot >= 0 {
		wholeEnd = dot
		fraction := value[dot+1:]
		if len(fraction) < 1 || len(fraction) > 2 {
			return 0, newError(CodeInvalidMoney, "money must have one or two decimal places")
		}
		for i := 0; i < len(fraction); i++ {
			if fraction[i] < '0' || fraction[i] > '9' {
				return 0, newError(CodeInvalidMoney, "money must be a non-negative yuan string with at most two decimals")
			}
		}
	}
	whole := value[:wholeEnd]
	if len(whole) == 0 || (len(whole) > 1 && whole[0] == '0') || whole[0] < '0' || whole[0] > '9' {
		return 0, newError(CodeInvalidMoney, "money must be a non-negative yuan string with at most two decimals")
	}
	for i := 0; i < len(whole); i++ {
		if whole[i] < '0' || whole[i] > '9' {
			return 0, newError(CodeInvalidMoney, "money must be a non-negative yuan string with at most two decimals")
		}
	}
	wholeValue, ok := parseNonNegativeDigits(whole)
	if !ok {
		return 0, newError(CodeInvalidMoney, "money is outside the supported range")
	}
	var cents int64
	if dot := strings.IndexByte(value, '.'); dot >= 0 {
		fraction := value[dot+1:]
		if len(fraction) == 1 {
			fraction += "0"
		}
		fractionValue, ok := parseNonNegativeDigits(fraction)
		if !ok {
			return 0, newError(CodeInvalidMoney, "money is outside the supported range")
		}
		cents = fractionValue
	}
	if wholeValue > (maxInt64-cents)/100 {
		return 0, newError(CodeInvalidMoney, "money is outside the supported range")
	}
	cents += wholeValue * 100
	if cents < 1 || cents > MaxMoneyCents {
		return 0, newError(CodeInvalidMoney, "money is outside the supported range")
	}
	return cents, nil
}

const (
	// MaxMoneyCents is the largest supported amount in cents.
	MaxMoneyCents int64 = 9_999_999_998
	maxInt64      int64 = 1<<63 - 1
)

func parseNonNegativeDigits(digits string) (int64, bool) {
	var value int64
	for i := 0; i < len(digits); i++ {
		d := int64(digits[i] - '0')
		if value > (maxInt64-d)/10 {
			return 0, false
		}
		value = value*10 + d
	}
	return value, true
}

// MoneyFromCents formats non-negative integer cents as a two-decimal yuan
// string (for example 1003 -> "10.03").
func MoneyFromCents(cents int64) (string, error) {
	if cents < 0 {
		return "", newError(CodeInvalidMoney, "money must be non-negative integer cents")
	}
	whole := cents / 100
	fraction := cents % 100
	var buf [24]byte
	i := len(buf)
	buf[i-1] = byte('0' + fraction%10)
	buf[i-2] = byte('0' + fraction/10)
	buf[i-3] = '.'
	i -= 3
	if whole == 0 {
		i--
		buf[i] = '0'
	} else {
		for whole > 0 {
			i--
			buf[i] = byte('0' + whole%10)
			whole /= 10
		}
	}
	return string(buf[i:]), nil
}

// TruncateName truncates a product name to at most 127 UTF-8 bytes without
// splitting a UTF-8 code point. Invalid UTF-8 bytes are replaced with U+FFFD
// (matching JavaScript's string iteration of ill-formed data), so the result
// is always valid UTF-8. The result is empty only if the input is empty.
func TruncateName(value string) string {
	var b strings.Builder
	for i := 0; i < len(value); {
		r, size := utf8.DecodeRuneInString(value[i:])
		consumed := size
		if r == utf8.RuneError && size == 1 {
			r = utf8.RuneError
		}
		var buf [utf8.UTFMax]byte
		n := utf8.EncodeRune(buf[:], r)
		if b.Len()+n > MaxNameBytes {
			break
		}
		b.Write(buf[:n])
		i += consumed
	}
	return b.String()
}

// ValidateOutTradeNo checks the merchant order number: 1-64 ASCII bytes,
// starts with an ASCII letter or digit, and continues with letters, digits,
// '.', '_' or '-'.
func ValidateOutTradeNo(value string) error {
	if len(value) < 1 || len(value) > MaxOutTradeNoBytes {
		return newError(CodeInvalidOrderNo, "out_trade_no must be 1 to 64 ASCII characters")
	}
	first := value[0]
	if !isASCIIAlnum(first) {
		return newError(CodeInvalidOrderNo, "out_trade_no must start with an ASCII letter or digit")
	}
	for i := 1; i < len(value); i++ {
		b := value[i]
		if isASCIIAlnum(b) || b == '.' || b == '_' || b == '-' {
			continue
		}
		return newError(CodeInvalidOrderNo, "out_trade_no contains an unsupported character")
	}
	return nil
}

func isASCIIAlnum(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9')
}

// ValidateMoneyField checks the "money" parameter and returns its cents.
func ValidateMoneyField(params Params) (int64, error) {
	money, ok := params["money"]
	if !ok {
		return 0, newError(CodeMissingParameter, "money parameter is missing")
	}
	return MoneyToCents(money)
}

// ValidateParam checks the optional "param" field: valid UTF-8, at most 4096
// UTF-8 bytes, and no control characters (C0, DEL, or C1 U+0080-U+009F).
func ValidateParam(value string) error {
	if !utf8.ValidString(value) {
		return newError(CodeInvalidParameter, "param must be valid UTF-8")
	}
	if len(value) > MaxParamBytes {
		return newError(CodeInvalidParameter, "param must be at most 4096 UTF-8 bytes")
	}
	if hasControlRune(value) {
		return newError(CodeInvalidParameter, "param must not contain control characters")
	}
	return nil
}

// ValidateCreate checks the common create-order field constraints present in
// params: out_trade_no, money, name (non-empty, valid UTF-8, no control
// characters, at most MaxFormBytes before truncation), and optional param. It
// does not impose a whitelist; compose with ValidateCreateFields.
func ValidateCreate(params Params) error {
	if err := ValidateOutTradeNo(params["out_trade_no"]); err != nil {
		return err
	}
	if _, err := ValidateMoneyField(params); err != nil {
		return err
	}
	name := params["name"]
	if name == "" || strings.TrimSpace(name) == "" {
		return newError(CodeMissingParameter, "name parameter is missing")
	}
	if len(name) > MaxFormBytes {
		return newError(CodeInvalidParameter, "name is too long")
	}
	if !utf8.ValidString(name) {
		return newError(CodeInvalidParameter, "name must be valid UTF-8")
	}
	if hasControlRune(name) {
		return newError(CodeInvalidParameter, "name must not contain control characters")
	}
	if value, ok := params["param"]; ok {
		if err := ValidateParam(value); err != nil {
			return err
		}
	}
	return nil
}
