package epay

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	// MaxFormBytes bounds the combined query and body form size. PerPay reads
	// JSON bodies up to 12 KiB and EasyPay form bodies up to 16 KiB; 16 KiB is
	// the shared form cap here.
	MaxFormBytes = 16 * 1024
	// MaxURLBytes bounds the decoded byte length of notify_url and return_url
	// values (matching PerPay's MAX_NOTIFY_URL_BYTES / MAX_RETURN_URL_BYTES).
	MaxURLBytes = 4096
	// MaxParamBytes bounds the pass-through "param" field.
	MaxParamBytes = 4096
	// MaxNameBytes is the UTF-8 byte cap for the product name after truncation.
	MaxNameBytes = 127
	// MaxOutTradeNoBytes caps the merchant order number length.
	MaxOutTradeNoBytes = 64
	// maxFormPairs bounds decoded parameters per source.
	maxFormPairs = 256
	// %7E is kept literal for simplicity; PHP/RFC 3986 treat ~ as unreserved.
)

// Parse merges the query string (with or without a leading "?") and the raw
// form body after decoding each source exactly once. Decoding applies
// "+" -> space then strict percent-decoding with UTF-8 validation. A key may
// appear only once per source and only once after merging the two sources.
// Keys must be non-empty, must not contain "[]&= \x00-\x20\x7f", Unicode
// control characters (C0, DEL, or C1 U+0080-U+009F), and must be valid UTF-8.
// Values must be valid UTF-8 and must not contain a literal "&" (EasyPay
// callback URLs are the only exception; use ParseCallbackURL).
//
// AllowCallbackURLs extends the whitelist to the callback-URL query rules in
// EASYPAY: when true, a value containing "&" is accepted only for keys in
// callbackURLFields and the value must be a valid http/https URL whose query
// parameters are themselves safe scalar parameters. A return_url may carry an
// out_trade_no query parameter when its value matches the top-level
// out_trade_no parameter.
func Parse(query string, body []byte, allowCallbackURLs bool) (Params, error) {
	bodyText := ""
	if len(body) > 0 {
		if !utf8.Valid(body) {
			return nil, newError(CodeInvalidParameters, "form body must be valid UTF-8")
		}
		bodyText = string(body)
	}
	if len(query)+len(bodyText) > MaxFormBytes {
		return nil, newError(CodeInvalidParameters, "form parameters are too large")
	}
	search := strings.TrimPrefix(query, "?")
	if search == "" {
		params, err := decodeFields(bodyText, allowCallbackURLs)
		if err != nil {
			return nil, err
		}
		if allowCallbackURLs {
			if err := validateParsedReturnURL(params); err != nil {
				return nil, err
			}
		}
		return params, nil
	}
	fromQuery, err := decodeFields(search, allowCallbackURLs)
	if err != nil {
		return nil, err
	}
	if bodyText != "" {
		fromBody, err := decodeFields(bodyText, allowCallbackURLs)
		if err != nil {
			return nil, err
		}
		for key, value := range fromBody {
			if _, exists := fromQuery[key]; exists {
				return nil, newError(CodeInvalidParameters, "parameter name must not be duplicated")
			}
			fromQuery[key] = value
		}
	}
	if allowCallbackURLs {
		if err := validateParsedReturnURL(fromQuery); err != nil {
			return nil, err
		}
	}
	return fromQuery, nil
}

// ParseForm decodes one source (a query string or an already UTF-8 form body
// string) using the same strict rules as Parse.
func ParseForm(source string, allowCallbackURLs bool) (Params, error) {
	if !utf8.ValidString(source) {
		return nil, newError(CodeInvalidParameters, "form body must be valid UTF-8")
	}
	if len(source) > MaxFormBytes {
		return nil, newError(CodeInvalidParameters, "form parameters are too large")
	}
	params, err := decodeFields(strings.TrimPrefix(source, "?"), allowCallbackURLs)
	if err != nil {
		return nil, err
	}
	if allowCallbackURLs {
		if err := validateParsedReturnURL(params); err != nil {
			return nil, err
		}
	}
	return params, nil
}

// validateParsedReturnURL re-checks a return_url carrying query parameters
// against the merged top-level out_trade_no.
func validateParsedReturnURL(params Params) error {
	returnURL, ok := params["return_url"]
	if !ok {
		return nil
	}
	return validateCallbackURLTarget(returnURL, params["out_trade_no"], true, false)
}

// validateParsedCallbackURL checks a single callback URL value with no
// matching order context (used when decoding one field at a time).
func validateParsedCallbackURL(key, target string) error {
	if key == "return_url" {
		return validateCallbackURLTarget(target, "", true, true)
	}
	return validateCallbackURLTarget(target, "", false, false)
}

func decodeFields(source string, allowCallbackURLs bool) (Params, error) {
	params := make(Params)
	if source == "" {
		return params, nil
	}
	pairs := strings.Split(source, "&")
	if len(pairs) > maxFormPairs {
		return nil, newError(CodeInvalidParameters, "form contains too many parameters")
	}
	for _, pair := range pairs {
		if pair == "" {
			continue
		}
		separator := strings.IndexByte(pair, '=')
		rawKey := pair
		rawValue := ""
		if separator >= 0 {
			rawKey = pair[:separator]
			rawValue = pair[separator+1:]
		}
		key, err := decodeComponent(rawKey)
		if err != nil {
			return nil, err
		}
		value, err := decodeComponent(rawValue)
		if err != nil {
			return nil, err
		}
		if err := validateField(key, value, allowCallbackURLs); err != nil {
			return nil, err
		}
		if _, exists := params[key]; exists {
			return nil, newError(CodeInvalidParameters, "parameter name must not be duplicated")
		}
		params[key] = value
	}
	return params, nil
}

func decodeComponent(value string) (string, error) {
	// Form decoding: "+" means space, then percent-decoding happens once.
	value = strings.ReplaceAll(value, "+", " ")
	decoded, err := url.PathUnescape(value)
	if err != nil {
		return "", newError(CodeInvalidParameters, "form contains invalid URL encoding")
	}
	if !utf8.ValidString(decoded) {
		return "", newError(CodeInvalidParameters, "form contains invalid URL encoding")
	}
	// url.PathUnescape rejects malformed percent triples but accepts "%00";
	// validateField below rejects control characters in keys.
	return decoded, nil
}

var callbackURLFields = map[string]bool{"notify_url": true, "return_url": true}

func validateField(key, value string, allowCallbackURLs bool) error {
	if !validParamKey(key) || !utf8.ValidString(value) || hasC1Control(value) {
		return newError(CodeInvalidParameters, "parameter contains an array, an invalid name, or unsupported characters")
	}
	if callbackURLFields[key] && len(value) > MaxURLBytes {
		return newError(CodeInvalidReturnURL, "callback URL exceeds 4096 bytes")
	}
	if allowCallbackURLs && callbackURLFields[key] {
		return validateParsedCallbackURL(key, value)
	}
	if !strings.Contains(value, "&") {
		return nil
	}
	return newError(CodeInvalidParameters, "parameter contains an unsupported ampersand")
}

func validParamKey(key string) bool {
	if key == "" || !utf8.ValidString(key) {
		return false
	}
	for _, r := range key {
		if r <= 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || r == '[' || r == ']' || r == '&' || r == '=' {
			return false
		}
	}
	return true
}

// hasControlRune reports whether s contains any Unicode Cc control character
// (C0, DEL, or C1 U+0080-U+009F), matching JavaScript /\p{Cc}/u.
func hasControlRune(s string) bool {
	for _, r := range s {
		if r <= 0x1f || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
	}
	return false
}

// hasC1Control reports whether s contains a C1 control character.
func hasC1Control(s string) bool {
	for _, r := range s {
		if r >= 0x80 && r <= 0x9f {
			return true
		}
	}
	return false
}

func validateCallbackURLTarget(target, matchingOrderNo string, allowMatchingOutTradeNo, deferOutTradeNo bool) error {
	if len(target) > MaxURLBytes {
		return newError(CodeInvalidReturnURL, "callback URL exceeds 4096 bytes")
	}
	if strings.ContainsFunc(target, unicode.IsSpace) {
		return newError(CodeInvalidReturnURL, "callback URL contains whitespace")
	}
	if hasControlRune(target) {
		return newError(CodeInvalidReturnURL, "callback URL contains control characters")
	}
	if strings.Contains(target, "#") {
		return newError(CodeInvalidReturnURL, "callback URL must not contain a fragment")
	}
	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "https" && parsed.Scheme != "http") || parsed.Host == "" {
		return newError(CodeInvalidReturnURL, "callback URL must be an absolute http(s) URL")
	}
	if parsed.User != nil {
		return newError(CodeInvalidReturnURL, "callback URL must not contain user information")
	}
	idx := strings.IndexByte(target, '?')
	path := target
	if idx >= 0 {
		path = target[:idx]
	}
	if strings.Contains(path, "&") {
		return newError(CodeInvalidReturnURL, "callback URL path must not contain an ampersand")
	}
	if idx < 0 {
		return nil
	}
	rawQuery := target[idx+1:]
	if rawQuery == "" || strings.Contains(rawQuery, "&&") || strings.HasSuffix(rawQuery, "&") || strings.HasPrefix(rawQuery, "&") {
		return newError(CodeInvalidParameters, "callback URL query format is invalid")
	}
	existing, err := decodeFields(rawQuery, false)
	if err != nil {
		return newError(CodeInvalidReturnURL, "callback URL query contains invalid parameters")
	}
	for name, value := range existing {
		if strings.Contains(name, ".") {
			return newError(CodeInvalidReturnURL, "callback URL parameter names must not contain dots")
		}
		if inList(CallbackReservedFields, name) {
			if name == "out_trade_no" && allowMatchingOutTradeNo {
				if deferOutTradeNo {
					continue
				}
				if matchingOrderNo != "" && value == matchingOrderNo {
					continue
				}
			}
			return newError(CodeInvalidReturnURL, "callback URL already contains a reserved EasyPay parameter")
		}
	}
	return nil
}

// ValidateCallbackURL verifies a notify_url or return_url target: absolute
// http/https URL, no fragment, no whitespace or control characters, no
// ampersand in the path, and no reserved or dotted query parameter names.
// A matching out_trade_no query parameter is accepted when matchingOrderNo is
// non-empty.
func ValidateCallbackURL(target string, matchingOrderNo string) error {
	return validateCallbackURLTarget(target, matchingOrderNo, matchingOrderNo != "", false)
}

// Encode encodes parameters as an application/x-www-form-urlencoded form
// using URL query encoding (keys in ASCII order for deterministic output;
// literal "+" becomes %2B, spaces become "+" as in HTML forms). Keys and
// values must be valid UTF-8 and keys must pass ValidParamKey.
func Encode(params Params) (string, error) {
	keys := make([]string, 0, len(params))
	for key := range params {
		if !validParamKey(key) {
			return "", newError(CodeInvalidParameters, "parameter name is invalid")
		}
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var builder strings.Builder
	first := true
	for _, key := range keys {
		value := params[key]
		if !utf8.ValidString(value) {
			return "", newError(CodeInvalidParameters, "parameter value must be valid UTF-8")
		}
		if !first {
			builder.WriteByte('&')
		}
		first = false
		builder.WriteString(escapeFormComponent(key))
		builder.WriteByte('=')
		builder.WriteString(escapeFormComponent(value))
	}
	return builder.String(), nil
}

func escapeFormComponent(value string) string {
	encoded := url.QueryEscape(value)
	// url.QueryEscape emits "+" for spaces and %XX for everything else except
	// unreserved characters; that matches form encoding semantics.
	return encoded
}

// ValidParamKey reports whether key is an acceptable EasyPay parameter name.
func ValidParamKey(key string) bool { return validParamKey(key) }

// SigningContent returns the canonical "k=v&..." string excluding sign and
// sign_type according to the protocol's empty-value rule.
func SigningContent(params Params, protocol Protocol) (string, error) {
	switch protocol {
	case ProtocolV1, ProtocolV2:
	default:
		return "", newError(CodeInvalidParameters, "unknown EasyPay protocol")
	}
	if protocol == ProtocolV2 {
		return signingContentV2(params)
	}
	return signingContentV1(params)
}

// signingContentV1 sorts names by UTF-8 byte order, skips sign/sign_type and
// exact "" values, keeps " " and "0", and rejects invalid keys or literal "&"
// in non-URL values.
func signingContentV1(params Params) (string, error) {
	keys := sortedKeys(params)
	entries := make([]string, 0, len(keys))
	for _, key := range keys {
		if !validParamKey(key) {
			return "", newError(CodeInvalidParameters, "parameter name is invalid")
		}
		if key == "sign" || key == "sign_type" {
			continue
		}
		value := params[key]
		if value == "" {
			continue
		}
		if err := validateField(key, value, true); err != nil {
			return "", err
		}
		entries = append(entries, key+"="+value)
	}
	if err := validateParsedReturnURL(params); err != nil {
		return "", err
	}
	return strings.Join(entries, "&"), nil
}

// signingContentV2 mirrors PerPay's PHP_EMPTY rule: skip values made only of
// \x00 \x09 \x0a \x0b \x0d \x20; keep "0". sign and sign_type are excluded.
func signingContentV2(params Params) (string, error) {
	keys := sortedKeys(params)
	entries := make([]string, 0, len(keys))
	for _, key := range keys {
		if !validParamKey(key) {
			return "", newError(CodeInvalidParameters, "parameter name is invalid")
		}
		if key == "sign" || key == "sign_type" {
			continue
		}
		value := params[key]
		if isPHPEmpty(value) {
			continue
		}
		if err := validateField(key, value, true); err != nil {
			return "", err
		}
		entries = append(entries, key+"="+value)
	}
	if err := validateParsedReturnURL(params); err != nil {
		return "", err
	}
	return strings.Join(entries, "&"), nil
}

func sortedKeys(params Params) []string {
	keys := make([]string, 0, len(params))
	for key := range params {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}

func isPHPEmpty(value string) bool {
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case 0x00, 0x09, 0x0a, 0x0b, 0x0d, 0x20:
			continue
		default:
			return false
		}
	}
	return true
}

// Signable is a value that can appear in a signing map: string, booleans,
// all Go integer and unsigned integer kinds, float32/float64, json.Number, or
// nil (skipped). Maps, slices, and unsupported types are skipped like objects
// in PerPay's signer (used for list responses such as data: []). Booleans
// encode as "1" for true and "" for false, matching PerPay. Floats follow
// JavaScript Number#toString formatting (with -0 rendered "0"); NaN and ±Inf
// are rejected. Unsigned integers and json.Number are rendered in base-10 and
// validated as numbers respectively. A nil map behaves like an empty map.
type Signable map[string]any

// SigningContentValues computes the canonical signing content from a mixed
// map such as a JSON response. It skips nil, nested objects and slices, and
// applies the protocol empty-value rule. It rejects non-finite numbers and
// invalid json.Number values.
func SigningContentValues(values Signable, protocol Protocol) (string, error) {
	if protocol != ProtocolV1 && protocol != ProtocolV2 {
		return "", newError(CodeInvalidParameters, "unknown EasyPay protocol")
	}
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	flat := make(Params, len(values))
	for _, key := range keys {
		if key == "sign" || key == "sign_type" {
			continue
		}
		text, keep, err := scalarText(values[key])
		if err != nil {
			return "", err
		}
		if !keep {
			continue
		}
		flat[key] = text
	}
	return SigningContent(flat, protocol)
}

func scalarText(value any) (string, bool, error) {
	switch v := value.(type) {
	case nil:
		return "", false, nil
	case string:
		return v, true, nil
	case bool:
		if v {
			return "1", true, nil
		}
		return "", true, nil
	case int:
		return strconv.Itoa(v), true, nil
	case int8:
		return strconv.FormatInt(int64(v), 10), true, nil
	case int16:
		return strconv.FormatInt(int64(v), 10), true, nil
	case int32:
		return strconv.FormatInt(int64(v), 10), true, nil
	case int64:
		return strconv.FormatInt(v, 10), true, nil
	case uint:
		return strconv.FormatUint(uint64(v), 10), true, nil
	case uint8:
		return strconv.FormatUint(uint64(v), 10), true, nil
	case uint16:
		return strconv.FormatUint(uint64(v), 10), true, nil
	case uint32:
		return strconv.FormatUint(uint64(v), 10), true, nil
	case uint64:
		return strconv.FormatUint(v, 10), true, nil
	case uintptr:
		return strconv.FormatUint(uint64(v), 10), true, nil
	case float64:
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return "", false, newError(CodeInvalidParameters, "signing parameter contains a non-finite number")
		}
		return formatFloat(v), true, nil
	case float32:
		f := float64(v)
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return "", false, newError(CodeInvalidParameters, "signing parameter contains a non-finite number")
		}
		// JS numbers are float64; widen the exact float32 value before formatting.
		return formatFloat(f), true, nil
	case json.Number:
		text := string(v)
		if !validJSONNumber(text) {
			return "", false, newError(CodeInvalidParameters, "signing parameter contains an invalid JSON number")
		}
		if _, err := strconv.ParseFloat(text, 64); errors.Is(err, strconv.ErrRange) {
			return "", false, newError(CodeInvalidParameters, "signing parameter contains an out-of-range number")
		}
		return text, true, nil
	case complex64, complex128:
		// Complex numbers are scalar numbers but have no JSON/JS representation.
		return "", false, newError(CodeInvalidParameters, "signing parameter contains an unsupported complex number")
	default:
		// Objects, arrays, and unknown types are skipped like PerPay's
		// typeof === "object" check.
		return "", false, nil
	}
}

// validJSONNumber accepts the RFC 8259 JSON number grammar.
func validJSONNumber(text string) bool {
	i := 0
	if i < len(text) && text[i] == '-' {
		i++
	}
	if i >= len(text) {
		return false
	}
	if text[i] == '0' {
		i++
	} else if text[i] >= '1' && text[i] <= '9' {
		for i < len(text) && text[i] >= '0' && text[i] <= '9' {
			i++
		}
	} else {
		return false
	}
	if i < len(text) && text[i] == '.' {
		i++
		start := i
		for i < len(text) && text[i] >= '0' && text[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	if i < len(text) && (text[i] == 'e' || text[i] == 'E') {
		i++
		if i < len(text) && (text[i] == '+' || text[i] == '-') {
			i++
		}
		start := i
		for i < len(text) && text[i] >= '0' && text[i] <= '9' {
			i++
		}
		if i == start {
			return false
		}
	}
	return i == len(text)
}

// formatFloat formats a finite float64 exactly as ECMAScript
// Number#toString does: shortest round-trip digits, fixed notation for
// magnitudes in [1e-6, 1e21), and exponent notation otherwise. Negative zero
// renders as "0".
func formatFloat(v float64) string {
	if v == 0 {
		return "0"
	}
	negative := math.Signbit(v)
	if negative {
		v = -v
	}
	// Shortest round-trip digits in scientific notation:
	// d.dddddde±ee. Convert to the digit string and decimal exponent.
	mantissa := strconv.FormatFloat(v, 'e', -1, 64)
	expIndex := strings.IndexByte(mantissa, 'e')
	exp, _ := strconv.Atoi(mantissa[expIndex+1:])
	digits := mantissa[:expIndex]
	digits = strings.Replace(digits, ".", "", 1)
	// digits has length n and value = 0.digits * 10^(exp+1).
	n := len(digits)
	var out string
	switch {
	case exp >= 21 || exp <= -7:
		// Exponent notation: one leading digit, optional ".rest", e+, e-.
		out = digits[:1]
		if n > 1 {
			out += "." + digits[1:]
		}
		sign := "+"
		if exp < 0 {
			sign = "-"
			exp = -exp
		}
		out += "e" + sign + strconv.Itoa(exp)
	case exp < 0:
		// 0.000...digits
		out = "0." + strings.Repeat("0", -exp-1) + digits
	default:
		// Fixed notation; insert decimal point after exp+1 digits.
		intDigits := exp + 1
		if intDigits >= n {
			out = digits + strings.Repeat("0", intDigits-n)
		} else {
			out = digits[:intDigits] + "." + digits[intDigits:]
		}
	}
	if negative {
		return "-" + out
	}
	return out
}

// EncodeSigningText encodes the signing content as UTF-8 bytes (helper for
// callers that sign externally).
func EncodeSigningText(content string) []byte {
	return bytes.Clone([]byte(content))
}
