package qr

import (
	"fmt"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Payload kinds accepted for collection codes.
const (
	// KindCollectionLink is an https/http qr.alipay.com collection link.
	KindCollectionLink = "collection_link"
	// KindAlipayLaunch is an alipays:// launch intent for a collection link.
	KindAlipayLaunch = "alipay_launch"
)

// Payload is a validated collection-code payload.
type Payload struct {
	// Value is the exact payload text, byte-for-byte unchanged.
	Value string
	// Kind is one of the Kind* constants.
	Kind string
	// CodeID is the collection-code identifier parsed from a qr.alipay.com
	// link, or empty for launch URLs.
	CodeID string
}

// ValidatePayload validates and classifies a collection-code payload. It
// accepts:
//
//   - https://qr.alipay.com/<id> or http://qr.alipay.com/<id>, where <id>
//     consists of ASCII letters, digits, '_' and '-', with an optional query
//     that contains no fragment; the original payload is preserved exactly.
//   - alipays://platformapi/startapp?saId=10000007&qrcode=<encoded qr.alipay.com link>.
//
// Everything else (other URLs, app schemes, raw whitespace or control
// characters, invalid UTF-8, oversized payloads) is rejected.
func ValidatePayload(payload string) (Payload, error) {
	if len(payload) == 0 {
		return Payload{}, newError(CodeInvalidPayload, "payload must be non-empty")
	}
	if !utf8.ValidString(payload) {
		return Payload{}, newError(CodeInvalidPayload, "payload must be valid UTF-8")
	}
	if len(payload) > MaxPayloadBytes {
		return Payload{}, newError(CodePayloadTooLong, "payload exceeds 2331 UTF-8 bytes")
	}
	for _, r := range payload {
		if isRejectedPayloadRune(r) {
			return Payload{}, newError(CodeInvalidPayload, "payload must not contain whitespace, control characters or backslashes")
		}
	}
	if codeID, ok := parseCollectionLink(payload); ok {
		return Payload{Value: payload, Kind: KindCollectionLink, CodeID: codeID}, nil
	}
	lower := strings.ToLower(payload)
	if strings.HasPrefix(lower, "alipays://platformapi/startapp?") {
		if _, err := LaunchURLForPayload(payload); err != nil {
			return Payload{}, newError(CodeUnsupportedURL, "alipays launch URL is not a supported collection code")
		}
		return Payload{Value: payload, Kind: KindAlipayLaunch}, nil
	}
	return Payload{}, newError(CodeUnsupportedURL, "payload must be a qr.alipay.com collection link or a supported alipays launch URL")
}

// isRejectedPayloadRune reports whether r is a backslash, a Unicode control
// character (C0, DEL, or C1 U+0080-U+009F), or whitespace matching
// JavaScript's /\s/u set (ASCII whitespace, NBSP, Zs separators, U+2028,
// U+2029, and U+FEFF). This matches PerPay's collection-code validation plus
// explicit C1 rejection.
func isRejectedPayloadRune(r rune) bool {
	if r == '\\' || unicode.IsControl(r) {
		return true
	}
	switch r {
	case '\t', '\n', '\v', '\f', '\r', ' ', '\u00a0', '\u2028', '\u2029', '\ufeff':
		return true
	}
	return unicode.Is(unicode.Zs, r)
}

// parseCollectionLink matches ^https?://qr\.alipay\.com/([A-Za-z0-9_-]+)(?:\?[^#]*)?$ (ASCII case-insensitive).
func parseCollectionLink(payload string) (string, bool) {
	lower := strings.ToLower(payload)
	prefix := ""
	switch {
	case strings.HasPrefix(lower, "https://qr.alipay.com/"):
		prefix = "https://qr.alipay.com/"
	case strings.HasPrefix(lower, "http://qr.alipay.com/"):
		prefix = "http://qr.alipay.com/"
	default:
		return "", false
	}
	rest := payload[len(prefix):]
	if rest == "" {
		return "", false
	}
	idEnd := strings.IndexAny(rest, "?")
	id := rest
	query := ""
	if idEnd >= 0 {
		id = rest[:idEnd]
		query = rest[idEnd+1:]
	}
	if id == "" {
		return "", false
	}
	for i := 0; i < len(id); i++ {
		b := id[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '-' {
			continue
		}
		return "", false
	}
	if idEnd >= 0 {
		if query == "" || strings.Contains(query, "#") {
			return "", false
		}
		// The query is opaque for identification, but must be valid UTF-8
		// and free of whitespace/controls (checked by the caller).
		if parsed, err := url.ParseQuery(query); err != nil || parsed == nil {
			return "", false
		}
	}
	return id, true
}

// ParseCollectionCodeID returns the collection-code identifier of a
// qr.alipay.com link, or "" when the payload is not such a link.
func ParseCollectionCodeID(payload string) string {
	id, _ := parseCollectionLink(payload)
	return id
}

// LaunchURL builds the alipays scan-intent URL for a validated collection
// link: alipays://platformapi/startapp?saId=10000007&qrcode=<encoded link>.
func LaunchURL(link string) (string, error) {
	if _, err := ValidatePayload(link); err != nil {
		return "", err
	}
	if id, _ := parseCollectionLink(link); id == "" {
		// Only collection links can be wrapped into a launch URL, never
		// another launch URL.
		return "", newError(CodeUnsupportedURL, "launch URL requires a qr.alipay.com collection link")
	}
	return "alipays://platformapi/startapp?saId=10000007&qrcode=" + encodeURIComponent(link), nil
}

// LaunchURLForPayload validates an alipays launch URL and rebuilds the
// canonical scan-intent URL, matching PerPay's alipayQrLaunchUrl:
// alipays://platformapi/startapp?saId=10000007&qrcode=<encoded link>. The
// query must contain exactly saId and qrcode (each once), saId must be
// 10000007, and qrcode must be a valid qr.alipay.com collection link.
func LaunchURLForPayload(payload string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(payload), "alipays://platformapi/startapp?") {
		return "", newError(CodeUnsupportedURL, "not an alipays launch URL")
	}
	query := payload[len("alipays://platformapi/startapp?"):]
	pairs, err := url.ParseQuery(query)
	if err != nil {
		return "", newError(CodeUnsupportedURL, "alipays launch URL has an invalid query")
	}
	if len(pairs) != 2 || len(pairs["saId"]) != 1 || len(pairs["qrcode"]) != 1 {
		return "", newError(CodeUnsupportedURL, "alipays launch URL must contain exactly saId and qrcode")
	}
	if pairs.Get("saId") != "10000007" {
		return "", newError(CodeUnsupportedURL, "alipays launch URL must target saId 10000007")
	}
	qrcode := pairs.Get("qrcode")
	if _, ok := parseCollectionLink(qrcode); !ok {
		return "", newError(CodeUnsupportedURL, "alipays launch URL qrcode must be a qr.alipay.com link")
	}
	for _, r := range qrcode {
		if isRejectedPayloadRune(r) {
			return "", newError(CodeUnsupportedURL, "alipays launch URL qrcode contains unsupported characters")
		}
	}
	canonical, err := LaunchURL(qrcode)
	if err != nil {
		return "", err
	}
	return canonical, nil
}

// encodeURIComponent matches JavaScript's encodeURIComponent for the
// characters left unescaped (A-Z a-z 0-9 - _ . ! ~ * ' ( )) and percent
// encodes every other byte with uppercase hex, matching PerPay's launch URL.
func encodeURIComponent(value string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(value); i++ {
		c := value[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hex[c>>4])
		b.WriteByte(hex[c&0x0F])
	}
	return b.String()
}

// SVGColor is a validated CSS hex color (#RGB or #RRGGBB).
type SVGColor string

// ValidateSVGColor checks a color is a 3- or 6-digit hex color, preventing
// SVG attribute injection.
func ValidateSVGColor(value string) (SVGColor, error) {
	if len(value) != 4 && len(value) != 7 {
		return "", newError(CodeInvalidColor, "color must be #RGB or #RRGGBB")
	}
	if value[0] != '#' {
		return "", newError(CodeInvalidColor, "color must start with #")
	}
	for i := 1; i < len(value); i++ {
		b := value[i]
		if !((b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')) {
			return "", newError(CodeInvalidColor, "color contains non-hex characters")
		}
	}
	return SVGColor(value), nil
}

// SVGOptions configures deterministic SVG rendering. The zero value uses ECC
// M, automatic mask selection, border 4 (negative border removes it), pixel
// size 8, black #000000, and white #ffffff.
type SVGOptions struct {
	ECC        ECCLevel
	BoostECC   bool
	Mask       int
	MaskSet    bool
	Border     int
	PixelSize  int
	Foreground SVGColor
	Background SVGColor
}

// RenderSVG encodes payload as a QR code (byte mode, at most version 40) and
// renders a deterministic SVG document. The output depends only on the
// payload and options.
func RenderSVG(payload []byte, options SVGOptions) (string, error) {
	if len(payload) > MaxPayloadBytes {
		return "", newError(CodePayloadTooLong, "payload exceeds 2331 bytes")
	}
	// Border 0 is the Go zero value, so it means the default of 4 modules.
	// A negative Border selects no quiet zone (0 modules).
	border := options.Border
	if border < 0 {
		border = 0
	} else if border == 0 {
		border = DefaultBorder
	}
	if border > 64 {
		return "", newError(CodeInvalidOption, "border must be at most 64 modules")
	}
	pixelSize := options.PixelSize
	if pixelSize == 0 {
		pixelSize = DefaultPixelSize
	}
	if pixelSize < 1 || pixelSize > 256 {
		return "", newError(CodeInvalidOption, "pixel size must be between 1 and 256")
	}
	foreground := options.Foreground
	if foreground == "" {
		foreground = "#000000"
	}
	if _, err := ValidateSVGColor(string(foreground)); err != nil {
		return "", err
	}
	background := options.Background
	if background == "" {
		background = "#ffffff"
	}
	if _, err := ValidateSVGColor(string(background)); err != nil {
		return "", err
	}
	code, err := Encode(payload, EncodeOptions{ECC: options.ECC, BoostECC: options.BoostECC, Mask: options.Mask, MaskSet: options.MaskSet})
	if err != nil {
		return "", err
	}
	totalModules := code.Size + 2*border
	svgSize := totalModules * pixelSize
	var builder strings.Builder
	fmt.Fprintf(&builder, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges">`, svgSize, svgSize, svgSize, svgSize)
	fmt.Fprintf(&builder, `<rect width="%d" height="%d" fill="%s"/>`, svgSize, svgSize, background)
	builder.WriteString(`<path fill="`)
	builder.WriteString(string(foreground))
	builder.WriteString(`" d="`)
	for row := 0; row < code.Size; row++ {
		for col := 0; col < code.Size; col++ {
			if !code.Modules[row][col] {
				continue
			}
			x := (col + border) * pixelSize
			y := (row + border) * pixelSize
			fmt.Fprintf(&builder, "M%d,%dh%dv%dh-%dz", x, y, pixelSize, pixelSize, pixelSize)
		}
	}
	builder.WriteString(`"/></svg>`)
	return builder.String(), nil
}

// RenderCollectionCodeSVG validates payload as a collection-code payload and
// renders it as SVG using the requested options.
func RenderCollectionCodeSVG(payload string, options SVGOptions) (string, error) {
	if _, err := ValidatePayload(payload); err != nil {
		return "", err
	}
	return RenderSVG([]byte(payload), options)
}

// RenderSVGForPayload is a convenience wrapper for arbitrary string payloads
// validated for UTF-8 and length.
func RenderSVGForPayload(payload string, options SVGOptions) (string, error) {
	if !utf8.ValidString(payload) {
		return "", newError(CodeInvalidPayload, "payload must be valid UTF-8")
	}
	return RenderSVG([]byte(payload), options)
}
