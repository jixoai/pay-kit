package epay_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/jixoai/pay-kit/epay"
)

func testKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PublicKey) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	return key, &key.PublicKey
}

func wantCode(t *testing.T, err error, code epay.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s, got nil", code)
	}
	var ee *epay.Error
	if !errors.As(err, &ee) {
		t.Fatalf("expected *epay.Error, got %T: %v", err, err)
	}
	if ee.Code != code {
		t.Fatalf("got code %s, want %s (%v)", ee.Code, code, err)
	}
}

func percentEncode(s string) string {
	const hex = "0123456789ABCDEF"
	var out []byte
	for i := 0; i < len(s); i++ {
		b := s[i]
		if (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.' || b == '~' {
			out = append(out, b)
			continue
		}
		out = append(out, '%', hex[b>>4], hex[b&0x0f])
	}
	return string(out)
}

func TestParseStrictForm(t *testing.T) {
	params, err := epay.Parse("name=%E4%B8%AD%E6%96%87+%2B%3D%2526&zero=0", []byte("empty="), false)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if params["name"] != "中文 +=%26" || params["zero"] != "0" || params["empty"] != "" {
		t.Fatalf("unexpected params: %#v", params)
	}

	invalid := []struct {
		query string
		body  string
	}{
		{"pid=1&pid=2", ""},
		{"x%5B%5D=1", ""},
		{"x=a%26b", ""},
		{"x=%FF", ""},
		{"x=%xx", ""},
		{"a%3Db=x", ""},
		{"pid=1", "pid=1"},
		{"name=1", "bad=%FF"},
		{"", "x=%E4%B8"},
	}
	for _, c := range invalid {
		if _, err := epay.Parse(c.query, []byte(c.body), false); err == nil {
			t.Fatalf("Parse(%q, %q) unexpectedly succeeded", c.query, c.body)
		} else {
			wantCode(t, err, epay.CodeInvalidParameters)
		}
	}

	for _, query := range []string{"a[]=1", "a[b]=1", "a b=1", "a=1=2&a=2", "a=1&a=2", "=1"} {
		if _, err := epay.Parse(query, nil, false); err == nil {
			t.Fatalf("Parse(%q) unexpectedly succeeded", query)
		}
	}

	url := "https://shop.example/cb?a=1&b=2"
	if _, err := epay.Parse("notify_url="+percentEncode(url), nil, false); err == nil {
		t.Fatal("literal & in notify_url should be rejected in strict mode")
	}
	cb, err := epay.Parse("notify_url="+percentEncode(url), nil, true)
	if err != nil || cb["notify_url"] != url {
		t.Fatalf("callback URL parse failed: %v %#v", err, cb)
	}
	if _, err := epay.Parse("param="+percentEncode("a=1&b=2"), nil, true); err == nil {
		t.Fatal("literal & outside callback URLs should be rejected")
	}
	if _, err := epay.Parse("notify_url="+percentEncode("https://shop.example/cb?out_trade_no=1&trade_status=TRADE_SUCCESS"), nil, true); err == nil {
		t.Fatal("reserved callback URL parameter should be rejected")
	}
	if _, err := epay.Parse("return_url="+percentEncode("https://shop.example/r?tracking.id=1"), nil, true); err == nil {
		t.Fatal("dotted callback URL parameter should be rejected")
	}
}

func TestCallbackURLRulesAndBounds(t *testing.T) {
	// Matching return_url out_trade_no is accepted in Parse and ValidateCallbackURL.
	matching := "https://sub.example.com/payment/result?order_id=99&out_trade_no=SUB2-1&status=success"
	query := "pid=1001&out_trade_no=SUB2-1&return_url=" + percentEncode(matching)
	params, err := epay.Parse(query, nil, true)
	if err != nil || params["return_url"] != matching {
		t.Fatalf("matching return_url parse: %v %#v", err, params)
	}
	// Matching out_trade_no split across query and body sources is accepted.
	formBody := []byte("out_trade_no=SUB2-1&return_url=" + percentEncode(matching))
	params, err = epay.Parse("pid=1001", formBody, true)
	if err != nil || params["return_url"] != matching {
		t.Fatalf("matching return_url across sources: %v %#v", err, params)
	}
	mismatch := "https://sub.example.com/payment/result?order_id=99&out_trade_no=OTHER&status=success"
	// Body-only requests enforce the same matching rule and reject mismatches.
	params, err = epay.Parse("", []byte("out_trade_no=SUB2-1&return_url="+percentEncode(matching)), true)
	if err != nil || params["return_url"] != matching {
		t.Fatalf("matching return_url body-only: %v %#v", err, params)
	}
	if _, err := epay.Parse("", []byte("out_trade_no=SUB2-1&return_url="+percentEncode(mismatch)), true); err == nil {
		t.Fatal("body-only mismatched return_url out_trade_no accepted")
	}
	if _, err := epay.Parse("", []byte("return_url="+percentEncode(matching)), true); err == nil {
		t.Fatal("body-only return_url without out_trade_no accepted")
	}
	if err := epay.ValidateCallbackURL(matching, "SUB2-1"); err != nil {
		t.Fatalf("ValidateCallbackURL matching out_trade_no: %v", err)
	}
	// Mismatched out_trade_no is rejected in Parse and ValidateCallbackURL.
	if _, err := epay.Parse("out_trade_no=SUB2-1&return_url="+percentEncode(mismatch), nil, true); err == nil {
		t.Fatal("mismatched return_url out_trade_no accepted")
	} else {
		wantCode(t, err, epay.CodeInvalidReturnURL)
	}
	if err := epay.ValidateCallbackURL(mismatch, "SUB2-1"); err == nil {
		t.Fatal("ValidateCallbackURL mismatched out_trade_no accepted")
	}
	// return_url without the matching top-level out_trade_no is rejected.
	if _, err := epay.Parse("return_url="+percentEncode(matching), nil, true); err == nil {
		t.Fatal("return_url without top-level out_trade_no accepted")
	}
	// Single-parameter return_url with matching out_trade_no works; mismatched fails.
	singleMatching := "https://sub.example.com/result?out_trade_no=SUB2-1"
	if _, err := epay.Parse("out_trade_no=SUB2-1&return_url="+percentEncode(singleMatching), nil, true); err != nil {
		t.Fatalf("single-param matching return_url: %v", err)
	}
	singleMismatch := "https://sub.example.com/result?out_trade_no=OTHER"
	if _, err := epay.Parse("out_trade_no=SUB2-1&return_url="+percentEncode(singleMismatch), nil, true); err == nil {
		t.Fatal("single-param mismatched return_url accepted")
	}
	if _, err := epay.Parse("return_url="+percentEncode(singleMatching), nil, true); err == nil {
		t.Fatal("single-param return_url without top-level out_trade_no accepted")
	}
	// notify_url may not carry out_trade_no even when matching.
	notify := "https://sub.example.com/notify?out_trade_no=SUB2-1"
	if _, err := epay.Parse("out_trade_no=SUB2-1&notify_url="+percentEncode(notify), nil, true); err == nil {
		t.Fatal("notify_url with out_trade_no accepted")
	}

	// Internal whitespace and userinfo are rejected even when no ampersand is present.
	for _, bad := range []string{
		"https://shop.example/cb path",
		"https://shop.example/cb\tpath",
		"https://shop.example/cb?x=a b",
		"https://user@shop.example/cb",
		"https://user:pass@shop.example/cb?x=1&y=2",
	} {
		if err := epay.ValidateCallbackURL(bad, ""); err == nil {
			t.Fatalf("ValidateCallbackURL accepted %q", bad)
		}
	}
	// Path containing & is rejected with or without a query string.
	for _, bad := range []string{
		"https://shop.example/a&b",
		"https://shop.example/a&b?x=1",
		"https://shop.example/cb?&a=1",
		"https://shop.example/cb?&&a=1",
	} {
		if _, err := epay.Parse("notify_url="+percentEncode(bad), nil, true); err == nil {
			t.Fatalf("Parse accepted callback %q", bad)
		}
		if err := epay.ValidateCallbackURL(bad, ""); err == nil {
			t.Fatalf("ValidateCallbackURL accepted %q", bad)
		}
	}

	// MaxURLBytes=4096 is enforced for notify_url and return_url (both Parse and ValidateCallbackURL).
	base := "https://shop.example/cb?pad="
	long := base + strings.Repeat("a", epay.MaxURLBytes-len(base)+1)
	if len(long) != epay.MaxURLBytes+1 {
		t.Fatalf("test URL length = %d", len(long))
	}
	if _, err := epay.Parse("notify_url="+percentEncode(long), nil, true); err == nil {
		t.Fatal("5000-byte notify_url accepted by Parse")
	} else {
		var ee *epay.Error
		if !errors.As(err, &ee) || ee.Code != epay.CodeInvalidReturnURL {
			t.Fatalf("oversized notify_url code = %v", err)
		}
	}
	if err := epay.ValidateCallbackURL(long, ""); err == nil {
		t.Fatal("oversized callback accepted by ValidateCallbackURL")
	}
	// Long callback URLs are rejected even when callback URL decoding is disabled.
	if _, err := epay.Parse("notify_url="+percentEncode(long), nil, false); err == nil {
		t.Fatal("Parse(allowCallbackURLs=false) accepted 4097-byte notify_url")
	}
	// Exactly 4096 bytes is accepted.
	exact := base + strings.Repeat("a", epay.MaxURLBytes-len(base))
	if len(exact) != epay.MaxURLBytes {
		t.Fatalf("exact URL length = %d", len(exact))
	}
	if _, err := epay.Parse("notify_url="+percentEncode(exact), nil, true); err != nil {
		t.Fatalf("4096-byte notify_url rejected: %v", err)
	}
	if err := epay.ValidateCallbackURL(exact, ""); err != nil {
		t.Fatalf("4096-byte ValidateCallbackURL rejected: %v", err)
	}

	// Form cap aligns with PerPay: 16 KiB combined query and body.
	if epay.MaxFormBytes != 16*1024 {
		t.Fatalf("MaxFormBytes = %d, want 16 KiB", epay.MaxFormBytes)
	}
	oversizedBody := []byte("x=" + strings.Repeat("a", epay.MaxFormBytes))
	if _, err := epay.Parse("", oversizedBody, false); err == nil {
		t.Fatal("oversized form body accepted")
	}
	if _, err := epay.ParseForm("x="+strings.Repeat("a", epay.MaxFormBytes), false); err == nil {
		t.Fatal("oversized ParseForm accepted")
	}
}

func TestStrictControlCharactersAndKeys(t *testing.T) {
	// C1 controls (U+0080-U+009F) are rejected in keys, values, callback URLs,
	// param and signing content (signingContent V1/V2 share validateField).
	for _, r := range []string{"\u0080", "\u0085", "\u009f"} {
		if _, err := epay.Parse("k"+r+"=1", nil, false); err == nil {
			t.Fatalf("Parse accepted key with %q", r)
		}
		if _, err := epay.Parse("k=v"+r, nil, false); err == nil {
			t.Fatalf("Parse accepted value with %q", r)
		}
		if err := epay.ValidateCallbackURL("https://shop.example/cb?"+r+"=1", ""); err == nil {
			t.Fatalf("ValidateCallbackURL accepted C1 %q", r)
		}
		if err := epay.ValidateParam("ok" + r); err == nil {
			t.Fatalf("ValidateParam accepted C1 %q", r)
		}
	}
	// Param also rejects invalid UTF-8 and accepts valid UTF-8 text.
	if err := epay.ValidateParam(string([]byte{0xff})); err == nil {
		t.Fatal("ValidateParam accepted invalid UTF-8")
	}
	if err := epay.ValidateParam("透传+值"); err != nil {
		t.Fatalf("ValidateParam valid text: %v", err)
	}

	// Encode, SigningContent and SignV1 reject invalid UTF-8 keys.
	invalidKey := string([]byte{0xff, 'k'})
	if _, err := epay.Encode(epay.Params{invalidKey: "v"}); err == nil {
		t.Fatal("Encode accepted invalid UTF-8 key")
	}
	if _, err := epay.SigningContent(epay.Params{invalidKey: "v"}, epay.ProtocolV1); err == nil {
		t.Fatal("SigningContent V1 accepted invalid UTF-8 key")
	}
	if _, err := epay.SigningContent(epay.Params{invalidKey: "v"}, epay.ProtocolV2); err == nil {
		t.Fatal("SigningContent V2 accepted invalid UTF-8 key")
	}
	if _, err := epay.SignV1(epay.Params{invalidKey: "v"}, "secret"); err == nil {
		t.Fatal("SignV1 accepted invalid UTF-8 key")
	}
	if _, err := epay.SigningContentValues(epay.Signable{invalidKey: "v"}, epay.ProtocolV2); err == nil {
		t.Fatal("SigningContentValues accepted invalid UTF-8 key")
	}
	if _, err := epay.SigningContent(epay.Params{invalidKey: ""}, epay.ProtocolV1); err == nil {
		t.Fatal("SigningContent V1 accepted invalid UTF-8 key with empty value")
	}
	if _, err := epay.SigningContent(epay.Params{invalidKey: ""}, epay.ProtocolV2); err == nil {
		t.Fatal("SigningContent V2 accepted invalid UTF-8 key with empty value")
	}
	if epay.ValidParamKey(invalidKey) {
		t.Fatal("ValidParamKey accepted invalid UTF-8 key")
	}
	// Invalid UTF-8 keys are rejected even when empty values are skipped by V1
	// (the key validation happens before or during iteration). Ensure key check
	// in Encode also rejects C1.
	if _, err := epay.Encode(epay.Params{"k\u0085": "v"}); err == nil {
		t.Fatal("Encode accepted C1 key")
	}
	// Invalid UTF-8 merchant keys are rejected.
	if _, err := epay.SignV1(epay.Params{"a": "1"}, string([]byte{0xff})); err == nil {
		t.Fatal("SignV1 accepted invalid UTF-8 key")
	} else {
		wantCode(t, err, epay.CodeInvalidKey)
	}
	if _, err := epay.PrependKeyMD5("a=1", string([]byte{0xff})); err == nil {
		t.Fatal("PrependKeyMD5 accepted invalid UTF-8 key")
	} else {
		wantCode(t, err, epay.CodeInvalidKey)
	}
}

func TestEncodeRoundTrip(t *testing.T) {
	params := epay.Params{"pid": "1001", "money": "10.03", "name": "中 文+=", "notify_url": "https://shop.example/a%2Bb?x=1&y=2"}
	encoded, err := epay.Encode(params)
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	want := "money=10.03&name=%E4%B8%AD+%E6%96%87%2B%3D&notify_url=https%3A%2F%2Fshop.example%2Fa%252Bb%3Fx%3D1%26y%3D2&pid=1001"
	if encoded != want {
		t.Fatalf("Encode = %q, want %q", encoded, want)
	}
	decoded, err := epay.Parse(encoded, nil, true)
	if err != nil {
		t.Fatalf("Parse encoded: %v", err)
	}
	for k, v := range params {
		if decoded[k] != v {
			t.Fatalf("round trip %s = %q, want %q", k, decoded[k], v)
		}
	}
}

func TestV1SignVerifyAndRules(t *testing.T) {
	fields := epay.Params{"name": "中文 +=%26", "zero": "0", "blank": " ", "empty": ""}
	content, err := epay.SigningContent(fields, epay.ProtocolV1)
	if err != nil {
		t.Fatalf("SigningContent: %v", err)
	}
	wantContent := "blank= &name=中文 +=%26&zero=0"
	if content != wantContent {
		t.Fatalf("v1 content = %q, want %q", content, wantContent)
	}
	sig, err := epay.SignV1(fields, "secret")
	if err != nil {
		t.Fatalf("SignV1: %v", err)
	}
	prepended, err := epay.PrependKeyMD5(wantContent, "secret")
	if err != nil || prepended != sig {
		t.Fatalf("PrependKeyMD5 = %q, %v; want %q", prepended, err, sig)
	}
	sigAgain, _ := epay.SignV1(fields, "secret")
	if sig != sigAgain {
		t.Fatal("SignV1 not deterministic")
	}
	signed := epay.Params{}
	for k, v := range fields {
		signed[k] = v
	}
	signed["sign"] = sig
	signed["sign_type"] = "MD5"
	if !epay.VerifyV1(signed, "secret") {
		t.Fatal("VerifyV1 failed for valid signature")
	}
	bad := epay.Params{}
	for k, v := range signed {
		bad[k] = v
	}
	bad["zero"] = "1"
	if epay.VerifyV1(bad, "secret") {
		t.Fatal("VerifyV1 accepted tampered field")
	}
	if epay.VerifyV1(epay.Params{"sign": "ABCDEF0123456789abcdef0123456789"}, "secret") {
		t.Fatal("VerifyV1 accepted uppercase hex")
	}
	badType := epay.Params{}
	for k, v := range signed {
		badType[k] = v
	}
	badType["sign_type"] = "RSA"
	if epay.VerifyV1(badType, "secret") {
		t.Fatal("VerifyV1 accepted sign_type=RSA")
	}
	if _, err := epay.SignV1(fields, ""); err == nil {
		t.Fatal("empty key should fail")
	} else {
		wantCode(t, err, epay.CodeInvalidKey)
	}
}

func TestV2SignVerifyAndRules(t *testing.T) {
	priv, pub := testKeys(t)
	fields := epay.Params{"name": "中文 +=%26", "zero": "0", "blank": " ", "empty": "", "ws": " \t\r\n", "code": "0"}
	content, err := epay.SigningContent(fields, epay.ProtocolV2)
	if err != nil {
		t.Fatalf("SigningContent: %v", err)
	}
	wantContent := "code=0&name=中文 +=%26&zero=0"
	if content != wantContent {
		t.Fatalf("v2 content = %q, want %q", content, wantContent)
	}
	sig, err := epay.SignV2(fields, priv)
	if err != nil {
		t.Fatalf("SignV2: %v", err)
	}
	signed := epay.Params{}
	for k, v := range fields {
		signed[k] = v
	}
	signed["sign"] = sig
	signed["sign_type"] = "RSA"
	if !epay.VerifyV2(signed, pub) {
		t.Fatal("VerifyV2 failed for valid signature")
	}
	tampered := epay.Params{}
	for k, v := range signed {
		tampered[k] = v
	}
	tampered["code"] = "1"
	if epay.VerifyV2(tampered, pub) {
		t.Fatal("VerifyV2 accepted tampered field")
	}
	tampered = epay.Params{}
	for k, v := range signed {
		tampered[k] = v
	}
	tampered["sign_type"] = "MD5"
	if epay.VerifyV2(tampered, pub) {
		t.Fatal("VerifyV2 accepted sign_type=MD5")
	}
	if epay.VerifyV2(epay.Params{"sign": sig}, pub) {
		t.Fatal("missing fields should not verify")
	}
	// Non-canonical base64 (URL-safe alphabet) fails.
	raw, _ := base64.StdEncoding.DecodeString(sig)
	urlAlphabet := base64.RawURLEncoding.EncodeToString(raw)
	if epay.VerifyV2(epay.Params{"name": "中文 +=%26", "sign": urlAlphabet, "sign_type": "RSA"}, pub) {
		t.Fatal("VerifyV2 accepted non-canonical base64")
	}
	_, otherPub := testKeys(t)
	if epay.VerifyV2(signed, otherPub) {
		t.Fatal("VerifyV2 accepted signature from another key")
	}
	if _, err := epay.SignV2(fields, nil); err == nil {
		t.Fatal("nil key should fail")
	} else {
		wantCode(t, err, epay.CodeInvalidKey)
	}
}

func TestV2ValuesAndResponseArrays(t *testing.T) {
	priv, pub := testKeys(t)
	fields := epay.Signable{"code": 0, "msg": "success", "data": []any{map[string]any{"money": "1.00"}}, "timestamp": "1793981234"}
	content, err := epay.SigningContentValues(fields, epay.ProtocolV2)
	if err != nil {
		t.Fatalf("SigningContentValues: %v", err)
	}
	if content != "code=0&msg=success&timestamp=1793981234" {
		t.Fatalf("content = %q", content)
	}
	sig, err := epay.SignV2Values(fields, priv)
	if err != nil {
		t.Fatalf("SignV2Values: %v", err)
	}
	withSign := epay.Signable{}
	for k, v := range fields {
		withSign[k] = v
	}
	withSign["sign"] = sig
	withSign["sign_type"] = "RSA"
	if !epay.VerifyV2Values(withSign, pub) {
		t.Fatal("VerifyV2Values failed")
	}
	withData := epay.Signable{}
	for k, v := range withSign {
		withData[k] = v
	}
	withData["data"] = []any{}
	if !epay.VerifyV2Values(withData, pub) {
		t.Fatal("array-only change should still verify")
	}
	withSign["code"] = 1
	if epay.VerifyV2Values(withSign, pub) {
		t.Fatal("changed code verified")
	}
}

func TestSigningContentValuesNumberFormatting(t *testing.T) {
	type testCase struct {
		name  string
		value any
		want  string
		err   bool
	}
	cases := []testCase{
		{"int", int(42), "42", false},
		{"int8", int8(-8), "-8", false},
		{"int16", int16(16), "16", false},
		{"int32", int32(-32), "-32", false},
		{"int64", int64(-1234567890123), "-1234567890123", false},
		{"int64 min", int64(-9223372036854775808), "-9223372036854775808", false},
		{"int64 max", int64(9223372036854775807), "9223372036854775807", false},
		{"uint", uint(7), "7", false},
		{"uint8", uint8(255), "255", false},
		{"uint16", uint16(65535), "65535", false},
		{"uint32", uint32(4294967295), "4294967295", false},
		{"uint64", uint64(18446744073709551615), "18446744073709551615", false},
		{"uintptr", uintptr(9), "9", false},
		{"float64 small fixed", 0.000001, "0.000001", false},
		{"float64 1e-7", 1e-7, "1e-7", false},
		{"float64 1e-10", 1e-10, "1e-10", false},
		{"float64 1e20", 1e20, "100000000000000000000", false},
		{"float64 1e21", 1e21, "1e+21", false},
		{"float64 1.23e21", 1.23e21, "1.23e+21", false},
		{"float64 0.1", 0.1, "0.1", false},
		{"float64 123.456", 123.456, "123.456", false},
		{"float64 negative", -123.456, "-123.456", false},
		{"float64 neg zero", -0.0, "0", false},
		{"float64 zero", 0.0, "0", false},
		{"float64 max", 1.7976931348623157e308, "1.7976931348623157e+308", false},
		{"float64 smallest", 5e-324, "5e-324", false},
		{"float64 1.2e-6", 0.0000012, "0.0000012", false},
		{"float64 big fixed", 1.0000000000000001e18, "1000000000000000100", false},
		{"float32 0.1", float32(0.1), "0.10000000149011612", false},
		{"float32 integral", float32(3), "3", false},
		{"float32 nan", float32(math.NaN()), "", true},
		{"float32 inf", float32(math.Inf(1)), "", true},
		{"float32 neg inf", float32(math.Inf(-1)), "", true},
		{"float64 nan", math.NaN(), "", true},
		{"float64 inf", math.Inf(1), "", true},
		{"float64 neg inf", math.Inf(-1), "", true},
		{"json number int", json.Number("42"), "42", false},
		{"json number decimal", json.Number("10.03"), "10.03", false},
		{"json number exponent", json.Number("1e20"), "1e20", false},
		{"json number negative", json.Number("-0.5"), "-0.5", false},
		{"json number empty", json.Number(""), "", true},
		{"json number leading zero", json.Number("01"), "", true},
		{"json number plus", json.Number("+1"), "", true},
		{"json number dot", json.Number("1."), "", true},
		{"json number nan", json.Number("NaN"), "", true},
		{"json number inf", json.Number("Infinity"), "", true},
		{"json number overflow", json.Number("1e400"), "", true},
		{"complex64", complex64(1 + 2i), "", true},
		{"complex128", complex128(1 + 2i), "", true},
		{"bool true", true, "1", false},
		{"bool false", false, "", false},
		{"nil", nil, "", false},
		{"string", "str", "str", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := epay.SigningContentValues(epay.Signable{"v": c.value}, epay.ProtocolV2)
			if c.err {
				if err == nil {
					t.Fatalf("expected error, got %q", got)
				}
				wantCode(t, err, epay.CodeInvalidParameters)
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			want := "v=" + c.want
			if c.want == "" {
				want = ""
			}
			if got != want {
				t.Fatalf("got %q, want %q", got, want)
			}
		})
	}
	// Objects, arrays, and unknown types still skip silently like PerPay.
	skipped, err := epay.SigningContentValues(epay.Signable{
		"data":   []any{map[string]any{"money": "1.00"}},
		"nested": map[string]any{"a": 1},
		"nil":    nil,
		"code":   0,
	}, epay.ProtocolV2)
	if err != nil || skipped != "code=0" {
		t.Fatalf("skipped = %q, %v", skipped, err)
	}
	// nil map is empty.
	if got, err := epay.SigningContentValues(nil, epay.ProtocolV2); err != nil || got != "" {
		t.Fatalf("nil map = %q, %v", got, err)
	}
	// MinInt64 survives the full SignV2Values/VerifyV2Values path.
	priv, pub := testKeys(t)
	values := epay.Signable{"min": int64(math.MinInt64), "big": uint64(math.MaxUint64), "num": json.Number("1e20")}
	sig, err := epay.SignV2Values(values, priv)
	if err != nil {
		t.Fatalf("SignV2Values min/max: %v", err)
	}
	values["sign"] = sig
	values["sign_type"] = "RSA"
	if !epay.VerifyV2Values(values, pub) {
		t.Fatal("VerifyV2Values failed for MinInt64/MaxUint64/json.Number")
	}
}

func TestTimestamp(t *testing.T) {
	now := time.Unix(1793981234, 0)
	for _, offset := range []int64{-300, 0, 300} {
		params := epay.Params{"timestamp": itoa(now.Unix() + offset)}
		if err := epay.AssertTimestamp(params, now); err != nil {
			t.Fatalf("offset %d failed: %v", offset, err)
		}
	}
	for _, offset := range []int64{-301, 301} {
		params := epay.Params{"timestamp": itoa(now.Unix() + offset)}
		wantCode(t, epay.AssertTimestamp(params, now), epay.CodeInvalidTimestamp)
	}
	wantCode(t, epay.AssertTimestamp(epay.Params{"timestamp": "123"}, now), epay.CodeInvalidTimestamp)
	wantCode(t, epay.AssertTimestamp(epay.Params{"timestamp": "17939812340"}, now), epay.CodeInvalidTimestamp)
	wantCode(t, epay.AssertTimestamp(epay.Params{"timestamp": "179398123a"}, now), epay.CodeInvalidTimestamp)
	// Extreme clocks must not overflow the +/-300 second window.
	for _, clock := range []int64{math.MinInt64, math.MinInt64 + 1, math.MaxInt64, -1 << 62, 1 << 62} {
		wantCode(t, epay.AssertTimestamp(epay.Params{"timestamp": "0000000000"}, time.Unix(clock, 0)), epay.CodeInvalidTimestamp)
	}
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	var out []byte
	for v > 0 {
		out = append([]byte{byte('0' + v%10)}, out...)
		v /= 10
	}
	return string(out)
}

func TestMoneyConversion(t *testing.T) {
	valid := map[string]int64{"10.03": 1003, "10.0": 1000, "0.01": 1, "0.1": 10}
	for input, want := range valid {
		got, err := epay.MoneyToCents(input)
		if err != nil || got != want {
			t.Fatalf("MoneyToCents(%q) = %d, %v; want %d", input, got, err, want)
		}
	}
	for _, input := range []string{"0", "0.00", "0.0", "1.001", "1e2", "-1", "NaN", " 1.00", "1.", ".5", "01.00", "1.000", "+1.00", "1,00", "9999999999.99"} {
		if got, err := epay.MoneyToCents(input); err == nil {
			t.Fatalf("MoneyToCents(%q) = %d, want error", input, got)
		}
	}
	got, err := epay.MoneyFromCents(1003)
	if err != nil || got != "10.03" {
		t.Fatalf("MoneyFromCents(1003) = %q, %v", got, err)
	}
	if got, _ := epay.MoneyFromCents(0); got != "0.00" {
		t.Fatalf("MoneyFromCents(0) = %q", got)
	}
	if _, err := epay.MoneyFromCents(-1); err == nil {
		t.Fatal("negative cents accepted")
	}
	maxCents, err := epay.MoneyToCents("99999999.98")
	if err != nil || maxCents != 9_999_999_998 {
		t.Fatalf("max money = %d, %v", maxCents, err)
	}
	if _, err := epay.MoneyToCents("99999999.99"); err == nil {
		t.Fatal("over-max money accepted")
	}
	if _, err := epay.MoneyToCents("99999999999999999999999999999.99"); err == nil {
		t.Fatal("int64 overflow accepted")
	}
}

func TestTruncateNameAndOrderNo(t *testing.T) {
	name := ""
	for i := 0; i < 43; i++ {
		name += "中"
	}
	tr := epay.TruncateName(name)
	want := ""
	for i := 0; i < 42; i++ {
		want += "中"
	}
	if len(tr) != 126 || tr != want {
		t.Fatalf("truncated name = %q (%d bytes)", tr, len(tr))
	}
	if epay.TruncateName("short") != "short" {
		t.Fatal("short name changed")
	}
	ascii127 := ""
	for i := 0; i < 127; i++ {
		ascii127 += "a"
	}
	if epay.TruncateName(ascii127) != ascii127 {
		t.Fatal("127-byte ASCII name changed")
	}
	if len(epay.TruncateName(ascii127+"b")) != 127 {
		t.Fatal("128-byte ASCII name not truncated")
	}

	for _, ok := range []string{"A", "SHOP_1", "a.b-c_d", "9"} {
		if err := epay.ValidateOutTradeNo(ok); err != nil {
			t.Fatalf("ValidateOutTradeNo(%q): %v", ok, err)
		}
	}
	for _, bad := range []string{"", "-A", ".A", "中文", "A B", "A/B", "A&B"} {
		if err := epay.ValidateOutTradeNo(bad); err == nil {
			t.Fatalf("ValidateOutTradeNo(%q) accepted", bad)
		}
	}
}

func TestNotificationBuildAndVerify(t *testing.T) {
	priv, pub := testKeys(t)
	now := time.Unix(1793981234, 0)
	param := "0"
	order := epay.NotificationOrder{PID: "1001", TradeNo: "202611070001", OutTradeNo: "SHOP-1", Name: "商品", MoneyCents: 1000, Param: &param}
	first, err := epay.BuildNotification(order, epay.ProtocolV2, "", priv, now)
	if err != nil {
		t.Fatalf("BuildNotification: %v", err)
	}
	if first["money"] != "10.00" {
		t.Fatalf("money = %q, want original price 10.00", first["money"])
	}
	if len(first["sign"]) == 0 {
		t.Fatal("missing signature")
	}
	if err := epay.ValidateNotificationFields(first); err != nil {
		t.Fatalf("generated notification not whitelisted: %v", err)
	}
	res, err := epay.VerifyNotify(first, epay.ProtocolV2, "", pub, now, &epay.NotifyExpectation{PID: "1001", OutTradeNo: "SHOP-1", MoneyCents: 1000})
	if err != nil {
		t.Fatalf("VerifyNotify: %v", err)
	}
	if res.MoneyCents != 1000 || res.TradeNo != "202611070001" {
		t.Fatalf("unexpected result: %+v", res)
	}
	retry, err := epay.BuildNotification(order, epay.ProtocolV2, "", priv, now.Add(time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if retry["sign"] == first["sign"] {
		t.Fatal("V2 retry should refresh signature")
	}
	if !epay.VerifyV2(retry, pub) {
		t.Fatal("retry signature invalid")
	}
	if _, err := epay.VerifyNotify(first, epay.ProtocolV2, "", pub, now, &epay.NotifyExpectation{MoneyCents: 1001}); err == nil {
		t.Fatal("money mismatch accepted")
	}
	if _, err := epay.VerifyNotify(first, epay.ProtocolV2, "", pub, now, &epay.NotifyExpectation{PID: "9"}); err == nil {
		t.Fatal("pid mismatch accepted")
	}
	tampered := epay.Params{}
	for k, v := range first {
		tampered[k] = v
	}
	tampered["money"] = "10.01"
	if _, err := epay.VerifyNotify(tampered, epay.ProtocolV2, "", pub, now, nil); err == nil {
		t.Fatal("tampered notification accepted")
	}
	extra := epay.Params{}
	for k, v := range first {
		extra[k] = v
	}
	extra["unexpected"] = "1"
	_, err = epay.VerifyNotify(extra, epay.ProtocolV2, "", pub, now, nil)
	wantCode(t, err, epay.CodeInvalidParameters)
	_, err = epay.VerifyNotify(first, epay.ProtocolV2, "", pub, now.Add(301*time.Second), nil)
	wantCode(t, err, epay.CodeInvalidTimestamp)

	v1, err := epay.BuildNotification(order, epay.ProtocolV1, "secret", nil, now)
	if err != nil {
		t.Fatalf("V1 build: %v", err)
	}
	if v1["sign_type"] != "MD5" || !epay.VerifyV1(v1, "secret") {
		t.Fatalf("V1 notification invalid: %#v", v1)
	}
	if _, err := epay.VerifyNotify(v1, epay.ProtocolV1, "secret", nil, now, &epay.NotifyExpectation{PID: "1001", OutTradeNo: "SHOP-1", MoneyCents: 1000}); err != nil {
		t.Fatalf("V1 verify notify: %v", err)
	}
	if _, err := epay.VerifyNotify(v1, epay.ProtocolV1, "wrong", nil, now, nil); err == nil {
		t.Fatal("V1 verify with wrong key accepted")
	}
}

func TestAckAndCallbackURL(t *testing.T) {
	for _, status := range []int{200, 201, 204, 299} {
		if !epay.SuccessAck(status, []byte(" success\n")) {
			t.Fatalf("status %d should ack", status)
		}
	}
	for _, body := range []string{"SUCCESS", "successx", `{"success":true}`} {
		if epay.SuccessAck(200, []byte(body)) {
			t.Fatalf("body %q should not ack", body)
		}
	}
	if epay.SuccessAck(302, []byte("success")) {
		t.Fatal("302 should not ack")
	}

	if err := epay.ValidateCallbackURL("https://shop.example/notify", ""); err != nil {
		t.Fatalf("valid callback rejected: %v", err)
	}
	if err := epay.ValidateCallbackURL("https://shop.example/notify?a=1&b=2", ""); err != nil {
		t.Fatalf("valid callback query rejected: %v", err)
	}
	if err := epay.ValidateCallbackURL("https://shop.example/notify?out_trade_no=A-1", "A-1"); err != nil {
		t.Fatalf("matching out_trade_no rejected: %v", err)
	}
	for _, bad := range []string{
		"",
		"ftp://shop.example/notify",
		"https://shop.example/notify#frag",
		" https://shop.example/notify",
		"https://shop.example/a&b",
		"https://shop.example/notify?a=1&",
		"https://shop.example/notify?a=1&&b=2",
		"https://shop.example/notify?money=9.00",
		"https://shop.example/notify?tracking.id=1",
		"https://shop.example/notify?a=1&out_trade_no=OTHER",
	} {
		if err := epay.ValidateCallbackURL(bad, "A-1"); err == nil {
			t.Fatalf("ValidateCallbackURL(%q) accepted", bad)
		}
	}
}

func TestRSAParseAndBase64Forms(t *testing.T) {
	priv, _ := testKeys(t)
	derPriv := x509.MarshalPKCS1PrivateKey(priv)
	pemPriv := "-----BEGIN RSA PRIVATE KEY-----\n" + base64.StdEncoding.EncodeToString(derPriv) + "\n-----END RSA PRIVATE KEY-----"
	parsed, err := epay.ParseRSAPrivateKey(pemPriv)
	if err != nil {
		t.Fatalf("ParseRSAPrivateKey PEM: %v", err)
	}
	if parsed.N.Cmp(priv.N) != 0 {
		t.Fatal("parsed key mismatch")
	}
	pkcs8DER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := epay.ParseRSAPrivateKey(base64.StdEncoding.EncodeToString(pkcs8DER)); err != nil {
		t.Fatalf("ParseRSAPrivateKey single-line: %v", err)
	}
	if _, err := epay.ParseRSAPrivateKey("not-a-key"); err == nil {
		t.Fatal("invalid key accepted")
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := "-----BEGIN PUBLIC KEY-----\n" + base64.StdEncoding.EncodeToString(pubDER) + "\n-----END PUBLIC KEY-----"
	if _, err := epay.ParseRSAPublicKey(pubPEM); err != nil {
		t.Fatalf("ParseRSAPublicKey PEM: %v", err)
	}
	if _, err := epay.ParseRSAPublicKey(base64.StdEncoding.EncodeToString(pubDER)); err != nil {
		t.Fatalf("ParseRSAPublicKey single-line: %v", err)
	}
	if _, err := epay.ParseRSAPublicKey("bad"); err == nil {
		t.Fatal("invalid public key accepted")
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Skip("cannot generate 1024-bit key in this environment")
	}
	smallDER := x509.MarshalPKCS1PrivateKey(small)
	smallPEM := "-----BEGIN RSA PRIVATE KEY-----\n" + base64.StdEncoding.EncodeToString(smallDER) + "\n-----END RSA PRIVATE KEY-----"
	if _, err := epay.ParseRSAPrivateKey(smallPEM); err == nil {
		t.Fatal("1024-bit key accepted")
	}
}

func TestWhitelistAndValidation(t *testing.T) {
	if err := epay.ValidateCreateFields(epay.Params{"pid": "1", "money": "1.00", "name": "x"}); err != nil {
		t.Fatalf("create whitelist rejected valid fields: %v", err)
	}
	wantCode(t, epay.ValidateCreateFields(epay.Params{"evil": "1"}), epay.CodeInvalidParameters)
	if !epay.IsNotificationField("trade_status") || epay.IsNotificationField("evil") || !epay.IsCreateField("out_trade_no") {
		t.Fatal("field helpers wrong")
	}
	if err := epay.ValidateCreate(epay.Params{"out_trade_no": "A-1", "money": "1.00", "name": "商品", "param": "ok"}); err != nil {
		t.Fatalf("ValidateCreate: %v", err)
	}
	wantCode(t, epay.ValidateCreate(epay.Params{"out_trade_no": "A-1", "money": "0", "name": "商品"}), epay.CodeInvalidMoney)
	wantCode(t, epay.ValidateCreate(epay.Params{"out_trade_no": "A-1", "money": "1.00", "name": " \t\u3000"}), epay.CodeMissingParameter)
	wantCode(t, epay.ValidateCreate(epay.Params{"out_trade_no": "A-1", "money": "1.00", "name": "bad\x00name"}), epay.CodeInvalidParameter)
	wantCode(t, epay.ValidateCreate(epay.Params{"out_trade_no": "A-1", "money": "1.00", "name": "bad\x85name"}), epay.CodeInvalidParameter)
	wantCode(t, epay.ValidateCreate(epay.Params{"out_trade_no": "A-1", "money": "1.00", "name": string([]byte{0xff})}), epay.CodeInvalidParameter)
	// TruncateName never emits invalid UTF-8 and preserves full code points.
	invalid := "a" + string([]byte{0xff}) + "b"
	truncatedInvalid := epay.TruncateName(invalid)
	if !utf8.ValidString(truncatedInvalid) || truncatedInvalid != "a\ufffdb" {
		t.Fatalf("TruncateName(invalid) = %q", truncatedInvalid)
	}
	wantCode(t, epay.ValidateParam("bad\x00param"), epay.CodeInvalidParameter)
	if err := epay.ValidateParam("ok"); err != nil {
		t.Fatalf("ValidateParam ok: %v", err)
	}
}
