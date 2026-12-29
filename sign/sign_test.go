package sign_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jixoai/pay-kit/sign"
	"github.com/jixoai/pay-kit/testkit"
)

func vector(t *testing.T) (testkit.APIVector, []byte, []byte) {
	t.Helper()
	b := testkit.MustVectors(t)
	secret, err := b.API.SecretBytes()
	if err != nil {
		t.Fatalf("secret: %v", err)
	}
	body, err := b.API.BodyBytes()
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	return b.API, secret, body
}

func mustErrCode(t *testing.T, err error, code sign.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error %s, got nil", code)
	}
	var se *sign.Error
	if !errors.As(err, &se) {
		t.Fatalf("expected *sign.Error, got %T: %v", err, err)
	}
	if se.Code != code {
		t.Fatalf("got code %s, want %s (%v)", se.Code, code, err)
	}
}

func TestVectorCanonicalTarget(t *testing.T) {
	v, _, _ := vector(t)
	got, err := sign.CanonicalizeTarget(v.Target)
	if err != nil {
		t.Fatalf("CanonicalizeTarget: %v", err)
	}
	testkit.RequireEqual(t, "canonical target", got, v.CanonicalTarget)
	canonical, err := testkit.APICanonicalText(v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(canonical, got) {
		t.Fatal("canonical text missing canonical target")
	}
}

func TestVectorSignAndVerify(t *testing.T) {
	v, secret, body := vector(t)
	auth, err := sign.Sign(sign.SignInput{
		Secret:    secret,
		Method:    v.Method,
		Target:    v.Target,
		Body:      body,
		ClientID:  v.ClientID,
		Timestamp: v.Timestamp,
		Nonce:     v.Nonce,
	})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	testkit.RequireEqual(t, "signature", auth.Signature, v.Signature)
	testkit.RequireEqual(t, "version", auth.Version, sign.SignatureVersion)
	testkit.RequireEqual(t, "client", auth.ClientID, v.ClientID)
	testkit.RequireEqual(t, "timestamp", auth.Timestamp, v.Timestamp)
	testkit.RequireEqual(t, "nonce", auth.Nonce, v.Nonce)

	ts, _ := time.Parse(time.RFC3339, "2026-08-14T12:00:00Z")
	verified, err := sign.Verify(sign.VerifyInput{
		Secret:         secret,
		Method:         "post",
		Target:         v.Target,
		Body:           body,
		Authentication: sign.Authentication{Version: "v1", ClientID: auth.ClientID, Timestamp: auth.Timestamp, Nonce: auth.Nonce, Signature: auth.Signature},
	}, sign.WithVerificationTime(ts))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	testkit.RequireEqual(t, "verified canonical target", verified.CanonicalTarget, v.CanonicalTarget)
	sum := sha256.Sum256(body)
	testkit.RequireEqual(t, "body sha256", verified.BodySHA256, hex.EncodeToString(sum[:]))
	testkit.RequireEqual(t, "verified method", verified.Method, "POST")
	testkit.RequireEqual(t, "verified nonce", verified.Nonce, v.Nonce)
	if verified.Timestamp != int64Seconds(v.Timestamp) {
		t.Fatalf("verified timestamp = %d, want %d", verified.Timestamp, int64Seconds(v.Timestamp))
	}
}

func TestTamperingFails(t *testing.T) {
	v, secret, body := vector(t)
	auth, err := sign.Sign(sign.SignInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: v.Timestamp, Nonce: v.Nonce})
	if err != nil {
		t.Fatal(err)
	}
	ts, _ := time.Parse(time.RFC3339, "2026-08-14T12:00:00Z")
	cases := []struct {
		name  string
		input sign.VerifyInput
	}{
		{"body", sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: append(append([]byte(nil), body...), 0), Authentication: auth}},
		{"path", sign.VerifyInput{Secret: secret, Method: v.Method, Target: strings.Replace(v.Target, "/orders/", "/payments/", 1), Body: body, Authentication: auth}},
		{"query", sign.VerifyInput{Secret: secret, Method: v.Method, Target: strings.Replace(v.Target, "order_id=A-1", "order_id=A-2", 1), Body: body, Authentication: auth}},
		{"method", sign.VerifyInput{Secret: secret, Method: "PUT", Target: v.Target, Body: body, Authentication: auth}},
		{"client", sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: sign.Authentication{Version: "v1", ClientID: "client_test_02", Timestamp: auth.Timestamp, Nonce: auth.Nonce, Signature: auth.Signature}}},
		{"timestamp", sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: sign.Authentication{Version: "v1", ClientID: auth.ClientID, Timestamp: "1786708801", Nonce: auth.Nonce, Signature: auth.Signature}}},
		{"nonce", sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: sign.Authentication{Version: "v1", ClientID: auth.ClientID, Timestamp: auth.Timestamp, Nonce: "paWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaQ", Signature: auth.Signature}}},
		{"signature", sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: sign.Authentication{Version: "v1", ClientID: auth.ClientID, Timestamp: auth.Timestamp, Nonce: auth.Nonce, Signature: strings.Repeat("0", 64)}}},
		{"wrong secret", sign.VerifyInput{Secret: bytes.Repeat([]byte{0xff}, 32), Method: v.Method, Target: v.Target, Body: body, Authentication: auth}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := sign.Verify(c.input, sign.WithVerificationTime(ts))
			mustErrCode(t, err, sign.CodeInvalidSignature)
			var se *sign.Error
			if errors.As(err, &se) && (se.Category() != sign.CategorySignature) {
				t.Fatalf("category = %s, want signature", se.Category())
			}
		})
	}
}

func TestClockWindow(t *testing.T) {
	v, secret, body := vector(t)
	base, _ := time.Parse(time.RFC3339, "2026-08-14T12:00:00Z")
	ts := v.Timestamp
	build := func(offset int) sign.Authentication {
		timestamp := strconvInt(int64Seconds(ts) + int64(offset))
		auth, err := sign.Sign(sign.SignInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: timestamp, Nonce: v.Nonce})
		if err != nil {
			t.Fatal(err)
		}
		return auth
	}
	for _, offset := range []int{-300, 0, 300} {
		auth := build(offset)
		if _, err := sign.Verify(sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: auth}, sign.WithVerificationTime(base)); err != nil {
			t.Fatalf("offset %d should pass: %v", offset, err)
		}
	}
	for _, offset := range []int{-301, 301} {
		auth := build(offset)
		_, err := sign.Verify(sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: auth}, sign.WithVerificationTime(base))
		mustErrCode(t, err, sign.CodeTimestampOutOfRange)
		var se *sign.Error
		if errors.As(err, &se) && se.Category() != sign.CategoryTime {
			t.Fatalf("category = %s, want time", se.Category())
		}
	}
	// RequireClockSkew narrows the window; wider than five minutes is a config error.
	auth := build(-61)
	_, err := sign.Verify(sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: auth}, sign.WithVerificationTime(base), sign.RequireClockSkew(time.Minute))
	mustErrCode(t, err, sign.CodeTimestampOutOfRange)
	_, err = sign.Verify(sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: build(0)}, sign.WithVerificationTime(base), sign.RequireClockSkew(301*time.Second))
	mustErrCode(t, err, sign.CodeInvalidVerificationClock)
	_, err = sign.Verify(sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: build(0)}, sign.WithVerificationTime(base), sign.RequireClockSkew(1500*time.Millisecond))
	mustErrCode(t, err, sign.CodeInvalidVerificationClock)
	_, err = sign.Verify(sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: build(0)}, sign.WithVerificationTime(time.Time{}))
	mustErrCode(t, err, sign.CodeInvalidVerificationClock)
}

func TestMetadataAndFormatErrors(t *testing.T) {
	v, secret, body := vector(t)
	base, _ := time.Parse(time.RFC3339, "2026-08-14T12:00:00Z")
	expect := func(name string, input sign.SignInput, code sign.ErrorCode) {
		t.Run(name, func(t *testing.T) {
			_, err := sign.Sign(input)
			mustErrCode(t, err, code)
		})
	}
	expect("short secret", sign.SignInput{Secret: make([]byte, 31), Method: v.Method, Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: v.Timestamp, Nonce: v.Nonce}, sign.CodeInvalidSecret)
	expect("bad method", sign.SignInput{Secret: secret, Method: "PO ST", Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: v.Timestamp, Nonce: v.Nonce}, sign.CodeInvalidMethod)
	expect("bad client", sign.SignInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, ClientID: "x", Timestamp: v.Timestamp, Nonce: v.Nonce}, sign.CodeInvalidClientID)
	expect("leading zero timestamp", sign.SignInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: "01786708800", Nonce: v.Nonce}, sign.CodeInvalidTimestamp)
	expect("short timestamp", sign.SignInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: "123", Nonce: v.Nonce}, sign.CodeInvalidTimestamp)
	expect("nonce short", sign.SignInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: v.Timestamp, Nonce: "short"}, sign.CodeInvalidNonce)
	expect("nonce padded", sign.SignInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: v.Timestamp, Nonce: v.Nonce + "="}, sign.CodeInvalidNonce)
	expect("nonce non-canonical", sign.SignInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: v.Timestamp, Nonce: v.Nonce[:42] + "B"}, sign.CodeInvalidNonce)

	_, err := sign.Verify(sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: sign.Authentication{Version: "v2", ClientID: v.ClientID, Timestamp: v.Timestamp, Nonce: v.Nonce, Signature: v.Signature}}, sign.WithVerificationTime(base))
	mustErrCode(t, err, sign.CodeUnsupportedVersion)

	auth := sign.Authentication{Version: "v1", ClientID: v.ClientID, Timestamp: v.Timestamp, Nonce: v.Nonce, Signature: v.Signature}
	for _, sig := range []string{strings.ToUpper(v.Signature), v.Signature + "=", ""} {
		_, err := sign.Verify(sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: sign.Authentication{Version: "v1", ClientID: auth.ClientID, Timestamp: auth.Timestamp, Nonce: auth.Nonce, Signature: sig}}, sign.WithVerificationTime(base))
		mustErrCode(t, err, sign.CodeInvalidSignature)
	}
}

func TestCanonicalizeTargetRules(t *testing.T) {
	valid := map[string]string{
		"/":                      "/",
		"/v1/:a":                 "/v1/:a",
		"/v1/%e6%94%b6%e6%ac%be": "/v1/%E6%94%B6%E6%AC%BE",
		"/v1/orders?z=%7e&name=%e6%b5%8b%e8%af%95": "/v1/orders?name=%E6%B5%8B%E8%AF%95&z=~",
		"/v1/orders?q=a%2Bb":                       "/v1/orders?q=a%2Bb",
	}
	for input, want := range valid {
		got, err := sign.CanonicalizeTarget(input)
		if err != nil {
			t.Fatalf("CanonicalizeTarget(%q): %v", input, err)
		}
		testkit.RequireEqual(t, input, got, want)
	}

	invalid := []string{
		"",
		"//host/path",
		"v1/orders",
		"/v1/orders#frag",
		"/v1/\u6536\u6b3e",
		"/v1/%E6%94",
		"/v1/a%2Fb",
		"/v1/a%5Cb",
		"/v1/a%2fb",
		"/v1/a%3Fb",
		"/v1/a%23b",
		"/v1/a%3Ab",
		"/v1/../orders",
		"/v1/./orders",
		"/v1/orders/",
		"/v1//orders",
		"/v1/orders?",
		"/v1/orders?=1",
		"/v1/orders?a=1&",
		"/v1/orders?&a=1",
		"/v1/orders?&&",
		"/v1/orders?a=1&a=2",
		"/v1/orders?a=1&%61=2",
		"/v1/orders?a=1=2",
		"/v1/orders?name=e%CC%81",
		"/v1/orders?name=a+b",
		"/v1/orders?name=%00",
		"/v1/orders?%ff=1",
		"/v1/a%20b/c",
	}
	for _, input := range invalid {
		if got, err := sign.CanonicalizeTarget(input); err == nil {
			t.Fatalf("CanonicalizeTarget(%q) = %q, want error", input, got)
		} else {
			mustErrCode(t, err, sign.CodeInvalidTarget)
		}
	}
}

func TestCanonicalizePathReservedCharacters(t *testing.T) {
	for _, r := range "!$&'()*+,;=:@" {
		if got, err := sign.CanonicalizeTarget("/v1/a" + string(r) + "b"); err != nil || got != "/v1/a"+string(r)+"b" {
			t.Fatalf("literal %q: got %q err %v", r, got, err)
		}
		if _, err := sign.CanonicalizeTarget("/v1/a%" + strings.ToUpper(hexByte(byte(r))) + "b"); err == nil {
			t.Fatalf("encoded %q should be rejected", r)
		}
	}
}

func hexByte(b byte) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[b>>4], digits[b&0x0f]})
}

func int64Seconds(s string) int64 {
	var n int64
	for i := 0; i < len(s); i++ {
		n = n*10 + int64(s[i]-'0')
	}
	return n
}

func strconvInt(v int64) string {
	if v == 0 {
		return "0"
	}
	var bytes []byte
	for v > 0 {
		bytes = append([]byte{byte('0' + v%10)}, bytes...)
		v /= 10
	}
	return string(bytes)
}

func TestNewNonceShapeAndUniqueness(t *testing.T) {
	seen := make(map[string]struct{}, 16)
	for i := 0; i < 16; i++ {
		n, err := sign.NewNonce()
		if err != nil {
			t.Fatal(err)
		}
		if len(n) != sign.NonceLength {
			t.Fatalf("nonce length = %d", len(n))
		}
		if _, dup := seen[n]; dup {
			t.Fatal("nonce repeated")
		}
		seen[n] = struct{}{}
		// A freshly generated nonce must be accepted by Sign/Verify.
		v, secret, body := vector(t)
		ts, _ := time.Parse(time.RFC3339, "2026-08-14T12:00:00Z")
		auth, err := sign.Sign(sign.SignInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, ClientID: v.ClientID, Timestamp: v.Timestamp, Nonce: n})
		if err != nil {
			t.Fatalf("nonce rejected: %v", err)
		}
		if _, err := sign.Verify(sign.VerifyInput{Secret: secret, Method: v.Method, Target: v.Target, Body: body, Authentication: auth}, sign.WithVerificationTime(ts)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestErrorValuesAndReplayHelper(t *testing.T) {
	err := sign.ErrNonceReplayed
	var se *sign.Error
	if !errors.As(err, &se) {
		t.Fatal("expected typed error")
	}
	if se.Category() != sign.CategoryReplay {
		t.Fatalf("category = %s", se.Category())
	}
	if !errors.Is(err, sign.ErrNonceReplayed) {
		t.Fatal("errors.Is failed")
	}
	if strings.Contains(err.Error(), "paWl") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("error leaks values: %s", err.Error())
	}
}
