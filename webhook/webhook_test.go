package webhook_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jixoai/pay-kit/testkit"
	"github.com/jixoai/pay-kit/webhook"
)

func vector(t *testing.T) (testkit.WebhookVector, []byte, []byte) {
	t.Helper()
	b := testkit.MustVectors(t)
	secret, err := b.Webhook.SecretBytes()
	if err != nil {
		t.Fatalf("secret: %v", err)
	}
	body, err := b.Webhook.BodyBytes()
	if err != nil {
		t.Fatalf("body: %v", err)
	}
	return b.Webhook, secret, body
}

func headersFrom(v testkit.WebhookVector) webhook.Headers {
	return webhook.Headers{
		Version:    "1",
		KeyID:      v.KeyID,
		Timestamp:  "2000000000123",
		DeliveryID: v.DeliveryID,
		EventID:    v.EventID,
		Attempt:    "3",
		Signature:  v.Signature,
	}
}

func mustCode(t *testing.T, err error, code webhook.ErrorCode) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected %s, got nil", code)
	}
	var we *webhook.Error
	if !errors.As(err, &we) {
		t.Fatalf("expected *webhook.Error, got %T: %v", err, err)
	}
	if we.Code != code {
		t.Fatalf("got code %s, want %s (%v)", we.Code, code, err)
	}
}

func TestVectorSignatureAndVerify(t *testing.T) {
	v, secret, body := vector(t)
	sig, err := webhook.Sign(secret, v.KeyID, v.Timestamp, v.DeliveryID, v.EventID, v.Attempt, body)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	testkit.RequireEqual(t, "signature", sig, v.Signature)

	now := time.UnixMilli(v.Timestamp)
	verified, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: headersFrom(v), Body: body}, webhook.WithVerificationTime(now))
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	testkit.RequireEqual(t, "key", verified.KeyID, v.KeyID)
	testkit.RequireEqual(t, "delivery", verified.DeliveryID, v.DeliveryID)
	testkit.RequireEqual(t, "event", verified.EventID, v.EventID)
	if verified.Timestamp != v.Timestamp || verified.Attempt != v.Attempt {
		t.Fatalf("unexpected timestamp/attempt: %+v", verified)
	}
	testkit.RequireEqual(t, "body sha256", verified.BodySHA256, v.BodySHA256)

	canonical, err := testkit.WebhookCanonicalText(v)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(canonical, v.BodySHA256) {
		t.Fatal("canonical text missing digest")
	}

	// The header helper extracts the same values from a case-insensitive map.
	h := webhook.HeadersFromMap(map[string]string{
		strings.ToLower(webhook.HeaderVersion):    "1",
		strings.ToLower(webhook.HeaderKeyID):      v.KeyID,
		strings.ToLower(webhook.HeaderTimestamp):  "2000000000123",
		strings.ToLower(webhook.HeaderDeliveryID): v.DeliveryID,
		strings.ToLower(webhook.HeaderEventID):    v.EventID,
		strings.ToLower(webhook.HeaderAttempt):    "3",
		strings.ToLower(webhook.HeaderSignature):  v.Signature,
	})
	if _, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: h, Body: body}, webhook.WithVerificationTime(now)); err != nil {
		t.Fatalf("verify from map: %v", err)
	}
	// Signer helper matches too.
	signer := webhook.Signer{KeyID: v.KeyID, Secret: secret}
	sig2, err := signer.Sign(v.Timestamp, v.DeliveryID, v.EventID, v.Attempt, body)
	if err != nil || sig2 != v.Signature {
		t.Fatalf("Signer.Sign = %q, %v", sig2, err)
	}
}

func TestTamperingFails(t *testing.T) {
	v, secret, body := vector(t)
	now := time.UnixMilli(v.Timestamp)
	valid := headersFrom(v)
	cases := []struct {
		name    string
		headers webhook.Headers
		body    []byte
		secret  []byte
		code    webhook.ErrorCode
	}{
		{"body", valid, append(append([]byte(nil), body...), ' '), secret, webhook.CodeInvalidSignature},
		{"key id", func() webhook.Headers { h := valid; h.KeyID = "c45fbe13-bb39-4d31-a8b4-708bfe8fd9c4"; return h }(), body, secret, webhook.CodeInvalidSignature},
		{"timestamp", func() webhook.Headers { h := valid; h.Timestamp = "2000000000124"; return h }(), body, secret, webhook.CodeInvalidSignature},
		{"delivery", func() webhook.Headers { h := valid; h.DeliveryID = "c9b3f2e7-5e8e-4ebd-b8e3-bf45c613eacc"; return h }(), body, secret, webhook.CodeInvalidSignature},
		{"event", func() webhook.Headers { h := valid; h.EventID = "8c5fa229-bd49-482d-a40e-52f475fefcc1"; return h }(), body, secret, webhook.CodeInvalidSignature},
		{"attempt", func() webhook.Headers { h := valid; h.Attempt = "4"; return h }(), body, secret, webhook.CodeInvalidSignature},
		{"signature", func() webhook.Headers { h := valid; h.Signature = "v1=" + strings.Repeat("0", 64); return h }(), body, secret, webhook.CodeInvalidSignature},
		{"wrong secret", valid, body, bytes.Repeat([]byte{0x22}, 32), webhook.CodeInvalidSignature},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := webhook.Verify(webhook.VerifyInput{Secret: c.secret, Headers: c.headers, Body: c.body}, webhook.WithVerificationTime(now))
			mustCode(t, err, c.code)
			var we *webhook.Error
			if errors.As(err, &we) && we.Category() != webhook.CategorySignature {
				t.Fatalf("category = %s", we.Category())
			}
		})
	}
}

func TestVersionAndFormatErrors(t *testing.T) {
	v, secret, body := vector(t)
	now := time.UnixMilli(v.Timestamp)
	base := headersFrom(v)
	check := func(name string, h webhook.Headers, code webhook.ErrorCode) {
		t.Run(name, func(t *testing.T) {
			_, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: h, Body: body}, webhook.WithVerificationTime(now))
			mustCode(t, err, code)
		})
	}
	check("version", func() webhook.Headers { h := base; h.Version = "2"; return h }(), webhook.CodeInvalidVersion)
	check("key id upper", func() webhook.Headers { h := base; h.KeyID = strings.ToUpper(v.KeyID); return h }(), webhook.CodeInvalidKeyID)
	check("key id short", func() webhook.Headers { h := base; h.KeyID = "abc"; return h }(), webhook.CodeInvalidKeyID)
	check("delivery id not v4", func() webhook.Headers { h := base; h.DeliveryID = "c9b3f2e7-5e8e-1ebd-b8e3-bf45c613eacb"; return h }(), webhook.CodeInvalidDeliveryID)
	check("event id variant", func() webhook.Headers { h := base; h.EventID = "8c5fa229-bd49-482d-c40e-52f475fefcc0"; return h }(), webhook.CodeInvalidEventID)
	check("timestamp leading zero", func() webhook.Headers { h := base; h.Timestamp = "02000000000123"; return h }(), webhook.CodeInvalidTimestamp)
	check("timestamp negative", func() webhook.Headers { h := base; h.Timestamp = "-1"; return h }(), webhook.CodeInvalidTimestamp)
	check("timestamp empty", func() webhook.Headers { h := base; h.Timestamp = ""; return h }(), webhook.CodeInvalidTimestamp)
	check("attempt zero", func() webhook.Headers { h := base; h.Attempt = "0"; return h }(), webhook.CodeInvalidAttempt)
	check("attempt leading zero", func() webhook.Headers { h := base; h.Attempt = "03"; return h }(), webhook.CodeInvalidAttempt)
	check("signature no prefix", func() webhook.Headers { h := base; h.Signature = strings.TrimPrefix(v.Signature, "v1="); return h }(), webhook.CodeInvalidSignature)
	check("signature upper", func() webhook.Headers { h := base; h.Signature = strings.ToUpper(v.Signature); return h }(), webhook.CodeInvalidSignature)
	check("signature short", func() webhook.Headers { h := base; h.Signature = "v1=abc"; return h }(), webhook.CodeInvalidSignature)

	if _, err := webhook.Sign(make([]byte, 31), v.KeyID, v.Timestamp, v.DeliveryID, v.EventID, v.Attempt, body); err == nil {
		t.Fatal("short secret should fail")
	} else {
		mustCode(t, err, webhook.CodeInvalidSecret)
	}
	if _, err := webhook.Sign(secret, v.KeyID, v.Timestamp, v.DeliveryID, v.EventID, 0, body); err == nil {
		t.Fatal("attempt 0 should fail")
	} else {
		mustCode(t, err, webhook.CodeInvalidAttempt)
	}
	if _, err := webhook.Sign(secret, v.KeyID, -1, v.DeliveryID, v.EventID, v.Attempt, body); err == nil {
		t.Fatal("negative timestamp should fail")
	} else {
		mustCode(t, err, webhook.CodeInvalidTimestamp)
	}
}

func TestClockWindow(t *testing.T) {
	v, secret, body := vector(t)
	base := time.UnixMilli(v.Timestamp)
	for _, offset := range []int64{-300000, 0, 300000} {
		h := headersFrom(v)
		auth, err := webhook.Sign(secret, v.KeyID, v.Timestamp+offset, v.DeliveryID, v.EventID, v.Attempt, body)
		if err != nil {
			t.Fatal(err)
		}
		h.Timestamp = itoa(v.Timestamp + offset)
		h.Signature = auth
		if _, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: h, Body: body}, webhook.WithVerificationTime(base)); err != nil {
			t.Fatalf("offset %d should pass: %v", offset, err)
		}
	}
	for _, offset := range []int64{-300001, 300001} {
		h := headersFrom(v)
		sig, err := webhook.Sign(secret, v.KeyID, v.Timestamp+offset, v.DeliveryID, v.EventID, v.Attempt, body)
		if err != nil {
			t.Fatal(err)
		}
		h.Timestamp = itoa(v.Timestamp + offset)
		h.Signature = sig
		_, err = webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: h, Body: body}, webhook.WithVerificationTime(base))
		mustCode(t, err, webhook.CodeTimestampOutOfRange)
	}
	// Stricter window
	h := headersFrom(v)
	sig, _ := webhook.Sign(secret, v.KeyID, v.Timestamp-61000, v.DeliveryID, v.EventID, v.Attempt, body)
	h.Timestamp = itoa(v.Timestamp - 61000)
	h.Signature = sig
	_, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: h, Body: body}, webhook.WithVerificationTime(base), webhook.RequireClockSkew(time.Minute))
	mustCode(t, err, webhook.CodeTimestampOutOfRange)
	_, err = webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: headersFrom(v), Body: body}, webhook.WithVerificationTime(base), webhook.RequireClockSkew(301*time.Second))
	mustCode(t, err, webhook.CodeInvalidVerificationClock)
	_, err = webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: headersFrom(v), Body: body}, webhook.WithVerificationTime(time.Time{}))
	mustCode(t, err, webhook.CodeInvalidVerificationClock)
}

func TestVerifierKeyRotation(t *testing.T) {
	v, secret, body := vector(t)
	now := time.UnixMilli(v.Timestamp)
	other := bytes.Repeat([]byte{0x33}, 32)
	verifier := webhook.Verifier{
		Secrets: map[string][]byte{v.KeyID: secret, "c45fbe13-bb39-4d31-a8b4-708bfe8fd9c4": other},
		Now:     func() time.Time { return now },
	}
	if _, err := verifier.Verify(headersFrom(v), body); err != nil {
		t.Fatalf("known key failed: %v", err)
	}
	unknown := headersFrom(v)
	unknown.KeyID = "c45fbe13-bb39-4d31-a8b4-708bfe8fd9c5"
	_, err := verifier.Verify(unknown, body)
	mustCode(t, err, webhook.CodeUnknownKeyID)
}

func TestVerifierRequiresMinimumSecretLength(t *testing.T) {
	v, secret, body := vector(t)
	now := time.UnixMilli(v.Timestamp)
	for _, c := range []struct {
		name   string
		secret []byte
	}{
		{"nil", nil},
		{"empty", []byte{}},
		{"one byte", []byte{0x01}},
		{"31 bytes", bytes.Repeat([]byte{0x11}, 31)},
	} {
		t.Run(c.name, func(t *testing.T) {
			verifier := webhook.Verifier{
				Secrets: map[string][]byte{v.KeyID: c.secret},
				Now:     func() time.Time { return now },
			}
			_, err := verifier.Verify(headersFrom(v), body)
			mustCode(t, err, webhook.CodeInvalidSecret)
		})
	}
	verifier := webhook.Verifier{
		Secrets: map[string][]byte{v.KeyID: secret},
		Now:     func() time.Time { return now },
	}
	if _, err := verifier.Verify(headersFrom(v), body); err != nil {
		t.Fatalf("32-byte secret should verify: %v", err)
	}
}

func TestTimestampRangeAndOverflowBoundaries(t *testing.T) {
	v, secret, body := vector(t)
	// Sign refuses zero and out-of-range millisecond timestamps.
	if _, err := webhook.Sign(secret, v.KeyID, 0, v.DeliveryID, v.EventID, v.Attempt, body); err == nil {
		t.Fatal("timestamp 0 should be rejected")
	} else {
		mustCode(t, err, webhook.CodeInvalidTimestamp)
	}
	if _, err := webhook.Sign(secret, v.KeyID, webhook.MaxTimestampMs+1, v.DeliveryID, v.EventID, v.Attempt, body); err == nil {
		t.Fatal("timestamp above MaxTimestampMs should be rejected")
	} else {
		mustCode(t, err, webhook.CodeInvalidTimestamp)
	}
	if _, err := webhook.Sign(secret, v.KeyID, webhook.MinTimestampMs, v.DeliveryID, v.EventID, v.Attempt, body); err != nil {
		t.Fatalf("minimum timestamp should sign: %v", err)
	}
	if _, err := webhook.Sign(secret, v.KeyID, v.Timestamp, v.DeliveryID, v.EventID, webhook.MaxAttempt+1, body); err == nil {
		t.Fatal("attempt above MaxAttempt should be rejected")
	} else {
		mustCode(t, err, webhook.CodeInvalidAttempt)
	}

	// MaxInt64 timestamp paired with negative verification clocks must be
	// rejected without int64 overflow bypass.
	for _, now := range []time.Time{
		time.Unix(-1, 0),
		time.Unix(-1<<62, 0),
	} {
		h := headersFrom(v)
		h.Timestamp = "9223372036854775807"
		_, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: h, Body: body}, webhook.WithVerificationTime(now))
		if err == nil {
			t.Fatalf("MaxInt64 timestamp with now=%v verified", now)
		}
		var we *webhook.Error
		if !errors.As(err, &we) {
			t.Fatalf("expected *webhook.Error, got %T: %v", err, err)
		}
		if we.Code != webhook.CodeInvalidTimestamp && we.Code != webhook.CodeInvalidVerificationClock {
			t.Fatalf("unexpected code for now=%v: %s", now, we.Code)
		}
	}
	// A verification clock below the Unix epoch is rejected as a clock error
	// rather than treated as a large positive difference.
	h := headersFrom(v)
	_, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: h, Body: body}, webhook.WithVerificationTime(time.Unix(-1, 0)))
	mustCode(t, err, webhook.CodeInvalidVerificationClock)
	// Normal boundary of the accepted clock window still passes.
	verified, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: headersFrom(v), Body: body}, webhook.WithVerificationTime(time.UnixMilli(v.Timestamp)))
	if err != nil {
		t.Fatalf("boundary verify: %v", err)
	}
	if verified.Timestamp != v.Timestamp {
		t.Fatalf("timestamp = %d", verified.Timestamp)
	}
}

func TestAckEncodeDecodeStrict(t *testing.T) {
	const eventID = "8c5fa229-bd49-482d-a40e-52f475fefcc0"
	const deliveryID = "c9b3f2e7-5e8e-4ebd-b8e3-bf45c613eacb"
	ack, err := webhook.NewAck(eventID, deliveryID)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := webhook.EncodeAck(ack)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"8c5fa229-bd49-482d-a40e-52f475fefcc0","delivery_id":"c9b3f2e7-5e8e-4ebd-b8e3-bf45c613eacb"}`
	testkit.RequireEqual(t, "ack json", string(encoded), want)
	if webhook.AckContentType != "application/json" {
		t.Fatalf("content type = %q", webhook.AckContentType)
	}
	decoded, err := webhook.DecodeAck(encoded)
	if err != nil {
		t.Fatalf("DecodeAck: %v", err)
	}
	if decoded != ack {
		t.Fatalf("round trip mismatch: %+v", decoded)
	}

	invalid := []string{
		`{"schema":"perpay:webhook-ack:v1","ack":false,"event_id":"` + eventID + `","delivery_id":"` + deliveryID + `"}`,
		`{"schema":"perpay:webhook-ack:v2","ack":true,"event_id":"` + eventID + `","delivery_id":"` + deliveryID + `"}`,
		`{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"` + eventID + `"}`,
		`{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"` + eventID + `","delivery_id":"` + deliveryID + `","extra":1}`,
		`{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"` + eventID + `","delivery_id":"` + deliveryID + `","extra":1,"extra":2}`,
		`{"schema":"perpay:webhook-ack:v1","ack":"true","event_id":"` + eventID + `","delivery_id":"` + deliveryID + `"}`,
		`{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":1,"delivery_id":"` + deliveryID + `"}`,
		`{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"` + eventID + `","delivery_id":"` + deliveryID + `"}{}`,
		`[]`,
		`null`,
		`{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"8C5FA229-BD49-482D-A40E-52F475FEFCC0","delivery_id":"` + deliveryID + `"}`,
	}
	for _, input := range invalid {
		if _, err := webhook.DecodeAck([]byte(input)); err == nil {
			t.Fatalf("DecodeAck accepted %q", input)
		}
	}
	if _, err := webhook.DecodeAck([]byte{0xff, '{'}); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	if _, err := webhook.EncodeAck(webhook.Ack{Schema: webhook.AckSchema, Ack: true, EventID: "x", DeliveryID: deliveryID}); err == nil {
		t.Fatal("invalid ACK encoded")
	}
	// Duplicate keys in a document with exactly 4 distinct keys must fail.
	dup := `{"schema":"perpay:webhook-ack:v1","schema":"perpay:webhook-ack:v1","ack":true,"event_id":"` + eventID + `","delivery_id":"` + deliveryID + `"}`
	if _, err := webhook.DecodeAck([]byte(dup)); err == nil {
		t.Fatal("duplicate key accepted")
	}
	// Malformed UUIDs are reported as INVALID_ACK uniformly.
	for _, input := range []string{
		`{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"not-a-uuid","delivery_id":"` + deliveryID + `"}`,
		`{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"` + eventID + `","delivery_id":"not-a-uuid"}`,
		`{"schema":"perpay:webhook-ack:v1","ack":true,"event_id":"` + strings.ToUpper(eventID) + `","delivery_id":"` + deliveryID + `"}`,
	} {
		_, err := webhook.DecodeAck([]byte(input))
		mustCode(t, err, webhook.CodeInvalidAck)
	}
}

func TestEventParsingAndUnknownFields(t *testing.T) {
	if !webhook.IsKnownEventType(webhook.EventPaymentConfirmed) ||
		!webhook.IsKnownEventType(webhook.EventPaymentDisputed) ||
		!webhook.IsKnownEventType(webhook.EventRefundUpdated) ||
		webhook.IsKnownEventType("SOMETHING_NEW") {
		t.Fatal("event type constants wrong")
	}
	body := []byte(`{
		"schema":"perpay:outbox-event:v2",
		"event_id":"11111111-1111-4111-8111-111111111111",
		"event_type":"PAYMENT_CONFIRMED",
		"financial_operation_id":"55555555-5555-4555-8555-555555555555",
		"order_id":"22222222-2222-4222-8222-222222222222",
		"merchant_order_no":"SHOP-1001",
		"product_name":"商品",
		"note":null,
		"requested_amount_cents":1000,
		"payable_amount_cents":1003,
		"received_amount_cents":1003,
		"currency":"CNY",
		"payment_status":"CONFIRMED",
		"payment_basis":"INFERRED",
		"refund_status":"NONE",
		"event_details":{"payment_match_id":"44444444-4444-4444-8444-444444444444","evidence_type":"AMOUNT_INFERRED"},
		"order_version":2,
		"occurred_at":1794394320000,
		"future_field":{"nested":true}
	}`)
	event, err := webhook.ParseEvent(body)
	if err != nil {
		t.Fatalf("ParseEvent: %v", err)
	}
	testkit.RequireEqual(t, "schema", event.Schema, webhook.EventSchema)
	testkit.RequireEqual(t, "type", event.EventType, webhook.EventPaymentConfirmed)
	if event.RequestedAmountCents != 1000 || event.PayableAmountCents != 1003 || event.ReceivedAmountCents != 1003 || event.OrderVersion != 2 {
		t.Fatalf("unexpected amounts: %+v", event)
	}
	if event.Note != nil {
		t.Fatalf("note should be nil: %+v", event.Note)
	}
	if _, ok := event.Unknown["future_field"]; !ok {
		t.Fatalf("unknown field not captured: %+v", event.Unknown)
	}
	if len(event.EventDetails) != 2 {
		t.Fatalf("event_details not decoded: %+v", event.EventDetails)
	}

	// Negative payable (lucky red packet discount): payable < requested is valid.
	discounted := strings.Replace(string(body), `"payable_amount_cents":1003`, `"payable_amount_cents":999`, 1)
	discounted = strings.Replace(discounted, `"received_amount_cents":1003`, `"received_amount_cents":999`, 1)
	dev, err := webhook.ParseEvent([]byte(discounted))
	if err != nil {
		t.Fatalf("ParseEvent negative tail: %v", err)
	}
	if dev.RequestedAmountCents != 1000 || dev.PayableAmountCents != 999 || dev.ReceivedAmountCents != 999 {
		t.Fatalf("unexpected discounted amounts: %+v", dev)
	}
	if _, err := webhook.ParseEvent([]byte(strings.Replace(string(body), `"payable_amount_cents":1003`, `"payable_amount_cents":0`, 1))); err == nil {
		t.Fatal("payable 0 accepted")
	}

	// A future event type parses and can be ignored by callers.
	futureType := bytes.Replace(body, []byte("PAYMENT_CONFIRMED"), []byte("SOMETHING_NEW"), 1)
	future, err := webhook.ParseEvent(futureType)
	if err != nil {
		t.Fatalf("future type should parse: %v", err)
	}
	if webhook.IsKnownEventType(future.EventType) {
		t.Fatal("future type reported as known")
	}

	bad := []string{
		strings.Replace(string(body), `"schema":"perpay:outbox-event:v2"`, `"schema":"v1"`, 1),
		strings.Replace(string(body), `"currency":"CNY"`, `"currency":"USD"`, 1),
		strings.Replace(string(body), `"event_type":"PAYMENT_CONFIRMED"`, `"event_type":""`, 1),
		strings.Replace(string(body), `"requested_amount_cents":1000`, `"requested_amount_cents":0`, 1),
		strings.Replace(string(body), `"order_version":2`, `"order_version":0`, 1),
		strings.Replace(string(body), `"occurred_at":1794394320000`, `"occurred_at":-1`, 1),
		strings.Replace(string(body), `"order_id":"22222222-2222-4222-8222-222222222222"`, `"order_id":"nope"`, 1),
		strings.Replace(string(body), `"event_id":"11111111-1111-4111-8111-111111111111"`, `"event_id":"x"`, 1),
	}
	for _, input := range bad {
		if _, err := webhook.ParseEvent([]byte(input)); err == nil {
			t.Fatalf("ParseEvent accepted invalid payload: %s", input[:min(len(input), 80)])
		}
	}
	if _, err := webhook.ParseEvent([]byte(`{"schema":"perpay:outbox-event:v2"`)); err == nil {
		t.Fatal("truncated event accepted")
	}
	// Nested duplicate keys inside event_details (or any nested object) are rejected.
	nestedDup := strings.Replace(string(body),
		`"event_details":{"payment_match_id":"44444444-4444-4444-8444-444444444444","evidence_type":"AMOUNT_INFERRED"}`,
		`"event_details":{"payment_match_id":"44444444-4444-4444-8444-444444444444","payment_match_id":"44444444-4444-4444-8444-444444444445"}`, 1)
	_, err = webhook.ParseEvent([]byte(nestedDup))
	mustCode(t, err, webhook.CodeInvalidJSON)
	arrayDup := strings.Replace(string(body),
		`"event_details":{"payment_match_id":"44444444-4444-4444-8444-444444444444","evidence_type":"AMOUNT_INFERRED"}`,
		`"event_details":{"nested":[{"a":1,"a":2}]}`, 1)
	_, err = webhook.ParseEvent([]byte(arrayDup))
	mustCode(t, err, webhook.CodeInvalidJSON)
	// Numeric fields must not be null (silently decoding to zero).
	for _, field := range []string{"requested_amount_cents", "payable_amount_cents", "received_amount_cents", "order_version", "occurred_at"} {
		var nulled string
		switch field {
		case "requested_amount_cents":
			nulled = strings.Replace(string(body), `"requested_amount_cents":1000`, `"requested_amount_cents":null`, 1)
		case "payable_amount_cents":
			nulled = strings.Replace(string(body), `"payable_amount_cents":1003`, `"payable_amount_cents":null`, 1)
		case "received_amount_cents":
			nulled = strings.Replace(string(body), `"received_amount_cents":1003`, `"received_amount_cents":null`, 1)
		case "order_version":
			nulled = strings.Replace(string(body), `"order_version":2`, `"order_version":null`, 1)
		case "occurred_at":
			nulled = strings.Replace(string(body), `"occurred_at":1794394320000`, `"occurred_at":null`, 1)
		}
		if _, err := webhook.ParseEvent([]byte(nulled)); err == nil {
			t.Fatalf("null %s accepted", field)
		} else {
			mustCode(t, err, webhook.CodeInvalidEvent)
		}
	}
}

func itoa(n int64) string {
	if n == 0 {
		return "0"
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	return string(digits)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestHeadersFromMapAmbiguityFailsClosed(t *testing.T) {
	v, secret, body := vector(t)
	now := time.UnixMilli(v.Timestamp)
	base := map[string]string{
		webhook.HeaderVersion:    "1",
		webhook.HeaderKeyID:      v.KeyID,
		webhook.HeaderTimestamp:  "2000000000123",
		webhook.HeaderDeliveryID: v.DeliveryID,
		webhook.HeaderEventID:    v.EventID,
		webhook.HeaderAttempt:    "3",
		webhook.HeaderSignature:  v.Signature,
	}
	// Same header under two casings must not resolve nondeterministically.
	dup := map[string]string{}
	for k, val := range base {
		dup[k] = val
	}
	dup["x-perpay-webhook-signature"] = v.Signature
	dup["X-PERPAY-WEBHOOK-KEY-ID"] = v.KeyID
	if _, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: webhook.HeadersFromMap(dup), Body: body}, webhook.WithVerificationTime(now)); err == nil {
		t.Fatal("conflicting header casings accepted")
	} else {
		var we *webhook.Error
		if !errors.As(err, &we) || we.Code != webhook.CodeInvalidSignature {
			// key id header is also ambiguous; any format error is fine but signature must not verify
			if !errors.As(err, &we) || we.Code != webhook.CodeInvalidKeyID {
				t.Fatalf("unexpected error: %v", err)
			}
		}
	}
	// Multi-valued headers with duplicates fail closed, single values work.
	multi := map[string][]string{}
	for k, val := range base {
		multi[k] = []string{val}
	}
	if _, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: webhook.HeadersFromValues(multi), Body: body}, webhook.WithVerificationTime(now)); err != nil {
		t.Fatalf("single-valued multi map rejected: %v", err)
	}
	multi[webhook.HeaderSignature] = []string{v.Signature, v.Signature + "x"}
	if _, err := webhook.Verify(webhook.VerifyInput{Secret: secret, Headers: webhook.HeadersFromValues(multi), Body: body}, webhook.WithVerificationTime(now)); err == nil {
		t.Fatal("duplicate header values accepted")
	}
}
