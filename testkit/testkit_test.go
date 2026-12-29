package testkit

import (
	"bytes"
	"encoding/hex"
	"os"
	"testing"

	"github.com/jixoai/pay-kit/internal/vectors"
)

func TestEmbeddedVectorsMatchDocs(t *testing.T) {
	for _, tc := range []struct {
		docs string
		raw  []byte
	}{
		{"../docs/vectors/perpay-signature-vectors.json", vectors.Raw()},
		{"../docs/vectors/qr-vectors.json", vectors.RawQR()},
	} {
		docs, err := os.ReadFile(tc.docs)
		if err != nil {
			t.Fatalf("read %s: %v", tc.docs, err)
		}
		if !bytes.Equal(docs, tc.raw) {
			t.Fatalf("internal/vectors copy differs from %s", tc.docs)
		}
	}
}

func TestVectorsLoadAndAreConsistent(t *testing.T) {
	bundle, err := Vectors()
	if err != nil {
		t.Fatalf("Vectors() error: %v", err)
	}
	apiSecret, err := bundle.API.SecretBytes()
	if err != nil {
		t.Fatalf("api secret: %v", err)
	}
	if len(apiSecret) != 32 {
		t.Fatalf("api secret must be 32 bytes, got %d", len(apiSecret))
	}
	t.Logf("api secret hex = %s", hex.EncodeToString(apiSecret))
	if _, err := bundle.API.BodyBytes(); err != nil {
		t.Fatalf("api body: %v", err)
	}
	if _, err := APICanonicalText(bundle.API); err != nil {
		t.Fatalf("api canonical text: %v", err)
	}
	webhookSecret, err := bundle.Webhook.SecretBytes()
	if err != nil {
		t.Fatalf("webhook secret: %v", err)
	}
	if len(webhookSecret) != 32 {
		t.Fatalf("webhook secret must be 32 bytes, got %d", len(webhookSecret))
	}
	t.Logf("webhook secret hex = %s", hex.EncodeToString(webhookSecret))
	if _, err := bundle.Webhook.BodyBytes(); err != nil {
		t.Fatalf("webhook body: %v", err)
	}
	if _, err := WebhookCanonicalText(bundle.Webhook); err != nil {
		t.Fatalf("webhook canonical text: %v", err)
	}
}

func TestDecodeSecretRejectsShortOrNonCanonical(t *testing.T) {
	for _, invalid := range []string{"", "short", "a-dHlqRZSOZUkhy3C3qNs4q3jPfB1csgao5qOlBCfI0="} {
		if _, err := DecodeSecret(invalid); err == nil {
			t.Fatalf("DecodeSecret(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestVectorsTypesAreExported(t *testing.T) {
	// The exported aliases must be usable with the frozen vector values and
	// carry the documented fields.
	bundle := MustVectors(t)
	var api APIVector = bundle.API
	var webhook WebhookVector = bundle.Webhook
	if api.Method != "POST" || api.ClientID == "" || api.Timestamp == "" || api.Nonce == "" || api.Signature == "" {
		t.Fatalf("unexpected API vector: %+v", api)
	}
	if api.CanonicalTarget == "" || api.BodySHA256 == "" || api.CanonicalUTF8 == "" {
		t.Fatalf("API vector missing canonical fields: %+v", api)
	}
	if webhook.KeyID == "" || webhook.DeliveryID == "" || webhook.EventID == "" || webhook.Signature == "" {
		t.Fatalf("unexpected webhook vector: %+v", webhook)
	}
	if webhook.Timestamp <= 0 || webhook.Attempt < 1 {
		t.Fatalf("webhook vector timestamp/attempt invalid: %+v", webhook)
	}
	// The exported helpers accept these aliases and validate the vectors.
	if _, err := APICanonicalText(api); err != nil {
		t.Fatalf("APICanonicalText: %v", err)
	}
	if _, err := WebhookCanonicalText(webhook); err != nil {
		t.Fatalf("WebhookCanonicalText: %v", err)
	}
	var typed Bundle = bundle
	if typed.API.Signature != api.Signature {
		t.Fatal("Bundle alias mismatch")
	}
	// A tampered alias value must fail canonical validation.
	broken := api
	broken.Timestamp = "1786708801"
	if _, err := APICanonicalText(broken); err == nil {
		t.Fatal("APICanonicalText accepted tampered timestamp")
	}
	brokenWebhook := webhook
	brokenWebhook.Attempt = 4
	if _, err := WebhookCanonicalText(brokenWebhook); err == nil {
		t.Fatal("WebhookCanonicalText accepted tampered attempt")
	}
}
