// Package vectors embeds the frozen PerPay signature vectors used by pay-kit
// protocol packages and tests. The JSON file is a byte-for-byte copy of
// docs/vectors/perpay-signature-vectors.json; testkit verifies they stay equal.
package vectors

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

//go:embed perpay-signature-vectors.json
var raw []byte

//go:embed qr-vectors.json
var rawQR []byte

// APIVector is the frozen native API request signature vector.
type APIVector struct {
	SecretBase64URL string `json:"secret_base64url"`
	Method          string `json:"method"`
	Target          string `json:"target"`
	ClientID        string `json:"client_id"`
	Timestamp       string `json:"timestamp"`
	Nonce           string `json:"nonce"`
	BodyUTF8        string `json:"body_utf8"`
	Signature       string `json:"signature"`
	BodyHex         string `json:"body_hex"`
	BodySHA256      string `json:"body_sha256"`
	CanonicalTarget string `json:"canonical_target"`
	CanonicalUTF8   string `json:"canonical_utf8"`
}

// WebhookVector is the frozen outbound webhook signature vector.
type WebhookVector struct {
	SecretBase64URL string `json:"secret_base64url"`
	KeyID           string `json:"key_id"`
	Timestamp       int64  `json:"timestamp"`
	DeliveryID      string `json:"delivery_id"`
	EventID         string `json:"event_id"`
	Attempt         int    `json:"attempt"`
	BodyUTF8        string `json:"body_utf8"`
	Signature       string `json:"signature"`
	BodyHex         string `json:"body_hex"`
	BodySHA256      string `json:"body_sha256"`
	CanonicalUTF8   string `json:"canonical_utf8"`
}

// Bundle groups all frozen vectors.
type Bundle struct {
	API     APIVector     `json:"api"`
	Webhook WebhookVector `json:"webhook"`
}

// Raw returns a copy of the embedded PerPay signature vector JSON.
func Raw() []byte {
	return append([]byte(nil), raw...)
}

// RawQR returns a copy of the embedded self-produced QR golden vector JSON.
func RawQR() []byte {
	return append([]byte(nil), rawQR...)
}

// Load decodes the embedded vectors.
func Load() (Bundle, error) {
	var bundle Bundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return Bundle{}, fmt.Errorf("vectors: decode embedded JSON: %w", err)
	}
	return bundle, nil
}

// DecodeSecret decodes a base64url secret and requires canonical 32-byte data.
func DecodeSecret(value string) ([]byte, error) {
	if len(value) == 0 {
		return nil, errors.New("vectors: secret is empty")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return nil, fmt.Errorf("vectors: decode secret: %w", err)
	}
	if len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, errors.New("vectors: secret must be canonical 32-byte base64url")
	}
	return decoded, nil
}

// SecretBytes decodes the API vector secret.
func (v APIVector) SecretBytes() ([]byte, error) { return DecodeSecret(v.SecretBase64URL) }

// BodyBytes decodes the API vector body and checks its consistency.
func (v APIVector) BodyBytes() ([]byte, error) {
	return decodeBody(v.BodyUTF8, v.BodyHex, v.BodySHA256)
}

// SecretBytes decodes the webhook vector secret.
func (v WebhookVector) SecretBytes() ([]byte, error) { return DecodeSecret(v.SecretBase64URL) }

// BodyBytes decodes the webhook vector body and checks its consistency.
func (v WebhookVector) BodyBytes() ([]byte, error) {
	return decodeBody(v.BodyUTF8, v.BodyHex, v.BodySHA256)
}

func decodeBody(bodyUTF8, bodyHex, bodySHA256 string) ([]byte, error) {
	body, err := hex.DecodeString(bodyHex)
	if err != nil {
		return nil, fmt.Errorf("vectors: decode body_hex: %w", err)
	}
	if hex.EncodeToString(body) != bodyHex {
		return nil, errors.New("vectors: body_hex is not canonical lowercase hex")
	}
	if !bytes.Equal(body, []byte(bodyUTF8)) {
		return nil, errors.New("vectors: body_hex disagrees with body_utf8")
	}
	sum := sha256.Sum256(body)
	if hex.EncodeToString(sum[:]) != bodySHA256 {
		return nil, errors.New("vectors: body_sha256 disagrees with body bytes")
	}
	return body, nil
}
