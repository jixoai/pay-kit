// Package testkit exposes the frozen protocol vectors and small assertion
// helpers. It is safe to import from tests and from assembly layers that want
// to self-check protocol implementations against the same oracle.
package testkit

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/jixoai/pay-kit/internal/vectors"
)

// Vector types are aliases so callers can use exported types directly.
type Bundle = vectors.Bundle
type APIVector = vectors.APIVector
type WebhookVector = vectors.WebhookVector

// Vectors returns the embedded frozen vectors.
func Vectors() (Bundle, error) {
	return vectors.Load()
}

// MustVectors returns the embedded vectors or fails the test.
func MustVectors(t testing.TB) Bundle {
	t.Helper()
	bundle, err := Vectors()
	if err != nil {
		t.Fatalf("testkit: load vectors: %v", err)
	}
	return bundle
}

// DecodeSecret decodes a base64url secret and requires exactly 32 canonical bytes.
func DecodeSecret(value string) ([]byte, error) { return vectors.DecodeSecret(value) }

// APICanonicalText reconstructs the documented 8-line signing text and checks
// it against the frozen vector's canonical_utf8.
func APICanonicalText(v APIVector) (string, error) {
	text := v.Method + "\n" + v.CanonicalTarget + "\n" + v.Timestamp + "\n" +
		v.Nonce + "\n" + v.ClientID + "\n" + v.BodySHA256
	text = "PERPAY-HMAC-SHA256\nv1\n" + text
	if text != v.CanonicalUTF8 {
		return "", errors.New("testkit: api canonical_utf8 does not match its fields")
	}
	return text, nil
}

// WebhookCanonicalText reconstructs the documented 7-line signing text and
// checks it against the frozen vector's canonical_utf8.
func WebhookCanonicalText(v WebhookVector) (string, error) {
	text := fmt.Sprintf("perpay:webhook:v1\n%s\n%d\n%s\n%s\n%d\n%s",
		v.KeyID, v.Timestamp, v.DeliveryID, v.EventID, v.Attempt, v.BodySHA256)
	if text != v.CanonicalUTF8 {
		return "", errors.New("testkit: webhook canonical_utf8 does not match its fields")
	}
	return text, nil
}

// RequireEqual fails the test unless got and want are identical.
func RequireEqual(t testing.TB, label, got, want string) {
	t.Helper()
	if got != want {
		t.Fatalf("%s: got %q, want %q", label, got, want)
	}
}

// RequireBytesEqual fails the test unless got and want are byte-identical.
func RequireBytesEqual(t testing.TB, label string, got, want []byte) {
	t.Helper()
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: got %x, want %x", label, got, want)
	}
}

// RequireError fails the test unless err is non-nil.
func RequireError(t testing.TB, label string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected an error, got nil", label)
	}
}
