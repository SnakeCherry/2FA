package main

import (
	"encoding/base32"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
)

func TestReadSecret(t *testing.T) {
	for _, tc := range []struct {
		name, content, want string
	}{
		{"plain", "# comment\nTOTP_SECRET=TEST\n", "TEST"},
		{"quoted", "TOTP_SECRET=\"TEST\"\n", "TEST"},
		{"padded", "TOTP_SECRET=MY======\n", "MY======"},
		{"empty", "TOTP_SECRET=\n", ""},
		{"missing", "OTHER_KEY=TEST\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".env")
			if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			got, err := readSecret(path)
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("unexpected result: %q, %v", got, err)
			}
		})
	}
	if _, err := readSecret(filepath.Join(t.TempDir(), ".env")); err == nil {
		t.Fatal("expected an error for a missing .env file")
	}
}

func TestTOTP(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// Public RFC 6238 SHA-1 test vector, not an account secret.
	secret := base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	decoded, err := decodeSecret(secret, logger)
	if err != nil {
		t.Fatal(err)
	}
	if got := singleTOTPCode(decoded, 64, 59/30, 8, logger); got != "94287082" {
		t.Fatalf("unexpected TOTP: %s", got)
	}
	if _, err := decodeSecret("INVALID!", logger); err == nil {
		t.Fatal("expected an error for an invalid secret")
	}
	if got, err := decodeSecret("my", logger); err != nil || string(got) != "f" {
		t.Fatal("expected unpadded lowercase Base32 to decode")
	}
}
