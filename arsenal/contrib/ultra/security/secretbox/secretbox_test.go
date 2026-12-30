package secretbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSealOpenRoundTrip(t *testing.T) {
	box, err := LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal("misp-api-key-123")
	if err != nil {
		t.Fatal(err)
	}
	if !IsSealed(sealed) || strings.Contains(sealed, "misp-api-key-123") {
		t.Fatalf("sealed value leaked plaintext: %q", sealed)
	}
	got, err := box.Open(sealed)
	if err != nil || got != "misp-api-key-123" {
		t.Fatalf("open = %q err=%v", got, err)
	}
	// Sealing twice must not double-encrypt.
	again, err := box.Seal(sealed)
	if err != nil || again != sealed {
		t.Fatalf("re-seal changed value: %v", err)
	}
}

func TestLegacyPlaintextPassesThrough(t *testing.T) {
	box, err := LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := box.Open("legacy-plain-key"); err != nil || got != "legacy-plain-key" {
		t.Fatalf("legacy passthrough = %q err=%v", got, err)
	}
	var nilBox *Box
	if got, err := nilBox.Seal("x"); err != nil || got != "x" {
		t.Fatalf("nil box seal = %q err=%v", got, err)
	}
}

func TestTamperedValueIsRejected(t *testing.T) {
	box, err := LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := box.Seal("secret")
	if err != nil {
		t.Fatal(err)
	}
	tampered := sealed[:len(sealed)-2] + "AA"
	if _, err := box.Open(tampered); err == nil {
		t.Fatal("tampered ciphertext must not open")
	}
	other, err := LoadOrCreateKey(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(sealed); err == nil {
		t.Fatal("a different key must not open the value")
	}
}

func TestKeyFileIsStableAndPrivate(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadOrCreateKey(dir); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(filepath.Join(dir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("key permissions = %o, want 600", st.Mode().Perm())
	}
	first, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateKey(dir); err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile(filepath.Join(dir, keyFile))
	if err != nil {
		t.Fatal(err)
	}
	if string(first) != string(second) {
		t.Fatal("key must not rotate on reload")
	}
}
