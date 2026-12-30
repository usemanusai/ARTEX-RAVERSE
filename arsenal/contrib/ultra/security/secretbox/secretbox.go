// Package secretbox encrypts credentials that must be stored in the database.
// It is deliberately small: one AES-256-GCM key on disk, one string in, one
// string out. A stored value is self-describing ("enc:v1:<base64>"), so a row
// written before encryption was enabled still reads back as plaintext and is
// upgraded the next time it is written.
package secretbox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	prefix     = "enc:v1:"
	keyFile    = "secret.key"
	keyBytes   = 32
	maxSealLen = 8 << 10
)

// Box seals and opens short secrets. A nil *Box is valid and passes values
// through unchanged, which keeps tests and pre-encryption databases working.
type Box struct {
	aead cipher.AEAD
}

// LoadOrCreateKey reads a 32-byte key from dir/secret.key, creating it with
// 0600 permissions when missing. The file is deliberately kept outside the
// database: a dump of the DB alone must not reveal the credentials.
func LoadOrCreateKey(dir string) (*Box, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("secret key directory is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create key directory: %w", err)
	}
	path := filepath.Join(dir, keyFile)
	key, err := os.ReadFile(path)
	if err == nil && len(key) == keyBytes {
		return newBox(key)
	}
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read secret key: %w", err)
	}
	if err == nil {
		// Present but the wrong length: refuse rather than silently rotate and
		// make every stored credential unreadable.
		return nil, fmt.Errorf("secret key %s must be exactly %d bytes", path, keyBytes)
	}
	key = make([]byte, keyBytes)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate secret key: %w", err)
	}
	if err := os.WriteFile(path, key, 0o600); err != nil {
		return nil, fmt.Errorf("write secret key: %w", err)
	}
	return newBox(key)
}

func newBox(key []byte) (*Box, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Box{aead: aead}, nil
}

// IsSealed reports whether a stored value is already ciphertext.
func IsSealed(value string) bool { return strings.HasPrefix(value, prefix) }

// Seal encrypts plaintext. Empty input stays empty, and an already-sealed value
// is returned unchanged so a retry cannot double-encrypt.
func (b *Box) Seal(plaintext string) (string, error) {
	if b == nil || plaintext == "" || IsSealed(plaintext) {
		return plaintext, nil
	}
	if len(plaintext) > maxSealLen {
		return "", fmt.Errorf("secret exceeds %d bytes", maxSealLen)
	}
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	sealed := b.aead.Seal(nonce, nonce, []byte(plaintext), nil)
	return prefix + base64.RawURLEncoding.EncodeToString(sealed), nil
}

// Open decrypts a stored value. Plaintext (legacy) values pass through
// unchanged. A value that looks sealed but fails authentication is an error:
// silently returning it would hand the caller ciphertext as a credential.
func (b *Box) Open(stored string) (string, error) {
	if stored == "" || !IsSealed(stored) {
		return stored, nil
	}
	if b == nil {
		return "", errors.New("secret is encrypted but no secret key is loaded")
	}
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(stored, prefix))
	if err != nil {
		return "", fmt.Errorf("decode secret: %w", err)
	}
	if len(raw) < b.aead.NonceSize() {
		return "", errors.New("secret is truncated")
	}
	nonce, ciphertext := raw[:b.aead.NonceSize()], raw[b.aead.NonceSize():]
	plain, err := b.aead.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", errors.New("secret failed authentication (wrong key or tampered value)")
	}
	return string(plain), nil
}
