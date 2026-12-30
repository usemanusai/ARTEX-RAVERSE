// Package release signs policy/rule release packages with Ed25519 so a node can
// verify that a package it is about to load came from this instance and was not
// modified in transit.
package release

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Payload is what gets signed. It deliberately contains only the release's
// identity and the human-reviewed fields; no secrets and no machine state.
type Payload struct {
	ProposalID    int64  `json:"proposal_id"`
	FindingID     int64  `json:"finding_id"`
	Version       int    `json:"version"`
	ChangeSummary string `json:"change_summary"`
	TestPlan      string `json:"test_plan"`
	RollbackPlan  string `json:"rollback_plan"`
	CreatedAt     string `json:"created_at"`
	// Rules is the active detection-rule snapshot a node installs. It is
	// omitted when empty so payloads signed before snapshots existed keep
	// verifying byte-for-byte.
	Rules []RuleSnapshot `json:"rules,omitempty"`
	// Policies is the enabled tool-call policy bundle. A node installs these
	// alongside the rules, so the signed release describes the whole enforced
	// posture rather than only its detection content.
	Policies []PolicySnapshot `json:"policies,omitempty"`
	// AssetPolicies is the enabled target allow/block list (domains, IPs, URLs,
	// CIDRs). It is separate from Policies because it is matched against the
	// target asset, not the tool call.
	AssetPolicies []AssetPolicySnapshot `json:"asset_policies,omitempty"`
	// NextPublicKey is the key the next release will be signed with. Including
	// it lets a node pin the successor before a rotation happens, so a later
	// package is not rejected merely because the signing key changed.
	NextPublicKey string `json:"next_public_key,omitempty"`
}

// RuleSnapshot is one immutable rule body at release time. A node writes these
// verbatim; it never re-parses or re-fetches the rule, because the signed bytes
// are the whole point.
type RuleSnapshot struct {
	RuleID      int64  `json:"rule_id"`
	ExternalID  string `json:"external_id"`
	Format      string `json:"format"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Version     int    `json:"version"`
	ContentHash string `json:"content_hash"`
	Content     string `json:"content"`
}

// PolicySnapshot is one enabled intercept rule at release time. A node applies
// these verbatim; it never re-reads the live table, because the signed bytes are
// the review record.
type PolicySnapshot struct {
	RuleID         int64  `json:"rule_id"`
	Name           string `json:"name"`
	Priority       int    `json:"priority"`
	MatchTarget    string `json:"match_target"`
	MatchType      string `json:"match_type"`
	Pattern        string `json:"pattern"`
	Action         string `json:"action"`
	Message        string `json:"message"`
	TimeoutEnabled bool   `json:"timeout_enabled"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	TimeoutAction  string `json:"timeout_action"`
}

// AssetPolicySnapshot is one enabled asset allow/block rule at release time.
type AssetPolicySnapshot struct {
	RuleID  int64  `json:"rule_id"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
	Builtin bool   `json:"builtin"`
}

// GenerateKey returns a fresh signing key pair.
func GenerateKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(nil)
}

// PublicKeyHex returns the canonical hex form used in packages and key files.
func PublicKeyHex(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

// Fingerprint is a short, stable identifier for a public key. It is only for
// display; verification always uses the full key.
func Fingerprint(pubHex string) (string, error) {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return "", errors.New("invalid public key")
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8]), nil
}

// LoadOrCreateKey reads a 32-byte seed from path, or generates one and writes it
// with owner-only permissions. A signing key that vanishes on restart would
// make every stored release unverifiable, so the key belongs on disk.
func LoadOrCreateKey(path string) (ed25519.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err == nil {
		seed, err := hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(seed) != ed25519.SeedSize {
			return nil, fmt.Errorf("signing key %s is not a %d-byte hex seed", path, ed25519.SeedSize)
		}
		return ed25519.NewKeyFromSeed(seed), nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	_, key, err := GenerateKey()
	if err != nil {
		return nil, err
	}
	if err := WriteKey(path, key); err != nil {
		return nil, err
	}
	return key, nil
}

// WriteKey stores the seed of key at path atomically with 0600 permissions.
func WriteKey(path string, key ed25519.PrivateKey) error {
	if len(key) != ed25519.PrivateKeySize {
		return errors.New("invalid private key")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	body := hex.EncodeToString(key.Seed()) + "\n"
	tmp, err := os.CreateTemp(filepath.Dir(path), ".release-key-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(body); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// LoadTrustedKeys reads one hex public key per line. Blank lines and comments
// (starting with #) are ignored, so an operator can keep notes in the keyring.
func LoadTrustedKeys(path string) ([]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := []string{}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := Fingerprint(line); err != nil {
			return nil, fmt.Errorf("keyring %s has an invalid key: %w", path, err)
		}
		out = append(out, strings.ToLower(line))
	}
	return out, nil
}

// AppendTrustedKey adds key to the keyring unless it is already present. The
// rewrite is atomic so an interrupted append cannot leave a half key behind.
func AppendTrustedKey(path, key string) error {
	key = strings.ToLower(strings.TrimSpace(key))
	if _, err := Fingerprint(key); err != nil {
		return err
	}
	keys, err := LoadTrustedKeys(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, existing := range keys {
		if existing == key {
			return nil
		}
	}
	keys = append(keys, key)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".release-keyring-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.WriteString(strings.Join(keys, "\n") + "\n"); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// Canonical returns the deterministic bytes that are hashed and signed.
func Canonical(p Payload) ([]byte, error) {
	return json.Marshal(p)
}

// Hash returns the SHA-256 of the canonical payload.
func Hash(p Payload) (string, error) {
	raw, err := Canonical(p)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Sign returns the hex-encoded signature of the canonical payload.
func Sign(key ed25519.PrivateKey, p Payload) (string, error) {
	raw, err := Canonical(p)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(ed25519.Sign(key, raw)), nil
}

// Verify checks a hex signature against a hex public key and payload.
func Verify(pubHex, sigHex string, p Payload) error {
	pub, err := hex.DecodeString(pubHex)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid public key")
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid signature")
	}
	raw, err := Canonical(p)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), raw, sig) {
		return errors.New("signature does not match the package")
	}
	return nil
}
