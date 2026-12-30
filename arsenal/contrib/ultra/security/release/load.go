package release

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Package is the wire form a node receives. The signature covers Payload only;
// everything else is metadata the node re-derives or ignores.
type Package struct {
	Payload     json.RawMessage `json:"payload"`
	Signature   string          `json:"signature"`
	PublicKey   string          `json:"public_key"`
	PackageHash string          `json:"package_hash"`
}

// MaxPackageBytes bounds what a node will read from disk or the network.
const MaxPackageBytes = 8 << 20

// InstalledRule is one file the loader wrote.
type InstalledRule struct {
	ExternalID string `json:"external_id"`
	Path       string `json:"path"`
	Version    int    `json:"version"`
}

// LoadResult is what a successful load produced.
type LoadResult struct {
	Version           int             `json:"version"`
	Rules             []InstalledRule `json:"rules"`
	PolicyCount       int             `json:"policy_count"`
	AssetPolicyCount  int             `json:"asset_policy_count"`
	PoliciesPath      string          `json:"policies_path,omitempty"`
	AssetPoliciesPath string          `json:"asset_policies_path,omitempty"`
	NextPublicKey     string          `json:"next_public_key,omitempty"`
}

var safeFilePart = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

// VerifyPackage checks the signature and the package hash without touching the
// filesystem. A caller that only wants to validate can stop here.
func VerifyPackage(raw []byte) (Payload, error) {
	_, payload, err := verifyPackage(raw)
	return payload, err
}

// VerifyPackageWithTrust additionally requires the package to be signed by one
// of the pinned keys. A self-signed package proves integrity, not origin; a node
// that pins its controller's key gets both.
func VerifyPackageWithTrust(raw []byte, trusted []string) (Payload, error) {
	pkg, payload, err := verifyPackage(raw)
	if err != nil {
		return Payload{}, err
	}
	if len(trusted) == 0 {
		return Payload{}, errors.New("no trusted release keys configured")
	}
	for _, key := range trusted {
		if strings.EqualFold(key, pkg.PublicKey) {
			return payload, nil
		}
	}
	return Payload{}, errors.New("release was signed by an untrusted key")
}

func verifyPackage(raw []byte) (Package, Payload, error) {
	if len(raw) == 0 {
		return Package{}, Payload{}, errors.New("release package is empty")
	}
	if len(raw) > MaxPackageBytes {
		return Package{}, Payload{}, fmt.Errorf("release package exceeds %d bytes", MaxPackageBytes)
	}
	var pkg Package
	if err := json.Unmarshal(raw, &pkg); err != nil {
		return Package{}, Payload{}, fmt.Errorf("release package is not valid JSON: %w", err)
	}
	if len(pkg.Payload) == 0 {
		return Package{}, Payload{}, errors.New("release package has no payload")
	}
	var payload Payload
	if err := json.Unmarshal(pkg.Payload, &payload); err != nil {
		return Package{}, Payload{}, fmt.Errorf("release payload is corrupt: %w", err)
	}
	if err := Verify(pkg.PublicKey, pkg.Signature, payload); err != nil {
		return Package{}, Payload{}, err
	}
	// The stored payload may have been re-serialized (JSONB does not preserve
	// key order or whitespace), so the hash is checked over the canonical form
	// of the typed payload — the same bytes that were signed.
	canonical, err := Canonical(payload)
	if err != nil {
		return Package{}, Payload{}, err
	}
	sum := sha256.Sum256(canonical)
	if pkg.PackageHash != "" && hex.EncodeToString(sum[:]) != pkg.PackageHash {
		return Package{}, Payload{}, errors.New("package hash does not match the payload")
	}
	return pkg, payload, nil
}

// VerifyAndLoad validates a package and only then writes its rules into dir.
// Verification happens entirely before the first write, so a forged or corrupt
// package cannot leave a partially installed rule set behind.
func VerifyAndLoad(raw []byte, dir string) (*LoadResult, error) {
	return VerifyAndLoadWithTrust(raw, dir, nil)
}

// VerifyAndLoadWithTrust is VerifyAndLoad plus a pinned-key check. The
// verification happens before the first write either way.
func VerifyAndLoadWithTrust(raw []byte, dir string, trusted []string) (*LoadResult, error) {
	var (
		payload Payload
		err     error
	)
	if len(trusted) > 0 {
		payload, err = VerifyPackageWithTrust(raw, trusted)
	} else {
		payload, err = VerifyPackage(raw)
	}
	if err != nil {
		return nil, err
	}
	if dir == "" {
		return nil, errors.New("release directory is required")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create release directory: %w", err)
	}
	res := &LoadResult{Version: payload.Version, Rules: []InstalledRule{}, NextPublicKey: payload.NextPublicKey}
	for _, rule := range payload.Rules {
		if rule.Content == "" {
			return nil, fmt.Errorf("rule %s has an empty body", rule.ExternalID)
		}
		name := safeFilePart.ReplaceAllString(rule.ExternalID, "_")
		if name == "" || strings.Trim(name, "._") == "" {
			return nil, fmt.Errorf("rule %q has no usable file name", rule.ExternalID)
		}
		path := filepath.Join(dir, fmt.Sprintf("%s.v%d", name, rule.Version))
		if err := writeFileAtomic(path, []byte(rule.Content)); err != nil {
			return nil, fmt.Errorf("write %s: %w", path, err)
		}
		res.Rules = append(res.Rules, InstalledRule{ExternalID: rule.ExternalID, Path: path, Version: rule.Version})
	}
	if len(payload.Policies) > 0 {
		body, err := json.MarshalIndent(payload.Policies, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("encode policy bundle: %w", err)
		}
		path := filepath.Join(dir, "intercept-policies.json")
		if err := writeFileAtomic(path, append(body, '\n')); err != nil {
			return nil, fmt.Errorf("write %s: %w", path, err)
		}
		res.PoliciesPath = path
		res.PolicyCount = len(payload.Policies)
	}
	if len(payload.AssetPolicies) > 0 {
		body, err := json.MarshalIndent(payload.AssetPolicies, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("encode asset policy bundle: %w", err)
		}
		path := filepath.Join(dir, "asset-policies.json")
		if err := writeFileAtomic(path, append(body, '\n')); err != nil {
			return nil, fmt.Errorf("write %s: %w", path, err)
		}
		res.AssetPoliciesPath = path
		res.AssetPolicyCount = len(payload.AssetPolicies)
	}
	return res, nil
}

// writeFileAtomic writes via a temp file in the same directory and renames, so
// a node that dies mid-write never leaves a half-written rule that looks valid.
func writeFileAtomic(path string, content []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".release-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(content); err != nil {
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
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
