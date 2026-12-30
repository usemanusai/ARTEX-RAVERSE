package release

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func signedPayloadPackage(t *testing.T, payload Payload) ([]byte, ed25519.PrivateKey) {
	t.Helper()
	_, key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := Sign(key, payload)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := Hash(payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Canonical(payload)
	if err != nil {
		t.Fatal(err)
	}
	pkg, err := json.Marshal(Package{
		Payload: raw, Signature: sig, PublicKey: PublicKeyHex(key), PackageHash: hash,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkg, key
}

func TestVerifyPackageWithTrustPinsOrigin(t *testing.T) {
	raw, key := signedPayloadPackage(t, Payload{ProposalID: 1, FindingID: 2, Version: 1})
	trusted := []string{PublicKeyHex(key)}
	if _, err := VerifyPackageWithTrust(raw, trusted); err != nil {
		t.Fatalf("trusted package rejected: %v", err)
	}
	_, other, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyPackageWithTrust(raw, []string{PublicKeyHex(other)}); err == nil {
		t.Fatal("a package signed by another key was accepted as trusted")
	}
}

func TestVerifyAndLoadWritesPolicyBundlesAndNextKey(t *testing.T) {
	_, next, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	payload := Payload{
		ProposalID: 1, FindingID: 2, Version: 4,
		Policies: []PolicySnapshot{{
			RuleID: 7, Name: "deny env", Priority: 10, MatchTarget: "tool_input",
			MatchType: "regex", Pattern: "printenv", Action: "deny",
			TimeoutEnabled: true, TimeoutSeconds: 30, TimeoutAction: "deny",
		}},
		AssetPolicies: []AssetPolicySnapshot{{
			RuleID: 9, Kind: "exact_domain", Pattern: "example.test", Note: "blocked", Builtin: false,
		}},
		NextPublicKey: PublicKeyHex(next),
	}
	raw, _ := signedPayloadPackage(t, payload)
	dir := filepath.Join(t.TempDir(), "node")
	res, err := VerifyAndLoad(raw, dir)
	if err != nil {
		t.Fatal(err)
	}
	if res.PolicyCount != 1 || res.AssetPolicyCount != 1 {
		t.Fatalf("counts=%d/%d", res.PolicyCount, res.AssetPolicyCount)
	}
	if res.NextPublicKey != PublicKeyHex(next) {
		t.Fatalf("next key not returned: %q", res.NextPublicKey)
	}
	var policies []PolicySnapshot
	body, err := os.ReadFile(res.PoliciesPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &policies); err != nil {
		t.Fatal(err)
	}
	if len(policies) != 1 || policies[0].Pattern != "printenv" {
		t.Fatalf("policies=%+v", policies)
	}
	var assets []AssetPolicySnapshot
	body, err = os.ReadFile(res.AssetPoliciesPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, &assets); err != nil {
		t.Fatal(err)
	}
	if len(assets) != 1 || assets[0].Pattern != "example.test" {
		t.Fatalf("asset policies=%+v", assets)
	}
}

func TestLoadOrCreateKeyPersistsSeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "release.key")
	first, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadOrCreateKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Equal(second) {
		t.Fatal("key was regenerated instead of reloaded")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("key mode=%o", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(string(raw)) != hex.EncodedLen(ed25519.SeedSize)+1 {
		t.Fatalf("unexpected key file length: %d", len(raw))
	}
}

func TestAppendTrustedKeyIsIdempotent(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keyring")
	_, key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub := PublicKeyHex(key)
	for i := 0; i < 2; i++ {
		if err := AppendTrustedKey(path, pub); err != nil {
			t.Fatal(err)
		}
	}
	keys, err := LoadTrustedKeys(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || keys[0] != pub {
		t.Fatalf("keys=%v", keys)
	}
}
