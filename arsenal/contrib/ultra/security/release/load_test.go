package release

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func hexKey(key ed25519.PrivateKey) string {
	return hex.EncodeToString(key.Public().(ed25519.PublicKey))
}

func signedPackage(t *testing.T, rules []RuleSnapshot) ([]byte, Payload) {
	t.Helper()
	_, key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	payload := Payload{
		ProposalID: 1, FindingID: 2, Version: 3,
		ChangeSummary: "change", TestPlan: "test", RollbackPlan: "rollback",
		CreatedAt: "2026-01-02T03:04:05Z", Rules: rules,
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
		Payload: raw, Signature: sig, PublicKey: hexKey(key), PackageHash: hash,
	})
	if err != nil {
		t.Fatal(err)
	}
	return pkg, payload
}

func TestVerifyAndLoadWritesRules(t *testing.T) {
	rules := []RuleSnapshot{
		{RuleID: 1, ExternalID: "rule-one", Format: "sigma", Name: "One", Severity: "high",
			Version: 2, ContentHash: "abc", Content: "title: One\nid: rule-one\n"},
		{RuleID: 2, ExternalID: "rule/two", Format: "sigma", Name: "Two", Severity: "low",
			Version: 1, ContentHash: "def", Content: "title: Two\nid: rule-two\n"},
	}
	raw, payload := signedPackage(t, rules)
	dir := t.TempDir()
	res, err := VerifyAndLoad(raw, dir)
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != payload.Version || len(res.Rules) != 2 {
		t.Fatalf("result=%+v", res)
	}
	for _, installed := range res.Rules {
		body, err := os.ReadFile(installed.Path)
		if err != nil {
			t.Fatal(err)
		}
		if len(body) == 0 {
			t.Fatalf("rule %s was written empty", installed.ExternalID)
		}
		if filepath.Dir(installed.Path) != dir {
			t.Fatalf("rule escaped the release dir: %s", installed.Path)
		}
	}
}

func TestVerifyAndLoadRejectsTamperingBeforeWriting(t *testing.T) {
	raw, _ := signedPackage(t, []RuleSnapshot{
		{RuleID: 1, ExternalID: "rule-one", Format: "sigma", Name: "One", Severity: "high",
			Version: 1, ContentHash: "abc", Content: "title: One\n"},
	})
	var pkg Package
	if err := json.Unmarshal(raw, &pkg); err != nil {
		t.Fatal(err)
	}
	var payload Payload
	if err := json.Unmarshal(pkg.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	payload.ChangeSummary = "tampered"
	tampered, err := Canonical(payload)
	if err != nil {
		t.Fatal(err)
	}
	pkg.Payload = tampered
	raw, err = json.Marshal(pkg)
	if err != nil {
		t.Fatal(err)
	}

	dir := filepath.Join(t.TempDir(), "rules")
	if _, err := VerifyAndLoad(raw, dir); err == nil {
		t.Fatal("a tampered package must not load")
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) != 0 {
		t.Fatalf("tampered package wrote %d files", len(entries))
	}
}

func TestVerifyAndLoadRejectsPathTraversal(t *testing.T) {
	raw, _ := signedPackage(t, []RuleSnapshot{
		{RuleID: 1, ExternalID: "../../etc/passwd", Format: "sigma", Name: "x", Version: 1,
			ContentHash: "abc", Content: "x"},
	})
	dir := filepath.Join(t.TempDir(), "rules")
	if _, err := VerifyAndLoad(raw, dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("entries=%d", len(entries))
	}
	if name := entries[0].Name(); name == "" || filepath.Base(name) != name {
		t.Fatalf("file name escaped the directory: %q", name)
	}
}
