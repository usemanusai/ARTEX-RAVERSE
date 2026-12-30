package sandbox

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

func TestModeDefaultsToCompatibleHost(t *testing.T) {
	t.Setenv(ModeEnv, "")
	if Enabled() {
		t.Fatal("existing scanning must remain compatible by default")
	}
	t.Setenv(ModeEnv, "sandbox")
	if !Enabled() {
		t.Fatal("strict sandbox mode must be explicit")
	}
}

func TestUnavailableSandboxRefusesExecution(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("covered by the Linux failure test")
	}
	t.Setenv(ModeEnv, "sandbox")
	_, err := Run(context.Background(), Request{WorkingDir: t.TempDir(), Shell: "printf SHOULD_NOT_RUN"})
	if err == nil || !strings.Contains(err.Error(), "refusing host execution") {
		t.Fatalf("expected fail-closed error, got %v", err)
	}
}

func TestToolsConfinePathsAndBackground(t *testing.T) {
	t.Setenv(ModeEnv, "sandbox")
	t.Setenv("ARTEX_TEST_SECRET", "should-not-be-inherited")
	root, outside := t.TempDir(), t.TempDir()
	for _, tool := range Tools() {
		if tool.Name() != "Read" && tool.Name() != "Bash" {
			continue
		}
		rawPath, _ := json.Marshal(filepath.Join(outside, "secret"))
		input := `{"file_path":` + string(rawPath) + `}`
		if tool.Name() == "Bash" {
			input = `{"command":"printf should-not-run","run_in_background":true}`
		}
		result, err := tool.Call(context.Background(), []byte(input), &actool.ToolContext{WorkingDir: root})
		if err != nil || !result.IsError || !strings.Contains(result.Flatten(), "sandbox") {
			t.Errorf("%s: expected sandbox rejection, got %q, %v", tool.Name(), result.Flatten(), err)
		}
	}
}

func TestContainedPathRejectsEscapesAndSymlinks(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	for _, path := range []string{"../outside", filepath.Join(outside, "file"), "missing/../../outside"} {
		if _, err := containedPath(root, path, true); err == nil {
			t.Errorf("accepted escaping path %q", path)
		}
	}
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, err := containedPath(root, "link/child/grandchild", true); err == nil {
		t.Fatal("accepted a symlink escape below a missing child")
	}
	got, err := containedPath(root, "new/child/file", true)
	wantRoot, _ := filepath.EvalSymlinks(root)
	if err != nil || got != filepath.Join(wantRoot, "new/child/file") {
		t.Fatalf("valid new path = %q, %v", got, err)
	}
	if _, err := containedPath(root, filepath.Join(root, "missing"), false); err == nil || !os.IsNotExist(err) {
		t.Fatalf("absolute in-workspace read should reach the filesystem, got %v", err)
	}
}

func TestRunRejectsSecretEnvironment(t *testing.T) {
	t.Setenv(ModeEnv, "sandbox")
	_, err := Run(context.Background(), Request{WorkingDir: t.TempDir(), Shell: "printf no", Env: []string{"EXAMPLE_TOKEN=do-not-leak"}})
	if err == nil || !strings.Contains(err.Error(), "EXAMPLE_TOKEN") {
		t.Fatalf("expected secret environment rejection, got %v", err)
	}
}

func TestBubblewrapCanary(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("requires Linux namespaces")
	}
	t.Setenv(ModeEnv, "sandbox")
	root, outside := t.TempDir(), t.TempDir()
	marker := filepath.Join(outside, "artex-canary-marker")
	if err := os.WriteFile(marker, []byte("outside"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := Run(context.Background(), Request{WorkingDir: root, Timeout: 10 * time.Second, Argv: []string{"python3", "-c", `
import os, pathlib, socket
root = pathlib.Path(os.environ["HOME"])
(root / "canary.txt").write_text("workspace-ok")
checks = []
try:
    pathlib.Path("` + marker + `").read_text()
    checks.append("host-file-visible")
except OSError:
    checks.append("host-file-blocked")
checks.append("secret-hidden" if "ARTEX_TEST_SECRET" not in os.environ else "secret-visible")
try:
    socket.socket().connect(("127.0.0.1", 1))
    checks.append("network-visible")
except OSError:
    checks.append("network-blocked")
print(" ".join(checks))
`}})
	if err != nil {
		t.Fatalf("bubblewrap must execute the canary: %v; output=%s", err, out)
	}
	for _, want := range []string{"host-file-blocked", "secret-hidden", "network-blocked"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %q", want, out)
		}
	}
	for _, denied := range []string{"/etc/shadow", "/app/data", "/root"} {
		out, err := Run(context.Background(), Request{WorkingDir: root, Argv: []string{"test", "-e", denied}, Timeout: 5 * time.Second})
		if err != nil || !strings.Contains(out, "[exit code 1]") {
			t.Errorf("sensitive path %q was not hidden: %q, %v", denied, out, err)
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "canary.txt"))
	if err != nil || string(data) != "workspace-ok" {
		t.Fatalf("workspace write not preserved: %q, %v", data, err)
	}
}
