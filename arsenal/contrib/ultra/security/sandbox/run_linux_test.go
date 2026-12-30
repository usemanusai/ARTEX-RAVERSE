//go:build linux

package sandbox

import "testing"

func TestSystemExecutableDoesNotNeedExtraBind(t *testing.T) {
	for _, path := range []string{"/usr/bin/python3", "/bin/bash", "/opt/tool/bin/run", "/lib64/ld-linux.so"} {
		if !hasSystemExecutablePrefix(path) {
			t.Errorf("system executable %q must use its read-only system mount", path)
		}
	}
	for _, path := range []string{"/workspace/python", "/tmp/python3", "python3"} {
		if hasSystemExecutablePrefix(path) {
			t.Errorf("external executable %q needs its explicit bind", path)
		}
	}
}
