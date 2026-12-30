//go:build linux

package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func runBubblewrap(ctx context.Context, req Request) (string, error) {
	root, err := workspace(req.WorkingDir)
	if err != nil {
		return "", err
	}
	argv, err := bubblewrapArgs(root, req)
	if err != nil {
		return "", err
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, argv[0], argv[1:]...)
	cmd.WaitDelay = 3 * time.Second
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.Stdin = req.Stdin
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	if runCtx.Err() != nil {
		return out.String(), fmt.Errorf("sandbox command did not terminate: %w", runCtx.Err())
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Sprintf("%s\n[exit code %d]", out.String(), exit.ExitCode()), nil
	}
	if err != nil {
		return out.String(), fmt.Errorf("start isolated command: %w", err)
	}
	return out.String(), nil
}

func bubblewrapArgs(root string, req Request) ([]string, error) {
	path, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, errors.New("tool sandbox requires bubblewrap (bwrap); refusing host execution")
	}
	if req.Shell != "" && len(req.Argv) > 0 {
		return nil, errors.New("sandbox accepts either a shell command or argv, not both")
	}
	command := req.Argv
	if req.Shell != "" {
		command = []string{"/bin/bash", "-c", req.Shell}
	}
	if len(command) == 0 {
		return nil, errors.New("sandbox command is required")
	}
	args := []string{path,
		"--die-with-parent", "--new-session", "--unshare-all", "--clearenv",
		"--tmpfs", "/", "--proc", "/proc", "--dev", "/dev", "--perms", "0700", "--size", "268435456", "--tmpfs", "/tmp",
		"--dir", "/etc", "--bind", root, root,
		"--chdir", root, "--setenv", "HOME", root, "--setenv", "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
		"--setenv", "TMPDIR", "/tmp", "--setenv", "LANG", "C.UTF-8",
		"--setenv", "PAGER", "cat", "--setenv", "GIT_PAGER", "cat", "--setenv", "SYSTEMD_PAGER", "cat", "--setenv", "DEBIAN_FRONTEND", "noninteractive",
	}
	for i, entry := range req.Env {
		name, value, ok := strings.Cut(entry, "=")
		if !ok || name == "" {
			return nil, fmt.Errorf("invalid sandbox environment entry at index %d", i)
		}
		args = append(args, "--setenv", name, value)
	}
	for _, dir := range []string{"/bin", "/sbin", "/lib", "/lib64", "/usr", "/opt"} {
		if info, statErr := os.Stat(dir); statErr == nil && info.IsDir() {
			args = append(args, "--ro-bind", dir, dir)
		}
	}
	for _, path := range []string{"/etc/passwd", "/etc/group", "/etc/nsswitch.conf", "/etc/hosts", "/etc/host.conf", "/etc/localtime", "/etc/mime.types", "/etc/ssl", "/etc/ca-certificates", "/etc/alternatives"} {
		if _, statErr := os.Stat(path); statErr == nil {
			args = append(args, "--ro-bind", path, path)
		}
	}
	if len(req.Argv) > 0 && filepath.IsAbs(req.Argv[0]) && !hasSystemExecutablePrefix(req.Argv[0]) {
		args = append(args, "--ro-bind", req.Argv[0], req.Argv[0])
	}
	return append(args, command...), nil
}

func hasSystemExecutablePrefix(path string) bool {
	clean := filepath.Clean(path)
	for _, dir := range []string{"/bin", "/sbin", "/lib", "/lib64", "/usr", "/opt"} {
		if clean == dir || strings.HasPrefix(clean, dir+"/") {
			return true
		}
	}
	return false
}

func runHost(ctx context.Context, req Request) (string, error) {
	command := req.Argv
	if req.Shell != "" {
		command = []string{"bash", "-c", req.Shell}
	}
	if len(command) == 0 {
		return "", errors.New("command is required")
	}
	timeout := req.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(runCtx, command[0], command[1:]...)
	cmd.Dir, cmd.Env, cmd.Stdin = req.WorkingDir, append(os.Environ(), req.Env...), req.Stdin
	out, err := cmd.CombinedOutput()
	body := string(out)
	if runCtx.Err() != nil {
		return body, fmt.Errorf("command did not terminate: %w", runCtx.Err())
	}
	if err != nil {
		return body + "\n[exit: " + err.Error() + "]", nil
	}
	return body, nil
}
