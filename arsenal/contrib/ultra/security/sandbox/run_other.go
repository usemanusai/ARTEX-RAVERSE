//go:build !linux

package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"
)

func runBubblewrap(context.Context, Request) (string, error) {
	return "", errors.New("bubblewrap is only available on Linux")
}

func runHost(ctx context.Context, req Request) (string, error) {
	command := req.Argv
	if req.Shell != "" {
		if runtime.GOOS == "windows" {
			command = []string{"powershell", "-NoProfile", "-NonInteractive", "-Command", req.Shell}
		} else {
			command = []string{"bash", "-c", req.Shell}
		}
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
	cmd.Dir, cmd.Stdin = req.WorkingDir, req.Stdin
	cmd.Env = append(os.Environ(), req.Env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if runCtx.Err() != nil {
		return out.String(), fmt.Errorf("command did not terminate: %w", runCtx.Err())
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		return fmt.Sprintf("%s\n[exit code %d]", out.String(), exit.ExitCode()), nil
	}
	if err != nil {
		return out.String(), err
	}
	return out.String(), nil
}
