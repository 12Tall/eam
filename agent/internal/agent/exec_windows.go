//go:build windows

package agent

import (
	"context"
	"os/exec"
	"syscall"
)

// hiddenCommand runs a child process with no console window (CREATE_NO_WINDOW), so the agent stays
// invisible to the logged-in user even if it ever runs outside session 0.
func hiddenCommand(ctx context.Context, name string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}
