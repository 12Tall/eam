//go:build !windows

package service

import (
	"context"
	"errors"
	"os"
)

var errUnsupported = errors.New("service management is only supported on Windows; use 'run'")

func DefaultDataDir() string {
	if d := os.Getenv("EAM_DATA_DIR"); d != "" {
		return d
	}
	return "eam-data"
}

func IsService() bool                               { return false }
func Run(run func(ctx context.Context) error) error { return errUnsupported }
func RunGuard() error                               { return errUnsupported }
func Install(configPath string, protected bool) error {
	return errUnsupported
}
func Uninstall(code string) error { return errUnsupported }
func IsAdmin() bool               { return os.Geteuid() == 0 }

// Host is a no-op outside Windows (foreground / simulated agent).
type Host struct{}

func NewHost() *Host               { return &Host{} }
func (*Host) EnsureGuard() error   { return nil }
func (*Host) RefreshGuard() error  { return nil }
func (*Host) SelfUninstall() error { return nil }
func (*Host) StopReason() string   { return "" }

// IsSupported reports whether the OS service manager is available.
func IsSupported() bool { return false }
