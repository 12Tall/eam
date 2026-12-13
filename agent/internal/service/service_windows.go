//go:build windows

// Package service installs and runs the agent as a Windows service (LocalSystem).
package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"eam/agent/internal/config"
	"eam/agent/internal/identity"
	"eam/agent/internal/state"
)

const (
	Name        = identity.WindowsServiceName
	DisplayName = "Endpoint Asset Management Agent"
	Description = "Inventory, recovery-key escrow and remote lock/wipe for " + identity.ProductName + " managed devices."
)

func DefaultDataDir() string {
	pd := os.Getenv("ProgramData")
	if pd == "" {
		pd = `C:\ProgramData`
	}
	return filepath.Join(pd, identity.WindowsDirectoryName)
}

func installDir() string {
	pf := os.Getenv("ProgramFiles")
	if pf == "" {
		pf = `C:\Program Files`
	}
	return filepath.Join(pf, identity.WindowsDirectoryName)
}

// IsService reports whether we were started by the Service Control Manager.
func IsService() bool {
	ok, err := svc.IsWindowsService()
	return err == nil && ok
}

type handler struct {
	run func(ctx context.Context) error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.run(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				return true, 1 // non-zero exit -> SCM recovery actions restart us
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				if c.Cmd == svc.Stop {
					stopReason.Store("stop")
				} else {
					stopReason.Store("shutdown")
				}
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(15 * time.Second):
				}
				return false, 0
			}
		}
	}
}

// Run executes run under the SCM.
func Run(run func(ctx context.Context) error) error { return svc.Run(Name, &handler{run: run}) }

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	out, err := os.Create(tmp)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}

// restrictACL limits a directory to SYSTEM and Administrators (SIDs, so it works on any UI language).
// hiddenExec runs a child process with no console window, so install/uninstall (and the guard)
// never flash a window on the user's desktop.
func hiddenExec(name string, args ...string) *exec.Cmd {
	c := exec.Command(name, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
	return c
}

func restrictACL(dir string) error {
	out, err := hiddenExec("icacls", dir, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F").CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls: %v: %s", err, out)
	}
	return nil
}

// Install copies the binary + config into place, registers and starts the service and, with
// tamper protection, the guard service, then locks both down.
func Install(configPath string, protected bool) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dataDir, binDir := DefaultDataDir(), installDir()
	for _, d := range []string{dataDir, binDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	if err := restrictACL(dataDir); err != nil {
		return err
	}
	if err := copyFile(configPath, filepath.Join(dataDir, "config.json")); err != nil {
		return fmt.Errorf("copy config: %w", err)
	}
	exe := agentExe()
	if !sameFile(self, exe) {
		if err := copyFile(self, exe); err != nil {
			return fmt.Errorf("copy binary: %w", err)
		}
	}
	_ = os.Remove(filepath.Join(dataDir, state.UninstallOK))
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if installed(m, Name) {
		return fmt.Errorf("service %s already installed (run uninstall first)", Name)
	}
	s, err := createAgentService(m)
	if err != nil {
		return err
	}
	defer s.Close()
	if protected {
		if installed(m, GuardName) {
			return fmt.Errorf("service %s already installed", GuardName)
		}
		if err := createGuard(m, exe); err != nil {
			return err
		}
		if err := applyProtection(m, Name, GuardName); err != nil {
			return fmt.Errorf("tamper protection: %w", err)
		}
	}
	return s.Start()
}

// installed checks existence with query-only access (the protected DACL denies everything else).
func installed(m *mgr.Mgr, name string) bool {
	p, _ := windows.UTF16PtrFromString(name)
	h, err := windows.OpenService(m.Handle, p, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return false
	}
	windows.CloseServiceHandle(h)
	return true
}

// Uninstall removes the agent. A protected agent cannot be stopped by an administrator: the code
// is handed to the running agent, which verifies it and removes itself (and the guard).
func Uninstall(code string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if !installed(m, Name) {
		return fmt.Errorf("service %s is not installed", Name)
	}
	// Protection is decided by the installed configuration, not by our access rights: msiexec runs
	// as SYSTEM (which may stop the service), but an MSI removal must still need the code.
	protected := true
	if cfg, err := config.Load(filepath.Join(DefaultDataDir(), "config.json")); err == nil {
		protected = cfg.Protected()
	}
	if !protected { // unprotected install: classic removal
		if s, err := m.OpenService(Name); err == nil {
			defer s.Close()
			stopAndWait(s)
			if g, err := m.OpenService(GuardName); err == nil {
				stopAndWait(g)
				_ = g.Delete()
				g.Close()
			}
			return s.Delete()
		}
	}
	if code == "" {
		return errors.New("this agent is tamper-protected: run `eam-agent uninstall --code XXXX-XXXX-XXXX-XXXX` " +
			"with the device's uninstall code from the console (device page, Overview tab)")
	}
	if err := state.WriteUninstallRequest(DefaultDataDir(), code); err != nil {
		return fmt.Errorf("hand the code to the agent: %w", err)
	}
	req := filepath.Join(DefaultDataDir(), state.InboxDir, state.UninstallRequest)
	consumed := time.Time{}
	for i := 0; i < 120; i++ {
		time.Sleep(time.Second)
		if !installed(m, Name) && !installed(m, GuardName) {
			return nil
		}
		if !exists(req) && consumed.IsZero() {
			consumed = time.Now()
		}
		if !consumed.IsZero() && time.Since(consumed) > 20*time.Second && !exists(filepath.Join(DefaultDataDir(), state.UninstallOK)) {
			return errors.New("the agent rejected the code (wrong code or too many attempts); the attempt was reported to the console")
		}
	}
	return fmt.Errorf("the agent did not pick up the request (is the %s service running?)", Name)
}

func sameFile(a, b string) bool {
	sa, err1 := os.Stat(a)
	sb, err2 := os.Stat(b)
	return err1 == nil && err2 == nil && os.SameFile(sa, sb)
}

// IsAdmin reports whether the process has an elevated token.
func IsAdmin() bool { return windows.GetCurrentProcessToken().IsElevated() }

// IsSupported reports whether the OS service manager is available.
func IsSupported() bool { return true }
