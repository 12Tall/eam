//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"eam/agent/internal/identity"
	"eam/agent/internal/state"
)

// Tamper protection (DESIGN.md §3.1). A local administrator can still take ownership and undo all
// of this — the goal is that it takes deliberate effort, and that the server hears about it.
const (
	GuardName        = identity.WindowsGuardName
	GuardDisplayName = "Endpoint Asset Management Guard"
	guardDescription = "Keeps the " + identity.ProductName + " agent running and rolls back a failed agent update."

	// SYSTEM: full control. Administrators, interactive and service users: query only (no stop,
	// no reconfiguration, no delete, no permission changes).
	protectedServiceSDDL = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
	// Windows' default service DACL (restored for an authorised uninstall).
	defaultServiceSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
	// Service registry key: SYSTEM full, Administrators and users read (Start=4 cannot be written).
	protectedRegSDDL = "D:P(A;CI;KA;;;SY)(A;CI;KR;;;BA)(A;CI;KR;;;BU)"

	sidSystem = "*S-1-5-18"
	sidAdmins = "*S-1-5-32-544"
	sidUsers  = "*S-1-5-32-545"
)

var stopReason atomic.Value // "stop" | "shutdown"

func setServiceDACL(s *mgr.Service, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func protectRegistry(name string) error {
	sd, err := windows.SecurityDescriptorFromString(protectedRegSDDL)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(`MACHINE\SYSTEM\CurrentControlSet\Services\`+name, windows.SE_REGISTRY_KEY,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func icacls(args ...string) error {
	out, err := hiddenExec("icacls", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("icacls %v: %v: %s", args, err, out)
	}
	return nil
}

// protectFiles: install dir read-only for administrators; data dir readable by administrators
// (status, logs) with only the inbox writable (uninstall requests); everything owned by SYSTEM.
func protectFiles(binDir, dataDir string) error {
	inbox := filepath.Join(dataDir, state.InboxDir)
	if err := os.MkdirAll(inbox, 0o700); err != nil {
		return err
	}
	for _, step := range [][]string{
		{binDir, "/inheritance:r", "/grant:r", sidSystem + ":(OI)(CI)F", sidAdmins + ":(OI)(CI)RX", sidUsers + ":(OI)(CI)RX"},
		{dataDir, "/inheritance:r", "/grant:r", sidSystem + ":(OI)(CI)F", sidAdmins + ":(OI)(CI)RX"},
		{inbox, "/grant:r", sidAdmins + ":(OI)(CI)M"},
		{binDir, "/setowner", sidSystem, "/T", "/C", "/Q"},
		{dataDir, "/setowner", sidSystem, "/T", "/C", "/Q"},
	} {
		if err := icacls(step...); err != nil {
			return err
		}
	}
	return nil
}

func unprotectFiles(binDir, dataDir string) {
	for _, d := range []string{binDir, dataDir} {
		_ = icacls(d, "/grant:r", sidAdmins+":(OI)(CI)F", "/T", "/C", "/Q")
	}
}

// applyProtection is idempotent: run at install and by the agent once per start (upgrades from
// versions without protection get it this way).
func applyProtection(m *mgr.Mgr, names ...string) error {
	var errs []error
	for _, name := range names {
		s, err := m.OpenService(name)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if err := setServiceDACL(s, protectedServiceSDDL); err != nil {
			errs = append(errs, fmt.Errorf("%s DACL: %w", name, err))
		}
		s.Close()
		if err := protectRegistry(name); err != nil {
			errs = append(errs, fmt.Errorf("%s registry: %w", name, err))
		}
	}
	if err := protectFiles(installDir(), DefaultDataDir()); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

func setRecovery(s *mgr.Service) {
	_ = s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 2 * time.Minute},
	}, 86400)
	_ = s.SetRecoveryActionsOnNonCrashFailures(true)
}

func agentExe() string { return filepath.Join(installDir(), "eam-agent.exe") }
func guardExe() string { return filepath.Join(installDir(), "eam-guard.exe") }

func createAgentService(m *mgr.Mgr) (*mgr.Service, error) {
	s, err := m.CreateService(Name, agentExe(), mgr.Config{DisplayName: DisplayName, Description: Description,
		StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal}, "service")
	if err != nil {
		return nil, err
	}
	setRecovery(s)
	return s, nil
}

// createGuard installs the guard from its own copy of the binary, so a broken agent update
// cannot take the guard down with it.
func createGuard(m *mgr.Mgr, src string) error {
	if err := copyFile(src, guardExe()); err != nil {
		return fmt.Errorf("copy guard binary: %w", err)
	}
	s, err := m.CreateService(GuardName, guardExe(), mgr.Config{DisplayName: GuardDisplayName, Description: guardDescription,
		StartType: mgr.StartAutomatic, ErrorControl: mgr.ErrorNormal}, "guard")
	if err != nil {
		return err
	}
	defer s.Close()
	setRecovery(s)
	return s.Start()
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

// ---------------- Host (used by the running agent, as SYSTEM) ----------------

// Host implements agent.Host on Windows.
type Host struct{ protectedOnce atomic.Bool }

func NewHost() *Host { return &Host{} }

func (h *Host) StopReason() string {
	if r, ok := stopReason.Load().(string); ok && r == "stop" {
		return r
	}
	return ""
}

func (h *Host) EnsureGuard() error {
	if exists(filepath.Join(DefaultDataDir(), state.UninstallOK)) {
		return nil
	}
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	g, err := m.OpenService(GuardName)
	if err != nil {
		if err := createGuard(m, agentExe()); err != nil {
			return fmt.Errorf("create guard: %w", err)
		}
	} else {
		if cfg, err := g.Config(); err == nil && cfg.StartType != mgr.StartAutomatic {
			cfg.StartType = mgr.StartAutomatic
			_ = g.UpdateConfig(cfg)
		}
		if st, err := g.Query(); err == nil && st.State == svc.Stopped {
			_ = g.Start()
		}
		g.Close()
	}
	if !h.protectedOnce.Load() {
		if err := applyProtection(m, Name, GuardName); err != nil {
			return err
		}
		h.protectedOnce.Store(true)
	}
	return nil
}

// RefreshGuard copies the (updated) agent binary over the guard's and restarts the guard.
func (h *Host) RefreshGuard() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	g, err := m.OpenService(GuardName)
	if err != nil {
		return createGuard(m, agentExe())
	}
	defer g.Close()
	stopAndWait(g)
	var err2 error
	for i := 0; i < 10; i++ { // the stopped guard process may hold its image for a moment
		if err2 = copyFile(agentExe(), guardExe()); err2 == nil {
			break
		}
		time.Sleep(time.Second)
	}
	if err := g.Start(); err != nil {
		return err
	}
	return err2
}

func stopAndWait(s *mgr.Service) {
	if st, err := s.Query(); err == nil && st.State != svc.Stopped {
		_, _ = s.Control(svc.Stop)
		for i := 0; i < 40; i++ {
			if st, err := s.Query(); err == nil && st.State == svc.Stopped {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
	}
}

// SelfUninstall: remove the guard, give administrators their rights back and mark the agent
// service for deletion (the SCM deletes it when this process exits).
func (h *Host) SelfUninstall() error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	if g, err := m.OpenService(GuardName); err == nil {
		stopAndWait(g)
		_ = setServiceDACL(g, defaultServiceSDDL)
		_ = g.Delete()
		g.Close()
		time.Sleep(time.Second)
		_ = os.Remove(guardExe())
	}
	s, err := m.OpenService(Name)
	if err != nil {
		return err
	}
	defer s.Close()
	_ = setServiceDACL(s, defaultServiceSDDL)
	unprotectFiles(installDir(), DefaultDataDir())
	return s.Delete()
}
