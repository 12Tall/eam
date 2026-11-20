//go:build windows

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"wdga-eam/agent/internal/state"
)

const (
	guardEvery       = 15 * time.Second
	rollbackAfterBad = 3 // consecutive checks with the agent not running while an update is pending
)

// RunGuard runs the guard service: it keeps the agent service installed, automatic and running,
// and rolls back an agent update whose new binary does not stay up.
func RunGuard() error {
	return svc.Run(GuardName, &handler{run: guardLoop})
}

func guardEvent(code, msg string) {
	raw, _ := json.Marshal(map[string]string{"at": time.Now().UTC().Format(time.RFC3339), "code": code, "message": msg})
	f, err := os.OpenFile(filepath.Join(DefaultDataDir(), state.GuardEvents), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(raw, '\n'))
}

func guardLoop(ctx context.Context) error {
	bad := 0
	t := time.NewTicker(guardEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if exists(filepath.Join(DefaultDataDir(), state.UninstallOK)) {
			continue // authorised uninstall in progress
		}
		bad = guardCheck(bad)
	}
}

func guardCheck(bad int) int {
	m, err := mgr.Connect()
	if err != nil {
		return bad
	}
	defer m.Disconnect()
	s, err := m.OpenService(Name)
	if err != nil {
		// the agent service was deleted without the uninstall code: put it back
		if s, err = createAgentService(m); err != nil {
			return bad
		}
		_ = applyProtection(m, Name)
		guardEvent("tamper.service_deleted", "the agent service was deleted; the guard re-created it")
	}
	defer s.Close()
	if cfg, err := s.Config(); err == nil && cfg.StartType != mgr.StartAutomatic {
		cfg.StartType = mgr.StartAutomatic
		if s.UpdateConfig(cfg) == nil {
			guardEvent("tamper.start_type", fmt.Sprintf("the agent service start type was changed to %d; reset to automatic", cfg.StartType))
		}
	}
	st, err := s.Query()
	if err != nil {
		return bad
	}
	if st.State == svc.Running || st.State == svc.StartPending {
		return 0
	}
	pending := exists(filepath.Join(DefaultDataDir(), state.UpdatePending))
	bad++
	if pending && bad >= rollbackAfterBad {
		if err := rollback(s); err != nil {
			guardEvent("update.rollback_failed", err.Error())
		} else {
			guardEvent("update.rollback", "the updated agent did not stay running; the previous version was restored")
		}
		_ = s.Start()
		return 0
	}
	if st.State == svc.Stopped {
		clean := st.Win32ExitCode == 0 && st.ServiceSpecificExitCode == 0
		if s.Start() == nil && clean && !pending {
			guardEvent("tamper.restarted", "the agent service had been stopped; the guard restarted it")
		}
	}
	return bad
}

// rollback swaps eam-agent.exe.old back in (agent.update leaves it until the new version reports in).
func rollback(s *mgr.Service) error {
	stopAndWait(s)
	exe := agentExe()
	old := exe + ".old"
	if !exists(old) {
		_ = os.Remove(filepath.Join(DefaultDataDir(), state.UpdatePending))
		return fmt.Errorf("no previous version (%s) to roll back to", old)
	}
	_ = os.Remove(exe + ".bad")
	if err := os.Rename(exe, exe+".bad"); err != nil {
		return err
	}
	if err := os.Rename(old, exe); err != nil {
		_ = os.Rename(exe+".bad", exe)
		return err
	}
	return os.Remove(filepath.Join(DefaultDataDir(), state.UpdatePending))
}
