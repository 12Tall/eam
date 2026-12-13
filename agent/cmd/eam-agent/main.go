// Command eam-agent is the EAM endpoint agent.
//
//	eam-agent install --config eam-agent.json   install + start the Windows service (admin)
//	eam-agent uninstall [--code XXXX-XXXX-…]    remove the service (keeps identity); a tamper-protected
//	                                            agent needs the device's uninstall code from the console
//	eam-agent run [--config f] [--data-dir d]   run in the foreground (debugging, Linux sim)
//	eam-agent status [--data-dir d]             print device id and enrollment state
//	eam-agent selftest [--data-dir d]           load config + state and exit (used by agent.update)
//	eam-agent version
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"eam/agent/internal/agent"
	"eam/agent/internal/config"
	"eam/agent/internal/identity"
	"eam/agent/internal/logx"
	"eam/agent/internal/service"
	"eam/agent/internal/state"
)

// Version is set at build time: -ldflags "-X main.Version=0.1.0"
var Version = "0.1.0-dev"

// startExe is resolved before anything can rename the running file (agent.update moves it to .old).
var startExe, _ = os.Executable()

func main() {
	// Test hook for the update-rollback test (scripts/winvm_test4.py): a build whose version ends in
	// "+crashtest" passes the self-test but dies at service start, like a broken release would.
	if strings.HasSuffix(Version, "+crashtest") && service.IsService() && (len(os.Args) < 2 || os.Args[1] != "guard") {
		os.Exit(3)
	}
	if service.IsService() {
		if len(os.Args) > 1 && os.Args[1] == "guard" {
			if err := service.RunGuard(); err != nil {
				os.Exit(1)
			}
			return
		}
		if err := service.Run(func(ctx context.Context) error {
			err := runAgent(ctx, filepath.Join(service.DefaultDataDir(), "config.json"), service.DefaultDataDir(), false)
			if errors.Is(err, agent.ErrUninstalled) {
				return nil // the service is marked for deletion: stop cleanly, no restart
			}
			return err
		}); err != nil {
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, args := os.Args[1], os.Args[2:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	dataDir := fs.String("data-dir", service.DefaultDataDir(), "state/log directory")
	cfgPath := fs.String("config", "", "agent config JSON (default <data-dir>/config.json)")
	code := fs.String("code", "", "uninstall code (uninstall)")
	_ = fs.Parse(args)
	if *cfgPath == "" {
		*cfgPath = filepath.Join(*dataDir, "config.json")
	}

	var err error
	switch cmd {
	case "run":
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		err = runAgent(ctx, *cfgPath, *dataDir, true)
		stop()
		if errors.Is(err, agent.ErrRestart) {
			err = reexec(startExe) // foreground mode: replace this process with the updated binary
		} else if errors.Is(err, agent.ErrUninstalled) {
			fmt.Println("agent uninstalled with a valid code")
			err = nil
		}
	case "selftest":
		err = selftest(*cfgPath, *dataDir)
	case "install":
		if !service.IsAdmin() {
			err = fmt.Errorf("install must be run from an elevated (Administrator) prompt")
			break
		}
		var cfg *config.Config
		if cfg, err = config.Load(*cfgPath); err != nil {
			break
		}
		if err = service.Install(*cfgPath, cfg.Protected()); err == nil {
			fmt.Println("installed and started service", identity.WindowsServiceName, map[bool]string{true: "(tamper-protected, guard service " + identity.WindowsGuardName + ")", false: ""}[cfg.Protected()])
		}
	case "uninstall":
		if service.IsSupported() {
			if err = service.Uninstall(*code); err == nil {
				fmt.Println("service removed (identity kept in", service.DefaultDataDir()+")")
			}
			break
		}
		err = uninstallForeground(*dataDir, *code) // simulated agent (Linux): hand the code to the running agent
	case "status":
		err = status(*dataDir)
	case "version":
		fmt.Println("eam-agent", Version)
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: eam-agent <install|uninstall|run|status|selftest|version> [--config file] [--data-dir dir]`)
}

func runAgent(ctx context.Context, cfgPath, dataDir string, foreground bool) error {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return err
	}
	log, err := logx.New(dataDir, cfg.LogLevel, foreground)
	if err != nil {
		return err
	}
	a, err := agent.New(cfg, dataDir, Version, log)
	if err != nil {
		log.Error("agent init failed", "err", err)
		return err
	}
	a.SetConfigPath(cfgPath)
	a.SetHost(service.NewHost())
	return a.Run(ctx)
}

// selftest proves a freshly downloaded binary can run here: it parses the config and decrypts the
// state (DPAPI on Windows) without connecting anywhere.
func selftest(cfgPath, dataDir string) error {
	if _, err := config.Load(cfgPath); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	st, err := state.Open(dataDir)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	var id string
	st.View(func(s *state.State) { id = s.DeviceID })
	if id == "" {
		return errors.New("state has no device identity")
	}
	fmt.Printf("eam-agent %s ok\n", Version)
	return nil
}

// uninstallForeground hands the code to an agent running in the foreground and waits for it to accept.
func uninstallForeground(dataDir, code string) error {
	if code == "" {
		return errors.New("--code is required")
	}
	if err := state.WriteUninstallRequest(dataDir, code); err != nil {
		return err
	}
	consumed := time.Time{}
	for i := 0; i < 60; i++ {
		time.Sleep(time.Second)
		if _, err := os.Stat(filepath.Join(dataDir, state.UninstallOK)); err == nil {
			fmt.Println("agent accepted the uninstall code and stopped")
			return nil
		}
		if _, err := os.Stat(filepath.Join(dataDir, state.InboxDir, state.UninstallRequest)); err != nil && consumed.IsZero() {
			consumed = time.Now()
		}
		if !consumed.IsZero() && time.Since(consumed) > 3*time.Second {
			return errors.New("the agent rejected the code (wrong code or too many attempts)")
		}
	}
	return errors.New("the agent did not pick up the request (not running?)")
}

func status(dataDir string) error {
	st, err := state.Open(dataDir)
	if err != nil {
		return err
	}
	st.View(func(s *state.State) {
		if s.DeviceID == "" {
			fmt.Println("not initialised (agent has never run)")
			return
		}
		fmt.Printf("device_id:      %s\nenrollment:     %s\nout_seq/in_seq: %d/%d\nescrow acked:   %d protector(s), pending=%v\n",
			s.DeviceID, orDash(s.EnrollStatus), s.OutSeq, s.InSeq, len(s.EscrowAcked), s.EscrowPending)
	})
	return nil
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
