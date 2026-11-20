//go:build !windows

package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"time"
)

func (s *sim) Volumes(ctx context.Context) ([]Volume, error) {
	v, err := s.Volume(ctx, "C:")
	if err != nil {
		return nil, err
	}
	return []Volume{*v}, nil
}

func (s *sim) CryptoErase(ctx context.Context, mount string) (int, error) {
	removed := 0
	err := s.update(func(m *simMachine) error {
		removed = len(m.Protectors)
		// the new password is generated and dropped: nobody (not even the sim file) can read it back
		m.Protectors = []simProtector{{ID: randomGUID(), Type: "RecoveryPassword"}}
		m.CryptoErased = true
		return nil
	})
	return removed, err
}

func (s *sim) MDMWipe(ctx context.Context, protected bool) error {
	return s.update(func(m *simMachine) error { m.MDMWiped = true; return nil })
}

// RunScript runs the script with /bin/sh whatever shell was requested (simulation).
func (s *sim) RunScript(ctx context.Context, shell, script, workDir string, timeout time.Duration) (ScriptResult, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.Command("/bin/sh", "-c", script)
	cmd.Dir = workDir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	out, errb := &limitedBuffer{max: ScriptMaxStdout}, &limitedBuffer{max: ScriptMaxStderr}
	cmd.Stdout, cmd.Stderr = out, errb
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Start(); err != nil {
		return ScriptResult{}, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	var err error
	timedOut := false
	select {
	case err = <-done:
	case <-ctx.Done():
		timedOut = errors.Is(ctx.Err(), context.DeadlineExceeded)
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) // the whole process group
		err = <-done
	}
	res := ScriptResult{Stdout: out.buf, Stderr: errb.buf, StdoutTotal: out.total, StderrTotal: errb.total, TimedOut: timedOut}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	default:
		return res, err
	}
	return res, nil
}

func (s *sim) Protected() ProtectedPaths {
	return ProtectedPaths{
		Trees: []string{"/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/sbin", "/sys", "/usr", "/var/lib", s.dataDir},
		Exact: []string{"/", "/home", "/tmp", "/var"},
	}
}

func (s *sim) FileRoots() []string { return []string{"/"} }

// Signature (simulated): executables are unsigned.
func (s *sim) Signature(ctx context.Context, path string) (Signature, error) {
	if _, err := os.Stat(path); err != nil {
		return Signature{}, err
	}
	return Signature{Status: "NotSigned"}, nil
}

// WindowsLocation (simulated): EAM_SIM_LOCATION="lat,lon,accuracy_m", else unavailable.
func (s *sim) WindowsLocation(ctx context.Context) (*Location, error) {
	var lat, lon, acc float64
	if v := os.Getenv("EAM_SIM_LOCATION"); v != "" {
		if _, err := fmt.Sscanf(v, "%f,%f,%f", &lat, &lon, &acc); err == nil {
			return &Location{Source: "windows", Lat: lat, Lon: lon, AccuracyM: acc}, nil
		}
	}
	return nil, errors.New("location service unavailable (simulated)")
}

// FileAttrs reports hidden (dot files), system and offline flags.
func FileAttrs(fi os.FileInfo) (hidden, system, offline bool) {
	return len(fi.Name()) > 1 && fi.Name()[0] == '.', false, false
}
