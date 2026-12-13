package agent

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"eam/agent/internal/identity"
	"eam/agent/internal/protocol"
	"eam/agent/internal/state"
)

// Host is the service environment the agent runs in: the Windows service manager with a guard
// service (internal/service), or nothing (foreground / Linux simulation).
type Host interface {
	// EnsureGuard (re)creates and starts the watchdog service if it is missing, stopped or disabled.
	EnsureGuard() error
	// RefreshGuard installs the running agent binary as the guard binary and restarts the guard.
	RefreshGuard() error
	// SelfUninstall stops and deletes the guard, lifts the protection and marks the agent service
	// for deletion; the service disappears when Run returns.
	SelfUninstall() error
	// StopReason is "stop" when the service was stopped (not by a shutdown), else "".
	StopReason() string
}

type nopHost struct{}

func (nopHost) EnsureGuard() error   { return nil }
func (nopHost) RefreshGuard() error  { return nil }
func (nopHost) SelfUninstall() error { return nil }
func (nopHost) StopReason() string   { return "" }

// SetHost wires the service environment (defaults to a no-op host).
func (a *Agent) SetHost(h Host) { a.host = h }

// ErrUninstalled ends Run after an authorised uninstall: the caller must exit without a restart.
var ErrUninstalled = errors.New("agent uninstalled with a valid uninstall code")

const (
	uninstallMaxFails   = 5
	uninstallFailWindow = time.Hour
)

// NormalizeUninstallCode upper-cases and strips separators: "abcd-efgh ..." -> "ABCDEFGH...".
func NormalizeUninstallCode(code string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(code) {
		if (r >= 'A' && r <= 'Z') || (r >= '2' && r <= '7') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// UninstallHash is what the server sends instead of the code (PROTOCOL.md §6, policy.uninstall_hash).
func UninstallHash(deviceID, code string) string {
	sum := sha256.Sum256([]byte(identity.UninstallHashContext + deviceID + "|" + NormalizeUninstallCode(code)))
	return hex.EncodeToString(sum[:])
}

// checkUninstallRequest handles a pending request; returns true when the agent must stop (uninstalled).
func (a *Agent) checkUninstallRequest(ctx context.Context) bool {
	code, ok := state.TakeUninstallRequest(a.dataDir)
	if !ok {
		return false
	}
	var hash string
	var fails []int64
	a.st.View(func(s *state.State) { hash, fails = s.UninstallHash, s.UninstallFails })
	now := time.Now()
	recent := fails[:0:0]
	for _, t := range fails {
		if now.Sub(time.Unix(t, 0)) < uninstallFailWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= uninstallMaxFails {
		a.log.Warn("uninstall request ignored: too many wrong codes", "fails", len(recent))
		a.tamperEvent(ctx, "tamper.uninstall_locked", "uninstall request ignored after repeated wrong codes")
		return false
	}
	valid := hash != "" && code != "" &&
		subtle.ConstantTimeCompare([]byte(UninstallHash(a.devID, code)), []byte(hash)) == 1
	if !valid {
		why := "wrong uninstall code"
		if hash == "" {
			why = "no uninstall code received from the server yet"
		}
		_ = a.st.Update(func(s *state.State) { s.UninstallFails = append(recent, now.Unix()) })
		a.log.Warn("uninstall request rejected", "reason", why)
		a.tamperEvent(ctx, "tamper.uninstall_rejected", why)
		return false
	}
	a.log.Warn("authorised uninstall requested")
	_ = os.WriteFile(filepath.Join(a.dataDir, state.UninstallOK), []byte(now.UTC().Format(time.RFC3339)), 0o600)
	sctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	_ = a.send(sctx, protocol.KindEvent, protocol.Event{Level: "warn", Code: "uninstalled",
		Message: "agent removed locally with the device's uninstall code"})
	cancel()
	if err := a.host.SelfUninstall(); err != nil {
		a.log.Error("self-uninstall failed", "err", err)
		_ = os.Remove(filepath.Join(a.dataDir, state.UninstallOK))
		return false
	}
	return true
}

func (a *Agent) tamperEvent(ctx context.Context, code, msg string) {
	go func() {
		if err := a.send(ctx, protocol.KindEvent, protocol.Event{Level: "warn", Code: code, Message: msg}); err != nil {
			// not connected: keep it for later in the guard-events file, reported with the others
			appendGuardEvent(a.dataDir, code, msg)
		}
	}()
}

type guardEvent struct {
	At      string `json:"at"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

func appendGuardEvent(dataDir, code, msg string) {
	raw, _ := json.Marshal(guardEvent{At: time.Now().UTC().Format(time.RFC3339), Code: code, Message: msg})
	f, err := os.OpenFile(filepath.Join(dataDir, state.GuardEvents), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.Write(append(raw, '\n'))
}

// reportGuardEvents sends what the guard (or an offline agent) recorded, then clears the file.
func (a *Agent) reportGuardEvents(ctx context.Context) {
	path := filepath.Join(a.dataDir, state.GuardEvents)
	f, err := os.Open(path)
	if err != nil {
		return
	}
	var events []guardEvent
	sc := bufio.NewScanner(f)
	for sc.Scan() && len(events) < 100 {
		var e guardEvent
		if json.Unmarshal(sc.Bytes(), &e) == nil && e.Code != "" {
			events = append(events, e)
		}
	}
	f.Close()
	for _, e := range events {
		if err := a.send(ctx, protocol.KindEvent, protocol.Event{Level: "warn", Code: e.Code,
			Message: fmt.Sprintf("%s (at %s)", e.Message, e.At)}); err != nil {
			return // keep the file; try again later
		}
	}
	_ = os.Remove(path)
}

// writeUpdatePending tells the guard an update is in flight (it may roll back a crash-looping binary).
func (a *Agent) writeUpdatePending(u *state.UpdateState) {
	raw, _ := json.Marshal(u)
	_ = os.WriteFile(filepath.Join(a.dataDir, state.UpdatePending), raw, 0o600)
}

func (a *Agent) clearUpdatePending() { _ = os.Remove(filepath.Join(a.dataDir, state.UpdatePending)) }
