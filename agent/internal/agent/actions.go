package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"eam/agent/internal/identity"
	"eam/agent/internal/platform"
	"eam/agent/internal/protocol"
	"eam/agent/internal/state"
)

const (
	defaultNotice = "This device has been reported lost or stolen. Please contact the IT department."
	powerDelay    = 15 * time.Second // lets the command result reach the server before the OS goes down
	escrowTimeout = 2 * time.Minute
)

type actionParams struct {
	Title         string `json:"title"`
	Text          string `json:"text"`
	Notice        string `json:"notice"`
	Mount         string `json:"mount"`
	Method        string `json:"method"`
	UsedSpaceOnly *bool  `json:"used_space_only"`
	Reboot        *bool  `json:"reboot"`
}

func boolOr(p *bool, def bool) bool {
	if p == nil {
		return def
	}
	return *p
}

// result helpers
func planned(steps []string, data map[string]any) protocol.CmdResult {
	return protocol.CmdResult{OK: true, DryRun: true, Output: "would: " + strings.Join(steps, "; "), Data: data}
}

func failed(format string, args ...any) protocol.CmdResult {
	return protocol.CmdResult{Error: fmt.Sprintf(format, args...)}
}

// runAction executes a phase-2 action. dry = command dry_run || config dry_run_only.
func (a *Agent) runAction(ctx context.Context, c protocol.Cmd) (protocol.CmdResult, bool) {
	var p actionParams
	if len(c.Params) > 0 {
		if err := json.Unmarshal(c.Params, &p); err != nil {
			return failed("bad params: %v", err), true
		}
	}
	dry := c.DryRun || a.cfg.DryRunOnly
	if p.Mount == "" {
		p.Mount = a.plat.SystemDrive()
	}
	if p.Notice == "" {
		p.Notice = defaultNotice
	}
	var res protocol.CmdResult
	switch c.Action {
	case "message.show":
		res = a.actMessage(ctx, p, dry)
	case "lock.os":
		res = a.actLockOS(ctx, p.Notice, dry)
	case "lock.recovery":
		res = a.actLockRecovery(ctx, p.Mount, p.Notice, boolOr(p.Reboot, true), dry)
	case "unlock":
		res = a.actUnlock(ctx, dry)
	case "power.shutdown", "power.reboot":
		res = a.actPower(ctx, c.Action == "power.reboot", dry)
	case "bitlocker.enable":
		method := p.Method
		if method == "" {
			method = "XtsAes256"
		}
		res = a.actBitLockerEnable(ctx, p.Mount, method, boolOr(p.UsedSpaceOnly, true), dry)
	case "bitlocker.rotate":
		res = a.actRotate(ctx, p.Mount, dry)
	default:
		return protocol.CmdResult{}, false
	}
	if dry {
		res.DryRun = true
	}
	return res, true
}

func (a *Agent) actMessage(ctx context.Context, p actionParams, dry bool) protocol.CmdResult {
	if p.Text == "" {
		return failed("text is required")
	}
	if p.Title == "" {
		p.Title = "IT notice"
	}
	if dry {
		return planned([]string{fmt.Sprintf("show %q to all signed-in users", p.Title+": "+p.Text)}, nil)
	}
	if err := a.plat.ShowMessage(ctx, p.Title, p.Text); err != nil {
		return failed("show message: %v", err)
	}
	return protocol.CmdResult{OK: true, Output: "message shown"}
}

// ---------------- OS lock ----------------

func (a *Agent) actLockOS(ctx context.Context, notice string, dry bool) protocol.CmdResult {
	accounts, err := a.plat.LocalAccounts(ctx)
	if err != nil {
		return failed("list accounts: %v", err)
	}
	var targets []platform.Account
	var names []string
	for _, acc := range accounts {
		if acc.Enabled {
			targets = append(targets, acc)
			names = append(names, acc.Name)
		}
	}
	steps := []string{"show the lost-device notice at sign-in", fmt.Sprintf("disable %d local account(s) %v", len(targets), names), "sign out all sessions"}
	if dry {
		return planned(steps, map[string]any{"accounts": names})
	}
	caption, text, _ := a.plat.LegalNotice(ctx)
	// Persist what we are about to change first, so unlock works even after a crash here.
	_ = a.st.Update(func(s *state.State) {
		l := &s.Lock
		l.OSLocked, l.LockedAt = true, time.Now().Unix()
		if !l.NoticeSaved {
			l.PrevCaption, l.PrevText, l.NoticeSaved = caption, text, true
		}
		for _, t := range targets {
			if !slices.Contains(l.DisabledSIDs, t.SID) {
				l.DisabledSIDs = append(l.DisabledSIDs, t.SID)
			}
		}
	})
	var errs []error
	if err := a.plat.SetLegalNotice(ctx, "Device locked", notice); err != nil {
		errs = append(errs, fmt.Errorf("notice: %w", err))
	}
	for _, t := range targets {
		if err := a.plat.SetAccountEnabled(ctx, t.SID, false); err != nil {
			errs = append(errs, fmt.Errorf("disable %s: %w", t.Name, err))
		}
	}
	n, err := a.plat.LogoffSessions(ctx)
	if err != nil {
		errs = append(errs, fmt.Errorf("logoff: %w", err))
	}
	a.log.Warn("device OS-locked", "accounts", names, "sessions_signed_out", n)
	res := protocol.CmdResult{OK: len(errs) == 0, Output: fmt.Sprintf("disabled %d account(s), signed out %d session(s)", len(targets), n),
		Data: map[string]any{"accounts": names, "sessions": n}}
	if err := errors.Join(errs...); err != nil {
		res.Error = err.Error()
	}
	return res
}

// ---------------- BitLocker recovery lock ----------------

// escrowedRecovery returns an escrowed (server-acknowledged) recovery protector id on the volume.
func (a *Agent) escrowedRecovery(vol *platform.Volume) string {
	var acked []string
	a.st.View(func(s *state.State) { acked = slices.Clone(s.EscrowAcked) })
	for _, p := range vol.Protectors {
		if p.Type == "RecoveryPassword" && slices.Contains(acked, p.ID) {
			return p.ID
		}
	}
	return ""
}

func (a *Agent) actLockRecovery(ctx context.Context, mount, notice string, reboot, dry bool) protocol.CmdResult {
	if !a.plat.Capabilities(ctx).BitLocker {
		return failed("BitLocker is not available on this device")
	}
	vol, err := a.plat.Volume(ctx, mount)
	if err != nil {
		return failed("read volume %s: %v", mount, err)
	}
	if vol.VolumeStatus != "FullyEncrypted" || vol.ProtectionStatus != "On" {
		return failed("refusing: %s is %s / protection %s (must be FullyEncrypted with protection On)", mount, vol.VolumeStatus, vol.ProtectionStatus)
	}
	rp := a.escrowedRecovery(vol)
	if rp == "" {
		// Never force recovery without a server-confirmed recovery password: the device would be lost for good.
		return failed("refusing: no recovery password on %s has been escrowed and acknowledged by the server", mount)
	}
	steps := []string{"set the recovery-screen message", "remove TPM protectors (" + mount + " will demand the 48-digit recovery password)"}
	if reboot {
		steps = append(steps, fmt.Sprintf("reboot in %s", powerDelay))
	}
	if dry {
		return planned(steps, map[string]any{"escrowed_protector": rp})
	}
	_ = a.st.Update(func(s *state.State) {
		s.Lock.RecoveryLocked, s.Lock.RecoveryMount, s.Lock.LockedAt = true, mount, time.Now().Unix()
	})
	var warn string
	if err := a.plat.SetRecoveryMessage(ctx, notice); err != nil {
		warn = "recovery message not set: " + err.Error()
	}
	if err := a.plat.ForceRecovery(ctx, mount); err != nil {
		return failed("force recovery: %v", err)
	}
	a.log.Warn("BitLocker recovery lock applied", "mount", mount, "escrowed_protector", rp, "reboot", reboot)
	if reboot {
		if err := a.plat.Power(ctx, true, powerDelay, identity.ProductName+": device locked"); err != nil {
			warn = strings.TrimPrefix(warn+"; reboot: "+err.Error(), "; ")
		}
	}
	return protocol.CmdResult{OK: true, Output: "recovery lock applied" + map[bool]string{true: ", rebooting", false: ""}[reboot],
		Error: warn, Data: map[string]any{"escrowed_protector": rp}}
}

// ---------------- unlock ----------------

func (a *Agent) actUnlock(ctx context.Context, dry bool) protocol.CmdResult {
	var l state.LockState
	a.st.View(func(s *state.State) { l = s.Lock })
	var steps []string
	if len(l.DisabledSIDs) > 0 {
		steps = append(steps, fmt.Sprintf("re-enable %d account(s)", len(l.DisabledSIDs)))
	}
	if l.NoticeSaved {
		steps = append(steps, "restore the sign-in notice")
	}
	// After a recovery lock (server- or offline-triggered) the TPM protector is gone: add it back
	// and rotate the recovery password, which the user has just typed in.
	mount := l.RecoveryMount
	if mount == "" {
		mount = a.plat.SystemDrive()
	}
	caps := a.plat.Capabilities(ctx)
	var vol *platform.Volume
	needTPM := false
	if caps.BitLocker {
		if v, err := a.plat.Volume(ctx, mount); err == nil {
			vol = v
			needTPM = v.VolumeStatus != "FullyDecrypted" && !v.HasProtector("Tpm")
		}
	}
	if needTPM {
		if !caps.TPM {
			return failed("cannot restore automatic unlock: no ready TPM")
		}
		steps = append(steps, "re-add the TPM protector on "+mount, "rotate the recovery password", "clear the recovery-screen message")
	}
	if len(steps) == 0 {
		return protocol.CmdResult{OK: true, DryRun: dry, Output: "device is not locked"}
	}
	if dry {
		return planned(steps, nil)
	}
	var errs []error
	for _, sid := range l.DisabledSIDs {
		if err := a.plat.SetAccountEnabled(ctx, sid, true); err != nil {
			errs = append(errs, fmt.Errorf("enable %s: %w", sid, err))
		}
	}
	if l.NoticeSaved {
		if err := a.plat.SetLegalNotice(ctx, l.PrevCaption, l.PrevText); err != nil {
			errs = append(errs, fmt.Errorf("notice: %w", err))
		}
	}
	if needTPM && vol != nil {
		_ = a.plat.SetRecoveryMessage(ctx, "") // back to the default recovery-screen text
		if err := a.plat.AddTPMProtector(ctx, mount); err != nil {
			errs = append(errs, fmt.Errorf("add TPM protector: %w", err))
		} else if r := a.actRotate(ctx, mount, false); !r.OK {
			errs = append(errs, fmt.Errorf("rotate: %s", r.Error))
		}
	}
	if len(errs) > 0 {
		return protocol.CmdResult{Error: errors.Join(errs...).Error(), Output: "partially unlocked"}
	}
	_ = a.st.Update(func(s *state.State) { s.Lock = state.LockState{} })
	a.log.Warn("device unlocked")
	return protocol.CmdResult{OK: true, Output: "unlocked: " + strings.Join(steps, "; ")}
}

// ---------------- power ----------------

func (a *Agent) actPower(ctx context.Context, reboot, dry bool) protocol.CmdResult {
	what := map[bool]string{true: "reboot", false: "shut down"}[reboot]
	if dry {
		return planned([]string{fmt.Sprintf("%s in %s (forced)", what, powerDelay)}, nil)
	}
	if err := a.plat.Power(ctx, reboot, powerDelay, identity.ProductName+": requested by IT"); err != nil {
		return failed("%s: %v", what, err)
	}
	return protocol.CmdResult{OK: true, Output: what + " scheduled in " + powerDelay.String()}
}

// ---------------- BitLocker enable / rotate ----------------

// escrowAndWait sends the current recovery passwords and waits until the server acknowledges id.
func (a *Agent) escrowAndWait(ctx context.Context, id string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	var lastSend time.Time
	for time.Now().Before(deadline) {
		if time.Since(lastSend) > 30*time.Second {
			lastSend = time.Now()
			if err := a.escrowCheck(ctx, false); err != nil {
				a.log.Warn("escrow send failed", "err", err)
			}
		}
		var acked bool
		a.st.View(func(s *state.State) { acked = slices.Contains(s.EscrowAcked, id) })
		if acked {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	return fmt.Errorf("server did not acknowledge recovery password %s within %s", id, timeout)
}

func (a *Agent) actBitLockerEnable(ctx context.Context, mount, method string, usedSpaceOnly, dry bool) protocol.CmdResult {
	caps := a.plat.Capabilities(ctx)
	if !caps.BitLocker {
		return failed("BitLocker is not available on this device (edition %s)", caps.Edition)
	}
	if !caps.TPM {
		return failed("refusing: no ready TPM (an OS volume without TPM would need a password at every boot)")
	}
	vol, err := a.plat.Volume(ctx, mount)
	if err != nil {
		return failed("read volume %s: %v", mount, err)
	}
	if vol.VolumeStatus != "FullyDecrypted" {
		return protocol.CmdResult{OK: true, DryRun: dry, Output: fmt.Sprintf("%s already %s / protection %s", mount, vol.VolumeStatus, vol.ProtectionStatus)}
	}
	space := map[bool]string{true: "used space only", false: "full disk"}[usedSpaceOnly]
	steps := []string{"add a recovery password protector", "escrow it and wait for the server's acknowledgement",
		fmt.Sprintf("enable BitLocker on %s with TPM protector (%s, %s)", mount, method, space)}
	if dry {
		return planned(steps, nil)
	}
	key, err := a.plat.AddRecoveryPassword(ctx, mount)
	if err != nil {
		return failed("add recovery password: %v", err)
	}
	if err := a.escrowAndWait(ctx, key.ProtectorID, escrowTimeout); err != nil {
		_ = a.plat.RemoveProtector(ctx, mount, key.ProtectorID)
		return failed("BitLocker NOT enabled: %v", err)
	}
	if err := a.plat.EnableBitLocker(ctx, mount, method, usedSpaceOnly); err != nil {
		return failed("enable BitLocker: %v (recovery password %s is escrowed)", err, key.ProtectorID)
	}
	a.log.Warn("BitLocker enabled", "mount", mount, "method", method, "protector", key.ProtectorID)
	return protocol.CmdResult{OK: true, Output: fmt.Sprintf("encryption started on %s; recovery password escrowed first", mount),
		Data: map[string]any{"protector_id": key.ProtectorID}}
}

func (a *Agent) actRotate(ctx context.Context, mount string, dry bool) protocol.CmdResult {
	vol, err := a.plat.Volume(ctx, mount)
	if err != nil {
		return failed("read volume %s: %v", mount, err)
	}
	if vol.VolumeStatus == "FullyDecrypted" {
		return failed("BitLocker is not enabled on %s", mount)
	}
	var old []string
	for _, p := range vol.Protectors {
		if p.Type == "RecoveryPassword" {
			old = append(old, p.ID)
		}
	}
	steps := []string{"add a new recovery password", "escrow it and wait for acknowledgement", fmt.Sprintf("remove %d old recovery password(s)", len(old))}
	if dry {
		return planned(steps, map[string]any{"old": old})
	}
	key, err := a.plat.AddRecoveryPassword(ctx, mount)
	if err != nil {
		return failed("add recovery password: %v", err)
	}
	if err := a.escrowAndWait(ctx, key.ProtectorID, escrowTimeout); err != nil {
		_ = a.plat.RemoveProtector(ctx, mount, key.ProtectorID)
		return failed("rotation aborted, old passwords kept: %v", err)
	}
	var errs []error
	for _, id := range old {
		if err := a.plat.RemoveProtector(ctx, mount, id); err != nil {
			errs = append(errs, fmt.Errorf("remove %s: %w", id, err))
		}
	}
	_ = a.escrowCheck(ctx, false) // refresh the escrow bookkeeping (old ids disappear)
	res := protocol.CmdResult{OK: len(errs) == 0, Output: fmt.Sprintf("rotated: new %s, removed %d", key.ProtectorID, len(old)-len(errs)),
		Data: map[string]any{"protector_id": key.ProtectorID, "removed": old}}
	if len(errs) > 0 {
		res.Error = errors.Join(errs...).Error()
	}
	return res
}
