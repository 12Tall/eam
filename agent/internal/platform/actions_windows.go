//go:build windows

package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"wdga-eam/agent/internal/protocol"
)

var (
	reMount     = regexp.MustCompile(`^[A-Za-z]:$`)
	reProtector = regexp.MustCompile(`^\{[0-9A-Fa-f-]{36}\}$`)
	reSID       = regexp.MustCompile(`^S-1-[0-9-]+$`)
	methods     = map[string]bool{"XtsAes128": true, "XtsAes256": true, "Aes128": true, "Aes256": true}
)

func checkMount(m string) error {
	if !reMount.MatchString(m) {
		return fmt.Errorf("invalid mount %q", m)
	}
	return nil
}

// psJSON runs a script whose stdout is JSON and strips a UTF-8 BOM.
func psJSON(ctx context.Context, script string, timeout time.Duration) ([]byte, error) {
	out, err := runPowerShell(ctx, "$ErrorActionPreference='Stop'\n[Console]::OutputEncoding=[Text.Encoding]::UTF8\n"+script, timeout)
	if err != nil {
		return nil, err
	}
	return bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf")), nil
}

func psRun(ctx context.Context, script string) error {
	_, err := runPowerShell(ctx, "$ErrorActionPreference='Stop'\n"+script, 2*time.Minute)
	return err
}

func sys32(name string) string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", name)
}

func (w *win) SystemDrive() string {
	if d := os.Getenv("SystemDrive"); reMount.MatchString(d) {
		return strings.ToUpper(d)
	}
	return "C:"
}

func (w *win) ShowMessage(ctx context.Context, title, text string) error {
	msg := text
	if title != "" {
		msg = title + ": " + text
	}
	out, err := hiddenCmd(ctx, sys32("msg.exe"), "*", "/TIME:600", msg).CombinedOutput()
	if err != nil {
		return fmt.Errorf("msg.exe: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (w *win) LocalAccounts(ctx context.Context) ([]Account, error) {
	out, err := psJSON(ctx, `ConvertTo-Json -Compress -InputObject @(Get-LocalUser | ForEach-Object { [pscustomobject]@{ name=[string]$_.Name; sid=[string]$_.SID; enabled=[bool]$_.Enabled } })`, time.Minute)
	if err != nil {
		return nil, err
	}
	var acc []Account
	return acc, json.Unmarshal(out, &acc)
}

func (w *win) SetAccountEnabled(ctx context.Context, sid string, enabled bool) error {
	if !reSID.MatchString(sid) {
		return fmt.Errorf("invalid SID %q", sid)
	}
	verb := "Disable-LocalUser"
	if enabled {
		verb = "Enable-LocalUser"
	}
	return psRun(ctx, verb+" -SID '"+sid+"'")
}

var (
	wtsapi           = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSLogoffSes = wtsapi.NewProc("WTSLogoffSession")
)

// LogoffSessions signs out every interactive session (active or disconnected).
func (w *win) LogoffSessions(ctx context.Context) (int, error) {
	var info *windows.WTS_SESSION_INFO
	var count uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &count); err != nil {
		return 0, err
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	sessions := unsafe.Slice(info, count)
	n := 0
	var errs []error
	for _, s := range sessions {
		// 0 = WTSActive, 1 = WTSConnected, 4 = WTSDisconnected; session 0 is services
		if s.SessionID == 0 || (s.State != 0 && s.State != 1 && s.State != 4) {
			continue
		}
		r, _, err := procWTSLogoffSes.Call(0, uintptr(s.SessionID), 0)
		if r == 0 {
			errs = append(errs, fmt.Errorf("session %d: %w", s.SessionID, err))
			continue
		}
		n++
	}
	return n, errors.Join(errs...)
}

const policiesSystem = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`

func (w *win) LegalNotice(ctx context.Context) (string, string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, policiesSystem, registry.QUERY_VALUE)
	if err != nil {
		return "", "", err
	}
	defer k.Close()
	c, _, _ := k.GetStringValue("legalnoticecaption")
	t, _, _ := k.GetStringValue("legalnoticetext")
	return c, t, nil
}

func (w *win) SetLegalNotice(ctx context.Context, caption, text string) error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, policiesSystem, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetStringValue("legalnoticecaption", caption); err != nil {
		return err
	}
	return k.SetStringValue("legalnoticetext", text)
}

// SetRecoveryMessage sets the pre-boot BitLocker recovery screen message
// (policy "Configure pre-boot recovery message and URL"; source 2 = custom message).
//
// BitLocker copies this policy into the boot metadata only when its service (BDESVC) starts —
// at boot, or on a service restart. A registry write or gpupdate alone is NOT enough (verified
// in the Windows VM test), so the service is restarted here.
func (w *win) SetRecoveryMessage(ctx context.Context, text string) error {
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, `SOFTWARE\Policies\Microsoft\FVE`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	if text == "" {
		_ = k.DeleteValue("RecoveryKeyMessageSource")
		_ = k.DeleteValue("RecoveryKeyMessage")
	} else {
		if err := k.SetDWordValue("RecoveryKeyMessageSource", 2); err != nil {
			k.Close()
			return err
		}
		if err := k.SetStringValue("RecoveryKeyMessage", text); err != nil {
			k.Close()
			return err
		}
	}
	k.Close()
	return psRun(ctx, "Restart-Service BDESVC -Force")
}

func (w *win) Volume(ctx context.Context, mount string) (*Volume, error) {
	vols, err := w.bitlockerVolumes(ctx)
	if err != nil {
		return nil, err
	}
	for _, v := range vols {
		if strings.EqualFold(v.MountPoint, mount) {
			vol := &Volume{Mount: v.MountPoint, VolumeType: v.VolumeType, VolumeStatus: v.VolumeStatus,
				ProtectionStatus: v.ProtectionStatus, EncryptionPercentage: v.EncryptionPercentage, EncryptionMethod: v.EncryptionMethod}
			for _, k := range v.KeyProtectors {
				vol.Protectors = append(vol.Protectors, Protector{ID: k.ID, Type: k.Type})
			}
			return vol, nil
		}
	}
	return nil, fmt.Errorf("volume %s not found", mount)
}

func (w *win) AddRecoveryPassword(ctx context.Context, mount string) (protocol.EscrowKey, error) {
	if err := checkMount(mount); err != nil {
		return protocol.EscrowKey{}, err
	}
	out, err := psJSON(ctx, `$m='`+mount+`'
$before=@((Get-BitLockerVolume -MountPoint $m).KeyProtector | ForEach-Object { [string]$_.KeyProtectorId })
$null = Add-BitLockerKeyProtector -MountPoint $m -RecoveryPasswordProtector -WarningAction SilentlyContinue
$new = (Get-BitLockerVolume -MountPoint $m).KeyProtector | Where-Object { ([string]$_.KeyProtectorType) -eq 'RecoveryPassword' -and $before -notcontains [string]$_.KeyProtectorId } | Select-Object -First 1
if (-not $new) { throw 'no new recovery password protector' }
ConvertTo-Json -Compress -InputObject @{ id=[string]$new.KeyProtectorId; password=[string]$new.RecoveryPassword }`, 2*time.Minute)
	if err != nil {
		return protocol.EscrowKey{}, err
	}
	var r struct{ ID, Password string }
	if err := json.Unmarshal(out, &r); err != nil || r.ID == "" || r.Password == "" {
		return protocol.EscrowKey{}, fmt.Errorf("parse new protector: %v", err)
	}
	return protocol.EscrowKey{Mount: strings.ToUpper(mount), ProtectorID: r.ID, RecoveryPassword: r.Password}, nil
}

func (w *win) RemoveProtector(ctx context.Context, mount, id string) error {
	if err := checkMount(mount); err != nil {
		return err
	}
	if !reProtector.MatchString(id) {
		return fmt.Errorf("invalid protector id %q", id)
	}
	return psRun(ctx, `Remove-BitLockerKeyProtector -MountPoint '`+mount+`' -KeyProtectorId '`+id+`' | Out-Null`)
}

func (w *win) AddTPMProtector(ctx context.Context, mount string) error {
	if err := checkMount(mount); err != nil {
		return err
	}
	return psRun(ctx, `Add-BitLockerKeyProtector -MountPoint '`+mount+`' -TpmProtector -WarningAction SilentlyContinue | Out-Null`)
}

func (w *win) EnableBitLocker(ctx context.Context, mount, method string, usedSpaceOnly bool) error {
	if err := checkMount(mount); err != nil {
		return err
	}
	if !methods[method] {
		return fmt.Errorf("invalid encryption method %q", method)
	}
	extra := ""
	if usedSpaceOnly {
		extra = " -UsedSpaceOnly"
	}
	return psRun(ctx, `Enable-BitLocker -MountPoint '`+mount+`' -EncryptionMethod `+method+` -TpmProtector -SkipHardwareTest`+extra+` -WarningAction SilentlyContinue | Out-Null`)
}

func (w *win) ForceRecovery(ctx context.Context, mount string) error {
	if err := checkMount(mount); err != nil {
		return err
	}
	out, err := hiddenCmd(ctx, sys32("manage-bde.exe"), "-forcerecovery", mount).CombinedOutput()
	if err != nil {
		return fmt.Errorf("manage-bde -forcerecovery: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (w *win) Power(ctx context.Context, reboot bool, delay time.Duration, reason string) error {
	mode := "/s"
	if reboot {
		mode = "/r"
	}
	args := []string{mode, "/f", "/t", strconv.Itoa(int(delay.Seconds()))}
	if reason != "" {
		args = append(args, "/c", reason)
	}
	out, err := hiddenCmd(ctx, sys32("shutdown.exe"), args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("shutdown: %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
