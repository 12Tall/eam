//go:build windows

package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func (w *win) Volumes(ctx context.Context) ([]Volume, error) {
	vols, err := w.bitlockerVolumes(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]Volume, 0, len(vols))
	for _, v := range vols {
		vol := Volume{Mount: v.MountPoint, VolumeType: v.VolumeType, VolumeStatus: v.VolumeStatus,
			ProtectionStatus: v.ProtectionStatus, EncryptionPercentage: v.EncryptionPercentage, EncryptionMethod: v.EncryptionMethod}
		for _, k := range v.KeyProtectors {
			vol.Protectors = append(vol.Protectors, Protector{ID: k.ID, Type: k.Type})
		}
		out = append(out, vol)
	}
	return out, nil
}

// CryptoErase: the new recovery password exists only inside this PowerShell process and is never
// written to stdout; afterwards it is the only protector, so nobody can unlock the volume.
func (w *win) CryptoErase(ctx context.Context, mount string) (int, error) {
	if err := checkMount(mount); err != nil {
		return 0, err
	}
	out, err := psJSON(ctx, `$m='`+mount+`'
$before = @((Get-BitLockerVolume -MountPoint $m).KeyProtector | ForEach-Object { [string]$_.KeyProtectorId })
$null = Add-BitLockerKeyProtector -MountPoint $m -RecoveryPasswordProtector -WarningAction SilentlyContinue
$v = Get-BitLockerVolume -MountPoint $m
$newId = [string]($v.KeyProtector | Where-Object { ([string]$_.KeyProtectorType) -eq 'RecoveryPassword' -and $before -notcontains [string]$_.KeyProtectorId } | Select-Object -First 1).KeyProtectorId
if (-not $newId) { throw 'no new recovery password protector' }
$ids = @($v.KeyProtector | ForEach-Object { [string]$_.KeyProtectorId } | Where-Object { $_ -ne $newId })
$v = $null
$removed = 0
foreach ($id in $ids) { $null = Remove-BitLockerKeyProtector -MountPoint $m -KeyProtectorId $id -WarningAction SilentlyContinue; $removed++ }
[GC]::Collect()
$left = @((Get-BitLockerVolume -MountPoint $m).KeyProtector)
if ($left.Count -ne 1 -or [string]$left[0].KeyProtectorId -ne $newId) { throw "expected only the new protector, found $($left.Count)" }
$left = $null
ConvertTo-Json -Compress -InputObject @{ removed = $removed }`, 3*time.Minute)
	if err != nil {
		return 0, err
	}
	var r struct{ Removed int }
	if err := json.Unmarshal(out, &r); err != nil {
		return 0, fmt.Errorf("parse crypto-erase output: %w", err)
	}
	return r.Removed, nil
}

// MDMWipe calls MDM_RemoteWipe through the WMI bridge (requires SYSTEM, which the service is).
func (w *win) MDMWipe(ctx context.Context, protected bool) error {
	method := "doWipeMethod"
	if protected {
		method = "doWipeProtectedMethod"
	}
	_, err := psJSON(ctx, `$ns = 'root\cimv2\mdm\dmmap'
$inst = Get-CimInstance -Namespace $ns -ClassName 'MDM_RemoteWipe' -Filter "ParentID='./Vendor/MSFT' and InstanceID='RemoteWipe'"
if (-not $inst) { throw 'MDM_RemoteWipe instance not found' }
$session = New-CimSession
$params = New-Object Microsoft.Management.Infrastructure.CimMethodParametersCollection
$params.Add([Microsoft.Management.Infrastructure.CimMethodParameter]::Create('param', '', 'String', 'In'))
$r = $session.InvokeMethod($ns, $inst, '`+method+`', $params)
ConvertTo-Json -Compress -InputObject @{ ok = $true }`, 2*time.Minute)
	return err
}

// RunScript writes the script to workDir and runs it with powershell -File or cmd /c. All
// processes it starts are put in a job object, so a timeout kills the whole tree.
func (w *win) RunScript(ctx context.Context, shell, script, workDir string, timeout time.Duration) (ScriptResult, error) {
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return ScriptResult{}, err
	}
	var path string
	var cmd *exec.Cmd
	body := strings.ReplaceAll(strings.ReplaceAll(script, "\r\n", "\n"), "\n", "\r\n")
	switch shell {
	case "powershell", "":
		path = filepath.Join(workDir, "script.ps1")
		// UTF-8 BOM so Windows PowerShell 5.1 reads non-ASCII text; UTF-8 output for the capture.
		content := "\uFEFF[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\r\n" + body
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return ScriptResult{}, err
		}
		ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
		cmd = hiddenCmd(context.Background(), ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", path)
	case "cmd":
		path = filepath.Join(workDir, "script.cmd")
		if err := os.WriteFile(path, []byte("@echo off\r\nchcp 65001 >nul\r\n"+body+"\r\n"), 0o600); err != nil {
			return ScriptResult{}, err
		}
		cmd = hiddenCmd(context.Background(), sys32("cmd.exe"), "/d", "/c", path)
	default:
		return ScriptResult{}, fmt.Errorf("unsupported shell %q", shell)
	}
	cmd.Dir = workDir
	out, errb := &limitedBuffer{max: ScriptMaxStdout}, &limitedBuffer{max: ScriptMaxStderr}
	cmd.Stdout, cmd.Stderr = out, errb
	cmd.WaitDelay = 5 * time.Second // grandchildren holding the pipes open must not block us

	job, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		return ScriptResult{}, err
	}
	defer windows.CloseHandle(job)
	if err := cmd.Start(); err != nil {
		return ScriptResult{}, err
	}
	if h, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(cmd.Process.Pid)); err == nil {
		_ = windows.AssignProcessToJobObject(job, h)
		windows.CloseHandle(h)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	timedOut := false
	select {
	case err = <-done:
	case <-tctx.Done():
		timedOut = errors.Is(tctx.Err(), context.DeadlineExceeded)
		_ = windows.TerminateJobObject(job, 1)
		_ = cmd.Process.Kill() // in case the process could not be put into the job
		err = <-done
	}
	res := ScriptResult{Stdout: out.buf, Stderr: errb.buf, StdoutTotal: out.total, StderrTotal: errb.total, TimedOut: timedOut}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		res.ExitCode = ee.ExitCode()
	case errors.Is(err, exec.ErrWaitDelay):
		res.ExitCode = cmd.ProcessState.ExitCode()
	default:
		return res, err
	}
	return res, nil
}

func (w *win) Protected() ProtectedPaths {
	sd := w.SystemDrive() + `\`
	env := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	return ProtectedPaths{
		Trees: []string{env("SystemRoot", sd+"Windows"), env("ProgramFiles", sd+"Program Files"),
			env("ProgramFiles(x86)", sd+"Program Files (x86)"), env("ProgramW6432", sd+"Program Files"),
			env("ProgramData", sd+"ProgramData"), sd + "Recovery", sd + "System Volume Information", sd + "Boot",
			sd + "Users\\Default", sd + "Users\\All Users", sd + "Documents and Settings"},
		Exact: []string{sd + "Users", sd + "Users\\Public"},
	}
}

func (w *win) FileRoots() []string {
	var roots []string
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return []string{w.SystemDrive() + `\`}
	}
	for i := 0; i < 26; i++ {
		if mask&(1<<i) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, _ := windows.UTF16PtrFromString(root)
		switch windows.GetDriveType(p) {
		case windows.DRIVE_FIXED, windows.DRIVE_REMOVABLE:
			roots = append(roots, root)
		}
	}
	return roots
}

const (
	attrHidden   = 0x2
	attrSystem   = 0x4
	attrOffline  = 0x1000
	attrRecallDA = 0x400000 // FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS (OneDrive placeholder)
	attrRecallOp = 0x40000  // FILE_ATTRIBUTE_RECALL_ON_OPEN
)

// FileAttrs reports hidden, system and offline (cloud placeholder: reading it would download it).
func FileAttrs(fi os.FileInfo) (hidden, system, offline bool) {
	d, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return false, false, false
	}
	a := d.FileAttributes
	return a&attrHidden != 0, a&attrSystem != 0, a&(attrOffline|attrRecallDA|attrRecallOp) != 0
}

// WindowsLocation uses System.Device.Location (the Windows location platform: Wi-Fi, cell, GNSS).
// It needs the location service enabled for the device; the result says why when it is not.
func (w *win) WindowsLocation(ctx context.Context) (*Location, error) {
	out, err := psJSON(ctx, `Add-Type -AssemblyName System.Device
$w = New-Object System.Device.Location.GeoCoordinateWatcher([System.Device.Location.GeoPositionAccuracy]::High)
$null = $w.TryStart($false, [TimeSpan]::FromSeconds(5))
$deadline = (Get-Date).AddSeconds(25)
while ((Get-Date) -lt $deadline -and [string]$w.Permission -ne 'Denied' -and ([string]$w.Status -ne 'Ready' -or $w.Position.Location.IsUnknown)) { Start-Sleep -Milliseconds 500 }
$p = $w.Position.Location
$svc = [string](Get-Service lfsvc -ErrorAction SilentlyContinue).Status
$consent = [string](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location' -ErrorAction SilentlyContinue).Value
$r = @{ status = [string]$w.Status; permission = [string]$w.Permission; unknown = [bool]$p.IsUnknown; service = $svc; consent = $consent }
if (-not $p.IsUnknown) { $r.lat = $p.Latitude; $r.lon = $p.Longitude; $r.accuracy = $p.HorizontalAccuracy }
$w.Stop()
ConvertTo-Json -Compress -InputObject $r`, time.Minute)
	if err != nil {
		return nil, err
	}
	var r struct {
		Status, Permission, Service, Consent string
		Unknown                              bool
		Lat, Lon, Accuracy                   float64
	}
	if err := json.Unmarshal(out, &r); err != nil {
		return nil, fmt.Errorf("parse location output: %w", err)
	}
	if r.Unknown {
		return nil, fmt.Errorf("no Windows location fix (status %s, permission %s, location service %q, device consent %q)",
			r.Status, r.Permission, r.Service, r.Consent)
	}
	return &Location{Source: "windows", Lat: r.Lat, Lon: r.Lon, AccuracyM: r.Accuracy}, nil
}

// Signature uses Get-AuthenticodeSignature (WinVerifyTrust): status, signer subject and thumbprint.
func (w *win) Signature(ctx context.Context, path string) (Signature, error) {
	lit := "'" + strings.ReplaceAll(path, "'", "''") + "'"
	out, err := psJSON(ctx, `$s = Get-AuthenticodeSignature -LiteralPath `+lit+`
ConvertTo-Json -Compress -InputObject @{ status = [string]$s.Status; subject = [string]$s.SignerCertificate.Subject; thumbprint = [string]$s.SignerCertificate.Thumbprint }`, time.Minute)
	if err != nil {
		return Signature{}, err
	}
	var sig Signature
	if err := json.Unmarshal(out, &sig); err != nil {
		return Signature{}, fmt.Errorf("parse signature: %w", err)
	}
	return sig, nil
}
