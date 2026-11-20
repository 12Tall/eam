//go:build windows

package platform

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"

	"github.com/yusufpapurcu/wmi"
	"golang.org/x/sys/windows/registry"

	"wdga-eam/agent/internal/protocol"
)

type win struct {
	dataDir string
	boot    time.Time

	capsMu   sync.Mutex
	caps     protocol.Capabilities
	capsTime time.Time
}

func New(dataDir string) Platform {
	w := &win{dataDir: dataDir, boot: time.Now()}
	var os []struct{ LastBootUpTime string }
	if err := wmi.Query("SELECT LastBootUpTime FROM Win32_OperatingSystem", &os); err == nil && len(os) > 0 {
		if t, ok := parseWMITime(os[0].LastBootUpTime); ok {
			w.boot = t
		}
	}
	return w
}

func (w *win) Name() string        { return "windows" }
func (w *win) BootTime() time.Time { return w.boot }

// ---------- capabilities ----------

func (w *win) Capabilities(ctx context.Context) protocol.Capabilities {
	w.capsMu.Lock()
	defer w.capsMu.Unlock()
	if time.Since(w.capsTime) < 10*time.Minute && !w.capsTime.IsZero() {
		return w.caps
	}
	c := protocol.Capabilities{Platform: "windows", Edition: editionID(), IsContainer: isContainer()}
	if !c.IsContainer {
		if _, err := w.bitlockerVolumes(ctx); err == nil && !isHomeEdition(c.Edition) {
			c.BitLocker = true
		}
		if t, err := queryTPM(); err == nil && t.Present {
			c.TPM = t.Ready
		}
		var mdm []struct{ InstanceID string }
		if err := wmi.QueryNamespace("SELECT InstanceID FROM MDM_RemoteWipe", &mdm, `root\cimv2\mdm\dmmap`); err == nil && len(mdm) > 0 {
			c.MDMWipe = true
		}
	}
	w.caps, w.capsTime = c, time.Now()
	return c
}

func isHomeEdition(e string) bool { return strings.HasPrefix(strings.ToLower(e), "core") }

func isContainer() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control`, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	_, _, err = k.GetIntegerValue("ContainerType")
	return err == nil
}

func ntCurrentVersion() (edition, displayVersion, build string) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	edition, _, _ = k.GetStringValue("EditionID")
	displayVersion, _, _ = k.GetStringValue("DisplayVersion")
	build, _, _ = k.GetStringValue("CurrentBuild")
	if ubr, _, err := k.GetIntegerValue("UBR"); err == nil && build != "" {
		build = build + "." + strconv.FormatUint(ubr, 10)
	}
	return
}

func editionID() string { e, _, _ := ntCurrentVersion(); return e }

// ---------- identity / users ----------

type win32ComputerSystem struct {
	Manufacturer, Model, Domain, Workgroup, UserName, DNSHostName string
	PartOfDomain                                                  bool
	TotalPhysicalMemory                                           uint64
	NumberOfLogicalProcessors                                     uint32
}

func computerSystem() (*win32ComputerSystem, error) {
	var cs []win32ComputerSystem
	if err := wmi.Query("SELECT Manufacturer, Model, Domain, Workgroup, UserName, DNSHostName, PartOfDomain, TotalPhysicalMemory, NumberOfLogicalProcessors FROM Win32_ComputerSystem", &cs); err != nil {
		return nil, err
	}
	if len(cs) == 0 {
		return nil, fmt.Errorf("no Win32_ComputerSystem")
	}
	return &cs[0], nil
}

func biosSerial() (serial, version string) {
	var b []struct{ SerialNumber, SMBIOSBIOSVersion string }
	if wmi.Query("SELECT SerialNumber, SMBIOSBIOSVersion FROM Win32_BIOS", &b) == nil && len(b) > 0 {
		return strings.TrimSpace(b[0].SerialNumber), b[0].SMBIOSBIOSVersion
	}
	return "", ""
}

func (w *win) ConsoleUser(ctx context.Context) string {
	if cs, err := computerSystem(); err == nil {
		return cs.UserName
	}
	return ""
}

func (w *win) Identity(ctx context.Context) (hostname, serial, manufacturer, model, osName string) {
	hostname, _ = os.Hostname()
	serial, _ = biosSerial()
	if cs, err := computerSystem(); err == nil {
		manufacturer, model = cs.Manufacturer, cs.Model
	}
	var o []struct{ Caption string }
	if wmi.Query("SELECT Caption FROM Win32_OperatingSystem", &o) == nil && len(o) > 0 {
		osName = o[0].Caption
	}
	return
}

// ---------- inventory ----------

func (w *win) CollectInventory(ctx context.Context) *Inventory {
	inv := &Inventory{CollectedAt: time.Now().Unix()}
	fail := func(area string, err error) {
		if err != nil {
			inv.Errors = append(inv.Errors, area+": "+err.Error())
		}
	}
	inv.Caps = w.Capabilities(ctx)

	// hardware
	cs, err := computerSystem()
	fail("computer_system", err)
	if cs != nil {
		inv.Hardware.Manufacturer, inv.Hardware.Model = cs.Manufacturer, cs.Model
		inv.Hardware.RAMBytes = cs.TotalPhysicalMemory
		inv.Hardware.LogicalProcessors = cs.NumberOfLogicalProcessors
		inv.OS.Domain, inv.OS.PartOfDomain, inv.OS.Workgroup = cs.Domain, cs.PartOfDomain, cs.Workgroup
		inv.Users.ConsoleUser = cs.UserName
	}
	inv.Hardware.Serial, inv.Hardware.BIOSVersion = biosSerial()
	var cpu []struct {
		Name          string
		NumberOfCores uint32
	}
	if err := wmi.Query("SELECT Name, NumberOfCores FROM Win32_Processor", &cpu); err == nil && len(cpu) > 0 {
		inv.Hardware.CPU = strings.TrimSpace(cpu[0].Name)
		for _, c := range cpu {
			inv.Hardware.Cores += c.NumberOfCores
		}
	} else {
		fail("cpu", err)
	}
	var disks []struct {
		Model, InterfaceType, SerialNumber string
		Size                               uint64
	}
	fail("disks", wmi.Query("SELECT Model, InterfaceType, SerialNumber, Size FROM Win32_DiskDrive", &disks))
	for _, d := range disks {
		inv.Hardware.Disks = append(inv.Hardware.Disks, Disk{Model: d.Model, SizeBytes: d.Size, Interface: d.InterfaceType, Serial: strings.TrimSpace(d.SerialNumber)})
	}
	var ld []struct {
		DeviceID, FileSystem string
		Size, FreeSpace      uint64
	}
	fail("logical_disks", wmi.Query("SELECT DeviceID, FileSystem, Size, FreeSpace FROM Win32_LogicalDisk WHERE DriveType=3", &ld))
	for _, d := range ld {
		inv.Hardware.LogicalDisks = append(inv.Hardware.LogicalDisks, LogicalDisk{Name: d.DeviceID, FS: d.FileSystem, SizeBytes: d.Size, FreeBytes: d.FreeSpace})
	}

	// OS
	var o []struct{ Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, CSName string }
	if err := wmi.Query("SELECT Caption, Version, BuildNumber, OSArchitecture, InstallDate, LastBootUpTime, CSName FROM Win32_OperatingSystem", &o); err == nil && len(o) > 0 {
		inv.OS.Caption, inv.OS.Version, inv.OS.Build, inv.OS.Arch, inv.OS.Hostname = o[0].Caption, o[0].Version, o[0].BuildNumber, o[0].OSArchitecture, o[0].CSName
		if t, ok := parseWMITime(o[0].InstallDate); ok {
			inv.OS.InstallDate = t.Unix()
		}
		if t, ok := parseWMITime(o[0].LastBootUpTime); ok {
			inv.OS.LastBoot = t.Unix()
		}
	} else {
		fail("os", err)
	}
	edition, displayVersion, build := ntCurrentVersion()
	inv.OS.Edition, inv.OS.DisplayVersion = edition, displayVersion
	if build != "" {
		inv.OS.Build = build
	}
	var qfe []struct{ HotFixID, InstalledOn string }
	fail("hotfixes", wmi.Query("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering", &qfe))
	for _, h := range qfe {
		inv.OS.Hotfixes = append(inv.OS.Hotfixes, Hotfix{ID: h.HotFixID, InstalledOn: h.InstalledOn})
	}

	// BitLocker (recovery passwords stripped) + TPM
	if !inv.Caps.IsContainer {
		vols, err := w.bitlockerVolumes(ctx)
		fail("bitlocker", err)
		for _, v := range vols {
			vol := Volume{Mount: v.MountPoint, VolumeType: v.VolumeType, VolumeStatus: v.VolumeStatus, ProtectionStatus: v.ProtectionStatus,
				EncryptionPercentage: v.EncryptionPercentage, EncryptionMethod: v.EncryptionMethod}
			for _, k := range v.KeyProtectors {
				vol.Protectors = append(vol.Protectors, Protector{ID: k.ID, Type: k.Type})
			}
			inv.BitLocker = append(inv.BitLocker, vol)
		}
		t, err := queryTPM()
		fail("tpm", err)
		inv.TPM = t
	}

	// users
	inv.Users.Local, err = localUsers()
	fail("users", err)

	// software
	inv.Software = installedSoftware()

	// network
	var nics []struct {
		Description, MACAddress                           string
		IPAddress, DefaultIPGateway, DNSServerSearchOrder []string
		DHCPEnabled                                       bool
	}
	fail("network", wmi.Query("SELECT Description, MACAddress, IPAddress, DefaultIPGateway, DNSServerSearchOrder, DHCPEnabled FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled=TRUE", &nics))
	for _, n := range nics {
		inv.Network.Adapters = append(inv.Network.Adapters, Adapter{Description: n.Description, MAC: n.MACAddress, IPs: n.IPAddress,
			Gateways: n.DefaultIPGateway, DNS: n.DNSServerSearchOrder, DHCP: n.DHCPEnabled})
	}
	inv.Network.SSID = wifiSSID(ctx)

	// location (IP based). Windows Location API: phase 4, behind policy.location_windows.
	if loc, err := IPLocation(ctx); err == nil {
		inv.Location, inv.Network.PublicIP = loc, loc.IP
	} else {
		fail("location", err)
	}
	return inv
}

func queryTPM() (*TPM, error) {
	var t []struct {
		IsActivated_InitialValue, IsEnabled_InitialValue, IsOwned_InitialValue bool
		SpecVersion, ManufacturerIdTxt                                         string
	}
	if err := wmi.QueryNamespace("SELECT IsActivated_InitialValue, IsEnabled_InitialValue, IsOwned_InitialValue, SpecVersion, ManufacturerIdTxt FROM Win32_Tpm", &t, `root\CIMV2\Security\MicrosoftTpm`); err != nil {
		return nil, err
	}
	if len(t) == 0 {
		return &TPM{Present: false}, nil
	}
	spec, _, _ := strings.Cut(t[0].SpecVersion, ",")
	return &TPM{Present: true, Ready: t[0].IsActivated_InitialValue && t[0].IsEnabled_InitialValue && t[0].IsOwned_InitialValue,
		SpecVersion: strings.TrimSpace(spec), Manufacturer: strings.TrimSpace(t[0].ManufacturerIdTxt)}, nil
}

func localUsers() ([]LocalUser, error) {
	var ua []struct {
		Name, FullName, SID string
		Disabled            bool
	}
	if err := wmi.Query("SELECT Name, FullName, SID, Disabled FROM Win32_UserAccount WHERE LocalAccount=TRUE", &ua); err != nil {
		return nil, err
	}
	var prof []struct{ Name, LastLogon string }
	_ = wmi.Query("SELECT Name, LastLogon FROM Win32_NetworkLoginProfile", &prof)
	last := map[string]int64{}
	for _, p := range prof {
		_, user, _ := strings.Cut(p.Name, `\`)
		if t, ok := parseWMITime(p.LastLogon); ok {
			last[strings.ToLower(user)] = t.Unix()
		}
	}
	out := make([]LocalUser, 0, len(ua))
	for _, u := range ua {
		out = append(out, LocalUser{Name: u.Name, FullName: u.FullName, SID: u.SID, Disabled: u.Disabled, LastLogon: last[strings.ToLower(u.Name)]})
	}
	return out, nil
}

const uninstallPath = `SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall`

func installedSoftware() []Software {
	seen := map[string]bool{}
	var out []Software
	read := func(root registry.Key, path string, access uint32, scope string) {
		k, err := registry.OpenKey(root, path, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|access)
		if err != nil {
			return
		}
		defer k.Close()
		names, _ := k.ReadSubKeyNames(-1)
		for _, n := range names {
			sk, err := registry.OpenKey(k, n, registry.QUERY_VALUE|access)
			if err != nil {
				continue
			}
			name, _, _ := sk.GetStringValue("DisplayName")
			sys, _, _ := sk.GetIntegerValue("SystemComponent")
			parent, _, _ := sk.GetStringValue("ParentKeyName")
			if name == "" || sys == 1 || parent != "" {
				sk.Close()
				continue
			}
			ver, _, _ := sk.GetStringValue("DisplayVersion")
			pub, _, _ := sk.GetStringValue("Publisher")
			date, _, _ := sk.GetStringValue("InstallDate")
			sk.Close()
			key := strings.ToLower(name + "|" + ver)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, Software{Name: name, Version: ver, Publisher: pub, InstallDate: date, Scope: scope})
		}
	}
	read(registry.LOCAL_MACHINE, uninstallPath, registry.WOW64_64KEY, "machine")
	read(registry.LOCAL_MACHINE, uninstallPath, registry.WOW64_32KEY, "machine")
	if hku, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS); err == nil {
		sids, _ := hku.ReadSubKeyNames(-1)
		hku.Close()
		for _, sid := range sids {
			if strings.HasPrefix(sid, "S-1-5-21-") && !strings.HasSuffix(sid, "_Classes") {
				read(registry.USERS, sid+`\`+uninstallPath, 0, "user:"+sid)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

func wifiSSID(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := hiddenCmd(ctx, "netsh", "wlan", "show", "interfaces").Output()
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "SSID") && !strings.HasPrefix(line, "BSSID") {
			if _, v, ok := strings.Cut(line, ":"); ok {
				return strings.TrimSpace(v)
			}
		}
	}
	return ""
}

// ---------- BitLocker ----------

type psVolume struct {
	MountPoint, VolumeType, VolumeStatus, ProtectionStatus, EncryptionMethod string
	EncryptionPercentage                                                     float64
	KeyProtectors                                                            []struct {
		ID               string `json:"Id"`
		Type             string `json:"Type"`
		RecoveryPassword string `json:"RecoveryPassword"`
	}
}

// Read-only. Enum values are converted to their names so output is locale independent.
const psBitLocker = `$ErrorActionPreference='Stop'
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$out = @(foreach ($v in @(Get-BitLockerVolume)) {
  [pscustomobject]@{
    MountPoint=[string]$v.MountPoint; VolumeType=[string]$v.VolumeType; VolumeStatus=[string]$v.VolumeStatus
    ProtectionStatus=[string]$v.ProtectionStatus; EncryptionPercentage=[double]$v.EncryptionPercentage
    EncryptionMethod=[string]$v.EncryptionMethod
    KeyProtectors=@(foreach ($k in $v.KeyProtector) { [pscustomobject]@{ Id=[string]$k.KeyProtectorId; Type=[string]$k.KeyProtectorType; RecoveryPassword=[string]$k.RecoveryPassword } })
  }
})
ConvertTo-Json -InputObject $out -Depth 5 -Compress`

func (w *win) bitlockerVolumes(ctx context.Context) ([]psVolume, error) {
	out, err := runPowerShell(ctx, psBitLocker, 60*time.Second)
	if err != nil {
		return nil, err
	}
	out = bytes.TrimPrefix(bytes.TrimSpace(out), []byte("\xef\xbb\xbf")) // UTF-8 BOM from [Console]::OutputEncoding
	var vols []psVolume
	if err := json.Unmarshal(out, &vols); err != nil {
		return nil, fmt.Errorf("parse Get-BitLockerVolume output: %w", err)
	}
	return vols, nil
}

func (w *win) RecoveryKeys(ctx context.Context) ([]protocol.EscrowKey, error) {
	vols, err := w.bitlockerVolumes(ctx)
	if err != nil {
		return nil, err
	}
	var keys []protocol.EscrowKey
	for _, v := range vols {
		for _, k := range v.KeyProtectors {
			if k.Type == "RecoveryPassword" && k.RecoveryPassword != "" {
				keys = append(keys, protocol.EscrowKey{Mount: v.MountPoint, ProtectorID: k.ID, RecoveryPassword: k.RecoveryPassword})
			}
		}
	}
	return keys, nil
}

// ---------- helpers ----------

func hiddenCmd(ctx context.Context, name string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return cmd
}

// encodePS returns the UTF-16LE base64 form expected by -EncodedCommand.
func encodePS(script string) string {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[2*i:], c)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// runPowerShell runs a script via -EncodedCommand. (Feeding it through stdin with "-Command -"
// executes line by line and silently truncates multi-line statements — found by the VM test.)
func runPowerShell(ctx context.Context, script string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	cmd := hiddenCmd(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodePS(script))
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("powershell: %v: %s", err, msg)
	}
	return stdout.Bytes(), nil
}

// parseWMITime parses CIM_DATETIME "yyyymmddHHMMSS.ffffff+UUU" (UUU = UTC offset in minutes).
func parseWMITime(s string) (time.Time, bool) {
	if len(s) < 25 || s[14] != '.' {
		return time.Time{}, false
	}
	base, err := time.Parse("20060102150405", s[:14])
	if err != nil {
		return time.Time{}, false
	}
	off, err := strconv.Atoi(s[22:])
	if err != nil {
		return time.Time{}, false
	}
	if s[21] == '-' {
		off = -off
	}
	return base.Add(-time.Duration(off) * time.Minute).UTC(), true
}
