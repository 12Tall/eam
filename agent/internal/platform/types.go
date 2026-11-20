// Package platform abstracts OS-specific inventory and BitLocker access.
// platform_windows.go is the real implementation; sim.go is a simulated one for
// development and end-to-end tests on Linux.
package platform

import (
	"context"
	"time"

	"wdga-eam/agent/internal/protocol"
)

type Platform interface {
	Name() string
	Capabilities(ctx context.Context) protocol.Capabilities
	CollectInventory(ctx context.Context) *Inventory
	// RecoveryKeys returns BitLocker recovery passwords. Never log the result.
	RecoveryKeys(ctx context.Context) ([]protocol.EscrowKey, error)
	ConsoleUser(ctx context.Context) string
	BootTime() time.Time
	Identity(ctx context.Context) (hostname, serial, manufacturer, model, os string)
	Actions
}

// Actions are the OS primitives the agent composes into lock/unlock/BitLocker commands.
// Every method changes the machine; callers handle dry-run and preconditions.
type Actions interface {
	ShowMessage(ctx context.Context, title, text string) error
	LocalAccounts(ctx context.Context) ([]Account, error)
	SetAccountEnabled(ctx context.Context, sid string, enabled bool) error
	LogoffSessions(ctx context.Context) (int, error)
	LegalNotice(ctx context.Context) (caption, text string, err error)
	SetLegalNotice(ctx context.Context, caption, text string) error
	SystemDrive() string
	Volume(ctx context.Context, mount string) (*Volume, error)
	AddRecoveryPassword(ctx context.Context, mount string) (protocol.EscrowKey, error)
	RemoveProtector(ctx context.Context, mount, id string) error
	AddTPMProtector(ctx context.Context, mount string) error
	EnableBitLocker(ctx context.Context, mount, method string, usedSpaceOnly bool) error
	SetRecoveryMessage(ctx context.Context, text string) error
	ForceRecovery(ctx context.Context, mount string) error
	Power(ctx context.Context, reboot bool, delay time.Duration, reason string) error

	// ---- phase 3: data & erase ----

	// Volumes lists all BitLocker-capable volumes.
	Volumes(ctx context.Context) ([]Volume, error)
	// CryptoErase adds a random recovery password that is never read or sent anywhere and removes
	// every other protector, leaving the volume encrypted with a key nobody knows. It returns the
	// number of protectors removed and fails unless exactly one protector remains.
	CryptoErase(ctx context.Context, mount string) (removed int, err error)
	// MDMWipe starts the Windows MDM RemoteWipe (factory reset). protected = doWipeProtectedMethod.
	MDMWipe(ctx context.Context, protected bool) error
	// RunScript runs a PowerShell or cmd script as the agent's account (SYSTEM) in workDir.
	RunScript(ctx context.Context, shell, script, workDir string, timeout time.Duration) (ScriptResult, error)
	// Protected lists paths wipe.selective must never delete.
	Protected() ProtectedPaths
	// FileRoots are the top-level entries of the remote file browser (drives).
	FileRoots() []string
	// WindowsLocation asks the Windows location service (Wi-Fi/GNSS based) for a fix (policy.location_windows).
	WindowsLocation(ctx context.Context) (*Location, error)
	// Signature reports the Authenticode signature of an executable.
	Signature(ctx context.Context, path string) (Signature, error)
}

// Signature is an Authenticode verdict: Status "Valid" means signed, unmodified and chained to a
// trusted root on this machine.
type Signature struct {
	Status     string `json:"status"` // Valid | NotSigned | HashMismatch | NotTrusted | UnknownError ...
	Subject    string `json:"subject,omitempty"`
	Thumbprint string `json:"thumbprint,omitempty"`
}

// ScriptResult is the outcome of RunScript. Outputs are truncated to the limits given by the caller.
type ScriptResult struct {
	Stdout, Stderr []byte
	StdoutTotal    int64
	StderrTotal    int64
	ExitCode       int
	TimedOut       bool
}

// ProtectedPaths: Trees may not be deleted, nor anything inside or above them; Exact entries may not
// be deleted themselves (nor anything above them), but their contents may (e.g. C:\Users\alice).
type ProtectedPaths struct {
	Trees []string
	Exact []string
}

const (
	ScriptMaxStdout = 64 << 10
	ScriptMaxStderr = 32 << 10
)

// limitedBuffer keeps the first max bytes and counts the rest.
type limitedBuffer struct {
	buf   []byte
	max   int
	total int64
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	b.total += int64(len(p))
	if room := b.max - len(b.buf); room > 0 {
		b.buf = append(b.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

type Account struct {
	Name    string `json:"name"`
	SID     string `json:"sid"`
	Enabled bool   `json:"enabled"`
}

// HasProtector reports whether the volume has a protector of the given type.
func (v *Volume) HasProtector(typ string) bool {
	for _, p := range v.Protectors {
		if p.Type == typ {
			return true
		}
	}
	return false
}

type Inventory struct {
	CollectedAt int64                 `json:"collected_at"`
	Hardware    Hardware              `json:"hardware"`
	OS          OSInfo                `json:"os"`
	BitLocker   []Volume              `json:"bitlocker"`
	TPM         *TPM                  `json:"tpm"`
	Users       Users                 `json:"users"`
	Software    []Software            `json:"software"`
	Network     Network               `json:"network"`
	Location    *Location             `json:"location"`
	Caps        protocol.Capabilities `json:"capabilities"`
	Errors      []string              `json:"errors,omitempty"`
}

type Hardware struct {
	Manufacturer      string        `json:"manufacturer"`
	Model             string        `json:"model"`
	Serial            string        `json:"serial"`
	BIOSVersion       string        `json:"bios_version"`
	CPU               string        `json:"cpu"`
	Cores             uint32        `json:"cores"`
	LogicalProcessors uint32        `json:"logical_processors"`
	RAMBytes          uint64        `json:"ram_bytes"`
	Disks             []Disk        `json:"disks"`
	LogicalDisks      []LogicalDisk `json:"logical_disks"`
}

type Disk struct {
	Model     string `json:"model"`
	SizeBytes uint64 `json:"size_bytes"`
	Interface string `json:"interface"`
	Serial    string `json:"serial"`
}

type LogicalDisk struct {
	Name      string `json:"name"`
	FS        string `json:"fs"`
	SizeBytes uint64 `json:"size_bytes"`
	FreeBytes uint64 `json:"free_bytes"`
}

type OSInfo struct {
	Caption        string   `json:"caption"`
	Version        string   `json:"version"`
	Build          string   `json:"build"`
	DisplayVersion string   `json:"display_version"`
	Edition        string   `json:"edition"`
	Arch           string   `json:"arch"`
	InstallDate    int64    `json:"install_date"`
	LastBoot       int64    `json:"last_boot"`
	Hostname       string   `json:"hostname"`
	Domain         string   `json:"domain"`
	PartOfDomain   bool     `json:"part_of_domain"`
	Workgroup      string   `json:"workgroup"`
	Hotfixes       []Hotfix `json:"hotfixes"`
}

type Hotfix struct {
	ID          string `json:"id"`
	InstalledOn string `json:"installed_on"`
}

type Volume struct {
	Mount                string      `json:"mount"`
	VolumeType           string      `json:"volume_type"`
	VolumeStatus         string      `json:"volume_status"`
	ProtectionStatus     string      `json:"protection_status"`
	EncryptionPercentage float64     `json:"encryption_percentage"`
	EncryptionMethod     string      `json:"encryption_method"`
	Protectors           []Protector `json:"protectors"`
}

type Protector struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

type TPM struct {
	Present      bool   `json:"present"`
	Ready        bool   `json:"ready"`
	SpecVersion  string `json:"spec_version"`
	Manufacturer string `json:"manufacturer"`
}

type Users struct {
	ConsoleUser string      `json:"console_user"`
	Local       []LocalUser `json:"local"`
}

type LocalUser struct {
	Name      string `json:"name"`
	FullName  string `json:"full_name"`
	Disabled  bool   `json:"disabled"`
	SID       string `json:"sid"`
	LastLogon int64  `json:"last_logon"`
}

type Software struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	InstallDate string `json:"install_date"`
	Scope       string `json:"scope"` // machine | user:<sid>
}

type Network struct {
	Adapters []Adapter `json:"adapters"`
	SSID     string    `json:"ssid"`
	PublicIP string    `json:"public_ip"`
}

type Adapter struct {
	Description string   `json:"description"`
	MAC         string   `json:"mac"`
	IPs         []string `json:"ips"`
	Gateways    []string `json:"gateways"`
	DNS         []string `json:"dns"`
	DHCP        bool     `json:"dhcp"`
}

type Location struct {
	Source    string  `json:"source"` // ip | windows
	IP        string  `json:"ip,omitempty"`
	City      string  `json:"city,omitempty"`
	Region    string  `json:"region,omitempty"`
	Country   string  `json:"country,omitempty"`
	Lat       float64 `json:"lat"`
	Lon       float64 `json:"lon"`
	AccuracyM float64 `json:"accuracy_m,omitempty"`
	Org       string  `json:"org,omitempty"`
}
