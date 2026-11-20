//go:build !windows

package platform

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"wdga-eam/agent/internal/protocol"
)

// sim is a simulated Windows endpoint for development and e2e tests on Linux.
// Its "machine" (accounts, BitLocker volume, power state) persists in sim-machine.json so
// lock/unlock/BitLocker flows can be exercised end to end without Windows.
type sim struct {
	mu      sync.Mutex // inventory, escrow and commands run concurrently
	dataDir string
	boot    time.Time
	noGeo   bool
}

func New(dataDir string) Platform {
	return &sim{dataDir: dataDir, boot: time.Now(), noGeo: os.Getenv("EAM_NO_GEO") == "1"}
}

type simProtector struct {
	ID, Type, Password string
}

type simMachine struct {
	Accounts       []Account
	NoticeCaption  string
	NoticeText     string
	RecoveryMsg    string
	VolumeStatus   string // FullyEncrypted | FullyDecrypted | EncryptionInProgress
	Protection     string // On | Off
	Method         string
	Protectors     []simProtector
	RecoveryForced bool
	CryptoErased   bool
	MDMWiped       bool
	Messages       []string
	PowerLog       []string
}

func (s *sim) path() string { return filepath.Join(s.dataDir, "sim-machine.json") }

func randomPassword() string {
	groups := make([]string, 8)
	for i := range groups {
		n, _ := rand.Int(rand.Reader, big.NewInt(720896/11))
		groups[i] = fmt.Sprintf("%06d", n.Int64()*11) // BitLocker groups are multiples of 11
	}
	return strings.Join(groups, "-")
}

func randomGUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("{%X-%X-%X-%X-%X}", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// load/save must be called with s.mu held.
func (s *sim) load() (*simMachine, error) {
	var m simMachine
	if b, err := os.ReadFile(s.path()); err == nil {
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
		return &m, nil
	}
	m = simMachine{
		Accounts:     []Account{{"Administrator", "S-1-5-21-0-0-0-500", false}, {"user", "S-1-5-21-0-0-0-1001", true}, {"it-admin", "S-1-5-21-0-0-0-1002", true}},
		VolumeStatus: "FullyEncrypted", Protection: "On", Method: "XtsAes256",
		Protectors: []simProtector{{ID: randomGUID(), Type: "Tpm"}, {ID: randomGUID(), Type: "RecoveryPassword", Password: randomPassword()}},
	}
	return &m, s.save(&m)
}

func (s *sim) save(m *simMachine) error {
	b, _ := json.MarshalIndent(m, "", "  ")
	return os.WriteFile(s.path(), b, 0o600)
}

func (s *sim) update(fn func(m *simMachine) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.load()
	if err != nil {
		return err
	}
	if err := fn(m); err != nil {
		return err
	}
	return s.save(m)
}

func (s *sim) Name() string { return "simulated-" + runtime.GOOS }

func (s *sim) Capabilities(ctx context.Context) protocol.Capabilities {
	return protocol.Capabilities{BitLocker: true, TPM: true, MDMWipe: true, Edition: "Simulated", Platform: s.Name()}
}

func (s *sim) RecoveryKeys(ctx context.Context) ([]protocol.EscrowKey, error) {
	var keys []protocol.EscrowKey
	err := s.update(func(m *simMachine) error {
		for _, p := range m.Protectors {
			if p.Type == "RecoveryPassword" {
				keys = append(keys, protocol.EscrowKey{Mount: "C:", ProtectorID: p.ID, RecoveryPassword: p.Password})
			}
		}
		return nil
	})
	return keys, err
}

func (s *sim) ConsoleUser(ctx context.Context) string {
	if u := os.Getenv("USER"); u != "" {
		return `SIM\` + u
	}
	return ""
}

func (s *sim) BootTime() time.Time { return s.boot }

func (s *sim) Identity(ctx context.Context) (string, string, string, string, string) {
	h, _ := os.Hostname()
	return h, "SIM-" + strings.ToUpper(h), "Simulated Inc.", "Virtual PC", "Simulated Windows 11 Pro (" + runtime.GOOS + ")"
}

func (s *sim) volumeLocked(m *simMachine) *Volume {
	v := &Volume{Mount: "C:", VolumeType: "OperatingSystem", VolumeStatus: m.VolumeStatus, ProtectionStatus: m.Protection,
		EncryptionMethod: m.Method}
	if m.VolumeStatus == "FullyEncrypted" {
		v.EncryptionPercentage = 100
	}
	for _, p := range m.Protectors {
		v.Protectors = append(v.Protectors, Protector{ID: p.ID, Type: p.Type})
	}
	return v
}

func (s *sim) CollectInventory(ctx context.Context) *Inventory {
	host, serial, mfr, model, osName := s.Identity(ctx)
	inv := &Inventory{
		CollectedAt: time.Now().Unix(),
		Hardware: Hardware{Manufacturer: mfr, Model: model, Serial: serial, BIOSVersion: "SIM 1.0",
			CPU: runtime.GOARCH + " simulated CPU", Cores: uint32(runtime.NumCPU()), LogicalProcessors: uint32(runtime.NumCPU()),
			RAMBytes: 16 << 30, Disks: []Disk{{Model: "Sim NVMe", SizeBytes: 512 << 30, Interface: "NVMe"}},
			LogicalDisks: []LogicalDisk{{Name: "C:", FS: "NTFS", SizeBytes: 500 << 30, FreeBytes: 200 << 30}}},
		OS: OSInfo{Caption: osName, Version: "10.0.26100", Build: "26100", DisplayVersion: "24H2", Edition: "Professional",
			Arch: "64-bit", LastBoot: s.boot.Unix(), Hostname: host, Workgroup: "WORKGROUP",
			Hotfixes: []Hotfix{{ID: "KB5000001", InstalledOn: "1/1/2026"}}},
		TPM:      &TPM{Present: true, Ready: true, SpecVersion: "2.0", Manufacturer: "SIM"},
		Software: []Software{{Name: "Simulated Office", Version: "16.0", Publisher: "Sim Corp", Scope: "machine"}, {Name: "Go", Version: runtime.Version(), Publisher: "Google", Scope: "machine"}},
		Network:  Network{Adapters: []Adapter{{Description: "Sim Ethernet", MAC: "00:15:5D:00:00:01", IPs: []string{"192.168.1.50"}, Gateways: []string{"192.168.1.1"}, DHCP: true}}, SSID: "SimWiFi"},
		Caps:     s.Capabilities(ctx),
	}
	inv.Users.ConsoleUser = s.ConsoleUser(ctx)
	_ = s.update(func(m *simMachine) error {
		for _, a := range m.Accounts {
			inv.Users.Local = append(inv.Users.Local, LocalUser{Name: a.Name, SID: a.SID, Disabled: !a.Enabled})
		}
		inv.BitLocker = []Volume{*s.volumeLocked(m)}
		return nil
	})
	if !s.noGeo {
		if loc, err := IPLocation(ctx); err == nil {
			inv.Location, inv.Network.PublicIP = loc, loc.IP
		} else {
			inv.Errors = append(inv.Errors, "location: "+err.Error())
		}
	}
	return inv
}

// ---- actions ----

func (s *sim) SystemDrive() string { return "C:" }

func (s *sim) ShowMessage(ctx context.Context, title, text string) error {
	return s.update(func(m *simMachine) error { m.Messages = append(m.Messages, title+": "+text); return nil })
}

func (s *sim) LocalAccounts(ctx context.Context) ([]Account, error) {
	var out []Account
	err := s.update(func(m *simMachine) error { out = append(out, m.Accounts...); return nil })
	return out, err
}

func (s *sim) SetAccountEnabled(ctx context.Context, sid string, enabled bool) error {
	return s.update(func(m *simMachine) error {
		for i := range m.Accounts {
			if m.Accounts[i].SID == sid {
				m.Accounts[i].Enabled = enabled
				return nil
			}
		}
		return fmt.Errorf("no account %s", sid)
	})
}

func (s *sim) LogoffSessions(ctx context.Context) (int, error) { return 1, nil }

func (s *sim) LegalNotice(ctx context.Context) (c, t string, err error) {
	err = s.update(func(m *simMachine) error { c, t = m.NoticeCaption, m.NoticeText; return nil })
	return
}

func (s *sim) SetLegalNotice(ctx context.Context, caption, text string) error {
	return s.update(func(m *simMachine) error { m.NoticeCaption, m.NoticeText = caption, text; return nil })
}

func (s *sim) SetRecoveryMessage(ctx context.Context, text string) error {
	return s.update(func(m *simMachine) error { m.RecoveryMsg = text; return nil })
}

func (s *sim) Volume(ctx context.Context, mount string) (*Volume, error) {
	var v *Volume
	err := s.update(func(m *simMachine) error { v = s.volumeLocked(m); return nil })
	return v, err
}

func (s *sim) AddRecoveryPassword(ctx context.Context, mount string) (protocol.EscrowKey, error) {
	k := protocol.EscrowKey{Mount: "C:", ProtectorID: randomGUID(), RecoveryPassword: randomPassword()}
	err := s.update(func(m *simMachine) error {
		m.Protectors = append(m.Protectors, simProtector{ID: k.ProtectorID, Type: "RecoveryPassword", Password: k.RecoveryPassword})
		return nil
	})
	return k, err
}

func (s *sim) RemoveProtector(ctx context.Context, mount, id string) error {
	return s.update(func(m *simMachine) error {
		for i, p := range m.Protectors {
			if p.ID == id {
				m.Protectors = append(m.Protectors[:i], m.Protectors[i+1:]...)
				return nil
			}
		}
		return errors.New("protector not found")
	})
}

func (s *sim) AddTPMProtector(ctx context.Context, mount string) error {
	return s.update(func(m *simMachine) error {
		m.Protectors = append(m.Protectors, simProtector{ID: randomGUID(), Type: "Tpm"})
		m.RecoveryForced = false
		return nil
	})
}

func (s *sim) EnableBitLocker(ctx context.Context, mount, method string, usedSpaceOnly bool) error {
	return s.update(func(m *simMachine) error {
		m.VolumeStatus, m.Protection, m.Method = "FullyEncrypted", "On", method
		m.Protectors = append(m.Protectors, simProtector{ID: randomGUID(), Type: "Tpm"})
		return nil
	})
}

func (s *sim) ForceRecovery(ctx context.Context, mount string) error {
	return s.update(func(m *simMachine) error {
		kept := m.Protectors[:0]
		for _, p := range m.Protectors {
			if p.Type != "Tpm" {
				kept = append(kept, p)
			}
		}
		m.Protectors, m.RecoveryForced = kept, true
		return nil
	})
}

func (s *sim) Power(ctx context.Context, reboot bool, delay time.Duration, reason string) error {
	return s.update(func(m *simMachine) error {
		m.PowerLog = append(m.PowerLog, fmt.Sprintf("reboot=%v delay=%s reason=%s", reboot, delay, reason))
		return nil
	})
}
