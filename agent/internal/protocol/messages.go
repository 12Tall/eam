package protocol

import (
	"encoding/json"
	"time"

	"eam/agent/internal/identity"

	"github.com/google/uuid"
)

// Message kinds (PROTOCOL.md §6).
const (
	// agent -> server
	KindEnrollRequest = "enroll.request"
	KindHello         = "hello"
	KindHeartbeat     = "heartbeat"
	KindInventory     = "inventory"
	KindEscrow        = "escrow"
	KindCmdAck        = "cmd.ack"
	KindCmdResult     = "cmd.result"
	KindEvent         = "event"
	KindOffline       = "offline"

	// server -> agent
	KindEnrollStatus    = "enroll.status"
	KindPolicy          = "policy"
	KindServerHeartbeat = "server.heartbeat"
	KindEscrowAck       = "escrow.ack"
	KindCmd             = "cmd"
	KindServerRotate    = "server.rotate"
)

// Message is the decrypted plaintext of an envelope.
type Message struct {
	Kind string          `json:"kind"`
	ID   string          `json:"id"`
	Body json.RawMessage `json:"body"`
}

// NewMessage marshals body into a Message with a fresh id.
func NewMessage(kind string, body any) ([]byte, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	return json.Marshal(Message{Kind: kind, ID: uuid.NewString(), Body: raw})
}

// Topics for a tenant prefix.
type Topics struct{ Prefix string }

func NewTopics(tenant string) Topics    { return Topics{Prefix: identity.TopicPrefix + tenant} }
func (t Topics) Enroll() string         { return t.Prefix + "/enroll" }
func (t Topics) Up(tag string) string   { return t.Prefix + "/t/" + tag + "/up" }
func (t Topics) Down(tag string) string { return t.Prefix + "/t/" + tag + "/down" }
func (t Topics) LWT(tag string) string  { return t.Prefix + "/t/" + tag + "/lwt" }

// ---- bodies ----

type EnrollRequest struct {
	SignPub      string `json:"sign_pub"` // device long-term keys (inside the ciphertext only)
	BoxPub       string `json:"box_pub"`
	Token        string `json:"token"`
	Hostname     string `json:"hostname"`
	Serial       string `json:"serial"`
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	OS           string `json:"os"`
	AgentVersion string `json:"agent_version"`
}

type EnrollStatus struct {
	Status  string `json:"status"` // pending | approved | rejected
	Message string `json:"message,omitempty"`
}

type Capabilities struct {
	BitLocker   bool   `json:"bitlocker"`
	TPM         bool   `json:"tpm"`
	MDMWipe     bool   `json:"mdm_wipe"`
	Edition     string `json:"edition"`
	IsContainer bool   `json:"is_container"`
	Platform    string `json:"platform"`
}

type Hello struct {
	AgentVersion string       `json:"agent_version"`
	BootTime     int64        `json:"boot_time"`
	Capabilities Capabilities `json:"capabilities"`
	DryRunOnly   bool         `json:"dry_run_only"`
	OfflineSecs  int64        `json:"offline_secs"`
}

type Heartbeat struct {
	UptimeS     int64  `json:"uptime_s"`
	ConsoleUser string `json:"console_user"`
	PublicIP    string `json:"public_ip,omitempty"`
}

type Policy struct {
	HeartbeatS      int  `json:"heartbeat_s"`
	InventoryS      int  `json:"inventory_s"`
	OfflineLockDays int  `json:"offline_lock_days"`
	LocationWindows bool `json:"location_windows"`
	// OfflineLockMinutes overrides OfflineLockDays when > 0 (testing only; not in the UI).
	OfflineLockMinutes int `json:"offline_lock_minutes,omitempty"`
	// UninstallHash = hex SHA-256("eam/uninstall/v1|" + device_id + "|" + code), per device.
	UninstallHash string `json:"uninstall_hash,omitempty"`
}

// OfflineLockAfter returns the offline auto-lock threshold (0 = disabled).
func (p Policy) OfflineLockAfter() time.Duration {
	if p.OfflineLockMinutes > 0 {
		return time.Duration(p.OfflineLockMinutes) * time.Minute
	}
	return time.Duration(p.OfflineLockDays) * 24 * time.Hour
}

func DefaultPolicy() Policy {
	return Policy{HeartbeatS: 300, InventoryS: 6 * 3600}
}

type Endpoint struct {
	URL        string `json:"url"`
	CertSHA256 string `json:"cert_sha256"`
}

type ServerHeartbeat struct {
	ServerTime int64     `json:"server_time"`
	Endpoint   *Endpoint `json:"endpoint"`
}

// ServerRotate hands a device the server's new key generation (signed with the key it trusts now).
type ServerRotate struct {
	Gen     int    `json:"gen"`
	SignPub string `json:"sign_pub"`
	BoxPub  string `json:"box_pub"`
}

type EscrowKey struct {
	Mount            string `json:"mount"`
	ProtectorID      string `json:"protector_id"`
	RecoveryPassword string `json:"recovery_password"`
}

type Escrow struct {
	Volumes []EscrowKey `json:"volumes"`
}

type EscrowAck struct {
	ProtectorIDs []string `json:"protector_ids"`
}

type Cmd struct {
	CommandID string          `json:"command_id"`
	Action    string          `json:"action"`
	Params    json.RawMessage `json:"params"`
	DryRun    bool            `json:"dry_run"`
	ExpiresAt int64           `json:"expires_at"`
}

type CmdAck struct {
	CommandID string `json:"command_id"`
	State     string `json:"state"`
}

type CmdResult struct {
	CommandID string         `json:"command_id"`
	OK        bool           `json:"ok"`
	DryRun    bool           `json:"dry_run"`
	Output    string         `json:"output,omitempty"`
	Error     string         `json:"error,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

type Event struct {
	Level   string `json:"level"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
