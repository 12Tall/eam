package state

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Files in the data directory shared by the agent, its command-line tool and the guard service.
const (
	InboxDir         = "inbox"              // administrators may write here (uninstall requests)
	UninstallRequest = "uninstall.request"  // inside InboxDir: {"code": "..."}
	UninstallOK      = "uninstall.ok"       // authorised uninstall in progress: the guard stands down
	GuardEvents      = "guard-events.jsonl" // tamper/rollback events written by the guard, reported by the agent
	UpdatePending    = "update.pending"     // self-update not yet confirmed: the guard may roll it back
)

// WriteUninstallRequest is used by `eam-agent uninstall --code`: the administrator (who cannot stop
// a protected service) asks the running agent, which verifies the code and removes itself.
func WriteUninstallRequest(dataDir, code string) error {
	dir := filepath.Join(dataDir, InboxDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	raw, _ := json.Marshal(map[string]string{"code": code})
	tmp := filepath.Join(dir, UninstallRequest+".tmp")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, UninstallRequest))
}

// TakeUninstallRequest reads and removes a pending request ("" if none).
func TakeUninstallRequest(dataDir string) (code string, ok bool) {
	path := filepath.Join(dataDir, InboxDir, UninstallRequest)
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	_ = os.Remove(path)
	var req struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(raw, &req)
	return req.Code, true
}
