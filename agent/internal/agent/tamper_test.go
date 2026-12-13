//go:build !windows

package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"eam/agent/internal/protocol"
	"eam/agent/internal/state"
)

type fakeHost struct{ uninstalled int }

func (*fakeHost) EnsureGuard() error     { return nil }
func (*fakeHost) RefreshGuard() error    { return nil }
func (h *fakeHost) SelfUninstall() error { h.uninstalled++; return nil }
func (*fakeHost) StopReason() string     { return "" }

func TestUninstallCodeVerificationAndRateLimit(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	h := &fakeHost{}
	a.SetHost(h)
	const code = "ABCD-EFGH-IJKL-MNOP"
	// no hash from the server yet: refused
	_ = state.WriteUninstallRequest(a.dataDir, code)
	if a.checkUninstallRequest(ctx) || h.uninstalled != 0 {
		t.Fatal("accepted without a server-provided hash")
	}
	_ = a.st.Update(func(s *state.State) { s.UninstallHash = UninstallHash(a.devID, code); s.UninstallFails = nil })
	for i := 0; i < uninstallMaxFails; i++ {
		_ = state.WriteUninstallRequest(a.dataDir, "WRONG-CODE-0000-0000")
		if a.checkUninstallRequest(ctx) {
			t.Fatal("wrong code accepted")
		}
	}
	// locked out now, even with the right code
	_ = state.WriteUninstallRequest(a.dataDir, code)
	if a.checkUninstallRequest(ctx) || h.uninstalled != 0 {
		t.Fatal("rate limit not applied")
	}
	_ = a.st.Update(func(s *state.State) { s.UninstallFails = nil })
	// lower case, spaces instead of dashes: same code
	_ = state.WriteUninstallRequest(a.dataDir, "abcd efgh ijkl mnop")
	if !a.checkUninstallRequest(ctx) || h.uninstalled != 1 {
		t.Fatal("valid code rejected")
	}
	if _, err := os.Stat(filepath.Join(a.dataDir, state.UninstallOK)); err != nil {
		t.Fatal("uninstall.ok marker missing (the guard would resurrect the agent)")
	}
}

func TestPolicyKeepsUninstallHash(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	msg := func(body string) *protocol.Message { return &protocol.Message{Kind: "policy", Body: []byte(body)} }
	a.dispatch(ctx, msg(`{"heartbeat_s":300,"inventory_s":3600,"uninstall_hash":"aa"}`))
	a.dispatch(ctx, msg(`{"heartbeat_s":60,"inventory_s":3600}`)) // global policy push: no hash
	var hash string
	a.st.View(func(s *state.State) { hash = s.UninstallHash })
	if hash != "aa" || a.policy().HeartbeatS != 60 {
		t.Fatalf("hash %q, heartbeat %d", hash, a.policy().HeartbeatS)
	}
}

// Same vector as server/tests/test_phase4.py (cross-language check of the uninstall hash).
func TestUninstallHashVector(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "testdata", "vectors", "identity_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Uninstall struct {
			DeviceID string `json:"device_id"`
			Code     string `json:"code"`
			Hash     string `json:"hash"`
		} `json:"uninstall"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	got := UninstallHash(vectors.Uninstall.DeviceID, vectors.Uninstall.Code)
	if got != vectors.Uninstall.Hash {
		t.Fatalf("UninstallHash = %s", got)
	}
}
