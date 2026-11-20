//go:build !windows

package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"wdga-eam/agent/internal/config"
	"wdga-eam/agent/internal/protocol"
	"wdga-eam/agent/internal/state"
)

func testAgent(t *testing.T) *Agent {
	t.Helper()
	t.Setenv("EAM_NO_GEO", "1")
	srv, _ := protocol.NewIdentity()
	cfg := &config.Config{BrokerURL: "mqtt://127.0.0.1:1", Tenant: strings.Repeat("ab", 16),
		ServerSignPub: base64.StdEncoding.EncodeToString(srv.Pub.SignPub), ServerBoxPub: base64.StdEncoding.EncodeToString(srv.Pub.BoxPub[:])}
	a, err := New(cfg, t.TempDir(), "test", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func cmd(action string, dry bool, params map[string]any) protocol.Cmd {
	raw, _ := json.Marshal(params)
	return protocol.Cmd{CommandID: action, Action: action, Params: raw, DryRun: dry}
}

func enabledAccounts(t *testing.T, a *Agent) []string {
	accs, err := a.plat.LocalAccounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, x := range accs {
		if x.Enabled {
			out = append(out, x.Name)
		}
	}
	return out
}

func TestDryRunChangesNothing(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	before := enabledAccounts(t, a)
	for _, action := range []string{"lock.os", "power.reboot", "unlock"} {
		res, ok := a.runAction(ctx, cmd(action, true, nil))
		if !ok || !res.OK || !res.DryRun {
			t.Fatalf("%s dry-run: %+v", action, res)
		}
	}
	if got := enabledAccounts(t, a); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("dry-run changed accounts: %v -> %v", before, got)
	}
}

func TestDryRunOnlyConfigForcesDryRun(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	a.cfg.DryRunOnly = true
	res, _ := a.runAction(ctx, cmd("lock.os", false, nil))
	if !res.DryRun || len(enabledAccounts(t, a)) == 0 {
		t.Fatalf("dry_run_only not honoured: %+v", res)
	}
}

func TestLockOSAndUnlockRestoreExactly(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	before := enabledAccounts(t, a)
	res, _ := a.runAction(ctx, cmd("lock.os", false, map[string]any{"notice": "lost!"}))
	if !res.OK {
		t.Fatalf("lock.os: %+v", res)
	}
	if got := enabledAccounts(t, a); len(got) != 0 {
		t.Fatalf("accounts still enabled: %v", got)
	}
	if c, txt, _ := a.plat.LegalNotice(ctx); c != "Device locked" || txt != "lost!" {
		t.Fatalf("notice not set: %q %q", c, txt)
	}
	res, _ = a.runAction(ctx, cmd("unlock", false, nil))
	if !res.OK {
		t.Fatalf("unlock: %+v", res)
	}
	if got := enabledAccounts(t, a); strings.Join(got, ",") != strings.Join(before, ",") {
		t.Fatalf("unlock did not restore accounts: %v -> %v", before, got)
	}
	if c, _, _ := a.plat.LegalNotice(ctx); c != "" {
		t.Fatalf("notice not restored: %q", c)
	}
}

func TestRecoveryLockRequiresAcknowledgedEscrow(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	res, _ := a.runAction(ctx, cmd("lock.recovery", false, map[string]any{"reboot": false}))
	if res.OK || !strings.Contains(res.Error, "escrowed") {
		t.Fatalf("must refuse without escrow: %+v", res)
	}
	vol, _ := a.plat.Volume(ctx, "C:")
	if !vol.HasProtector("Tpm") {
		t.Fatal("refused lock must not touch protectors")
	}
	// simulate the server's escrow.ack
	keys, _ := a.plat.RecoveryKeys(ctx)
	_ = a.st.Update(func(s *state.State) { s.EscrowAcked = []string{keys[0].ProtectorID} })
	res, _ = a.runAction(ctx, cmd("lock.recovery", false, map[string]any{"reboot": false}))
	if !res.OK {
		t.Fatalf("lock.recovery: %+v", res)
	}
	vol, _ = a.plat.Volume(ctx, "C:")
	if vol.HasProtector("Tpm") {
		t.Fatal("TPM protector should be removed")
	}
}

func TestOfflineLockNotTriggeredByClockJumpAlone(t *testing.T) {
	a := testAgent(t)
	threshold := 24 * time.Hour
	// last contact "3 days ago" according to the (jumped) clock, but no powered-on offline time
	_ = a.st.Update(func(s *state.State) {
		s.LastServerContact = time.Now().Add(-72 * time.Hour).Unix()
		s.OfflineAccumS = 0
	})
	if a.offlineLockDue(threshold) {
		t.Fatal("clock jump alone must not lock")
	}
	_ = a.st.Update(func(s *state.State) { s.OfflineAccumS = int64(time.Hour.Seconds()) })
	if !a.offlineLockDue(threshold) {
		t.Fatal("wall clock + 1h powered-on offline should lock")
	}
	// clock rolled back by a thief: wall delta small, but powered-on time accumulates
	_ = a.st.Update(func(s *state.State) {
		s.LastServerContact = time.Now().Unix()
		s.OfflineAccumS = int64(threshold.Seconds())
	})
	if !a.offlineLockDue(threshold) {
		t.Fatal("accumulated offline time must lock regardless of the clock")
	}
}
