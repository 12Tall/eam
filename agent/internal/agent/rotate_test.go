//go:build !windows

package agent

import (
	"context"
	"encoding/base64"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"wdga-eam/agent/internal/config"
	"wdga-eam/agent/internal/protocol"
	"wdga-eam/agent/internal/state"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// serverMsg seals a server->agent message like the server does.
func serverMsg(t *testing.T, a *Agent, srv *protocol.Identity, seq uint64, kind string, body any) []byte {
	t.Helper()
	pt, _ := protocol.NewMessage(kind, body)
	raw, err := protocol.Seal(srv, a.id.Pub, pt, protocol.SealOpts{Type: protocol.TypeMsg, Src: protocol.ServerID,
		Dst: a.tag(protocol.Epoch(time.Now())), Seq: seq, Now: time.Now(), TTL: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestServerKeyRotation(t *testing.T) {
	t.Setenv("EAM_NO_GEO", "1")
	oldSrv, _ := protocol.NewIdentity()
	newSrv, _ := protocol.NewIdentity()
	dir := t.TempDir()
	cfg := &config.Config{BrokerURL: "mqtt://127.0.0.1:1", Tenant: strings.Repeat("ab", 16),
		ServerSignPub: b64(oldSrv.Pub.SignPub), ServerBoxPub: b64(oldSrv.Pub.BoxPub[:])}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := New(cfg, dir, "test", logger)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	a.connEpoch.Store(protocol.Epoch(time.Now()))
	oldTag := a.tag(protocol.Epoch(time.Now()))

	// rotation announced by the trusted (old) key
	a.handleInbound(ctx, serverMsg(t, a, oldSrv, 1, protocol.KindServerRotate,
		protocol.ServerRotate{Gen: 1, SignPub: b64(newSrv.Pub.SignPub), BoxPub: b64(newSrv.Pub.BoxPub[:])}))
	if a.serverKeys().SignPub.Equal(oldSrv.Pub.SignPub) || a.tag(protocol.Epoch(time.Now())) == oldTag {
		t.Fatal("agent did not switch to the new keys / tags")
	}
	// the old key is no longer trusted: a policy signed with it is dropped
	a.connEpoch.Store(protocol.Epoch(time.Now()))
	a.handleInbound(ctx, serverMsg(t, a, oldSrv, 2, protocol.KindPolicy, map[string]any{"heartbeat_s": 31, "inventory_s": 3600}))
	if a.policy().HeartbeatS == 31 {
		t.Fatal("message signed with the retired key was accepted")
	}
	a.handleInbound(ctx, serverMsg(t, a, newSrv, 3, protocol.KindPolicy, map[string]any{"heartbeat_s": 45, "inventory_s": 3600}))
	if a.policy().HeartbeatS != 45 {
		t.Fatal("message signed with the new key was rejected")
	}
	// a rotation cannot go backwards
	a.applyServerRotate(ctx, protocol.ServerRotate{Gen: 1, SignPub: b64(oldSrv.Pub.SignPub), BoxPub: b64(oldSrv.Pub.BoxPub[:])})
	if !a.serverKeys().SignPub.Equal(newSrv.Pub.SignPub) {
		t.Fatal("rotation replay/downgrade accepted")
	}
	// survives a restart (state wins over the config)
	cancel()
	b, err := New(cfg, dir, "test", logger)
	if err != nil {
		t.Fatal(err)
	}
	var gen int
	b.st.View(func(s *state.State) { gen = s.ServerGen })
	if gen != 1 || !b.serverKeys().SignPub.Equal(newSrv.Pub.SignPub) {
		t.Fatal("rotated keys not persisted")
	}
}
