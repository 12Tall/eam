// Package agent is the EAM agent runtime: MQTT session, enrollment, inventory,
// recovery-key escrow, command execution and offline accounting.
package agent

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eclipse/paho.golang/autopaho"
	"github.com/eclipse/paho.golang/paho"

	"wdga-eam/agent/internal/config"
	"wdga-eam/agent/internal/platform"
	"wdga-eam/agent/internal/protocol"
	"wdga-eam/agent/internal/state"
)

const (
	tickEvery         = 5 * time.Second
	enrollRetry       = 60 * time.Second
	rejectedRetry     = 6 * time.Hour
	escrowCheckEvery  = 30 * time.Minute
	escrowRetryUnack  = 5 * time.Minute
	offlineFlushEvery = time.Minute
	clockSkew         = 2 * time.Minute
)

type Agent struct {
	cfg     *config.Config
	cfgPath string
	dataDir string
	exePath string // resolved at start: after a self-update the running file is renamed
	version string
	log     *slog.Logger
	st      *state.Store
	id      *protocol.Identity
	devID   string
	keysMu  sync.RWMutex
	link    [32]byte // per-device key shared with the server; derives rotating topic tags
	server  protocol.PeerKeys
	topics  protocol.Topics
	plat    platform.Platform

	cm        atomic.Pointer[autopaho.ConnectionManager]
	gen       atomic.Int64 // connection generation; stale callbacks of a replaced connection are ignored
	connEpoch atomic.Int64 // tag epoch of the current connection (client id, topics)
	rotating  atomic.Bool  // daily tag rotation in progress: disconnect without will
	connected atomic.Bool
	inbox     chan []byte
	connUp    chan struct{}
	sendMu    sync.Mutex // serialises seq allocation + publish so seqs arrive in order

	inventoryBusy atomic.Bool
	escrowBusy    atomic.Bool
	publicIP      atomic.Value // string

	runningMu sync.Mutex
	running   map[string]bool               // queued or executing command ids
	cancels   map[string]context.CancelFunc // executing command id -> cancel
	cancelled map[string]bool               // queued command ids to skip
	cmdQ      chan queuedCmd

	restartAfter atomic.Bool // set by agent.update: restart once its result is sent
	restartReq   chan struct{}
	host         Host
	lastGuard    time.Time

	// loop-owned timers
	lastEnroll, lastHeartbeat, lastInventory, lastEscrowCheck, lastOfflineFlush time.Time
	lastTick                                                                    time.Time
	offlinePending                                                              time.Duration
}

func New(cfg *config.Config, dataDir, version string, log *slog.Logger) (*Agent, error) {
	server, err := protocol.ParsePeerKeys(cfg.ServerSignPub, cfg.ServerBoxPub)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	st, err := state.Open(dataDir)
	if err != nil {
		return nil, fmt.Errorf("open state: %w", err)
	}
	a := &Agent{cfg: cfg, version: version, log: log, st: st, server: server, dataDir: dataDir,
		cfgPath: filepath.Join(dataDir, "config.json"),
		topics:  protocol.NewTopics(cfg.Tenant), plat: platform.New(dataDir),
		inbox: make(chan []byte, 64), connUp: make(chan struct{}, 1), running: map[string]bool{}, cmdQ: make(chan queuedCmd, 64),
		cancels: map[string]context.CancelFunc{}, cancelled: map[string]bool{}, restartReq: make(chan struct{}, 1), host: nopHost{}}
	if exe, err := os.Executable(); err == nil {
		if r, err := filepath.EvalSymlinks(exe); err == nil {
			exe = r
		}
		a.exePath = exe
	}
	a.publicIP.Store("")

	var seed, boxPriv []byte
	st.View(func(s *state.State) { seed, boxPriv = s.SignSeed, s.BoxPriv })
	if len(seed) == 0 {
		a.id, err = protocol.NewIdentity()
		if err != nil {
			return nil, err
		}
		a.devID = protocol.DeviceID(a.id.Pub.SignPub)
		if err := st.Update(func(s *state.State) {
			s.SignSeed, s.BoxPriv, s.DeviceID = a.id.SignSeed(), a.id.BoxPriv[:], a.devID
		}); err != nil {
			return nil, fmt.Errorf("save identity: %w", err)
		}
		log.Info("generated device identity", "device_id", a.devID)
	} else {
		a.id, err = protocol.IdentityFromSeeds(seed, boxPriv)
		if err != nil {
			return nil, err
		}
		a.devID = protocol.DeviceID(a.id.Pub.SignPub)
	}
	var gen int
	var rotSign, rotBox string
	st.View(func(s *state.State) { gen, rotSign, rotBox = s.ServerGen, s.ServerSignPub, s.ServerBoxPub })
	if gen > 0 && rotSign != "" {
		rotated, err := protocol.ParsePeerKeys(rotSign, rotBox)
		if err != nil {
			return nil, fmt.Errorf("rotated server keys in state: %w", err)
		}
		a.server = rotated
		log.Info("using rotated server keys", "generation", gen)
	}
	a.link = protocol.LinkKey(a.id, a.server.BoxPub)
	return a, nil
}

// SetConfigPath records where the config file lives (the update self-test re-reads it).
func (a *Agent) SetConfigPath(p string) { a.cfgPath = p }

// tag is this device's opaque address for an epoch (PROTOCOL.md §3).
func (a *Agent) tag(epoch int64) string {
	a.keysMu.RLock()
	defer a.keysMu.RUnlock()
	return protocol.Tag(a.link, epoch)
}

// serverKeys returns the server keys currently trusted (they change on a server key rotation).
func (a *Agent) serverKeys() protocol.PeerKeys {
	a.keysMu.RLock()
	defer a.keysMu.RUnlock()
	return a.server
}

// applyServerRotate switches to a new server key generation announced in a message that was
// verified with the current key. From then on only the new key is trusted.
func (a *Agent) applyServerRotate(ctx context.Context, b protocol.ServerRotate) {
	var cur int
	a.st.View(func(s *state.State) { cur = s.ServerGen })
	if b.Gen <= cur {
		return
	}
	keys, err := protocol.ParsePeerKeys(b.SignPub, b.BoxPub)
	if err != nil {
		a.log.Warn("ignoring server.rotate with bad keys", "err", err)
		return
	}
	if err := a.st.Update(func(s *state.State) { s.ServerGen, s.ServerSignPub, s.ServerBoxPub = b.Gen, b.SignPub, b.BoxPub }); err != nil {
		a.log.Error("cannot persist rotated server keys", "err", err)
		return
	}
	a.keysMu.Lock()
	a.server, a.link = keys, protocol.LinkKey(a.id, keys.BoxPub)
	a.keysMu.Unlock()
	a.log.Warn("server keys rotated; reconnecting with the new generation", "generation", b.Gen)
	a.rotate(ctx) // new link key -> new topic tags and client id
}

func (a *Agent) DeviceID() string { return a.devID }

func (a *Agent) enrollStatus() (s string) {
	a.st.View(func(st *state.State) { s = st.EnrollStatus })
	return
}

func (a *Agent) policy() (p protocol.Policy) {
	a.st.View(func(st *state.State) { p = st.Policy })
	return
}

// now is local time corrected by the offset learned from signed server messages.
func (a *Agent) now() time.Time {
	var off int64
	a.st.View(func(s *state.State) { off = s.ClockOffset })
	return time.Now().Add(time.Duration(off) * time.Second)
}

// ---------------- MQTT ----------------

func (a *Agent) connect(ctx context.Context) error {
	u, err := a.cfg.BrokerURLParsed()
	if err != nil {
		return err
	}
	pool, err := a.cfg.CertPool()
	if err != nil {
		return err
	}
	g := a.gen.Add(1)
	current := func() bool { return a.gen.Load() == g }
	epoch := protocol.Epoch(a.now())
	a.connEpoch.Store(epoch)
	tag := a.tag(epoch)
	cc := autopaho.ClientConfig{
		ServerUrls:                    []*url.URL{u},
		TlsCfg:                        &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: pool},
		KeepAlive:                     60,
		CleanStartOnInitialConnection: false,
		SessionExpiryInterval:         3600,
		ReconnectBackoff:              autopaho.NewExponentialBackoff(2*time.Second, 5*time.Minute, 5*time.Second, 2),
		ConnectTimeout:                20 * time.Second,
		ConnectPacketBuilder: func(c *paho.Connect, _ *url.URL) (*paho.Connect, error) {
			// Fresh, signed will per connection (PROTOCOL.md: t=lwt).
			if will, err := a.sealLWT(); err == nil {
				c.WillMessage = &paho.WillMessage{Topic: a.topics.LWT(tag), QoS: 1, Payload: will}
				c.WillProperties = &paho.WillProperties{}
			}
			return c, nil
		},
		// Graceful stop (service stop / PC shutdown) still publishes our will so the server
		// marks the device offline immediately (MQTT 5 reason code 0x04).
		// The daily tag rotation disconnects normally (no will, the device is not going offline).
		DisconnectPacketBuilder: func() *paho.Disconnect {
			if a.rotating.Load() {
				return &paho.Disconnect{ReasonCode: 0}
			}
			return &paho.Disconnect{ReasonCode: 0x04}
		},
		OnConnectionUp: func(cm *autopaho.ConnectionManager, _ *paho.Connack) {
			if !current() {
				return
			}
			a.connected.Store(true)
			go func() {
				sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
				defer cancel()
				// Accept the neighbouring epochs too, so clock skew around midnight UTC loses nothing.
				subs := []paho.SubscribeOptions{}
				for _, e := range []int64{epoch - 1, epoch, epoch + 1} {
					subs = append(subs, paho.SubscribeOptions{Topic: a.topics.Down(a.tag(e)), QoS: 1})
				}
				suback, err := cm.Subscribe(sctx, &paho.Subscribe{Subscriptions: subs})
				if err != nil {
					a.log.Warn("subscribe failed", "err", err)
					return
				}
				for i, rc := range suback.Reasons {
					if rc >= 0x80 {
						a.log.Warn("subscription rejected by broker", "topic", subs[i].Topic, "reason", rc)
					}
				}
				a.log.Debug("subscribed", "topics", len(subs), "first", subs[0].Topic)
				select {
				case a.connUp <- struct{}{}:
				default:
				}
			}()
			a.log.Info("mqtt connected", "broker", u.Host)
		},
		OnConnectionDown: func() bool {
			if current() {
				a.connected.Store(false)
				a.log.Warn("mqtt connection lost")
			}
			return true
		},
		OnConnectError: func(err error) { a.log.Warn("mqtt connect error", "err", err) },
		ClientConfig: paho.ClientConfig{
			ClientID: "eam-" + tag, // rotates daily with the tag; never the device id
			OnPublishReceived: []func(paho.PublishReceived) (bool, error){
				func(pr paho.PublishReceived) (bool, error) {
					payload := slices.Clone(pr.Packet.Payload)
					select {
					case a.inbox <- payload:
					default:
						a.log.Warn("inbox full, dropping message")
					}
					return true, nil
				},
			},
			OnClientError: func(err error) { a.log.Debug("mqtt client error", "err", err) },
		},
	}
	switch {
	case a.cfg.BrokerAuth == "eam-hmac":
		a.keysMu.RLock()
		pw := protocol.MQTTPassword(a.link, tag)
		a.keysMu.RUnlock()
		cc.ConnectUsername, cc.ConnectPassword = tag, []byte(pw)
	case a.cfg.BrokerUsername != "":
		cc.ConnectUsername = a.cfg.BrokerUsername
		cc.ConnectPassword = []byte(a.cfg.BrokerPassword)
	}
	cm, err := autopaho.NewConnection(ctx, cc)
	if err != nil {
		return err
	}
	a.cm.Store(cm)
	return nil
}

// rotate reconnects with the new epoch's tag (client id, topics, will).
func (a *Agent) rotate(ctx context.Context) {
	a.log.Info("rotating topic tag", "epoch", protocol.Epoch(a.now()))
	a.rotating.Store(true)
	a.connected.Store(false)
	if old := a.cm.Load(); old != nil {
		dctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		_ = old.Disconnect(dctx)
		cancel()
	}
	a.rotating.Store(false)
	if err := a.connect(ctx); err != nil {
		a.log.Error("reconnect after rotation failed", "err", err)
	}
}

func (a *Agent) sealLWT() ([]byte, error) {
	var seq uint64
	a.st.View(func(s *state.State) { seq = s.OutSeq })
	pt, err := protocol.NewMessage(protocol.KindOffline, struct{}{})
	if err != nil {
		return nil, err
	}
	return protocol.Seal(a.id, a.serverKeys(), pt, protocol.SealOpts{Type: protocol.TypeLWT, Src: a.tag(a.connEpoch.Load()), Dst: protocol.ServerID,
		Seq: seq, Now: a.now(), TTL: 30 * 24 * time.Hour})
}

var errNotConnected = errors.New("not connected")

// send seals and publishes one message to the server.
func (a *Agent) send(ctx context.Context, kind string, body any) error {
	cm := a.cm.Load()
	if !a.connected.Load() || cm == nil {
		return errNotConnected
	}
	pt, err := protocol.NewMessage(kind, body)
	if err != nil {
		return err
	}
	a.sendMu.Lock()
	defer a.sendMu.Unlock()
	var seq uint64
	if err := a.st.Update(func(s *state.State) { s.OutSeq++; seq = s.OutSeq }); err != nil {
		return err
	}
	tag := a.tag(a.connEpoch.Load())
	typ, src, topic := protocol.TypeMsg, tag, a.topics.Up(tag)
	if kind == protocol.KindEnrollRequest {
		typ, src, topic = protocol.TypeEnroll, "", a.topics.Enroll() // anonymous on the wire
	}
	raw, err := protocol.Seal(a.id, a.serverKeys(), pt, protocol.SealOpts{Type: typ, Src: src, Dst: protocol.ServerID,
		Seq: seq, Now: a.now(), TTL: 10 * time.Minute})
	if err != nil {
		return err
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if _, err := cm.Publish(pctx, &paho.Publish{QoS: 1, Topic: topic, Payload: raw}); err != nil {
		return fmt.Errorf("publish %s: %w", kind, err)
	}
	a.log.Debug("sent", "kind", kind, "seq", seq, "bytes", len(raw))
	return nil
}

// ---------------- main loop ----------------

func (a *Agent) Run(ctx context.Context) error {
	a.log.Info("agent starting", "version", a.version, "device_id", a.devID, "platform", a.plat.Name(), "dry_run_only", a.cfg.DryRunOnly)
	if err := a.connect(ctx); err != nil {
		return err
	}
	go a.cmdWorker(ctx)
	tick := time.NewTicker(tickEvery)
	defer tick.Stop()
	a.lastTick = time.Now()
	for {
		select {
		case <-ctx.Done():
			a.flushOffline(true)
			if a.host.StopReason() == "stop" { // stopped by someone, not by a shutdown
				sctx, scancel := context.WithTimeout(context.Background(), 3*time.Second)
				if a.send(sctx, protocol.KindEvent, protocol.Event{Level: "warn", Code: "tamper.service_stopped",
					Message: "the agent service was stopped (not by a shutdown)"}) != nil {
					appendGuardEvent(a.dataDir, "tamper.service_stopped", "the agent service was stopped (not by a shutdown)")
				}
				scancel()
			}
			dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if cm := a.cm.Load(); cm != nil {
				_ = cm.Disconnect(dctx)
			}
			cancel()
			a.log.Info("agent stopped")
			return nil
		case <-a.connUp:
			a.onConnected(ctx)
		case <-a.restartReq:
			a.flushOffline(true)
			dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if cm := a.cm.Load(); cm != nil {
				_ = cm.Disconnect(dctx)
			}
			cancel()
			a.log.Warn("restarting after update")
			return ErrRestart
		case raw := <-a.inbox:
			a.handleInbound(ctx, raw)
		case <-tick.C:
			if a.checkUninstallRequest(ctx) {
				dctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				if cm := a.cm.Load(); cm != nil {
					_ = cm.Disconnect(dctx)
				}
				cancel()
				a.log.Warn("agent uninstalled")
				return ErrUninstalled
			}
			a.tick(ctx)
		}
	}
}

func (a *Agent) onConnected(ctx context.Context) {
	switch a.enrollStatus() {
	case "approved":
		a.sendHello(ctx)
	case "rejected":
		// wait for the slow retry timer
	default:
		a.sendEnroll(ctx)
	}
}

func (a *Agent) sendEnroll(ctx context.Context) {
	a.lastEnroll = time.Now()
	host, serial, mfr, model, osName := a.plat.Identity(ctx)
	err := a.send(ctx, protocol.KindEnrollRequest, protocol.EnrollRequest{
		SignPub: base64.StdEncoding.EncodeToString(a.id.Pub.SignPub), BoxPub: base64.StdEncoding.EncodeToString(a.id.Pub.BoxPub[:]),
		Token: a.cfg.EnrollToken, Hostname: host, Serial: serial,
		Manufacturer: mfr, Model: model, OS: osName, AgentVersion: a.version})
	if err != nil {
		a.log.Warn("enroll request failed", "err", err)
		return
	}
	a.log.Info("enrollment requested; waiting for admin approval", "device_id", a.devID)
}

func (a *Agent) sendHello(ctx context.Context) {
	h := protocol.Hello{AgentVersion: a.version, BootTime: a.plat.BootTime().Unix(), Capabilities: a.plat.Capabilities(ctx),
		DryRunOnly: a.cfg.DryRunOnly, OfflineSecs: int64(a.offlineFor().Seconds())}
	if err := a.send(ctx, protocol.KindHello, h); err != nil {
		a.log.Warn("hello failed", "err", err)
		return
	}
	a.lastHeartbeat = time.Now()
	if a.lastInventory.IsZero() {
		a.startInventory(ctx)
	}
	a.startEscrowCheck(ctx, false)
	go a.commitUpdate(ctx)
	var l state.LockState
	a.st.View(func(s *state.State) { l = s.Lock })
	if l.OfflineLockFired && !l.OfflineReported {
		go func() {
			if a.send(ctx, protocol.KindEvent, protocol.Event{Level: "warn", Code: "offline_lock",
				Message: "device locked itself after exceeding the offline limit"}) == nil {
				_ = a.st.Update(func(s *state.State) { s.Lock.OfflineReported = true })
			}
		}()
	}
}

func (a *Agent) tick(ctx context.Context) {
	now := time.Now()
	elapsed := now.Sub(a.lastTick)
	a.lastTick = now
	status := a.enrollStatus()

	if status == "approved" {
		a.accountOffline(elapsed)
	}
	if now.Sub(a.lastGuard) >= time.Minute {
		a.lastGuard = now
		if a.cfg.Protected() {
			if err := a.host.EnsureGuard(); err != nil {
				a.log.Warn("guard service check failed", "err", err)
			}
		}
		if a.connected.Load() && status == "approved" {
			go a.reportGuardEvents(ctx)
		}
	}
	if protocol.Epoch(a.now()) != a.connEpoch.Load() {
		a.rotate(ctx)
		return
	}
	if !a.connected.Load() {
		return
	}
	switch status {
	case "approved":
		p := a.policy()
		if now.Sub(a.lastHeartbeat) >= time.Duration(p.HeartbeatS)*time.Second {
			a.lastHeartbeat = now
			ip, _ := a.publicIP.Load().(string)
			if err := a.send(ctx, protocol.KindHeartbeat, protocol.Heartbeat{UptimeS: int64(time.Since(a.plat.BootTime()).Seconds()),
				ConsoleUser: a.plat.ConsoleUser(ctx), PublicIP: ip}); err != nil {
				a.log.Warn("heartbeat failed", "err", err)
			}
		}
		if now.Sub(a.lastInventory) >= time.Duration(p.InventoryS)*time.Second {
			a.startInventory(ctx)
		}
		if now.Sub(a.lastEscrowCheck) >= escrowCheckEvery || (a.hasUnacked() && now.Sub(a.lastEscrowCheck) >= escrowRetryUnack) {
			a.startEscrowCheck(ctx, false)
		}
	case "rejected":
		if now.Sub(a.lastEnroll) >= rejectedRetry {
			a.sendEnroll(ctx)
		}
	default:
		if now.Sub(a.lastEnroll) >= enrollRetry {
			a.sendEnroll(ctx)
		}
	}
}

// ---------------- offline accounting ----------------

// accountOffline accumulates powered-on time without verified server contact.
// Using accumulated uptime (not just wall clock) means rolling the clock back does not help.
func (a *Agent) accountOffline(elapsed time.Duration) {
	if elapsed > 0 && elapsed < time.Hour { // ignore sleep/hibernate gaps; wall-clock delta covers those
		a.offlinePending += elapsed
	}
	if time.Since(a.lastOfflineFlush) >= offlineFlushEvery {
		a.flushOffline(false)
	}
	threshold := a.policy().OfflineLockAfter()
	if threshold <= 0 {
		return
	}
	var l state.LockState
	a.st.View(func(s *state.State) { l = s.Lock })
	off := a.offlineFor()
	warnAt := threshold - 24*time.Hour
	if threshold <= 48*time.Hour {
		warnAt = threshold * 3 / 4
	}
	if off >= warnAt && !l.OfflineWarned && !l.OfflineLockFired {
		_ = a.st.Update(func(s *state.State) { s.Lock.OfflineWarned = true })
		msg := fmt.Sprintf("This device has not reached the IT server for %s. Connect it to the internet within %s or it will lock itself.",
			off.Round(time.Minute), (threshold - off).Round(time.Minute))
		a.log.Warn("offline auto-lock warning", "offline", off.String(), "threshold", threshold.String())
		a.localCommand("message.show", map[string]any{"title": "IT security notice", "text": msg})
	}
	if !l.OfflineLockFired && a.offlineLockDue(threshold) {
		_ = a.st.Update(func(s *state.State) { s.Lock.OfflineLockFired = true })
		a.log.Warn("offline auto-lock triggered", "offline", off.String(), "threshold", threshold.String())
		// OS lock first (always possible), then the BitLocker recovery lock + reboot (refused
		// automatically if no escrowed recovery password exists).
		a.localCommand("lock.os", map[string]any{"notice": defaultNotice})
		a.localCommand("lock.recovery", map[string]any{"notice": defaultNotice, "reboot": true})
	}
}

// offlineLockDue: accumulated powered-on offline time alone may trigger the lock (immune to clock
// rollback). The wall-clock delta may trigger it only together with some powered-on offline time,
// so a clock that jumps forward cannot lock out a user by itself.
func (a *Agent) offlineLockDue(threshold time.Duration) bool {
	var last, accum int64
	a.st.View(func(s *state.State) { last, accum = s.LastServerContact, s.OfflineAccumS })
	if last == 0 {
		return false
	}
	acc := time.Duration(accum)*time.Second + a.offlinePending
	if acc >= threshold {
		return true
	}
	wall := a.now().Sub(time.Unix(last, 0))
	return wall >= threshold && acc >= min(threshold/10, time.Hour)
}

func (a *Agent) flushOffline(force bool) {
	if a.offlinePending == 0 && !force {
		return
	}
	add := int64(a.offlinePending.Seconds())
	a.offlinePending -= time.Duration(add) * time.Second
	a.lastOfflineFlush = time.Now()
	_ = a.st.Update(func(s *state.State) { s.OfflineAccumS += add })
}

func (a *Agent) offlineFor() time.Duration {
	var last, accum int64
	a.st.View(func(s *state.State) { last, accum = s.LastServerContact, s.OfflineAccumS })
	if last == 0 {
		return 0
	}
	accumD := time.Duration(accum)*time.Second + a.offlinePending
	wall := a.now().Sub(time.Unix(last, 0))
	return max(accumD, wall)
}

// ---------------- inbound ----------------

func (a *Agent) handleInbound(ctx context.Context, raw []byte) {
	env, err := protocol.Parse(raw)
	if err != nil {
		a.log.Debug("drop: parse", "err", err)
		return
	}
	e := a.connEpoch.Load()
	if env.T != protocol.TypeMsg || env.Src != protocol.ServerID ||
		(env.Dst != a.tag(e) && env.Dst != a.tag(e-1) && env.Dst != a.tag(e+1)) {
		a.log.Debug("drop: addressing", "t", env.T, "src", env.Src)
		return
	}
	server := a.serverKeys()
	if err := env.Verify(server.SignPub); err != nil {
		a.log.Debug("drop: signature")
		return
	}
	var inSeq uint64
	a.st.View(func(s *state.State) { inSeq = s.InSeq })
	if env.Seq <= inSeq {
		a.log.Debug("drop: replay", "seq", env.Seq, "last", inSeq)
		return
	}
	pt, err := env.Open(a.id, server.BoxPub)
	if err != nil {
		a.log.Debug("drop: decrypt")
		return
	}
	var msg protocol.Message
	if err := json.Unmarshal(pt, &msg); err != nil {
		a.log.Debug("drop: plaintext json")
		return
	}
	expired := env.CheckExpiry(a.now(), clockSkew) != nil
	if expired && inSeq != 0 && msg.Kind != protocol.KindServerHeartbeat {
		// Only a (signed, fresh-seq) heartbeat may resynchronise a wrong local clock.
		a.log.Warn("drop: expired envelope", "kind", msg.Kind, "exp", env.Exp)
		return
	}
	_ = a.st.Update(func(s *state.State) {
		s.InSeq = env.Seq
		s.ClockOffset = env.Ts - time.Now().Unix()
		s.LastServerContact = env.Ts
		s.OfflineAccumS = 0
	})
	a.offlinePending = 0
	a.dispatch(ctx, &msg)
}

func (a *Agent) dispatch(ctx context.Context, msg *protocol.Message) {
	switch msg.Kind {
	case protocol.KindEnrollStatus:
		var b protocol.EnrollStatus
		if json.Unmarshal(msg.Body, &b) != nil {
			return
		}
		prev := a.enrollStatus()
		_ = a.st.Update(func(s *state.State) { s.EnrollStatus = b.Status })
		a.log.Info("enrollment status", "status", b.Status, "message", b.Message)
		if b.Status == "approved" && prev != "approved" {
			a.sendHello(ctx)
		}
	case protocol.KindPolicy:
		var p protocol.Policy
		if json.Unmarshal(msg.Body, &p) != nil {
			return
		}
		if p.HeartbeatS < 30 {
			p.HeartbeatS = 30
		}
		if p.InventoryS < 300 {
			p.InventoryS = 300
		}
		_ = a.st.Update(func(s *state.State) {
			s.Policy = p
			if p.UninstallHash != "" {
				s.UninstallHash = p.UninstallHash
			}
		})
		a.log.Info("policy updated", "heartbeat_s", p.HeartbeatS, "inventory_s", p.InventoryS, "offline_lock_days", p.OfflineLockDays)
	case protocol.KindServerHeartbeat:
		var b protocol.ServerHeartbeat
		if json.Unmarshal(msg.Body, &b) != nil {
			return
		}
		_ = a.st.Update(func(s *state.State) {
			if b.ServerTime > 0 {
				s.ClockOffset = b.ServerTime - time.Now().Unix()
			}
			s.Endpoint = b.Endpoint
		})
	case protocol.KindEscrowAck:
		var b protocol.EscrowAck
		if json.Unmarshal(msg.Body, &b) != nil {
			return
		}
		_ = a.st.Update(func(s *state.State) {
			for _, id := range b.ProtectorIDs {
				if !slices.Contains(s.EscrowAcked, id) {
					s.EscrowAcked = append(s.EscrowAcked, id)
				}
			}
			s.EscrowPending = slices.ContainsFunc(s.EscrowCurrent, func(id string) bool { return !slices.Contains(s.EscrowAcked, id) })
		})
		a.log.Info("recovery keys escrowed", "count", len(b.ProtectorIDs))
	case protocol.KindServerRotate:
		var b protocol.ServerRotate
		if json.Unmarshal(msg.Body, &b) == nil {
			a.applyServerRotate(ctx, b)
		}
	case protocol.KindCmd:
		var c protocol.Cmd
		if json.Unmarshal(msg.Body, &c) != nil || c.CommandID == "" {
			return
		}
		a.handleCmd(ctx, c)
	default:
		a.log.Debug("ignoring unknown kind", "kind", msg.Kind)
	}
}

// ---------------- inventory & escrow ----------------

func (a *Agent) startInventory(ctx context.Context) {
	if !a.inventoryBusy.CompareAndSwap(false, true) {
		return
	}
	a.lastInventory = time.Now()
	go func() {
		defer a.inventoryBusy.Store(false)
		if err := a.collectAndSendInventory(ctx); err != nil {
			a.log.Warn("inventory failed", "err", err)
		}
	}()
}

func (a *Agent) collectAndSendInventory(ctx context.Context) error {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	inv := a.plat.CollectInventory(cctx)
	if a.policy().LocationWindows {
		if loc, err := a.plat.WindowsLocation(cctx); err != nil {
			inv.Errors = append(inv.Errors, "windows location: "+err.Error())
		} else {
			// precise coordinates from Windows; keep city/country/IP from the IP lookup
			if ip := inv.Location; ip != nil {
				loc.IP, loc.City, loc.Region, loc.Country, loc.Org = ip.IP, ip.City, ip.Region, ip.Country, ip.Org
			}
			inv.Location = loc
		}
	}
	if inv.Network.PublicIP != "" {
		a.publicIP.Store(inv.Network.PublicIP)
	}
	if len(inv.Errors) > 0 {
		a.log.Info("inventory collected with partial errors", "errors", inv.Errors)
	}
	return a.send(ctx, protocol.KindInventory, inv)
}

func (a *Agent) hasUnacked() (b bool) {
	a.st.View(func(s *state.State) { b = s.EscrowPending })
	return
}

func (a *Agent) startEscrowCheck(ctx context.Context, force bool) {
	if !a.escrowBusy.CompareAndSwap(false, true) {
		return
	}
	a.lastEscrowCheck = time.Now()
	go func() {
		defer a.escrowBusy.Store(false)
		if err := a.escrowCheck(ctx, force); err != nil {
			a.log.Warn("escrow check failed", "err", err)
		}
	}()
}

// escrowCheck sends the current recovery passwords if any protector has not been acked yet.
func (a *Agent) escrowCheck(ctx context.Context, force bool) error {
	var wiped bool
	a.st.View(func(s *state.State) { wiped = s.Wiped })
	if wiped || !a.plat.Capabilities(ctx).BitLocker {
		return nil // after a crypto-erase the remaining (random) password must never leave the device
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	keys, err := a.plat.RecoveryKeys(cctx)
	if err != nil {
		return err
	}
	current := make([]string, 0, len(keys))
	for _, k := range keys {
		current = append(current, k.ProtectorID)
	}
	pending, changed := false, false
	_ = a.st.Update(func(s *state.State) {
		if force {
			s.EscrowAcked = nil
		}
		// forget acks for protectors that no longer exist
		s.EscrowAcked = slices.DeleteFunc(s.EscrowAcked, func(id string) bool { return !slices.Contains(current, id) })
		for _, id := range current {
			if !slices.Contains(s.EscrowAcked, id) {
				pending = true
			}
		}
		// A removed protector (rotation, BitLocker off) must be reported too, so the server marks it superseded.
		prev := slices.Sorted(slices.Values(s.EscrowCurrent))
		changed = !slices.Equal(prev, slices.Sorted(slices.Values(current))) && len(s.EscrowCurrent) > 0
		s.EscrowCurrent, s.EscrowPending = current, pending
	})
	if !pending && !changed {
		return nil
	}
	a.st.View(func(s *state.State) { wiped = s.Wiped })
	if wiped { // a crypto-erase started while we were reading the keys
		return nil
	}
	a.log.Info("escrowing recovery keys", "protectors", len(keys))
	return a.send(ctx, protocol.KindEscrow, protocol.Escrow{Volumes: keys})
}
