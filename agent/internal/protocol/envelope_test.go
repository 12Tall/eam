package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"eam/agent/internal/identity"
)

func mustID(t *testing.T) *Identity {
	t.Helper()
	id, err := NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRoundTripSmallAndCompressed(t *testing.T) {
	a, b := mustID(t), mustID(t)
	for _, pt := range [][]byte{[]byte(`{"kind":"ping"}`), []byte(strings.Repeat(`{"name":"software"},`, 500))} {
		raw, err := Seal(a, b.Pub, pt, SealOpts{Type: TypeMsg, Src: "x", Dst: "y", Seq: 7})
		if err != nil {
			t.Fatal(err)
		}
		env, err := Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := env.Verify(a.Pub.SignPub); err != nil {
			t.Fatal(err)
		}
		got, err := env.Open(b, a.Pub.BoxPub)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(pt) {
			t.Fatal("plaintext mismatch")
		}
	}
}

func TestPaddingHidesSize(t *testing.T) {
	a, b := mustID(t), mustID(t)
	sizes := map[int]bool{}
	for _, pt := range []string{`{"kind":"heartbeat"}`, `{"kind":"cmd","body":{"action":"wipe.crypto","params":{"confirm":"abcdefghijklmnopqrstuvwx"}}}`, strings.Repeat("x", 900)} {
		env, _ := SealEnvelope(a, b.Pub, []byte(pt), SealOpts{Type: TypeMsg, Src: "s", Dst: "d", Seq: 1, NoCompress: true})
		sizes[len(env.C)] = true
	}
	if len(sizes) != 1 {
		t.Fatalf("ciphertext sizes differ: %v", sizes)
	}
}

func TestUnframeRejectsBadPadding(t *testing.T) {
	if _, err := unframe([]byte{0, 'a', 'b', 0, 0}); err != ErrPadding {
		t.Fatal("expected padding error")
	}
	if _, err := unframe([]byte{0, 0x80}); err != nil {
		t.Fatal(err)
	}
}

func TestTamperDetected(t *testing.T) {
	a, b := mustID(t), mustID(t)
	raw, _ := Seal(a, b.Pub, []byte("hello"), SealOpts{Type: TypeMsg, Src: "server", Dst: "dev", Seq: 1})
	env, _ := Parse(raw)
	env.Seq = 2
	if env.Verify(a.Pub.SignPub) == nil {
		t.Fatal("seq tamper not detected")
	}
	env.Seq = 1
	env.Dst = "other"
	if env.Verify(a.Pub.SignPub) == nil {
		t.Fatal("dst tamper not detected")
	}
	env.Dst = "dev"
	if env.Verify(b.Pub.SignPub) == nil {
		t.Fatal("wrong signer accepted")
	}
	c := mustID(t)
	if _, err := env.Open(c, a.Pub.BoxPub); err == nil {
		t.Fatal("wrong recipient decrypted")
	}
}

func TestExpiry(t *testing.T) {
	a, b := mustID(t), mustID(t)
	past := time.Now().Add(-2 * time.Hour)
	raw, _ := Seal(a, b.Pub, []byte("x"), SealOpts{Type: TypeMsg, Src: "s", Dst: "d", Seq: 1, Now: past, TTL: time.Minute})
	env, _ := Parse(raw)
	if env.CheckExpiry(time.Now(), 2*time.Minute) != ErrExpired {
		t.Fatal("expected expiry")
	}
}

func TestEnrollIsAnonymousOnTheWire(t *testing.T) {
	dev, srv := mustID(t), mustID(t)
	raw, _ := Seal(dev, srv.Pub, []byte(`{"kind":"enroll.request"}`), SealOpts{Type: TypeEnroll, Dst: ServerID, Seq: 1})
	for _, k := range []string{b64.EncodeToString(dev.Pub.SignPub), b64.EncodeToString(dev.Pub.BoxPub[:]), DeviceID(dev.Pub.SignPub)} {
		if strings.Contains(string(raw), k) {
			t.Fatal("long-term identity visible on the wire")
		}
	}
	env, _ := Parse(raw)
	eph, err := env.EphemeralPub()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := env.Open(srv, eph); err != nil {
		t.Fatal(err)
	}
	if err := env.Verify(dev.Pub.SignPub); err != nil {
		t.Fatal(err)
	}
}

func TestLinkKeySymmetricAndTagsRotate(t *testing.T) {
	dev, srv := mustID(t), mustID(t)
	k1, k2 := LinkKey(dev, srv.Pub.BoxPub), LinkKey(srv, dev.Pub.BoxPub)
	if k1 != k2 {
		t.Fatal("link keys differ")
	}
	if Tag(k1, 100) == Tag(k1, 101) || len(Tag(k1, 100)) != 24 {
		t.Fatal("tags must rotate and be 24 chars")
	}
	other := mustID(t)
	if Tag(LinkKey(other, srv.Pub.BoxPub), 100) == Tag(k1, 100) {
		t.Fatal("tags collide across devices")
	}
}

// ---- cross-language vectors (testdata/vectors) ----

type vecKeys struct {
	SignSeed string `json:"sign_seed"`
	BoxPriv  string `json:"box_priv"`
}

type vecCase struct {
	Name         string          `json:"name"`
	Envelope     json.RawMessage `json:"envelope"`
	Plaintext    string          `json:"plaintext"`
	SigningInput string          `json:"signing_input_b64"`
}

type vecTag struct {
	Epoch int64  `json:"epoch"`
	Tag   string `json:"tag"`
}

type vecFile struct {
	Sender         vecKeys   `json:"sender"`
	Recipient      vecKeys   `json:"recipient"`
	SenderDeviceID string    `json:"sender_device_id"`
	Tags           []vecTag  `json:"tags"`
	Cases          []vecCase `json:"cases"`
}

func detKey(label string) []byte {
	h := sha256.Sum256([]byte(identity.TestSeedContext + label))
	return h[:]
}

func detIdentity(t *testing.T, who string) *Identity {
	id, err := IdentityFromSeeds(detKey(who+" sign"), detKey(who+" box"))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

var vectorDir = filepath.Join("..", "..", "..", "testdata", "vectors")

// TestWriteGoVectors regenerates testdata/vectors/go_vectors.json when UPDATE_VECTORS=1.
func TestWriteGoVectors(t *testing.T) {
	if os.Getenv("UPDATE_VECTORS") != "1" {
		t.Skip("set UPDATE_VECTORS=1 to regenerate")
	}
	snd, rcp := detIdentity(t, "sender"), detIdentity(t, "recipient")
	var nonce [24]byte
	copy(nonce[:], detKey("nonce"))
	var eph [32]byte
	copy(eph[:], detKey("ephemeral"))
	now := time.Unix(1763550000, 0)
	link := LinkKey(snd, rcp.Pub.BoxPub)
	tag := Tag(link, Epoch(now))
	vf := vecFile{
		Sender:         vecKeys{b64.EncodeToString(detKey("sender sign")), b64.EncodeToString(detKey("sender box"))},
		Recipient:      vecKeys{b64.EncodeToString(detKey("recipient sign")), b64.EncodeToString(detKey("recipient box"))},
		SenderDeviceID: DeviceID(snd.Pub.SignPub),
		Tags:           []vecTag{{Epoch(now), tag}, {Epoch(now) + 1, Tag(link, Epoch(now)+1)}},
	}
	cases := []struct {
		name, pt string
		opts     SealOpts
	}{
		{"msg_small", `{"kind":"ping","id":"00000000-0000-0000-0000-000000000001","body":{}}`,
			SealOpts{Type: TypeMsg, Src: tag, Dst: ServerID, Seq: 42, Now: now, TTL: 10 * time.Minute, Nonce: &nonce}},
		{"enroll_small", `{"kind":"enroll.request","id":"00000000-0000-0000-0000-000000000002","body":{"token":"t"}}`,
			SealOpts{Type: TypeEnroll, Dst: ServerID, Seq: 1, Now: now, TTL: 10 * time.Minute, Nonce: &nonce, Ephemeral: &eph}},
		{"msg_compressed", `{"kind":"inventory","body":{"software":[` + strings.Repeat(`{"name":"App","version":"1.0"},`, 200) + `{}]}}`,
			SealOpts{Type: TypeMsg, Src: tag, Dst: ServerID, Seq: 43, Now: now, TTL: time.Hour, Nonce: &nonce}},
	}
	for _, c := range cases {
		env, err := SealEnvelope(snd, rcp.Pub, []byte(c.pt), c.opts)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(env)
		vf.Cases = append(vf.Cases, vecCase{Name: c.name, Envelope: raw, Plaintext: c.pt, SigningInput: b64.EncodeToString(env.SigningInput())})
	}
	out, _ := json.MarshalIndent(vf, "", "  ")
	if err := os.MkdirAll(vectorDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vectorDir, "go_vectors.json"), append(out, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestOpenVectors opens vectors produced by both implementations.
func TestOpenVectors(t *testing.T) {
	for _, name := range []string{"go_vectors.json", "py_vectors.json"} {
		data, err := os.ReadFile(filepath.Join(vectorDir, name))
		if err != nil {
			t.Logf("skip %s: %v", name, err)
			continue
		}
		var vf vecFile
		if err := json.Unmarshal(data, &vf); err != nil {
			t.Fatal(err)
		}
		ss, _ := b64.DecodeString(vf.Sender.SignSeed)
		sb, _ := b64.DecodeString(vf.Sender.BoxPriv)
		rs, _ := b64.DecodeString(vf.Recipient.SignSeed)
		rb, _ := b64.DecodeString(vf.Recipient.BoxPriv)
		snd, _ := IdentityFromSeeds(ss, sb)
		rcp, _ := IdentityFromSeeds(rs, rb)
		if DeviceID(snd.Pub.SignPub) != vf.SenderDeviceID {
			t.Fatalf("%s: device id mismatch", name)
		}
		link := LinkKey(rcp, snd.Pub.BoxPub) // computed from the other side on purpose
		for _, tg := range vf.Tags {
			if Tag(link, tg.Epoch) != tg.Tag {
				t.Fatalf("%s: tag mismatch for epoch %d", name, tg.Epoch)
			}
		}
		for _, c := range vf.Cases {
			env, err := Parse(c.Envelope)
			if err != nil {
				t.Fatalf("%s/%s: %v", name, c.Name, err)
			}
			if b64.EncodeToString(env.SigningInput()) != c.SigningInput {
				t.Fatalf("%s/%s: signing input mismatch", name, c.Name)
			}
			if err := env.Verify(snd.Pub.SignPub); err != nil {
				t.Fatalf("%s/%s: %v", name, c.Name, err)
			}
			senderBox := snd.Pub.BoxPub
			if env.T == TypeEnroll {
				senderBox, _ = env.EphemeralPub()
			}
			pt, err := env.Open(rcp, senderBox)
			if err != nil {
				t.Fatalf("%s/%s: %v", name, c.Name, err)
			}
			if string(pt) != c.Plaintext {
				t.Fatalf("%s/%s: plaintext mismatch", name, c.Name)
			}
		}
	}
}

func TestTopicLayout(t *testing.T) {
	tp := NewTopics("ab")
	if tp.Up("x") != "eam/ab/t/x/up" || tp.Down("x") != "eam/ab/t/x/down" || tp.LWT("x") != "eam/ab/t/x/lwt" || tp.Enroll() != "eam/ab/enroll" {
		t.Fatal("topic layout must match docs/PROTOCOL.md and the server")
	}
}

func TestMQTTPasswordVector(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(vectorDir, "identity_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		MQTT struct {
			LinkHex  string `json:"link_hex"`
			Tag      string `json:"tag"`
			Password string `json:"password"`
		} `json:"mqtt"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		t.Fatal(err)
	}
	raw, err := hex.DecodeString(vectors.MQTT.LinkHex)
	if err != nil || len(raw) != 32 {
		t.Fatal("invalid synthetic link key")
	}
	var link [32]byte
	copy(link[:], raw)
	if got := MQTTPassword(link, vectors.MQTT.Tag); got != vectors.MQTT.Password {
		t.Fatalf("MQTTPassword = %s", got)
	}
}
