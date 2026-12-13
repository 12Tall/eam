// Package protocol implements the EAM wire protocol v2 (see docs/PROTOCOL.md):
// Ed25519-signed, NaCl-box-encrypted, padded JSON envelopes carried over MQTT, addressed by
// rotating per-device topic tags so the broker never sees device identities.
package protocol

import (
	"bytes"
	"compress/zlib"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"eam/agent/internal/identity"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

const (
	Version       = 2
	sigContext    = identity.SigningContext
	MaxEnvelope   = 1 << 20 // 1 MiB on the wire
	MaxPlaintext  = 8 << 20 // 8 MiB after inflate
	compressAbove = 512     // bytes; smaller payloads are sent uncompressed
	padSmall      = 1024    // boxed content is padded to a multiple of this ...
	padLarge      = 65536   // ... or of this above 64 KiB, hiding message kinds by size
	flagZlib      = 0x01

	TypeMsg    = "msg"
	TypeEnroll = "enroll"
	TypeLWT    = "lwt"

	ServerID = "server"
)

var (
	ErrTooLarge     = errors.New("envelope too large")
	ErrBadVersion   = errors.New("unsupported protocol version")
	ErrBadSignature = errors.New("bad signature")
	ErrDecrypt      = errors.New("decryption failed")
	ErrExpired      = errors.New("envelope expired")
	ErrReplay       = errors.New("replayed or out-of-order seq")
	ErrPadding      = errors.New("bad padding")
)

var b64 = base64.StdEncoding

// Envelope is the JSON object published on MQTT.
type Envelope struct {
	V   int    `json:"v"`
	T   string `json:"t"`
	Src string `json:"src"`
	Dst string `json:"dst"`
	Seq uint64 `json:"seq"`
	Ts  int64  `json:"ts"`
	Exp int64  `json:"exp"`
	N   string `json:"n"`
	C   string `json:"c"`
	Spk string `json:"spk,omitempty"`
	Bpk string `json:"bpk,omitempty"`
	Sig string `json:"sig"`
}

// SigningInput returns the exact bytes covered by Sig (PROTOCOL.md §4.1).
func (e *Envelope) SigningInput() []byte {
	parts := []string{
		sigContext, e.T, e.Src, e.Dst,
		strconv.FormatUint(e.Seq, 10),
		strconv.FormatInt(e.Ts, 10),
		strconv.FormatInt(e.Exp, 10),
		e.N, e.C, e.Spk, e.Bpk,
	}
	return []byte(strings.Join(parts, "\n"))
}

// Identity is a party's private key material.
type Identity struct {
	SignPriv ed25519.PrivateKey
	BoxPriv  [32]byte
	Pub      PeerKeys
}

// PeerKeys are a party's public keys.
type PeerKeys struct {
	SignPub ed25519.PublicKey
	BoxPub  [32]byte
}

// NewIdentity generates fresh Ed25519 + X25519 key pairs.
func NewIdentity() (*Identity, error) {
	seed := make([]byte, ed25519.SeedSize)
	boxPriv := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	if _, err := rand.Read(boxPriv); err != nil {
		return nil, err
	}
	return IdentityFromSeeds(seed, boxPriv)
}

// IdentityFromSeeds rebuilds an identity from a 32-byte Ed25519 seed and a 32-byte X25519 private key.
func IdentityFromSeeds(signSeed, boxPriv []byte) (*Identity, error) {
	if len(signSeed) != ed25519.SeedSize || len(boxPriv) != 32 {
		return nil, errors.New("bad key length")
	}
	id := &Identity{SignPriv: ed25519.NewKeyFromSeed(signSeed)}
	copy(id.BoxPriv[:], boxPriv)
	pub, err := curve25519.X25519(id.BoxPriv[:], curve25519.Basepoint)
	if err != nil {
		return nil, err
	}
	copy(id.Pub.BoxPub[:], pub)
	id.Pub.SignPub = id.SignPriv.Public().(ed25519.PublicKey)
	return id, nil
}

// SignSeed returns the 32-byte Ed25519 seed (for persistence).
func (id *Identity) SignSeed() []byte { return id.SignPriv.Seed() }

// ParsePeerKeys decodes base64 public keys.
func ParsePeerKeys(signPubB64, boxPubB64 string) (PeerKeys, error) {
	var pk PeerKeys
	sp, err := b64.DecodeString(signPubB64)
	if err != nil || len(sp) != ed25519.PublicKeySize {
		return pk, fmt.Errorf("bad sign public key")
	}
	bp, err := b64.DecodeString(boxPubB64)
	if err != nil || len(bp) != 32 {
		return pk, fmt.Errorf("bad box public key")
	}
	pk.SignPub = ed25519.PublicKey(sp)
	copy(pk.BoxPub[:], bp)
	return pk, nil
}

// DeviceID derives the 24-char device id from an Ed25519 public key.
func DeviceID(signPub ed25519.PublicKey) string {
	h := sha256.Sum256(signPub)
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:15]))
}

// LinkKey is the per-device secret shared by that device and the server only
// (HMAC of the NaCl box shared key); it derives the rotating topic tags.
func LinkKey(id *Identity, peerBoxPub [32]byte) [32]byte {
	var shared [32]byte
	box.Precompute(&shared, &peerBoxPub, &id.BoxPriv)
	m := hmac.New(sha256.New, shared[:])
	m.Write([]byte(identity.LinkContext))
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

// Epoch is the tag rotation period index (UTC days).
func Epoch(t time.Time) int64 { return t.Unix() / 86400 }

// Tag is the opaque 24-char topic/address label of a device for one epoch.
func Tag(linkKey [32]byte, epoch int64) string {
	m := hmac.New(sha256.New, linkKey[:])
	m.Write([]byte("topic|" + strconv.FormatInt(epoch, 10)))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(m.Sum(nil)[:15]))
}

// MQTTPassword is the broker password for a private broker (PROTOCOL.md §1.1): username = tag,
// password = base64url(HMAC-SHA256(link key, "eam/mqtt/v1|" + tag)[:24]). The server
// recomputes it from the same link key; nothing new has to be issued or stored.
func MQTTPassword(linkKey [32]byte, tag string) string {
	m := hmac.New(sha256.New, linkKey[:])
	m.Write([]byte(identity.MqttAuthContext + tag))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:24])
}

func padLen(n int) int {
	step := padSmall
	if n >= padLarge {
		step = padLarge
	}
	return (n/step + 1) * step // always at least one byte of padding (the 0x80 marker)
}

// frame = flags(1) || body || 0x80 || 0x00... (ISO/IEC 7816-4 padding)
func frame(plaintext []byte, allowCompress bool) ([]byte, error) {
	flags, body := byte(0), plaintext
	if allowCompress && len(plaintext) > compressAbove {
		var buf bytes.Buffer
		w := zlib.NewWriter(&buf)
		if _, err := w.Write(plaintext); err != nil {
			return nil, err
		}
		if err := w.Close(); err != nil {
			return nil, err
		}
		if buf.Len() < len(plaintext) {
			flags, body = flagZlib, buf.Bytes()
		}
	}
	out := make([]byte, padLen(1+len(body)))
	out[0] = flags
	copy(out[1:], body)
	out[1+len(body)] = 0x80
	return out, nil
}

func unframe(f []byte) ([]byte, error) {
	i := len(f) - 1
	for i > 0 && f[i] == 0 {
		i--
	}
	if i < 1 || f[i] != 0x80 {
		return nil, ErrPadding
	}
	flags, body := f[0], f[1:i]
	if flags&flagZlib == 0 {
		return body, nil
	}
	r, err := zlib.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, ErrDecrypt
	}
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, MaxPlaintext+1))
	if err != nil {
		return nil, ErrDecrypt
	}
	if len(out) > MaxPlaintext {
		return nil, ErrTooLarge
	}
	return out, nil
}

// SealOpts controls envelope construction.
type SealOpts struct {
	Type       string
	Src, Dst   string
	Seq        uint64
	Now        time.Time
	TTL        time.Duration
	Nonce      *[24]byte // nil = random (only tests pass a fixed nonce)
	Ephemeral  *[32]byte // enroll only: ephemeral X25519 private key (nil = random)
	NoCompress bool
}

// Seal encrypts plaintext to peer and signs the envelope; it returns the JSON bytes.
func Seal(id *Identity, peer PeerKeys, plaintext []byte, o SealOpts) ([]byte, error) {
	env, err := SealEnvelope(id, peer, plaintext, o)
	if err != nil {
		return nil, err
	}
	return json.Marshal(env)
}

// SealEnvelope is Seal without the final JSON encoding.
//
// For TypeEnroll the box is sealed from a fresh ephemeral X25519 key whose public half travels
// in bpk, so the device's long-term public keys only appear inside the ciphertext.
func SealEnvelope(id *Identity, peer PeerKeys, plaintext []byte, o SealOpts) (*Envelope, error) {
	body, err := frame(plaintext, !o.NoCompress)
	if err != nil {
		return nil, err
	}
	var nonce [24]byte
	if o.Nonce != nil {
		nonce = *o.Nonce
	} else if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	senderBox := id.BoxPriv
	bpk := ""
	if o.Type == TypeEnroll {
		if o.Ephemeral != nil {
			senderBox = *o.Ephemeral
		} else if _, err := rand.Read(senderBox[:]); err != nil {
			return nil, err
		}
		pub, err := curve25519.X25519(senderBox[:], curve25519.Basepoint)
		if err != nil {
			return nil, err
		}
		bpk = b64.EncodeToString(pub)
	}
	ct := box.Seal(nil, body, &nonce, &peer.BoxPub, &senderBox)
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	if o.TTL <= 0 {
		o.TTL = 10 * time.Minute
	}
	env := &Envelope{
		V: Version, T: o.Type, Src: o.Src, Dst: o.Dst, Seq: o.Seq,
		Ts: o.Now.Unix(), Exp: o.Now.Add(o.TTL).Unix(),
		N: b64.EncodeToString(nonce[:]), C: b64.EncodeToString(ct), Bpk: bpk,
	}
	env.Sig = b64.EncodeToString(ed25519.Sign(id.SignPriv, env.SigningInput()))
	return env, nil
}

// Parse decodes and structurally validates an envelope (no crypto yet).
func Parse(data []byte) (*Envelope, error) {
	if len(data) > MaxEnvelope {
		return nil, ErrTooLarge
	}
	var e Envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("bad envelope json: %w", err)
	}
	if e.V != Version {
		return nil, ErrBadVersion
	}
	switch e.T {
	case TypeMsg, TypeEnroll, TypeLWT:
	default:
		return nil, fmt.Errorf("unknown envelope type %q", e.T)
	}
	return &e, nil
}

// EphemeralPub returns the sender box key of an enroll envelope.
func (e *Envelope) EphemeralPub() ([32]byte, error) {
	var k [32]byte
	b, err := b64.DecodeString(e.Bpk)
	if err != nil || len(b) != 32 {
		return k, errors.New("bad ephemeral key")
	}
	copy(k[:], b)
	return k, nil
}

// Verify checks the Ed25519 signature.
func (e *Envelope) Verify(signPub ed25519.PublicKey) error {
	sig, err := b64.DecodeString(e.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrBadSignature
	}
	if !ed25519.Verify(signPub, e.SigningInput(), sig) {
		return ErrBadSignature
	}
	return nil
}

// CheckExpiry fails if the envelope expired relative to now (allowing skew).
func (e *Envelope) CheckExpiry(now time.Time, skew time.Duration) error {
	if e.Exp < now.Add(-skew).Unix() {
		return ErrExpired
	}
	return nil
}

// Open decrypts, unpads and inflates the payload.
func (e *Envelope) Open(id *Identity, senderBoxPub [32]byte) ([]byte, error) {
	nb, err := b64.DecodeString(e.N)
	if err != nil || len(nb) != 24 {
		return nil, ErrDecrypt
	}
	ct, err := b64.DecodeString(e.C)
	if err != nil {
		return nil, ErrDecrypt
	}
	var nonce [24]byte
	copy(nonce[:], nb)
	pt, ok := box.Open(nil, ct, &nonce, &senderBoxPub, &id.BoxPriv)
	if !ok {
		return nil, ErrDecrypt
	}
	return unframe(pt)
}
