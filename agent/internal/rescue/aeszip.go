// Package rescue packs files into a WinZip-AES-256 (AE-2) encrypted ZIP and uploads it to
// file.kiwi or to the server's file endpoint (DESIGN.md §8).
//
// The archive opens in 7-Zip, WinRAR, macOS Archive Utility (recent) and Python pyzipper with the
// password; Windows Explorer's built-in ZIP support cannot open AES archives.
package rescue

import (
	"archive/zip"
	"compress/flate"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"hash"
	"io"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	methodAES      = 99
	aesSaltLen     = 16 // AES-256
	aesKeyLen      = 32
	aesAuthLen     = 10
	pbkdf2Rounds   = 1000
	flagEncrypted  = 0x1
	flagDescriptor = 0x8
	flagUTF8       = 0x800
)

// Writer writes an AES-256 encrypted ZIP. Entries are streamed (sizes go into data descriptors),
// so nothing is staged on disk besides the archive itself.
type Writer struct {
	zw       *zip.Writer
	password string
	last     *zip.FileHeader
	lastCW   *countingWriter
	lastEnc  *aesWriter
	lastSize int64
}

func NewWriter(w io.Writer, password string) *Writer {
	return &Writer{zw: zip.NewWriter(w), password: password}
}

// stored reports extensions that are already compressed; deflating them only costs CPU.
func stored(name string) bool {
	switch strings.ToLower(path.Ext(name)) {
	case ".zip", ".7z", ".rar", ".gz", ".xz", ".bz2", ".zst", ".jpg", ".jpeg", ".png", ".gif", ".webp", ".heic",
		".mp3", ".mp4", ".m4a", ".mov", ".avi", ".mkv", ".docx", ".xlsx", ".pptx", ".pdf", ".cab", ".msi":
		return true
	}
	return false
}

// Add appends one file. name uses forward slashes; size is informational (actual bytes are counted).
func (w *Writer) Add(name string, src io.Reader, modTime time.Time) (int64, error) {
	if err := w.finish(); err != nil {
		return 0, err
	}
	inner := uint16(zip.Deflate)
	if stored(name) {
		inner = zip.Store
	}
	fh := &zip.FileHeader{Name: name, Method: methodAES, Flags: flagEncrypted | flagDescriptor,
		CreatorVersion: 63, ReaderVersion: 51}
	if !isASCII(name) && utf8.ValidString(name) {
		fh.Flags |= flagUTF8
	}
	fh.SetModTime(modTime) //nolint:staticcheck // CreateRaw needs the MS-DOS fields set explicitly
	fh.Extra = aesExtra(inner)
	raw, err := w.zw.CreateRaw(fh)
	if err != nil {
		return 0, err
	}
	cw := &countingWriter{w: raw}
	enc, err := newAESWriter(cw, w.password)
	if err != nil {
		return 0, err
	}
	var n int64
	if inner == zip.Deflate {
		fw, _ := flate.NewWriter(enc, 5)
		if n, err = io.Copy(fw, src); err != nil {
			return n, err
		}
		if err = fw.Close(); err != nil {
			return n, err
		}
	} else if n, err = io.Copy(enc, src); err != nil {
		return n, err
	}
	w.last, w.lastCW, w.lastEnc, w.lastSize = fh, cw, enc, n
	return n, nil
}

// finish writes the authentication code of the previous entry and fixes up its sizes, which
// archive/zip reads from the (retained) FileHeader when writing the data descriptor and directory.
func (w *Writer) finish() error {
	if w.last == nil {
		return nil
	}
	if err := w.lastEnc.Close(); err != nil {
		return err
	}
	fh := w.last
	fh.CRC32 = 0 // AE-2: the HMAC replaces the CRC
	fh.CompressedSize64 = uint64(w.lastCW.n)
	fh.UncompressedSize64 = uint64(w.lastSize)
	fh.CompressedSize = uint32(min(fh.CompressedSize64, 0xffffffff))
	fh.UncompressedSize = uint32(min(fh.UncompressedSize64, 0xffffffff))
	if fh.CompressedSize64 >= 0xffffffff || fh.UncompressedSize64 >= 0xffffffff {
		fh.ReaderVersion = 51 // already >= 4.5 (zip64)
	}
	w.last = nil
	return nil
}

func (w *Writer) Close() error {
	if err := w.finish(); err != nil {
		return err
	}
	return w.zw.Close()
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// aesExtra is the 0x9901 extra field: AE-2, vendor "AE", strength 3 (AES-256), real method.
func aesExtra(method uint16) []byte {
	b := make([]byte, 11)
	binary.LittleEndian.PutUint16(b[0:], 0x9901)
	binary.LittleEndian.PutUint16(b[2:], 7)
	binary.LittleEndian.PutUint16(b[4:], 2)
	b[6], b[7] = 'A', 'E'
	b[8] = 3
	binary.LittleEndian.PutUint16(b[9:], method)
	return b
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// aesWriter: salt || password verifier || AES-256-CTR(little-endian counter from 1) || HMAC-SHA1[:10].
type aesWriter struct {
	w      io.Writer
	block  cipher.Block
	mac    hash.Hash
	ctr    [16]byte
	ks     []byte
	pos    int
	buf    []byte
	closed bool
}

func deriveKeys(password string, salt []byte) (encKey, authKey, verifier []byte, err error) {
	dk, err := pbkdf2.Key(sha1.New, password, salt, pbkdf2Rounds, 2*aesKeyLen+2)
	if err != nil {
		return nil, nil, nil, err
	}
	return dk[:aesKeyLen], dk[aesKeyLen : 2*aesKeyLen], dk[2*aesKeyLen:], nil
}

func newAESWriter(w io.Writer, password string) (*aesWriter, error) {
	if password == "" {
		return nil, errors.New("empty password")
	}
	salt := make([]byte, aesSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	encKey, authKey, pv, err := deriveKeys(password, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(append(salt, pv...)); err != nil {
		return nil, err
	}
	return &aesWriter{w: w, block: block, mac: hmac.New(sha1.New, authKey), ks: make([]byte, 4096), pos: 4096,
		buf: make([]byte, 32*1024)}, nil
}

func (a *aesWriter) refill() {
	for i := 0; i < len(a.ks); i += 16 {
		for j := range a.ctr { // little-endian increment (WinZip AES)
			a.ctr[j]++
			if a.ctr[j] != 0 {
				break
			}
		}
		a.block.Encrypt(a.ks[i:i+16], a.ctr[:])
	}
	a.pos = 0
}

func (a *aesWriter) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		n := min(len(p), len(a.buf))
		out := a.buf[:n]
		for done := 0; done < n; {
			if a.pos == len(a.ks) {
				a.refill()
			}
			k := min(n-done, len(a.ks)-a.pos)
			subtle.XORBytes(out[done:done+k], p[done:done+k], a.ks[a.pos:a.pos+k])
			a.pos += k
			done += k
		}
		a.mac.Write(out)
		if _, err := a.w.Write(out); err != nil {
			return written, err
		}
		written += n
		p = p[n:]
	}
	return written, nil
}

func (a *aesWriter) Close() error {
	if a.closed {
		return nil
	}
	a.closed = true
	_, err := a.w.Write(a.mac.Sum(nil)[:aesAuthLen])
	return err
}
