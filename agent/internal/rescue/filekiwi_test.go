package rescue

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

type eceVector struct {
	Key, Salt, Plain, Cipher string // hex
}

// eceVectors were produced by Go and checked byte-for-byte against wormhole-crypto's ece.js
// (the library @file-kiwi/node uses) with node; see scripts/ece_crosscheck.mjs.
func eceVectorSet() []eceVector {
	key := bytes.Repeat([]byte{0x42}, 16)
	salt := bytes.Repeat([]byte{0x07}, 16)
	var out []eceVector
	for _, n := range []int{0, 1, 65518, 65519, 65520, 200000} {
		plain := make([]byte, n)
		for i := range plain {
			plain[i] = byte(i*7 + i/251)
		}
		ct, _ := ECEEncrypt(key, plain, salt)
		out = append(out, eceVector{hex.EncodeToString(key), hex.EncodeToString(salt), hex.EncodeToString(plain), hex.EncodeToString(ct)})
	}
	return out
}

func TestECERoundTripAndLayout(t *testing.T) {
	for _, v := range eceVectorSet() {
		key, _ := hex.DecodeString(v.Key)
		plain, _ := hex.DecodeString(v.Plain)
		ct, _ := hex.DecodeString(v.Cipher)
		records := (len(plain) + 65518) / 65519
		if want := 21 + len(plain) + records*17; len(ct) != want {
			t.Fatalf("size %d: ciphertext %d, want %d", len(plain), len(ct), want)
		}
		got, err := ECEDecrypt(key, ct)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: round trip failed: %v", len(plain), err)
		}
		ct[len(ct)-1] ^= 1
		if len(plain) > 0 {
			if _, err := ECEDecrypt(key, ct); err == nil {
				t.Fatalf("size %d: tampering not detected", len(plain))
			}
		}
	}
	if path := os.Getenv("ECE_VECTORS_OUT"); path != "" {
		raw, _ := json.MarshalIndent(eceVectorSet(), "", " ")
		_ = os.WriteFile(path, raw, 0o644)
	}
}

// fakeKiwi implements the parts of the file.kiwi v2 API the agent uses and keeps the uploaded chunks.
type fakeKiwi struct {
	t         *testing.T
	chunkSize int64
	chunks    map[int][]byte
	order     []int
	created   map[string]any
	dropOnce  int // chunk number (1-based) to "lose" once, so upload-status reports it missing
}

func (f *fakeKiwi) handler(srvURL func() string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/folders", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&f.created)
		files := f.created["files"].([]any)
		size := int64(files[0].(map[string]any)["filesize"].(float64))
		n := int((size + f.chunkSize - 1) / f.chunkSize)
		sigs := make([]string, n)
		for i := range sigs {
			sigs[i] = fmt.Sprintf("sig%d", i)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"folderId": "F1", "folderUrl": "https://file.kiwi/F1", "uploadAuth": "UA",
			"files": []any{map[string]any{"fileId": "X1", "chunkSize": f.chunkSize, "chunks": n, "freeDownloadHours": 24,
				"uploadUrls": map[string]any{"head": srvURL(), "path": "/s3/obj", "tail": "X-Amz-Date=1",
					"signatures": sigs, "headers": map[string]string{"x-amz-meta-test": "1"}}}}})
	})
	mux.HandleFunc("PUT /s3/obj/{n}", func(w http.ResponseWriter, r *http.Request) {
		var n int
		fmt.Sscanf(r.PathValue("n"), "%d", &n)
		if r.URL.Query().Get("X-Amz-Signature") != fmt.Sprintf("sig%d", n-1) || r.Header.Get("x-amz-meta-test") != "1" {
			http.Error(w, "bad signature", 403)
			return
		}
		body, _ := io.ReadAll(r.Body)
		f.order = append(f.order, n)
		if n == f.dropOnce {
			f.dropOnce = 0
			return
		}
		f.chunks[n] = body
	})
	mux.HandleFunc("GET /v2/folders/F1/files/X1/upload-status", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("uploadAuth") != "UA" {
			http.Error(w, "auth", 403)
			return
		}
		var missing []int
		files := f.created["files"].([]any)
		size := int64(files[0].(map[string]any)["filesize"].(float64))
		n := int((size + f.chunkSize - 1) / f.chunkSize)
		for i := 1; i <= n; i++ {
			if _, ok := f.chunks[i]; !ok {
				missing = append(missing, i)
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"complete": len(missing) == 0, "missing": missing})
	})
	return mux
}

func TestFileKiwiUploadProtocol(t *testing.T) {
	fk := &fakeKiwi{t: t, chunkSize: 100_000, chunks: map[int][]byte{}, dropOnce: 2}
	var srv *httptest.Server
	srv = httptest.NewServer(fk.handler(func() string { return srv.URL }))
	defer srv.Close()

	data := make([]byte, 350_000)
	for i := range data {
		data[i] = byte(i % 251)
	}
	path := t.TempDir() + "/rescue.zip"
	_ = os.WriteFile(path, data, 0o600)
	res, err := (&FileKiwi{API: srv.URL, Title: "11/20 WebFolder"}).Upload(context.Background(), path, "rescue.zip")
	if err != nil {
		t.Fatal(err)
	}
	if fk.created["title"] != "11/20 WebFolder" || fk.created["mode"] != "send" {
		t.Fatalf("folder request: %v", fk.created)
	}
	if got := fmt.Sprint(fk.order); got != "[1 4 2 3 2]" { // first, last, rest; then the "lost" chunk again
		t.Fatalf("chunk order %s", got)
	}
	frag := strings.SplitN(res.Link, "#", 2)
	if frag[0] != "https://file.kiwi/F1" || len(frag) != 2 || res.FreeDownloadHours != 24 {
		t.Fatalf("link %q", res.Link)
	}
	key, err := base64.RawURLEncoding.DecodeString(frag[1])
	if err != nil || len(key) != 16 {
		t.Fatalf("key in fragment: %v", err)
	}
	// The server never sees the key: ske and the file name are encrypted with it.
	ske, _ := base64.StdEncoding.DecodeString(fk.created["encryption"].(map[string]any)["ske"].(string))
	if got, err := ECEDecrypt(key, ske); err != nil || string(got) != frag[1] {
		t.Fatalf("ske does not decrypt to the key: %v", err)
	}
	name, _ := base64.StdEncoding.DecodeString(fk.created["files"].([]any)[0].(map[string]any)["filename"].(string))
	if got, err := ECEDecrypt(key, name); err != nil || string(got) != "rescue.zip" {
		t.Fatalf("encrypted name: %q %v", got, err)
	}
	var joined []byte
	for i := 1; i <= 4; i++ {
		pt, err := ECEDecrypt(key, fk.chunks[i])
		if err != nil {
			t.Fatalf("chunk %d: %v", i, err)
		}
		joined = append(joined, pt...)
	}
	if !bytes.Equal(joined, data) {
		t.Fatal("reassembled upload differs")
	}
}
