package rescue

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// ---------------- RFC 8188 "aes128gcm" as used by file.kiwi (wormhole-crypto ece.js) ----------------
//
// header = salt(16) || rs (uint32 BE) || idlen(0)
// key    = HKDF-SHA256(ikm=main key, salt, "Content-Encoding: aes128gcm\0", 16)
// nonce  = HKDF-SHA256(ikm=main key, salt, "Content-Encoding: nonce\0", 12) XOR seq (last 4 bytes, BE)
// plaintext is cut into records of rs-17 bytes; each record is padded with 0x01 (more follow) or
// 0x02 (last) and sealed with AES-128-GCM. An empty plaintext produces the header only.

const (
	eceRecordSize = 64 * 1024
	eceTagLen     = 16
	eceKeyLen     = 16
	eceNonceLen   = 12
)

// ECEEncrypt encrypts plaintext with the 16-byte main key. salt nil = random.
func ECEEncrypt(mainKey, plaintext, salt []byte) ([]byte, error) {
	if len(mainKey) != eceKeyLen {
		return nil, errors.New("ece: main key must be 16 bytes")
	}
	if salt == nil {
		salt = make([]byte, eceKeyLen)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
	}
	key, err := hkdf.Key(sha256.New, mainKey, salt, "Content-Encoding: aes128gcm\x00", eceKeyLen)
	if err != nil {
		return nil, err
	}
	nonceBase, err := hkdf.Key(sha256.New, mainKey, salt, "Content-Encoding: nonce\x00", eceNonceLen)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	chunk := eceRecordSize - eceTagLen - 1
	records := (len(plaintext) + chunk - 1) / chunk
	out := make([]byte, 0, 21+len(plaintext)+records*(eceTagLen+1))
	out = append(out, salt...)
	out = binary.BigEndian.AppendUint32(out, eceRecordSize)
	out = append(out, 0)
	nonce := make([]byte, eceNonceLen)
	rec := make([]byte, 0, eceRecordSize)
	for seq := 0; seq < records; seq++ {
		data := plaintext[seq*chunk : min((seq+1)*chunk, len(plaintext))]
		rec = append(rec[:0], data...)
		if seq == records-1 {
			rec = append(rec, 2)
		} else {
			rec = append(rec, 1) // full record: len(data) = rs-17, so the padding is exactly one byte
		}
		copy(nonce, nonceBase)
		binary.BigEndian.PutUint32(nonce[8:], binary.BigEndian.Uint32(nonceBase[8:])^uint32(seq))
		out = gcm.Seal(out, nonce, rec, nil)
	}
	return out, nil
}

// ECEDecrypt is the inverse (tests and tooling).
func ECEDecrypt(mainKey, data []byte) ([]byte, error) {
	if len(data) < 21 {
		return nil, errors.New("ece: short header")
	}
	salt, rs := data[:16], int(binary.BigEndian.Uint32(data[16:20]))
	if data[20] != 0 || rs <= eceTagLen+1 {
		return nil, errors.New("ece: bad header")
	}
	key, _ := hkdf.Key(sha256.New, mainKey, salt, "Content-Encoding: aes128gcm\x00", eceKeyLen)
	nonceBase, _ := hkdf.Key(sha256.New, mainKey, salt, "Content-Encoding: nonce\x00", eceNonceLen)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	body := data[21:]
	var out []byte
	nonce := make([]byte, eceNonceLen)
	for seq := 0; len(body) > 0; seq++ {
		n := min(rs, len(body))
		copy(nonce, nonceBase)
		binary.BigEndian.PutUint32(nonce[8:], binary.BigEndian.Uint32(nonceBase[8:])^uint32(seq))
		pt, err := gcm.Open(nil, nonce, body[:n], nil)
		if err != nil {
			return nil, fmt.Errorf("ece: record %d: %w", seq, err)
		}
		last := n == len(body)
		i := len(pt) - 1
		for i >= 0 && pt[i] == 0 {
			i--
		}
		if i < 0 || (last && pt[i] != 2) || (!last && pt[i] != 1) {
			return nil, fmt.Errorf("ece: record %d: bad padding", seq)
		}
		out = append(out, pt[:i]...)
		body = body[n:]
	}
	return out, nil
}

// ---------------- file.kiwi upload API v2 (https://file.kiwi/api) ----------------

const DefaultFileKiwiAPI = "https://api.file.kiwi"

type FileKiwi struct {
	API   string
	HTTP  *http.Client
	Title string
	// Progress is called after each chunk (optional).
	Progress func(done, total int)
}

type KiwiResult struct {
	Link              string `json:"link"` // https://file.kiwi/<folder>#<key>: the key never reaches file.kiwi
	FolderID          string `json:"folder_id"`
	Chunks            int    `json:"chunks"`
	FreeDownloadHours int    `json:"free_download_hours"`
}

type kiwiUploadURLs struct {
	Head       string            `json:"head"`
	Tail       string            `json:"tail"`
	Path       string            `json:"path"`
	Signatures []string          `json:"signatures"`
	Headers    map[string]string `json:"headers"`
}

type kiwiFile struct {
	FileID            string         `json:"fileId"`
	FID               string         `json:"fid"` // v1 name
	ChunkSize         int64          `json:"chunkSize"`
	Chunks            int            `json:"chunks"`
	FreeDownloadHours int            `json:"freeDownloadHours"`
	UploadURLs        kiwiUploadURLs `json:"uploadUrls"`
}

type kiwiFolder struct {
	FolderID      string     `json:"folderId"`
	FolderURL     string     `json:"folderUrl"`
	FolderURLBase string     `json:"folderUrlBase"`
	UploadAuth    string     `json:"uploadAuth"`
	Files         []kiwiFile `json:"files"`
	Error         string     `json:"error"`
	MessageKey    string     `json:"messageKey"`
}

// chunkOrder: first, last, then the rest (recommended by file.kiwi).
func chunkOrder(n int) []int {
	if n <= 1 {
		return []int{0}
	}
	order := []int{0, n - 1}
	for i := 1; i < n-1; i++ {
		order = append(order, i)
	}
	return order
}

// Upload sends one file (end-to-end encrypted with a fresh key) and returns the share link.
func (k *FileKiwi) Upload(ctx context.Context, path, displayName string) (*KiwiResult, error) {
	api := strings.TrimRight(k.API, "/")
	if api == "" {
		api = DefaultFileKiwiAPI
	}
	hc := k.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Minute}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	mainKey := make([]byte, 16)
	if _, err := rand.Read(mainKey); err != nil {
		return nil, err
	}
	keyB64 := base64.RawURLEncoding.EncodeToString(mainKey)
	ske, err := ECEEncrypt(mainKey, []byte(keyB64), nil)
	if err != nil {
		return nil, err
	}
	encName, err := ECEEncrypt(mainKey, []byte(displayName), nil)
	if err != nil {
		return nil, err
	}
	title := k.Title
	if title == "" {
		title = time.Now().Format("01/02") + " WebFolder"
	}
	reqBody, _ := json.Marshal(map[string]any{
		"title": title, "mode": "send",
		"encryption": map[string]string{"ske": base64.StdEncoding.EncodeToString(ske)},
		"files": []map[string]any{{"filename": base64.StdEncoding.EncodeToString(encName), "filesize": st.Size(),
			"mimetype": "application/zip"}},
	})
	var folder kiwiFolder
	if err := k.doJSON(ctx, hc, http.MethodPost, api+"/v2/folders", reqBody, &folder); err != nil {
		return nil, fmt.Errorf("file.kiwi create folder: %w", err)
	}
	if folder.FolderID == "" || len(folder.Files) != 1 {
		return nil, fmt.Errorf("file.kiwi: unexpected folder response (%s)", folder.Error)
	}
	meta := folder.Files[0]
	if meta.FileID == "" {
		meta.FileID = meta.FID
	}
	if meta.ChunkSize <= 0 || meta.Chunks <= 0 || len(meta.UploadURLs.Signatures) < meta.Chunks {
		return nil, errors.New("file.kiwi: incomplete upload instructions")
	}
	upload := func(c int) error {
		plain := make([]byte, min(meta.ChunkSize, st.Size()-int64(c)*meta.ChunkSize))
		if _, err := f.ReadAt(plain, int64(c)*meta.ChunkSize); err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		enc, err := ECEEncrypt(mainKey, plain, nil)
		if err != nil {
			return err
		}
		u := fmt.Sprintf("%s%s/%05d?%s&X-Amz-Signature=%s", meta.UploadURLs.Head, meta.UploadURLs.Path, c+1,
			meta.UploadURLs.Tail, meta.UploadURLs.Signatures[c])
		var lastErr error
		for attempt := 0; attempt < 4; attempt++ {
			if attempt > 0 {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(time.Duration(attempt*attempt) * 2 * time.Second):
				}
			}
			req, _ := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(enc))
			req.ContentLength = int64(len(enc))
			for hk, hv := range meta.UploadURLs.Headers {
				req.Header.Set(hk, hv)
			}
			resp, err := hc.Do(req)
			if err != nil {
				lastErr = err
				continue
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			resp.Body.Close()
			if resp.StatusCode/100 == 2 {
				return nil
			}
			lastErr = fmt.Errorf("chunk %d: HTTP %d", c+1, resp.StatusCode)
			if resp.StatusCode < 500 && resp.StatusCode != 429 {
				break
			}
		}
		return lastErr
	}
	for i, c := range chunkOrder(meta.Chunks) {
		if err := upload(c); err != nil {
			return nil, fmt.Errorf("file.kiwi upload: %w", err)
		}
		if k.Progress != nil {
			k.Progress(i+1, meta.Chunks)
		}
	}
	// Ask which chunks the server has; re-send any it reports missing (1-based numbers).
	q := url.Values{"uploadAuth": {folder.UploadAuth}}
	statusURL := fmt.Sprintf("%s/v2/folders/%s/files/%s/upload-status?%s", api, url.PathEscape(folder.FolderID),
		url.PathEscape(meta.FileID), q.Encode())
	for round := 0; round < 3; round++ {
		var st struct {
			Complete bool  `json:"complete"`
			Missing  []int `json:"missing"`
		}
		if err := k.doJSON(ctx, hc, http.MethodGet, statusURL, nil, &st); err != nil {
			return nil, fmt.Errorf("file.kiwi upload-status: %w", err)
		}
		if st.Complete || len(st.Missing) == 0 {
			break
		}
		if round == 2 {
			return nil, fmt.Errorf("file.kiwi reports %d missing chunks", len(st.Missing))
		}
		for _, m := range st.Missing {
			if m >= 1 && m <= meta.Chunks {
				if err := upload(m - 1); err != nil {
					return nil, fmt.Errorf("file.kiwi re-upload: %w", err)
				}
			}
		}
	}
	base := folder.FolderURLBase
	if base == "" {
		base = folder.FolderURL
	}
	if base == "" {
		base = "https://file.kiwi/" + folder.FolderID
	}
	if i := strings.IndexByte(base, '#'); i >= 0 {
		base = base[:i]
	}
	return &KiwiResult{Link: base + "#" + keyB64, FolderID: folder.FolderID, Chunks: meta.Chunks,
		FreeDownloadHours: meta.FreeDownloadHours}, nil
}

func (k *FileKiwi) doJSON(ctx context.Context, hc *http.Client, method, u string, body []byte, out any) error {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error      string   `json:"error"`
			MessageKey string   `json:"messageKey"`
			Extensions []string `json:"extensions"`
		}
		_ = json.Unmarshal(raw, &e)
		return fmt.Errorf("HTTP %d %s %s", resp.StatusCode, e.Error, e.MessageKey)
	}
	return json.Unmarshal(raw, out)
}
