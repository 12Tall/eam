package rescue

import (
	"bytes"
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestFileKiwiLive uploads one small random AES-ZIP to the real file.kiwi API.
// It publishes a file on an external service, so it only runs when EAM_FILEKIWI_LIVE=1.
func TestFileKiwiLive(t *testing.T) {
	if os.Getenv("EAM_FILEKIWI_LIVE") != "1" {
		t.Skip("set EAM_FILEKIWI_LIVE=1 to upload a test file to file.kiwi")
	}
	data := make([]byte, 64<<10)
	_, _ = rand.Read(data)
	path := filepath.Join(t.TempDir(), "live.zip")
	var buf bytes.Buffer
	w := NewWriter(&buf, NewPassword())
	if _, err := w.Add("random.bin", bytes.NewReader(data), time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(path, buf.Bytes(), 0o600)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	start := time.Now()
	res, err := (&FileKiwi{}).Upload(ctx, path, "rescue-test.zip")
	if err != nil {
		t.Fatalf("live upload: %v", err)
	}
	t.Logf("uploaded %d bytes in %s: folder %s, %d chunk(s), free download %d h, link %s",
		buf.Len(), time.Since(start).Round(time.Millisecond), res.FolderID, res.Chunks, res.FreeDownloadHours, res.Link)
}
