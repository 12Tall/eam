package rescue

import (
	"bytes"
	"crypto/rand"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestAESZipOpensIn7Zip checks the archive against an independent implementation (7-Zip).
func TestAESZipOpensIn7Zip(t *testing.T) {
	sevenZip, err := exec.LookPath("7z")
	if err != nil {
		t.Skip("7z not installed")
	}
	dir := t.TempDir()
	big := make([]byte, 3<<20+17)
	_, _ = rand.Read(big[:1<<20]) // part random (incompressible), part zeros
	files := map[string][]byte{
		"C/Users/alice/Documents/report.txt": bytes.Repeat([]byte("quarterly numbers\n"), 1000),
		"C/Users/alice/Documents/报告.txt":     []byte("中文文件名"),
		"C/Users/alice/Pictures/photo.jpg":   big[:1<<20], // stored, not deflated
		"C/Users/alice/big.bin":              big,
		"C/empty.txt":                        {},
	}
	const pw = "Tr0ub4dor&3-correct-horse"
	var buf bytes.Buffer
	w := NewWriter(&buf, pw)
	order := []string{"C/Users/alice/Documents/report.txt", "C/Users/alice/Documents/报告.txt", "C/Users/alice/Pictures/photo.jpg",
		"C/Users/alice/big.bin", "C/empty.txt"}
	for _, name := range order {
		n, err := w.Add(name, bytes.NewReader(files[name]), time.Date(2026, 11, 20, 10, 0, 0, 0, time.UTC))
		if err != nil || n != int64(len(files[name])) {
			t.Fatalf("add %s: %d %v", name, n, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(buf.Bytes(), []byte("quarterly numbers")) {
		t.Fatal("plaintext visible in the archive")
	}
	zipPath := filepath.Join(dir, "r.zip")
	_ = os.WriteFile(zipPath, buf.Bytes(), 0o600)

	out, err := exec.Command(sevenZip, "x", "-y", "-p"+pw, "-o"+filepath.Join(dir, "out"), zipPath).CombinedOutput()
	if err != nil {
		t.Fatalf("7z x: %v\n%s", err, out)
	}
	for name, want := range files {
		got, err := os.ReadFile(filepath.Join(dir, "out", filepath.FromSlash(name)))
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("%s: mismatch (%v)", name, err)
		}
	}
	if out, err := exec.Command(sevenZip, "t", "-pwrong-password", zipPath).CombinedOutput(); err == nil {
		t.Fatalf("wrong password accepted:\n%s", out)
	}
	if out, err := exec.Command(sevenZip, "l", "-slt", "-p"+pw, zipPath).CombinedOutput(); err != nil || !bytes.Contains(out, []byte("AES-256")) {
		t.Fatalf("7z does not report AES-256: %v\n%s", err, out)
	}
}
