//go:build !windows

package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"wdga-eam/agent/internal/protocol"
	"wdga-eam/agent/internal/state"
)

func TestFSListSortsAndPages(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	dir := t.TempDir()
	_ = os.Mkdir(filepath.Join(dir, "zeta"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "Alpha.txt"), []byte("12345"), 0o644)
	_ = os.WriteFile(filepath.Join(dir, ".hidden"), nil, 0o644)
	res, _ := a.runDataAction(ctx, cmd("fs.list", false, map[string]any{"path": dir}))
	if !res.OK {
		t.Fatalf("%+v", res)
	}
	entries := res.Data["entries"].([]fsEntry)
	if len(entries) != 3 || entries[0].Name != "zeta" || !entries[0].Dir || entries[1].Name != ".hidden" || !entries[1].Hidden ||
		entries[2].Size != 5 || res.Data["parent"] != filepath.Dir(dir) {
		t.Fatalf("unexpected listing %+v", res.Data)
	}
	roots, _ := a.runDataAction(ctx, cmd("fs.list", false, map[string]any{"path": ""}))
	if e := roots.Data["entries"].([]fsEntry); len(e) == 0 || !e[0].Dir {
		t.Fatalf("roots: %+v", roots.Data)
	}
	if r, _ := a.runDataAction(ctx, cmd("fs.list", false, map[string]any{"path": "relative/path"})); r.OK {
		t.Fatal("relative path accepted")
	}
}

// fakeEndpoint is the server's file endpoint: GET serves blob, PUT stores the upload.
type fakeEndpoint struct {
	srv      *httptest.Server
	blob     []byte
	mu       sync.Mutex
	uploaded []byte
	token    string
}

func newFakeEndpoint(t *testing.T, blob []byte) *fakeEndpoint {
	f := &fakeEndpoint{blob: blob, token: "tok"}
	f.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/ping" {
			_, _ = w.Write([]byte(`{"ok":true}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+f.token || !strings.HasPrefix(r.URL.Path, "/v1/transfer/") {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			_, _ = w.Write(f.blob)
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			sum := sha256.Sum256(body)
			if hex.EncodeToString(sum[:]) != r.Header.Get("X-EAM-SHA256") {
				http.Error(w, "sha", 400)
				return
			}
			f.mu.Lock()
			f.uploaded = body
			f.mu.Unlock()
			w.WriteHeader(201)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeEndpoint) endpoint() *protocol.Endpoint {
	sum := sha256.Sum256(f.srv.Certificate().Raw)
	return &protocol.Endpoint{URL: f.srv.URL, CertSHA256: hex.EncodeToString(sum[:])}
}

const tid = "0123456789abcdef0123456789abcdef"

func TestFilePushVerifiesHashAndPin(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	blob := bytes.Repeat([]byte("payload "), 5000)
	sum := sha256.Sum256(blob)
	ep := newFakeEndpoint(t, blob)
	dest := filepath.Join(t.TempDir(), "sub", "pushed.bin")
	params := map[string]any{"transfer_id": tid, "token": "tok", "sha256": hex.EncodeToString(sum[:]), "size": len(blob), "dest": dest}

	if r, _ := a.runDataAction(ctx, cmd("file.push", false, params)); r.OK || !strings.Contains(r.Error, "no public file endpoint") {
		t.Fatalf("must fail without endpoint: %+v", r)
	}
	// wrong pin
	bad := *ep.endpoint()
	bad.CertSHA256 = strings.Repeat("00", 32)
	_ = a.st.Update(func(s *state.State) { s.Endpoint = &bad })
	if r, _ := a.runDataAction(ctx, cmd("file.push", false, params)); r.OK || !strings.Contains(r.Error, "pinned") {
		t.Fatalf("wrong pin accepted: %+v", r)
	}
	_ = a.st.Update(func(s *state.State) { s.Endpoint = ep.endpoint() })
	if r, _ := a.runDataAction(ctx, cmd("file.push", true, params)); !r.OK || !r.DryRun {
		t.Fatalf("dry run: %+v", r)
	}
	if _, err := os.Stat(dest); err == nil {
		t.Fatal("dry run wrote the file")
	}
	if r, _ := a.runDataAction(ctx, cmd("file.push", false, params)); !r.OK {
		t.Fatalf("push: %+v", r)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, blob) {
		t.Fatal("pushed content differs")
	}
	if r, _ := a.runDataAction(ctx, cmd("file.push", false, params)); r.OK {
		t.Fatal("overwrite without permission")
	}
	params["sha256"] = strings.Repeat("ab", 32)
	params["overwrite"] = true
	if r, _ := a.runDataAction(ctx, cmd("file.push", false, params)); r.OK || !strings.Contains(r.Error, "SHA-256") {
		t.Fatalf("hash mismatch accepted: %+v", r)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, blob) {
		t.Fatal("a failed push must not touch the existing file")
	}
	// never into the agent's own folders
	params["sha256"], params["dest"] = hex.EncodeToString(sum[:]), filepath.Join(a.dataDir, "state.bin")
	if r, _ := a.runDataAction(ctx, cmd("file.push", false, params)); r.OK || !strings.Contains(r.Error, "agent's own") {
		t.Fatalf("push into data dir: %+v", r)
	}
}

func TestRescueToServerProducesAESZip(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	ep := newFakeEndpoint(t, nil)
	_ = a.st.Update(func(s *state.State) { s.Endpoint = ep.endpoint() })
	src := t.TempDir()
	_ = os.MkdirAll(filepath.Join(src, "Documents"), 0o755)
	_ = os.WriteFile(filepath.Join(src, "Documents", "contract.txt"), []byte("signed contract"), 0o644)
	params := map[string]any{"paths": []string{filepath.Join(src, "Documents"), filepath.Join(src, "missing")}, "target": "server",
		"transfer_id": tid, "token": "tok"}
	r, _ := a.runDataAction(ctx, cmd("fs.rescue", true, params))
	if !r.OK || r.Data["files"] != 1 {
		t.Fatalf("dry run: %+v", r)
	}
	r, _ = a.runDataAction(ctx, cmd("fs.rescue", false, params))
	if !r.OK {
		t.Fatalf("rescue: %+v", r)
	}
	pw, _ := r.Data["password"].(string)
	if len(pw) != 24 || len(ep.uploaded) == 0 || bytes.Contains(ep.uploaded, []byte("signed contract")) {
		t.Fatalf("bad upload / password (%d bytes)", len(ep.uploaded))
	}
	if sevenZip, err := exec.LookPath("7z"); err == nil {
		zipPath := filepath.Join(t.TempDir(), "r.zip")
		_ = os.WriteFile(zipPath, ep.uploaded, 0o600)
		out, err := exec.Command(sevenZip, "x", "-y", "-p"+pw, "-o"+filepath.Join(t.TempDir(), "x"), zipPath).CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("Everything is Ok")) {
			t.Fatalf("7z: %v %s", err, out)
		}
	}
	if tmp, _ := os.ReadDir(filepath.Join(a.dataDir, "tmp")); len(tmp) != 0 {
		t.Fatalf("temporary zip left behind: %v", tmp)
	}
}

func TestScriptOutputExitCodeAndTimeout(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	r, _ := a.runDataAction(ctx, cmd("script.run", false, map[string]any{"shell": "powershell", "script": "echo hello; echo oops >&2; exit 3"}))
	if r.OK || r.Data["exit_code"] != 3 || r.Data["stdout"] != "hello\n" || r.Data["stderr"] != "oops\n" {
		t.Fatalf("%+v", r)
	}
	start := time.Now()
	r, _ = a.runDataAction(ctx, cmd("script.run", false, map[string]any{"script": "sleep 30 & sleep 30", "timeout_s": 1}))
	if r.OK || !strings.Contains(r.Error, "timed out") || time.Since(start) > 20*time.Second {
		t.Fatalf("timeout: %+v after %s", r, time.Since(start))
	}
	if r, _ := a.runDataAction(ctx, cmd("script.run", true, map[string]any{"script": "touch /tmp/should-not-exist-eam"})); !r.DryRun || !r.OK {
		t.Fatalf("dry: %+v", r)
	}
	if _, err := os.Stat("/tmp/should-not-exist-eam"); err == nil {
		t.Fatal("dry run executed the script")
	}
}

func TestWipeSelectiveGuards(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	victim := t.TempDir()
	_ = os.MkdirAll(filepath.Join(victim, "u1", "Documents"), 0o755)
	_ = os.MkdirAll(filepath.Join(victim, "u2", "Documents"), 0o755)
	f1 := filepath.Join(victim, "u1", "Documents", "a.txt")
	_ = os.WriteFile(f1, []byte("secret"), 0o400) // read-only must not stop the wipe
	_ = os.WriteFile(filepath.Join(victim, "u2", "Documents", "b.txt"), []byte("secret"), 0o644)
	_ = os.WriteFile(filepath.Join(victim, "keep.txt"), []byte("keep"), 0o644)
	pattern := filepath.Join(victim, "*", "Documents")

	if r, _ := a.runDataAction(ctx, cmd("wipe.selective", false, map[string]any{"paths": []string{pattern}})); r.OK || !strings.Contains(r.Error, "confirm") {
		t.Fatalf("must require confirm: %+v", r)
	}
	for _, p := range []string{"/", "/etc", "/usr/bin", a.dataDir, "/home"} {
		if why := a.deletionRefused(p); why == "" {
			t.Fatalf("%s must be refused", p)
		}
	}
	if why := a.deletionRefused(filepath.Dir(a.dataDir)); why == "" {
		t.Fatal("a parent of the agent data dir must be refused")
	}
	r, _ := a.runDataAction(ctx, cmd("wipe.selective", true, map[string]any{"paths": []string{pattern, "/etc"}}))
	if !r.OK || !r.DryRun {
		t.Fatalf("dry: %+v", r)
	}
	if _, err := os.Stat(f1); err != nil {
		t.Fatal("dry run deleted files")
	}
	r, _ = a.runDataAction(ctx, cmd("wipe.selective", false, map[string]any{"paths": []string{pattern, "/etc"}, "overwrite": true, "confirm": a.devID}))
	if !r.OK || r.Data["deleted"] != 2 {
		t.Fatalf("wipe: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(victim, "u1", "Documents")); err == nil {
		t.Fatal("folder still there")
	}
	if _, err := os.Stat(filepath.Join(victim, "keep.txt")); err != nil {
		t.Fatal("deleted something outside the pattern")
	}
	if _, err := os.Stat("/etc/hostname"); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestWipeCryptoNeverEscrowsTheNewKey(t *testing.T) {
	a, ctx := testAgent(t), context.Background()
	if r, _ := a.runDataAction(ctx, cmd("wipe.crypto", false, map[string]any{"confirm": "someone-else"})); r.OK {
		t.Fatal("wrong confirm accepted")
	}
	r, _ := a.runDataAction(ctx, cmd("wipe.crypto", false, map[string]any{"confirm": a.devID, "reboot": false}))
	if !r.OK || len(r.Data["erased"].([]string)) != 1 {
		t.Fatalf("%+v", r)
	}
	vol, _ := a.plat.Volume(ctx, "C:")
	if len(vol.Protectors) != 1 || vol.Protectors[0].Type != "RecoveryPassword" {
		t.Fatalf("protectors after erase: %+v", vol.Protectors)
	}
	var wiped bool
	a.st.View(func(s *state.State) { wiped = s.Wiped })
	if !wiped {
		t.Fatal("Wiped flag not set")
	}
	// escrowCheck must return before even reading keys (it would fail with "not connected" otherwise)
	if err := a.escrowCheck(ctx, true); err != nil {
		t.Fatalf("escrow after wipe tried to send: %v", err)
	}
}

func TestCancelQueuedAndRunning(t *testing.T) {
	a := testAgent(t)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go a.cmdWorker(ctx)
	long := cmd("script.run", false, map[string]any{"script": "sleep 20", "timeout_s": 60})
	long.CommandID = "long"
	queued := cmd("script.run", false, map[string]any{"script": "echo never"})
	queued.CommandID = "queued"
	a.enqueue(queuedCmd{cmd: long, local: true})
	a.enqueue(queuedCmd{cmd: queued, local: true})
	time.Sleep(500 * time.Millisecond)
	if r := a.cancelCommand("queued"); !strings.Contains(r.Output, "skipped") {
		t.Fatalf("queued: %+v", r)
	}
	if r := a.cancelCommand("long"); !strings.Contains(r.Output, "cancelled") {
		t.Fatalf("running: %+v", r)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var done bool
		a.st.View(func(s *state.State) { done = s.IsDone("long") && s.IsDone("queued") })
		if done {
			var r1, r2 string
			a.st.View(func(s *state.State) { r1, r2 = string(s.Results["long"]), string(s.Results["queued"]) })
			if !strings.Contains(r1, "cancel") || !strings.Contains(r2, "cancelled before it started") {
				t.Fatalf("results: %s / %s", r1, r2)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("commands did not finish after cancel")
}
