package agent

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"eam/agent/internal/identity"
	"eam/agent/internal/platform"
	"eam/agent/internal/protocol"
	"eam/agent/internal/rescue"
	"eam/agent/internal/state"
	"eam/agent/internal/transfer"
)

const (
	fsPageSize      = 500
	scriptMaxBytes  = 64 << 10
	scriptMaxTime   = time.Hour
	rescueMaxTime   = 12 * time.Hour
	defaultRescueMB = 4096
)

// ErrRestart asks the caller (service wrapper / main) to restart the agent: it was updated.
var ErrRestart = errors.New("agent updated: restart requested")

type dataParams struct {
	TransferID string   `json:"transfer_id"`
	Token      string   `json:"token"`
	SHA256     string   `json:"sha256"`
	Size       int64    `json:"size"`
	Dest       string   `json:"dest"`
	Overwrite  bool     `json:"overwrite"`
	Name       string   `json:"name"`
	Version    string   `json:"version"`
	Shell      string   `json:"shell"`
	Script     string   `json:"script"`
	TimeoutS   int      `json:"timeout_s"`
	Path       string   `json:"path"`
	Offset     int      `json:"offset"`
	Paths      []string `json:"paths"`
	Target     string   `json:"target"`
	MaxBytes   int64    `json:"max_bytes"`
	API        string   `json:"api"`
	Confirm    string   `json:"confirm"`
	Reboot     *bool    `json:"reboot"`
	Protected  *bool    `json:"protected"`
	CommandID  string   `json:"command_id"`
}

var reSHA256 = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// runDataAction executes a phase-3 action. ok=false means "not a phase-3 action".
func (a *Agent) runDataAction(ctx context.Context, c protocol.Cmd) (protocol.CmdResult, bool) {
	var p dataParams
	if len(c.Params) > 0 {
		if err := json.Unmarshal(c.Params, &p); err != nil {
			return failed("bad params: %v", err), true
		}
	}
	dry := c.DryRun || a.cfg.DryRunOnly
	var res protocol.CmdResult
	switch c.Action {
	case "fs.list":
		res = a.actFSList(p) // read-only: never a dry run
		return res, true
	case "file.push":
		res = a.actFilePush(ctx, p, dry)
	case "script.run":
		res = a.actScript(ctx, c.CommandID, p, dry)
	case "agent.update":
		res = a.actUpdate(ctx, p, dry)
	case "fs.rescue":
		res = a.actRescue(ctx, c.CommandID, p, dry)
	case "wipe.crypto":
		res = a.actWipeCrypto(ctx, p, dry)
	case "wipe.mdm":
		res = a.actWipeMDM(ctx, p, dry)
	case "wipe.selective":
		res = a.actWipeSelective(ctx, p, dry)
	default:
		return protocol.CmdResult{}, false
	}
	if dry {
		res.DryRun = true
	}
	return res, true
}

func (a *Agent) endpoint() *protocol.Endpoint {
	var ep *protocol.Endpoint
	a.st.View(func(s *state.State) {
		if s.Endpoint != nil {
			e := *s.Endpoint
			ep = &e
		}
	})
	return ep
}

func (a *Agent) tmpDir() (string, error) {
	d := filepath.Join(a.dataDir, "tmp")
	return d, os.MkdirAll(d, 0o700)
}

// ---------------- remote file browser ----------------

type fsEntry struct {
	Name   string `json:"name"`
	Path   string `json:"path"`
	Dir    bool   `json:"dir"`
	Size   int64  `json:"size,omitempty"`
	MTime  int64  `json:"mtime,omitempty"`
	Hidden bool   `json:"hidden,omitempty"`
	System bool   `json:"system,omitempty"`
	Link   bool   `json:"link,omitempty"`
	Error  string `json:"error,omitempty"`
}

func (a *Agent) actFSList(p dataParams) protocol.CmdResult {
	path := strings.TrimSpace(p.Path)
	var entries []fsEntry
	var parent string
	if path == "" {
		for _, r := range a.plat.FileRoots() {
			entries = append(entries, fsEntry{Name: r, Path: r, Dir: true})
		}
	} else {
		if runtime.GOOS == "windows" && len(path) == 2 && path[1] == ':' {
			path += `\`
		}
		path = filepath.Clean(path)
		if !filepath.IsAbs(path) {
			return failed("path must be absolute")
		}
		if d := filepath.Dir(path); d != path {
			parent = d
		}
		des, err := os.ReadDir(path)
		if err != nil && len(des) == 0 {
			return failed("%v", err)
		}
		for _, de := range des {
			e := fsEntry{Name: de.Name(), Path: filepath.Join(path, de.Name()), Dir: de.IsDir(), Link: de.Type()&fs.ModeSymlink != 0}
			if fi, err := de.Info(); err == nil {
				e.MTime = fi.ModTime().Unix()
				if !e.Dir {
					e.Size = fi.Size()
				}
				e.Hidden, e.System, _ = platform.FileAttrs(fi)
			} else {
				e.Error = err.Error()
			}
			entries = append(entries, e)
		}
		sort.Slice(entries, func(i, j int) bool {
			if entries[i].Dir != entries[j].Dir {
				return entries[i].Dir
			}
			return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
		})
	}
	total := len(entries)
	off := min(max(p.Offset, 0), total)
	page := entries[off:min(off+fsPageSize, total)]
	return protocol.CmdResult{OK: true, Output: fmt.Sprintf("%d entries", total), Data: map[string]any{
		"path": path, "parent": parent, "entries": page, "total": total, "offset": off, "more": off+len(page) < total}}
}

// ---------------- push file ----------------

func (a *Agent) checkTransfer(p dataParams) error {
	if p.TransferID == "" || p.Token == "" || !reSHA256.MatchString(p.SHA256) || p.Size <= 0 {
		return errors.New("bad transfer parameters")
	}
	return nil
}

// insideAgentDirs: pushing over the agent's own files would bypass the update checks.
func (a *Agent) insideAgentDirs(path string) bool {
	for _, d := range []string{a.dataDir, filepath.Dir(a.exePath)} {
		if d != "" && d != "." && pathWithin(path, d) {
			return true
		}
	}
	return false
}

func (a *Agent) actFilePush(ctx context.Context, p dataParams, dry bool) protocol.CmdResult {
	if err := a.checkTransfer(p); err != nil {
		return failed("%v", err)
	}
	dest := filepath.Clean(p.Dest)
	if !filepath.IsAbs(dest) || strings.HasPrefix(p.Dest, `\\`) {
		return failed("destination must be an absolute local path")
	}
	if a.insideAgentDirs(dest) {
		return failed("refusing to write into the agent's own folders (use agent.update)")
	}
	exists := false
	if fi, err := os.Stat(dest); err == nil {
		if fi.IsDir() {
			return failed("destination %s is a folder", dest)
		}
		exists = true
		if !p.Overwrite {
			return failed("%s already exists (overwrite not allowed)", dest)
		}
	}
	ep := a.endpoint()
	if dry {
		steps := []string{fmt.Sprintf("download %d bytes from the endpoint", p.Size), "verify SHA-256 " + p.SHA256[:12] + "…",
			map[bool]string{true: "replace " + dest, false: "write " + dest}[exists]}
		data := map[string]any{"dest": dest, "exists": exists}
		if err := transfer.Ping(ctx, ep); err != nil {
			return protocol.CmdResult{DryRun: true, Error: "endpoint not reachable: " + err.Error(), Output: "would: " + strings.Join(steps, "; "), Data: data}
		}
		return planned(steps, data)
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return failed("create folder: %v", err)
	}
	tmp := dest + ".eam-part"
	if err := transfer.Download(ctx, ep, p.TransferID, p.Token, tmp, p.SHA256, p.Size); err != nil {
		return failed("download: %v", err)
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return failed("write %s: %v", dest, err)
	}
	a.log.Info("file pushed", "dest", dest, "bytes", p.Size)
	return protocol.CmdResult{OK: true, Output: fmt.Sprintf("wrote %s (%d bytes, SHA-256 verified)", dest, p.Size),
		Data: map[string]any{"dest": dest, "sha256": p.SHA256, "replaced": exists}}
}

// ---------------- run script ----------------

func (a *Agent) actScript(ctx context.Context, cmdID string, p dataParams, dry bool) protocol.CmdResult {
	if p.Shell == "" {
		p.Shell = "powershell"
	}
	if p.Shell != "powershell" && p.Shell != "cmd" {
		return failed("unsupported shell %q", p.Shell)
	}
	if strings.TrimSpace(p.Script) == "" || len(p.Script) > scriptMaxBytes {
		return failed("script must be 1 byte – 64 KB")
	}
	if p.TimeoutS <= 0 {
		p.TimeoutS = 300
	}
	timeout := time.Duration(min(p.TimeoutS, int(scriptMaxTime.Seconds()))) * time.Second
	sum := sha256.Sum256([]byte(p.Script))
	if dry {
		return planned([]string{fmt.Sprintf("run a %d-byte %s script as SYSTEM (timeout %s)", len(p.Script), p.Shell, timeout)},
			map[string]any{"sha256": hex.EncodeToString(sum[:])})
	}
	tmp, err := a.tmpDir()
	if err != nil {
		return failed("%v", err)
	}
	work := filepath.Join(tmp, "script-"+safeID(cmdID))
	if err := os.MkdirAll(work, 0o700); err != nil {
		return failed("%v", err)
	}
	defer os.RemoveAll(work)
	start := time.Now()
	r, err := a.plat.RunScript(ctx, p.Shell, p.Script, work, timeout)
	if err != nil {
		return failed("run script: %v", err)
	}
	data := map[string]any{"exit_code": r.ExitCode, "stdout": string(r.Stdout), "stderr": string(r.Stderr),
		"stdout_bytes": r.StdoutTotal, "stderr_bytes": r.StderrTotal, "seconds": int(time.Since(start).Seconds()),
		"sha256": hex.EncodeToString(sum[:])}
	if r.StdoutTotal > int64(len(r.Stdout)) || r.StderrTotal > int64(len(r.Stderr)) {
		data["truncated"] = true
	}
	summary := fmt.Sprintf("exit %d after %s, %d bytes of output", r.ExitCode, time.Since(start).Round(time.Second), r.StdoutTotal)
	res := protocol.CmdResult{OK: r.ExitCode == 0 && !r.TimedOut, Output: summary, Data: data}
	switch {
	case r.TimedOut:
		res.Error = fmt.Sprintf("timed out after %s (process tree killed)", timeout)
	case r.ExitCode != 0:
		res.Error = fmt.Sprintf("exit code %d", r.ExitCode)
	}
	return res
}

func safeID(s string) string {
	s = regexp.MustCompile(`[^A-Za-z0-9-]`).ReplaceAllString(s, "")
	if len(s) > 40 {
		s = s[:40]
	}
	if s == "" {
		s = "x"
	}
	return s
}

// ---------------- agent self-update ----------------

func (a *Agent) actUpdate(ctx context.Context, p dataParams, dry bool) protocol.CmdResult {
	if err := a.checkTransfer(p); err != nil {
		return failed("%v", err)
	}
	if p.Version == "" {
		return failed("version missing")
	}
	if p.Version == a.version {
		return protocol.CmdResult{OK: true, DryRun: dry, Output: "already running " + a.version}
	}
	exe := a.exePath
	if exe == "" {
		return failed("cannot determine the agent executable path")
	}
	steps := []string{fmt.Sprintf("download %s (%d bytes) next to %s", p.Version, p.Size, exe), "verify SHA-256",
		"run its self-test", "swap the executable (keep the old one until the new version reports in)", "restart the agent"}
	cur, _ := a.plat.Signature(ctx, exe)
	pinned := cur.Status == "Valid"
	if pinned {
		steps = append([]string{"require an Authenticode signature by " + cur.Subject}, steps...)
	}
	if dry {
		if err := transfer.Ping(ctx, a.endpoint()); err != nil {
			return protocol.CmdResult{DryRun: true, Error: "endpoint not reachable: " + err.Error(), Output: "would: " + strings.Join(steps, "; ")}
		}
		return planned(steps, map[string]any{"from": a.version, "to": p.Version, "publisher": cur.Subject})
	}
	newExe, oldExe := exe+".new", exe+".old"
	if err := transfer.Download(ctx, a.endpoint(), p.TransferID, p.Token, newExe, p.SHA256, p.Size); err != nil {
		return failed("download: %v", err)
	}
	_ = os.Chmod(newExe, 0o755)
	// Publisher pinning: a signed agent only accepts builds signed by the same publisher, so a
	// compromised server (or stolen admin session) cannot push an arbitrary binary.
	if pinned {
		sig, err := a.plat.Signature(ctx, newExe)
		if err != nil || sig.Status != "Valid" || sig.Subject != cur.Subject {
			_ = os.Remove(newExe)
			return failed("refusing: the new build is not validly signed by %q (got %q, status %q)", cur.Subject, sig.Subject, sig.Status)
		}
	}
	// Self-test: the new binary must start, read our config + state and report the expected version.
	tctx, cancel := context.WithTimeout(ctx, time.Minute)
	out, err := hiddenCommand(tctx, newExe, "selftest", "--data-dir", a.dataDir, "--config", a.cfgPath).CombinedOutput()
	cancel()
	if err != nil || !strings.Contains(string(out), "eam-agent "+p.Version+" ok") {
		_ = os.Remove(newExe)
		return failed("self-test of %s failed: %v %s", p.Version, err, strings.TrimSpace(truncate(string(out), 300)))
	}
	_ = os.Remove(oldExe)
	if err := os.Rename(exe, oldExe); err != nil { // a running .exe may be renamed, not overwritten
		_ = os.Remove(newExe)
		return failed("move current executable aside: %v", err)
	}
	if err := os.Rename(newExe, exe); err != nil {
		_ = os.Rename(oldExe, exe)
		return failed("install new executable: %v", err)
	}
	upd := &state.UpdateState{From: a.version, To: p.Version, At: time.Now().Unix(), Old: oldExe}
	_ = a.st.Update(func(s *state.State) { s.Update = upd })
	a.writeUpdatePending(upd)
	a.restartAfter.Store(true)
	a.log.Warn("agent updated; restarting", "from", a.version, "to", p.Version)
	return protocol.CmdResult{OK: true, Output: fmt.Sprintf("updated %s → %s; restarting", a.version, p.Version),
		Data: map[string]any{"from": a.version, "to": p.Version}}
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// commitUpdate runs once the (new) agent has said hello: report the outcome, drop the old binary.
func (a *Agent) commitUpdate(ctx context.Context) {
	var u *state.UpdateState
	a.st.View(func(s *state.State) { u = s.Update })
	if u == nil {
		return
	}
	ev := protocol.Event{Level: "info", Code: "agent.updated", Message: fmt.Sprintf("agent updated from %s to %s", u.From, u.To)}
	if a.version != u.To {
		ev = protocol.Event{Level: "warn", Code: "agent.update_failed", Message: fmt.Sprintf("expected %s after the update, running %s", u.To, a.version)}
	} else {
		// the guard runs its own copy of the binary: give it the new version, then drop the old file
		if a.cfg.Protected() {
			if err := a.host.RefreshGuard(); err != nil {
				a.log.Warn("refresh guard after update failed", "err", err)
			}
		}
		if u.Old != "" {
			_ = os.Remove(u.Old)
		}
	}
	a.clearUpdatePending()
	if err := a.send(ctx, protocol.KindEvent, ev); err == nil {
		_ = a.st.Update(func(s *state.State) { s.Update = nil })
	}
}

// ---------------- rescue ----------------

func (a *Agent) actRescue(ctx context.Context, cmdID string, p dataParams, dry bool) protocol.CmdResult {
	if len(p.Paths) == 0 {
		return failed("no paths")
	}
	maxBytes := p.MaxBytes
	if maxBytes <= 0 {
		maxBytes = defaultRescueMB << 20
	}
	target := p.Target
	if target == "" {
		target = "filekiwi"
	}
	if target == "server" && (p.TransferID == "" || p.Token == "") {
		return failed("server target without transfer authorisation")
	}
	ctx, cancel := context.WithTimeout(ctx, rescueMaxTime)
	defer cancel()
	st, err := rescue.Scan(ctx, p.Paths)
	if err != nil {
		return failed("scan: %v", err)
	}
	data := map[string]any{"files": st.Files, "bytes": st.Bytes, "skipped_count": st.SkippedCount, "skipped": st.Skipped,
		"missing": st.Missing, "target": target}
	if st.Files == 0 {
		return protocol.CmdResult{Error: "nothing to rescue (no readable files)", Data: data}
	}
	if st.Bytes > maxBytes {
		return protocol.CmdResult{Error: fmt.Sprintf("selection is %d MB, limit %d MB", st.Bytes>>20, maxBytes>>20), Data: data}
	}
	tmp, err := a.tmpDir()
	if err != nil {
		return failed("%v", err)
	}
	if dry {
		steps := []string{fmt.Sprintf("pack %d files (%d MB) into an AES-256 ZIP with a random password", st.Files, st.Bytes>>20)}
		if target == "server" {
			steps = append(steps, "upload it to the server endpoint")
			if err := transfer.Ping(ctx, a.endpoint()); err != nil {
				return protocol.CmdResult{DryRun: true, Error: "endpoint not reachable: " + err.Error(), Output: "would: " + strings.Join(steps, "; "), Data: data}
			}
		} else {
			steps = append(steps, "upload it to file.kiwi (end-to-end encrypted, ~24 h free download)")
		}
		return planned(steps, data)
	}
	password := rescue.NewPassword()
	zipPath := filepath.Join(tmp, "rescue-"+safeID(cmdID)+".zip")
	defer os.Remove(zipPath)
	start := time.Now()
	packed, err := rescue.Pack(ctx, p.Paths, zipPath, password, maxBytes, nil)
	if err != nil {
		return failed("pack: %v", err)
	}
	sum, zipSize, err := transfer.FileSHA256(zipPath)
	if err != nil {
		return failed("%v", err)
	}
	data = map[string]any{"files": packed.Files, "bytes": packed.Bytes, "zip_bytes": zipSize, "sha256": sum,
		"skipped_count": packed.SkippedCount, "skipped": packed.Skipped, "missing": packed.Missing, "target": target,
		"password": password}
	a.log.Info("rescue packed", "files", packed.Files, "zip_bytes", zipSize, "target", target)
	switch target {
	case "server":
		if err := transfer.Upload(ctx, a.endpoint(), p.TransferID, p.Token, zipPath, nil); err != nil {
			delete(data, "password")
			return protocol.CmdResult{Error: "upload to server: " + err.Error(), Data: data}
		}
	case "filekiwi":
		// title and file name are neutral: the host name is never sent to file.kiwi
		kiwi := &rescue.FileKiwi{API: p.API}
		r, err := kiwi.Upload(ctx, zipPath, "rescue-"+time.Now().Format("20060102-1504")+".zip")
		if err != nil {
			delete(data, "password")
			return protocol.CmdResult{Error: err.Error(), Data: data}
		}
		data["link"] = r.Link
		data["free_download_hours"] = r.FreeDownloadHours
	default:
		return failed("unknown target %q", target)
	}
	return protocol.CmdResult{OK: true, Data: data,
		Output: fmt.Sprintf("rescued %d files (%d MB zip) to %s in %s", packed.Files, zipSize>>20, target, time.Since(start).Round(time.Second))}
}

// ---------------- erase ----------------

func (a *Agent) confirmed(p dataParams, dry bool) error {
	if dry || p.Confirm == a.devID {
		return nil
	}
	return errors.New("refusing: params.confirm does not match this device's id")
}

func (a *Agent) actWipeCrypto(ctx context.Context, p dataParams, dry bool) protocol.CmdResult {
	if err := a.confirmed(p, dry); err != nil {
		return failed("%v", err)
	}
	if !a.plat.Capabilities(ctx).BitLocker {
		return failed("BitLocker is not available on this device: use wipe.mdm")
	}
	vols, err := a.plat.Volumes(ctx)
	if err != nil {
		return failed("list volumes: %v", err)
	}
	sys := a.plat.SystemDrive()
	var eligible, notEligible []string
	osReady := false
	for _, v := range vols {
		if v.VolumeStatus == "FullyEncrypted" {
			eligible = append(eligible, v.Mount)
			if strings.EqualFold(v.Mount, sys) {
				osReady = true
			}
		} else {
			notEligible = append(notEligible, v.Mount+" ("+v.VolumeStatus+")")
		}
	}
	if !osReady {
		return protocol.CmdResult{Error: fmt.Sprintf("refusing: the OS volume %s is not fully encrypted; crypto-erase would leave data readable (use wipe.mdm)", sys),
			Data: map[string]any{"not_eligible": notEligible}}
	}
	// data volumes first, the OS volume last
	slices.SortFunc(eligible, func(x, y string) int {
		if strings.EqualFold(x, sys) {
			return 1
		}
		if strings.EqualFold(y, sys) {
			return -1
		}
		return strings.Compare(x, y)
	})
	reboot := boolOr(p.Reboot, true)
	steps := []string{fmt.Sprintf("on %v: add a random recovery password that is never sent, delete every other key protector", eligible)}
	if len(notEligible) > 0 {
		steps = append(steps, fmt.Sprintf("leave %v untouched (not fully encrypted)", notEligible))
	}
	if reboot {
		steps = append(steps, "reboot immediately (keys leave memory)")
	}
	if dry {
		return planned(steps, map[string]any{"volumes": eligible, "not_eligible": notEligible})
	}
	// From here on, never send a recovery password to anyone again.
	_ = a.st.Update(func(s *state.State) { s.Wiped = true; s.EscrowAcked = nil; s.EscrowPending = false })
	var erased []string
	var errs []error
	removed := 0
	for _, m := range eligible {
		n, err := a.plat.CryptoErase(ctx, m)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", m, err))
			continue
		}
		removed += n
		erased = append(erased, m)
	}
	a.log.Warn("CRYPTO-ERASE done", "erased", erased, "errors", len(errs))
	res := protocol.CmdResult{OK: len(errs) == 0 && len(erased) > 0,
		Output: fmt.Sprintf("crypto-erased %v (%d protectors removed)", erased, removed),
		Data:   map[string]any{"erased": erased, "not_eligible": notEligible, "removed": removed}}
	if len(errs) > 0 {
		res.Error = errors.Join(errs...).Error()
	}
	if reboot && len(erased) > 0 {
		if err := a.plat.Power(ctx, true, 10*time.Second, identity.ProductName+": device erased"); err != nil {
			res.Error = strings.TrimPrefix(res.Error+"; reboot: "+err.Error(), "; ")
		}
	}
	return res
}

func (a *Agent) actWipeMDM(ctx context.Context, p dataParams, dry bool) protocol.CmdResult {
	if err := a.confirmed(p, dry); err != nil {
		return failed("%v", err)
	}
	if !a.plat.Capabilities(ctx).MDMWipe {
		return failed("the MDM RemoteWipe interface is not available on this device")
	}
	protected := boolOr(p.Protected, true)
	method := map[bool]string{true: "doWipeProtectedMethod", false: "doWipeMethod"}[protected]
	if dry {
		return planned([]string{"start Windows factory reset via MDM_RemoteWipe." + method + " (removes all data, apps and this agent)"}, nil)
	}
	_ = a.st.Update(func(s *state.State) { s.Wiped = true })
	if err := a.plat.MDMWipe(ctx, protected); err != nil {
		return failed("MDM wipe: %v", err)
	}
	a.log.Warn("MDM REMOTE WIPE started", "method", method)
	return protocol.CmdResult{OK: true, Output: "factory reset started (" + method + "); the device will restart and reset"}
}

// pathWithin reports whether p is base or inside base (case-insensitive on Windows).
func pathWithin(p, base string) bool {
	p, base = filepath.Clean(p), filepath.Clean(base)
	if runtime.GOOS == "windows" {
		p, base = strings.ToLower(p), strings.ToLower(base)
	}
	if p == base {
		return true
	}
	if !strings.HasSuffix(base, string(filepath.Separator)) {
		base += string(filepath.Separator)
	}
	return strings.HasPrefix(p, base)
}

// deletionRefused explains why p must not be deleted, or returns "".
func (a *Agent) deletionRefused(p string) string {
	p = filepath.Clean(p)
	if filepath.Dir(p) == p {
		return "drive/file-system root"
	}
	prot := a.plat.Protected()
	trees := append(slices.Clone(prot.Trees), a.dataDir)
	if a.exePath != "" {
		trees = append(trees, filepath.Dir(a.exePath))
	}
	for _, t := range trees {
		if t == "" {
			continue
		}
		if pathWithin(p, t) {
			return "protected system/agent folder " + t
		}
		if pathWithin(t, p) {
			return "contains protected folder " + t
		}
	}
	for _, e := range prot.Exact {
		if pathWithin(e, p) {
			return "protected folder " + e
		}
	}
	return ""
}

type wipePlan struct {
	Path    string `json:"path"`
	Files   int    `json:"files"`
	Bytes   int64  `json:"bytes"`
	Refused string `json:"refused,omitempty"`
}

func (a *Agent) actWipeSelective(ctx context.Context, p dataParams, dry bool) protocol.CmdResult {
	if err := a.confirmed(p, dry); err != nil {
		return failed("%v", err)
	}
	if len(p.Paths) == 0 {
		return failed("no paths")
	}
	matches, missing := rescue.Expand(p.Paths)
	var plan []wipePlan
	var allowed []string
	for _, m := range matches {
		w := wipePlan{Path: m, Refused: a.deletionRefused(m)}
		if w.Refused == "" {
			_ = filepath.WalkDir(m, func(_ string, d fs.DirEntry, err error) error {
				if err == nil && d.Type().IsRegular() {
					if fi, err := d.Info(); err == nil {
						w.Files++
						w.Bytes += fi.Size()
					}
				}
				return nil
			})
			allowed = append(allowed, m)
		}
		plan = append(plan, w)
	}
	data := map[string]any{"plan": plan, "missing": missing, "overwrite": p.Overwrite}
	if len(allowed) == 0 {
		return protocol.CmdResult{Error: "nothing to delete (all paths missing or refused)", Data: data}
	}
	if dry {
		files, bytes := 0, int64(0)
		for _, w := range plan {
			files += w.Files
			bytes += w.Bytes
		}
		how := "delete"
		if p.Overwrite {
			how = "overwrite with random data, then delete"
		}
		return planned([]string{fmt.Sprintf("%s %d path(s): %d files, %d MB", how, len(allowed), files, bytes>>20)}, data)
	}
	deleted, failedN := 0, 0
	var errs []string
	for _, root := range allowed {
		if p.Overwrite {
			_ = filepath.WalkDir(root, func(fp string, d fs.DirEntry, err error) error {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if err == nil && d.Type().IsRegular() {
					if err := overwriteFile(fp); err != nil && len(errs) < 50 {
						errs = append(errs, fp+": overwrite: "+err.Error())
					}
				}
				return nil
			})
		}
		n, fails := removeTree(root, &errs)
		deleted += n
		failedN += fails
	}
	res := protocol.CmdResult{OK: failedN == 0, Output: fmt.Sprintf("deleted %d files; %d could not be deleted", deleted, failedN),
		Data: map[string]any{"deleted": deleted, "failed": failedN, "errors": errs, "plan": plan, "missing": missing}}
	if failedN > 0 {
		res.Error = fmt.Sprintf("%d file(s) could not be deleted (in use or access denied)", failedN)
	}
	a.log.Warn("selective wipe done", "deleted", deleted, "failed", failedN)
	return res
}

// overwriteFile replaces the content with AES-CTR keystream (random key) and syncs it.
func overwriteFile(path string) error {
	_ = os.Chmod(path, 0o600)
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	key := make([]byte, 32)
	iv := make([]byte, aes.BlockSize)
	_, _ = rand.Read(key)
	_, _ = rand.Read(iv)
	block, _ := aes.NewCipher(key)
	stream := cipher.StreamReader{S: cipher.NewCTR(block, iv), R: zeroReader{}}
	if _, err := io.CopyN(f, stream, fi.Size()); err != nil {
		return err
	}
	return f.Sync()
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// removeTree deletes files first (clearing read-only flags), then empty folders, bottom-up.
func removeTree(root string, errs *[]string) (deleted, failedN int) {
	var dirs []string
	_ = filepath.WalkDir(root, func(fp string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() && d.Type()&fs.ModeSymlink == 0 {
			dirs = append(dirs, fp)
			return nil
		}
		_ = os.Chmod(fp, 0o600)
		if err := os.Remove(fp); err != nil {
			failedN++
			if len(*errs) < 50 {
				*errs = append(*errs, err.Error())
			}
		} else {
			deleted++
		}
		return nil
	})
	for i := len(dirs) - 1; i >= 0; i-- {
		_ = os.Chmod(dirs[i], 0o700)
		_ = os.Remove(dirs[i]) // fails (and stays) if something inside could not be deleted
	}
	return deleted, failedN
}
