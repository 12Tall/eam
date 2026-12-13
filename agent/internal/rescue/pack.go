package rescue

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"eam/agent/internal/identity"
	"eam/agent/internal/platform"
)

// Stats describes what was (or would be) packed.
type Stats struct {
	Files        int      `json:"files"`
	Bytes        int64    `json:"bytes"`
	SkippedCount int      `json:"skipped_count"`
	Skipped      []string `json:"skipped,omitempty"` // first 100: "path: reason"
	Missing      []string `json:"missing,omitempty"` // requested paths that matched nothing
}

func (s *Stats) skip(path, reason string) {
	s.SkippedCount++
	if len(s.Skipped) < 100 {
		s.Skipped = append(s.Skipped, path+": "+reason)
	}
}

// EntryName maps an absolute path to a ZIP entry name: C:\Users\a\x.txt -> C/Users/a/x.txt.
func EntryName(p string) string {
	p = filepath.ToSlash(p)
	if len(p) >= 2 && p[1] == ':' {
		p = p[:1] + p[2:]
	}
	return strings.TrimLeft(p, "/")
}

// Expand resolves * and ? patterns; plain paths are returned as they are (if they exist).
func Expand(patterns []string) (paths, missing []string) {
	for _, pat := range patterns {
		pat = filepath.Clean(strings.TrimSpace(pat))
		if !filepath.IsAbs(pat) {
			missing = append(missing, pat+" (not an absolute path)")
			continue
		}
		if strings.ContainsAny(pat, "*?[") {
			m, _ := filepath.Glob(pat)
			if len(m) == 0 {
				missing = append(missing, pat)
			}
			paths = append(paths, m...)
			continue
		}
		if _, err := os.Lstat(pat); err != nil {
			missing = append(missing, pat)
			continue
		}
		paths = append(paths, pat)
	}
	return paths, missing
}

// walk visits regular files below the given paths without following links/junctions and without
// opening cloud placeholders (reading those would download them).
func walk(ctx context.Context, paths []string, st *Stats, fn func(path string, fi fs.FileInfo) error) error {
	for _, root := range paths {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			if err != nil {
				st.skip(p, err.Error())
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
			if d.Type()&fs.ModeSymlink != 0 || d.Type()&fs.ModeIrregular != 0 {
				if p != root || d.Type()&fs.ModeSymlink != 0 {
					st.skip(p, "link/junction not followed")
					return nil
				}
			}
			if d.IsDir() {
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				st.skip(p, err.Error())
				return nil
			}
			if _, _, offline := platform.FileAttrs(fi); offline {
				st.skip(p, "cloud placeholder (not downloaded)")
				return nil
			}
			return fn(p, fi)
		})
		if err != nil {
			return err
		}
	}
	return nil
}

// Scan counts what Pack would include.
func Scan(ctx context.Context, patterns []string) (Stats, error) {
	paths, missing := Expand(patterns)
	st := Stats{Missing: missing}
	seen := map[string]bool{}
	err := walk(ctx, paths, &st, func(p string, fi fs.FileInfo) error {
		if name := EntryName(p); !seen[name] {
			seen[name] = true
			st.Files++
			st.Bytes += fi.Size()
		}
		return nil
	})
	return st, err
}

// ErrTooLarge is returned when the selection exceeds the size limit.
var ErrTooLarge = errors.New("selection is larger than the rescue limit")

// Pack writes an AES-256 encrypted ZIP of patterns to zipPath. Unreadable files (in use, access
// denied) are skipped and listed in _rescue_report.txt inside the archive.
func Pack(ctx context.Context, patterns []string, zipPath, password string, maxBytes int64, progress func(files int, bytes int64)) (Stats, error) {
	paths, missing := Expand(patterns)
	st := Stats{Missing: missing}
	if len(paths) == 0 {
		return st, errors.New("nothing to rescue: no path exists")
	}
	out, err := os.OpenFile(zipPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return st, err
	}
	zw := NewWriter(out, password)
	var included []string
	seen := map[string]bool{}
	err = walk(ctx, paths, &st, func(p string, fi fs.FileInfo) error {
		name := EntryName(p)
		if seen[name] {
			return nil
		}
		seen[name] = true
		if maxBytes > 0 && st.Bytes+fi.Size() > maxBytes {
			return fmt.Errorf("%w (%d MB)", ErrTooLarge, maxBytes>>20)
		}
		f, err := os.Open(p)
		if err != nil {
			st.skip(p, err.Error())
			return nil
		}
		n, err := zw.Add(name, f, fi.ModTime())
		f.Close()
		if err != nil {
			// a read error mid-file leaves a truncated entry; record it, the report says so
			st.skip(p, "read failed: "+err.Error())
			if errors.Is(err, os.ErrClosed) {
				return err
			}
		}
		st.Files++
		st.Bytes += n
		included = append(included, fmt.Sprintf("%12d  %s", n, name))
		if progress != nil {
			progress(st.Files, st.Bytes)
		}
		return nil
	})
	if err == nil {
		report := buildReport(patterns, included, &st)
		_, err = zw.Add("_rescue_report.txt", strings.NewReader(report), time.Now())
	}
	if cerr := zw.Close(); err == nil {
		err = cerr
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(zipPath)
	}
	return st, err
}

func buildReport(patterns, included []string, st *Stats) string {
	var b strings.Builder
	host, _ := os.Hostname()
	fmt.Fprintf(&b, "%s file rescue\r\nhost: %s\r\ncreated: %s\r\n\r\nrequested:\r\n", identity.ProductName, host, time.Now().Format(time.RFC3339))
	for _, p := range patterns {
		fmt.Fprintf(&b, "  %s\r\n", p)
	}
	fmt.Fprintf(&b, "\r\nincluded: %d files, %d bytes\r\n", st.Files, st.Bytes)
	sort.Strings(included)
	for _, l := range included {
		b.WriteString(l + "\r\n")
	}
	if st.SkippedCount > 0 || len(st.Missing) > 0 {
		fmt.Fprintf(&b, "\r\nskipped: %d\r\n", st.SkippedCount)
		for _, s := range st.Skipped {
			b.WriteString("  " + s + "\r\n")
		}
		for _, m := range st.Missing {
			b.WriteString("  not found: " + m + "\r\n")
		}
	}
	return b.String()
}

// NewPassword returns a random 24-character password (~143 bits) without look-alike characters.
func NewPassword() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	b := make([]byte, 24)
	for i := range b {
		n, _ := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		b[i] = alphabet[n.Int64()]
	}
	return string(b)
}
