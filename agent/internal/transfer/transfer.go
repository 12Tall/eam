// Package transfer talks to the server's public file endpoint (DESIGN.md §8): HTTPS with the
// server's self-signed certificate pinned by SHA-256 (learned from the signed server heartbeat),
// and a bearer token that arrived inside the signed, encrypted command.
package transfer

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"wdga-eam/agent/internal/protocol"
)

var reID = regexp.MustCompile(`^[0-9a-f]{32}$`)

// ErrPinMismatch: the endpoint presented a different certificate (wrong address or interception).
var ErrPinMismatch = errors.New("endpoint certificate does not match the pinned fingerprint")

// ErrNoEndpoint means the server has not (yet) told us a public endpoint.
var ErrNoEndpoint = errors.New("the server has no public file endpoint configured (Settings → Public file endpoint)")

// Client returns an HTTP client that accepts exactly the pinned certificate.
func Client(ep *protocol.Endpoint, timeout time.Duration) (*http.Client, *url.URL, error) {
	if ep == nil || ep.URL == "" {
		return nil, nil, ErrNoEndpoint
	}
	u, err := url.Parse(ep.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, nil, fmt.Errorf("invalid endpoint URL %q", ep.URL)
	}
	pin, err := hex.DecodeString(strings.ToLower(ep.CertSHA256))
	if err != nil || len(pin) != sha256.Size {
		return nil, nil, errors.New("invalid endpoint certificate pin")
	}
	tlsCfg := &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pin check below (self-signed cert, IP address host)
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("no server certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if !strings.EqualFold(hex.EncodeToString(got[:]), hex.EncodeToString(pin)) {
				return ErrPinMismatch
			}
			return nil
		},
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsCfg
	tr.Proxy = nil // the endpoint is the office router; never send it through a proxy
	tr.ResponseHeaderTimeout = time.Minute
	return &http.Client{Transport: tr, Timeout: timeout}, u, nil
}

func transferURL(base *url.URL, id string) string {
	return strings.TrimRight(base.String(), "/") + "/v1/transfer/" + id
}

// Ping checks that the endpoint is reachable and presents the pinned certificate.
func Ping(ctx context.Context, ep *protocol.Endpoint) error {
	hc, base, err := Client(ep, 15*time.Second)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(base.String(), "/")+"/v1/ping", nil)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("endpoint ping: HTTP %d", resp.StatusCode)
	}
	return nil
}

// Download fetches transfer id into dst (created/truncated) and verifies size and SHA-256.
// On any mismatch dst is removed. Retries transient failures.
func Download(ctx context.Context, ep *protocol.Endpoint, id, token, dst, wantSHA string, wantSize int64) error {
	if !reID.MatchString(id) || token == "" {
		return errors.New("invalid transfer id or token")
	}
	hc, base, err := Client(ep, 0)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt*5) * time.Second):
			}
		}
		lastErr = downloadOnce(ctx, hc, transferURL(base, id), token, dst, wantSHA, wantSize)
		if lastErr == nil || errors.Is(lastErr, errPermanent) || errors.Is(lastErr, ErrPinMismatch) || ctx.Err() != nil {
			break
		}
	}
	if lastErr != nil {
		_ = os.Remove(dst)
	}
	return lastErr
}

var errPermanent = errors.New("permanent")

func downloadOnce(ctx context.Context, hc *http.Client, u, token, dst, wantSHA string, wantSize int64) error {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("download: HTTP %d", resp.StatusCode)
		if resp.StatusCode == 404 || resp.StatusCode == 403 {
			return fmt.Errorf("%w (transfer expired, used up or unknown): %w", errPermanent, err)
		}
		return err
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("%w: %w", errPermanent, err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, wantSize+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n != wantSize {
		return fmt.Errorf("download: got %d bytes, want %d", n, wantSize)
	}
	if got := hex.EncodeToString(h.Sum(nil)); !strings.EqualFold(got, wantSHA) {
		return fmt.Errorf("%w: SHA-256 mismatch (got %s)", errPermanent, got[:16])
	}
	return nil
}

// Upload sends src to transfer id. progress (optional) gets bytes sent so far.
func Upload(ctx context.Context, ep *protocol.Endpoint, id, token, src string, progress func(int64)) error {
	if !reID.MatchString(id) || token == "" {
		return errors.New("invalid transfer id or token")
	}
	hc, base, err := Client(ep, 0)
	if err != nil {
		return err
	}
	sum, size, err := FileSHA256(src)
	if err != nil {
		return err
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt*10) * time.Second):
			}
		}
		f, err := os.Open(src)
		if err != nil {
			return err
		}
		var body io.Reader = f
		if progress != nil {
			body = &progressReader{r: f, fn: progress}
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPut, transferURL(base, id), body)
		req.ContentLength = size
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-EAM-SHA256", sum)
		req.Header.Set("Content-Type", "application/zip")
		resp, err := hc.Do(req)
		f.Close()
		if err != nil {
			lastErr = err
			if errors.Is(err, ErrPinMismatch) {
				break
			}
			continue
		}
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
		resp.Body.Close()
		if resp.StatusCode/100 == 2 {
			return nil
		}
		lastErr = fmt.Errorf("upload: HTTP %d %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		if resp.StatusCode < 500 {
			break
		}
	}
	return lastErr
}

// FileSHA256 returns the hex SHA-256 and size of a file.
func FileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

type progressReader struct {
	r  io.Reader
	n  int64
	fn func(int64)
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	p.n += int64(n)
	p.fn(p.n)
	return n, err
}
