// Package config loads the agent bootstrap config produced by the server's
// "Enrollment tokens" page.
package config

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
)

type Config struct {
	BrokerURL      string `json:"broker_url"`
	BrokerUsername string `json:"broker_username,omitempty"`
	BrokerPassword string `json:"broker_password,omitempty"`
	// BrokerCA (PEM) pins the broker's TLS trust to a private CA instead of the system roots.
	BrokerCA      string `json:"broker_ca,omitempty"`
	Tenant        string `json:"tenant"`
	ServerSignPub string `json:"server_sign_pub"`
	ServerBoxPub  string `json:"server_box_pub"`
	EnrollToken   string `json:"enroll_token"`
	// DryRunOnly forces every destructive action into dry-run mode (use in containers / first rollout).
	DryRunOnly bool   `json:"dry_run_only,omitempty"`
	LogLevel   string `json:"log_level,omitempty"`
	// BrokerAuth "eam-hmac": sign in to a private broker with username = topic tag and a password
	// derived from the link key (the broker asks the server; see deploy/emqx). Empty = anonymous.
	BrokerAuth string `json:"broker_auth,omitempty"`
	// TamperProtection (default on): local administrators cannot stop, reconfigure or delete the
	// service, a guard service restarts it, and uninstalling needs the per-device code from the console.
	TamperProtection *bool `json:"tamper_protection,omitempty"`
}

// Protected reports whether tamper protection is on (the default).
func (c *Config) Protected() bool { return c.TamperProtection == nil || *c.TamperProtection }

var tenantRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &c, c.Validate()
}

func (c *Config) Validate() error {
	u, err := url.Parse(c.BrokerURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid broker_url %q", c.BrokerURL)
	}
	switch u.Scheme {
	case "mqtt", "tcp", "mqtts", "ssl", "tls":
	default:
		return fmt.Errorf("unsupported broker scheme %q (use mqtt:// or mqtts://)", u.Scheme)
	}
	if !tenantRe.MatchString(c.Tenant) {
		return errors.New("tenant must be 32 lowercase hex chars")
	}
	if c.BrokerCA != "" {
		if _, err := c.CertPool(); err != nil {
			return err
		}
	}
	if c.ServerSignPub == "" || c.ServerBoxPub == "" {
		return errors.New("server public keys missing")
	}
	return nil
}

// BrokerURLParsed maps mqtts:// to the scheme autopaho expects ("tls").
func (c *Config) BrokerURLParsed() (*url.URL, error) {
	u, err := url.Parse(c.BrokerURL)
	if err != nil {
		return nil, err
	}
	switch u.Scheme {
	case "mqtts", "ssl":
		u.Scheme = "tls"
	case "tcp":
		u.Scheme = "mqtt"
	}
	return u, nil
}

// CertPool returns the private broker CA pool, or nil to use the system roots.
func (c *Config) CertPool() (*x509.CertPool, error) {
	if c.BrokerCA == "" {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(c.BrokerCA)) {
		return nil, errors.New("broker_ca: no valid PEM certificate")
	}
	return pool, nil
}
