// Package config loads the server configuration from a YAML file and
// PROVENUM_* environment variables (environment wins).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ropslabs/provenum/internal/server/secrets"
)

// cliCommandRe is what cli_command may hold: plain words, nothing a shell
// would read as more than a command and its arguments.
var cliCommandRe = regexp.MustCompile(`^[A-Za-z0-9._/][A-Za-z0-9._/-]*( [A-Za-z0-9._/-]+)*$`)

// DefaultPath is where the packaged server looks for its configuration.
const DefaultPath = "/etc/provenum/server.yaml"

// Config is the server configuration (docs/server.md).
type Config struct {
	Listen  string `yaml:"listen"`
	DataDir string `yaml:"data_dir"`
	// MasterKeyFile is the master key outside systemd credentials. It must
	// not be inside DataDir, so that backups of the data never carry it.
	MasterKeyFile string `yaml:"master_key_file"`
	TLSCert       string `yaml:"tls_cert"`
	TLSKey        string `yaml:"tls_key"`
	InsecureHTTP  bool   `yaml:"insecure_http"`
	// ScanInterval is how often every host is scanned; 0 turns the
	// schedule off (scans only on request).
	ScanInterval time.Duration `yaml:"scan_interval"`
	ScanWorkers  int           `yaml:"scan_workers"`
	// ScanHistory is how long scan runs are kept; each host's latest run
	// (and its latest snapshot) is kept regardless.
	ScanHistory time.Duration `yaml:"scan_history"`
	// JournalRetention is how long inventory changes are kept.
	JournalRetention time.Duration `yaml:"journal_retention"`
	// StaleAfterRuns: a collector is stale after this many consecutive runs
	// without success. AssetStaleAfter: a host is stale when not collected
	// for this long.
	StaleAfterRuns  int           `yaml:"stale_after_runs"`
	AssetStaleAfter time.Duration `yaml:"asset_stale_after"`
	// ClockSkewTolerance: a host whose clock is further off the server's is
	// reported (snapshots are ordered by the server's receipt time).
	ClockSkewTolerance time.Duration `yaml:"clock_skew_tolerance"`
	// AptListsMaxAge: a fix that is not installable from a host's apt
	// lists is explained by their age when they are older than this.
	AptListsMaxAge time.Duration `yaml:"apt_lists_max_age"`
	// CollectorsDir holds the collectors copied in SSH temporary mode.
	CollectorsDir string `yaml:"collectors_dir"`
	// SSHTempDir is where SSH temporary mode creates its private run
	// directory on a host; "" is the SSH user's home (/tmp is often noexec).
	SSHTempDir string `yaml:"ssh_temp_dir"`
	// CLICommand is how the CLI is started where the server runs, written
	// in front of the commands the server and the web UI show (with Docker
	// Compose: "docker compose exec provenum provenum"). Words of letters,
	// digits and . _ / - only: it ends up in lines operators copy.
	CLICommand string `yaml:"cli_command"`
	Feeds      Feeds  `yaml:"feeds"`
	Alerts     Alerts `yaml:"alerts"`
	Images     Images `yaml:"images"`
	Log        Log    `yaml:"log"`
}

// Feeds configures the feed sync (ADR 0011, docs/feeds.md).
type Feeds struct {
	// Offline: fetch nothing (air-gapped servers).
	Offline bool `yaml:"offline"`
	// Contact is appended to the User-Agent of feed requests, so that a
	// feed operator can reach whoever runs this server. Empty by default:
	// Provenum sends no personal or installation-specific data.
	Contact string `yaml:"contact"`
	// Sources overrides the defaults of individual feeds, by name.
	Sources map[string]FeedSource `yaml:"sources"`
}

// FeedSource overrides one feed's defaults; zero keeps the default.
type FeedSource struct {
	Interval       time.Duration `yaml:"interval"`
	MaxDownloadMiB int64         `yaml:"max_download_mib"`
	MaxSizeMiB     int64         `yaml:"max_size_mib"`
	// Releases selects the distribution releases to import (advisory
	// feeds); empty: the releases with security support.
	Releases []string `yaml:"releases"`
}

// Alerts configures the alert classes (ADR 0015).
type Alerts struct {
	// EPSSMin: a finding with an EPSS score at least this high on a package
	// in use (or privileged, or of unknown use) is an alert (P1); 1 turns
	// the class off.
	EPSSMin float64 `yaml:"epss_min"`
}

// Images configures the image actions (ROADMAP M3b PR 7, docs/actions.md).
type Images struct {
	// Own: references of images the operator builds (image-rebuild instead
	// of image-refresh), in the syntax of the watchlist's image entries:
	// "registry.example/*", "ghcr.io/org/*". An image without a repository
	// digest (built locally, never pulled or pushed) counts as own too.
	Own []string `yaml:"own"`
}

// Log configures logging to stderr.
type Log struct {
	Level  string `yaml:"level"`  // debug, info, warn, error
	Format string `yaml:"format"` // text, json
}

// Default returns the configuration used when nothing is set.
func Default() Config {
	return Config{
		Listen:             "127.0.0.1:8080",
		DataDir:            "/var/lib/provenum",
		MasterKeyFile:      secrets.DefaultKeyFile,
		ScanInterval:       15 * time.Minute,
		ScanWorkers:        32,
		ScanHistory:        7 * 24 * time.Hour,
		JournalRetention:   400 * 24 * time.Hour,
		StaleAfterRuns:     3,
		AssetStaleAfter:    24 * time.Hour,
		ClockSkewTolerance: 5 * time.Minute,
		AptListsMaxAge:     48 * time.Hour,
		CollectorsDir:      "/usr/lib/provenum/collectors",
		CLICommand:         "provenum",
		Alerts:             Alerts{EPSSMin: 0.5},
		Log:                Log{Level: "info", Format: "text"},
	}
}

// Load reads the file at path over the defaults, then applies env.
// A missing file is an error only if required is true (the path was given
// explicitly); unknown keys are always an error, so typos do not go unnoticed.
func Load(path string, required bool, env func(string) string) (Config, error) {
	c := Default()
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
			return Config{}, fmt.Errorf("config %s: %w", path, err)
		}
	case errors.Is(err, os.ErrNotExist) && !required:
	default:
		return Config{}, fmt.Errorf("config: %w", err)
	}
	if err := c.applyEnv(env); err != nil {
		return Config{}, err
	}
	if err := c.Validate(); err != nil {
		return Config{}, err
	}
	return c, nil
}

func (c *Config) applyEnv(env func(string) string) error {
	for name, dst := range map[string]*string{
		"PROVENUM_LISTEN":          &c.Listen,
		"PROVENUM_DATA_DIR":        &c.DataDir,
		"PROVENUM_MASTER_KEY_FILE": &c.MasterKeyFile,
		"PROVENUM_COLLECTORS_DIR":  &c.CollectorsDir,
		"PROVENUM_SSH_TEMP_DIR":    &c.SSHTempDir,
		"PROVENUM_CLI_COMMAND":     &c.CLICommand,
		"PROVENUM_FEEDS_CONTACT":   &c.Feeds.Contact,
		"PROVENUM_TLS_CERT":        &c.TLSCert,
		"PROVENUM_TLS_KEY":         &c.TLSKey,
		"PROVENUM_LOG_LEVEL":       &c.Log.Level,
		"PROVENUM_LOG_FORMAT":      &c.Log.Format,
	} {
		if v := env(name); v != "" {
			*dst = v
		}
	}
	if v := env("PROVENUM_SCAN_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("PROVENUM_SCAN_INTERVAL: %w", err)
		}
		c.ScanInterval = d
	}
	for name, dst := range map[string]*time.Duration{
		"PROVENUM_SCAN_HISTORY":         &c.ScanHistory,
		"PROVENUM_JOURNAL_RETENTION":    &c.JournalRetention,
		"PROVENUM_ASSET_STALE_AFTER":    &c.AssetStaleAfter,
		"PROVENUM_CLOCK_SKEW_TOLERANCE": &c.ClockSkewTolerance,
		"PROVENUM_APT_LISTS_MAX_AGE":    &c.AptListsMaxAge,
	} {
		if v := env(name); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			*dst = d
		}
	}
	if v := env("PROVENUM_ALERTS_EPSS_MIN"); v != "" {
		f, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return fmt.Errorf("PROVENUM_ALERTS_EPSS_MIN: %w", err)
		}
		c.Alerts.EPSSMin = f
	}
	if v := env("PROVENUM_STALE_AFTER_RUNS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("PROVENUM_STALE_AFTER_RUNS: %w", err)
		}
		c.StaleAfterRuns = n
	}
	if v := env("PROVENUM_SCAN_WORKERS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			return fmt.Errorf("PROVENUM_SCAN_WORKERS: %w", err)
		}
		c.ScanWorkers = n
	}
	for name, dst := range map[string]*bool{
		"PROVENUM_INSECURE_HTTP": &c.InsecureHTTP,
		"PROVENUM_FEEDS_OFFLINE": &c.Feeds.Offline,
	} {
		if v := env(name); v != "" {
			b, err := strconv.ParseBool(v)
			if err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
			*dst = b
		}
	}
	return nil
}

// Validate checks the configuration. The server listens on loopback by
// default; every other address needs TLS, private networks included (tokens
// cross the network there too), unless insecure_http is set explicitly for
// a TLS-terminating proxy in front of it.
func (c Config) Validate() error {
	host, port, err := net.SplitHostPort(c.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", c.Listen, err)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 0 || p > 65535 {
		return fmt.Errorf("listen %q: invalid port", c.Listen)
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return errors.New("tls_cert and tls_key must be set together")
	}
	if !c.TLS() && !isLoopback(host) && !c.InsecureHTTP {
		return fmt.Errorf("listen %q is not a loopback address: configure tls_cert and tls_key, or set insecure_http: true if a TLS proxy terminates in front of it", c.Listen)
	}
	if c.DataDir == "" || !filepath.IsAbs(c.DataDir) {
		return fmt.Errorf("data_dir %q must be an absolute path", c.DataDir)
	}
	if err := secrets.CheckKeyLocation(c.MasterKeyFile, c.DataDir); err != nil {
		return fmt.Errorf("master_key_file: %w", err)
	}
	if c.ScanInterval != 0 && c.ScanInterval < time.Minute {
		return fmt.Errorf("scan_interval %s: at least 1m, or 0 to scan only on request", c.ScanInterval)
	}
	if c.SSHTempDir != "" && (!filepath.IsAbs(c.SSHTempDir) || strings.ContainsAny(c.SSHTempDir, "'\n")) {
		return fmt.Errorf("ssh_temp_dir %q must be an absolute path without quotes", c.SSHTempDir)
	}
	if len(c.CLICommand) > 200 || !cliCommandRe.MatchString(c.CLICommand) {
		return fmt.Errorf("cli_command %q: words of letters, digits and . _ / - separated by single spaces (at most 200 characters), such as \"docker compose exec provenum provenum\"", c.CLICommand)
	}
	if c.ScanHistory < time.Hour {
		return fmt.Errorf("scan_history %s: at least 1h (the latest run of each host is always kept)", c.ScanHistory)
	}
	if c.JournalRetention < 24*time.Hour {
		return fmt.Errorf("journal_retention %s: at least 24h", c.JournalRetention)
	}
	if c.StaleAfterRuns < 1 {
		return fmt.Errorf("stale_after_runs %d: at least 1", c.StaleAfterRuns)
	}
	if c.AssetStaleAfter < time.Hour {
		return fmt.Errorf("asset_stale_after %s: at least 1h", c.AssetStaleAfter)
	}
	if c.ClockSkewTolerance < 10*time.Second {
		return fmt.Errorf("clock_skew_tolerance %s: at least 10s", c.ClockSkewTolerance)
	}
	if c.AptListsMaxAge < time.Hour {
		return fmt.Errorf("apt_lists_max_age %s: at least 1h", c.AptListsMaxAge)
	}
	if !(c.Alerts.EPSSMin > 0 && c.Alerts.EPSSMin <= 1) {
		return fmt.Errorf("alerts.epss_min %v: want more than 0 and at most 1 (1 turns the EPSS alert off)", c.Alerts.EPSSMin)
	}
	if err := c.Images.validate(); err != nil {
		return err
	}
	if c.ScanWorkers < 1 || c.ScanWorkers > 1024 {
		return fmt.Errorf("scan_workers %d: want 1 to 1024", c.ScanWorkers)
	}
	if err := c.Feeds.validate(); err != nil {
		return err
	}
	if _, err := c.Log.SlogLevel(); err != nil {
		return err
	}
	if c.Log.Format != "text" && c.Log.Format != "json" {
		return fmt.Errorf("log.format %q: want text or json", c.Log.Format)
	}
	return nil
}

func (im Images) validate() error {
	if len(im.Own) > 1000 {
		return errors.New("images.own: at most 1000 patterns")
	}
	for _, p := range im.Own {
		if p == "" || len(p) > 255 || strings.IndexFunc(p, func(r rune) bool { return r <= ' ' || r == 0x7f }) >= 0 {
			return fmt.Errorf("images.own %q: want an image reference or pattern such as registry.example/*, without spaces", p)
		}
	}
	return nil
}

// releaseName is a distribution release codename, e.g. bookworm.
var releaseName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func (f Feeds) validate() error {
	if len(f.Contact) > 200 {
		return errors.New("feeds.contact: at most 200 characters")
	}
	for _, r := range f.Contact {
		// It goes into a header comment: printable ASCII without parentheses.
		if r < 0x20 || r > 0x7e || r == '(' || r == ')' || r == '\\' {
			return fmt.Errorf("feeds.contact %q: printable ASCII only, without parentheses or backslashes", f.Contact)
		}
	}
	for name, s := range f.Sources {
		if s.Interval < 0 || s.MaxDownloadMiB < 0 || s.MaxSizeMiB < 0 {
			return fmt.Errorf("feeds.sources.%s: negative values", name)
		}
		if s.MaxDownloadMiB > 4096 || s.MaxSizeMiB > 4096 {
			return fmt.Errorf("feeds.sources.%s: size limits above 4096 MiB", name)
		}
		for _, r := range s.Releases {
			if !releaseName.MatchString(r) {
				return fmt.Errorf("feeds.sources.%s.releases: %q is not a release codename (lowercase, e.g. bookworm)", name, r)
			}
		}
	}
	return nil
}

// FeedsDir keeps the last good download of each feed.
func (c Config) FeedsDir() string { return filepath.Join(c.DataDir, "feeds") }

// CheckListener checks the address the server actually bound to, after name
// resolution ("localhost" could resolve to anything in /etc/hosts): plain
// HTTP only on loopback, unless insecure_http is set.
func (c Config) CheckListener(addr net.Addr) error {
	if c.TLS() || c.InsecureHTTP {
		return nil
	}
	ta, ok := addr.(*net.TCPAddr)
	if !ok || !ta.IP.IsLoopback() {
		return fmt.Errorf("listen %q bound to %s, which is not a loopback address: configure tls_cert and tls_key, or set insecure_http: true if a TLS proxy terminates in front of it", c.Listen, addr)
	}
	return nil
}

// TLS reports whether the server serves HTTPS itself.
func (c Config) TLS() bool { return c.TLSCert != "" }

// isLoopback reports whether host only reaches this machine: 127.0.0.0/8,
// ::1 (also IPv4-mapped) or the name localhost. An empty host, 0.0.0.0 and
// :: listen on every interface; private, link-local and other hostnames are
// not loopback either.
func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}

// SlogLevel parses the log level.
func (l Log) SlogLevel() (slog.Level, error) {
	var lv slog.Level
	if err := lv.UnmarshalText([]byte(l.Level)); err != nil {
		return 0, fmt.Errorf("log.level %q: want debug, info, warn or error", l.Level)
	}
	return lv, nil
}

// DatabasePath is the SQLite database in the data directory.
func (c Config) DatabasePath() string { return filepath.Join(c.DataDir, "provenum.db") }
