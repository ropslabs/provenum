package config

import (
	"net"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestDefaultsWithoutFile(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), false, env(nil))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(c, Default()) || c.Listen != "127.0.0.1:8080" || c.TLS() {
		t.Errorf("%+v", c)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml"), true, env(nil)); err == nil {
		t.Error("explicit missing file accepted")
	}
}

func TestFileAndEnv(t *testing.T) {
	p := write(t, "listen: \"[::1]:9000\"\ndata_dir: /srv/provenum\nlog:\n  level: debug\n  format: json\n")
	c, err := Load(p, true, env(map[string]string{"PROVENUM_DATA_DIR": "/data"}))
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "[::1]:9000" || c.DataDir != "/data" || c.Log.Level != "debug" || c.Log.Format != "json" {
		t.Errorf("%+v", c)
	}
	if c.JournalRetention != 400*24*time.Hour || c.StaleAfterRuns != 3 || c.AssetStaleAfter != 24*time.Hour || c.ClockSkewTolerance != 5*time.Minute {
		t.Errorf("ingest defaults: %v %d %v %v", c.JournalRetention, c.StaleAfterRuns, c.AssetStaleAfter, c.ClockSkewTolerance)
	}
	if c.ScanInterval != 15*time.Minute || c.ScanWorkers != 32 || c.ScanHistory != 7*24*time.Hour {
		t.Errorf("scan defaults: %v %d %v", c.ScanInterval, c.ScanWorkers, c.ScanHistory)
	}
	if c, err := Load(write(t, "scan_interval: 0s\nscan_workers: 4\nscan_history: 720h\n"), true, env(nil)); err != nil || c.ScanInterval != 0 || c.ScanWorkers != 4 || c.ScanHistory != 720*time.Hour {
		t.Errorf("scan settings: %+v %v", c, err)
	}
	if c.MasterKeyFile != "/etc/provenum/master.key" {
		t.Errorf("master key file %s", c.MasterKeyFile)
	}
	if c.DatabasePath() != "/data/provenum.db" {
		t.Errorf("db %s", c.DatabasePath())
	}
	if _, err := Load(write(t, ""), true, env(nil)); err != nil {
		t.Errorf("empty file: %v", err)
	}
	// The EPSS alert threshold (ADR 0015): 0.5 by default, 1 turns it off.
	if c.Alerts.EPSSMin != 0.5 {
		t.Errorf("alerts.epss_min default %v", c.Alerts.EPSSMin)
	}
	if c, err := Load(write(t, "alerts:\n  epss_min: 1\n"), true, env(nil)); err != nil || c.Alerts.EPSSMin != 1 {
		t.Errorf("alerts.epss_min 1: %v %v", c.Alerts.EPSSMin, err)
	}
	if c, err := Load(write(t, ""), true, env(map[string]string{"PROVENUM_ALERTS_EPSS_MIN": "0.3"})); err != nil || c.Alerts.EPSSMin != 0.3 {
		t.Errorf("PROVENUM_ALERTS_EPSS_MIN: %v %v", c.Alerts.EPSSMin, err)
	}
	// Own images (image-rebuild instead of image-refresh).
	if c, err := Load(write(t, "images:\n  own: [registry.example/*, ghcr.io/org/app]\n"), true, env(nil)); err != nil ||
		!slices.Equal(c.Images.Own, []string{"registry.example/*", "ghcr.io/org/app"}) {
		t.Errorf("images.own: %v %v", c.Images.Own, err)
	}
	c, err = Load(write(t, "feeds:\n  contact: ops@example.org\n  sources:\n    kev:\n      interval: 1h\n      max_size_mib: 16\n    debian-tracker:\n      releases: [bookworm, trixie]\n"), true,
		env(map[string]string{"PROVENUM_FEEDS_OFFLINE": "true"}))
	if err != nil || !c.Feeds.Offline || c.Feeds.Contact != "ops@example.org" ||
		!reflect.DeepEqual(c.Feeds.Sources["kev"], FeedSource{Interval: time.Hour, MaxSizeMiB: 16}) ||
		!reflect.DeepEqual(c.Feeds.Sources["debian-tracker"], FeedSource{Releases: []string{"bookworm", "trixie"}}) || c.FeedsDir() != "/var/lib/provenum/feeds" {
		t.Errorf("feeds: %+v %v", c.Feeds, err)
	}
}

func TestRejects(t *testing.T) {
	for name, tt := range map[string]struct {
		file string
		env  map[string]string
		want string
	}{
		"unknown key":         {"listn: 1.2.3.4:80\n", nil, "field listn not found"},
		"public without tls":  {"listen: 0.0.0.0:8080\n", nil, "not a loopback address"},
		"all interfaces":      {"listen: \":8080\"\n", nil, "not a loopback address"},
		"public via env":      {"", map[string]string{"PROVENUM_LISTEN": "192.0.2.10:443"}, "not a loopback address"},
		"half tls":            {"tls_cert: /c.pem\n", nil, "set together"},
		"relative data dir":   {"data_dir: data\n", nil, "absolute path"},
		"key in data dir":     {"data_dir: /srv/p\nmaster_key_file: /srv/p/master.key\n", nil, "inside the data directory"},
		"key below data dir":  {"", map[string]string{"PROVENUM_DATA_DIR": "/srv/p", "PROVENUM_MASTER_KEY_FILE": "/srv/p/keys/k"}, "inside the data directory"},
		"relative key":        {"master_key_file: master.key\n", nil, "absolute path"},
		"bad level":           {"log:\n  level: loud\n", nil, "log.level"},
		"bad format":          {"log:\n  format: xml\n", nil, "log.format"},
		"bad bool":            {"", map[string]string{"PROVENUM_INSECURE_HTTP": "maybe"}, "PROVENUM_INSECURE_HTTP"},
		"bad listen":          {"listen: nonsense\n", nil, "listen"},
		"bad port":            {"listen: 127.0.0.1:http\n", nil, "invalid port"},
		"short interval":      {"scan_interval: 10s\n", nil, "at least 1m"},
		"bad interval env":    {"", map[string]string{"PROVENUM_SCAN_INTERVAL": "often"}, "PROVENUM_SCAN_INTERVAL"},
		"no workers":          {"scan_workers: 0\n", nil, "scan_workers"},
		"short history":       {"scan_history: 10m\n", nil, "scan_history"},
		"short journal":       {"journal_retention: 1h\n", nil, "journal_retention"},
		"no stale runs":       {"stale_after_runs: 0\n", nil, "stale_after_runs"},
		"bad stale runs env":  {"", map[string]string{"PROVENUM_STALE_AFTER_RUNS": "x"}, "PROVENUM_STALE_AFTER_RUNS"},
		"short asset stale":   {"asset_stale_after: 5m\n", nil, "asset_stale_after"},
		"short apt lists age": {"apt_lists_max_age: 5m\n", nil, "apt_lists_max_age"},
		"bad history env":     {"", map[string]string{"PROVENUM_SCAN_HISTORY": "forever"}, "PROVENUM_SCAN_HISTORY"},
		"contact newline":     {"", map[string]string{"PROVENUM_FEEDS_CONTACT": "a\r\nX-Evil: 1"}, "feeds.contact"},
		"contact parens":      {"feeds:\n  contact: \"a) b\"\n", nil, "feeds.contact"},
		"bad offline env":     {"", map[string]string{"PROVENUM_FEEDS_OFFLINE": "sometimes"}, "PROVENUM_FEEDS_OFFLINE"},
		"negative feed size":  {"feeds:\n  sources:\n    kev:\n      max_size_mib: -1\n", nil, "negative"},
		"invalid release":     {"feeds:\n  sources:\n    debian-tracker:\n      releases: [Bookworm]\n", nil, "not a release codename"},
		"unknown feed key":    {"feeds:\n  sources:\n    kev:\n      url: http://x\n", nil, "field url not found"},
		"epss_min zero":       {"alerts:\n  epss_min: 0\n", nil, "alerts.epss_min"},
		"epss_min above 1":    {"alerts:\n  epss_min: 1.5\n", nil, "alerts.epss_min"},
		"bad epss_min env":    {"", map[string]string{"PROVENUM_ALERTS_EPSS_MIN": "high"}, "PROVENUM_ALERTS_EPSS_MIN"},
		"empty own image":     {"images:\n  own: [\"\"]\n", nil, "images.own"},
		"own image space":     {"images:\n  own: [\"registry.example/ app\"]\n", nil, "images.own"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(write(t, tt.file), true, env(tt.env))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want %q", err, tt.want)
			}
		})
	}
}

func TestPublicAddressAllowedWithTLSOrExplicitOptOut(t *testing.T) {
	if _, err := Load(write(t, "listen: 0.0.0.0:8443\ntls_cert: /c.pem\ntls_key: /k.pem\n"), true, env(nil)); err != nil {
		t.Errorf("with TLS: %v", err)
	}
	if _, err := Load(write(t, "listen: 0.0.0.0:8080\ninsecure_http: true\n"), true, env(nil)); err != nil {
		t.Errorf("insecure_http: %v", err)
	}
	if _, err := Load(write(t, "listen: localhost:8080\n"), true, env(nil)); err != nil {
		t.Errorf("localhost: %v", err)
	}
}

// Plain HTTP is allowed on loopback only; every other address needs TLS or
// an explicit insecure_http, private networks included.
func TestPlainHTTPOnlyOnLoopback(t *testing.T) {
	for listen, ok := range map[string]bool{
		"127.0.0.1:8080":            true,
		"127.0.0.53:8080":           true,
		"[::1]:8080":                true,
		"[::ffff:127.0.0.1]:8080":   true,
		"localhost:8080":            true,
		"LOCALHOST:8080":            true,
		":8080":                     false,
		"0.0.0.0:8080":              false,
		"[::]:8080":                 false,
		"10.0.0.5:8080":             false,
		"172.16.3.4:8080":           false,
		"192.168.1.10:8080":         false,
		"100.64.0.1:8080":           false, // CGNAT, e.g. Tailscale
		"169.254.10.1:8080":         false,
		"[fd00::1]:8080":            false,
		"[fe80::1%eth0]:8080":       false,
		"[::ffff:192.168.1.1]:8080": false,
		"provenum.lan:8080":         false,
		"localhost.:8080":           false,
		"localhost.example:8080":    false,
	} {
		_, err := Load(write(t, ""), true, env(map[string]string{"PROVENUM_LISTEN": listen}))
		if (err == nil) != ok {
			t.Errorf("%s: %v", listen, err)
		}
		if !ok {
			if _, err := Load(write(t, ""), true, env(map[string]string{"PROVENUM_LISTEN": listen, "PROVENUM_INSECURE_HTTP": "true"})); err != nil {
				t.Errorf("%s with insecure_http: %v", listen, err)
			}
			if _, err := Load(write(t, "tls_cert: /c.pem\ntls_key: /k.pem\n"), true, env(map[string]string{"PROVENUM_LISTEN": listen})); err != nil {
				t.Errorf("%s with TLS: %v", listen, err)
			}
		}
	}
}

func TestCheckListener(t *testing.T) {
	c := Default()
	for addr, ok := range map[net.Addr]bool{
		&net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 8080}:    true,
		&net.TCPAddr{IP: net.ParseIP("::1"), Port: 8080}:          true,
		&net.TCPAddr{IP: net.ParseIP("192.168.1.10"), Port: 8080}: false, // e.g. localhost mapped in /etc/hosts
		&net.TCPAddr{IP: net.IPv4zero, Port: 8080}:                false,
		&net.UnixAddr{Name: "/run/provenum.sock", Net: "unix"}:    false,
	} {
		if err := c.CheckListener(addr); (err == nil) != ok {
			t.Errorf("%s: %v", addr, err)
		}
	}
	c.InsecureHTTP = true
	if err := c.CheckListener(&net.TCPAddr{IP: net.ParseIP("10.0.0.1")}); err != nil {
		t.Errorf("insecure_http: %v", err)
	}
}

// cli_command is written in front of commands operators copy: plain words
// only, never anything a shell reads as more than a command line.
func TestCLICommand(t *testing.T) {
	c, err := Load(write(t, ""), true, env(map[string]string{"PROVENUM_CLI_COMMAND": "docker compose exec provenum provenum"}))
	if err != nil || c.CLICommand != "docker compose exec provenum provenum" {
		t.Fatalf("%q %v", c.CLICommand, err)
	}
	for _, ok := range []string{"provenum", "/usr/bin/provenum", "sudo -u provenum provenum", "podman-compose exec provenum provenum"} {
		if _, err := Load(write(t, "cli_command: \""+ok+"\"\n"), true, env(nil)); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", " provenum", "provenum ", "a  b", "-x provenum", "provenum; id", "$(id)", "`id`", "a|b", "a&&b", "a\nb", "a'b", `a"b`, "a>b", "~/provenum", "a\tb", strings.Repeat("a", 201)} {
		if _, err := Load(write(t, ""), true, env(map[string]string{"PROVENUM_CLI_COMMAND": bad})); bad != "" && (err == nil || !strings.Contains(err.Error(), "cli_command")) {
			t.Errorf("%q accepted: %v", bad, err)
		}
		c := Default()
		c.CLICommand = bad
		if err := c.Validate(); err == nil {
			t.Errorf("%q valid", bad)
		}
	}
}
