package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/config"
	"github.com/ropslabs/provenum/internal/server/setup"
)

// runErr runs the CLI and returns its error and standard output.
func runErr(args ...string) (string, error) {
	cmd := newRootCmd()
	var out bytes.Buffer
	cmd.SetIn(strings.NewReader(""))
	cmd.SetOut(&out)
	cmd.SetErr(io.Discard)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

// dockerLikeConfig writes a configuration with the data directory and the
// master key in two separate directories, as the two volumes of the Docker
// Compose setup (docs/docker.md).
func dockerLikeConfig(t *testing.T) (cfg, data, keyFile string) {
	t.Helper()
	base := t.TempDir()
	data = filepath.Join(base, "data")
	keyFile = filepath.Join(base, "key", "master.key")
	for _, d := range []string{data, filepath.Dir(keyFile)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	cfg = filepath.Join(base, "server.yaml")
	body := "listen: " + freeAddr(t) + "\ndata_dir: " + data + "\nmaster_key_file: " + keyFile + "\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")
	t.Setenv("PROVENUM_INIT_TERMINAL_ONLY", "")
	return cfg, data, keyFile
}

// The server never starts with half an installation and never creates the
// missing half; each state has its own message.
func TestServerStartStates(t *testing.T) {
	cfg, data, keyFile := dockerLikeConfig(t)
	db := filepath.Join(data, "provenum.db")

	_, err := runErr("server", "--config", cfg)
	if err == nil || !strings.Contains(err.Error(), "not initialised") || !strings.Contains(err.Error(), "docker compose run --rm provenum init") {
		t.Fatalf("start without init: %v", err)
	}
	for _, p := range []string{db, keyFile} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("start without init created %s", p)
		}
	}

	execute(t, "init", "--config", cfg, "--credentials-file", filepath.Join(t.TempDir(), "c.txt"))

	// The key volume lost: the database is kept, no key is made.
	if err := os.Rename(keyFile, keyFile+".away"); err != nil {
		t.Fatal(err)
	}
	if _, err := runErr("server", "--config", cfg); err == nil || !strings.Contains(err.Error(), "master key "+keyFile+" is missing") {
		t.Fatalf("start without key: %v", err)
	}
	if _, err := os.Stat(keyFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("server created a master key")
	}
	// init over it refuses and changes nothing.
	if _, err := runErr("init", "--config", cfg, "--credentials-file", filepath.Join(t.TempDir(), "c.txt")); err == nil ||
		!strings.Contains(err.Error(), "already initialised") || !strings.Contains(err.Error(), "is missing") {
		t.Fatalf("init without key: %v", err)
	}
	if _, err := os.Stat(keyFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("init created a master key for an initialised database")
	}

	// The data volume lost: the key is kept, no database is made.
	if err := os.Rename(keyFile+".away", keyFile); err != nil {
		t.Fatal(err)
	}
	key, _ := os.ReadFile(keyFile)
	away := t.TempDir()
	for _, f := range []string{"provenum.db", "provenum.db-wal", "provenum.db-shm"} {
		if err := os.Rename(filepath.Join(data, f), filepath.Join(away, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
	}
	if _, err := runErr("server", "--config", cfg); err == nil || !strings.Contains(err.Error(), "no initialised database") {
		t.Fatalf("start without database: %v", err)
	}
	if _, err := runErr("init", "--config", cfg, "--credentials-file", filepath.Join(t.TempDir(), "c.txt")); err == nil ||
		!strings.Contains(err.Error(), "already exists") {
		t.Fatalf("init over a key without database: %v", err)
	}
	if after, _ := os.ReadFile(keyFile); string(after) != string(key) {
		t.Fatal("the master key was replaced")
	}
	if _, err := os.Stat(db); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a database was created next to a key without one")
	}
}

// --terminal-only refuses before creating anything when standard output is
// not a terminal: the secrets would go nowhere.
func TestInitTerminalOnlyNeedsTerminal(t *testing.T) {
	cfg, data, keyFile := dockerLikeConfig(t)
	t.Setenv("PROVENUM_INIT_TERMINAL_ONLY", "true")
	if _, err := runErr("init", "--config", cfg); err == nil || !strings.Contains(err.Error(), "not one") {
		t.Fatalf("got %v", err)
	}
	if _, err := runErr("init", "--config", cfg, "--credentials-file", "/x/c.txt"); err == nil || !strings.Contains(err.Error(), "writes no files") {
		t.Fatalf("with a file: %v", err)
	}
	entries, _ := os.ReadDir(data)
	if _, err := os.Stat(keyFile); len(entries) != 0 || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("refused init left %v, key %v", entries, err)
	}
	// The flag overrides the variable.
	if _, err := runErr("init", "--config", cfg, "--terminal-only=false", "--credentials-file", filepath.Join(t.TempDir(), "c.txt")); err != nil {
		t.Fatalf("--terminal-only=false: %v", err)
	}
	t.Setenv("PROVENUM_INIT_TERMINAL_ONLY", "maybe")
	if _, err := runErr("init", "--config", cfg); err == nil || !strings.Contains(err.Error(), "PROVENUM_INIT_TERMINAL_ONLY") {
		t.Fatalf("bad variable: %v", err)
	}
}

func TestPrintInitTerminalOnly(t *testing.T) {
	var b bytes.Buffer
	r := initResultForPrint()
	const cli = "docker compose exec provenum provenum"
	if err := printInit(&b, "/var/lib/provenum", cli, r, true); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"Admin password:  pw-secret", "Admin token:     pvn_usr_secret", "shown only now", r.AuthorizedKeys, cli + " ssh-key"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Token file") || strings.Contains(out, "(0600)") {
		t.Errorf("output names a file although none was written:\n%s", out)
	}
}

// init says what the password and the token are for (web UI, CLI, with the
// login command of where the server runs) and that both are to be written
// down now; it never suggests PROVENUM_TOKEN, a token in the environment.
func TestPrintInitSaysWhatTheSecretsAreFor(t *testing.T) {
	for name, tc := range map[string]struct {
		cli     string
		mod     func(*setup.Result)
		secrets bool
		want    []string
	}{
		"docker, generated password": {"docker compose exec provenum provenum", func(*setup.Result) {}, true, []string{
			"Password:        for the web UI: log in as admin\n",
			"Token:           for the CLI: run `docker compose exec provenum provenum login` and paste it\n",
			"write both down now, in a password manager",
		}},
		"package, chosen password, files": {"provenum", func(r *setup.Result) {
			r.GeneratedPassword, r.CredentialsFile, r.TokenFile = "", "/root/c.txt", "/root/t.txt"
		}, false, []string{
			"Password:        the one you chose, for the web UI: log in as admin\n",
			"Token:           for the CLI, also in /root/t.txt (0600):\n",
			"run `provenum login --server URL < FILE`, then delete the file\n",
			"write them down now, in a",
		}},
	} {
		t.Run(name, func(t *testing.T) {
			r := initResultForPrint()
			tc.mod(&r)
			var b bytes.Buffer
			if err := printInit(&b, "/var/lib/provenum", tc.cli, r, tc.secrets); err != nil {
				t.Fatal(err)
			}
			out := b.String()
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q:\n%s", want, out)
				}
			}
			if strings.Contains(out, "PROVENUM_TOKEN") || (!tc.secrets && (strings.Contains(out, "pw-secret") || strings.Contains(out, r.Token))) {
				t.Errorf("output:\n%s", out)
			}
		})
	}
}

// ssh-key shows the public key init showed, and only that.
func TestSSHKeyCmd(t *testing.T) {
	cfg, _, _ := dockerLikeConfig(t)
	if _, err := runErr("ssh-key", "--config", cfg); err == nil || !strings.Contains(err.Error(), "docker compose run --rm provenum init") {
		t.Fatalf("before init: %v", err)
	}
	out := execute(t, "init", "--config", cfg, "--credentials-file", filepath.Join(t.TempDir(), "c.txt"))
	var line string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(l), "restrict,") {
			line = strings.TrimSpace(l)
		}
	}
	if line == "" {
		t.Fatalf("init printed no authorized_keys line:\n%s", out)
	}
	if got := execute(t, "ssh-key", "--config", cfg, "--authorized-keys"); got != line+"\n" {
		t.Errorf("ssh-key --authorized-keys = %q, want %q", got, line)
	}
	got := execute(t, "ssh-key", "--config", cfg)
	pub := strings.TrimPrefix(line, `restrict,command="sudo /usr/bin/provenum-collect" `)
	if !strings.Contains(got, "\n  "+pub+"\n") || !strings.Contains(got, line) || strings.Contains(got, "PRIVATE") {
		t.Errorf("ssh-key:\n%s", got)
	}
}

func TestHealthcheckCmd(t *testing.T) {
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" || r.Header.Get("Authorization") != "" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	defer srv.Close()
	cfg := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(cfg, []byte("listen: "+srv.Listener.Addr().String()+"\ndata_dir: /nonexistent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := runErr("healthcheck", "--config", cfg); err != nil || out != "ok\n" {
		t.Fatalf("healthy: %q %v", out, err)
	}
	status = http.StatusServiceUnavailable
	if _, err := runErr("healthcheck", "--config", cfg); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("unhealthy: %v", err)
	}
}

func TestHealthURL(t *testing.T) {
	for listen, want := range map[string]string{
		"0.0.0.0:8080":   "http://127.0.0.1:8080/healthz",
		":8080":          "http://127.0.0.1:8080/healthz",
		"[::]:8080":      "http://[::1]:8080/healthz",
		"127.0.0.1:9000": "http://127.0.0.1:9000/healthz",
	} {
		got, err := healthURL(config.Config{Listen: listen})
		if err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", listen, got, err, want)
		}
	}
	if got, _ := healthURL(config.Config{Listen: "0.0.0.0:8443", TLSCert: "c", TLSKey: "k"}); got != "https://127.0.0.1:8443/healthz" {
		t.Errorf("TLS: %s", got)
	}
}

func initResultForPrint() setup.Result {
	return setup.Result{AdminName: "admin", GeneratedPassword: "pw-secret", Token: "pvn_usr_secret",
		TokenScopes: []string{"admin", "plan", "read"}, MasterKey: setup.KeyFile, MasterKeyLocation: "/etc/provenum/key/master.key",
		AuthorizedKeys: `restrict,command="sudo /usr/bin/provenum-collect" ssh-ed25519 AAAA provenum`}
}
