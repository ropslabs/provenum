package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/web"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// End to end: init a data directory, start the server, use the printed
// token, stop the server with a cancelled context (as on SIGTERM).
func TestInitThenServe(t *testing.T) {
	base := t.TempDir()
	data := filepath.Join(base, "data")
	keyFile := filepath.Join(base, "etc", "master.key")
	credsFile := filepath.Join(base, "init-credentials.txt")
	cfg := filepath.Join(base, "server.yaml")
	addr := freeAddr(t)
	if err := os.WriteFile(cfg, []byte("listen: "+addr+"\ndata_dir: "+data+"\nmaster_key_file: "+keyFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CREDENTIALS_DIRECTORY", "")

	// The server refuses to start before init.
	cmd := newRootCmd()
	cmd.SetArgs([]string{"server", "--config", cfg})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "provenum init") {
		t.Fatalf("server before init: %v", err)
	}

	out := execute(t, "init", "--config", cfg, "--master-key", "file", "--credentials-file", credsFile)
	creds, err := os.ReadFile(credsFile)
	if err != nil {
		t.Fatal(err)
	}
	token := regexp.MustCompile(`admin_token: (\S+)`).FindStringSubmatch(string(creds))
	password := regexp.MustCompile(`admin_password: (\S+)`).FindStringSubmatch(string(creds))
	if token == nil || password == nil {
		t.Fatalf("credentials file:\n%s", creds)
	}
	// The token alone, next to the credentials file, for login < FILE.
	tokenFile := filepath.Join(filepath.Dir(credsFile), "provenum-init-token.txt")
	if b, err := os.ReadFile(tokenFile); err != nil || string(b) != token[1]+"\n" {
		t.Errorf("token file %s: want only the token, err %v", tokenFile, err)
	}
	if !strings.Contains(out, tokenFile) {
		t.Errorf("init output does not name the token file:\n%s", out)
	}
	// Not a terminal: the output names the file but carries no secret.
	if !strings.Contains(out, credsFile) || !strings.Contains(out, keyFile) || !strings.Contains(out, `restrict,command="sudo /usr/bin/provenum-collect" ssh-ed25519 `) {
		t.Fatalf("init output:\n%s", out)
	}
	if strings.Contains(out, token[1]) || strings.Contains(out, password[1]) {
		t.Fatalf("secret printed to a non-terminal:\n%s", out)
	}

	second := newRootCmd()
	second.SetArgs([]string{"init", "--config", cfg, "--credentials-file", filepath.Join(base, "other.txt")})
	second.SetOut(io.Discard)
	second.SetErr(io.Discard)
	if err := second.Execute(); err == nil || !strings.Contains(err.Error(), "already initialised") {
		t.Fatalf("second init: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := newRootCmd()
	var logs bytes.Buffer
	srv.SetArgs([]string{"server", "--config", cfg})
	srv.SetOut(io.Discard)
	srv.SetErr(&logs)
	done := make(chan error, 1)
	go func() { done <- srv.ExecuteContext(ctx) }()

	url := "http://" + addr
	var resp *http.Response
	for range 100 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url+"/healthz", nil)
		var err error
		if resp, err = http.DefaultClient.Do(req); err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if resp == nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz: %v\n%s", resp, logs.String())
	}
	_ = resp.Body.Close()

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url+"/api/v1/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+token[1])
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var who struct {
		User struct {
			Name string `json:"name"`
		} `json:"user"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&who)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || who.User.Name != "admin" {
		t.Fatalf("whoami: %d %v", resp.StatusCode, who)
	}

	// The CLI: login stores server and token in a 0600 file, whoami uses it.
	cfgHome := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", cfgHome)
	t.Setenv("PROVENUM_TOKEN", "")
	t.Setenv("PROVENUM_SERVER", "")
	out = executeIn(t, token[1]+"\n", "login", "--server", url)
	cliYAML := filepath.Join(cfgHome, "provenum", "cli.yaml")
	if !strings.Contains(out, "as admin (token bootstrap)") || !strings.Contains(out, cliYAML) {
		t.Errorf("login: %s", out)
	}
	if fi, err := os.Stat(cliYAML); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("cli.yaml: %v %v", fi, err)
	}
	if out := execute(t, "whoami"); !strings.Contains(out, "admin (token bootstrap), user token, scopes admin, plan, read at "+url) {
		t.Errorf("whoami: %s", out)
	}
	// --ca-file is stored (absolute) and used: a file without certificates fails.
	notPEM := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(notPEM, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	caCmd := newRootCmd()
	caCmd.SetIn(strings.NewReader(token[1] + "\n"))
	caCmd.SetOut(io.Discard)
	caCmd.SetErr(io.Discard)
	caCmd.SetArgs([]string{"login", "--server", url, "--ca-file", notPEM})
	if err := caCmd.Execute(); err == nil || !strings.Contains(err.Error(), "no PEM certificates") {
		t.Errorf("login with a bad CA file: %v", err)
	}
	bad := newRootCmd()
	last := map[bool]string{true: "b", false: "a"}[strings.HasSuffix(token[1], "a")]
	bad.SetIn(strings.NewReader(token[1][:len(token[1])-1] + last + "\n"))
	bad.SetOut(io.Discard)
	bad.SetErr(io.Discard)
	bad.SetArgs([]string{"login", "--server", url})
	if err := bad.Execute(); err == nil || !strings.Contains(err.Error(), "not a Provenum API token") {
		t.Errorf("login with a mistyped token: %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server: %v\n%s", err, logs.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("server did not stop")
	}
	// Whether this test binary embeds the web UI depends on make web.
	uiLine := "web UI is not included"
	if web.UI() != nil {
		uiLine = `msg="web UI"`
	}
	for _, want := range []string{"provenum server starting", uiLine, "provenum server stopped"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log lacks %q:\n%s", want, logs.String())
		}
	}
	if strings.Contains(logs.String(), token[1]) {
		t.Error("token in the server log")
	}
}

func TestServerRefusesPublicPlainHTTP(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "server.yaml")
	if err := os.WriteFile(cfg, []byte("listen: 0.0.0.0:8080\ndata_dir: /nonexistent\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := newRootCmd()
	cmd.SetArgs([]string{"server", "--config", cfg})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "not a loopback address") {
		t.Fatalf("got %v", err)
	}
}

func TestInitRefusesKeyInDataDir(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	cmd := newRootCmd()
	cmd.SetArgs([]string{"init", "--config", "/dev/null", "--data-dir", data, "--master-key", "file",
		"--master-key-file", filepath.Join(data, "master.key"), "--credentials-file", filepath.Join(t.TempDir(), "c.txt")})
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	if err := cmd.Execute(); err == nil || !strings.Contains(err.Error(), "inside the data directory") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Error("data directory created although the key location was refused")
	}
}

func TestPromptPassword(t *testing.T) {
	answers := func(a ...string) func() ([]byte, error) {
		return func() ([]byte, error) {
			if len(a) == 0 {
				return nil, io.EOF
			}
			s := a[0]
			a = a[1:]
			return []byte(s), nil
		}
	}
	var w bytes.Buffer
	pw, err := promptPassword(&w, answers("correct horse battery", "correct horse battery"))
	if err != nil || pw != "correct horse battery" {
		t.Fatalf("%q %v", pw, err)
	}
	if strings.Contains(w.String(), pw) {
		t.Error("password echoed")
	}
	for name, a := range map[string][]string{
		"mismatch": {"correct horse battery", "correct horse batterz"},
		"short":    {"short"},
		"eof":      {},
	} {
		if _, err := promptPassword(io.Discard, answers(a...)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
