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
	data := filepath.Join(t.TempDir(), "data")
	cfg := filepath.Join(t.TempDir(), "server.yaml")
	addr := freeAddr(t)
	if err := os.WriteFile(cfg, []byte("listen: "+addr+"\ndata_dir: "+data+"\n"), 0o600); err != nil {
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

	out := execute(t, "init", "--config", cfg, "--master-key", "file")
	token := regexp.MustCompile(`Admin token:\s+(prov_\S+)`).FindStringSubmatch(out)
	if token == nil || !strings.Contains(out, "Admin password:") || !strings.Contains(out, `restrict,command="sudo /usr/bin/provenum-collect" ssh-ed25519 `) {
		t.Fatalf("init output:\n%s", out)
	}

	second := newRootCmd()
	second.SetArgs([]string{"init", "--config", cfg})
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

	base := "http://" + addr
	var resp *http.Response
	for range 100 {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/healthz", nil)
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

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, base+"/api/v1/whoami", nil)
	req.Header.Set("Authorization", "Bearer "+token[1])
	resp, err := http.DefaultClient.Do(req)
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

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("server: %v\n%s", err, logs.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("server did not stop")
	}
	for _, want := range []string{"provenum server starting", "web UI is not included", "provenum server stopped"} {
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
