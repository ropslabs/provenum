//go:build integration

package integration

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/hostsetup"
)

// TestWebUIAddHost runs the browser tests of "Add host" (web/e2e, Playwright,
// Chromium) against a real server (the binary, with the built web UI) and a
// real Debian container as the target: the setup command is read from the
// page and run in the container, what it prints is pasted back, the server
// scans the container over SSH. Where a point of the plan is tested is in
// web/e2e/addhost.spec.mjs.
//
// It needs the web UI built (make web), the packages (make debs), Docker, and
// Chromium for Playwright (cd web && npx playwright install chromium). In CI
// (CI is set) a missing one is a failure, not a skip.
func TestWebUIAddHost(t *testing.T) {
	skip := func(why string) {
		t.Helper()
		if os.Getenv("CI") != "" {
			t.Fatal(why)
		}
		t.Skip(why)
	}
	if _, err := exec.LookPath("docker"); err != nil {
		skip("docker not available")
	}
	if _, err := exec.LookPath("npx"); err != nil {
		skip("npx not available")
	}
	webDir, err := filepath.Abs(filepath.Join("..", "..", "web"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(webDir, "dist", "index.html")); err != nil {
		skip("the web UI is not built (make web)")
	}
	if _, err := os.Stat(filepath.Join(webDir, "node_modules", "@playwright", "test")); err != nil {
		skip("Playwright is not installed (cd web && npm ci && npx playwright install chromium)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Minute)
	defer cancel()
	_ = packageDir(t) // fails with a hint if make debs was not run

	// The server's files in a directory of their own, closed to others (the
	// master key's directory must be); the binary and the logs beside it.
	tmp := t.TempDir()
	keys := filepath.Join(tmp, "keys")
	if err := os.Mkdir(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	server := filepath.Join(tmp, "provenum")
	build := exec.CommandContext(ctx, "go", "build", "-o", server, "../../cmd/provenum")
	build.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build the server: %v\n%s", err, out)
	}

	// The server: its own data directory and master key, the admin's
	// password from a file of its own (nothing is printed), feeds offline
	// (no network, no data: what the page must say about that), scans only
	// on request.
	secret := make([]byte, 18)
	if _, err := rand.Read(secret); err != nil {
		t.Fatal(err)
	}
	pwFile := filepath.Join(tmp, "admin-password")
	if err := os.WriteFile(pwFile, []byte(hex.EncodeToString(secret)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	listen := freeAddr(t)
	config := filepath.Join(tmp, "server.yaml")
	cfg := fmt.Sprintf("listen: %s\ndata_dir: %s\nmaster_key_file: %s\ninsecure_http: true\nscan_interval: 0s\nfeeds:\n  offline: true\n",
		listen, filepath.Join(tmp, "data"), filepath.Join(keys, "master.key"))
	if err := os.WriteFile(config, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(ctx, server, "init", "--config", config, "--master-key", "file", "--admin-password-file", pwFile,
		"--credentials-file", filepath.Join(tmp, "credentials"), "--token-file", filepath.Join(tmp, "token")).CombinedOutput(); err != nil {
		t.Fatalf("init: %v\n%s", err, out)
	}
	srv := exec.CommandContext(ctx, server, "server", "--config", config)
	srvLog, err := os.Create(filepath.Join(tmp, "server.log"))
	if err != nil {
		t.Fatal(err)
	}
	srv.Stdout, srv.Stderr = srvLog, srvLog
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = srv.Process.Kill()
		_, _ = srv.Process.Wait()
		if t.Failed() {
			log, _ := os.ReadFile(srvLog.Name())
			t.Logf("server log:\n%s", log)
		}
	})
	url := "http://" + listen
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/healthz", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("the server did not come up")
		}
	}

	// The target: Debian 12 with sshd, sudo, the package and an admin user
	// with sudo, as an operator has a host before "Add host".
	id, host, port := startImage(ctx, t, "debian:12", setupTarget)
	waitForKeys(ctx, t, id, hostsetup.User, host, port)

	env := append(os.Environ(),
		"PROVENUM_E2E_URL="+url,
		"PROVENUM_E2E_PASSWORD_FILE="+pwFile,
		"PROVENUM_E2E_CONTAINER="+id,
		"PROVENUM_E2E_ADDRESS="+host,
		"PROVENUM_E2E_PORT="+strconv.Itoa(port),
		"PROVENUM_E2E_DEAD_PORT="+strconv.Itoa(deadPort(t)),
	)
	// PROVENUM_E2E_SHOTS (outside the repository) keeps screenshots of the run.
	cmd := exec.CommandContext(ctx, "npx", "playwright", "test")
	cmd.Dir, cmd.Env = webDir, env
	out, err := cmd.CombinedOutput()
	t.Logf("playwright:\n%s", out)
	if err != nil {
		t.Fatalf("playwright: %v", err)
	}
}

// freeAddr returns a loopback address with a free port.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().String()
}

// deadPort returns a loopback port nothing listens on.
func deadPort(t *testing.T) int {
	t.Helper()
	_, p, err := net.SplitHostPort(freeAddr(t))
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		t.Fatal(err)
	}
	return n
}
