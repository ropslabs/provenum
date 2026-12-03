package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/auth"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/store"
)

type tableKeys map[string][]gossh.PublicKey

func (k tableKeys) Scan(_ context.Context, _, address string, _ int) ([]gossh.PublicKey, error) {
	if keys, ok := k[address]; ok {
		return keys, nil
	}
	return nil, errors.New("unreachable: connection refused")
}

func edKey(t *testing.T) gossh.PublicKey {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// startAPI runs the API in-process and points the CLI at it.
func startAPI(t *testing.T, keys tableKeys) *store.SQLite {
	t.Helper()
	ctx := context.Background()
	st, err := store.OpenSQLite(ctx, filepath.Join(t.TempDir(), "p.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Now()
	tok, secret, err := auth.NewToken(auth.NewTokenRequest{Name: "bootstrap", Kind: store.TokenUser, UserID: "u1",
		Scopes: []auth.Scope{auth.ScopeRead, auth.ScopePlan, auth.ScopeAdmin}}, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Bootstrap(ctx, store.Bootstrap{
		Admin: store.User{ID: "u1", Name: "admin", PasswordHash: "x", IsAdmin: true, CreatedAt: now}, Token: tok,
		SSHKey: store.SSHKey{ID: "k", Name: "default", PublicKey: "ssh-ed25519 AAAA", PrivateEnc: []byte{1}, CreatedAt: now},
	}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(api.New(st, slog.New(slog.NewTextHandler(io.Discard, nil)), api.Options{Keys: keys}).Handler())
	t.Cleanup(srv.Close)
	t.Setenv("PROVENUM_SERVER", srv.URL)
	t.Setenv("PROVENUM_TOKEN", secret)
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	return st
}

func cli(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := newRootCmd()
	cmd.SetIn(strings.NewReader(stdin))
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&out)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return out.String(), err
}

func TestHostsAddListRemove(t *testing.T) {
	web, db := edKey(t), edKey(t)
	startAPI(t, tableKeys{"192.0.2.10": {web}, "db-01": {db}})

	// Not a terminal and no known_hosts: stays pending, prints how to confirm.
	out, err := cli(t, "", "hosts", "add", "web-01", "--address", "192.0.2.10", "--label", "web")
	if err != nil || !strings.Contains(out, sshprov.Fingerprint(web)) || !strings.Contains(out, "confirm-key web-01 --fingerprint") {
		t.Fatalf("add: %v\n%s", err, out)
	}
	out, err = cli(t, "", "hosts", "confirm-key", "web-01", "--fingerprint", sshprov.Fingerprint(web))
	if err != nil || !strings.Contains(out, "Host key confirmed: "+sshprov.Fingerprint(web)) {
		t.Fatalf("confirm-key: %v\n%s", err, out)
	}

	// With a known_hosts file that lists the key: confirmed right away.
	kh := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(kh, []byte(knownhosts.Line([]string{"db-01"}, db)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = cli(t, "", "hosts", "add", "db-01", "--port", "22", "--known-hosts", kh)
	if err != nil || !strings.Contains(out, "Host key confirmed: "+sshprov.Fingerprint(db)) {
		t.Fatalf("add with known_hosts: %v\n%s", err, out)
	}

	// Unreachable: added, pending, with the reason.
	out, err = cli(t, "", "hosts", "add", "gone-01")
	if err != nil || !strings.Contains(out, "could not be reached") {
		t.Fatalf("add unreachable: %v\n%s", err, out)
	}
	// A wrong fingerprint stores nothing.
	if out, err := cli(t, "", "hosts", "add", "web-02", "--address", "192.0.2.10", "--fingerprint", sshprov.Fingerprint(db)); err == nil {
		t.Fatalf("wrong fingerprint accepted:\n%s", out)
	}

	out, err = cli(t, "", "hosts", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"db-01:22", "confirmed", "gone-01:22", "pending_host_key", "192.0.2.10:22", "web"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "web-02") {
		t.Error("host with a wrong fingerprint was stored")
	}
	if out, err := cli(t, "", "hosts", "remove", "gone-01"); err != nil || !strings.Contains(out, "Removed gone-01") {
		t.Fatalf("remove: %v %s", err, out)
	}
	if _, err := cli(t, "", "hosts", "remove", "gone-01"); err == nil || !strings.Contains(err.Error(), "no host named") {
		t.Errorf("remove twice: %v", err)
	}
}

func TestAskTrust(t *testing.T) {
	k := edKey(t)
	h := api.HostInfo{Name: "web-01", Address: "192.0.2.10", Port: 22, OfferedKeys: []api.HostKeyInfo{{Type: k.Type(), Fingerprint: sshprov.Fingerprint(k)}}}
	for answer, want := range map[string]bool{"y\n": true, "yes\n": true, "Y\n": true, "\n": false, "n\n": false, "": false, "yess\n": false} {
		var w bytes.Buffer
		got, err := askTrust(strings.NewReader(answer), &w, h)
		if err != nil || got != want {
			t.Errorf("%q: %v %v", answer, got, err)
		}
		if !strings.Contains(w.String(), "ssh_host_ed25519_key.pub") || !strings.Contains(w.String(), sshprov.Fingerprint(k)) {
			t.Errorf("prompt:\n%s", w.String())
		}
	}
}

func TestHostsImport(t *testing.T) {
	keys := tableKeys{}
	known := map[string]gossh.PublicKey{}
	ports := map[string]string{"192.0.2.5": "22", "web01.example.com": "22022", "web02.example.com": "22022", "192.0.2.40": "2222", "db-a.example.com": "22", "192.0.2.61": "2200"}
	for addr := range ports {
		k := edKey(t)
		keys[addr] = []gossh.PublicKey{k}
		known[addr] = k
	}
	// web03 and db-b are unreachable; db-a is listed in known_hosts with another key.
	var lines []string
	for addr, k := range known {
		switch addr {
		case "db-a.example.com":
			lines = append(lines, knownhosts.Line([]string{hostPort(addr, ports[addr])}, edKey(t)))
		case "web02.example.com":
			// not in known_hosts: stays pending
		default:
			// with the port, as OpenSSH writes it ("[192.0.2.40]:2222")
			lines = append(lines, knownhosts.Line([]string{hostPort(addr, ports[addr])}, k))
		}
	}
	kh := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(kh, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	st := startAPI(t, keys)
	inv := filepath.Join("..", "..", "testdata", "ansible", "inventory.ini")

	out, err := cli(t, "", "hosts", "import", "--ansible", inv, "--known-hosts", kh)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{
		"Imported 8 hosts", "8 created",
		"Host keys: 4 confirmed, 2 pending, 2 unreachable.",
		"unreachable  db-b.example.com", "unreachable  web03.example.com",
		"pending      web02.example.com",
		"warning: db-a.example.com: known_hosts lists other keys",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	h, err := st.HostByName(context.Background(), "web-canary.example.com")
	if err != nil || h.Address != "192.0.2.40" || h.Port != 2222 || h.User != "provenum" || strings.Join(h.Labels, ",") != "prod,web" || h.KeyStatus != store.KeyConfirmed {
		t.Errorf("web-canary: %+v %v", h, err)
	}

	// Again with --ansible-user: users change, keys stay confirmed.
	out, err = cli(t, "", "hosts", "import", "--ansible", inv, "--ansible-user")
	if err != nil || !strings.Contains(out, "8 updated") {
		t.Fatalf("re-import: %v\n%s", err, out)
	}
	h, _ = st.HostByName(context.Background(), "web-canary.example.com")
	if h.User != "webadmin" || h.KeyStatus != store.KeyConfirmed {
		t.Errorf("after re-import: %+v", h)
	}
}

// hostPort is the known_hosts form of a host: "name" for port 22,
// "[name]:port" otherwise.
func hostPort(addr, port string) string {
	if port == "22" {
		return addr
	}
	return "[" + addr + "]:" + port
}
