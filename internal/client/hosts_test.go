package client

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/ropslabs/provenum/internal/server/api"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
)

func key(t *testing.T) gossh.PublicKey {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	k, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func offered(name, addr string, port int, keys ...gossh.PublicKey) api.HostInfo {
	h := api.HostInfo{Name: name, Address: addr, Port: port}
	for _, k := range keys {
		h.OfferedKeys = append(h.OfferedKeys, api.HostKeyInfo{Type: k.Type(), Fingerprint: sshprov.Fingerprint(k), Key: sshprov.FormatKey(k)})
	}
	return h
}

func TestKnownHostsMatch(t *testing.T) {
	web, db, hashed, other, alt, revoked := key(t), key(t), key(t), key(t), key(t), key(t)
	lines := []string{
		knownhosts.Line([]string{"web-01.example"}, web),
		knownhosts.Line([]string{"[192.0.2.20]:2222"}, db),
		knownhosts.Line([]string{knownhosts.HashHostname("secret-01.example")}, hashed),
		knownhosts.Line([]string{"changed-01.example"}, other),
		"@revoked * " + sshprov.FormatKey(revoked),
	}
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	kh, err := LoadKnownHosts(p)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		host    api.HostInfo
		want    string
		wantErr error
		errText string
	}{
		"by name":          {host: offered("web-01.example", "192.0.2.10", 22, web), want: sshprov.Fingerprint(web)},
		"by address+port":  {host: offered("db-01", "192.0.2.20", 2222, alt, db), want: sshprov.Fingerprint(db)},
		"other port":       {host: offered("db-01", "192.0.2.20", 22, db)},
		"hashed":           {host: offered("secret-01.example", "192.0.2.30", 22, hashed), want: sshprov.Fingerprint(hashed)},
		"unknown":          {host: offered("new-01", "192.0.2.40", 22, alt)},
		"conflict":         {host: offered("changed-01.example", "192.0.2.50", 22, alt), wantErr: ErrKnownHostsConflict},
		"revoked":          {host: offered("x", "192.0.2.60", 22, revoked), errText: "revoked"},
		"second key known": {host: offered("web-01.example", "192.0.2.10", 22, alt, web), want: sshprov.Fingerprint(web)},
	} {
		got, err := kh.Match(tt.host)
		switch {
		case tt.wantErr != nil:
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("%s: %v", name, err)
			}
		case tt.errText != "":
			if err == nil || !strings.Contains(err.Error(), tt.errText) {
				t.Errorf("%s: %v", name, err)
			}
		case err != nil || got != tt.want:
			t.Errorf("%s: %q %v, want %q", name, got, err, tt.want)
		}
	}
}
