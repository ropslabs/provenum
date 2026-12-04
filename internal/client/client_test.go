package client

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestDefaultPath(t *testing.T) {
	for want, e := range map[string]map[string]string{
		"/x/provenum/cli.yaml":             {"XDG_CONFIG_HOME": "/x", "HOME": "/h"},
		"/h/.config/provenum/cli.yaml":     {"HOME": "/h"},
		"/h/.config/provenum/cli.yaml#rel": {"XDG_CONFIG_HOME": "rel", "HOME": "/h"},
	} {
		got, err := DefaultPath(env(e))
		if err != nil || got != strings.TrimSuffix(want, "#rel") {
			t.Errorf("%v: %q %v", e, got, err)
		}
	}
	if _, err := DefaultPath(env(nil)); err == nil {
		t.Error("no home accepted")
	}
}

func TestLoadAndSave(t *testing.T) {
	p := filepath.Join(t.TempDir(), "provenum", "cli.yaml")
	var warns []string
	warn := func(s string) { warns = append(warns, s) }

	c, err := Load(p, env(nil), warn) // missing file: defaults
	if err != nil || c.Server != DefaultServer || c.Token != "" {
		t.Fatalf("%+v %v", c, err)
	}
	if err := Save(p, Config{Server: "https://prov.example:8443", Token: "pvn_usr_file"}); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("file mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(p)); fi.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %v", fi.Mode().Perm())
	}
	c, err = Load(p, env(nil), warn)
	if err != nil || c.Server != "https://prov.example:8443" || c.Token != "pvn_usr_file" || len(warns) != 0 {
		t.Fatalf("%+v %v %v", c, err, warns)
	}
	c, _ = Load(p, env(map[string]string{"PROVENUM_TOKEN": "pvn_usr_env", "PROVENUM_SERVER": "https://other"}), warn)
	if c.Token != "pvn_usr_env" || c.Server != "https://other" {
		t.Errorf("environment does not win: %+v", c)
	}

	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p, env(nil), warn); err != nil || len(warns) != 1 || !strings.Contains(warns[0], "chmod 600") {
		t.Errorf("open permissions: %v %v", err, warns)
	}
	if err := os.WriteFile(p, []byte("servr: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p, env(nil), warn); err == nil {
		t.Error("unknown key accepted")
	}
}

func TestNewRefusesPlainHTTPToRemote(t *testing.T) {
	for server, ok := range map[string]bool{
		"http://127.0.0.1:8080":   true,
		"http://localhost:8080":   true,
		"http://[::1]:8080":       true,
		"https://prov.example":    true,
		"https://10.0.0.5:8443":   true,
		"http://10.0.0.5:8080":    false,
		"http://192.168.1.2:8080": false,
		"http://prov.example":     false,
		"ftp://prov.example":      false,
		"prov.example:8080":       false,
	} {
		if _, err := New(Config{Server: server, Token: "t"}); (err == nil) != ok {
			t.Errorf("%s: %v", server, err)
		}
	}
}

func TestDo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer pvn_usr_good" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"missing, invalid, expired or revoked token"}`))
			return
		}
		if r.URL.Path == "/api/v1/broken" {
			http.Error(w, "proxy error", http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"token":{"name":"ci","kind":"user","scopes":["read"]},"user":{"name":"admin"}}`))
	}))
	defer srv.Close()
	ctx := context.Background()

	c, _ := New(Config{Server: srv.URL, Token: "pvn_usr_good"})
	who, err := c.WhoAmI(ctx)
	if err != nil || who.User.Name != "admin" || who.Token.Name != "ci" {
		t.Fatalf("%+v %v", who, err)
	}
	var apiErr *APIError
	if err := c.Do(ctx, http.MethodGet, "/api/v1/broken", nil, nil); !errors.As(err, &apiErr) || apiErr.Status != 502 || apiErr.Message != "proxy error" {
		t.Errorf("plain-text error: %v", err)
	}
	// A response over the limit fails as such, not as broken JSON.
	c.maxResponse = 10
	if _, err := c.WhoAmI(ctx); err == nil || !strings.Contains(err.Error(), "larger than 10 bytes") {
		t.Errorf("oversized response: %v", err)
	}
	c, _ = New(Config{Server: srv.URL, Token: "pvn_usr_bad"})
	if _, err := c.WhoAmI(ctx); !errors.As(err, &apiErr) || apiErr.Status != 401 || !strings.Contains(err.Error(), "revoked token") {
		t.Errorf("401: %v", err)
	}
	c, _ = New(Config{Server: srv.URL})
	if _, err := c.WhoAmI(ctx); !errors.Is(err, ErrNoToken) {
		t.Errorf("no token: %v", err)
	}
}
