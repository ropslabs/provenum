// Package client is the CLI side of the Provenum API: where the server is,
// which token to send, and a small JSON client.
package client

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"
)

// DefaultServer is used when neither PROVENUM_SERVER nor cli.yaml names one.
const DefaultServer = "http://127.0.0.1:8080"

// Config is the CLI's connection to the server. It comes from
// ~/.config/provenum/cli.yaml (created with mode 0600 by `provenum login`)
// and the environment variables PROVENUM_SERVER and PROVENUM_TOKEN, which
// win over the file.
type Config struct {
	Server string `yaml:"server"`
	Token  string `yaml:"token,omitempty"`
	// CAFile verifies a server certificate from a private CA.
	CAFile string `yaml:"ca_file,omitempty"`
}

// DefaultPath returns $XDG_CONFIG_HOME/provenum/cli.yaml, or
// $HOME/.config/provenum/cli.yaml.
func DefaultPath(env func(string) string) (string, error) {
	if d := env("XDG_CONFIG_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "provenum", "cli.yaml"), nil
	}
	if h := env("HOME"); filepath.IsAbs(h) {
		return filepath.Join(h, ".config", "provenum", "cli.yaml"), nil
	}
	return "", errors.New("neither XDG_CONFIG_HOME nor HOME is set; set PROVENUM_SERVER and PROVENUM_TOKEN")
}

// Load reads the file at path (a missing file is fine) and applies the
// environment. warn receives a warning if the file is readable or writable
// by group or others: it holds a token.
func Load(path string, env func(string) string, warn func(string)) (Config, error) {
	c := Config{}
	if path != "" {
		b, err := os.ReadFile(path)
		switch {
		case err == nil:
			if fi, err := os.Stat(path); err == nil && fi.Mode().Perm()&0o077 != 0 {
				warn(fmt.Sprintf("%s has mode %04o but holds a token; restrict it with chmod 600", path, fi.Mode().Perm()))
			}
			dec := yaml.NewDecoder(bytes.NewReader(b))
			dec.KnownFields(true)
			if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
				return Config{}, fmt.Errorf("%s: %w", path, err)
			}
		case errors.Is(err, os.ErrNotExist):
		default:
			return Config{}, fmt.Errorf("CLI configuration: %w", err)
		}
	}
	if v := env("PROVENUM_SERVER"); v != "" {
		c.Server = v
	}
	if v := env("PROVENUM_TOKEN"); v != "" {
		c.Token = v
	}
	if c.Server == "" {
		c.Server = DefaultServer
	}
	return c, nil
}

// Save writes c to path with mode 0600 (directory 0700), replacing the file
// atomically.
func Save(path string, c Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create %s: %w", filepath.Dir(path), err)
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		return fmt.Errorf("encode CLI configuration: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".cli-*.yaml")
	if err != nil {
		return fmt.Errorf("write CLI configuration: %w", err)
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }() // no-op after the rename
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		return fmt.Errorf("write CLI configuration: %w", err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("write CLI configuration: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("write CLI configuration: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("write CLI configuration: %w", err)
	}
	return nil
}
