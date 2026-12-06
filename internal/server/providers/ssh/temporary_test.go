package ssh

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

// localShell runs exec requests with the local sh, as the SSH user would:
// HOME is a temporary directory and fake sudo/uname come first in PATH.
func localShell(t *testing.T, home, machine string) func(string, io.Reader, io.Writer, io.Writer) uint32 {
	t.Helper()
	fake := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(fake, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write("sudo", "[ \"$1\" = -n ] && shift\nexec \"$@\"\n")
	write("uname", "echo "+machine+"\n")
	return func(cmd string, stdin io.Reader, stdout, stderr io.Writer) uint32 {
		c := exec.CommandContext(context.Background(), "sh", "-c", cmd)
		c.Env = []string{"HOME=" + home, "PATH=" + fake + ":/usr/bin:/bin"}
		c.Stdin, c.Stdout, c.Stderr = stdin, stdout, stderr
		if err := c.Run(); err != nil {
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				return uint32(ee.ExitCode())
			}
			return 255
		}
		return 0
	}
}

// fakeCollectors writes a collectors directory whose "binaries" are shell
// scripts printing a snapshot.
func fakeCollectors(t *testing.T, script string) string {
	t.Helper()
	dir := t.TempDir()
	var sums []string
	for _, arch := range []string{"amd64", "arm64"} {
		body := []byte("#!/bin/sh\n" + script)
		if err := os.WriteFile(filepath.Join(dir, "provenum-collect-linux-"+arch), body, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		sums = append(sums, hex.EncodeToString(sum[:])+"  provenum-collect-linux-"+arch)
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(strings.Join(sums, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func leftovers(t *testing.T, home string) []string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(home, "provenum-collect.*"))
	return m
}

func TestTemporaryCopiesRunsAndRemoves(t *testing.T) {
	host, client := signer(t, "ed25519"), signer(t, "ed25519")
	d := startSSHD(t, []gossh.Signer{host}, client.PublicKey())
	home := t.TempDir()
	d.exec = localShell(t, home, "aarch64")
	bins, err := LoadBinaries(fakeCollectors(t, "echo '"+snapshot+"'\n"))
	if err != nil {
		t.Fatal(err)
	}
	res, err := Collector{Signer: client, Binaries: bins}.Temporary(context.Background(), target(d, host.PublicKey()))
	if err != nil {
		t.Fatalf("%v (stderr %q)", err, res.Stderr)
	}
	if string(res.Snapshot) != snapshot+"\n" {
		t.Errorf("snapshot %q", res.Snapshot)
	}
	if l := leftovers(t, home); len(l) != 0 {
		t.Errorf("left on the host: %v", l)
	}
	if len(d.commands) != 2 || d.commands[0] != "uname -m" || !strings.Contains(d.commands[1], "sha256sum -c") {
		t.Errorf("commands: %q", d.commands)
	}
}

func TestTemporaryFailures(t *testing.T) {
	host, client := signer(t, "ed25519"), signer(t, "ed25519")
	good := fakeCollectors(t, "echo '"+snapshot+"'\n")
	for name, tt := range map[string]struct {
		machine string
		script  string // collector body; "" = good
		tamper  bool   // change the binary after loading: the host-side check fails
		tempDir string
		want    string
	}{
		"unknown arch":    {machine: "mips64", want: "no collector for this architecture"},
		"checksum":        {machine: "x86_64", tamper: true, want: "SHA-256 check"},
		"collector fails": {machine: "x86_64", script: "echo boom >&2\nexit 3\n", want: "exited with status 3"},
		"not executable": {machine: "x86_64", script: "echo 'sudo: unable to execute /x: Permission denied' >&2\nexit 1\n",
			want: "(mounted noexec?): set ssh_temp_dir in server.yaml to a directory on the host where files may be executed (sudo: unable to execute /x: Permission denied)"},
		"bad temp dir": {machine: "x86_64", tempDir: "/proc/provenum-cannot-exist", want: "private directory"},
	} {
		t.Run(name, func(t *testing.T) {
			d := startSSHD(t, []gossh.Signer{host}, client.PublicKey())
			home := t.TempDir()
			d.exec = localShell(t, home, tt.machine)
			dir := good
			if tt.script != "" {
				dir = fakeCollectors(t, tt.script)
			}
			if tt.tamper {
				dir = fakeCollectors(t, "echo '"+snapshot+"'\n")
			}
			bins, err := LoadBinaries(dir)
			if err != nil {
				t.Fatal(err)
			}
			if tt.tamper {
				if err := os.WriteFile(filepath.Join(dir, "provenum-collect-linux-amd64"), []byte("#!/bin/sh\necho evil\n#pad to size.............."), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			_, err = Collector{Signer: client, Binaries: bins, TempDir: tt.tempDir}.Temporary(context.Background(), target(d, host.PublicKey()))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("got %v, want %q", err, tt.want)
			}
			// The caller reports errors per host: the name must not be repeated.
			if err != nil && strings.Contains(err.Error(), "web-01") {
				t.Errorf("error names the host: %v", err)
			}
			if l := leftovers(t, home); len(l) != 0 {
				t.Errorf("left on the host: %v", l)
			}
		})
	}
}

func TestLoadBinaries(t *testing.T) {
	dir := fakeCollectors(t, "exit 0\n")
	b, err := LoadBinaries(dir)
	if err != nil || len(b.Arches()) != 2 {
		t.Fatalf("%v %v", b, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "provenum-collect-linux-arm64"), []byte("changed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadBinaries(dir); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Errorf("tampered collector accepted: %v", err)
	}
	if _, err := LoadBinaries(t.TempDir()); err == nil {
		t.Error("missing SHA256SUMS accepted")
	}
	if _, err := (Collector{}).Temporary(context.Background(), Target{Name: "x"}); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Errorf("no binaries: %v", err)
	}
	if _, err := shellQuote("/x'y"); err == nil {
		t.Error("quote in temp dir accepted")
	}
}
