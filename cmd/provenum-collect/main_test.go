package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func execute(t *testing.T, wantCode int, args ...string) (stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := run(context.Background(), args, &out, &errOut, true); code != wantCode {
		t.Fatalf("provenum-collect %v: exit %d, want %d\nstderr: %s", args, code, wantCode, errOut.String())
	}
	return out.String(), errOut.String()
}

func TestVersion(t *testing.T) {
	out, _ := execute(t, 0, "-version")
	for _, want := range []string{"provenum-collect ", "commit:", "built:"} {
		if !strings.Contains(out, want) {
			t.Errorf("version output missing %q:\n%s", want, out)
		}
	}
	var v map[string]string
	out, _ = execute(t, 0, "--version", "--json")
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, k := range []string{"version", "commit", "date", "go_version", "platform"} {
		if v[k] == "" {
			t.Errorf("missing key %q in %v", k, v)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	// The forced command and the sudoers rule allow no arguments; the binary
	// rejects stray ones too instead of ignoring them.
	_, stderr := execute(t, 2, "collect")
	if !strings.Contains(stderr, "takes no arguments") {
		t.Errorf("stderr: %s", stderr)
	}
	execute(t, 2, "--no-such-flag")
	execute(t, 2, "--container-budget-mib", "0")
	_, stderr = execute(t, 0, "-h")
	if !strings.Contains(stderr, "Usage: provenum-collect") || !strings.Contains(stderr, "-container-budget-mib") {
		t.Errorf("help: %s", stderr)
	}
}

func TestCollectAgainstFixtureRoot(t *testing.T) {
	proc := t.TempDir() // empty procfs: kernel fails, procmaps finds no processes
	out, stderr := execute(t, 0, "--pretty",
		"--root", "../../testdata/rootfs/debian-12",
		"--proc", proc,
		"--docker-socket", proc+"/none.sock",
		"--podman-socket", proc+"/none.sock",
		"--timeout", "30s")
	if stderr != "" {
		t.Errorf("unexpected stderr: %s", stderr)
	}
	if !strings.Contains(out, "\n  \"schema\": 1,") {
		t.Fatalf("expected indented JSON:\n%.300s", out)
	}
	var s struct {
		Schema int `json:"schema"`
		Agent  struct {
			Name string `json:"name"`
		} `json:"agent"`
		Collectors []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"collectors"`
		Packages []json.RawMessage `json:"packages"`
		Units    []json.RawMessage `json:"units"`
		Runtime  *struct {
			MaxRSSKB int64 `json:"max_rss_kb"`
		} `json:"runtime"`
	}
	if err := json.Unmarshal([]byte(out), &s); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if s.Agent.Name != "provenum-collect" {
		t.Errorf("agent.name %q", s.Agent.Name)
	}
	got := map[string]string{}
	for _, c := range s.Collectors {
		got[c.Name] = c.Status
	}
	want := map[string]string{
		"dpkg": "ok", "dpkgfiles": "ok", "aptsources": "ok", "osrelease": "ok",
		"kernel": "failed", "systemd": "unsupported", "containers.docker": "skipped",
		"containers.podman": "skipped", "containerpkgs": "skipped", "procmaps": "ok",
		"privileged": "ok",
	}
	for name, st := range want {
		if got[name] != st {
			t.Errorf("%s: %s, want %s", name, got[name], st)
		}
	}
	if s.Runtime == nil || s.Runtime.MaxRSSKB <= 0 {
		t.Errorf("runtime.max_rss_kb missing: %+v", s.Runtime)
	}
	if len(s.Packages) != 133 || s.Units != nil {
		t.Errorf("packages %d, units %v", len(s.Packages), s.Units)
	}
}

func TestCollectBadRoot(t *testing.T) {
	_, stderr := execute(t, 1, "--root", "/nonexistent-provenum-root")
	if !strings.Contains(stderr, "Error:") {
		t.Errorf("stderr: %s", stderr)
	}
}

func TestNotRootWarns(t *testing.T) {
	var out, errOut bytes.Buffer
	proc := t.TempDir()
	code := run(context.Background(), []string{"--root", "../../testdata/rootfs/debian-12", "--proc", proc,
		"--docker-socket", proc + "/none.sock", "--podman-socket", proc + "/none.sock"}, &out, &errOut, false)
	if code != 0 || !strings.Contains(errOut.String(), "not running as root") {
		t.Fatalf("exit %d, stderr %s", code, errOut.String())
	}
	if strings.Contains(out.String(), "not running as root") {
		t.Error("warnings must never go into the JSON on stdout")
	}
}
