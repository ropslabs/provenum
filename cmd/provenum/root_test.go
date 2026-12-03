package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func execute(t *testing.T, args ...string) string {
	t.Helper()
	cmd := newRootCmd()
	var out, stderr bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetErr(&stderr) // warnings go to stderr, never into the JSON on stdout
	cmd.SetArgs(args)
	if err := cmd.Execute(); err != nil {
		t.Fatalf("provenum %v: %v", args, err)
	}
	return out.String()
}

func TestVersionCmd(t *testing.T) {
	out := execute(t, "version")
	for _, want := range []string{"provenum ", "commit:", "built:"} {
		if !strings.Contains(out, want) {
			t.Errorf("version output missing %q:\n%s", want, out)
		}
	}
}

func TestVersionCmdJSON(t *testing.T) {
	var v map[string]string
	if err := json.Unmarshal([]byte(execute(t, "version", "--json")), &v); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	for _, k := range []string{"version", "commit", "date", "go_version", "platform"} {
		if v[k] == "" {
			t.Errorf("missing key %q in %v", k, v)
		}
	}
}

func TestCollectCmdAgainstFixtureRoot(t *testing.T) {
	proc := t.TempDir() // empty procfs: kernel fails, procmaps finds no processes
	out := execute(t, "collect", "--pretty",
		"--root", "../../testdata/rootfs/debian-12",
		"--proc", proc,
		"--docker-socket", proc+"/none.sock",
		"--podman-socket", proc+"/none.sock",
		"--timeout", "30s")
	if !strings.Contains(out, "\n  \"schema\": 1,") {
		t.Fatalf("expected indented JSON:\n%.300s", out)
	}
	var s struct {
		Schema     int `json:"schema"`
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
	got := map[string]string{}
	for _, c := range s.Collectors {
		got[c.Name] = c.Status
	}
	want := map[string]string{
		"dpkg": "ok", "dpkgfiles": "ok", "aptsources": "ok", "osrelease": "ok",
		"kernel": "failed", "systemd": "unsupported", "containers.docker": "skipped",
		"containers.podman": "skipped", "containerpkgs": "skipped", "procmaps": "ok",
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

func TestCollectCmdBadRoot(t *testing.T) {
	cmd := newRootCmd()
	cmd.SetArgs([]string{"collect", "--root", "/nonexistent-provenum-root"})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	if err := cmd.Execute(); err == nil {
		t.Fatal("expected error for missing root")
	}
}
