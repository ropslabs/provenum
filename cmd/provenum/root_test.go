package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func execute(t *testing.T, args ...string) string {
	t.Helper()
	return executeIn(t, "", args...)
}

// executeIn runs the CLI with stdin as standard input.
func executeIn(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := newRootCmd()
	cmd.SetIn(strings.NewReader(stdin))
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
