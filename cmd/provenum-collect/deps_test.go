package main

import (
	"os/exec"
	"strings"
	"testing"
)

// allowedDeps are the only non-standard-library packages provenum-collect may
// link. It runs as root on every inventoried host, so it stays small: no
// SQLite, no SSH or crypto libraries, no YAML, no CLI framework, no server
// code (ADR 0006). Adding a prefix here needs the same justification as a new
// direct dependency.
var allowedDeps = []string{
	"github.com/ropslabs/provenum/internal/collect",
	"github.com/ropslabs/provenum/internal/model",
	"github.com/ropslabs/provenum/internal/version",
	"github.com/coreos/go-systemd/v22/dbus",
	"github.com/godbus/dbus/v5",
	"github.com/knqyf263/go-deb-version",
}

func TestCollectorDependencies(t *testing.T) {
	gobin, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go tool not in PATH")
	}
	out, err := exec.CommandContext(t.Context(), gobin, "list", "-deps", "-f", "{{if not .Standard}}{{.ImportPath}}{{end}}", ".").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	for dep := range strings.FieldsSeq(string(out)) {
		if dep == "github.com/ropslabs/provenum/cmd/provenum-collect" {
			continue
		}
		ok := false
		for _, a := range allowedDeps {
			if dep == a || strings.HasPrefix(dep, a+"/") {
				ok = true
				break
			}
		}
		if !ok {
			t.Errorf("provenum-collect must not depend on %s (see allowedDeps)", dep)
		}
	}
}
