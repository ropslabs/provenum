package model

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
	"time"
)

//go:generate go test -run TestSnapshotSchemaUpToDate -update .

var update = flag.Bool("update", false, "rewrite the committed snapshot JSON schema")

// TestSnapshotSchemaUpToDate fails when the committed schema does not match
// the Go types. Regenerate with `go generate ./internal/model` (or `make schema`).
func TestSnapshotSchemaUpToDate(t *testing.T) {
	got, err := SnapshotJSONSchema()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join("..", "..", SnapshotSchemaPath)
	if *update {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read committed schema: %v (run `make schema`)", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("%s is out of date; run `make schema` and commit the result", SnapshotSchemaPath)
	}
}

func TestSnapshotSchemaShape(t *testing.T) {
	raw, err := SnapshotJSONSchema()
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Required   []string                   `json:"required"`
		Properties map[string]json.RawMessage `json:"properties"`
		Defs       map[string]struct {
			Required   []string                   `json:"required"`
			Properties map[string]json.RawMessage `json:"properties"`
		} `json:"$defs"`
	}
	if err := json.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"schema", "collected_at", "agent", "collectors"} {
		if !contains(s.Required, want) {
			t.Errorf("top-level %q should be required, got %v", want, s.Required)
		}
	}
	for _, opt := range []string{"packages", "units", "containers", "host"} {
		if contains(s.Required, opt) {
			t.Errorf("section %q must be optional (omitted when its collector fails)", opt)
		}
	}
	run := s.Defs["CollectorRun"]
	for _, want := range []string{"name", "status", "duration_ms"} {
		if !contains(run.Required, want) {
			t.Errorf("CollectorRun.%s should be required", want)
		}
	}
	var status struct {
		Enum []string `json:"enum"`
	}
	if err := json.Unmarshal(run.Properties["status"], &status); err != nil {
		t.Fatal(err)
	}
	if len(status.Enum) != 4 {
		t.Errorf("status enum = %v", status.Enum)
	}
}

func TestOmitzeroSemantics(t *testing.T) {
	// A failed section (nil) is omitted; a successful empty one is sent as [].
	b, err := json.Marshal(Snapshot{Schema: 1, CollectedAt: time.Unix(0, 0).UTC(), Units: []Unit{}})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if string(m["units"]) != "[]" {
		t.Errorf("empty successful section should be [], got %s", m["units"])
	}
	if _, ok := m["packages"]; ok {
		t.Error("nil section should be omitted")
	}
}

func TestPackageRef(t *testing.T) {
	if got := (Package{Name: "libc6", Arch: "i386"}).Ref(); got != "libc6:i386" {
		t.Fatalf("Ref() = %q", got)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
