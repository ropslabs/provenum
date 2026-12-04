package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

// An upload host end to end: add, token to a file, upload as a host would
// (curl), journal.
func TestUploadHostCmd(t *testing.T) {
	startAPIWith(t, tableKeys{}, &upgradingHost{})
	out, err := cli(t, "", "hosts", "add", "db-01", "--mode", "upload")
	if err != nil || !strings.Contains(out, "hosts ingest-token db-01 --output FILE") {
		t.Fatalf("add: %v\n%s", err, out)
	}
	if _, err := cli(t, "", "hosts", "ingest-token", "db-01"); err == nil || !strings.Contains(err.Error(), "--output") {
		t.Errorf("token to a pipe: %v", err)
	}
	file := filepath.Join(t.TempDir(), "db-01.token")
	if out, err := cli(t, "", "hosts", "ingest-token", "db-01", "--output", file); err != nil || !strings.Contains(out, "written to") {
		t.Fatalf("token: %v\n%s", err, out)
	}
	fi, err := os.Stat(file)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file: %v %v", fi, err)
	}
	if _, err := cli(t, "", "hosts", "ingest-token", "db-01", "--output", file); err == nil {
		t.Error("an existing token file was overwritten")
	}
	missing := filepath.Join(t.TempDir(), "none.token")
	if _, err := cli(t, "", "hosts", "ingest-token", "nope", "--output", missing); err == nil {
		t.Error("token for an unknown host")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Error("a failed request left a token file behind")
	}
	if b, _ := os.ReadFile(file); !strings.HasPrefix(string(b), "pvn_ing_") {
		t.Errorf("token file %q", b)
	}
	header := filepath.Join(t.TempDir(), "db-01.header")
	if _, err := cli(t, "", "hosts", "ingest-token", "db-01", "--as-header", "--output", header); err != nil {
		t.Fatal(err)
	}
	h, _ := os.ReadFile(header)
	if !strings.HasPrefix(string(h), "Authorization: Bearer pvn_ing_") {
		t.Errorf("header file %q", h)
	}
	// The newer token replaced the first one.
	tok := []byte(strings.TrimPrefix(strings.TrimSpace(string(h)), "Authorization: Bearer "))

	snap := model.Snapshot{Schema: 1, CollectedAt: time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC),
		Collectors: []model.CollectorRun{{Name: "dpkg", Status: model.StatusOK}},
		Packages:   []model.Package{{Name: "bash", Arch: "amd64", Version: "5.2", SourceName: "bash", SourceVersion: "5.2", Status: "installed"}}}
	body, _ := json.Marshal(snap)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, os.Getenv("PROVENUM_SERVER")+"/api/v1/snapshots", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("upload: %d", resp.StatusCode)
	}
	if out, _ := cli(t, "", "journal", "--host", "db-01"); !strings.Contains(out, "1 package") {
		t.Errorf("journal:\n%s", out)
	}
	if out, _ := cli(t, "", "scan", "db-01"); !strings.Contains(out, "skipped  db-01: upload host") {
		t.Errorf("scan of an upload host:\n%s", out)
	}
	if out, _ := cli(t, "", "hosts", "list"); !strings.Contains(out, "upload") || !strings.Contains(out, "ok") {
		t.Errorf("list:\n%s", out)
	}
}
