package main

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
)

// upgradingHost serves a snapshot with openssl at a newer version on each
// scan, 15 minutes later each time.
type upgradingHost struct {
	mu   sync.Mutex
	runs int
}

func (u *upgradingHost) Installed(_ context.Context, _ sshprov.Target) (sshprov.Result, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.runs++
	ok := func(n string) model.CollectorRun { return model.CollectorRun{Name: n, Status: model.StatusOK} }
	snap := model.Snapshot{
		Schema: 1, CollectedAt: time.Now().UTC(), // a correct clock: the server orders by receipt anyway
		Agent:      model.Agent{Name: "provenum-collect", Version: "0.1.0"},
		Collectors: []model.CollectorRun{ok("osrelease"), ok("dpkg"), {Name: "containers.docker", Status: model.StatusFailed, Error: "socket not available"}},
		Host:       &model.Host{OS: &model.OSRelease{ID: "debian", VersionID: "12", PrettyName: "Debian GNU/Linux 12 (bookworm)"}},
		Packages: []model.Package{
			{Name: "openssl", Arch: "amd64", Version: "3.0.1" + string(rune('0'+u.runs)) + "-1", SourceName: "openssl", SourceVersion: "3.0.1" + string(rune('0'+u.runs)) + "-1", Status: "installed"},
			{Name: "bash", Arch: "amd64", Version: "5.2.15-2+b7", SourceName: "bash", SourceVersion: "5.2.15-2", Status: "installed"},
		},
	}
	b, err := json.Marshal(snap)
	return sshprov.Result{Snapshot: b}, err
}

func (u *upgradingHost) Temporary(ctx context.Context, t sshprov.Target) (sshprov.Result, error) {
	return u.Installed(ctx, t)
}

func TestScanJournalAndInventory(t *testing.T) {
	k := edKey(t)
	startAPIWith(t, tableKeys{"web.example": {k}}, &upgradingHost{})
	if out, err := cli(t, "", "hosts", "add", "web.example", "--fingerprint", sshprov.Fingerprint(k)); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if out, err := cli(t, "", "scan"); err != nil || !strings.Contains(out, "ok       web.example (") || !strings.Contains(out, "2 changes") {
		t.Fatalf("first scan: %v\n%s", err, out) // baselines: os, packages
	}
	if out, err := cli(t, "", "scan"); err != nil || !strings.Contains(out, "1 change)") {
		t.Fatalf("second scan: %v\n%s", err, out)
	}

	out, err := cli(t, "", "journal", "--host", "web.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, re := range []string{
		`web\.example +changed +package +openssl:amd64 +3\.0\.11-1 → 3\.0\.12-1`,
		`web\.example +baseline +package +packages +2 packages`,
		`web\.example +baseline +os +os +Debian GNU/Linux 12 \(bookworm\)`,
	} {
		if !regexp.MustCompile(re).MatchString(out) {
			t.Errorf("journal lacks %s:\n%s", re, out)
		}
	}
	if _, err := cli(t, "", "journal", "--since", "yesterday"); err == nil || !strings.Contains(err.Error(), "since: want") {
		t.Errorf("bad since: %v", err)
	}
	if _, err := cli(t, "", "journal", "--host", "nope"); err == nil || !strings.Contains(err.Error(), "no host named") {
		t.Errorf("unknown host: %v", err)
	}
	if out, err := cli(t, "", "journal", "--since", time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), "--json"); err != nil || strings.Count(out, `"change"`) != 3 {
		t.Errorf("since an hour ago: %v\n%s", err, out)
	}
	if out, err := cli(t, "", "journal", "--since", time.Now().Add(time.Hour).UTC().Format(time.RFC3339)); err != nil || !strings.Contains(out, "No changes recorded.") {
		t.Errorf("since in an hour: %v\n%s", err, out)
	}
	if out, _ := cli(t, "", "journal", "--name", "bash:amd64"); !strings.Contains(out, "No changes recorded.") {
		t.Errorf("bash did not change:\n%s", out)
	}

	out, _ = cli(t, "", "hosts", "list")
	if !regexp.MustCompile(`web\.example .* ok \ds ago +1 failed +Debian GNU/Linux 12 \(bookworm\)`).MatchString(out) {
		t.Errorf("list:\n%s", out)
	}
	out, _ = cli(t, "", "hosts", "show", "web.example")
	if !strings.Contains(out, `"collector": "containers.docker"`) || !strings.Contains(out, `"socket not available"`) || !strings.Contains(out, `"os_id": "debian"`) {
		t.Errorf("show:\n%s", out)
	}
	// Two more failed runs of containers.docker: stale.
	for range 2 {
		if _, err := cli(t, "", "scan"); err != nil {
			t.Fatal(err)
		}
	}
	if out, _ := cli(t, "", "hosts", "list"); !strings.Contains(out, "1 stale") {
		t.Errorf("list after 3 failures:\n%s", out)
	}

	out, err = cli(t, "", "hosts", "packages", "web.example")
	if err != nil || !regexp.MustCompile(`openssl +amd64 +3\.0\.14-1 +openssl +installed`).MatchString(out) ||
		!regexp.MustCompile(`bash +amd64 +5\.2\.15-2\+b7 +bash 5\.2\.15-2`).MatchString(out) {
		t.Errorf("packages: %v\n%s", err, out)
	}
	if out, err := cli(t, "", "hosts", "workloads", "web.example"); err != nil || !strings.Contains(out, "No workloads known.") {
		t.Errorf("workloads: %v\n%s", err, out)
	}
	if _, err := cli(t, "", "hosts", "packages", "web.example", "--container", "nope"); err == nil || !strings.Contains(err.Error(), "no container") {
		t.Errorf("unknown container: %v", err)
	}
}
