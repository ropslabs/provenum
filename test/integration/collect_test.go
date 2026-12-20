//go:build integration

// Package integration runs provenum-collect inside disposable distro
// containers against their own filesystem. Nothing on the host is modified.
// Run with: make integration (requires Docker).
package integration

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "provenum-collect")
	cmd := exec.CommandContext(context.Background(), "go", "build", "-o", bin, "../../cmd/provenum-collect")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func TestCollectInDistroContainers(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("docker not available")
	}
	bin := buildBinary(t)
	images := []struct {
		image, id, versionID string
		// aptUpdate runs apt-get update first (network); Docker's Debian
		// images then keep their lists lz4-compressed (Acquire::GzipIndexes).
		aptUpdate bool
	}{
		{"debian:11", "debian", "11", false}, // no merged /usr
		{"debian:12", "debian", "12", true},
		{"ubuntu:24.04", "ubuntu", "24.04", false},
	}
	for _, im := range images {
		t.Run(im.image, func(t *testing.T) {
			t.Parallel()
			out := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			// The container runs as root against its own filesystem; it is
			// removed afterwards (--rm). dpkg-query gives the reference count.
			script := "/provenum-collect > /out/snapshot.json 2> /out/stderr; dpkg-query -W | wc -l > /out/count"
			if im.aptUpdate {
				script = "apt-get update -qq > /dev/null && ls /var/lib/apt/lists | grep -c '[.]lz4$' > /out/lz4 && " + script
			}
			cmd := exec.CommandContext(ctx, "docker", "run", "--rm",
				"-v", bin+":/provenum-collect:ro", "-v", out+":/out", im.image, "sh", "-c", script)
			if b, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("docker run: %v\n%s", err, b)
			}
			raw, err := os.ReadFile(filepath.Join(out, "snapshot.json"))
			if err != nil {
				t.Fatal(err)
			}
			var s model.Snapshot
			if err := json.Unmarshal(raw, &s); err != nil {
				t.Fatalf("invalid snapshot JSON: %v", err)
			}
			countRaw, _ := os.ReadFile(filepath.Join(out, "count"))
			want, err := strconv.Atoi(strings.TrimSpace(string(countRaw)))
			if err != nil {
				t.Fatal(err)
			}

			status := map[string]model.CollectorRun{}
			for _, c := range s.Collectors {
				status[c.Name] = c
			}
			expect := map[string]model.CollectorStatus{
				"host": model.StatusOK, "osrelease": model.StatusOK, "dpkg": model.StatusOK,
				"dpkgfiles": model.StatusOK, "aptsources": model.StatusOK, "kernel": model.StatusOK,
				"systemd":           model.StatusUnsupported, // no systemd inside the container
				"containers.docker": model.StatusSkipped,
				"containers.podman": model.StatusSkipped,
				"containerpkgs":     model.StatusSkipped,
				"procmaps":          model.StatusOK,
				"privileged":        model.StatusOK,
				"dpkglog":           model.StatusOK, // nothing still loaded to look up: an empty list
			}
			for name, st := range expect {
				if got := status[name]; got.Status != st {
					t.Errorf("%s: %s (%s), want %s", name, got.Status, got.Error, st)
				}
			}
			if len(s.Collectors) != len(expect) {
				t.Errorf("collectors: %d", len(s.Collectors))
			}
			if !s.Agent.Root || s.Schema != 1 {
				t.Errorf("agent/schema: %+v %d", s.Agent, s.Schema)
			}
			if s.Host == nil || s.Host.OS == nil || s.Host.OS.ID != im.id || s.Host.OS.VersionID != im.versionID {
				t.Fatalf("host: %+v", s.Host)
			}
			if len(s.Packages) != want {
				t.Errorf("packages: %d, dpkg-query -W: %d", len(s.Packages), want)
			}
			// No kernel package inside a container: newest installed is unknown.
			if k := s.Host.Kernel; k == nil || k.Running == "" || k.NewestInstalled != "" || k.RunningIsNewest != nil {
				t.Errorf("kernel: %+v", k)
			}
			if s.PackageLog == nil || len(s.PackageLog.Upgrades) != 0 {
				t.Errorf("package log: %+v", s.PackageLog)
			}
			if s.Units != nil || s.Containers != nil {
				t.Error("sections of non-ok collectors must be omitted")
			}
			// procmaps sees the collector's own process tree (sh); libc is in use.
			foundLibc := false
			for _, g := range s.Processes {
				for _, u := range g.InUse {
					if strings.HasPrefix(u.Package, "libc6:") {
						foundLibc = true
					}
				}
			}
			if !foundLibc {
				t.Errorf("libc6 should be in use: %+v", s.Processes)
			}
			// passwd ships /usr/bin/passwd setuid root in both distributions.
			foundPasswd := false
			for _, f := range s.PrivilegedFiles {
				if f.Path == "/usr/bin/passwd" && strings.HasPrefix(f.Package, "passwd:") && f.Mode == "4755" {
					foundPasswd = true
				}
			}
			if !foundPasswd {
				t.Errorf("/usr/bin/passwd should be setuid: %+v", s.PrivilegedFiles)
			}
			// The stock images configure the security suite (debian:11 in
			// sources.list, the others in deb822 .sources); URIs are never
			// reported.
			security := s.Host.OS.VersionCodename + "-security"
			foundSecurity := false
			for _, src := range s.AptSources {
				if src.Error != "" {
					t.Errorf("apt source %s: %s", src.File, src.Error)
				}
				if slices.Contains(src.Types, "deb") && slices.Contains(src.Suites, security) {
					foundSecurity = true
				}
			}
			if !foundSecurity {
				t.Errorf("%s should be configured: %+v", security, s.AptSources)
			}
			if b, err := json.Marshal(s.AptSources); err != nil || strings.Contains(string(b), "://") {
				t.Errorf("apt_sources with a URI: %s %v", b, err)
			}
			if !im.aptUpdate {
				return
			}
			// After apt-get update: lz4 lists, all read, versions found.
			lz4Raw, _ := os.ReadFile(filepath.Join(out, "lz4"))
			if n, err := strconv.Atoi(strings.TrimSpace(string(lz4Raw))); err != nil || n == 0 {
				t.Errorf("the image should keep its lists lz4-compressed: %q %v", lz4Raw, err)
			}
			if len(s.AptLists) == 0 || len(s.Available) == 0 {
				t.Errorf("apt lists: %d, available: %d", len(s.AptLists), len(s.Available))
			}
			for _, l := range s.AptLists {
				if l.Error != "" {
					t.Errorf("apt list %s: %s", l.ID, l.Error)
				}
			}
		})
	}
}
