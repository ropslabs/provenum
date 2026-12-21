package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/api"
	"github.com/ropslabs/provenum/internal/server/store"
)

func TestContainersCmd(t *testing.T) {
	var st *store.SQLite
	startAPIFull(t, tableKeys{}, nil, func(s *store.SQLite, _ *api.Options) { st = s })
	now := time.Now().UTC().Truncate(time.Second)
	fl, err := actiontest.Seed(t.Context(), st, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := actiontest.SeedContainers(t.Context(), st, now, fl); err != nil {
		t.Fatal(err)
	}
	out, err := cli(t, "", "containers")
	if err != nil || !strings.HasPrefix(out, "app:1.0  sha256:c1 · 1 container, 1 running\n  web-02/app  running\n    debian 12 (bookworm), support unknown · "+
		"1 package · 1 advisory open: 1 fixed in Debian (pull or rebuild the image)\n    declares php 8.3.10 (PHP_VERSION)\n"+
		"    P0  Pull and recreate app:1.0 · app on web-02 · "+store.ActionID("image-refresh:app:1.0")+"\n"+
		"old:1.0  sha256:c2 · 1 container, 0 running\n  web-02/old  exited\n") {
		t.Errorf("containers: %v\n%s", err, out)
	}
	if out, err := cli(t, "", "containers", "--host", "web-01"); err != nil || out != "No containers.\n" {
		t.Errorf("web-01: %v\n%s", err, out)
	}
	out, err = cli(t, "", "containers", "show", "web-02", "app")
	if err != nil || !strings.Contains(out, "Open findings by source package (evidence: provenum where SOURCE):\n"+
		"  policykit-1              Debian bookworm: 1 advisory, 1 fixed in Debian\n") ||
		!strings.Contains(out, "Packages: provenum hosts packages web-02 --container app\n") ||
		!strings.Contains(out, "\nP0  Pull and recreate app:1.0 · app on web-02\n    closes 1 CVE, 1 known exploited · provenum actions show "+
			store.ActionID("image-refresh:app:1.0")+"\n") ||
		!strings.Contains(out, "  declares php 8.3.10 (PHP_VERSION)\n          (versions the image declares, not confirmed") {
		t.Errorf("show: %v\n%s", err, out)
	}
	if _, err := cli(t, "", "containers", "show", "web-02", "nope"); err == nil || !strings.Contains(err.Error(), `no container "nope" on web-02`) {
		t.Errorf("unknown container: %v", err)
	}
}
