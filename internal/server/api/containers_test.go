package api

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/declared"
)

// TestContainers: the fleet's containers with image, base OS, what they
// hold and where their findings stand, the alert of a running one; one
// container with its findings per source package. No advisory IDs (ADR
// 0014).
func TestContainers(t *testing.T) {
	f := setup(t)
	fl := f.seed(t)
	if err := actiontest.SeedContainers(t.Context(), f.st, time.Unix(f.now.Load(), 0).UTC(), fl); err != nil {
		t.Fatal(err)
	}
	var list ContainersResponse
	if code := f.get(t, "/api/v1/containers", &list); code != http.StatusOK || len(list.Containers) != 2 {
		t.Fatalf("containers: %d %+v", code, list)
	}
	raw, _ := json.Marshal(list)
	app, old := list.Containers[0], list.Containers[1]
	if len(app.Declared) != 1 || app.Declared[0] != (declared.Decl{Product: "php", Version: "8.3.10", Source: "PHP_VERSION"}) ||
		old.Declared == nil || len(old.Declared) != 0 {
		t.Errorf("declared: %+v %+v", app.Declared, old.Declared)
	}
	if app.Name != "app" || app.Host != "web-02" || app.Image != "app:1.0" || app.ImageID != "sha256:c1" || app.ID != "c1" ||
		!app.Running || app.OS != "debian 12 (bookworm)" || app.Support == nil || !app.Collected || app.Packages != 1 ||
		app.Distribution != "Debian" || app.NotAssessed != "" || app.Advisories != 1 || app.Fixed != 1 || app.Unconfirmed != 0 || len(app.Origins) != 0 {
		t.Errorf("app: %+v", app)
	}
	if app.Alert != nil || len(app.Actions) != 1 || app.Actions[0].Priority != 0 || app.Actions[0].Title != "Pull and recreate app:1.0 · app on web-02" ||
		app.Actions[0].Effect != "closes 1 CVE, 1 known exploited" {
		t.Errorf("app: actions %+v, alert %+v", app.Actions, app.Alert)
	}
	if old.Name != "old" || old.Running || old.State != "exited" || old.Alert != nil || old.Actions != nil || old.Advisories != 1 {
		t.Errorf("old (stopped, no alert): %+v", old)
	}
	if code := f.get(t, "/api/v1/containers?host=web-01", &list); code != http.StatusOK || len(list.Containers) != 0 {
		t.Errorf("web-01: %d %+v", code, list)
	}

	var d ContainerDetail
	if code := f.get(t, "/api/v1/hosts/web-02/containers/app", &d); code != http.StatusOK {
		t.Fatalf("app: %d", code)
	}
	want := []ContainerSource{{Source: "policykit-1", Ecosystem: "Debian bookworm", Advisories: 1, Fixed: 1}}
	if d.Name != "app" || !reflect.DeepEqual(d.Sources, want) {
		t.Errorf("app detail: %+v", d)
	}
	if code := f.get(t, "/api/v1/hosts/web-02/containers/c2", &d); code != http.StatusOK || d.Name != "old" {
		t.Errorf("by ID: %d %+v", code, d)
	}
	if code := f.get(t, "/api/v1/hosts/web-02/containers/nope", &d); code != http.StatusNotFound {
		t.Errorf("unknown container: %d", code)
	}
	rawD, _ := json.Marshal(d)
	if strings.Contains(string(raw)+string(rawD), "CVE-") {
		t.Errorf("an advisory ID: %s %s", raw, rawD)
	}
}
