package api

import (
	"net/http"
	"slices"
	"testing"

	"github.com/ropslabs/provenum/internal/server/actions/actiontest"
	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// TestAssetsHosts: the host list carries what the Assets view shows
// (pending updates, open actions); unknown stays unknown.
func TestAssetsHosts(t *testing.T) {
	f := setup(t)
	f.seed(t)
	var list struct {
		Hosts []HostInfo `json:"hosts"`
	}
	if code := f.get(t, "/api/v1/hosts", &list); code != http.StatusOK {
		t.Fatalf("hosts: %d", code)
	}
	byName := map[string]HostInfo{}
	for _, h := range list.Hosts {
		byName[h.Name] = h
	}
	web := byName["web-01"]
	if web.Updates == nil || web.Updates.Packages != 2 || !slices.Equal(web.Updates.Restart, []string{"nginx.service"}) {
		t.Errorf("web-01 updates: %+v", web.Updates)
	}
	if web.Actions == nil || web.Actions.Alerts == 0 || web.Actions.Top != 0 {
		t.Errorf("web-01 actions: %+v", web.Actions)
	}
	if db := byName["db-01"]; db.Updates == nil || db.Updates.Packages != 0 || db.Updates.Unknown != "" {
		t.Errorf("db-01 updates: %+v", db.Updates) // no security repository: nothing newer
	}
	if app := byName["app-01"]; app.Updates == nil || app.Updates.Unknown != match.AptUnknown {
		t.Errorf("app-01 updates: %+v", app.Updates)
	}
	if web.Counts != nil {
		t.Errorf("web-01 counts without workloads: %+v", web.Counts)
	}
}

// TestHostUpdates: level 2 of a host's routine updates, with the security
// fixes each package brings and what follows.
func TestHostUpdates(t *testing.T) {
	f := setup(t)
	f.seed(t)
	var l UpdatesResponse
	if code := f.get(t, "/api/v1/hosts/web-01/updates", &l); code != http.StatusOK {
		t.Fatalf("updates: %d", code)
	}
	if len(l.Updates) != 2 || l.Security != 2 || l.SecurityUnknown != "" || l.Unknown != "" || l.Reboot {
		t.Fatalf("web-01: %+v", l)
	}
	ssl, pk := l.Updates[0], l.Updates[1]
	if ssl.Name != "libssl3" || ssl.Installed != actiontest.OpenSSLOld || ssl.Candidate != actiontest.OpenSSLFix ||
		!slices.Contains(ssl.Advisories, actiontest.OpenSSLCVE) || ssl.KEV != 0 || !slices.Equal(ssl.UsedBy, []string{"nginx.service"}) {
		t.Errorf("libssl3: %+v", ssl)
	}
	if pk.Name != "pkexec" || pk.Candidate != actiontest.PolkitFix || !slices.Equal(pk.Advisories, []string{actiontest.PolkitCVE}) || pk.KEV != 1 {
		t.Errorf("pkexec: %+v", pk)
	}
	if !slices.Equal(l.Restart, []string{"nginx.service"}) {
		t.Errorf("restart: %v", l.Restart)
	}
	// The package sources failed: unknown, never up to date.
	if code := f.get(t, "/api/v1/hosts/app-01/updates", &l); code != http.StatusOK || l.Unknown != match.AptUnknown || len(l.Updates) != 0 {
		t.Errorf("app-01: %d %+v", code, l)
	}
	if code := f.get(t, "/api/v1/hosts/nope/updates", &l); code != http.StatusNotFound {
		t.Errorf("unknown host: %d", code)
	}
}

// TestHostPackagesDistribution: the packages name the host's distribution,
// what a package without an origin is from (the UI said "Debian" for every
// host).
func TestHostPackagesDistribution(t *testing.T) {
	f := setup(t)
	f.seed(t)
	var r PackagesResponse
	if code := f.get(t, "/api/v1/hosts/web-01/packages", &r); code != http.StatusOK {
		t.Fatalf("packages: %d", code)
	}
	if r.Distribution != "Debian" || len(r.Packages) == 0 {
		t.Errorf("web-01: %q, %d packages", r.Distribution, len(r.Packages))
	}
}

// The host carries its kernel's enabled live patches (coverage not
// checked, a reboot still needed) for the Assets view.
func TestFleetViewLivepatches(t *testing.T) {
	v := fleetView{states: map[string]store.MatchState{"h1": {HostID: "h1", Kernel: store.KernelRun{Source: "linux", Livepatches: []string{"lkp_Ubuntu_6_8_0_90_91_generic_120"}}}}}
	var hi HostInfo
	v.add("h1", &hi)
	if !slices.Equal(hi.Livepatches, []string{"lkp_Ubuntu_6_8_0_90_91_generic_120"}) {
		t.Errorf("livepatches %q", hi.Livepatches)
	}
}
