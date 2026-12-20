package actions

import (
	"slices"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

// enable-esm counts only the findings whose fix only Ubuntu Pro has; the
// other causes count the rest (ADR 0012).
func TestAptSourcesUbuntuPro(t *testing.T) {
	const host = "id-ubu-01"
	proOnly := "fix only via Ubuntu Pro (ESM): Ubuntu Pro is not enabled on this host (no ESM sources)"
	in := Input{Hosts: map[string]store.Host{host: {ID: host, Name: "ubu-01"}}, States: map[string]store.MatchState{host: {Pending: store.HostPending{
		AptSources: []store.AptIssue{
			{Variant: store.AptRefresh, Reason: "apt lists 30 days old", Short: "apt lists 30 days old"},
			{Variant: store.AptEnableESM, Reason: "Ubuntu Pro not enabled (no ESM sources): fixes only Ubuntu Pro has are not installable"},
		}}}}}
	rs := []rated{
		{f: store.Finding{ID: 1, HostID: host, Ecosystem: "Ubuntu:24.04", Source: "curl", Advisory: "CVE-2099-0002",
			State: store.FindingFixPublished, Reasons: []string{proOnly}}, p: P2},
		{f: store.Finding{ID: 2, HostID: host, Ecosystem: "Ubuntu:24.04", Source: "openssl", Advisory: "CVE-2099-0001",
			State: store.FindingFixPublished, Reasons: []string{"apt lists 30 days old"}}, p: P1},
		{f: store.Finding{ID: 3, HostID: host, Ecosystem: "Ubuntu:24.04", Source: "zlib", Advisory: "CVE-2099-0007",
			State: store.FindingAffected}, p: P0},
	}
	got := aptSources(in, host, rs)
	if len(got) != 2 {
		t.Fatalf("actions: %+v", got)
	}
	for _, a := range got {
		switch a.Variant {
		case store.AptRefresh:
			if !slices.Equal(a.Targets[0].Findings, []int64{2}) || a.Priority != P1 || a.Title != "Refresh package lists · ubu-01" {
				t.Errorf("refresh: %+v", a)
			}
		case store.AptEnableESM:
			if !slices.Equal(a.Targets[0].Findings, []int64{1}) || a.Priority != P2 || a.Title != "Enable Ubuntu Pro (ESM) · ubu-01" ||
				a.Effect != "1 fix waiting" {
				t.Errorf("enable-esm: %+v", a)
			}
		default:
			t.Errorf("variant %q", a.Variant)
		}
	}

	// Without a fix only Ubuntu Pro has, enable-esm makes no action.
	if got := aptSources(in, host, rs[1:]); len(got) != 1 || got[0].Variant != store.AptRefresh {
		t.Errorf("without Pro fixes: %+v", got)
	}
}
