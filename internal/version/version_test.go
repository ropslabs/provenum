package version

import (
	"runtime/debug"
	"strings"
	"testing"
)

func TestResolve(t *testing.T) {
	buildInfo := func(mainVersion string, settings ...debug.BuildSetting) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: mainVersion}, Settings: settings}, true
		}
	}
	noBuildInfo := func() (*debug.BuildInfo, bool) { return nil, false }

	tests := []struct {
		name                string
		v, c, d             string
		read                func() (*debug.BuildInfo, bool)
		wantV, wantC, wantD string
	}{
		{
			name: "ldflags win over build info",
			v:    "v1.2.3", c: "abc123", d: "2026-12-02T00:00:00Z",
			read:  buildInfo("v9.9.9", debug.BuildSetting{Key: "vcs.revision", Value: "zzz"}),
			wantV: "v1.2.3", wantC: "abc123", wantD: "2026-12-02T00:00:00Z",
		},
		{
			name: "fallback to vcs build info",
			read: buildInfo("(devel)",
				debug.BuildSetting{Key: "vcs.revision", Value: "deadbeef"},
				debug.BuildSetting{Key: "vcs.time", Value: "2026-12-01T10:00:00Z"}),
			wantV: "dev", wantC: "deadbeef", wantD: "2026-12-01T10:00:00Z",
		},
		{
			name:  "module version from go install",
			read:  buildInfo("v0.1.0"),
			wantV: "v0.1.0", wantC: "unknown", wantD: "unknown",
		},
		{
			name:  "nothing known",
			read:  noBuildInfo,
			wantV: "dev", wantC: "unknown", wantD: "unknown",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := resolve(tt.v, tt.c, tt.d, tt.read)
			if got.Version != tt.wantV || got.Commit != tt.wantC || got.Date != tt.wantD {
				t.Fatalf("got %q/%q/%q, want %q/%q/%q", got.Version, got.Commit, got.Date, tt.wantV, tt.wantC, tt.wantD)
			}
			if got.GoVersion == "" || !strings.Contains(got.Platform, "/") {
				t.Fatalf("missing go version or platform: %+v", got)
			}
		})
	}
}

func TestInfoString(t *testing.T) {
	s := Info{Version: "v1", Commit: "c", Date: "d", GoVersion: "go1", Platform: "linux/amd64"}.String()
	for _, want := range []string{"v1", "commit c", "built d", "linux/amd64"} {
		if !strings.Contains(s, want) {
			t.Errorf("String() = %q, missing %q", s, want)
		}
	}
}
