package api

import (
	"slices"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

func TestCollectorGap(t *testing.T) {
	tests := []struct{ collector, err, want string }{
		{"procmaps", "could not read 3 of 5 processes (permission denied); in-use data would be incomplete, run as root",
			"Usage data incomplete, collector needs root"},
		{"procmaps", "read /proc: input/output error", "Usage data incomplete"},
		{"dpkg", "open /var/lib/dpkg/status: no such file or directory", "Package list could not be read"},
		{"containers.docker", "connect: connection refused", "Containers could not be read"},
		{"newthing", "", "Host data incomplete (newthing)"},
	}
	for _, tt := range tests {
		if got := collectorGap(tt.collector, tt.err); got != tt.want {
			t.Errorf("%s %q: %q, want %q", tt.collector, tt.err, got, tt.want)
		}
	}
	for d, want := range map[time.Duration]string{45 * time.Minute: "45 min", 27 * time.Hour: "27 h", 80 * time.Hour: "3 days"} {
		if got := age(d); got != want {
			t.Errorf("age %v: %q", d, got)
		}
	}
}

// A note is shown on the host only, not among the summary's gaps.
func TestShortGapsWithoutNotes(t *testing.T) {
	gaps := []store.Gap{{Short: "Last scan failed"}, {Short: "Kernel variant not in Canonical's data for some CVEs", Note: true}, {Short: "Last scan failed"}}
	if got := shortGaps(gaps); !slices.Equal(got, []string{"Last scan failed"}) {
		t.Errorf("short gaps: %q", got)
	}
}
