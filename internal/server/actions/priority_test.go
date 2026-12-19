package actions

import (
	"slices"
	"strings"
	"testing"

	"github.com/ropslabs/provenum/internal/server/store"
)

var (
	inUse      = store.Usage{InUse: store.UsageYes, By: []string{"nginx.service"}, Privileged: store.UsageNo}
	notInUse   = store.Usage{InUse: store.UsageNo, Privileged: store.UsageNo}
	privileged = store.Usage{InUse: store.UsageNo, Privileged: store.UsageYes, Files: []string{"/usr/bin/sudo"}}
	useUnknown = store.Usage{InUse: store.UsageUnknown, Privileged: store.UsageNo, Unknown: []string{"use unknown (procmaps failed)"}}
)

func testData() Data {
	return Data{
		KEV: map[string]store.KEVEntry{
			"CVE-2021-4034": {CVE: "CVE-2021-4034", DateAdded: "2022-06-27"},
			"CVE-2099-0666": {CVE: "CVE-2099-0666", DateAdded: "2026-03-01", Ransomware: true},
		},
		EPSS: map[string]store.EPSSScore{
			"CVE-2099-0062": {CVE: "CVE-2099-0062", EPSS: 0.62},
			"CVE-2099-0042": {CVE: "CVE-2099-0042", EPSS: 0.62},
			"CVE-2099-0033": {CVE: "CVE-2099-0033", EPSS: 0.33},
			"CVE-2099-0002": {CVE: "CVE-2099-0002", EPSS: 0.02},
			"CVE-2099-0001": {CVE: "CVE-2099-0001", EPSS: 0.0004},
			"CVE-2021-4034": {CVE: "CVE-2021-4034", EPSS: 0.85},
		},
		EPSSDate: "2026-12-07",
	}
}

// The priority rules of ADR 0010 as decided on 2026-12-07, with the alert
// classes of ADR 0015 (decided 2026-12-13).
func TestRate(t *testing.T) {
	tests := []struct {
		name     string
		adv      string
		urgency  string
		usage    store.Usage
		want     int
		basis    []string
		use      string
		notLower bool
	}{
		// KEV is always P0, in use or not (pkexec, PwnKit).
		{"KEV in use", "CVE-2021-4034", "high", inUse, P0, []string{"in CISA KEV since 2022-06-27"}, "", true},
		{"KEV not in use", "CVE-2021-4034", "high", notInUse, P0, []string{"in CISA KEV since 2022-06-27"},
			"not in use by a running process (KEV: stays P0)", true},
		{"KEV privileged, not running", "CVE-2021-4034", "high", privileged, P0, []string{"in CISA KEV since 2022-06-27"},
			"privileged program /usr/bin/sudo (setuid, setgid or capabilities), not running (KEV: stays P0)", true},
		// KEV that Debian rates unimportant: P1 with both assessments, and
		// use still does not lower it (decided 2026-12-08).
		{"KEV unimportant", "CVE-2099-0666", "unimportant", notInUse, P1,
			[]string{"in CISA KEV since 2026-03-01, known ransomware use", KEVUnimportantBasis},
			"not in use by a running process (KEV: stays P1)", true},
		{"KEV unimportant*, privileged", "CVE-2021-4034", "unimportant*", privileged, P1,
			[]string{"in CISA KEV since 2022-06-27", KEVUnimportantBasis},
			"privileged program /usr/bin/sudo (setuid, setgid or capabilities), not running (KEV: stays P1)", true},
		{"KEV unimportant, in use", "CVE-2021-4034", "unimportant", inUse, P1,
			[]string{"in CISA KEV since 2022-06-27", KEVUnimportantBasis}, "", true},
		// EPSS at or above 0.5 with use: P1 (ADR 0015).
		{"EPSS high, in use", "CVE-2099-0062", "medium", inUse, P1,
			[]string{"EPSS 0.62 (2026-12-07), alert threshold 0.50", "Debian urgency: medium"}, "used by nginx.service", true},
		{"EPSS below the threshold, in use", "CVE-2099-0033", "medium", inUse, P2,
			[]string{"EPSS 0.33 (2026-12-07)", "Debian urgency: medium"}, "used by nginx.service", true},
		// Debian urgency high is a reason, it no longer raises (ADR 0015).
		{"urgency high, in use", "CVE-2099-0002", "high", inUse, P2,
			[]string{"EPSS 0.02 (2026-12-07)", "Debian urgency: high"}, "used by nginx.service", true},
		{"urgency high*, in use", "CVE-2099-0002", "high*", inUse, P2,
			[]string{"EPSS 0.02 (2026-12-07)", "Debian urgency: high"}, "used by nginx.service", true},
		{"plain, in use", "CVE-2099-0002", "medium", inUse, P2,
			[]string{"EPSS 0.02 (2026-12-07)", "Debian urgency: medium"}, "used by nginx.service", true},
		{"tiny EPSS, no urgency", "CVE-2099-0001", "not yet assigned", inUse, P2,
			[]string{"EPSS < 0.01 (2026-12-07)", "no severity from Debian (urgency not yet assigned)"}, "used by nginx.service", true},
		{"no EPSS score", "CVE-2099-0999", "low", inUse, P2,
			[]string{"no EPSS score", "Debian urgency: low"}, "used by nginx.service", true},
		{"TEMP id", "TEMP-0000000-1A2B3C", "", inUse, P2,
			[]string{"no severity from Debian (urgency not yet assigned)"}, "used by nginx.service", true},
		// A high EPSS score without use is routine, and not in use lowers it.
		{"EPSS high, not in use", "CVE-2099-0062", "medium", notInUse, P3,
			[]string{"EPSS 0.62 (2026-12-07)", "Debian urgency: medium"}, "not in use by a running process (P2 → P3)", false},
		{"urgency high, not in use", "CVE-2099-0002", "high", notInUse, P3,
			[]string{"EPSS 0.02 (2026-12-07)", "Debian urgency: high"}, "not in use by a running process (P2 → P3)", false},
		{"plain, not in use", "CVE-2099-0002", "medium", notInUse, P3,
			[]string{"EPSS 0.02 (2026-12-07)", "Debian urgency: medium"}, "not in use by a running process (P2 → P3)", false},
		// A privileged program, or unknown use, counts as in use.
		{"EPSS high, setuid program not running", "CVE-2099-0062", "medium", privileged, P1,
			[]string{"EPSS 0.62 (2026-12-07), alert threshold 0.50", "Debian urgency: medium"},
			"privileged program /usr/bin/sudo (setuid, setgid or capabilities): not lowered", true},
		{"EPSS high, use unknown", "CVE-2099-0062", "medium", useUnknown, P1,
			[]string{"EPSS 0.62 (2026-12-07), alert threshold 0.50", "Debian urgency: medium"}, "use unknown (procmaps failed): not lowered", true},
		{"no usage recorded", "CVE-2099-0062", "medium", store.Usage{}, P1,
			[]string{"EPSS 0.62 (2026-12-07), alert threshold 0.50", "Debian urgency: medium"}, "use unknown: not lowered", true},
		{"EPSS below the threshold, use unknown", "CVE-2099-0033", "medium", useUnknown, P2,
			[]string{"EPSS 0.33 (2026-12-07)", "Debian urgency: medium"}, "use unknown (procmaps failed): not lowered", true},
		// unimportant: P3, EPSS does not lift it.
		{"unimportant, high EPSS", "CVE-2099-0062", "unimportant", inUse, P3,
			[]string{"Debian urgency: unimportant (capped at P3)"}, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := rate(store.Finding{Advisory: tc.adv, Urgency: tc.urgency, Usage: tc.usage}, testData())
			if r.p != tc.want || !slices.Equal(r.basis, tc.basis) || r.use != tc.use {
				t.Errorf("got P%d %q %q\nwant P%d %q %q", r.p, r.basis, r.use, tc.want, tc.basis, tc.use)
			}
			if tc.want != P3 && r.inUse != tc.notLower {
				t.Errorf("inUse %v", r.inUse)
			}
		})
	}
}

// The threshold is configurable; 1 turns the class off, and stale EPSS
// data raises nothing (ADR 0015).
func TestRateEPSSPolicy(t *testing.T) {
	f := store.Finding{Advisory: "CVE-2099-0033", Urgency: "medium", Usage: inUse}
	d := testData()
	d.EPSSMin = 0.3
	if r := rate(f, d); r.p != P1 || r.basis[0] != "EPSS 0.33 (2026-12-07), alert threshold 0.30" {
		t.Errorf("threshold 0.3: P%d %q", r.p, r.basis)
	}
	f.Advisory = "CVE-2099-0062"
	d.EPSSMin = 1
	if r := rate(f, d); r.p != P2 || r.basis[0] != "EPSS 0.62 (2026-12-07)" {
		t.Errorf("threshold 1 (off): P%d %q", r.p, r.basis)
	}
	d.EPSSMin, d.EPSSStale = 0, true
	if r := rate(f, d); r.p != P2 || r.basis[0] != "EPSS 0.62 (2026-12-07), stale data: not used for the priority" {
		t.Errorf("stale: P%d %q", r.p, r.basis)
	}
	// KEV does not depend on EPSS.
	f.Advisory = "CVE-2021-4034"
	if r := rate(f, d); r.p != P0 {
		t.Errorf("KEV with stale EPSS: P%d", r.p)
	}
}

// Raised for a privileged program or unknown use, level 2 says why it
// counts as in use, without "not lowered".
func TestShownUseOfAlert(t *testing.T) {
	for _, tc := range []struct {
		usage store.Usage
		shown string
	}{
		{privileged, "privileged program /usr/bin/sudo (setuid, setgid or capabilities)"},
		{useUnknown, "use unknown (procmaps failed)"},
		{store.Usage{}, "use unknown"},
	} {
		r := rate(store.Finding{Advisory: "CVE-2099-0062", Urgency: "medium", Usage: tc.usage}, testData())
		if r.p != P1 || r.shown != tc.shown {
			t.Errorf("%+v: P%d shown %q", tc.usage, r.p, r.shown)
		}
	}
}

func TestList(t *testing.T) {
	if got := list([]string{"a", "b", "c", "d", "e"}); got != "a, b, c and 2 more" {
		t.Error(got)
	}
	if got := epssReason(0.1, ""); !strings.HasPrefix(got, "EPSS 0.10") {
		t.Error(got)
	}
}

// Level 2 says only what decides the priority: in use, or not in use when
// that lowered it. "… not lowered" and "KEV: stays P0" stay in the
// evidence (Explain, level 3).
func TestShownUse(t *testing.T) {
	tests := []struct {
		name  string
		adv   string
		usage store.Usage
		shown string
		use   string
	}{
		{"in use", "CVE-2099-0002", inUse, "used by nginx.service", "used by nginx.service"},
		{"lowered", "CVE-2099-0002", notInUse, "not in use by a running process (P2 → P3)", "not in use by a running process (P2 → P3)"},
		{"privileged", "CVE-2099-0002", privileged, "", "privileged program /usr/bin/sudo (setuid, setgid or capabilities): not lowered"},
		{"unknown", "CVE-2099-0002", useUnknown, "", "use unknown (procmaps failed): not lowered"},
		{"KEV not in use", "CVE-2021-4034", notInUse, "", "not in use by a running process (KEV: stays P0)"},
	}
	for _, tt := range tests {
		f := store.Finding{Advisory: tt.adv, Urgency: "medium", Usage: tt.usage}
		r := rate(f, testData())
		if r.shown != tt.shown || r.use != tt.use {
			t.Errorf("%s: shown %q, use %q", tt.name, r.shown, r.use)
		}
		if _, why := Explain(f, testData()); !slices.Contains(why, tt.use) {
			t.Errorf("%s: evidence %q lacks %q", tt.name, why, tt.use)
		}
		var acc reasonAcc
		acc.add(r)
		for _, line := range acc.reasons(r.p, 1) {
			if strings.Contains(line, "not lowered") || strings.Contains(line, "stays P") {
				t.Errorf("%s: level 2 reason %q", tt.name, line)
			}
		}
	}
}

// Ubuntu's priority stands where Debian's urgency does: negligible is
// unimportant, and the reasons name Ubuntu (ADR 0012).
func TestRateUbuntu(t *testing.T) {
	for _, tc := range []struct {
		name, adv, priority string
		want                int
		basis               []string
	}{
		{"KEV negligible", "CVE-2021-4034", "negligible", P1, []string{"in CISA KEV since 2022-06-27", KEVNegligibleBasis}},
		{"negligible, high EPSS", "CVE-2099-0062", "negligible", P3, []string{"Ubuntu priority: negligible (capped at P3)"}},
		{"priority high", "CVE-2099-0002", "high", P2, []string{"EPSS 0.02 (2026-12-07)", "Ubuntu priority: high"}},
		{"no priority", "CVE-2099-0002", "", P2, []string{"EPSS 0.02 (2026-12-07)", "no severity from Ubuntu (no priority assigned)"}},
	} {
		r := rate(store.Finding{Ecosystem: "Ubuntu:24.04", Advisory: tc.adv, Urgency: tc.priority, Usage: inUse}, testData())
		if r.p != tc.want || !slices.Equal(r.basis, tc.basis) {
			t.Errorf("%s: got P%d %q, want P%d %q", tc.name, r.p, r.basis, tc.want, tc.basis)
		}
	}
}
