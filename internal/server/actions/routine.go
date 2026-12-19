package actions

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/ropslabs/provenum/internal/server/store"
)

// RoutineHost is one host's routine updates (ADR 0015, section 4): what
// apt upgrade installs, what has to happen first because of the package
// sources, and the restarts and reboot that follow. Findings outside the
// alert classes make no line of their own; their actions (P2, P3) are
// still computed and order the routine detail.
type RoutineHost struct {
	HostID string
	Host   string
	// Packages: installed packages with a newer apt candidate.
	Packages int
	// Unknown says why the pending updates are unknown (aptsources
	// failed): never counted as up to date. Incomplete: some lists apt
	// upgrades from could not be read.
	Unknown    string `json:",omitempty"`
	Incomplete string `json:",omitempty"`
	// First is what to do before apt upgrade because of the package
	// sources ("refresh package lists"), with Sources the causes ("apt
	// lists 9 days old"). An apt-sources action exists only when an
	// alert's fix waits for it.
	First   []string `json:",omitempty"`
	Sources []string `json:",omitempty"`
	// Restart: what to restart afterwards, sorted: services using packages
	// that upgrade, and what still uses replaced files (unless an alert
	// waits for that restart). RestartUnknown says why use is not known.
	Restart        []string `json:",omitempty"`
	RestartUnknown string   `json:",omitempty"`
	// Reboot says why a reboot follows: a kernel upgrade, or one already
	// pending (unless an alert waits for it).
	Reboot string `json:",omitempty"`
}

// RoutineCounts sum up the routine updates for level 0: "12 hosts have
// pending updates → apt upgrade".
type RoutineCounts struct {
	// Hosts with routine updates; Packages their pending updates in all.
	Hosts    int
	Packages int
	// Restart and Reboot: of Hosts, those that need a restart or a reboot
	// afterwards.
	Restart int
	Reboot  int
	// After: of Hosts, those that need a restart or a reboot afterwards.
	After int
	// Sources: of Hosts, those whose package sources keep updates back,
	// by cause, most hosts first.
	Sources []SourceCount `json:",omitempty"`
	// Unknown: hosts whose pending updates are unknown.
	Unknown int
}

// SourceCount is one cause in the package sources with its hosts.
type SourceCount struct {
	Cause string
	Hosts int
}

// routineHost computes a host's routine line from its match state and its
// host-level actions (service-restart, host-reboot, apt-sources); ok is
// false when it has nothing to do or nothing is known (no package
// inventory, not a Debian host and no advisory data: a coverage gap says
// so). Another host has its pending updates in the Assets view, but no
// routine line: without advisory data nothing tells routine from urgent.
// An Ubuntu host has one once Canonical's data matched it (ADR 0012).
func routineHost(in Input, hostID string, acts []store.Action) (RoutineHost, bool) {
	st, ok := in.States[hostID]
	if !ok || st.Pending.Updates == nil || (in.Assets[hostID].OSID != "debian" && st.Status != store.MatchMatched) {
		return RoutineHost{}, false
	}
	u := st.Pending.Updates
	r := RoutineHost{HostID: hostID, Host: hostLabel(in, hostID), Packages: u.Packages, Unknown: u.Unknown,
		Incomplete: u.Incomplete, RestartUnknown: u.RestartUnknown}
	alert := map[string]bool{} // host-level action kinds an alert waits for
	for _, a := range acts {
		if a.Priority <= P1 {
			alert[a.Kind] = true
		}
	}
	for _, is := range st.Pending.AptSources {
		r.First = appendUnique(r.First, sourcesFix(is))
		why := is.Short
		if why == "" {
			why = is.Reason
		}
		r.Sources = appendUnique(r.Sources, why)
	}
	r.Restart = slices.Clone(u.Restart)
	if !alert[store.ActionServiceRestart] {
		for _, p := range st.Pending.Restarts {
			r.Restart = appendUnique(r.Restart, p.Target)
		}
	}
	slices.Sort(r.Restart)
	switch {
	case st.Pending.Reboot != "" && !alert[store.ActionHostReboot]:
		r.Reboot = st.Pending.Reboot
	case u.Reboot:
		r.Reboot = "kernel upgrade"
	}
	if r.Packages == 0 && r.Unknown == "" && len(r.First) == 0 && len(r.Restart) == 0 && r.Reboot == "" {
		return RoutineHost{}, false
	}
	return r, true
}

// sourcesFix says what to do about a cause in the package sources.
func sourcesFix(is store.AptIssue) string {
	switch is.Variant {
	case store.AptRefresh:
		return "refresh package lists"
	case store.AptAddSecurity:
		return "add security repository " + is.Suite
	case store.AptEnableESM:
		return "enable Ubuntu Pro (ESM)"
	}
	return "fix package sources"
}

// routineHosts orders the lines: hosts whose sources keep updates back
// first, then the most pending updates, then unknown, then by name.
func routineHosts(m map[string]RoutineHost) []RoutineHost {
	out := make([]RoutineHost, 0, len(m))
	for _, r := range m {
		out = append(out, r)
	}
	slices.SortFunc(out, func(a, b RoutineHost) int {
		return cmp.Or(boolFirst(len(a.First) > 0, len(b.First) > 0), cmp.Compare(b.Packages, a.Packages),
			boolFirst(a.Unknown == "", b.Unknown == ""), strings.Compare(a.Host, b.Host), strings.Compare(a.HostID, b.HostID))
	})
	return out
}

// routineCounts sums the lines up for level 0.
func routineCounts(lines []RoutineHost) RoutineCounts {
	var c RoutineCounts
	bySource := map[string]int{}
	for _, r := range lines {
		if r.Unknown != "" {
			c.Unknown++
			continue
		}
		c.Hosts++
		c.Packages += r.Packages
		if len(r.Restart) > 0 {
			c.Restart++
		}
		if r.Reboot != "" {
			c.Reboot++
		}
		if len(r.Restart) > 0 || r.Reboot != "" {
			c.After++
		}
		for _, s := range r.Sources {
			bySource[s]++
		}
	}
	for cause, n := range bySource {
		c.Sources = append(c.Sources, SourceCount{Cause: cause, Hosts: n})
	}
	slices.SortFunc(c.Sources, func(a, b SourceCount) int {
		return cmp.Or(cmp.Compare(b.Hosts, a.Hosts), strings.Compare(a.Cause, b.Cause))
	})
	return c
}

// RoutineLine is the host's line at level 1: "web-03 · 41 packages pending
// · then restart nginx.service"; when the sources keep updates back, that
// comes first: "refresh package lists, then apt upgrade".
func RoutineLine(r RoutineHost) string {
	parts := []string{r.Host}
	switch {
	case r.Unknown != "":
		parts = append(parts, "pending updates unknown: "+r.Unknown)
	case len(r.First) > 0 && r.Packages > 0:
		parts = append(parts, fmt.Sprintf("%s, then apt upgrade (%s)", strings.Join(r.First, " and "), packagesLabel(r.Packages)))
	case len(r.First) > 0:
		parts = append(parts, strings.Join(r.First, " and ")+", then apt upgrade")
	case r.Packages > 0:
		parts = append(parts, packagesLabel(r.Packages))
	}
	var then []string
	if len(r.Restart) > 0 {
		then = append(then, "restart "+list(r.Restart))
	}
	if r.Reboot != "" {
		then = append(then, "reboot")
	}
	if len(then) > 0 {
		verb := "then "
		if r.Packages == 0 && len(r.First) == 0 && r.Unknown == "" {
			verb = ""
		}
		parts = append(parts, verb+strings.Join(then, " and "))
	}
	return strings.Join(parts, " · ")
}

func packagesLabel(n int) string {
	if n == 1 {
		return "1 package pending"
	}
	return fmt.Sprintf("%d packages pending", n)
}
