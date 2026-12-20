// Package upgradelog tells which version of a host package its running
// processes loaded, from their start times (procmaps) and the upgrade
// history of dpkg's log (dpkglog): the restart gap of ADR 0010. A process
// that started before the upgrade that replaced its files runs the
// version that upgrade replaced.
//
// Ingest keeps the version found for a restart (store.LoadedVersion), as
// it does after an upgrade it has seen itself; the matcher tells from the
// same result why a restart's security relevance is unknown.
package upgradelog

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

// Collector is the name of the collector the history comes from.
const Collector = "dpkglog"

// Installed is a host package as installed now.
type Installed struct {
	Version       string
	SourceVersion string
}

// Loaded is what the host processes that map replaced files of one
// package loaded: the version of the process that started first (the
// oldest), for the binary package and its source.
type Loaded struct {
	Version       string
	SourceVersion string
	// Unknown says why the version cannot be told; "" when it can.
	Unknown string
}

// Log is a snapshot's upgrade history; Unknown says why there is none.
type Log struct {
	History *model.PackageLog
	Unknown string
}

// LogOf returns the snapshot's history from its collector runs.
func LogOf(runs []model.CollectorRun, history *model.PackageLog) Log {
	i := slices.IndexFunc(runs, func(r model.CollectorRun) bool { return r.Name == Collector })
	switch {
	case i < 0:
		return Log{Unknown: "upgrade history not collected (older collector)"}
	case runs[i].Status != model.StatusOK:
		return Log{Unknown: "upgrade history unknown (" + Collector + " " + string(runs[i].Status) + ")"}
	case history == nil:
		return Log{Unknown: "upgrade history missing from the snapshot"}
	}
	return Log{History: history}
}

// FromLog returns, by package (name:arch), what the host processes that
// map deleted files of it loaded. Container processes are left out: they
// map the container's files. The caller makes sure procmaps could tell
// (it succeeded and host processes were mapped to packages).
//
// The version is the one replaced by the first upgrade whose files were
// unpacked at or after the second the process started, by the host's
// clock (both times have seconds as their unit in dpkg's log; within the
// same second the upgrade counts as after: rather too much than too
// little). It assumes the process loaded the package's files when it
// started; one loaded later (dlopen) may run a newer version.
func FromLog(groups []model.ProcessGroup, log Log, installed func(ref string) (Installed, bool)) map[string]Loaded {
	type first struct {
		start time.Time
		who   string
		known bool
	}
	earliest := map[string]first{}
	for _, g := range groups {
		if g.Kind == model.WorkloadContainer {
			continue
		}
		for _, r := range g.RestartNeeded {
			who := r.Comm + " (pid " + strconv.Itoa(r.PID) + ")"
			for _, d := range r.DeletedFiles {
				e, seen := earliest[d.Package]
				switch {
				case d.Package == "":
				case r.Start.IsZero():
					if !seen || e.known {
						earliest[d.Package] = first{who: who}
					}
				case !seen || (e.known && r.Start.Before(e.start)):
					earliest[d.Package] = first{start: r.Start, who: who, known: true}
				}
			}
		}
	}
	out := make(map[string]Loaded, len(earliest))
	for ref, e := range earliest {
		switch {
		case log.History == nil:
			out[ref] = Loaded{Unknown: log.Unknown}
		case !e.known:
			out[ref] = Loaded{Unknown: "start of " + e.who + " unknown"}
		default:
			out[ref] = loadedAt(ref, e.start.Truncate(time.Second), e.who, log.History, installed)
		}
	}
	return out
}

func loadedAt(ref string, start time.Time, who string, h *model.PackageLog, installed func(string) (Installed, bool)) Loaded {
	name, _, _ := strings.Cut(ref, ":")
	switch {
	case h.Since.IsZero():
		return Loaded{Unknown: "no /var/log/dpkg.log"}
	case h.Since.After(start):
		return Loaded{Unknown: "/var/log/dpkg.log starts " + day(h.Since) + ", after " + who + " started (" + day(start) + ")"}
	}
	i := slices.IndexFunc(h.Upgrades, func(u model.PackageUpgrade) bool { return u.Package == ref && !u.Time.Before(start) })
	if i < 0 {
		return Loaded{Unknown: "no upgrade of " + name + " since " + who + " started (" + day(start) + ") in /var/log/dpkg.log"}
	}
	from := h.Upgrades[i].From
	cur, ok := installed(ref)
	if !ok {
		return Loaded{Unknown: name + " is not in the package list"}
	}
	src, ok := sourceVersion(from, cur)
	if !ok {
		return Loaded{Unknown: "source version of " + name + " " + from + " unknown (its binary and source versions differ)"}
	}
	return Loaded{Version: from, SourceVersion: src}
}

// sourceVersion is the source version of an older binary version: the
// same, without a binary-only rebuild suffix ("+b2"), when the installed
// binary's version is its source's, or differs only by such a suffix.
// Otherwise (a binary versioned apart from its source) it is unknown.
func sourceVersion(binary string, cur Installed) (string, bool) {
	if cur.Version == cur.SourceVersion || withoutBinNMU(cur.Version) == cur.SourceVersion {
		return withoutBinNMU(binary), true
	}
	return "", false
}

// withoutBinNMU strips Debian's binNMU suffix "+b<N>" from a version.
func withoutBinNMU(v string) string {
	i := strings.LastIndex(v, "+b")
	if i < 0 || i+2 == len(v) {
		return v
	}
	if _, err := strconv.ParseUint(v[i+2:], 10, 32); err != nil {
		return v
	}
	return v[:i]
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }
