package actions

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// SupportEndingWithin is how soon the security support of a package must end
// for it to be on the summary, like an OS release (ARCHITECTURE §5.4).
const SupportEndingWithin = 90 * 24 * time.Hour

// SupportItem is one source package of a release whose Debian security
// support ended or ends soon (debian-security-support), with its hosts.
type SupportItem struct {
	Ecosystem   string
	Source      string
	Ends        string // YYYY-MM-DD; "" when Debian's list does not say
	LastVersion string
	Details     string
	Hosts       []string // names, sorted
	// Advisories: the open advisories of the package on these hosts
	// (unconfirmed ones excluded), sorted.
	Advisories []string
	KEV        int // of them in CISA KEV
}

// SupportOf returns the security support limit of a source package on a
// host, as the matcher recorded it.
func SupportOf(st store.MatchState, source string) (store.SupportLimit, bool) {
	for _, l := range st.Pending.SecuritySupport {
		if l.Source == source {
			return l, true
		}
	}
	return store.SupportLimit{}, false
}

// SupportNote explains a limit to a reader, e.g. "Debian security support
// for mupdf ended on 2026-03-01: no further security fixes (Too many
// issues)".
func SupportNote(l store.SupportLimit) string {
	s := "Debian security support for " + l.Source
	switch l.Status {
	case store.SupportLimitEnded:
		if l.Ends != "" {
			s += " ended on " + l.Ends
		} else {
			s += " ended (date not stated)"
		}
		s += ": no further security fixes"
	case store.SupportLimitEnding:
		s += " ends on " + l.Ends
	default:
		s += " is limited"
	}
	if l.Details != "" {
		s += " (debian-security-support: " + l.Details + ")"
	}
	return s
}

// supportEnded reports whether the security support of a finding's source
// package ended on its host.
func supportEnded(in Input, f store.Finding) bool {
	l, ok := SupportOf(in.States[f.HostID], f.Source)
	return ok && l.Status == store.SupportLimitEnded
}

// supportItems groups the ended packages and those ending within
// SupportEndingWithin of active hosts, with their open advisories.
func supportItems(in Input) (ended, ending []SupportItem) {
	type acc struct {
		item  *SupportItem
		hosts map[string]bool
		advs  map[string]bool
	}
	byKey := map[string]*acc{}
	soon := in.Now.Add(SupportEndingWithin).UTC().Format(time.DateOnly)
	var keys []string
	for hostID, st := range in.States {
		if _, ok := in.Hosts[hostID]; !ok {
			continue
		}
		for _, l := range st.Pending.SecuritySupport {
			if l.Status != store.SupportLimitEnded && (l.Status != store.SupportLimitEnding || l.Ends > soon) {
				continue
			}
			key := strings.Join([]string{st.Ecosystem, l.Source, l.Status, l.Ends, l.LastVersion, l.Details}, "\x00")
			a := byKey[key]
			if a == nil {
				a = &acc{item: &SupportItem{Ecosystem: st.Ecosystem, Source: l.Source, Ends: l.Ends, LastVersion: l.LastVersion,
					Details: l.Details}, hosts: map[string]bool{}, advs: map[string]bool{}}
				byKey[key] = a
				keys = append(keys, key)
			}
			if !a.hosts[hostID] {
				a.hosts[hostID] = true
				a.item.Hosts = append(a.item.Hosts, hostLabel(in, hostID))
			}
		}
	}
	if len(byKey) == 0 {
		return nil, nil
	}
	for _, f := range in.Findings {
		if unconfirmedReason(f, in.Data) != "" || !store.FindingOpen(f.State) || f.Scope != 0 {
			continue
		}
		l, ok := SupportOf(in.States[f.HostID], f.Source)
		if !ok {
			continue
		}
		st := in.States[f.HostID]
		a := byKey[strings.Join([]string{st.Ecosystem, l.Source, l.Status, l.Ends, l.LastVersion, l.Details}, "\x00")]
		if a == nil || !a.hosts[f.HostID] || a.advs[f.Advisory] {
			continue
		}
		a.advs[f.Advisory] = true
		a.item.Advisories = append(a.item.Advisories, f.Advisory)
		if _, ok := in.Data.KEV[f.Advisory]; ok {
			a.item.KEV++
		}
	}
	for _, key := range keys {
		a := byKey[key]
		slices.Sort(a.item.Hosts)
		slices.Sort(a.item.Advisories)
		if strings.Split(key, "\x00")[2] == store.SupportLimitEnded {
			ended = append(ended, *a.item)
		} else {
			ending = append(ending, *a.item)
		}
	}
	// KEV first, then the most open advisories, the most hosts.
	slices.SortFunc(ended, func(a, b SupportItem) int {
		return cmp.Or(cmp.Compare(b.KEV, a.KEV), cmp.Compare(len(b.Advisories), len(a.Advisories)),
			cmp.Compare(len(b.Hosts), len(a.Hosts)), strings.Compare(a.Source, b.Source), strings.Compare(a.Ecosystem, b.Ecosystem))
	})
	// The earliest end first.
	slices.SortFunc(ending, func(a, b SupportItem) int {
		return cmp.Or(strings.Compare(a.Ends, b.Ends), strings.Compare(a.Source, b.Source), strings.Compare(a.Ecosystem, b.Ecosystem))
	})
	return ended, ending
}
