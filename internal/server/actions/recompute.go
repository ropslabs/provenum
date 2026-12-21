package actions

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Stored is the overview as the service stores it with the actions: what
// the summary (level 0), "No fix yet" and the unconfirmed list read
// without touching the findings (ADR 0013).
type Stored struct {
	Overview Overview
	Actions  store.ActionCounts
	NoFix    NoFixCounts
	// Routine: the routine line per host (level 1; not in the summary's
	// copy), RoutineCounts their sums (level 0). ADR 0015.
	Routine       []RoutineHost `json:",omitempty"`
	RoutineCounts RoutineCounts
	// AlertHosts counts the active hosts with an alert: a P0 or P1 action
	// (image actions included), or a container alert
	// (Overview.Containers).
	AlertHosts int
}

// NoFixCounts counts "No fix yet".
type NoFixCounts struct {
	Lines      int
	Advisories int // distinct
	Hosts      int // distinct
	KEV        int // distinct advisories in CISA KEV
}

func noFixCounts(o Overview) NoFixCounts {
	c := NoFixCounts{Lines: len(o.NoFix), KEV: o.NoFixKEV}
	advs, hosts := map[string]bool{}, map[string]bool{}
	for _, w := range o.NoFix {
		for _, a := range w.Advisories {
			advs[a] = true
		}
		for _, h := range w.Hosts {
			hosts[h] = true
		}
	}
	c.Advisories, c.Hosts = len(advs), len(hosts)
	return c
}

// LoadOverview returns the stored overview and when it was computed; ok
// is false before the first recompute. Without full, "No fix yet" and
// the unconfirmed items are left out (the summary needs their counts
// only, in NoFix and Overview.Unconfirmed).
func LoadOverview(ctx context.Context, st store.Store, full bool) (Stored, time.Time, bool, error) {
	var o Stored
	data, at, err := st.Overview(ctx, full)
	if errors.Is(err, store.ErrNotFound) {
		return o, time.Time{}, false, nil
	}
	if err != nil {
		return o, time.Time{}, false, err
	}
	if err := json.Unmarshal(data, &o); err != nil {
		return o, time.Time{}, false, fmt.Errorf("overview: %w", err)
	}
	return o, at, true, nil
}

// recompute computes the actions and overview parts of sc from the
// findings, read one at a time, stores the actions, and stores the
// overview merged from all parts. Before the first full recompute every
// recompute is full: the parts of the other groups are not known.
func (s *Service) recompute(ctx context.Context, sc scope) (store.ActionChanges, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.parts == nil {
		sc = scope{all: true}
	}
	start := time.Now()
	in, err := s.input(ctx)
	if err != nil {
		return store.ActionChanges{}, err
	}
	gq := store.FindingQuery{}
	hq := store.FindingQuery{HostLevel: true, ByHost: true}
	if !sc.all {
		gq.Groups = slices.SortedFunc(maps.Keys(sc.groups), compareGroups)
		if gq.Groups == nil {
			gq.Groups = []store.Group{}
		}
		hq.HostIDs = slices.Sorted(maps.Keys(sc.hosts))
	}
	advs, err := s.st.OpenAdvisories(ctx, gq)
	if err != nil {
		return store.ActionChanges{}, err
	}
	var hostAdvs []string
	if !sc.all { // otherwise among advs
		if hostAdvs, err = s.st.OpenAdvisories(ctx, hq); err != nil {
			return store.ActionChanges{}, err
		}
	}
	if in.Data, err = LoadDataFor(ctx, s.st, s.o.Policy, in.Now, append(advs, hostAdvs...)); err != nil {
		return store.ActionChanges{}, err
	}
	in.Data.intern = newInterner()

	want, parts, err := s.groups(ctx, in, gq)
	if err != nil {
		return store.ActionChanges{}, err
	}
	hostIDs := activeHosts(in)
	if !sc.all {
		hostIDs = slices.DeleteFunc(slices.Sorted(maps.Keys(sc.hosts)), func(id string) bool { _, ok := in.Hosts[id]; return !ok })
	}
	hostActs, err := s.hostLevel(ctx, in, hq, hostIDs)
	if err != nil {
		return store.ActionChanges{}, err
	}
	if sc.all {
		s.parts = parts
	} else {
		for g := range sc.groups {
			if p, ok := parts[g]; ok {
				s.parts[g] = p
			} else {
				delete(s.parts, g)
			}
		}
	}
	want = append(want, hostActs...)
	want = append(want, migrations(in, activeHosts(in))...)
	if err := s.imageInput(ctx, &in); err != nil {
		return store.ActionChanges{}, err
	}
	want = append(want, imageActions(in, s.parts)...)
	sortActions(want)

	ch, err := s.st.ApplyActions(ctx, want, sc.inScope, in.Now)
	if err != nil {
		return ch, fmt.Errorf("store actions: %w", err)
	}
	byHost := map[string][]store.Action{}
	for _, a := range hostActs {
		for _, t := range a.Targets {
			byHost[t.HostID] = append(byHost[t.HostID], a)
		}
	}
	if sc.all {
		s.routine = map[string]RoutineHost{}
	}
	for _, id := range hostIDs {
		if r, ok := routineHost(in, id, byHost[id]); ok {
			s.routine[id] = r
		} else {
			delete(s.routine, id)
		}
	}
	counts, err := s.st.ActionCounts(ctx)
	if err != nil {
		return ch, err
	}
	o := merge(in, s.parts)
	routine := routineHosts(s.routine)
	full := Stored{Overview: o, Actions: counts, NoFix: noFixCounts(o), Routine: routine, RoutineCounts: routineCounts(routine),
		AlertHosts: alertHosts(counts.AlertHostIDs, o.Containers)}
	data, err := json.Marshal(full)
	if err != nil {
		return ch, fmt.Errorf("overview: %w", err)
	}
	brief := full
	brief.Overview.NoFix, brief.Overview.Unconfirmed.Items, brief.Routine = nil, nil, nil
	summary, err := json.Marshal(brief)
	if err != nil {
		return ch, fmt.Errorf("overview: %w", err)
	}
	if err := s.st.PutOverview(ctx, summary, data, in.Now); err != nil {
		return ch, err
	}
	s.log.Debug("actions recomputed", "all", sc.all, "groups", len(sc.groups), "hosts", len(sc.hosts),
		"duration", time.Since(start).Round(time.Millisecond).String())
	if ch.Opened+ch.Changed+ch.Closed > 0 {
		s.log.Info("actions updated", "opened", ch.Opened, "changed", ch.Changed, "closed", ch.Closed)
	}
	return ch, nil
}

// alertHosts counts the hosts of the alert actions and container alerts.
func alertHosts(actionHosts []string, cs []ContainerAlert) int {
	hosts := map[string]bool{}
	for _, id := range actionHosts {
		hosts[id] = true
	}
	for _, c := range cs {
		hosts[c.HostID] = true
	}
	return len(hosts)
}

func compareGroups(a, b store.Group) int {
	return cmp.Or(strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Source, b.Source))
}

// groups computes the package-upgrade actions and the overview parts of
// the groups q selects, from their findings in group and host order: only
// one host's findings of one group are held at a time.
func (s *Service) groups(ctx context.Context, in Input, q store.FindingQuery) ([]store.Action, map[store.Group]*part, error) {
	parts := map[store.Group]*part{}
	var out []store.Action
	var (
		u      *upgrade
		p      *part
		hostID string
		batch  []rated
	)
	flushHost := func() {
		if u != nil && len(batch) > 0 {
			u.host(hostID, batch)
		}
		batch = batch[:0]
	}
	flushGroup := func() {
		flushHost()
		if u != nil {
			if a, ok := u.action(in); ok {
				out = append(out, a)
			}
		}
	}
	err := s.st.EachOpenFinding(ctx, q, func(f store.Finding) error {
		f = in.Data.intern.finding(f)
		g := store.Group{Ecosystem: f.Ecosystem, Source: f.Source}
		switch {
		case u == nil || g != u.g:
			flushGroup()
			u, p = newUpgrade(g), newPart()
			parts[g] = p
		case f.HostID != hostID:
			flushHost()
		}
		hostID = f.HostID
		p.add(in, f, s.o.Causes)
		if actionable(in, f) {
			batch = append(batch, rate(f, in.Data))
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	flushGroup()
	return out, parts, nil
}

// hostLevel computes the service-restart, host-reboot and apt-sources
// actions of hostIDs, from their host-level findings in host order.
func (s *Service) hostLevel(ctx context.Context, in Input, q store.FindingQuery, hostIDs []string) ([]store.Action, error) {
	var out []store.Action
	done := map[string]bool{}
	var hostID string
	var batch []rated
	flush := func() {
		if hostID != "" {
			out = append(out, hostActions(in, hostID, batch)...)
			done[hostID] = true
		}
		batch = batch[:0]
	}
	err := s.st.EachOpenFinding(ctx, q, func(f store.Finding) error {
		if f.HostID != hostID {
			flush()
			hostID = f.HostID
		}
		if actionable(in, f) {
			batch = append(batch, rate(in.Data.intern.finding(f), in.Data))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	flush()
	for _, id := range hostIDs {
		if !done[id] {
			out = append(out, hostActions(in, id, nil)...)
		}
	}
	return out, nil
}

// interner shares the strings that repeat across findings (host IDs,
// advisories, sources), which the parts keep: each row read is a new copy.
type interner map[string]string

func newInterner() interner { return interner{} }

func (in interner) s(v string) string {
	if in == nil {
		return v
	}
	if x, ok := in[v]; ok {
		return x
	}
	in[v] = v
	return v
}

func (in interner) finding(f store.Finding) store.Finding {
	f.HostID, f.Ecosystem, f.Source, f.Advisory = in.s(f.HostID), in.s(f.Ecosystem), in.s(f.Source), in.s(f.Advisory)
	f.Urgency, f.Installed = in.s(f.Urgency), in.s(f.Installed)
	return f
}
