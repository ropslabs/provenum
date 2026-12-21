package actions

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/server/match"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Feeds the priorities are based on.
const (
	kevFeed  = "kev"
	epssFeed = "epss"
)

// DefaultInterval is the least time between two recomputes: changes in
// between are collected and recomputed together (ADR 0013, amendment of
// 2026-12-10), so a burst of uploads does not keep the database busy.
const DefaultInterval = 5 * time.Second

// Options configure the service.
type Options struct {
	Now func() time.Time
	// Interval is the least time between two recomputes (DefaultInterval).
	Interval time.Duration
	// Policy: the alert threshold and the staleness limits of the feeds
	// priorities depend on.
	Policy Policy
	// Causes sort the reasons of findings for the overview; nil: each
	// reason is its own cause.
	Causes Causes
	// OwnImages: images.own, the images the operator builds
	// (image-rebuild instead of image-refresh).
	OwnImages []string
}

// Service keeps the stored actions and the overview in line with the
// findings. It recomputes only what changed: the groups (ecosystem,
// source) whose findings changed and the hosts whose state did, reading
// their findings one at a time; everything at start and after a change of
// the exploitation data.
type Service struct {
	st   store.Store
	log  *slog.Logger
	o    Options
	wake chan struct{}

	pmu     sync.Mutex
	pending scope

	mu    sync.Mutex            // one recompute at a time
	parts map[store.Group]*part // nil until the first full recompute
	// routine: the routine line per host (routineHost), set with parts.
	routine map[string]RoutineHost
}

// scope is what a recompute covers.
type scope struct {
	all    bool
	groups map[store.Group]bool
	hosts  map[string]bool
}

func (sc *scope) merge(o scope) {
	sc.all = sc.all || o.all
	for g := range o.groups {
		if sc.groups == nil {
			sc.groups = map[store.Group]bool{}
		}
		sc.groups[g] = true
	}
	for h := range o.hosts {
		if sc.hosts == nil {
			sc.hosts = map[string]bool{}
		}
		sc.hosts[h] = true
	}
}

func (sc *scope) empty() bool { return !sc.all && len(sc.groups) == 0 && len(sc.hosts) == 0 }

// inScope reports whether an action key is recomputed by sc.
func (sc *scope) inScope(key string) bool {
	if sc.all {
		return true
	}
	kind, rest, _ := strings.Cut(key, ":")
	switch kind {
	case store.ActionPackageUpgrade:
		i := strings.LastIndex(rest, ":")
		return i > 0 && sc.groups[store.Group{Ecosystem: rest[:i], Source: rest[i+1:]}]
	case store.ActionServiceRestart, store.ActionHostReboot:
		return sc.hosts[rest]
	case store.ActionAptSources:
		_, id, _ := strings.Cut(rest, ":")
		return sc.hosts[id]
	case store.ActionOSMigration:
		return true // recomputed every time, from the match states
	case store.ActionImageRefresh, store.ActionImageRebuild:
		return true // recomputed every time, from the parts of all groups
	}
	return false
}

// New returns a service; call Run to keep the actions current.
func New(st store.Store, log *slog.Logger, o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Interval <= 0 {
		o.Interval = DefaultInterval
	}
	same := func(r string) string { return r }
	if o.Causes.Fix == nil {
		o.Causes.Fix = same
	}
	if o.Causes.Unconfirmed == nil {
		o.Causes.Unconfirmed = same
	}
	return &Service{st: st, log: log, o: o, wake: make(chan struct{}, 1)}
}

// Changed schedules a recompute of everything: hosts were archived or
// restored, the watchlist changed, or the data every priority depends on
// changed.
func (s *Service) Changed() {
	s.pmu.Lock()
	s.pending.all = true
	s.pmu.Unlock()
	s.signal()
}

// Matched schedules a recompute after a match of a host: of the groups
// whose findings changed, and of the host's own actions. A host whose
// match state changed reports all its groups (match.Options.Matched).
func (s *Service) Matched(hostID string, groups []store.Group) {
	s.pmu.Lock()
	if s.pending.hosts == nil {
		s.pending.hosts = map[string]bool{}
	}
	if s.pending.groups == nil {
		s.pending.groups = map[store.Group]bool{}
	}
	s.pending.hosts[hostID] = true
	for _, g := range groups {
		s.pending.groups[g] = true
	}
	s.pmu.Unlock()
	s.signal()
}

func (s *Service) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// FeedChanged schedules a recompute after an import of a feed the
// priorities depend on.
func (s *Service) FeedChanged(feed string) {
	if feed == kevFeed || feed == epssFeed {
		s.Changed()
	}
}

// Run recomputes everything at start, then what changed, at most once per
// Interval, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	s.Changed()
	var last time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		if wait := s.o.Interval - time.Since(last); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		last = time.Now()
		if _, err := s.Flush(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("actions: recompute failed", "err", err)
		}
	}
}

// Flush recomputes what changed since the last recompute, now.
func (s *Service) Flush(ctx context.Context) (store.ActionChanges, error) {
	s.pmu.Lock()
	sc := s.pending
	s.pending = scope{}
	s.pmu.Unlock()
	if sc.empty() {
		return store.ActionChanges{}, nil
	}
	ch, err := s.recompute(ctx, sc)
	if err != nil {
		// Not lost: recomputed with the next change.
		s.pmu.Lock()
		s.pending.merge(sc)
		s.pmu.Unlock()
	}
	return ch, err
}

// Recompute computes every action and the overview from the current
// findings and stores them.
func (s *Service) Recompute(ctx context.Context) (store.ActionChanges, error) {
	return s.recompute(ctx, scope{all: true})
}

func (s *Service) input(ctx context.Context) (Input, error) {
	in, err := LoadInput(ctx, s.st, s.o.Now())
	if err != nil {
		return in, err
	}
	feeds, err := s.st.FeedStates(ctx)
	if err != nil {
		return in, fmt.Errorf("feed states: %w", err)
	}
	in.Notes = feedNotes(feeds, s.o.Policy.StaleAfter, in.Now)
	in.Images = NewImageRules(s.o.OwnImages)
	return in, nil
}

// LoadInput reads the active hosts, their assets and match states: what
// actions and overview need besides the findings and the exploitation data,
// which are read per recompute (Findings and Data stay empty).
func LoadInput(ctx context.Context, st store.Store, now time.Time) (Input, error) {
	in := Input{Now: now.UTC().Truncate(time.Second), Hosts: map[string]store.Host{}}
	hosts, err := st.ListHosts(ctx)
	if err != nil {
		return in, fmt.Errorf("hosts: %w", err)
	}
	for _, h := range hosts {
		if h.ArchivedAt.IsZero() {
			in.Hosts[h.ID] = h
		}
	}
	if in.Assets, err = st.ListAssets(ctx); err != nil {
		return in, fmt.Errorf("assets: %w", err)
	}
	if in.States, err = st.MatchStates(ctx); err != nil {
		return in, fmt.Errorf("match states: %w", err)
	}
	ws, err := st.WhereWorkloads(ctx, store.WorkloadContainer, nil, false)
	if err != nil {
		return in, fmt.Errorf("containers: %w", err)
	}
	eol, err := st.EOLReleases(ctx, "debian")
	if err != nil {
		return in, fmt.Errorf("debian releases: %w", err)
	}
	feedStates, err := st.FeedStates(ctx)
	if err != nil {
		return in, fmt.Errorf("feed states: %w", err)
	}
	releases := match.NewContainerReleases(eol, feedStates)
	in.Containers = ContainerInfos(ws, func(w store.Workload) string {
		_, _, why := releases.Of(w)
		return why
	})
	return in, nil
}

// LoadData reads the KEV entries and EPSS scores of the findings'
// advisories.
func LoadData(ctx context.Context, st store.Store, p Policy, now time.Time, findings []store.Finding) (Data, error) {
	advs := make([]string, 0, len(findings))
	for _, f := range findings {
		advs = append(advs, f.Advisory)
	}
	return LoadDataFor(ctx, st, p, now, advs)
}

// LoadDataFor reads the KEV entries and EPSS scores of advisories, with
// the policy's threshold, whether the EPSS data is stale at now, and the
// operator's watchlist.
func LoadDataFor(ctx context.Context, st store.Store, p Policy, now time.Time, advisories []string) (Data, error) {
	d := Data{EPSSMin: p.EPSSMin}
	var cves []string
	seen := map[string]bool{}
	for _, a := range advisories {
		if strings.HasPrefix(a, "CVE-") && !seen[a] {
			seen[a] = true
			cves = append(cves, a)
		}
	}
	var err error
	if d.KEV, err = st.KEV(ctx, cves); err != nil {
		return d, fmt.Errorf("KEV: %w", err)
	}
	if d.EPSS, err = st.EPSS(ctx, cves); err != nil {
		return d, fmt.Errorf("EPSS: %w", err)
	}
	feeds, err := st.FeedStates(ctx)
	if err != nil {
		return d, fmt.Errorf("feed states: %w", err)
	}
	e := feeds[epssFeed]
	if len(e.DataDate) >= len(time.DateOnly) {
		d.EPSSDate = e.DataDate[:len(time.DateOnly)]
	}
	d.EPSSStale = stale(e, p.StaleAfter[epssFeed], now)
	watch, err := st.Watchlist(ctx)
	if err != nil {
		return d, err
	}
	d.Watch = NewWatchlist(watch)
	return d, nil
}

// KernelAlerts returns the alert criteria beyond CISA KEV for the
// matcher (match.Options.Alerts): the EPSS threshold, unless the class is
// off or the EPSS data is stale (no alert from stale scores, ADR 0015),
// and the operator's watchlist.
func KernelAlerts(ctx context.Context, st store.Store, p Policy, now time.Time) (match.AlertCriteria, error) {
	var c match.AlertCriteria
	feeds, err := st.FeedStates(ctx)
	if err != nil {
		return c, fmt.Errorf("feed states: %w", err)
	}
	if m := (Data{EPSSMin: p.EPSSMin}).epssMin(); m < 1 && !stale(feeds[epssFeed], p.StaleAfter[epssFeed], now) {
		c.EPSSMin = m
	}
	entries, err := st.Watchlist(ctx)
	if err != nil {
		return c, err
	}
	if w := NewWatchlist(entries); w != nil {
		c.Watched = func(f store.Finding) bool { return len(w.Match(f)) > 0 }
	}
	return c, nil
}

// KernelAlerts is KernelAlerts with the service's policy, now.
func (s *Service) KernelAlerts(ctx context.Context) (match.AlertCriteria, error) {
	return KernelAlerts(ctx, s.st, s.o.Policy, s.o.Now())
}

// stale: the feed was imported, but not checked within limit (0: never
// stale).
func stale(st store.FeedState, limit time.Duration, now time.Time) bool {
	return st.Gen != 0 && limit > 0 && now.Sub(st.LastSuccess) > limit
}

// feedNotes say what priorities cannot be based on: KEV or EPSS data
// missing or stale (unknown is not absent: principle 8).
func feedNotes(feeds map[string]store.FeedState, staleAfter map[string]time.Duration, now time.Time) []string {
	var out []string
	for _, f := range []struct{ name, title string }{{kevFeed, "CISA KEV"}, {epssFeed, "EPSS"}} {
		st := feeds[f.name]
		switch {
		case st.Gen == 0:
			out = append(out, "no "+f.title+" data yet: priority without it")
		case stale(st, staleAfter[f.name], now):
			out = append(out, f.title+" data is stale (last checked "+st.LastSuccess.UTC().Format(time.DateTime)+" UTC)")
		}
	}
	return out
}
