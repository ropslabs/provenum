package actions

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Feeds the priorities are based on.
const (
	kevFeed  = "kev"
	epssFeed = "epss"
)

// Options configure the service.
type Options struct {
	Now func() time.Time
	// Settle is how long the service waits after a change for more
	// changes before it recomputes (a matcher run over many hosts).
	Settle time.Duration
	// StaleAfter is the staleness limit per feed (kev, epss).
	StaleAfter map[string]time.Duration
}

// Service keeps the stored actions in line with the findings.
type Service struct {
	st   store.Store
	log  *slog.Logger
	o    Options
	wake chan struct{}
	mu   sync.Mutex // one recompute at a time
}

// New returns a service; call Run to keep the actions current.
func New(st store.Store, log *slog.Logger, o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Service{st: st, log: log, o: o, wake: make(chan struct{}, 1)}
}

// Changed schedules a recompute: findings or match states changed.
func (s *Service) Changed() {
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

// Run recomputes the actions at start and after every change, until ctx
// ends.
func (s *Service) Run(ctx context.Context) {
	s.Changed()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		if s.o.Settle > 0 {
			t := time.NewTimer(s.o.Settle)
		settle:
			for {
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-s.wake:
					t.Reset(s.o.Settle)
				case <-t.C:
					break settle
				}
			}
		}
		if _, err := s.Recompute(ctx); err != nil && ctx.Err() == nil {
			s.log.Error("actions: recompute failed", "err", err)
		}
	}
}

// Recompute computes every action from the current findings and stores
// them.
func (s *Service) Recompute(ctx context.Context) (store.ActionChanges, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	in, err := s.input(ctx)
	if err != nil {
		return store.ActionChanges{}, err
	}
	ch, err := s.st.ApplyActions(ctx, Build(in), in.Now)
	if err != nil {
		return ch, fmt.Errorf("store actions: %w", err)
	}
	if ch.Opened+ch.Changed+ch.Closed > 0 {
		s.log.Info("actions updated", "opened", ch.Opened, "changed", ch.Changed, "closed", ch.Closed)
	}
	return ch, nil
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
	in.Notes = feedNotes(feeds, s.o.StaleAfter, in.Now)
	return in, nil
}

// LoadInput reads what the actions, the summary and the watchlist are
// computed from: the active hosts, their assets, match states and open
// findings, and the exploitation data. Notes are left empty.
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
	if in.Findings, err = st.OpenFindings(ctx); err != nil {
		return in, fmt.Errorf("findings: %w", err)
	}
	if in.Data, err = LoadData(ctx, st, in.Findings); err != nil {
		return in, err
	}
	return in, nil
}

// LoadData reads the KEV entries and EPSS scores of the findings'
// advisories.
func LoadData(ctx context.Context, st store.Store, findings []store.Finding) (Data, error) {
	var d Data
	var cves []string
	seen := map[string]bool{}
	for _, f := range findings {
		if strings.HasPrefix(f.Advisory, "CVE-") && !seen[f.Advisory] {
			seen[f.Advisory] = true
			cves = append(cves, f.Advisory)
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
	if e := feeds[epssFeed]; len(e.DataDate) >= len(time.DateOnly) {
		d.EPSSDate = e.DataDate[:len(time.DateOnly)]
	}
	return d, nil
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
		case staleAfter[f.name] > 0 && now.Sub(st.LastSuccess) > staleAfter[f.name]:
			out = append(out, f.title+" data is stale (last checked "+st.LastSuccess.UTC().Format(time.DateTime)+" UTC)")
		}
	}
	return out
}
