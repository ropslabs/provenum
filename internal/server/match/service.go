package match

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// DefaultAptListsMaxAge is how old a host's apt lists may be before a fix
// that is not installable from them is explained by their age (ADR 0010).
const DefaultAptListsMaxAge = 48 * time.Hour

// TrackerFeed is the feed the Debian matcher reads.
const TrackerFeed = "debian-tracker"

// Options configure a Service.
type Options struct {
	Now            func() time.Time
	AptListsMaxAge time.Duration
}

// Service recomputes findings when a host's inventory or the advisory data
// changes. Recomputes run one at a time, in the background.
type Service struct {
	st    store.Store
	log   *slog.Logger
	o     Options
	mu    sync.Mutex
	all   bool
	hosts map[string]bool
	wake  chan struct{}
}

// New returns a Service. Every host is matched once when it runs, so that
// findings follow data that changed while the server was down.
func New(st store.Store, log *slog.Logger, o Options) *Service {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.AptListsMaxAge <= 0 {
		o.AptListsMaxAge = DefaultAptListsMaxAge
	}
	return &Service{st: st, log: log, o: o, all: true, hosts: map[string]bool{}, wake: make(chan struct{}, 1)}
}

// HostChanged schedules a recompute of the host: its inventory, snapshot or
// coverage changed.
func (s *Service) HostChanged(hostID string) {
	s.mu.Lock()
	s.hosts[hostID] = true
	s.mu.Unlock()
	s.signal()
}

// FeedChanged schedules a recompute of every host if the feed is one the
// matcher reads. Only accepted imports call it: a rejected import leaves the
// current data, and so the findings, as they are.
func (s *Service) FeedChanged(feed string) {
	if feed != TrackerFeed {
		return
	}
	s.mu.Lock()
	s.all = true
	s.mu.Unlock()
	s.signal()
}

func (s *Service) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Run recomputes scheduled hosts until ctx ends.
func (s *Service) Run(ctx context.Context) {
	s.signal()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		}
		s.mu.Lock()
		all, hosts := s.all, s.hosts
		s.all, s.hosts = false, map[string]bool{}
		s.mu.Unlock()
		ids, err := s.pending(ctx, all, hosts)
		if err != nil {
			s.log.Error("match: list hosts", "err", err)
			continue
		}
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			if _, err := s.Host(ctx, id); err != nil && ctx.Err() == nil {
				s.log.Error("match failed", "host_id", id, "err", err)
			}
		}
	}
}

// pending lists the hosts to recompute. Archived hosts are not collected,
// and their findings stay as they were.
func (s *Service) pending(ctx context.Context, all bool, hosts map[string]bool) ([]string, error) {
	list, err := s.st.ListHosts(ctx)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, h := range list {
		if !h.Archived() && (all || hosts[h.ID]) {
			ids = append(ids, h.ID)
		}
	}
	return ids, nil
}

// Result says what a recompute changed.
type Result struct {
	Status  string
	Opened  int // new or reopened
	Changed int // open findings whose state or details changed
	Closed  int
}

// Host recomputes the findings of one host now.
func (s *Service) Host(ctx context.Context, hostID string) (Result, error) {
	in, err := s.snapshot(ctx, hostID)
	if err != nil {
		return Result{}, err
	}
	in.MaxListAge = s.o.AptListsMaxAge
	var res Result
	err = s.st.MatchHost(ctx, hostID, func(v store.MatchView) (*store.FindingChanges, error) {
		ch, err := s.plan(v, hostID, in)
		if ch != nil {
			res = summarise(ch)
		}
		return ch, err
	})
	if err != nil {
		return Result{}, fmt.Errorf("match host %s: %w", hostID, err)
	}
	if res.Opened+res.Changed+res.Closed > 0 {
		s.log.Info("findings updated", "host_id", hostID, "status", res.Status, "opened", res.Opened, "changed", res.Changed, "closed", res.Closed)
	}
	return res, nil
}

func summarise(ch *store.FindingChanges) Result {
	r := Result{Status: ch.State.Status}
	for _, f := range ch.Findings {
		switch {
		case !store.FindingOpen(f.State):
			r.Closed++
		case f.ID == 0 || f.OpenedAt.Equal(f.UpdatedAt):
			r.Opened++
		default:
			r.Changed++
		}
	}
	return r
}

// snapshotView is the part of a snapshot the matcher reads.
type snapshotView struct {
	CollectedAt time.Time                `json:"collected_at"`
	Collectors  []model.CollectorRun     `json:"collectors"`
	AptLists    []model.AptList          `json:"apt_lists"`
	Available   []model.AvailablePackage `json:"available"`
	Host        *struct {
		Kernel *model.Kernel `json:"kernel"`
	} `json:"host"`
}

// Reasons when a part of the latest snapshot is unknown (ADR 0010).
const (
	AptUnknown    = "package lists unknown (aptsources failed)"
	KernelUnknown = "kernel unknown (kernel collector failed)"
	kernelMissing = "kernel unknown (not collected)"
	imagesUnknown = "installed kernels unknown (dpkg file index unavailable)"
)

// snapshot reads the host's package lists and kernel from its latest
// snapshot: they are kept nowhere else.
func (s *Service) snapshot(ctx context.Context, hostID string) (DebianInput, error) {
	in := DebianInput{AptUnknown: AptUnknown, KernelUnknown: KernelUnknown}
	snap, err := s.st.LatestSnapshot(ctx, hostID)
	if errors.Is(err, store.ErrNotFound) {
		return in, nil
	}
	if err != nil {
		return in, fmt.Errorf("latest snapshot: %w", err)
	}
	var sv snapshotView
	if err := json.Unmarshal(snap.JSON, &sv); err != nil {
		return in, nil //nolint:nilerr // a stored snapshot that does not parse: unknown, not fatal
	}
	in.CollectedAt = sv.CollectedAt
	ok := func(name string) bool {
		return slices.ContainsFunc(sv.Collectors, func(c model.CollectorRun) bool { return c.Name == name && c.Status == model.StatusOK })
	}
	if ok("aptsources") {
		in.Apt, in.AptUnknown = NewApt(sv.AptLists, sv.Available), ""
	}
	if !slices.ContainsFunc(sv.Collectors, func(c model.CollectorRun) bool { return c.Name == "kernel" }) {
		in.KernelUnknown = kernelMissing
	}
	if ok("kernel") && sv.Host != nil && sv.Host.Kernel != nil {
		k := sv.Host.Kernel
		if k.Installed == nil {
			in.KernelUnknown = imagesUnknown
		} else {
			in.Kernel = &KernelInput{Running: k.Running, Build: k.Build, RunningPackage: k.RunningPackage, Images: k.Installed}
			in.KernelUnknown = ""
		}
	}
	return in, nil
}

// plan computes the changes of one host inside the match transaction.
func (s *Service) plan(v store.MatchView, hostID string, in DebianInput) (*store.FindingChanges, error) {
	asset, err := v.Asset()
	if err != nil || asset == nil {
		return nil, err // never ingested: nothing to match
	}
	now := s.o.Now().UTC().Truncate(time.Second)
	ch := &store.FindingChanges{State: store.MatchState{HostID: hostID, ComputedAt: now}}
	cov, err := v.Coverage()
	if err != nil {
		return nil, err
	}
	dpkg := cov["dpkg"]
	if dpkg.LastSuccess.IsZero() {
		ch.State.Status = store.MatchNoInventory
		ch.State.Gaps = []string{"no package inventory yet (dpkg has not succeeded on this host)"}
		return ch, nil
	}
	if now := store.OSKey(asset.OSID, asset.OSVersionID, asset.OSCodename); asset.InventoryOS != "" && asset.InventoryOS != now {
		// Upgraded in place, and dpkg failed since: the kept packages are
		// those of the old release. Matching them would guess.
		ch.State.Status = store.MatchNoInventory
		ch.State.Gaps = []string{"package inventory is from " + asset.InventoryOS + ", but the host now runs " + osName(asset) +
			": not matched until dpkg succeeds again"}
		return ch, nil
	}
	if asset.OSID != "debian" {
		ch.State.Status = store.MatchNoAdvisoryData
		ch.State.Gaps = []string{"no advisory data for " + osName(asset) + ": Provenum matches Debian hosts so far"}
		return ch, nil
	}
	feed, err := v.FeedState(TrackerFeed)
	if err != nil {
		return nil, err
	}
	release := asset.OSCodename
	switch {
	case feed.Gen == 0:
		ch.State.Status = store.MatchNoAdvisoryData
		ch.State.Gaps = []string{"no advisory data: the Debian Security Tracker has not been imported yet"}
		return ch, nil
	case release == "" || !slices.Contains(feed.Releases, release):
		// Also when a release left the feed: its findings stay open
		// (ADR 0010); os-migration follows from the EOL data.
		ch.State.Status = store.MatchNoAdvisoryData
		ch.State.Gaps = []string{"no advisory data for " + osName(asset)}
		return ch, nil
	}
	ch.State.Status, ch.State.Ecosystem, ch.State.FeedGen = store.MatchMatched, Ecosystem(release), feed.Gen

	components, err := v.Components(0)
	if err != nil {
		return nil, err
	}
	list := make([]store.Component, 0, len(components))
	for _, c := range components {
		list = append(list, c)
	}
	existing, err := v.Findings(0)
	if err != nil {
		return nil, err
	}
	installed := Installed(list)
	sources := map[string]bool{}
	for src := range installed {
		sources[src] = true
	}
	for _, f := range existing {
		if store.FindingOpen(f.State) && f.Ecosystem == Ecosystem(release) {
			sources[f.Source] = true
		}
	}
	names := make([]string, 0, len(sources))
	for src := range sources {
		names = append(names, src)
	}
	slices.Sort(names)
	rows, err := v.DebianAdvisories(release, names)
	if err != nil {
		return nil, err
	}
	in.Release, in.Components, in.Advisories = release, list, rows
	listed := make(map[string]bool, len(rows))
	for _, r := range rows {
		listed[r.Source+"\x00"+r.Advisory] = true
	}
	dpkgOK := dpkg.Status == string(model.StatusOK)
	l := lifecycle{now: now, ecosystem: Ecosystem(release), release: release, dpkgOK: dpkgOK,
		installed: installed, outcomes: Debian(in), listed: listed}
	if rk := kernelOf(in, installed); rk.proven() {
		l.runningKernel = rk.source
	}
	ch.Findings = l.plan(existing)

	// Findings of an earlier release of the host (upgraded in place).
	for _, f := range existing {
		if f.Ecosystem != Ecosystem(release) && store.FindingOpen(f.State) && dpkgOK {
			ch.Findings = append(ch.Findings, closeFinding(f, store.FindingPackageRemoved,
				reasonUpgraded(f.Ecosystem, Ecosystem(release)), now))
		}
	}

	if !dpkgOK {
		ch.State.Gaps = append(ch.State.Gaps, "package inventory from "+dpkg.LastSuccess.UTC().Format(time.DateTime)+
			" UTC: dpkg failed since, so no finding closes until it succeeds again")
	}
	if in.Apt == nil {
		ch.State.Gaps = append(ch.State.Gaps, in.AptUnknown+": fixes are not checked against the host's package sources")
	}
	ch.State.Gaps = append(ch.State.Gaps, KernelGaps(in)...)
	return ch, nil
}

func osName(a *store.Asset) string {
	switch {
	case a.OSPrettyName != "":
		return a.OSPrettyName
	case a.OSID != "":
		return a.OSID + " " + a.OSVersionID
	}
	return "an unknown OS"
}
