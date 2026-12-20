package match

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/feeds"
	"github.com/ropslabs/provenum/internal/server/store"
	"github.com/ropslabs/provenum/internal/server/upgradelog"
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
	// EOLStaleAfter is how old the endoflife.date data may be to decide a
	// release's support; default: the endoflife feed's staleness limit.
	EOLStaleAfter time.Duration
	// Matched is called after every successful match of a host with the
	// groups (ecosystem, source) whose findings changed; when the host's
	// match state changed (what it needs apart from findings, its OS
	// support), with every group of its open findings. The actions
	// recompute from it; nil: nothing is called.
	Matched func(hostID string, groups []store.Group)
	// Alerts returns the alert criteria beyond CISA KEV (EPSS threshold,
	// watchlist): a kernel CVE without data for an Ubuntu host's variant
	// that would be an alert is to check (ubuntukernel.go). nil: CISA KEV
	// only.
	Alerts func(ctx context.Context) (AlertCriteria, error)
}

// Service recomputes findings when a host's inventory or the advisory data
// changes. Recomputes run one at a time, in the background.
type Service struct {
	st     store.Store
	log    *slog.Logger
	o      Options
	eolMap feeds.EOLMap
	rules  supportRules
	assess assessments // Debian's tracker rows
	ubuntu assessments // Canonical's rows (ubuntu.go)
	// ubuntuKernel: Canonical's kernel rows, by variant (ubuntukernel.go).
	ubuntuKernel assessments
	kernelFacts  kernelFactsCache
	mu           sync.Mutex
	all          bool
	hosts        map[string]bool
	wake         chan struct{}
}

// New returns a Service. Every host is matched once when it runs, so that
// findings follow data that changed while the server was down.
func New(st store.Store, log *slog.Logger, o Options) (*Service, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.AptListsMaxAge <= 0 {
		o.AptListsMaxAge = DefaultAptListsMaxAge
	}
	if o.EOLStaleAfter <= 0 {
		for _, src := range feeds.Defaults() {
			if src.Name == feeds.EOLFeed {
				o.EOLStaleAfter = src.StaleAfter
			}
		}
	}
	m, err := feeds.LoadEOLMap()
	if err != nil {
		return nil, err
	}
	return &Service{st: st, log: log, o: o, eolMap: m, ubuntu: assessments{read: readUbuntu}, ubuntuKernel: assessments{read: readUbuntuKernel}, all: true, hosts: map[string]bool{},
		wake: make(chan struct{}, 1)}, nil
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
// current data, and so the findings, as they are. KEV and EPSS decide which
// CVEs without data for an Ubuntu host's kernel variant are to check
// (ubuntukernel.go).
func (s *Service) FeedChanged(feed string) {
	switch feed {
	case TrackerFeed, feeds.UbuntuFeed, feeds.EOLFeed, feeds.SecuritySupportFeed, feeds.KEVFeed, feeds.EPSSFeed:
		s.AlertsChanged()
	}
}

// AlertsChanged schedules a recompute of every host: the watchlist or the
// alert policy changed, which decide which CVEs without data for an Ubuntu
// host's kernel variant are to check.
func (s *Service) AlertsChanged() {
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

// Run recomputes scheduled hosts until ctx ends, and every host once a day
// after midnight UTC: support states depend on the date.
func (s *Service) Run(ctx context.Context) {
	s.signal()
	day := time.NewTimer(untilNextDay(s.o.Now()))
	defer day.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-day.C:
			s.mu.Lock()
			s.all = true
			s.mu.Unlock()
			day.Reset(untilNextDay(s.o.Now()))
		}
		s.mu.Lock()
		all, hosts := s.all, s.hosts
		s.all, s.hosts = false, map[string]bool{}
		s.mu.Unlock()
		ids, err := s.pending(ctx, all, hosts)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.log.Error("match: list hosts", "err", err)
			continue
		}
		start := time.Now()
		failed := 0
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			if _, err := s.Host(ctx, id); err != nil && ctx.Err() == nil {
				failed++
				s.log.Error("match failed", "host_id", id, "err", err)
			}
		}
		if len(ids) > 0 {
			// The duration of a full rematch is a scale target (ADR 0013).
			s.log.Info("match pass done", "hosts", len(ids), "all", all, "failed", failed,
				"duration", time.Since(start).Round(time.Millisecond).String())
		}
	}
}

// untilNextDay is the time to one minute after the next midnight UTC.
func untilNextDay(now time.Time) time.Duration {
	next := now.UTC().Truncate(24 * time.Hour).Add(24*time.Hour + time.Minute)
	return next.Sub(now)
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
	if s.o.Alerts != nil {
		if in.alerts, err = s.o.Alerts(ctx); err != nil {
			return Result{}, fmt.Errorf("match host %s: alert criteria: %w", hostID, err)
		}
	}
	var res Result
	var groups []store.Group
	err = s.st.MatchHost(ctx, hostID, func(v store.MatchView) (*store.FindingChanges, error) {
		ch, err := s.plan(v, hostID, in)
		if ch != nil && err == nil {
			res = summarise(ch)
			groups, err = changedGroups(v, ch)
		}
		return ch, err
	})
	if err != nil {
		return Result{}, fmt.Errorf("match host %s: %w", hostID, err)
	}
	if s.o.Matched != nil {
		s.o.Matched(hostID, groups)
	}
	if res.Opened+res.Changed+res.Closed > 0 {
		s.log.Info("findings updated", "host_id", hostID, "status", res.Status, "opened", res.Opened, "changed", res.Changed, "closed", res.Closed)
	}
	return res, nil
}

// changedGroups are the groups whose findings a match changes, or, if it
// changes the host's match state in what the actions and the overview read
// (pending restarts and reboots, package sources, security support, OS
// support), every group of the host's open findings before and after.
func changedGroups(v store.MatchView, ch *store.FindingChanges) ([]store.Group, error) {
	set := map[store.Group]bool{}
	for _, f := range ch.Findings {
		set[store.Group{Ecosystem: f.Ecosystem, Source: f.Source}] = true
	}
	prev, err := v.MatchState()
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return nil, err
	}
	st := ch.State
	if err != nil || prev.Status != st.Status || prev.Ecosystem != st.Ecosystem || !sameJSON(prev.Pending, st.Pending) ||
		!sameJSON(prev.OSSupport, st.OSSupport) {
		existing, err := v.Findings(0)
		if err != nil {
			return nil, err
		}
		for _, f := range existing {
			if store.FindingOpen(f.State) {
				set[store.Group{Ecosystem: f.Ecosystem, Source: f.Source}] = true
			}
		}
	}
	out := make([]store.Group, 0, len(set))
	for g := range set {
		out = append(out, g)
	}
	slices.SortFunc(out, func(a, b store.Group) int {
		return cmp.Or(strings.Compare(a.Ecosystem, b.Ecosystem), strings.Compare(a.Source, b.Source))
	})
	return out, nil
}

// sameJSON compares two values as the store keeps them: in JSON, where an
// empty list and none are the same.
func sameJSON(a, b any) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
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
	AptSources  []model.AptSource        `json:"apt_sources"`
	Available   []model.AvailablePackage `json:"available"`
	Processes   []model.ProcessGroup     `json:"processes"`
	Privileged  []model.PrivilegedFile   `json:"privileged_files"`
	PackageLog  *model.PackageLog        `json:"package_log"`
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

// SnapshotReader reads a host's latest snapshot (store.Store implements
// it).
type SnapshotReader interface {
	LatestSnapshot(ctx context.Context, hostID string) (store.Snapshot, error)
}

func (s *Service) snapshot(ctx context.Context, hostID string) (DebianInput, error) {
	return LoadInput(ctx, s.st, hostID)
}

// LoadInput reads the host's package lists, process use and kernel from its
// latest snapshot: they are kept nowhere else. What is not in it, or did
// not parse, is unknown, with the reason.
func LoadInput(ctx context.Context, st SnapshotReader, hostID string) (DebianInput, error) {
	in := DebianInput{AptUnknown: AptUnknown, KernelUnknown: KernelUnknown, Restart: Restart{Unknown: restartNotCollected},
		Usage: usageUnknown()}
	snap, err := st.LatestSnapshot(ctx, hostID)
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
		in.Apt, in.AptUnknown, in.AptLists, in.AptSources = NewApt(sv.AptLists, sv.Available), "", sv.AptLists, sv.AptSources
	}
	ran := func(name string) bool {
		return slices.ContainsFunc(sv.Collectors, func(c model.CollectorRun) bool { return c.Name == name })
	}
	switch {
	case ok("procmaps"):
		in.Restart = NewRestart(sv.Processes)
		in.Restart.log = upgradelog.LogOf(sv.Collectors, sv.PackageLog)
		in.Usage.setProcesses(sv.Processes)
	case ran("procmaps"):
		in.Restart, in.Usage.procUnknown = Restart{Unknown: RestartUnknown}, useProcmapsFailed
	}
	switch {
	case ok("privileged"):
		in.Usage.setPrivileged(sv.Privileged)
	case ran("privileged"):
		in.Usage.privUnknown = usePrivilegedFailed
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
			for _, lp := range k.Livepatches {
				if lp.Enabled {
					in.Kernel.Livepatches = append(in.Kernel.Livepatches, lp.Name)
				}
			}
			in.KernelUnknown = ""
		}
		in.Reboot = rebootPending(k)
	}
	return in, nil
}

// rebootPending says why the host needs a reboot apart from its findings:
// a newer kernel installed than the one running, or /run/reboot-required.
func rebootPending(k *model.Kernel) string {
	switch {
	case k.RunningIsNewest != nil && !*k.RunningIsNewest && k.NewestInstalled != "":
		return "kernel " + k.NewestInstalled + " installed, " + k.Running + " running"
	case k.RebootRequired && len(k.RebootRequiredPackages) > 0:
		return "/run/reboot-required (" + names(k.RebootRequiredPackages) + ")"
	case k.RebootRequired:
		return "/run/reboot-required"
	}
	return ""
}

// plan computes the changes of one host and its containers inside the
// match transaction.
func (s *Service) plan(v store.MatchView, hostID string, in DebianInput) (*store.FindingChanges, error) {
	ch, err := s.planHost(v, hostID, in)
	if ch == nil || err != nil {
		return ch, err
	}
	return ch, s.planContainers(v, ch, ch.State.ComputedAt)
}

// planHost computes the changes of the host's own packages.
func (s *Service) planHost(v store.MatchView, hostID string, in DebianInput) (_ *store.FindingChanges, err error) {
	asset, err := v.Asset()
	if err != nil || asset == nil {
		return nil, err // never ingested: nothing to match
	}
	now := s.o.Now().UTC().Truncate(time.Second)
	ch := &store.FindingChanges{State: store.MatchState{HostID: hostID, ComputedAt: now}}
	sup, err := s.support(v, asset, in, now)
	if err != nil {
		return nil, err
	}
	var limits []store.SupportLimit
	var updates *store.HostUpdates
	origins := []store.PackageOrigin{}
	defer func() {
		ch.Origins = &origins
		ch.State.Pending = store.HostPending{Restarts: in.Restart.pending(), RestartUnknown: in.Restart.Unknown, Reboot: in.Reboot,
			AptSources: aptIssues(in), SecuritySupport: limits, Updates: updates}
		ch.State.OSSupport = sup
		users, unknown := in.Usage.users()
		ch.Users, ch.State.UsageUnknown = &users, unknown
		if g, ok := supportGap(sup, s.eolMap.Products[sup.Product].ExtendedName); ok {
			ch.State.Gaps = append(ch.State.Gaps, g)
		}
	}()
	cov, err := v.Coverage()
	if err != nil {
		return nil, err
	}
	dpkg := cov["dpkg"]
	if dpkg.LastSuccess.IsZero() {
		ch.State.Status = store.MatchNoInventory
		ch.State.Gaps = []store.Gap{{Short: "No package list yet", Detail: "no package inventory yet (dpkg has not succeeded on this host)"}}
		return ch, nil
	}
	if now := store.OSKey(asset.OSID, asset.OSVersionID, asset.OSCodename); asset.InventoryOS != "" && asset.InventoryOS != now {
		// Upgraded in place, and dpkg failed since: the kept packages are
		// those of the old release. Matching them would guess.
		ch.State.Status = store.MatchNoInventory
		ch.State.Gaps = []store.Gap{{Short: "Package list out of date after an OS upgrade",
			Detail: "package inventory is from " + asset.InventoryOS + ", but the host now runs " + osName(asset) +
				": not matched until dpkg succeeds again"}}
		return ch, nil
	}
	components, err := v.Components(0)
	if err != nil {
		return nil, err
	}
	list := make([]store.Component, 0, len(components))
	for _, c := range components {
		list = append(list, c)
	}
	rows, err := v.Loaded()
	if err != nil {
		return nil, err
	}
	in.Restart.setLoaded(rows, components)
	// What apt upgrade would install needs no advisory data, on any host
	// with dpkg and apt (Ubuntu too, ROADMAP M4 2.3); how old the
	// release's lists are is measured even without it.
	withRelease := in
	withRelease.Release = asset.OSCodename
	updates = hostUpdates(list, withRelease)
	d, ok := DistroOf(asset.OSID)
	if !ok {
		ch.State.Status = store.MatchNoAdvisoryData
		ch.State.Gaps = []store.Gap{{Short: "No vulnerability data for " + osName(asset) + " yet",
			Detail: "no advisory data for " + osName(asset) + ": Provenum matches Debian and Ubuntu hosts so far"}}
		return ch, nil
	}
	feed, err := v.FeedState(d.Feed())
	if err != nil {
		return nil, err
	}
	release := d.Release(asset)
	switch {
	case feed.Gen == 0:
		ch.State.Status = store.MatchNoAdvisoryData
		ch.State.Gaps = []store.Gap{{Short: "Vulnerability data not loaded yet",
			Detail: "no advisory data: " + d.DataName() + " has not been imported yet"}}
		return ch, nil
	case release == "" || !slices.Contains(feed.Releases, release):
		// Never imported, or no longer selected by the configuration: its
		// findings stay open (ADR 0010). A release that left the feed is
		// kept, frozen (ADR 0011).
		ch.State.Status = store.MatchNoAdvisoryData
		ch.State.Gaps = []store.Gap{{Short: "No vulnerability data for " + osName(asset),
			Detail: "no advisory data for " + osName(asset) + " (release not imported from " + d.DataName() + ")"}}
		return ch, nil
	}
	assess := &s.assess
	if d.Ubuntu() {
		assess = &s.ubuntu
	}
	in.Distro, in.FeedRelease = d, release
	eco := d.Ecosystem(release)
	ch.State.Status, ch.State.Ecosystem, ch.State.FeedGen = store.MatchMatched, eco, feed.Gen
	frozenSince, frozen := feed.Frozen(release)

	existing, err := v.Findings(0)
	if err != nil {
		return nil, err
	}
	installed := Installed(list)
	in.Kept = keptVersions(rows, installed)
	sources := map[string]bool{}
	for src := range installed {
		sources[src] = true
	}
	if major := debianMajor(asset.OSVersionID); major != "" {
		rules, err := s.rules.rules(v, major)
		if err != nil {
			return nil, err
		}
		limits = supportLimits(rules, slices.Sorted(maps.Keys(installed)), now)
	}
	open := map[string][]string{} // source -> advisories of its open findings
	for _, f := range existing {
		if store.FindingOpen(f.State) && f.Ecosystem == eco {
			sources[f.Source] = true
			open[f.Source] = append(open[f.Source], f.Advisory)
		}
	}
	names := make([]string, 0, len(sources))
	for src := range sources {
		names = append(names, src)
	}
	slices.Sort(names)
	// Shared per tracker generation (ADR 0013): every host with a source
	// reads its rows once, and the rows open at a version are computed once.
	srcs, err := assess.sources(v, feed.Gen, release, names)
	if err != nil {
		return nil, err
	}
	// Packages not from Debian are not matched with Debian's data (ADR 0015).
	all := maps.Clone(installed)
	n := 0
	for _, bins := range installed {
		n += len(bins)
	}
	foreign, uncertain := splitOrigins(newOrigins(d, in.Apt, func(src string) string { return newestDebian(srcs[src]) }, n), installed)
	in.Uncertain = uncertain
	origins = originsOf(0, foreign)
	if len(foreign) > 0 {
		list = slices.DeleteFunc(list, func(c store.Component) bool { _, ok := foreign[c.Ref()]; return ok })
	}
	in.Release = asset.OSCodename
	rk := in.kernelOf(installed)
	if d.Ubuntu() {
		// Ubuntu's kernel rows are by variant (ubuntukernel.go): those the
		// host needs join its sources' rows.
		ks, err := s.ubuntuKernel.sources(v, feed.Gen, release, kernelVariants(in, installed, rk, srcs, open))
		if err != nil {
			return nil, err
		}
		in.kernels = map[string]*sourceRows{}
		srcs = maps.Clone(srcs)
		for n, sr := range ks {
			if len(sr.rows) > 0 || n == rk.source {
				in.kernels[n], srcs[n] = sr, sr
			}
		}
		if rk.source != "" && len(ks[rk.source].rows) == 0 {
			rk.gaps = append(rk.gaps, noVariantData(rk, release))
		}
	}
	ch.State.Kernel = rk.run()
	if in.Kernel != nil {
		ch.State.Kernel.Livepatches = in.Kernel.Livepatches
	}
	in.Components, in.Advisories = list, assess.relevantRows(srcs, installed, rk, open, uncertain, in.kernelSource, in.Kept)
	if d.Ubuntu() {
		in.ESM = esmOf(in)
	}
	outcomes := Debian(in)
	var facts kernelFacts
	if d.Ubuntu() && rk.source != "" {
		if facts, err = s.kernelFacts.get(v, feed.Gen, release, in.alerts.EPSSMin); err != nil {
			return nil, err
		}
		extra, gaps := missingVariant(in, rk, release, facts)
		maps.Copy(outcomes, extra)
		rk.gaps = append(rk.gaps, gaps...)
	}
	in.ESM.Waiting = proOnlyWaiting(outcomes)
	// An open kernel finding whose advisory no longer lists the host's
	// variant: no data, never "not affected" (decided 2026-12-19), so it
	// stays while the advisory lists other variants in the release.
	kernelListed := map[string]bool{}
	dropped := map[string]string{}
	for _, f := range existing {
		if d.Ubuntu() && f.Ecosystem == eco && store.FindingOpen(f.State) && in.kernelSource(f.Source) && !listed(srcs, f.Source, f.Advisory) {
			ok, err := v.UbuntuKernelListed(release, f.Advisory)
			if err != nil {
				return nil, err
			}
			kernelListed[f.Advisory] = ok
			if _, open := outcomes[f.Source+"\x00"+f.Advisory]; ok && NoVariantData(f.Unconfirmed) && f.Source == rk.source && !open {
				dropped[f.Source+"\x00"+f.Advisory] = reasonNoLongerAlert
			}
		}
	}
	dpkgOK := dpkg.Status == string(model.StatusOK)
	l := lifecycle{now: now, ecosystem: eco, release: release, distro: d, dpkgOK: dpkgOK,
		installed: installed, notDebian: notFromDebian(d, all, foreign), outcomes: outcomes, frozen: frozen,
		restart: in.Restart, usage: in.Usage, kernel: in.kernelSource, dropped: dropped,
		listed: func(source, advisory string) bool {
			return listed(srcs, source, advisory) || (in.kernelSource(source) && kernelListed[advisory])
		}}
	if rk.proven() {
		l.runningKernel = rk.source
	}
	ch.Findings = l.plan(existing)

	// Findings of an earlier release of the host (upgraded in place).
	for _, f := range existing {
		if f.Ecosystem != eco && store.FindingOpen(f.State) && dpkgOK {
			ch.Findings = append(ch.Findings, closeFinding(f, store.FindingPackageRemoved,
				reasonUpgraded(f.Ecosystem, eco), now))
		}
	}

	if frozen {
		ch.State.Gaps = append(ch.State.Gaps, frozenGap(d, release, frozenSince))
	}
	if !dpkgOK {
		ch.State.Gaps = append(ch.State.Gaps, store.Gap{Short: "Package list out of date",
			Detail: "package inventory from " + dpkg.LastSuccess.UTC().Format(time.DateTime) +
				" UTC: dpkg failed since, so no finding closes until it succeeds again"})
	}
	if in.Apt == nil {
		ch.State.Gaps = append(ch.State.Gaps, store.Gap{Short: "Package sources unknown: fixes not checked against them",
			Detail: in.AptUnknown + ": fixes are not checked against the host's package sources"})
	} else if u := in.Apt.Unreadable(); u != "" {
		ch.State.Gaps = append(ch.State.Gaps, store.Gap{Short: "Some package lists unreadable",
			Detail: u + ": a fix apt does not offer from the other lists stays fix_published, with the candidate unknown"})
	}
	if d.Ubuntu() {
		ch.State.Gaps = append(ch.State.Gaps, rk.gaps...)
	} else {
		ch.State.Gaps = append(ch.State.Gaps, KernelGaps(in)...)
	}
	if g, ok := livepatchGap(in); ok {
		ch.State.Gaps = append(ch.State.Gaps, g)
	}
	return ch, nil
}

// keptVersions returns, by advisory source, the oldest source version kept
// for a restart (store.LoadedVersion) of the installed sources.
func keptVersions(rows map[string]store.LoadedVersion, installed map[string][]store.Component) map[string]string {
	out := map[string]string{}
	for _, l := range rows {
		src := AdvisorySource(l.SourceName)
		if len(installed[src]) == 0 {
			continue
		}
		lv, ok := parseVersion(l.SourceVersion)
		if !ok {
			continue // never guess: such a row opens nothing
		}
		if cur, ok := parseVersion(out[src]); !ok || less(lv, cur) {
			out[src] = l.SourceVersion
		}
	}
	return out
}

// support decides the host's OS support status (support.go).
func (s *Service) support(v store.MatchView, asset *store.Asset, in DebianInput, now time.Time) (store.OSSupport, error) {
	si := supportInput{osID: asset.OSID, versionID: asset.OSVersionID, codename: asset.OSCodename, osName: osName(asset),
		lists: in.AptLists, listsKnown: in.Apt != nil, staleAfter: s.o.EOLStaleAfter, now: now}
	if rule, ok := s.eolMap.OS[asset.OSID]; ok {
		var err error
		if si.eolState, err = v.FeedState(feeds.EOLFeed); err != nil {
			return store.OSSupport{}, err
		}
		if si.eolRows, err = v.EOLReleases(rule.Product); err != nil {
			return store.OSSupport{}, err
		}
	}
	return osSupport(s.eolMap, si), nil
}

// FrozenGap is the gap of a host whose release is missing from the
// tracker: its last good data is kept, frozen, and an advisory missing
// from it closes nothing (ADR 0011).
func FrozenGap(release string, since time.Time) store.Gap {
	return frozenGap(DistroDebian, release, since)
}

func frozenGap(d Distro, release string, since time.Time) store.Gap {
	return store.Gap{Short: "Vulnerability data for " + release + " out of date",
		Detail: "advisory data for " + release + " is out of date: release missing from " + d.DataName() + " since " +
			since.UTC().Format(time.DateTime) + " UTC; its last good data is used, and an advisory missing from it closes nothing"}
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
