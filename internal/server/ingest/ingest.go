// Package ingest turns snapshots into inventory, journal and coverage
// (ADR 0007). Only sections whose collector reported ok change data; data
// from a collector that did not succeed is kept, never treated as removed.
package ingest

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ropslabs/provenum/internal/model"
	"github.com/ropslabs/provenum/internal/server/store"
)

// ErrOlderSnapshot means a snapshot of the host that reached the server
// after this one was ingested first (two ingests of one host raced); it
// would roll the inventory back. Neither clock plays a part in it.
var ErrOlderSnapshot = errors.New("snapshot was received before the last one ingested")

// ErrInvalidSnapshot means the data is not a snapshot this server reads.
var ErrInvalidSnapshot = errors.New("not a valid snapshot")

// Collector names whose sections ingest reads (see internal/collect).
const (
	colHost          = "host"
	colOSRelease     = "osrelease"
	colKernel        = "kernel"
	colDpkg          = "dpkg"
	colProcmaps      = "procmaps"
	colSystemd       = "systemd"
	colContainerPkgs = "containerpkgs"
	colContainers    = "containers." // + runtime
)

// DefaultClockSkewTolerance is how far a host's clock may differ from the
// server's before it is reported.
const DefaultClockSkewTolerance = 5 * time.Minute

// Options configure an Ingester.
type Options struct {
	Now func() time.Time
	// JournalRetention is how long journal entries are kept; default 400 days.
	JournalRetention time.Duration
	// ClockSkewTolerance: a larger difference between a snapshot's
	// collected_at and its receipt is reported; default 5 minutes.
	ClockSkewTolerance time.Duration
}

// Ingester writes snapshots into the store.
type Ingester struct {
	store store.Store
	log   *slog.Logger
	opt   Options
	// seq numbers snapshots in the order they reach Ingest; it orders the
	// ingests of one host instead of the wall clock, which can step back
	// (NTP, a resumed VM). Kept in memory: no ingest outlives the process.
	seq   atomic.Uint64
	mu    sync.Mutex
	hosts map[string]*hostOrder
}

// hostOrder serialises the ingests of one host and holds the sequence
// number of the last one written.
type hostOrder struct {
	mu   sync.Mutex
	last uint64
}

func (in *Ingester) order(hostID string) *hostOrder {
	in.mu.Lock()
	defer in.mu.Unlock()
	h := in.hosts[hostID]
	if h == nil {
		h = &hostOrder{}
		in.hosts[hostID] = h
	}
	return h
}

// New returns an Ingester.
func New(st store.Store, log *slog.Logger, o Options) *Ingester {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.JournalRetention <= 0 {
		o.JournalRetention = 400 * 24 * time.Hour
	}
	if o.ClockSkewTolerance <= 0 {
		o.ClockSkewTolerance = DefaultClockSkewTolerance
	}
	return &Ingester{store: st, log: log, opt: o, hosts: map[string]*hostOrder{}}
}

// Summary says what an ingest changed.
type Summary struct {
	// ReceivedAt orders snapshots; CollectedAt is the host's clock.
	ReceivedAt  time.Time `json:"received_at"`
	CollectedAt time.Time `json:"collected_at"`
	// ClockSkew is collected_at - received_at in seconds; Warnings says so
	// when it is larger than the tolerance.
	ClockSkew int64    `json:"clock_skew_seconds"`
	Warnings  []string `json:"warnings,omitempty"`
	// Duplicate: the same snapshot as the last one ingested. Nothing was
	// written, and the host does not count as seen again.
	Duplicate bool `json:"duplicate,omitempty"`
	Journal   int  `json:"journal_entries"`
	// Unchanged lists sections that were identical to the last ingest.
	Unchanged []string `json:"unchanged,omitempty"`
	// Kept lists collectors that did not succeed: their previous data is kept.
	Kept []string `json:"kept,omitempty"`
}

// Parse decodes and checks a snapshot.
func Parse(raw []byte) (*model.Snapshot, error) {
	var snap model.Snapshot
	if err := json.Unmarshal(raw, &snap); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSnapshot, err) //nolint:errorlint // one wrapped sentinel; the cause is text
	}
	if snap.Schema != model.SnapshotSchemaVersion {
		return nil, fmt.Errorf("%w: schema %d, this server reads schema %d", ErrInvalidSnapshot, snap.Schema, model.SnapshotSchemaVersion)
	}
	if len(snap.Collectors) == 0 {
		return nil, fmt.Errorf("%w: no collectors", ErrInvalidSnapshot)
	}
	if snap.CollectedAt.IsZero() {
		return nil, fmt.Errorf("%w: no collected_at", ErrInvalidSnapshot)
	}
	return &snap, nil
}

// Ingest writes one snapshot of the host, received by the server at
// received. Snapshots of a host are ordered by when they reach Ingest, not
// by a clock: received is recorded as the time the host was seen, and the
// host's clock (collected_at) is only checked for plausibility.
func (in *Ingester) Ingest(ctx context.Context, hostID string, raw []byte, received time.Time) (Summary, error) {
	return in.ingest(ctx, hostID, raw, received, in.seq.Add(1))
}

func (in *Ingester) ingest(ctx context.Context, hostID string, raw []byte, received time.Time, seq uint64) (Summary, error) {
	snap, err := Parse(raw)
	if err != nil {
		return Summary{}, err
	}
	received = received.UTC().Truncate(time.Second)
	skew := snap.CollectedAt.UTC().Truncate(time.Second).Sub(received)
	sum := Summary{ReceivedAt: received, CollectedAt: snap.CollectedAt, ClockSkew: int64(skew / time.Second)}
	if skew > in.opt.ClockSkewTolerance || -skew > in.opt.ClockSkewTolerance {
		sum.Warnings = append(sum.Warnings, ClockSkewText(skew))
	}
	// The digest covers the raw snapshot byte for byte, collected_at
	// included (nanoseconds, written by provenum-collect): two runs on an
	// unchanged host differ, so only a resent snapshot is a duplicate.
	digest := sha256.Sum256(raw)
	order := in.order(hostID)
	order.mu.Lock()
	defer order.mu.Unlock()
	err = in.store.Ingest(ctx, hostID, func(inv store.Inventory) (*store.InventoryChanges, error) {
		p := &planner{inv: inv, snap: snap, observed: received, now: in.opt.Now().UTC(), skew: skew, digest: digest[:],
			older: seq < order.last}
		ch, err := p.plan()
		sum.Duplicate, sum.Journal, sum.Unchanged, sum.Kept = p.sum.Duplicate, p.sum.Journal, p.sum.Unchanged, p.sum.Kept
		return ch, err
	})
	if err != nil {
		return Summary{}, fmt.Errorf("ingest: %w", err)
	}
	order.last = max(order.last, seq)
	return sum, nil
}

// ClockSkewText describes a clock skew (collected_at - receipt) for people.
func ClockSkewText(skew time.Duration) string {
	if skew < 0 {
		return "the host's clock is " + (-skew).Round(time.Second).String() + " behind the server's"
	}
	return "the host's clock is " + skew.Round(time.Second).String() + " ahead of the server's"
}

// CollectFailed records that the host could not be collected at all (for
// example unreachable): every collector is marked failed, no data changes.
func (in *Ingester) CollectFailed(ctx context.Context, hostID string, at time.Time, cause string) error {
	msg := "host not collected: " + cause
	if err := in.store.RecordCollectFailure(ctx, hostID, at, msg); err != nil {
		return fmt.Errorf("ingest: %w", err)
	}
	return nil
}

// Maintain prunes the journal once an hour until ctx ends.
func (in *Ingester) Maintain(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		n, err := in.store.PruneJournal(ctx, in.opt.Now().Add(-in.opt.JournalRetention))
		switch {
		case err != nil && ctx.Err() == nil:
			in.log.Error("prune journal failed", "err", err)
		case n > 0:
			in.log.Info("pruned journal", "entries", n, "retention", in.opt.JournalRetention)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

type planner struct {
	inv      store.Inventory
	snap     *model.Snapshot
	observed time.Time // the server's receipt time
	now      time.Time
	skew     time.Duration
	digest   []byte                    // of the raw snapshot
	older    bool                      // a later snapshot of the host was written first
	cov      map[string]store.Coverage // previous
	runs     map[string]model.CollectorRun
	next     map[string]*store.Coverage // new rows, by collector
	// before: the host's packages before this snapshot, read when its
	// package list changed; nil otherwise.
	before map[string]store.Component
	ch     store.InventoryChanges
	sum    Summary
}

func (p *planner) plan() (*store.InventoryChanges, error) {
	cur, err := p.inv.Asset()
	if err != nil {
		return nil, err
	}
	if cur != nil && bytes.Equal(cur.SnapshotHash, p.digest) {
		p.sum.Duplicate = true
		return nil, nil //nolint:nilnil // nothing to write
	}
	if p.older {
		return nil, ErrOlderSnapshot
	}
	if p.cov, err = p.inv.Coverage(); err != nil {
		return nil, err
	}
	p.coverage()

	a := store.Asset{FirstSeen: p.observed}
	if cur != nil {
		a = *cur
	}
	a.LastSeen, a.CollectedAt, a.ClockSkew, a.SnapshotHash = p.observed, p.snap.CollectedAt.UTC(), p.skew, p.digest
	a.CollectorVersion, a.CollectorRoot = p.snap.Agent.Version, p.snap.Agent.Root
	p.host(&a, cur)
	if p.ok(colDpkg) {
		// The packages of this snapshot belong to the OS as now known.
		a.InventoryOS = store.OSKey(a.OSID, a.OSVersionID, a.OSCodename)
	}
	p.ch.Asset = a

	if err := p.packages(); err != nil {
		return nil, err
	}
	if err := p.loaded(); err != nil {
		return nil, err
	}
	if err := p.units(); err != nil {
		return nil, err
	}
	if err := p.containers(); err != nil {
		return nil, err
	}
	for _, name := range sortedKeys(p.next) {
		p.ch.Coverage = append(p.ch.Coverage, *p.next[name])
	}
	p.sum.Journal = len(p.ch.Journal)
	return &p.ch, nil
}

// coverage builds the new coverage rows from the collector runs.
func (p *planner) coverage() {
	p.runs = map[string]model.CollectorRun{}
	p.next = map[string]*store.Coverage{}
	for _, r := range p.snap.Collectors {
		p.runs[r.Name] = r
		prev, had := p.cov[r.Name]
		c := store.Coverage{Collector: r.Name, Status: string(r.Status), Error: r.Error, Warnings: len(r.Warnings),
			LastRun: p.observed}
		if had {
			c.LastSuccess, c.Failures, c.Hash = prev.LastSuccess, prev.Failures, prev.Hash
		}
		switch r.Status {
		case model.StatusOK:
			c.LastSuccess, c.Failures = p.observed, 0
		case model.StatusFailed:
			c.Failures++
			p.sum.Kept = append(p.sum.Kept, r.Name)
		default: // unsupported, skipped: a definite answer, not a failure
			c.Failures = 0
			p.sum.Kept = append(p.sum.Kept, r.Name)
		}
		p.next[r.Name] = &c
	}
	sort.Strings(p.sum.Kept)
}

func (p *planner) ok(collector string) bool {
	r, found := p.runs[collector]
	return found && r.Status == model.StatusOK
}

// changed reports whether the section of collector differs from the last
// ingest and records its new hash. first is true if the section was never
// ingested: the data then forms a baseline, not a list of changes.
func (p *planner) changed(collector string, section any) (changed, first bool) {
	h := hashOf(section)
	c := p.next[collector]
	prev := p.cov[collector].Hash
	c.Hash = h
	if prev != nil && bytes.Equal(prev, h) {
		p.sum.Unchanged = append(p.sum.Unchanged, collector)
		return false, false
	}
	return true, prev == nil
}

func (p *planner) journal(subject, workload, change, name, old, now string) {
	p.ch.Journal = append(p.ch.Journal, store.JournalEntry{ObservedAt: p.observed, RecordedAt: p.now, Subject: subject,
		Workload: workload, Change: change, Name: name, OldValue: old, NewValue: now})
}

// host updates identity, OS and kernel from their collectors.
func (p *planner) host(a *store.Asset, cur *store.Asset) {
	h := p.snap.Host
	if h == nil {
		return
	}
	if p.ok(colHost) {
		a.Hostname, a.MachineID, a.BootID, a.Arch = h.Hostname, h.MachineID, h.BootID, h.Arch
	}
	if p.ok(colOSRelease) && h.OS != nil {
		os := h.OS
		name := osName(os)
		switch {
		case cur == nil || p.cov[colOSRelease].LastSuccess.IsZero():
			p.journal(store.SubjectOS, "", store.ChangeBaseline, "os", "", name)
		case cur.OSID != os.ID || cur.OSVersionID != os.VersionID:
			p.journal(store.SubjectOS, "", store.ChangeChanged, "os", cur.OSPrettyName, name)
		}
		a.OSID, a.OSVersionID, a.OSCodename, a.OSPrettyName = os.ID, os.VersionID, os.VersionCodename, name
	}
	if p.ok(colKernel) && h.Kernel != nil {
		k := h.Kernel
		switch {
		case cur == nil || p.cov[colKernel].LastSuccess.IsZero():
			p.journal(store.SubjectKernel, "", store.ChangeBaseline, "kernel", "", k.Running)
		case cur.KernelRunning != k.Running:
			p.journal(store.SubjectKernel, "", store.ChangeChanged, "kernel", cur.KernelRunning, k.Running)
		}
		a.KernelRunning, a.KernelNewest, a.RunningIsNewest, a.RebootRequired = k.Running, k.NewestInstalled, k.RunningIsNewest, k.RebootRequired
	}
}

func osName(os *model.OSRelease) string {
	if os.PrettyName != "" {
		return os.PrettyName
	}
	return strings.TrimSpace(os.ID + " " + os.VersionID)
}

func (p *planner) packages() error {
	if !p.ok(colDpkg) || p.snap.Packages == nil {
		return nil
	}
	changed, first := p.changed(colDpkg, p.snap.Packages)
	if !changed {
		return nil
	}
	cur, err := p.inv.Components(0)
	if err != nil {
		return err
	}
	p.before = cur
	if first {
		p.journal(store.SubjectPackage, "", store.ChangeBaseline, "packages", "", count(len(p.snap.Packages), "package"))
	}
	p.diffPackages(cur, p.snap.Packages, "", "", !first)
	return nil
}

// diffPackages compares the stored packages of one scope (container key, ""
// for the host) with the snapshot's, and journals changes if journal is set.
func (p *planner) diffPackages(cur map[string]store.Component, pkgs []model.Package, container, workload string, journal bool) {
	seen := make(map[string]bool, len(pkgs))
	for _, pkg := range pkgs {
		c := store.Component{Kind: "deb", Name: pkg.Name, Arch: pkg.Arch, Version: pkg.Version, SourceName: pkg.SourceName,
			SourceVersion: pkg.SourceVersion, Status: pkg.Status, FirstSeen: p.observed}
		ref := c.Ref()
		if seen[ref] {
			continue // dpkg lists each name:arch once; be safe with odd data
		}
		seen[ref] = true
		old, had := cur[ref]
		switch {
		case !had:
			if journal {
				p.journal(store.SubjectPackage, workload, store.ChangeAdded, ref, "", pkgValue(c))
			}
		case old.Version == c.Version && old.SourceName == c.SourceName && old.SourceVersion == c.SourceVersion && old.Status == c.Status:
			continue
		default:
			c.FirstSeen = old.FirstSeen
			if journal && pkgValue(old) != pkgValue(c) {
				p.journal(store.SubjectPackage, workload, store.ChangeChanged, ref, pkgValue(old), pkgValue(c))
			}
		}
		p.ch.Components = append(p.ch.Components, store.ComponentChange{Container: container, Component: c})
	}
	for _, ref := range sortedKeys(cur) {
		if seen[ref] {
			continue
		}
		old := cur[ref]
		if journal {
			p.journal(store.SubjectPackage, workload, store.ChangeRemoved, ref, pkgValue(old), "")
		}
		p.ch.Components = append(p.ch.Components, store.ComponentChange{Container: container, Remove: true, Component: old})
	}
}

// pkgValue is the journal form of a package: its version, with the dpkg
// state unless it is plainly installed.
func pkgValue(c store.Component) string {
	if c.Status == "installed" || c.Status == "" {
		return c.Version
	}
	return c.Version + " (" + c.Status + ")"
}

func (p *planner) units() error {
	if !p.ok(colSystemd) || p.snap.Units == nil {
		return nil
	}
	changed, first := p.changed(colSystemd, p.snap.Units)
	if !changed {
		return nil
	}
	cur, err := p.inv.Workloads(store.WorkloadUnit)
	if err != nil {
		return err
	}
	if first {
		p.journal(store.SubjectUnit, "", store.ChangeBaseline, "units", "", count(len(p.snap.Units), "unit"))
	}
	seen := map[string]bool{}
	for _, u := range p.snap.Units {
		w := store.Workload{Kind: store.WorkloadUnit, Key: u.Name, Name: u.Name, UnitType: u.Type, State: u.ActiveState,
			SubState: u.SubState, Package: u.Package, FirstSeen: p.observed}
		seen[u.Name] = true
		if old, had := cur[u.Name]; had {
			w.FirstSeen = old.FirstSeen
			if sameWorkload(old, w) {
				continue
			}
		} else if !first {
			p.journal(store.SubjectUnit, "", store.ChangeAdded, u.Name, "", u.ActiveState)
		}
		p.ch.Workloads = append(p.ch.Workloads, w)
	}
	for _, key := range sortedKeys(cur) {
		if !seen[key] {
			p.journal(store.SubjectUnit, "", store.ChangeRemoved, key, cur[key].State, "")
			p.ch.RemoveWorkloads = append(p.ch.RemoveWorkloads, cur[key])
		}
	}
	return nil
}

// containerKey identifies a container on its host: a recreated container has
// a new ID and is a new workload.
func containerKey(c model.Container) string { return c.Runtime + "/" + c.ID }

func (p *planner) containers() error {
	cur, err := p.inv.Workloads(store.WorkloadContainer)
	if err != nil {
		return err
	}
	byRuntime := map[string][]model.Container{}
	for _, c := range p.snap.Containers {
		byRuntime[c.Runtime] = append(byRuntime[c.Runtime], c)
	}
	// The runtimes the snapshot reports on; containers of any other runtime
	// are kept as they are.
	listed := map[string]bool{}
	next := map[string]store.Workload{} // by key: workloads after this ingest
	for k, w := range cur {
		next[k] = w
	}
	for _, r := range p.snap.Collectors {
		rt, isContainers := strings.CutPrefix(r.Name, colContainers)
		if !isContainers || r.Status != model.StatusOK {
			continue
		}
		listed[rt] = true
		section := make([]model.Container, len(byRuntime[rt]))
		for i, c := range byRuntime[rt] {
			c.Inventory = nil // packages are the containerpkgs section
			section[i] = c
		}
		changed, first := p.changed(r.Name, section)
		if !changed {
			continue
		}
		if first && len(section) > 0 {
			p.journal(store.SubjectContainer, "", store.ChangeBaseline, "containers."+rt, "", count(len(section), "container"))
		}
		seen := map[string]bool{}
		for _, c := range section {
			key := containerKey(c)
			seen[key] = true
			w := store.Workload{Kind: store.WorkloadContainer, Key: key, Name: c.Name, State: c.State, Runtime: c.Runtime,
				Image: c.Image, ImageID: c.ImageID, RepoDigests: c.RepoDigests, FirstSeen: p.observed}
			if c.Compose != nil {
				w.ComposeProject, w.ComposeService = c.Compose.Project, c.Compose.Service
			}
			for _, m := range c.ImageMeta {
				w.ImageMeta = append(w.ImageMeta, store.ImageMeta{Kind: m.Kind, Key: m.Key, Value: m.Value})
			}
			if old, had := cur[key]; had {
				w.FirstSeen = old.FirstSeen
				w.OSID, w.OSVersionID, w.OSCodename, w.InventoryStatus, w.InventoryError = old.OSID, old.OSVersionID, old.OSCodename,
					old.InventoryStatus, old.InventoryError
			} else if !first {
				p.journal(store.SubjectContainer, "", store.ChangeAdded, c.Name, "", c.Image)
			}
			next[key] = w
		}
		for key, old := range cur {
			if old.Runtime == rt && !seen[key] {
				p.journal(store.SubjectContainer, "", store.ChangeRemoved, old.Name, old.Image, "")
				p.ch.RemoveWorkloads = append(p.ch.RemoveWorkloads, old)
				delete(next, key)
			}
		}
	}
	if err := p.containerPackages(cur, next, listed); err != nil {
		return err
	}
	for _, key := range sortedKeys(next) {
		w := next[key]
		if old, had := cur[key]; had && sameWorkload(old, w) {
			continue
		}
		p.ch.Workloads = append(p.ch.Workloads, w)
	}
	sort.Slice(p.ch.RemoveWorkloads, func(i, j int) bool { return p.ch.RemoveWorkloads[i].Key < p.ch.RemoveWorkloads[j].Key })
	return nil
}

// containerPackages diffs the packages of every container whose own
// inventory is ok. Containers whose inventory failed or was skipped (e.g.
// stopped) keep their packages.
func (p *planner) containerPackages(cur, next map[string]store.Workload, listed map[string]bool) error {
	if !p.ok(colContainerPkgs) {
		return nil
	}
	type inv struct {
		Key       string
		Inventory *model.ContainerInventory
	}
	var section []inv
	for _, c := range p.snap.Containers {
		if listed[c.Runtime] && c.Inventory != nil {
			section = append(section, inv{containerKey(c), c.Inventory})
		}
	}
	sort.Slice(section, func(i, j int) bool { return section[i].Key < section[j].Key })
	if changed, _ := p.changed(colContainerPkgs, section); !changed {
		return nil
	}
	for _, s := range section {
		w, exists := next[s.Key]
		if !exists {
			continue
		}
		i := s.Inventory
		prevStatus := w.InventoryStatus
		w.InventoryStatus, w.InventoryError = string(i.Status), i.Error
		if i.OS != nil {
			w.OSID, w.OSVersionID, w.OSCodename = i.OS.ID, i.OS.VersionID, i.OS.VersionCodename
		}
		next[s.Key] = w
		if i.Status != model.StatusOK || i.Packages == nil {
			continue
		}
		have := map[string]store.Component{}
		if old, had := cur[s.Key]; had {
			var err error
			if have, err = p.inv.Components(old.ID); err != nil {
				return err
			}
		}
		// Package changes are journaled only for a container whose packages
		// were known before; a new container's packages are its baseline.
		journal := len(have) > 0 || prevStatus == string(model.StatusOK)
		p.diffPackages(have, i.Packages, s.Key, w.Name, journal)
	}
	return nil
}

func sameWorkload(a, b store.Workload) bool {
	a.ID, b.ID = 0, 0
	return hashEqual(a, b)
}

func hashEqual(a, b any) bool { return bytes.Equal(hashOf(a), hashOf(b)) }

func hashOf(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return nil // model types always marshal
	}
	h := sha256.Sum256(b)
	return h[:]
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
