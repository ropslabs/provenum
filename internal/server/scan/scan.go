// Package scan runs collections: on request (`provenum scan`) and on a
// jittered schedule. It decides which hosts may be contacted, runs the SSH
// provider in a bounded worker pool and records the outcome.
package scan

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/server/ingest"
	sshprov "github.com/ropslabs/provenum/internal/server/providers/ssh"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Collector runs provenum-collect on one host (providers/ssh.Collector).
type Collector interface {
	Installed(ctx context.Context, t sshprov.Target) (sshprov.Result, error)
	Temporary(ctx context.Context, t sshprov.Target) (sshprov.Result, error)
}

// Ingester turns a collected snapshot into inventory (ingest.Ingester).
type Ingester interface {
	Ingest(ctx context.Context, hostID string, raw []byte, received time.Time) (ingest.Summary, error)
	CollectFailed(ctx context.Context, hostID string, at time.Time, cause string) error
}

// Host states in a job.
const (
	StatusQueued  = "queued"
	StatusRunning = "running"
	StatusOK      = "ok"
	StatusFailed  = "failed"
	StatusSkipped = "skipped" // not contacted, with the reason
)

// HostResult is one host of a job.
type HostResult struct {
	Name     string `json:"name"`
	Status   string `json:"status"`
	Error    string `json:"error,omitempty"`
	Duration int64  `json:"duration_ms,omitempty"`
	Changes  int    `json:"changes,omitempty"` // journal entries written by ingest
	// Warnings from ingest, e.g. a host clock far off the server's.
	Warnings []string `json:"warnings,omitempty"`
}

// Job is a set of hosts scanned together.
type Job struct {
	ID      string       `json:"id"`
	Trigger string       `json:"trigger"`
	Created time.Time    `json:"created_at"`
	Done    bool         `json:"done"`
	Hosts   []HostResult `json:"hosts"`
}

// Options configure a Service.
type Options struct {
	Workers  int           // concurrent collections; default 32
	Interval time.Duration // schedule; 0 disables it
	History  time.Duration // scan runs older than this are removed; default 7 days
	Ingest   Ingester      // nil: snapshots are only stored
	// Changed is called with the host's ID after every recorded scan run
	// (findings are recomputed from the stored inventory and snapshot).
	Changed func(hostID string)
	Now     func() time.Time
	// CLI starts the CLI where the server runs, in the hints of skipped
	// hosts (cli_command; default "provenum").
	CLI string
}

// Service runs scans.
type Service struct {
	store store.Store
	coll  Collector
	log   *slog.Logger
	opt   Options
	sem   chan struct{}
	ctx   context.Context // server lifetime; scans outlive the request that started them

	mu      sync.Mutex
	jobs    map[string]*Job
	order   []string        // job IDs, oldest first
	running map[string]bool // host IDs being collected
	wg      sync.WaitGroup
}

// keepJobs bounds the jobs kept in memory for status queries.
const keepJobs = 200

// New returns a Service whose scans run until ctx is cancelled.
func New(ctx context.Context, st store.Store, c Collector, log *slog.Logger, o Options) *Service {
	if o.Workers <= 0 {
		o.Workers = 32
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.History <= 0 {
		o.History = 7 * 24 * time.Hour
	}
	if o.CLI == "" {
		o.CLI = "provenum"
	}
	return &Service{store: st, coll: c, log: log, opt: o, sem: make(chan struct{}, o.Workers), ctx: ctx,
		jobs: map[string]*Job{}, running: map[string]bool{}}
}

// ErrUnknownHost names hosts that do not exist.
var ErrUnknownHost = errors.New("unknown host")

// Start scans the named hosts (all active hosts if names is empty) in the
// background and returns the job. A named archived host is reported as
// skipped.
func (s *Service) Start(ctx context.Context, names []string, trigger string) (Job, error) {
	all, err := s.store.ListHosts(ctx)
	if err != nil {
		return Job{}, err
	}
	var hosts []store.Host
	if len(names) == 0 {
		for _, h := range all {
			if !h.Archived() {
				hosts = append(hosts, h)
			}
		}
	} else {
		byName := map[string]store.Host{}
		for _, h := range all {
			byName[h.Name] = h
		}
		var unknown []string
		for _, n := range names {
			h, ok := byName[n]
			if !ok {
				unknown = append(unknown, n)
				continue
			}
			if !slices.ContainsFunc(hosts, func(x store.Host) bool { return x.ID == h.ID }) {
				hosts = append(hosts, h)
			}
		}
		if len(unknown) > 0 {
			return Job{}, fmt.Errorf("%w: %v", ErrUnknownHost, unknown)
		}
	}
	job := &Job{ID: newID(), Trigger: trigger, Created: s.opt.Now().UTC()}
	for _, h := range hosts {
		job.Hosts = append(job.Hosts, HostResult{Name: h.Name, Status: StatusQueued})
	}
	s.mu.Lock()
	s.jobs[job.ID] = job
	s.order = append(s.order, job.ID)
	if len(s.order) > keepJobs {
		delete(s.jobs, s.order[0])
		s.order = s.order[1:]
	}
	if len(hosts) == 0 {
		job.Done = true
	}
	snapshot := s.copyJob(job)
	s.mu.Unlock()

	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Add(1)
		s.wg.Go(func() { //nolint:contextcheck // scans run on the server context and outlive the request
			defer wg.Done()
			s.scanHost(h, trigger, func(r HostResult) {
				s.mu.Lock()
				job.Hosts[i] = r
				s.mu.Unlock()
			})
		})
	}
	s.wg.Go(func() {
		wg.Wait()
		s.mu.Lock()
		job.Done = true
		s.mu.Unlock()
	})
	return snapshot, nil
}

// Job returns a job by ID.
func (s *Service) Job(id string) (Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	if !ok {
		return Job{}, false
	}
	return s.copyJob(j), true
}

func (s *Service) copyJob(j *Job) Job {
	c := *j
	c.Hosts = slices.Clone(j.Hosts)
	return c
}

// Wait waits for all running scans (for shutdown and tests).
func (s *Service) Wait() { s.wg.Wait() }

// scanHost collects one host if it may be contacted, and records the result.
func (s *Service) scanHost(h store.Host, trigger string, report func(HostResult)) {
	r := HostResult{Name: h.Name}
	if reason := skipReason(h, s.opt.CLI); reason != "" {
		r.Status, r.Error = StatusSkipped, reason
		report(r)
		return
	}
	s.mu.Lock()
	if s.running[h.ID] {
		s.mu.Unlock()
		r.Status, r.Error = StatusSkipped, "a scan of this host is already running"
		report(r)
		return
	}
	s.running[h.ID] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.running, h.ID)
		s.mu.Unlock()
	}()

	select {
	case s.sem <- struct{}{}:
	case <-s.ctx.Done():
		r.Status, r.Error = StatusFailed, "server shutting down"
		report(r)
		return
	}
	defer func() { <-s.sem }()
	r.Status = StatusRunning
	report(r)

	start := s.opt.Now()
	res, err := s.collect(h)
	finished := s.opt.Now()
	run := store.ScanRun{HostID: h.ID, Trigger: trigger, StartedAt: start.UTC(), FinishedAt: finished.UTC(), Duration: finished.Sub(start), Status: StatusOK}
	var snap *store.Snapshot
	if err != nil {
		run.Status, run.Error = StatusFailed, err.Error()
		if errors.Is(err, sshprov.ErrHostKeyMismatch) {
			s.markMismatch(h, res)
		}
	} else {
		var head struct {
			CollectedAt time.Time `json:"collected_at"`
		}
		_ = json.Unmarshal(res.Snapshot, &head) // checked by the provider
		snap = &store.Snapshot{HostID: h.ID, CollectedAt: head.CollectedAt, ReceivedAt: finished.UTC(), JSON: res.Snapshot}
	}
	if s.opt.Ingest != nil {
		ctx := context.WithoutCancel(s.ctx)
		switch {
		case snap != nil:
			sum, ierr := s.opt.Ingest.Ingest(ctx, h.ID, res.Snapshot, finished)
			switch {
			case ierr != nil:
				run.Status, run.Error = StatusFailed, "collected, but not ingested: "+ierr.Error()
				if errors.Is(ierr, ingest.ErrOlderSnapshot) {
					snap = nil // a newer one was ingested meanwhile: keep it
				}
			case sum.Duplicate:
				snap = nil // the stored snapshot is the same
			}
			r.Changes, r.Warnings = sum.Journal, sum.Warnings
		default:
			if ierr := s.opt.Ingest.CollectFailed(ctx, h.ID, finished.UTC(), err.Error()); ierr != nil {
				s.log.Error("record coverage failed", "host", h.Name, "err", ierr)
			}
		}
	}
	// Recording uses the server context: a cancelled request must not lose it.
	if rerr := s.store.RecordScan(context.WithoutCancel(s.ctx), run, snap); rerr != nil {
		s.log.Error("record scan failed", "host", h.Name, "err", rerr)
	} else {
		if s.opt.Changed != nil {
			s.opt.Changed(h.ID)
		}
		if _, perr := s.store.PruneScanRuns(context.WithoutCancel(s.ctx), h.ID, finished.Add(-s.opt.History)); perr != nil {
			s.log.Error("prune scan history failed", "host", h.Name, "err", perr)
		}
	}
	level := slog.LevelInfo
	if run.Status != StatusOK {
		level = slog.LevelWarn
	}
	if len(r.Warnings) > 0 {
		level = slog.LevelWarn
	}
	s.log.Log(s.ctx, level, "scan", "host", h.Name, "trigger", trigger, "status", run.Status, "duration_ms", run.Duration.Milliseconds(),
		"changes", r.Changes, "err", run.Error, "warnings", r.Warnings)
	r.Status, r.Error, r.Duration = run.Status, run.Error, run.Duration.Milliseconds()
	report(r)
}

func (s *Service) collect(h store.Host) (sshprov.Result, error) {
	key, err := sshprov.ParseKey(h.HostKey)
	if err != nil {
		return sshprov.Result{}, fmt.Errorf("stored host key: %w", err)
	}
	t := sshprov.Target{Name: h.Name, Address: h.Address, Port: h.Port, User: h.User, HostKey: key}
	switch h.Mode {
	case store.ModeSSHInstalled:
		return s.coll.Installed(s.ctx, t)
	case store.ModeSSHTemporary:
		return s.coll.Temporary(s.ctx, t)
	default:
		return sshprov.Result{}, fmt.Errorf("collection mode %s is not supported by this server", h.Mode)
	}
}

// skipReason says why a host must not be contacted, or ""; cli starts the
// CLI in the commands it names.
func skipReason(h store.Host, cli string) string {
	if h.Archived() {
		return "archived: not collected; restore it with `" + cli + " hosts restore " + h.Name + "`"
	}
	switch h.KeyStatus {
	case store.KeyConfirmed:
		return ""
	case store.KeyPending:
		return "host key not confirmed (pending_host_key): run `" + cli + " hosts confirm-key " + h.Name + "`"
	case store.KeyMismatch:
		return "host key changed (host_key_mismatch): not contacted until a new key is confirmed with `" + cli + " hosts confirm-key " + h.Name + "`"
	case store.KeyNone:
		return "upload host: it sends its own snapshots"
	}
	return "unknown host key state " + string(h.KeyStatus)
}

// markMismatch stops all further contact with a host that presented another
// key, and keeps the presented key for the operator to compare.
func (s *Service) markMismatch(h store.Host, res sshprov.Result) {
	ctx := context.WithoutCancel(s.ctx)
	cur, err := s.store.HostByName(ctx, h.Name)
	if err != nil || cur.ID != h.ID {
		return
	}
	cur.KeyStatus, cur.OfferedKeys = store.KeyMismatch, nil
	detail := map[string]string{"confirmed": ""}
	if k, err := sshprov.ParseKey(cur.HostKey); err == nil {
		detail["confirmed"] = sshprov.Fingerprint(k)
	}
	if res.Presented != nil {
		cur.OfferedKeys = []string{sshprov.FormatKey(res.Presented)}
		detail["presented"] = sshprov.Fingerprint(res.Presented)
	}
	cur.UpdatedAt = s.opt.Now().UTC().Truncate(time.Second)
	b, _ := json.Marshal(detail)
	audit := store.AuditEntry{At: cur.UpdatedAt, Actor: "system", Action: "host.key.mismatch", Target: "host:" + cur.Name, Detail: string(b)}
	if err := s.store.UpdateHost(ctx, cur, &audit); err != nil {
		s.log.Error("mark host key mismatch failed", "host", h.Name, "err", err)
		return
	}
	s.log.Warn("host key mismatch: host will not be contacted until a new key is confirmed", "host", h.Name, "presented", detail["presented"], "confirmed", detail["confirmed"])
}

// Run scans every host once per interval until ctx is cancelled. Each host
// has a fixed offset within the interval derived from its ID, so the load
// is spread evenly and a host is scanned at roughly the same point of every
// round.
func (s *Service) Run(ctx context.Context) {
	if s.opt.Interval <= 0 {
		return
	}
	for {
		round := s.opt.Now()
		hosts, err := s.store.ListHosts(ctx)
		if err != nil {
			s.log.Error("schedule: list hosts failed", "err", err)
		}
		slices.SortFunc(hosts, func(a, b store.Host) int {
			return int(offset(a.ID, s.opt.Interval) - offset(b.ID, s.opt.Interval))
		})
		for _, h := range hosts {
			if skipReason(h, s.opt.CLI) != "" {
				continue
			}
			if s.opt.Now().Before(round) {
				break
			}
			if !sleepUntil(ctx, round.Add(offset(h.ID, s.opt.Interval)), s.opt.Now) {
				return
			}
			if _, err := s.Start(ctx, []string{h.Name}, "schedule"); err != nil && !errors.Is(err, ErrUnknownHost) {
				s.log.Error("schedule: start scan failed", "host", h.Name, "err", err)
			}
		}
		// A round that began after now means the wall clock stepped back
		// (NTP, a resumed VM): waiting for its times would pause the scans
		// for as long as the step, so a new round begins at once.
		if s.opt.Now().Before(round) {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		if !sleepUntil(ctx, round.Add(s.opt.Interval), s.opt.Now) {
			return
		}
	}
}

func offset(id string, interval time.Duration) time.Duration {
	h := fnv.New64a()
	_, _ = h.Write([]byte(id))
	return time.Duration(h.Sum64() % uint64(interval)) //nolint:gosec // G115: interval is positive
}

func sleepUntil(ctx context.Context, t time.Time, now func() time.Time) bool {
	d := t.Sub(now())
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func newID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
