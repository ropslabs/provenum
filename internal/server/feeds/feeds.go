package feeds

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Imported counts what a feed's import wrote.
type Imported struct {
	Records  int64
	Dropped  int64    // invalid records skipped
	Releases []string // distribution releases in the data (advisory feeds)
	// ReleaseRecords are the records per release (feeds with releases).
	ReleaseRecords map[string]int64
	// DataVersion and DataDate are what the data says it is (EPSS: model
	// version and score date; KEV: catalogVersion and dateReleased).
	DataVersion string
	DataDate    string
}

// Source describes one feed. Every feed needs limits, a staleness limit, a
// plausibility rule and a fuzz-tested parser (ADR 0011).
type Source struct {
	Name  string // stable identifier, also the feed_state key
	Title string // for people
	URL   string // https only
	// Attribution names the publisher of the data, where it comes from and its
	// licence. It is shown by provenum feeds, in the docs and in the UI.
	Attribution string

	Interval   time.Duration // how often to check the source
	StaleAfter time.Duration // the data counts as stale after this long without a successful check
	Timeout    time.Duration // for one download

	MaxDownload int64 // bytes as transferred
	MaxSize     int64 // bytes after decompression
	// Gzipped: the payload itself is gzip-compressed (a .gz file), not only
	// the transfer.
	Gzipped bool
	// XZ: the payload is xz-compressed (a .tar.xz file). Not with Gzipped.
	XZ bool
	// MaxShrink rejects an import with fewer than (1 - MaxShrink) × the
	// records of the last good import; default 0.5.
	MaxShrink float64

	// NotInBundle, if set, is why the feed is left out of offline bundles
	// (ADR 0011).
	NotInBundle string

	// HasReleases: the feed's data is per distribution release, and
	// feeds.sources.<name>.releases may select the releases to import.
	HasReleases bool
	// Releases are the releases to import, from the configuration. Empty:
	// the import decides from the data (for the Debian tracker: the
	// releases with security support).
	Releases []string

	// Import parses the download and writes the records to generation
	// in.Gen of the feed's tables.
	Import func(ctx context.Context, in ImportInput) (Imported, error)
}

// ImportInput is what an import works with.
type ImportInput struct {
	// Open returns the download from its start, decompressed and bounded by
	// MaxSize. An import may read it more than once.
	Open     func() (io.Reader, error)
	Store    store.Store
	Gen      int64
	Releases []string // Source.Releases
}

// Override changes a source's defaults from the configuration (zero: keep).
type Override struct {
	Interval    time.Duration
	MaxDownload int64
	MaxSize     int64
	Releases    []string // only for feeds with HasReleases
}

// Options configure the service.
type Options struct {
	// Dir keeps the last good download of each feed (for the offline
	// export); it is created if needed.
	Dir     string
	Offline bool   // fetch nothing
	Contact string // appended to the User-Agent
	// Version goes into the User-Agent.
	Version   string
	Overrides map[string]Override
	// HTTPClient is the base client (tests); its CheckRedirect and Timeout
	// are replaced.
	HTTPClient *http.Client
	Now        func() time.Time
	// Changed is called with a feed's name after an import was accepted
	// and made current; never for a rejected or failed one.
	Changed func(feed string)
}

// Errors of Start and Sync.
var (
	ErrUnknownFeed = errors.New("unknown feed")
	ErrOffline     = errors.New("feeds.offline is set: this server fetches no feeds")
)

// Service fetches and imports feeds on a schedule and on request. Imports
// run one at a time.
type Service struct {
	ctx     context.Context
	st      store.Store
	log     *slog.Logger
	sources []Source
	o       Options
	eolMap  EOLMap
	ua      string
	client  *http.Client

	syncMu sync.Mutex // one sync at a time

	mu      sync.Mutex
	pending map[string]bool // queued or running
	wg      sync.WaitGroup
}

// retryAfter is the wait after a failed attempt, at most the interval.
const retryAfter = 15 * time.Minute

// New returns the service; ctx bounds syncs started with Start.
func New(ctx context.Context, st store.Store, log *slog.Logger, sources []Source, o Options) (*Service, error) {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Dir == "" {
		return nil, errors.New("feeds: no directory for downloads")
	}
	known := map[string]bool{}
	out := make([]Source, 0, len(sources))
	for _, src := range sources {
		if known[src.Name] {
			return nil, fmt.Errorf("feed %s: defined twice", src.Name)
		}
		known[src.Name] = true
		if ov, ok := o.Overrides[src.Name]; ok {
			if ov.Interval > 0 {
				src.Interval = ov.Interval
			}
			if ov.MaxDownload > 0 {
				src.MaxDownload = ov.MaxDownload
			}
			if ov.MaxSize > 0 {
				src.MaxSize = ov.MaxSize
			}
			if len(ov.Releases) > 0 {
				if !src.HasReleases {
					return nil, fmt.Errorf("feeds.sources.%s.releases: this feed has no distribution releases", src.Name)
				}
				src.Releases = sortedUnique(ov.Releases)
			}
		}
		if src.MaxShrink == 0 {
			src.MaxShrink = 0.5
		}
		if err := src.validate(); err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	for name := range o.Overrides {
		if !known[name] {
			return nil, fmt.Errorf("feeds.sources: %w %q", ErrUnknownFeed, name)
		}
	}
	eolMap, err := LoadEOLMap()
	if err != nil {
		return nil, err
	}
	base := o.HTTPClient
	if base == nil {
		base = &http.Client{Transport: defaultTransport()}
	}
	client := *base
	client.CheckRedirect = checkRedirect
	return &Service{ctx: ctx, st: st, log: log, sources: out, o: o, eolMap: eolMap, ua: UserAgent(o.Version, o.Contact),
		client: &client, pending: map[string]bool{}}, nil
}

func (src Source) validate() error {
	u, err := url.Parse(src.URL)
	switch {
	case src.Name == "" || src.Import == nil || src.Attribution == "":
		return fmt.Errorf("feed %q: name, attribution and import are required", src.Name)
	case err != nil || u.Scheme != "https" || u.Host == "":
		return fmt.Errorf("feed %s: URL %q must be https", src.Name, src.URL)
	case src.Interval < 10*time.Minute:
		return fmt.Errorf("feed %s: interval %s: at least 10m", src.Name, src.Interval)
	case src.StaleAfter < src.Interval:
		return fmt.Errorf("feed %s: stale_after %s is shorter than the interval", src.Name, src.StaleAfter)
	case src.Timeout <= 0 || src.MaxDownload <= 0 || src.MaxSize <= 0:
		return fmt.Errorf("feed %s: timeout and size limits are required", src.Name)
	case src.Gzipped && src.XZ:
		return fmt.Errorf("feed %s: gzip or xz, not both", src.Name)
	case src.MaxShrink <= 0 || src.MaxShrink >= 1:
		return fmt.Errorf("feed %s: max shrink %v: want between 0 and 1", src.Name, src.MaxShrink)
	}
	return nil
}

// UserAgent is the User-Agent of every feed request (ADR 0011). It carries
// no installation-specific data unless the operator sets a contact.
func UserAgent(version, contact string) string {
	if version == "" {
		version = "dev"
	}
	if contact == "" {
		return "provenum/" + version + " (+https://github.com/ropslabs/provenum)"
	}
	return "provenum/" + version + " (+https://github.com/ropslabs/provenum; contact: " + contact + ")"
}

// Sources returns the configured sources in their order.
func (s *Service) Sources() []Source { return slices.Clone(s.sources) }

func (s *Service) source(name string) (Source, bool) {
	for _, src := range s.sources {
		if src.Name == name {
			return src, true
		}
	}
	return Source{}, false
}

// Run checks every minute which feeds are due and syncs them, until ctx
// ends. With Offline set it fetches nothing. First it applies a changed
// release selection to the kept data (reselect).
func (s *Service) Run(ctx context.Context) {
	s.reselect(ctx)
	if s.o.Offline {
		s.log.Info("feeds.offline is set: no feeds are fetched")
		return
	}
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		s.syncDue(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// reselect imports a feed's kept download again when the configured
// release selection differs from the one its current data was imported
// with, so that a configuration change takes effect when the server
// starts, not with the next change of the data (ADR 0011).
func (s *Service) reselect(ctx context.Context) {
	states, err := s.st.FeedStates(ctx)
	if err != nil {
		s.log.Error("read feed states", "err", err)
		return
	}
	for _, src := range s.sources {
		st := states[src.Name]
		if !src.HasReleases || st.Gen == 0 || slices.Equal(st.Selected, src.Releases) {
			continue
		}
		if err := s.reimport(ctx, src, st); err != nil {
			s.log.Warn("release selection not applied; it is with the next change of the data", "feed", src.Name, "err", err)
			continue
		}
		s.log.Info("release selection applied to the kept data", "feed", src.Name, "releases", src.Releases)
	}
}

// reimport imports the kept download of the current data again.
func (s *Service) reimport(ctx context.Context, src Source, st store.FeedState) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	in, err := os.Open(s.dataPath(src.Name))
	if err != nil {
		return fmt.Errorf("kept download: %w", err)
	}
	defer func() { _ = in.Close() }()
	tmp, err := os.CreateTemp(s.o.Dir, src.Name+".reselect-*")
	if err != nil {
		return fmt.Errorf("copy kept download: %w", err)
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(tmp, h), in)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil && hex.EncodeToString(h.Sum(nil)) != st.SHA256 {
		err = errors.New("the kept download is not the current data (SHA-256 differs)")
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
		return fmt.Errorf("copy kept download: %w", err)
	}
	dl := download{path: tmp.Name(), sha256: st.SHA256, size: st.Size, encoding: st.Encoding, etag: st.ETag, modified: st.SourceModified}
	_, err = s.apply(ctx, src, dl, applyOptions{start: st.LastAttempt, checked: st.LastSuccess})
	return err
}

func (s *Service) syncDue(ctx context.Context) {
	states, err := s.st.FeedStates(ctx)
	if err != nil {
		s.log.Error("read feed states", "err", err)
		return
	}
	now := s.o.Now()
	for _, src := range s.sources {
		if ctx.Err() != nil {
			return
		}
		if due(src, states[src.Name], now) {
			_ = s.sync(ctx, src, false, "")
		}
	}
}

// due reports whether a feed is to be fetched at now. A recorded time
// after now means the wall clock stepped back since (NTP, a resumed VM):
// its age is unknown, so it does not keep the feed from being fetched,
// which would otherwise last as long as the step.
func due(src Source, st store.FeedState, now time.Time) bool {
	if st.LastAttempt.After(now) {
		return true
	}
	if now.Sub(st.LastAttempt) < min(retryAfter, src.Interval) {
		return false
	}
	return st.Gen == 0 || st.LastSuccess.After(now) || now.Sub(st.LastSuccess) >= src.Interval
}

// Start syncs the named feeds (all if none) in the background, also when
// they are not due. With force, an import that fails only the plausibility
// rules (fewer records, a missing release) is accepted and audited as
// actor; malformed data and exceeded limits are never accepted.
func (s *Service) Start(names []string, force bool, actor string) ([]string, error) {
	srcs, err := s.selectSources(names)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var started []string
	for _, src := range srcs {
		if s.pending[src.Name] {
			continue
		}
		s.pending[src.Name] = true
		started = append(started, src.Name)
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			_ = s.sync(s.ctx, src, force, actor)
		}()
	}
	return started, nil
}

// Sync syncs the named feeds (all if none) now and returns the first error.
func (s *Service) Sync(ctx context.Context, names []string, force bool, actor string) error {
	srcs, err := s.selectSources(names)
	if err != nil {
		return err
	}
	var errs []error
	for _, src := range srcs {
		if err := s.sync(ctx, src, force, actor); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", src.Name, err))
		}
	}
	return errors.Join(errs...)
}

func (s *Service) selectSources(names []string) ([]Source, error) {
	if s.o.Offline {
		return nil, ErrOffline
	}
	if len(names) == 0 {
		return slices.Clone(s.sources), nil
	}
	var out []Source
	for _, n := range names {
		src, ok := s.source(n)
		if !ok {
			return nil, fmt.Errorf("%w %q", ErrUnknownFeed, n)
		}
		out = append(out, src)
	}
	return out, nil
}

// Wait waits for syncs started with Start.
func (s *Service) Wait() { s.wg.Wait() }

// sync fetches and imports one feed and records the outcome.
func (s *Service) sync(ctx context.Context, src Source, force bool, actor string) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	s.mu.Lock()
	s.pending[src.Name] = true
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, src.Name)
		s.mu.Unlock()
	}()

	start := s.o.Now()
	changed, err := s.fetchAndImport(ctx, src, start, force, actor)
	if err != nil && ctx.Err() != nil {
		// Shutdown: not a failure of the feed.
		s.log.Info("feed sync stopped", "feed", src.Name)
		return err
	}
	if err != nil {
		msg := limitText(err.Error(), 500)
		if rerr := s.st.RecordFeedAttempt(context.WithoutCancel(ctx), src.Name, start, msg); rerr != nil {
			s.log.Error("record feed attempt", "feed", src.Name, "err", rerr)
		}
		s.log.Warn("feed not updated; the last good data stays", "feed", src.Name, "err", msg)
		return err
	}
	if !changed {
		if rerr := s.st.RecordFeedAttempt(ctx, src.Name, start, ""); rerr != nil {
			s.log.Error("record feed attempt", "feed", src.Name, "err", rerr)
			return rerr
		}
		s.log.Debug("feed unchanged", "feed", src.Name)
	}
	return nil
}

// fetchAndImport returns changed=false when the source's data is the one
// already imported.
func (s *Service) fetchAndImport(ctx context.Context, src Source, start time.Time, force bool, actor string) (bool, error) {
	states, err := s.st.FeedStates(ctx)
	if err != nil {
		return false, err
	}
	prev := states[src.Name]
	if err := os.MkdirAll(s.o.Dir, 0o700); err != nil {
		return false, fmt.Errorf("feed directory: %w", err)
	}
	dl, err := s.download(ctx, src, prev)
	if err != nil {
		return false, err
	}
	if dl.notModified || (prev.Gen > 0 && dl.sha256 == prev.SHA256) {
		if dl.path != "" {
			_ = os.Remove(dl.path)
		}
		return false, nil
	}
	return s.apply(ctx, src, dl, applyOptions{start: start, force: force, actor: actor})
}

// applyOptions say how a download becomes current.
type applyOptions struct {
	start time.Time
	// checked is when the data was last confirmed current at the source;
	// zero: now. For a bundle, it is when the exporting server checked.
	checked time.Time
	force   bool
	actor   string
	// noRollback rejects data older than the current data (bundles).
	noRollback bool
}

// apply imports a download into a new generation, checks it and makes it
// current. The download's file is moved into place or removed.
func (s *Service) apply(ctx context.Context, src Source, dl download, ao applyOptions) (bool, error) {
	defer func() {
		if dl.path != "" {
			_ = os.Remove(dl.path) // gone after the rename on success
		}
	}()
	got, gen, err := s.importFile(ctx, src, dl)
	if err != nil {
		s.prune(ctx, src.Name)
		return false, err
	}
	for _, r := range src.Releases {
		if !slices.Contains(got.Releases, r) {
			s.log.Warn("configured release not in the feed", "feed", src.Name, "release", r)
		}
	}
	now := s.o.Now()
	checked := ao.checked
	if checked.IsZero() || checked.After(now) {
		checked = now
	}
	st := store.FeedState{
		Name: src.Name, Gen: gen, LastAttempt: ao.start, LastSuccess: checked, LastChange: now,
		ETag: dl.etag, SourceModified: dl.modified, SHA256: dl.sha256, Encoding: dl.encoding, Size: dl.size,
		Records: got.Records, Dropped: got.Dropped, Releases: sortedUnique(got.Releases), Selected: src.Releases,
		DataVersion: got.DataVersion, DataDate: got.DataDate,
	}
	var newlyMissing, dropped []string
	if src.HasReleases {
		if newlyMissing, dropped, err = s.freeze(ctx, src, &st, got, now); err != nil {
			s.prune(ctx, src.Name)
			return false, err
		}
	}
	var missingWhy []string
	if len(newlyMissing) > 0 {
		ends, err := s.releaseEnds(ctx, src, now)
		if err != nil {
			s.prune(ctx, src.Name)
			return false, err
		}
		for _, r := range newlyMissing {
			ended, why := ends(r)
			missingWhy = append(missingWhy, r+": "+why)
			if ended {
				s.log.Info("release left the feed after its support end; its last good data is kept", "feed", src.Name, "release", r, "reason", why)
			} else {
				s.log.Warn("release missing from the feed; its last good data is kept, frozen", "feed", src.Name, "release", r, "reason", why)
			}
		}
	}
	err = s.st.CommitFeedImport(ctx, st, func(prev store.FeedState) (*store.AuditEntry, error) {
		if err := mandatory(got); err != nil {
			return nil, err
		}
		reason := plausible(src, prev, st)
		if reason == nil && ao.noRollback {
			reason = notOlder(prev, st)
		}
		if reason != nil && !ao.force {
			how := "provenum feeds sync --force " + src.Name
			if ao.noRollback {
				how = "provenum feeds import --force"
			}
			return nil, fmt.Errorf("%w (to accept it anyway: %s)", reason, how)
		}
		detail := map[string]any{}
		if len(missingWhy) > 0 {
			detail["missing_releases"] = missingWhy
		}
		if len(dropped) > 0 {
			detail["dropped_releases"] = dropped
		}
		var entry *store.AuditEntry
		switch {
		case reason != nil:
			detail["overridden"] = reason.Error()
			entry = &store.AuditEntry{At: now, Actor: ao.actor, Action: "feed.force-import", Target: "feed:" + src.Name}
		case len(missingWhy) > 0 || len(dropped) > 0:
			// Accepted: the other releases are current, the missing ones
			// are kept frozen or dropped (ADR 0011).
			action := "feed.release-missing"
			if len(missingWhy) == 0 {
				action = "feed.release-dropped"
			}
			entry = &store.AuditEntry{At: now, Actor: "provenum", Action: action, Target: "feed:" + src.Name}
		default:
			return nil, nil
		}
		b, _ := json.Marshal(detail)
		entry.Detail = string(b)
		return entry, nil
	})
	if err != nil {
		s.prune(ctx, src.Name)
		return false, err
	}
	if err := os.Rename(dl.path, s.dataPath(src.Name)); err != nil {
		s.log.Warn("keep feed download", "feed", src.Name, "err", err)
	} else {
		dl.path = ""
	}
	for _, d := range dropped {
		s.log.Info("frozen release dropped", "feed", src.Name, "release", d)
	}
	s.log.Info("feed updated", "feed", src.Name, "records", got.Records, "dropped", got.Dropped,
		"source_modified", dl.modified, "bytes", dl.size)
	if s.o.Changed != nil {
		s.o.Changed(src.Name)
	}
	return true, nil
}

// prune removes the rows of a rejected import now rather than at the next
// import; failing to do so is harmless, as they are never read.
func (s *Service) prune(ctx context.Context, feed string) {
	if _, err := s.st.PruneFeed(context.WithoutCancel(ctx), feed); err != nil {
		s.log.Warn("remove rejected feed import", "feed", feed, "err", err)
	}
}

func (s *Service) dataPath(name string) string { return filepath.Join(s.o.Dir, name+".data") }

// importFile parses the download into a new generation.
func (s *Service) importFile(ctx context.Context, src Source, dl download) (Imported, int64, error) {
	var (
		files   []*os.File
		readers []io.Reader
	)
	defer func() {
		for _, f := range files {
			_ = f.Close()
		}
	}()
	open := func() (io.Reader, error) {
		f, err := os.Open(dl.path)
		if err != nil {
			return nil, fmt.Errorf("open download: %w", err)
		}
		files = append(files, f)
		r, err := decode(f, dl.encoding, src)
		if err != nil {
			return nil, err
		}
		readers = append(readers, r)
		return r, nil
	}
	gen, err := s.st.BeginFeedImport(ctx, src.Name)
	if err != nil {
		return Imported{}, 0, err
	}
	got, err := src.Import(ctx, ImportInput{Open: open, Store: s.st, Gen: gen, Releases: src.Releases})
	if err == nil && len(readers) == 0 {
		err = errors.New("the import read nothing")
	}
	for _, r := range readers {
		if err != nil {
			break
		}
		// Read to the end: a gzip checksum error or an exceeded limit after
		// the last record still rejects the import.
		_, err = io.Copy(io.Discard, r)
	}
	if err != nil {
		return Imported{}, 0, fmt.Errorf("import: %w", err)
	}
	return got, gen, nil
}

// mandatory are the rules --force cannot override.
func mandatory(got Imported) error {
	if got.Records == 0 {
		return errors.New("the feed has no valid records")
	}
	if got.Dropped > got.Records {
		return fmt.Errorf("more than half of the records are invalid (%d of %d): format change?", got.Dropped, got.Records+got.Dropped)
	}
	return nil
}

// OlderError rejects imported data that is older than the current data:
// the current data stays, and the feed's status is left as it was, since
// nothing failed.
type OlderError struct{ msg string }

func (e *OlderError) Error() string { return "current data newer: " + e.msg }

// notOlder rejects data that is not shown to be at least as new as the
// current data, for example an old offline bundle imported after a newer
// one. It decides by the best evidence both have:
//  1. the date the data gives itself (KEV dateReleased, EPSS score date),
//     the same whichever server or source it came from;
//  2. else the source's Last-Modified (endoflife.date and the
//     debian-security-support archive send none, nor does CISA's GitHub
//     repository; checked 2026-12-21);
//  3. else when each was last confirmed current at the source: next's
//     check (a bundle's checked time, from the exporting server's clock)
//     against the current data's last successful check. Data that was
//     current later is at least as new, as long as both came from the same
//     source; a feed with a second source that lags (the KEV fallback)
//     needs a date of the data itself.
//
// Seen 2026-12-13: comparing only Last-Modified, a bundle checked 17 h
// earlier replaced endoflife.date data checked 5 minutes before.
func notOlder(prev, next store.FeedState) error {
	if prev.Gen == 0 {
		return nil
	}
	if p, n, ok := dataDates(prev, next); ok {
		if n.Before(p) {
			return &OlderError{fmt.Sprintf("the data is dated %s, older than the current data dated %s", day(n), day(p))}
		}
		return nil
	}
	if !prev.SourceModified.IsZero() && !next.SourceModified.IsZero() {
		if next.SourceModified.Before(prev.SourceModified) {
			return &OlderError{fmt.Sprintf("the data is from %s, older than the current data from %s",
				next.SourceModified.UTC().Format(time.DateTime+" UTC"), prev.SourceModified.UTC().Format(time.DateTime+" UTC"))}
		}
		return nil
	}
	if next.LastSuccess.Before(prev.LastSuccess) {
		return &OlderError{fmt.Sprintf("the data was last confirmed at the source on %s, so it is older than the current data, "+
			"confirmed on %s (the source gives no date for its data)", next.LastSuccess.UTC().Format(time.DateTime+" UTC"),
			prev.LastSuccess.UTC().Format(time.DateTime+" UTC"))}
	}
	return nil
}

// dataDates parses the data dates of prev and next; ok is false unless both
// have one.
func dataDates(prev, next store.FeedState) (p, n time.Time, ok bool) {
	parse := func(s string) (time.Time, bool) {
		for _, layout := range []string{time.RFC3339Nano, time.DateOnly} {
			if t, err := time.Parse(layout, s); err == nil {
				return t, true
			}
		}
		return time.Time{}, false
	}
	p, okp := parse(prev.DataDate)
	n, okn := parse(next.DataDate)
	return p, n, okp && okn
}

// day formats a data date: the time only when it has one.
func day(t time.Time) string {
	if t.Equal(t.Truncate(24 * time.Hour)) {
		return t.UTC().Format(time.DateOnly)
	}
	return t.UTC().Format(time.DateTime + " UTC")
}

// FrozenRetention is how long frozen data is kept once no active host
// runs its release (ADR 0011).
const FrozenRetention = 30 * 24 * time.Hour

// freeze keeps the releases of the current generation that the import
// lacks (ADR 0011): their rows are copied into the new generation, frozen,
// so that one release never blocks the others. A release the
// configuration no longer selects is dropped, and so is one that no
// active host has run for FrozenRetention. It sets st's releases, release
// state and records, and returns the releases missing for the first time
// and the frozen releases dropped (with the reason).
func (s *Service) freeze(ctx context.Context, src Source, st *store.FeedState, got Imported, now time.Time) (newly, dropped []string, err error) {
	states, err := s.st.FeedStates(ctx)
	if err != nil {
		return nil, nil, err
	}
	prev := states[src.Name]
	st.ReleaseState = map[string]store.ReleaseState{}
	for _, r := range st.Releases {
		st.ReleaseState[r] = store.ReleaseState{Records: got.ReleaseRecords[r]}
	}
	if prev.Gen == 0 || prev.Gen != st.Gen-1 {
		return nil, nil, nil // nothing to keep; or another import ran, which the commit refuses
	}
	now = now.UTC().Truncate(time.Second)
	osIDs := s.eolMap.OSIDs(src.Name)
	var keep []string
	for _, r := range prev.Releases {
		if len(src.Releases) > 0 && !slices.Contains(src.Releases, r) || slices.Contains(st.Releases, r) {
			continue
		}
		rs := prev.ReleaseState[r]
		since, frozen := prev.Frozen(r)
		if !frozen {
			since = now
		}
		used := osIDs == nil // a feed eol_map.yaml does not cover: kept
		if !used {
			if used, err = s.st.ReleaseInUse(ctx, osIDs, r, s.eolMap.Feeds[src.Name].Release == "cycle"); err != nil {
				return nil, nil, err
			}
		}
		lastUsed := rs.LastUsed
		if used || lastUsed.IsZero() {
			// Newly missing, or frozen before last_used was kept: the
			// retention starts now.
			lastUsed = now
		}
		if now.Sub(lastUsed) >= FrozenRetention {
			dropped = append(dropped, fmt.Sprintf("%s: no host has run it since %s (missing from the source since %s)",
				r, lastUsed.Format(time.DateOnly), since.Format(time.DateOnly)))
			continue
		}
		if !frozen {
			newly = append(newly, r)
		}
		keep = append(keep, r)
		st.ReleaseState[r] = store.ReleaseState{MissingSince: since, LastUsed: lastUsed}
	}
	if len(keep) == 0 {
		return newly, dropped, nil
	}
	carried, err := s.st.CarryFeedReleases(ctx, src.Name, prev.Gen, st.Gen, keep)
	if err != nil {
		return nil, nil, err
	}
	for _, r := range keep {
		rs := st.ReleaseState[r]
		rs.Records = carried[r]
		st.ReleaseState[r] = rs
		st.Records += carried[r]
	}
	st.Releases = sortedUnique(append(st.Releases, keep...))
	return newly, dropped, nil
}

// plausible compares an import with the last good one (ADR 0011): it must
// not have far fewer records. For a feed with releases, each release the
// source still has is compared with its own count in the last good import;
// a missing release is kept frozen instead (freeze), so it neither hides
// nor causes a shrink.
func plausible(src Source, prev, next store.FeedState) error {
	if prev.Gen == 0 {
		return nil
	}
	shrunk := func(have, had int64) bool { return float64(have) < float64(had)*(1-src.MaxShrink) }
	if len(next.ReleaseState) == 0 || len(prev.ReleaseState) == 0 {
		if shrunk(next.Records, prev.Records) {
			return fmt.Errorf("only %d records, %d in the last good import: rejected as incomplete", next.Records, prev.Records)
		}
		return nil
	}
	var bad []string
	for _, r := range slices.Sorted(maps.Keys(next.ReleaseState)) {
		if _, frozen := next.Frozen(r); frozen {
			continue
		}
		if have, had := next.ReleaseState[r].Records, prev.ReleaseState[r].Records; shrunk(have, had) {
			bad = append(bad, fmt.Sprintf("%s: only %d records, %d in the last good import", r, have, had))
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%s: rejected as incomplete", strings.Join(bad, "; "))
	}
	return nil
}

func sortedUnique(s []string) []string {
	out := slices.Clone(s)
	slices.Sort(out)
	return slices.Compact(out)
}

// limitText shortens s to at most n bytes and replaces control characters,
// for error texts that may quote feed data.
func limitText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}

// State of a feed for people: ok, stale or no data.
const (
	StateOK     = "ok"
	StateStale  = "stale"
	StateNoData = "no data"
)

// Status is a feed's freshness (ADR 0011).
type Status struct {
	Source  Source
	State   string
	Syncing bool
	// Note explains a gap, e.g. a feed offline bundles leave out.
	Note string
	store.FeedState
}

// Failing reports whether the latest attempt failed: every successful
// attempt clears the error (store: RecordFeedAttempt, the generation
// commit). The times of the error and of the last success are never
// compared, as the wall clock can step back between them (NTP, a resumed
// VM).
func (st Status) Failing() bool {
	return st.LastError != ""
}

// Status returns every configured feed's status in configuration order.
func (s *Service) Status(ctx context.Context) ([]Status, error) {
	states, err := s.st.FeedStates(ctx)
	if err != nil {
		return nil, err
	}
	now := s.o.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Status, 0, len(s.sources))
	for _, src := range s.sources {
		fs := states[src.Name]
		fs.Name = src.Name
		st := Status{Source: src, FeedState: fs, Syncing: s.pending[src.Name], State: StateOK}
		switch {
		case fs.Gen == 0:
			st.State = StateNoData
		case now.Sub(fs.LastSuccess) > src.StaleAfter:
			st.State = StateStale
		}
		if s.o.Offline && src.NotInBundle != "" {
			st.Note = "not in offline bundles: " + src.NotInBundle
		}
		out = append(out, st)
	}
	return out, nil
}

// Offline reports whether the service fetches nothing.
func (s *Service) Offline() bool { return s.o.Offline }
