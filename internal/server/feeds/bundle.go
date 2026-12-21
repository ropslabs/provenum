package feeds

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds/bundle"
)

// ErrBundle marks a bundle that is malformed or does not match its manifest.
var ErrBundle = bundle.ErrInvalid

// ErrNothingToExport means no feed has data that can go into a bundle.
var ErrNothingToExport = errors.New("no feed data to export")

// ExportBundle writes an offline bundle of every feed's current data to w
// (ADR 0011). Feeds without data, feeds marked NotInBundle and feeds whose
// kept download no longer matches the current data are listed as omitted.
// Nothing is written when there is nothing to export.
func (s *Service) ExportBundle(ctx context.Context, w io.Writer) (bundle.Manifest, error) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	states, err := s.st.FeedStates(ctx)
	if err != nil {
		return bundle.Manifest{}, err
	}
	m := bundle.Manifest{Format: bundle.Format, Version: bundle.Version, Created: s.o.Now().UTC().Truncate(time.Second),
		Provenum: s.o.Version, Feeds: []bundle.Feed{}, Omitted: []bundle.Omitted{}}
	for _, src := range s.sources {
		st := states[src.Name]
		omit := func(reason string) { m.Omitted = append(m.Omitted, bundle.Omitted{Name: src.Name, Reason: reason}) }
		if src.NotInBundle != "" {
			omit(src.NotInBundle)
			continue
		}
		if st.Gen == 0 {
			omit("no data on the exporting server")
			continue
		}
		sum, size, err := hashFile(s.dataPath(src.Name))
		if err != nil || sum != st.SHA256 || size != st.Size {
			omit("the kept download does not match the current data (run provenum feeds sync " + src.Name + " on the exporting server)")
			continue
		}
		m.Feeds = append(m.Feeds, bundle.Feed{Name: src.Name, File: bundle.FileName(src.Name), SHA256: sum, Size: size,
			Encoding: st.Encoding, ETag: st.ETag, SourceModified: st.SourceModified.UTC(), Checked: st.LastSuccess.UTC(), Records: st.Records})
	}
	if len(m.Feeds) == 0 {
		return m, ErrNothingToExport
	}
	err = bundle.Write(w, m, func(f bundle.Feed) (io.ReadCloser, error) {
		return os.Open(s.dataPath(f.Name))
	})
	return m, err
}

func hashFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, fmt.Errorf("open: %w", err)
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, fmt.Errorf("read: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// Outcomes of a feed in a bundle import.
const (
	OutcomeUpdated   = "updated"
	OutcomeUnchanged = "unchanged"
	OutcomeFailed    = "failed"
)

// BundleResult is what a bundle import did.
type BundleResult struct {
	Created  time.Time          `json:"created"`
	Provenum string             `json:"provenum_version"`
	Feeds    []BundleFeedResult `json:"feeds"`
	Omitted  []bundle.Omitted   `json:"omitted"`
}

// BundleFeedResult is one feed's outcome.
type BundleFeedResult struct {
	Name    string `json:"name"`
	Outcome string `json:"outcome"`
	Records int64  `json:"records,omitempty"`
	Error   string `json:"error,omitempty"`
	// Reason says why a feed is unchanged although the bundle's data
	// differs: "current data newer: …". It is not an error.
	Reason string `json:"reason,omitempty"`
}

// ImportBundle verifies a bundle completely, then imports each feed in it
// like a download, with one addition: data older than the current data is
// left out unless forced (unchanged, with the reason; not a feed error). A feed that fails keeps its last good data; the
// others are still imported. The error is for the bundle as a whole
// (ErrBundle: malformed, or not matching its manifest; nothing imported).
func (s *Service) ImportBundle(ctx context.Context, r io.Reader, force bool, actor string) (BundleResult, error) {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	if err := os.MkdirAll(s.o.Dir, 0o700); err != nil {
		return BundleResult{}, fmt.Errorf("feed directory: %w", err)
	}
	m, files, err := bundle.Read(r, s.o.Dir, s.checkBundled)
	if err != nil {
		return BundleResult{}, err
	}
	defer bundle.Remove(files) // apply moves or removes each file; this catches the rest
	res := BundleResult{Created: m.Created, Provenum: limitText(m.Provenum, 100), Feeds: []BundleFeedResult{}, Omitted: m.Omitted}
	for _, f := range files {
		src, _ := s.source(f.Feed.Name)
		out := BundleFeedResult{Name: f.Feed.Name}
		changed, err := s.importBundled(ctx, src, f, force, actor)
		var older *OlderError
		switch {
		case errors.As(err, &older):
			out.Outcome, out.Reason = OutcomeUnchanged, limitText(older.Error()+" (to import it anyway: provenum feeds import --force)", 500)
		case err != nil:
			out.Outcome, out.Error = OutcomeFailed, limitText(err.Error(), 500)
		case changed:
			out.Outcome, out.Records = OutcomeUpdated, f.Feed.Records
			if states, err := s.st.FeedStates(ctx); err == nil {
				out.Records = states[f.Feed.Name].Records
			}
		default:
			out.Outcome = OutcomeUnchanged
		}
		res.Feeds = append(res.Feeds, out)
	}
	s.log.Info("feed bundle imported", "created", m.Created, "feeds", len(res.Feeds), "omitted", len(res.Omitted), "actor", actor)
	return res, nil
}

// checkBundled accepts only known feeds that may be in a bundle, within
// their download limit.
func (s *Service) checkBundled(f bundle.Feed) error {
	src, ok := s.source(f.Name)
	switch {
	case !ok:
		return fmt.Errorf("%w %q", ErrUnknownFeed, f.Name)
	case src.NotInBundle != "":
		return fmt.Errorf("must not be in a bundle: %s", src.NotInBundle)
	case f.Size > src.MaxDownload:
		return fmt.Errorf("%d bytes: %w (%d bytes)", f.Size, ErrTooLarge, src.MaxDownload)
	}
	return nil
}

func (s *Service) importBundled(ctx context.Context, src Source, f bundle.File, force bool, actor string) (bool, error) {
	start := s.o.Now()
	states, err := s.st.FeedStates(ctx)
	if err != nil {
		return false, err
	}
	prev := states[f.Feed.Name]
	if prev.Gen > 0 && f.Feed.SHA256 == prev.SHA256 {
		// The same data, maybe confirmed later by the exporting server.
		if checked := f.Feed.Checked; checked.After(prev.LastSuccess) && !checked.After(start) {
			return false, s.st.RecordFeedAttempt(ctx, f.Feed.Name, checked, "")
		}
		return false, nil
	}
	dl := download{path: f.Path, sha256: f.Feed.SHA256, size: f.Feed.Size, encoding: f.Feed.Encoding, etag: f.Feed.ETag, modified: f.Feed.SourceModified}
	changed, err := s.apply(ctx, src, dl, applyOptions{start: start, checked: f.Feed.Checked, force: force, actor: actor, noRollback: true})
	if older := (*OlderError)(nil); errors.As(err, &older) {
		// Nothing failed: the feed's status, a real error included, stays.
		s.log.Info("feed from bundle not imported; the current data is newer", "feed", f.Feed.Name, "reason", older.Error())
		return false, err
	}
	if err != nil {
		msg := limitText("offline bundle: "+err.Error(), 500)
		if rerr := s.st.RecordFeedAttempt(context.WithoutCancel(ctx), f.Feed.Name, start, msg); rerr != nil {
			s.log.Error("record feed attempt", "feed", f.Feed.Name, "err", rerr)
		}
		s.log.Warn("feed from bundle not imported; the last good data stays", "feed", f.Feed.Name, "err", msg)
		return false, err
	}
	return changed, nil
}

// VerifyBundle checks a bundle's structure, manifest and SHA-256 sums
// without importing it, for example after a download.
func VerifyBundle(r io.Reader) (bundle.Manifest, error) {
	m, _, err := bundle.Read(r, "", nil)
	return m, err
}
