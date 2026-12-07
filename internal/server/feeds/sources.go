package feeds

import (
	"context"
	"errors"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds/debian"
	"github.com/ropslabs/provenum/internal/server/feeds/kev"
	"github.com/ropslabs/provenum/internal/server/store"
)

const mib = 1 << 20

// Defaults returns the feeds a server syncs. Size limits are about four
// times the size measured when the feed was added (ADR 0011).
func Defaults() []Source {
	return []Source{
		{
			// 1.9 MB of JSON (210 KB gzip-compressed) on 2026-12-06.
			Name: "kev", Title: "CISA Known Exploited Vulnerabilities", URL: kev.URL,
			Attribution: "CISA Known Exploited Vulnerabilities Catalog, www.cisa.gov (CC0 1.0)",
			Interval:    6 * time.Hour, StaleAfter: 48 * time.Hour, Timeout: 2 * time.Minute,
			MaxDownload: 8 * mib, MaxSize: 8 * mib,
			Import: importKEV,
		},
		{
			// 98 MB of JSON (16 MB gzip-compressed) on 2026-12-06.
			// Only releases with security support are imported (about half
			// of the rows): see importDebian.
			Name: "debian-tracker", Title: "Debian Security Tracker", URL: debian.URL,
			Attribution: "Debian Security Tracker, security-tracker.debian.org (no licence stated, see ADR 0009)",
			Interval:    6 * time.Hour, StaleAfter: 48 * time.Hour, Timeout: 10 * time.Minute,
			MaxDownload: 64 * mib, MaxSize: 400 * mib,
			HasReleases: true,
			NotInBundle: "the licence of the Debian tracker data is not clarified yet (ADR 0009); Debian hosts get no advisory matching",
			Import:      importDebian,
		},
	}
}

// batcher collects records and writes them in batches.
type batcher[T any] struct {
	ctx   context.Context
	buf   []T
	write func([]T) error
}

func newBatcher[T any](ctx context.Context, n int, write func([]T) error) *batcher[T] {
	return &batcher[T]{ctx: ctx, buf: make([]T, 0, n), write: write}
}

func (b *batcher[T]) add(v T) error {
	b.buf = append(b.buf, v)
	if len(b.buf) == cap(b.buf) {
		return b.flush()
	}
	return b.ctx.Err() //nolint:wrapcheck // context errors pass through unchanged
}

func (b *batcher[T]) flush() error {
	if len(b.buf) == 0 {
		return nil
	}
	err := b.write(b.buf)
	b.buf = b.buf[:0]
	return err
}

func importKEV(ctx context.Context, in ImportInput) (Imported, error) {
	r, err := in.Open()
	if err != nil {
		return Imported{}, err
	}
	b := newBatcher(ctx, 500, func(es []store.KEVEntry) error { return in.Store.InsertKEV(ctx, in.Gen, es) })
	res, err := kev.Parse(r, b.add)
	if err == nil {
		err = b.flush()
	}
	if err != nil {
		return Imported{}, err
	}
	return Imported{Records: res.Records, Dropped: res.Dropped}, nil
}

// importDebian imports the releases from the configuration or, when none are
// configured, the releases with security support in the data itself (a
// "<codename>-security" suite): bookworm and trixie on 2026-12-06, not
// forky and sid. A release that leaves security support is then missing
// from the import, which is rejected unless forced (ADR 0010, ADR 0011).
func importDebian(ctx context.Context, in ImportInput) (Imported, error) {
	releases := in.Releases
	if len(releases) == 0 {
		r, err := in.Open()
		if err != nil {
			return Imported{}, err
		}
		scan, err := debian.Parse(r, func(string) bool { return false }, nil)
		if err != nil {
			return Imported{}, err
		}
		if len(scan.Supported) == 0 {
			return Imported{}, errors.New("no release with a security suite in the data")
		}
		releases = scan.Supported
	}
	r, err := in.Open()
	if err != nil {
		return Imported{}, err
	}
	b := newBatcher(ctx, 1000, func(rows []store.DebianAdvisory) error { return in.Store.InsertDebianAdvisories(ctx, in.Gen, rows) })
	res, err := debian.Parse(r, debian.Only(releases), b.add)
	if err == nil {
		err = b.flush()
	}
	if err != nil {
		return Imported{}, err
	}
	return Imported{Records: res.Records, Dropped: res.Dropped, Releases: res.Releases}, nil
}
