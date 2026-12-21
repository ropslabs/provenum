package feeds

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/ropslabs/provenum/internal/server/feeds/debian"
	"github.com/ropslabs/provenum/internal/server/feeds/eol"
	"github.com/ropslabs/provenum/internal/server/feeds/epss"
	"github.com/ropslabs/provenum/internal/server/feeds/kev"
	"github.com/ropslabs/provenum/internal/server/feeds/securitysupport"
	"github.com/ropslabs/provenum/internal/server/feeds/ubuntu"
	"github.com/ropslabs/provenum/internal/server/store"
)

const (
	mib = 1 << 20
	gib = 1 << 30
)

// UbuntuFeed is the name of Canonical's OSV feed for Ubuntu.
const UbuntuFeed = "ubuntu-osv"

// KEVFeed is the name of CISA's Known Exploited Vulnerabilities feed.
const KEVFeed = "kev"

// EPSSFeed is the name of FIRST's EPSS feed.
const EPSSFeed = "epss"

// UbuntuReleases are the Ubuntu releases matched by default (ADR 0009):
// the LTS releases with standard security maintenance, and 20.04, whose
// standard maintenance ended in 2025, through its Pro (ESM) data together
// with the standard archive's. Unlike Debian's tracker the data does not
// tell which releases are supported (it still lists 14.04 to 18.04), so a
// new LTS release needs this list changed, or
// feeds.sources.ubuntu-osv.releases.
var UbuntuReleases = []string{"20.04", "22.04", "24.04", "26.04"}

// Defaults returns the feeds a server syncs. Size limits are about four
// times the size measured when the feed was added (ADR 0011).
func Defaults() []Source {
	return []Source{
		{
			// 1.9 MB of JSON (210 KB gzip-compressed) on 2026-12-06.
			Name: KEVFeed, Title: "CISA Known Exploited Vulnerabilities", URL: kev.URL,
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
		{
			// 3.0 MB of JSON (284 KB gzip-compressed), 490 products on
			// 2026-12-07. All products are kept: upstream software and
			// images use more than the distributions (ROADMAP).
			Name: EOLFeed, Title: "endoflife.date", URL: eol.URL,
			Attribution: "endoflife.date, endoflife.date contributors (MIT)",
			Interval:    24 * time.Hour, StaleAfter: 72 * time.Hour, Timeout: 2 * time.Minute,
			MaxDownload: 16 * mib, MaxSize: 16 * mib,
			Import: importEOL,
		},
		{
			// 2.9 MB gzip-compressed, 12.8 MB of CSV, 420,485 rows on
			// 2026-12-07. Published daily; the URL redirects to the
			// dated file.
			Name: EPSSFeed, Title: "FIRST EPSS", URL: epss.URL,
			Attribution: "FIRST Exploit Prediction Scoring System (EPSS), www.first.org/epss (free; attribution requested)",
			Interval:    6 * time.Hour, StaleAfter: 72 * time.Hour, Timeout: 5 * time.Minute,
			MaxDownload: 16 * mib, MaxSize: 64 * mib, Gzipped: true,
			Import: importEPSS,
		},
		{
			// 50 KB tar.gz (repository archive, strong ETag), 4 release
			// files, 214 lines on 2026-12-08.
			Name: SecuritySupportFeed, Title: "Debian security support limitations", URL: securitysupport.URL,
			Attribution: "debian-security-support, Debian Security Team, salsa.debian.org (GPL-2.0-only)",
			Interval:    24 * time.Hour, StaleAfter: 7 * 24 * time.Hour, Timeout: 2 * time.Minute,
			MaxDownload: 4 * mib, MaxSize: 16 * mib, Gzipped: true,
			Import: importSecuritySupport,
		},
		{
			// 73 MB tar.xz holding 15.1 GB of JSON (72,092 UBUNTU-CVE
			// records) on 2026-12-18, with an ETag; 119,739 rows and 88,902
			// kernel rows for the default releases, about 2 minutes and
			// 100 MB per import. The size limits are not four times the
			// size: 320 MiB download, 32 GiB decompressed (decided
			// 2026-12-19); each record file is bounded by
			// ubuntu.MaxFileSize.
			Name: UbuntuFeed, Title: "Ubuntu security data (Canonical OSV)", URL: ubuntu.URL,
			Attribution: "Ubuntu security data in OSV format, Canonical Ltd., security-metadata.canonical.com (CC BY-SA 4.0)",
			Interval:    6 * time.Hour, StaleAfter: 48 * time.Hour, Timeout: 10 * time.Minute,
			MaxDownload: 320 * mib, MaxSize: 32 * gib, XZ: true,
			HasReleases: true, Releases: UbuntuReleases,
			Import: importUbuntu,
		},
	}
}

// SecuritySupportFeed is the name of the debian-security-support feed.
const SecuritySupportFeed = "debian-security-support"

func importSecuritySupport(ctx context.Context, in ImportInput) (Imported, error) {
	r, err := in.Open()
	if err != nil {
		return Imported{}, err
	}
	b := newBatcher(ctx, 500, func(es []store.SecuritySupport) error { return in.Store.InsertSecuritySupport(ctx, in.Gen, es) })
	res, err := securitysupport.Parse(r, b.add)
	if err == nil {
		err = b.flush()
	}
	if err != nil {
		return Imported{}, err
	}
	return Imported{Records: res.Records, Dropped: res.Dropped}, nil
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
	return Imported{Records: res.Records, Dropped: res.Dropped, DataVersion: res.Version, DataDate: res.Released}, nil
}

// importDebian imports the releases from the configuration or, when none are
// configured, the releases with security support in the data itself (a
// "<codename>-security" suite): bookworm and trixie on 2026-12-06, not
// forky and sid. A release that leaves security support is then missing
// from the import: its last good data is kept, frozen (ADR 0011).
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
	counts := map[string]int64{}
	res, err := debian.Parse(r, debian.Only(releases), func(a store.DebianAdvisory) error {
		counts[a.Release]++
		return b.add(a)
	})
	if err == nil {
		err = b.flush()
	}
	if err != nil {
		return Imported{}, err
	}
	return Imported{Records: res.Records, Dropped: res.Dropped, Releases: res.Releases, ReleaseRecords: counts}, nil
}

// importUbuntu imports the selected releases (UbuntuReleases unless
// configured), standard and Pro archives alike.
func importUbuntu(ctx context.Context, in ImportInput) (Imported, error) {
	releases := in.Releases
	if len(releases) == 0 {
		releases = UbuntuReleases
	}
	r, err := in.Open()
	if err != nil {
		return Imported{}, err
	}
	b := newBatcher(ctx, 5000, func(rows []store.UbuntuAdvisory) error { return in.Store.InsertUbuntuAdvisories(ctx, in.Gen, rows) })
	kb := newBatcher(ctx, 1000, func(rows []store.UbuntuKernelAdvisory) error {
		return in.Store.InsertUbuntuKernelAdvisories(ctx, in.Gen, rows)
	})
	counts := map[string]int64{}
	res, err := ubuntu.Parse(r, ubuntu.Only(releases), ubuntu.Emit{
		Row: func(a store.UbuntuAdvisory) error {
			counts[a.Release]++
			return b.add(a)
		},
		Kernel: func(a store.UbuntuKernelAdvisory) error {
			counts[a.Release]++
			return kb.add(a)
		},
	})
	if err == nil {
		err = b.flush()
	}
	if err == nil {
		err = kb.flush()
	}
	if err != nil {
		return Imported{}, err
	}
	return Imported{Records: res.Records, Dropped: res.Dropped, Releases: res.Releases, ReleaseRecords: counts}, nil
}

// importEOL imports every release cycle of every product. The products of
// eol_map.yaml must be in the data: without them a format or naming change
// would silently end the support checks.
func importEOL(ctx context.Context, in ImportInput) (Imported, error) {
	m, err := LoadEOLMap()
	if err != nil {
		return Imported{}, err
	}
	r, err := in.Open()
	if err != nil {
		return Imported{}, err
	}
	seen := map[string]bool{}
	b := newBatcher(ctx, 500, func(rows []store.EOLRelease) error { return in.Store.InsertEOLReleases(ctx, in.Gen, rows) })
	res, err := eol.Parse(r, func(rel store.EOLRelease) error {
		seen[rel.Product] = true
		return b.add(rel)
	})
	if err == nil {
		err = b.flush()
	}
	if err != nil {
		return Imported{}, err
	}
	for _, p := range m.ProductNames() {
		if !seen[p] {
			return Imported{}, fmt.Errorf("product %s is not in the data (renamed, or a format change?)", p)
		}
	}
	return Imported{Records: res.Records, Dropped: res.Dropped}, nil
}

func importEPSS(ctx context.Context, in ImportInput) (Imported, error) {
	r, err := in.Open()
	if err != nil {
		return Imported{}, err
	}
	b := newBatcher(ctx, 5000, func(rows []store.EPSSScore) error { return in.Store.InsertEPSS(ctx, in.Gen, rows) })
	res, err := epss.Parse(r, b.add)
	if err == nil {
		err = b.flush()
	}
	if err != nil {
		return Imported{}, err
	}
	return Imported{Records: res.Records, Dropped: res.Dropped, DataVersion: res.ModelVersion, DataDate: res.ScoreDate}, nil
}
