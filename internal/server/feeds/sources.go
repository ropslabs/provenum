package feeds

import (
	"context"
	"io"
	"time"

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
	}
}

func importKEV(ctx context.Context, r io.Reader, st store.Store, gen int64) (Imported, error) {
	const batch = 500
	buf := make([]store.KEVEntry, 0, batch)
	flush := func() error {
		if len(buf) == 0 {
			return nil
		}
		err := st.InsertKEV(ctx, gen, buf)
		buf = buf[:0]
		return err
	}
	res, err := kev.Parse(r, func(e store.KEVEntry) error {
		buf = append(buf, e)
		if len(buf) == batch {
			return flush()
		}
		return ctx.Err()
	})
	if err == nil {
		err = flush()
	}
	if err != nil {
		return Imported{}, err
	}
	return Imported{Records: res.Records, Dropped: res.Dropped}, nil
}
