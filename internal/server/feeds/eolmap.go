package feeds

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/ropslabs/provenum/internal/server/store"
)

// EOLFeed is the name of the endoflife.date feed.
const EOLFeed = "endoflife"

//go:embed eol_map.yaml
var eolMapYAML []byte

// EOLMap maps Provenum's names to endoflife.date products (eol_map.yaml).
type EOLMap struct {
	Products map[string]EOLProduct `yaml:"products"`
	OS       map[string]EOLOS      `yaml:"os"`
	Feeds    map[string]EOLFeedMap `yaml:"feeds"`
}

// EOLProduct says which date ends a release's security support.
type EOLProduct struct {
	SupportEnd string `yaml:"support_end"` // eoas, eol or eoes
}

// EOLOS maps an os-release ID to a product.
type EOLOS struct {
	Product string `yaml:"product"`
	Cycle   string `yaml:"cycle"` // version_id
}

// EOLFeedMap maps the releases of an advisory feed to a product's cycles.
type EOLFeedMap struct {
	Product string `yaml:"product"`
	Release string `yaml:"release"` // codename or cycle
}

// LoadEOLMap parses the embedded eol_map.yaml.
func LoadEOLMap() (EOLMap, error) { return parseEOLMap(eolMapYAML) }

func parseEOLMap(b []byte) (EOLMap, error) {
	var m EOLMap
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return EOLMap{}, fmt.Errorf("eol_map.yaml: %w", err)
	}
	if len(m.Products) == 0 {
		return EOLMap{}, errors.New("eol_map.yaml: no products")
	}
	for name, p := range m.Products {
		if !slices.Contains([]string{"eoas", "eol", "eoes"}, p.SupportEnd) {
			return EOLMap{}, fmt.Errorf("eol_map.yaml: products.%s.support_end %q: want eoas, eol or eoes", name, p.SupportEnd)
		}
	}
	for id, o := range m.OS {
		if _, ok := m.Products[o.Product]; !ok || o.Cycle != "version_id" {
			return EOLMap{}, fmt.Errorf("eol_map.yaml: os.%s: unknown product %q or cycle %q", id, o.Product, o.Cycle)
		}
	}
	for feed, f := range m.Feeds {
		if _, ok := m.Products[f.Product]; !ok || (f.Release != "codename" && f.Release != "cycle") {
			return EOLMap{}, fmt.Errorf("eol_map.yaml: feeds.%s: unknown product %q or release %q", feed, f.Product, f.Release)
		}
	}
	return m, nil
}

// ProductNames returns the products the map uses, sorted.
func (m EOLMap) ProductNames() []string { return slices.Sorted(maps.Keys(m.Products)) }

// SupportEnd returns the date that ends a release's security support, ""
// when the data has none, and whether the cycle is past it per the data's
// own flag (used only when the date is unknown).
func (m EOLMap) SupportEnd(r store.EOLRelease) (date string, flagged bool) {
	switch m.Products[r.Product].SupportEnd {
	case "eoas":
		return r.EOASFrom, false
	case "eoes":
		return r.EOESFrom, false
	default:
		return r.EOLFrom, r.EOL
	}
}

// codenameKey is the first word of a codename in lower case: Bookworm →
// bookworm, Noble Numbat → noble.
func codenameKey(codename string) string {
	if f := strings.Fields(codename); len(f) > 0 {
		return strings.ToLower(f[0])
	}
	return ""
}

// releaseEnd decides whether a release that left a feed has reached its
// support end (ADR 0011). ended is false, with the reason, when it has not
// or when that cannot be told from fresh endoflife.date data.
type releaseEnd func(release string) (ended bool, why string)

// releaseEnds returns the support-end check for src's releases, or nil when
// eol_map.yaml does not map the feed.
func (s *Service) releaseEnds(ctx context.Context, src Source, now time.Time) (releaseEnd, error) {
	rule, ok := s.eolMap.Feeds[src.Name]
	if !ok {
		return nil, nil
	}
	unknown := func(why string) releaseEnd { return func(string) (bool, string) { return false, why } }
	eolSrc, configured := s.source(EOLFeed)
	if !configured {
		return unknown("endoflife.date is not configured, so its support end is unknown"), nil
	}
	states, err := s.st.FeedStates(ctx)
	if err != nil {
		return nil, err
	}
	st := states[EOLFeed]
	switch {
	case st.Gen == 0:
		return unknown("no endoflife.date data yet, so its support end is unknown"), nil
	case now.Sub(st.LastSuccess) > eolSrc.StaleAfter:
		return unknown(fmt.Sprintf("the endoflife.date data is stale (last checked %s), so its support end is unknown",
			st.LastSuccess.UTC().Format(time.DateTime+" UTC"))), nil
	}
	rows, err := s.st.EOLReleases(ctx, rule.Product)
	if err != nil {
		return nil, err
	}
	byName := map[string]store.EOLRelease{}
	for _, r := range rows {
		key := strings.ToLower(r.Release)
		if rule.Release == "codename" {
			key = codenameKey(r.Codename)
		}
		if key != "" {
			byName[key] = r
		}
	}
	today := now.UTC().Format(time.DateOnly)
	return func(release string) (bool, string) {
		r, ok := byName[strings.ToLower(release)]
		if !ok {
			return false, "not in the endoflife.date data for " + rule.Product
		}
		date, flagged := s.eolMap.SupportEnd(r)
		switch {
		case date != "" && date <= today:
			return true, fmt.Sprintf("%s %s support ended on %s per endoflife.date", rule.Product, r.Release, date)
		case date != "":
			return false, fmt.Sprintf("%s %s is supported until %s per endoflife.date", rule.Product, r.Release, date)
		case flagged:
			return true, fmt.Sprintf("%s %s support has ended per endoflife.date", rule.Product, r.Release)
		default:
			return false, fmt.Sprintf("endoflife.date has no support end for %s %s", rule.Product, r.Release)
		}
	}, nil
}
