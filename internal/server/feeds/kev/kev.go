// Package kev parses CISA's Known Exploited Vulnerabilities catalog.
//
// Source: https://www.cisa.gov/known-exploited-vulnerabilities-catalog, JSON
// feed https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
// (format checked on 2026-12-06: catalogVersion 2026.12.04, 1,814 entries;
// again on 2026-12-08: catalogVersion 2026.12.07, 1,815 entries, longest
// shortDescription 821, requiredAction 520, notes 1,099 bytes; licence
// CC0 1.0, see github.com/cisagov/kev-data). The top-level object
// has title, catalogVersion, dateReleased, count and vulnerabilities; each
// vulnerability has cveID, vendorProject, product, vulnerabilityName,
// dateAdded, shortDescription, requiredAction, dueDate,
// knownRansomwareCampaignUse ("Known" or "Unknown"), forensicTriage, notes
// and cwes. Only the fields Provenum uses are kept; unknown fields are
// ignored, so that new ones do not break the import.
//
// The feed is untrusted input (ADR 0011): the caller bounds its size, and
// the parser bounds the number of entries and the length of every kept
// field. Invalid entries are dropped and counted; an invalid text
// (shortDescription, requiredAction, notes) is left out instead, so that a
// long note never costs the entry, and with it the P0.
package kev

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ropslabs/provenum/internal/server/store"
)

// URL is the catalog's JSON feed.
const URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

// Limits for one catalog. Today it has about 1,800 entries of at most 2.4 KB.
const (
	MaxEntries  = 100_000
	maxFieldLen = 1024
	// maxTextLen bounds CISA's texts; the longest today is 1,099 bytes.
	maxTextLen = 4096
)

var (
	cvePattern  = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,9}$`)
	datePattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

type entry struct {
	CVE        string `json:"cveID"`
	Vendor     string `json:"vendorProject"`
	Product    string `json:"product"`
	Name       string `json:"vulnerabilityName"`
	DateAdded  string `json:"dateAdded"`
	DueDate    string `json:"dueDate"`
	Ransomware string `json:"knownRansomwareCampaignUse"`

	ShortDescription string `json:"shortDescription"`
	RequiredAction   string `json:"requiredAction"`
	Notes            string `json:"notes"`
}

// Result counts what Parse read.
type Result struct {
	Version string // catalogVersion
	// Released is dateReleased in RFC 3339, UTC; empty when the catalog has
	// none or an invalid one. CISA's GitHub repository serves the same
	// catalog, so it dates the data whichever source it came from (checked
	// 2026-12-21: "2026-12-18T19:46:51.5617Z" in both).
	Released string
	Records  int64 // entries passed to emit
	Dropped  int64 // invalid or duplicate entries skipped
}

// Parse reads a catalog from r and passes every valid entry to emit, each CVE
// once. It fails on malformed JSON, on more than MaxEntries entries, and when
// the catalog's own count does not match the entries it contains (a
// truncated or altered file).
func Parse(r io.Reader, emit func(store.KEVEntry) error) (Result, error) {
	var res Result
	dec := json.NewDecoder(r)
	if err := expectDelim(dec, '{'); err != nil {
		return res, err
	}
	count := int64(-1)
	seenVulns := false
	for dec.More() {
		key, err := nextKey(dec)
		if err != nil {
			return res, err
		}
		switch key {
		case "catalogVersion":
			var v string
			if err := dec.Decode(&v); err != nil {
				return res, fmt.Errorf("catalogVersion: %w", err)
			}
			if len(v) > 64 || !utf8.ValidString(v) {
				return res, errors.New("catalogVersion: invalid")
			}
			res.Version = v
		case "dateReleased":
			var v string
			if err := dec.Decode(&v); err != nil {
				return res, fmt.Errorf("dateReleased: %w", err)
			}
			if t, err := time.Parse(time.RFC3339Nano, v); err == nil && len(v) <= 64 {
				res.Released = t.UTC().Format(time.RFC3339Nano)
			}
		case "count":
			if err := dec.Decode(&count); err != nil {
				return res, fmt.Errorf("count: %w", err)
			}
		case "vulnerabilities":
			if seenVulns {
				return res, errors.New("vulnerabilities: listed twice")
			}
			seenVulns = true
			if err := parseEntries(dec, emit, &res); err != nil {
				return res, err
			}
		default:
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return res, fmt.Errorf("%s: %w", key, err)
			}
		}
	}
	if err := expectDelim(dec, '}'); err != nil {
		return res, err
	}
	switch _, err := dec.Token(); {
	case err == nil:
		return res, errors.New("data after the catalog")
	case !errors.Is(err, io.EOF):
		return res, fmt.Errorf("after the catalog: %w", err)
	}
	if !seenVulns {
		return res, errors.New("no vulnerabilities list")
	}
	if count >= 0 && count != res.Records+res.Dropped {
		return res, fmt.Errorf("the catalog says %d entries but contains %d", count, res.Records+res.Dropped)
	}
	return res, nil
}

func parseEntries(dec *json.Decoder, emit func(store.KEVEntry) error, res *Result) error {
	if err := expectDelim(dec, '['); err != nil {
		return fmt.Errorf("vulnerabilities: %w", err)
	}
	seen := map[string]bool{}
	for dec.More() {
		if res.Records+res.Dropped >= MaxEntries {
			return fmt.Errorf("more than %d entries", MaxEntries)
		}
		var e entry
		if err := dec.Decode(&e); err != nil {
			var typeErr *json.UnmarshalTypeError
			if errors.As(err, &typeErr) {
				// The entry was read completely; only a field had the wrong type.
				res.Dropped++
				continue
			}
			return fmt.Errorf("vulnerabilities[%d]: %w", res.Records+res.Dropped, err)
		}
		k, ok := convert(e)
		if !ok || seen[k.CVE] {
			res.Dropped++
			continue
		}
		seen[k.CVE] = true
		if err := emit(k); err != nil {
			return err
		}
		res.Records++
	}
	if err := expectDelim(dec, ']'); err != nil {
		return fmt.Errorf("vulnerabilities: %w", err)
	}
	return nil
}

func convert(e entry) (store.KEVEntry, bool) {
	if !cvePattern.MatchString(e.CVE) || !datePattern.MatchString(e.DateAdded) {
		return store.KEVEntry{}, false
	}
	if e.DueDate != "" && !datePattern.MatchString(e.DueDate) {
		return store.KEVEntry{}, false
	}
	for _, f := range []string{e.Vendor, e.Product, e.Name} {
		if !validText(f, maxFieldLen) {
			return store.KEVEntry{}, false
		}
	}
	return store.KEVEntry{
		CVE: e.CVE, DateAdded: e.DateAdded, DueDate: e.DueDate,
		Ransomware: e.Ransomware == "Known",
		Vendor:     e.Vendor, Product: e.Product, Name: e.Name,
		ShortDescription: text(e.ShortDescription), RequiredAction: text(e.RequiredAction), Notes: text(e.Notes),
	}, true
}

func validText(s string, maxLen int) bool {
	return len(s) <= maxLen && utf8.ValidString(s) && !strings.ContainsFunc(s, isControl)
}

// text is one of CISA's texts, trimmed, or "" if it is not acceptable.
func text(s string) string {
	s = strings.TrimSpace(s)
	if !validText(s, maxTextLen) {
		return ""
	}
	return s
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("want %q: %w", want, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("want %q, got %q", want, fmt.Sprint(tok))
	}
	return nil
}

func nextKey(dec *json.Decoder) (string, error) {
	tok, err := dec.Token()
	if err != nil {
		return "", fmt.Errorf("read key: %w", err)
	}
	key, ok := tok.(string)
	if !ok {
		return "", fmt.Errorf("want a key, got %q", fmt.Sprint(tok))
	}
	return key, nil
}
