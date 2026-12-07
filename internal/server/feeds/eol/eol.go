// Package eol parses the endoflife.date product data.
//
// Source: https://endoflife.date, API v1 endpoint /api/v1/products/full
// (format checked on 2026-12-07 against the response, schema_version
// 1.2.1, 490 products, 3 MB of JSON, and the API's OpenAPI description
// https://endoflife.date/docs/api/v1/openapi.yml; licence MIT). The top-level
// object has schema_version, generated_at, total and result, the list of
// products; each product has name, label, category, … and releases, the
// release cycles. Of each cycle Provenum keeps name, codename, releaseDate,
// isLts, eoasFrom, isEol, eolFrom, eoesFrom, isMaintained and latest.name.
// Unknown fields are ignored, so that new ones do not break the import.
//
// The feed is untrusted input (ADR 0011): the caller bounds its size, and
// the parser bounds the number of products and cycles and the length of
// every kept field. Invalid cycles are dropped and counted.
package eol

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

// URL is the full product list of the endoflife.date API v1.
const URL = "https://endoflife.date/api/v1/products/full"

// Limits. Today there are 490 products with at most a few hundred cycles.
const (
	MaxProducts = 10_000
	MaxReleases = 200_000 // all products together
	maxFieldLen = 256
)

var productPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._+-]{0,99}$`)

type release struct {
	Name         string  `json:"name"`
	Codename     *string `json:"codename"`
	ReleaseDate  *string `json:"releaseDate"`
	IsLTS        *bool   `json:"isLts"`
	EOASFrom     *string `json:"eoasFrom"`
	IsEOL        *bool   `json:"isEol"`
	EOLFrom      *string `json:"eolFrom"`
	EOESFrom     *string `json:"eoesFrom"`
	IsMaintained *bool   `json:"isMaintained"`
	Latest       *struct {
		Name string `json:"name"`
	} `json:"latest"`
}

type product struct {
	Name     string            `json:"name"`
	Releases []json.RawMessage `json:"releases"`
}

// Result counts what Parse read.
type Result struct {
	SchemaVersion string
	Products      int64 // products read
	Records       int64 // release cycles passed to emit
	Dropped       int64 // invalid or duplicate cycles skipped
}

// Parse reads the full product list from r and passes every valid release
// cycle to emit, each product and cycle once. It fails on malformed JSON, on
// a schema version other than 1.x, on exceeded limits, and when the list's
// own total does not match the products it contains (a truncated file).
func Parse(r io.Reader, emit func(store.EOLRelease) error) (Result, error) {
	var res Result
	dec := json.NewDecoder(r)
	if err := expectDelim(dec, '{'); err != nil {
		return res, err
	}
	total := int64(-1)
	seenResult := false
	for dec.More() {
		key, err := nextKey(dec)
		if err != nil {
			return res, err
		}
		switch key {
		case "schema_version":
			var v string
			if err := dec.Decode(&v); err != nil {
				return res, fmt.Errorf("schema_version: %w", err)
			}
			if !strings.HasPrefix(v, "1.") || len(v) > 32 {
				return res, fmt.Errorf("schema_version %q: only 1.x is supported", limit(v))
			}
			res.SchemaVersion = v
		case "total":
			if err := dec.Decode(&total); err != nil {
				return res, fmt.Errorf("total: %w", err)
			}
		case "result":
			if seenResult {
				return res, errors.New("result: listed twice")
			}
			seenResult = true
			if err := parseProducts(dec, emit, &res); err != nil {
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
		return res, errors.New("data after the product list")
	case !errors.Is(err, io.EOF):
		return res, fmt.Errorf("after the product list: %w", err)
	}
	switch {
	case res.SchemaVersion == "":
		return res, errors.New("no schema_version")
	case !seenResult:
		return res, errors.New("no result list")
	case total >= 0 && total != res.Products:
		return res, fmt.Errorf("the list says %d products but contains %d", total, res.Products)
	}
	return res, nil
}

func parseProducts(dec *json.Decoder, emit func(store.EOLRelease) error, res *Result) error {
	if err := expectDelim(dec, '['); err != nil {
		return fmt.Errorf("result: %w", err)
	}
	seen := map[string]bool{}
	for dec.More() {
		if res.Products >= MaxProducts {
			return fmt.Errorf("more than %d products", MaxProducts)
		}
		var p product
		if err := dec.Decode(&p); err != nil {
			var typeErr *json.UnmarshalTypeError
			if errors.As(err, &typeErr) {
				// Read completely; only a field had the wrong type.
				res.Products++
				res.Dropped++
				continue
			}
			return fmt.Errorf("result[%d]: %w", res.Products, err)
		}
		res.Products++
		if res.Records+res.Dropped+int64(len(p.Releases)) > MaxReleases {
			return fmt.Errorf("more than %d release cycles", MaxReleases)
		}
		if !productPattern.MatchString(p.Name) || seen[p.Name] {
			res.Dropped += int64(len(p.Releases))
			continue
		}
		seen[p.Name] = true
		cycles := map[string]bool{}
		for _, raw := range p.Releases {
			var rel release
			if err := json.Unmarshal(raw, &rel); err != nil {
				res.Dropped++
				continue
			}
			r, ok := convert(p.Name, rel)
			if !ok || cycles[r.Release] {
				res.Dropped++
				continue
			}
			cycles[r.Release] = true
			if err := emit(r); err != nil {
				return err
			}
			res.Records++
		}
	}
	if err := expectDelim(dec, ']'); err != nil {
		return fmt.Errorf("result: %w", err)
	}
	return nil
}

// convert checks one cycle. name, isLts, isEol and isMaintained are
// required (OpenAPI description); every date must be a real date.
func convert(prod string, r release) (store.EOLRelease, bool) {
	if r.IsLTS == nil || r.IsEOL == nil || r.IsMaintained == nil || !text(r.Name) || r.Name == "" {
		return store.EOLRelease{}, false
	}
	out := store.EOLRelease{Product: prod, Release: r.Name, LTS: *r.IsLTS, EOL: *r.IsEOL, Maintained: *r.IsMaintained}
	if r.Codename != nil {
		if !text(*r.Codename) {
			return store.EOLRelease{}, false
		}
		out.Codename = *r.Codename
	}
	if r.Latest != nil {
		if !text(r.Latest.Name) {
			return store.EOLRelease{}, false
		}
		out.Latest = r.Latest.Name
	}
	for _, d := range []struct {
		in  *string
		out *string
	}{{r.ReleaseDate, &out.ReleaseDate}, {r.EOASFrom, &out.EOASFrom}, {r.EOLFrom, &out.EOLFrom}, {r.EOESFrom, &out.EOESFrom}} {
		if d.in == nil {
			continue
		}
		if _, err := time.Parse(time.DateOnly, *d.in); err != nil {
			return store.EOLRelease{}, false
		}
		*d.out = *d.in
	}
	return out, true
}

func text(s string) bool {
	return len(s) <= maxFieldLen && utf8.ValidString(s) && !strings.ContainsFunc(s, isControl)
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) }

func limit(s string) string {
	if len(s) > 32 {
		s = s[:32] + "…"
	}
	return strings.ToValidUTF8(strings.Map(func(r rune) rune {
		if isControl(r) {
			return ' '
		}
		return r
	}, s), "?")
}

func expectDelim(dec *json.Decoder, want json.Delim) error {
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("want %q: %w", want, err)
	}
	if d, ok := tok.(json.Delim); !ok || d != want {
		return fmt.Errorf("want %q, got %q", want, limit(fmt.Sprint(tok)))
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
		return "", fmt.Errorf("want a key, got %q", limit(fmt.Sprint(tok)))
	}
	return key, nil
}
