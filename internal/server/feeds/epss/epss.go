// Package epss parses FIRST's daily EPSS scores.
//
// Source: https://www.first.org/epss/data, daily file
// https://epss.empiricalsecurity.com/epss_scores-current.csv.gz (format
// checked on 2026-12-07: model v2026.06.15, 420,485 rows, 2.9 MB
// gzip-compressed). The file is a gzip-compressed CSV. Since EPSS v2 its
// first line is a comment, "#model_version:<version>,score_date:<RFC 3339
// time>", followed by the header "cve,epss,percentile" and one row per
// scored CVE. epss is the probability of exploitation activity in the next
// 30 days, percentile the share of scored CVEs with the same or a lower
// score; both are between 0 and 1. Attribution to FIRST is requested when
// the data is used in products (EPSS FAQ).
//
// The feed is untrusted input (ADR 0011): the caller bounds its size and
// decompresses it; the parser bounds the number of rows and the length of
// every line. Invalid or duplicate rows are dropped and counted.
package epss

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// URL always serves the current day's file (a redirect to the dated one).
const URL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

// Limits. Today there are about 420,000 rows of about 30 bytes.
const (
	MaxRows    = 2_000_000
	maxLineLen = 256
)

var (
	cvePattern     = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,9}$`)
	versionPattern = regexp.MustCompile(`^v[0-9]{4}\.[0-9]{2}\.[0-9]{2}$`)
)

// Result says what Parse read.
type Result struct {
	ModelVersion string // e.g. v2026.06.15
	ScoreDate    string // YYYY-MM-DD, the date of the scores
	Records      int64  // rows passed to emit
	Dropped      int64  // invalid or duplicate rows skipped
}

// Parse reads the decompressed CSV from r and passes every valid score to
// emit, each CVE once. It fails without the comment line or the header, on
// a line longer than the limit and on more than MaxRows rows.
func Parse(r io.Reader, emit func(store.EPSSScore) error) (Result, error) {
	var res Result
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, maxLineLen), maxLineLen)
	line := func() (string, bool) {
		if !sc.Scan() {
			return "", false
		}
		return strings.TrimSuffix(sc.Text(), "\r"), true
	}
	first, ok := line()
	if !ok {
		return res, readErr(sc.Err(), "no comment line")
	}
	var err error
	if res.ModelVersion, res.ScoreDate, err = parseComment(first); err != nil {
		return res, err
	}
	if header, ok := line(); !ok || header != "cve,epss,percentile" {
		return res, readErr(sc.Err(), fmt.Sprintf("header %q: want cve,epss,percentile", limit(header)))
	}
	seen := make(map[string]bool, 500_000)
	for {
		text, ok := line()
		if !ok {
			break
		}
		if res.Records+res.Dropped >= MaxRows {
			return res, fmt.Errorf("more than %d rows", MaxRows)
		}
		s, valid := parseRow(text)
		if !valid || seen[s.CVE] {
			res.Dropped++
			continue
		}
		seen[s.CVE] = true
		if err := emit(s); err != nil {
			return res, err
		}
		res.Records++
	}
	if err := sc.Err(); err != nil {
		return res, fmt.Errorf("read: %w", err)
	}
	return res, nil
}

// parseComment reads "#model_version:v2026.06.15,score_date:2026-12-07T12:00:35Z".
func parseComment(s string) (version, date string, err error) {
	rest, ok := strings.CutPrefix(s, "#")
	if !ok {
		return "", "", fmt.Errorf("first line %q: want the #model_version comment", limit(s))
	}
	fields := map[string]string{}
	for _, kv := range strings.Split(rest, ",") {
		k, v, _ := strings.Cut(kv, ":")
		fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	version = fields["model_version"]
	if !versionPattern.MatchString(version) {
		return "", "", fmt.Errorf("model_version %q: want v<YYYY.MM.DD>", limit(version))
	}
	t, err := time.Parse(time.RFC3339, fields["score_date"])
	if err != nil {
		return "", "", fmt.Errorf("score_date %q: want an RFC 3339 time", limit(fields["score_date"]))
	}
	return version, t.UTC().Format(time.DateOnly), nil
}

func parseRow(s string) (store.EPSSScore, bool) {
	f := strings.Split(s, ",")
	if len(f) != 3 || !cvePattern.MatchString(f[0]) {
		return store.EPSSScore{}, false
	}
	e, ok1 := unit(f[1])
	p, ok2 := unit(f[2])
	if !ok1 || !ok2 {
		return store.EPSSScore{}, false
	}
	return store.EPSSScore{CVE: f[0], EPSS: e, Percentile: p}, true
}

// unit parses a number between 0 and 1.
func unit(s string) (float64, bool) {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsNaN(v) || v < 0 || v > 1 {
		return 0, false
	}
	return v, true
}

func readErr(err error, msg string) error {
	if err != nil {
		return fmt.Errorf("read: %w", err)
	}
	return errors.New(msg)
}

func limit(s string) string {
	if len(s) > 40 {
		s = s[:40] + "…"
	}
	return strings.ToValidUTF8(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s), "?")
}
