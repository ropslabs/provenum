// Package securitysupport parses Debian's list of source packages whose
// security support is limited or ends before the release's (package
// debian-security-support, ADR 0009).
//
// Source: https://salsa.debian.org/debian/debian-security-support, fetched as
// the repository archive of its master branch (one feed for every release;
// a new release's file is picked up without a code change). Format checked
// on 2026-12-08: a 50 KB tar.gz with a strong ETag, holding one file per
// release, security-support.deb11 … security-support.deb14 (74, 61, 40 and 39
// lines); licence GPL-2.0-only (debian/copyright), so the fixtures in
// testdata are synthetic (ADR 0009).
//
// Each file is a list, "#" starts a comment, columns are separated by spaces
// or tabs:
//
//  1. the source package name, a Perl regular expression that must match
//     the whole name (golang.*, rust.*, php-horde.* on 2026-12-08);
//  2. non-supported (support ends completely), limited (no regular
//     security support), or supported (an exception to a pattern above);
//  3. non-supported only: the last version with support;
//  4. non-supported only: the date support ended or ends, YYYY-MM-DD;
//  5. details, optional free text or a URL.
//
// The first line that matches a source package decides (Debian's
// check-support-status reads it the same way). On 2026-12-08 seven
// non-supported lines of security-support.deb12 had no date (lxd, wolfssl,
// …): the details follow the version directly. check-support-status then
// reports nothing for them, as its date comparison fails; Provenum keeps
// them as ended, with the date unknown, since their status is not in doubt.
// Likewise freeimage in security-support.deb11, with neither version nor
// date: the version is also optional.
//
// The feed is untrusted input (ADR 0011): the caller bounds its size, the
// parser bounds the files, lines and fields. An invalid line is dropped and
// counted; invalid details are left out instead.
package securitysupport

import (
	"archive/tar"
	"bufio"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	debversion "github.com/knqyf263/go-deb-version"

	"github.com/ropslabs/provenum/internal/server/store"
)

// URL is the repository archive of the master branch.
const URL = "https://salsa.debian.org/debian/debian-security-support/-/archive/master/debian-security-support-master.tar.gz"

// Limits. On 2026-12-08: 4 files, at most 74 lines, the longest 250 bytes.
const (
	MaxFiles      = 32
	MaxEntries    = 10_000 // per file
	maxLineLen    = 4096
	maxPatternLen = 128
	maxDetailsLen = 1024
	maxFileSize   = 1 << 20
)

// Statuses (column 2).
const (
	StatusEnded     = "non-supported"
	StatusLimited   = "limited"
	StatusSupported = "supported"
)

var (
	fileName    = regexp.MustCompile(`^security-support\.deb([0-9]{1,3})$`)
	datePattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// Result counts what Parse read.
type Result struct {
	Releases []string // in the order of the archive, e.g. "11", "12"
	Records  int64    // entries passed to emit
	Dropped  int64    // invalid lines skipped
}

// Parse reads the repository archive (a tar stream, already decompressed)
// and passes every valid entry of every security-support.debNN file to
// emit, in file order. It fails on a broken archive, on too many files or
// lines, and when the archive has no such file.
func Parse(r io.Reader, emit func(store.SecuritySupport) error) (Result, error) {
	var res Result
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return res, fmt.Errorf("read archive: %w", err)
		}
		m := fileName.FindStringSubmatch(path.Base(h.Name))
		if h.Typeflag != tar.TypeReg || m == nil {
			continue
		}
		release := strings.TrimLeft(m[1], "0")
		for _, seen := range res.Releases {
			if seen == release {
				return res, fmt.Errorf("release %s twice in the archive", release)
			}
		}
		if len(res.Releases) == MaxFiles {
			return res, fmt.Errorf("more than %d release files", MaxFiles)
		}
		if h.Size > maxFileSize {
			return res, fmt.Errorf("%s: %d bytes, more than %d", h.Name, h.Size, maxFileSize)
		}
		res.Releases = append(res.Releases, release)
		n, dropped, err := ParseList(io.LimitReader(tr, maxFileSize), release, emit)
		res.Records += n
		res.Dropped += dropped
		if err != nil {
			return res, fmt.Errorf("%s: %w", path.Base(h.Name), err)
		}
	}
	if len(res.Releases) == 0 {
		return res, errors.New("no security-support.debNN file in the archive")
	}
	return res, nil
}

// ParseList reads one release's list and passes its valid entries to emit,
// numbered in file order (Seq), since the first match decides.
func ParseList(r io.Reader, release string, emit func(store.SecuritySupport) error) (records, dropped int64, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), maxLineLen)
	var seq int64
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if records+dropped == MaxEntries {
			return records, dropped, fmt.Errorf("more than %d entries", MaxEntries)
		}
		e, ok := parseLine(line)
		if !ok {
			dropped++
			continue
		}
		seq++
		e.Release, e.Seq = release, seq
		if err := emit(e); err != nil {
			return records, dropped, err
		}
		records++
	}
	if err := sc.Err(); err != nil {
		return records, dropped, fmt.Errorf("read list: %w", err)
	}
	return records, dropped, nil
}

func parseLine(line string) (store.SecuritySupport, bool) {
	var e store.SecuritySupport
	f := strings.Fields(line)
	if len(f) < 2 || !validPattern(f[0]) {
		return e, false
	}
	e.Pattern, e.Status = f[0], f[1]
	rest := f[2:]
	switch e.Status {
	case StatusEnded:
		if len(rest) > 0 && validVersion(rest[0]) {
			e.LastVersion, rest = rest[0], rest[1:]
		}
		if len(rest) > 0 && validDate(rest[0]) {
			e.Ends, rest = rest[0], rest[1:]
		}
	case StatusLimited, StatusSupported:
	default:
		return e, false
	}
	e.Details = details(strings.Join(rest, " "))
	return e, true
}

// validPattern: a package name or a regular expression Go can compile and
// that matches whole names (RE2 lacks some of Perl's syntax; such a line is
// dropped, never matched loosely).
func validPattern(p string) bool {
	if len(p) > maxPatternLen || !utf8.ValidString(p) {
		return false
	}
	for _, r := range p {
		if r > unicode.MaxASCII || !unicode.IsPrint(r) {
			return false
		}
	}
	_, err := Compile(p)
	return err == nil
}

// Compile turns a pattern into a regular expression that matches whole
// source package names.
func Compile(pattern string) (*regexp.Regexp, error) {
	re, err := regexp.Compile(`^(?:` + pattern + `)$`)
	if err != nil {
		return nil, fmt.Errorf("pattern %q: %w", pattern, err)
	}
	return re, nil
}

func validVersion(v string) bool {
	if len(v) > maxPatternLen {
		return false
	}
	_, err := debversion.NewVersion(v)
	return err == nil
}

func validDate(s string) bool {
	if !datePattern.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

// details keeps the free text if it is short, valid UTF-8 and has no
// control characters; otherwise it is left out.
func details(s string) string {
	if len(s) > maxDetailsLen || !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return ""
		}
	}
	return s
}
