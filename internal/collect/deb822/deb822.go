// Package deb822 parses Debian control-file syntax (deb822): paragraphs of
// "Field: value" lines separated by blank lines, with continuation lines
// starting with a space or tab. Used for /var/lib/dpkg/status, apt Packages
// lists and Release files.
//
// Format reference: deb822(5) and deb-control(5) (manpages.debian.org, trixie).
// Field names are case-insensitive. Only the requested fields are kept, so
// large files (apt lists with tens of thousands of paragraphs) stay cheap.
//
// Error messages never include file contents, only line numbers.
package deb822

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Paragraph maps lower-cased field names to values. Multi-line values keep
// their continuation lines joined with "\n" (leading whitespace removed).
type Paragraph map[string]string

// Get returns the value of a field (case-insensitive name).
func (p Paragraph) Get(name string) string { return p[strings.ToLower(name)] }

// maxLine bounds a single line to protect against corrupt or hostile files.
const maxLine = 4 << 20

// ErrLineTooLong is returned for lines longer than maxLine.
var ErrLineTooLong = errors.New("line too long")

// Parse reads paragraphs from r and calls fn for each one. Only fields named
// in fields are stored (nil keeps all fields). Parsing stops at the first
// error returned by fn.
func Parse(r io.Reader, fields []string, fn func(Paragraph) error) error {
	var want map[string]bool
	if fields != nil {
		want = make(map[string]bool, len(fields))
		for _, f := range fields {
			want[strings.ToLower(f)] = true
		}
	}
	br := bufio.NewReaderSize(r, 64<<10)
	var (
		cur     Paragraph
		lastKey string
		lineNo  int
		seen    bool // paragraph has at least one field line
	)
	flush := func() error {
		if !seen {
			return nil
		}
		p := cur
		cur, lastKey, seen = nil, "", false
		if p == nil {
			p = Paragraph{}
		}
		return fn(p)
	}
	for {
		line, err := readLine(br)
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("line %d: %w", lineNo+1, err)
		}
		if len(line) == 0 && errors.Is(err, io.EOF) {
			break
		}
		lineNo++
		line = bytes.TrimRight(line, "\r\n")
		switch {
		case len(bytes.TrimSpace(line)) == 0:
			if ferr := flush(); ferr != nil {
				return ferr
			}
		case line[0] == ' ' || line[0] == '\t':
			if !seen {
				return fmt.Errorf("line %d: continuation line without a field", lineNo)
			}
			if lastKey != "" {
				cur[lastKey] += "\n" + strings.TrimSpace(string(line))
			}
		case line[0] == '#':
			// comment lines are allowed in deb822 sources files
		default:
			i := bytes.IndexByte(line, ':')
			if i <= 0 {
				return fmt.Errorf("line %d: expected \"Field: value\"", lineNo)
			}
			seen = true
			key := strings.ToLower(string(line[:i]))
			if want != nil && !want[key] {
				lastKey = ""
				continue
			}
			if cur == nil {
				cur = Paragraph{}
			}
			cur[key] = strings.TrimSpace(string(line[i+1:]))
			lastKey = key
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return flush()
}

// readLine reads one line including its terminator, enforcing maxLine.
func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > maxLine {
			return nil, ErrLineTooLong
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return buf, err //nolint:wrapcheck // io.EOF must stay unwrapped for callers
	}
}
