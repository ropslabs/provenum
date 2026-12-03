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
	var cur Paragraph
	return parse(r, fields, func(key string, value []byte, cont bool) {
		if cur == nil {
			cur = Paragraph{}
		}
		if cont {
			cur[key] += "\n" + string(value)
			return
		}
		cur[key] = string(value)
	}, func() error {
		p := cur
		cur = nil
		if p == nil {
			p = Paragraph{}
		}
		return fn(p)
	})
}

// RawParagraph holds the requested fields of one paragraph as byte slices,
// indexed like the fields passed to ParseRaw. A missing field is nil. The
// slices are only valid during the callback; copy what you keep.
type RawParagraph [][]byte

// ParseRaw is Parse without allocations per paragraph: fn receives the values
// of the requested fields (fields must not be nil) in the order given. Use it
// for large files where most paragraphs are discarded, such as apt lists.
func ParseRaw(r io.Reader, fields []string, fn func(RawParagraph) error) error {
	if fields == nil {
		return errors.New("ParseRaw needs the list of fields")
	}
	index := make(map[string]int, len(fields))
	for i, f := range fields {
		index[strings.ToLower(f)] = i
	}
	var (
		buf  []byte                        // values of the current paragraph, back to back
		span = make([][2]int, len(fields)) // value of field i is buf[span[i][0]:span[i][1]]
		set  = make([]bool, len(fields))
		out  = make(RawParagraph, len(fields))
	)
	return parse(r, fields, func(key string, value []byte, cont bool) {
		i := index[key]
		if cont {
			// keep the value contiguous: re-append the earlier part
			prev := append([]byte(nil), buf[span[i][0]:span[i][1]]...)
			start := len(buf)
			buf = append(append(append(buf, prev...), '\n'), value...)
			span[i] = [2]int{start, len(buf)}
			return
		}
		start := len(buf)
		buf = append(buf, value...)
		span[i], set[i] = [2]int{start, len(buf)}, true
	}, func() error {
		for i := range out {
			out[i] = nil
			if set[i] {
				out[i] = buf[span[i][0]:span[i][1]:span[i][1]]
			}
		}
		err := fn(out)
		buf = buf[:0]
		clear(set)
		return err
	})
}

// parse drives both front ends. field is called for every requested field
// line (cont: a continuation line of that field), end for every paragraph.
// value is trimmed and only valid during the call.
func parse(r io.Reader, fields []string, field func(key string, value []byte, cont bool), end func() error) error {
	var want []wantField // nil keeps all fields
	if fields != nil {
		want = make([]wantField, len(fields))
		for i, f := range fields {
			lower := strings.ToLower(f)
			want[i] = wantField{b: []byte(lower), s: lower}
		}
	}
	br := bufio.NewReaderSize(r, 64<<10)
	var (
		lastKey string
		lineNo  int
		seen    bool // paragraph has at least one field line
		long    []byte
	)
	flush := func() error {
		if !seen {
			return nil
		}
		lastKey, seen = "", false
		return end()
	}
	for {
		line, err := readLine(br, &long)
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("line %d: %w", lineNo+1, err)
		}
		if len(line) == 0 && errors.Is(err, io.EOF) {
			break
		}
		lineNo++
		line = trimEOL(line)
		switch {
		case isBlank(line):
			if ferr := flush(); ferr != nil {
				return ferr
			}
		case line[0] == ' ' || line[0] == '\t':
			if !seen {
				return fmt.Errorf("line %d: continuation line without a field", lineNo)
			}
			if lastKey != "" {
				field(lastKey, bytes.TrimSpace(line), true)
			}
		case line[0] == '#':
			// comment lines are allowed in deb822 sources files
		default:
			i := bytes.IndexByte(line, ':')
			if i <= 0 {
				return fmt.Errorf("line %d: expected \"Field: value\"", lineNo)
			}
			seen = true
			key, ok := matchField(line[:i], want)
			if !ok {
				lastKey = ""
				continue
			}
			field(key, bytes.TrimSpace(line[i+1:]), false)
			lastKey = key
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return flush()
}

// wantField is a requested field name, lower-cased, as bytes and string.
type wantField struct {
	b []byte
	s string
}

// matchField reports whether name is requested and returns its lower-cased
// form. With want == nil every field is kept.
func matchField(name []byte, want []wantField) (string, bool) {
	if want == nil {
		return strings.ToLower(string(name)), true
	}
	for _, w := range want {
		if len(w.b) == len(name) && bytes.EqualFold(w.b, name) {
			return w.s, true
		}
	}
	return "", false
}

func trimEOL(line []byte) []byte {
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	return line
}

func isBlank(line []byte) bool {
	for _, c := range line {
		if c != ' ' && c != '\t' && c != '\r' && c != '\n' && c != '\v' && c != '\f' {
			return false
		}
	}
	return true
}

// readLine returns the next line including its terminator, enforcing
// maxLine. The result aliases the reader's buffer (or *long) and is only
// valid until the next call.
func readLine(br *bufio.Reader, long *[]byte) ([]byte, error) {
	chunk, err := br.ReadSlice('\n')
	if !errors.Is(err, bufio.ErrBufferFull) {
		return chunk, err //nolint:wrapcheck // io.EOF must stay unwrapped for callers
	}
	*long = append((*long)[:0], chunk...)
	for errors.Is(err, bufio.ErrBufferFull) {
		chunk, err = br.ReadSlice('\n')
		*long = append(*long, chunk...)
		if len(*long) > maxLine {
			*long = nil
			return nil, ErrLineTooLong
		}
	}
	return *long, err //nolint:wrapcheck // io.EOF must stay unwrapped for callers
}
