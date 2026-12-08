package collect

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"

	"github.com/ropslabs/provenum/internal/collect/deb822"
	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// apt's configured sources (sources.list(5)): the one-line format in
// /etc/apt/sources.list and sources.list.d/*.list,
//
//	deb [ option=value ... ] uri suite [component ...]
//
// and the deb822 format in sources.list.d/*.sources (Types, URIs, Suites,
// Components, Enabled). They tell whether a suite (bookworm-security) is
// configured although apt has no list for it: then apt update has not run
// since, and the fix is "apt update", not "add the repository".
//
// Only types, suites and components are kept: URIs and options can carry
// credentials or tokens (https://user:pass@…, signed-by paths are harmless
// but not needed), and are never reported.
const (
	aptSourcesList = "/etc/apt/sources.list"
	aptSourcesDir  = "/etc/apt/sources.list.d"
	// maxSourcesFile bounds one sources file; real ones are a few KB.
	maxSourcesFile = 1 << 20
	// maxSourcesFiles bounds the files read from sources.list.d.
	maxSourcesFiles = 200
)

// ReadAptSources reads the source entries apt is configured with. A file
// that cannot be read is reported with its error; it does not fail the
// others. A missing sources.list or sources.list.d is no error.
func ReadAptSources(fsys fs.FS) []model.AptSource {
	out := []model.AptSource{}
	read := func(p string, parse func([]byte, string) ([]model.AptSource, error)) {
		b, err := rootfs.ReadFile(fsys, p, maxSourcesFile)
		if errors.Is(err, fs.ErrNotExist) {
			return
		}
		if err == nil {
			var src []model.AptSource
			if src, err = parse(b, p); err == nil {
				out = append(out, src...)
				return
			}
		}
		out = append(out, model.AptSource{File: p, Error: err.Error()})
	}
	read(aptSourcesList, parseOneLineSources)
	if dir, err := rootfs.Resolve(fsys, aptSourcesDir); err == nil {
		entries, err := fs.ReadDir(fsys, dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			out = append(out, model.AptSource{File: aptSourcesDir, Error: err.Error()})
		}
		var names []string
		for _, e := range entries {
			// apt ignores other files (sources.list(5)); so do we.
			if n := e.Name(); !e.IsDir() && (strings.HasSuffix(n, ".list") || strings.HasSuffix(n, ".sources")) {
				names = append(names, n)
			}
		}
		sort.Strings(names)
		if len(names) > maxSourcesFiles {
			out = append(out, model.AptSource{File: aptSourcesDir,
				Error: fmt.Sprintf("%d files, only the first %d read", len(names), maxSourcesFiles)})
			names = names[:maxSourcesFiles]
		}
		for _, n := range names {
			p := path.Join(aptSourcesDir, n)
			if strings.HasSuffix(n, ".sources") {
				read(p, parseDeb822Sources)
			} else {
				read(p, parseOneLineSources)
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		out = append(out, model.AptSource{File: aptSourcesDir, Error: err.Error()})
	}
	return out
}

// parseOneLineSources parses the one-line format. Malformed lines are
// skipped, as apt would refuse them.
func parseOneLineSources(b []byte, file string) ([]model.AptSource, error) {
	var out []model.AptSource
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 0, 64<<10), maxSourcesFile)
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		typ, rest := f[0], f[1:]
		if typ != "deb" && typ != "deb-src" {
			continue
		}
		// Options: "[ a=b c=d ]", possibly "[a=b]" glued to its brackets.
		if len(rest) > 0 && strings.HasPrefix(rest[0], "[") {
			end := -1
			for i, t := range rest {
				if strings.HasSuffix(t, "]") {
					end = i
					break
				}
			}
			if end < 0 {
				continue
			}
			rest = rest[end+1:]
		}
		if len(rest) < 2 { // uri suite
			continue
		}
		out = append(out, model.AptSource{File: file, Types: []string{typ}, Suites: []string{rest[1]}, Components: rest[2:]})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	return out, nil
}

// parseDeb822Sources parses the deb822 format; entries with Enabled: no
// are left out.
func parseDeb822Sources(b []byte, file string) ([]model.AptSource, error) {
	var out []model.AptSource
	err := deb822.Parse(bytes.NewReader(b), []string{"Types", "Suites", "Components", "Enabled"}, func(p deb822.Paragraph) error {
		if strings.EqualFold(p.Get("Enabled"), "no") {
			return nil
		}
		s := model.AptSource{File: file, Types: strings.Fields(p.Get("Types")), Suites: strings.Fields(p.Get("Suites")),
			Components: strings.Fields(p.Get("Components"))}
		if len(s.Types) > 0 && len(s.Suites) > 0 {
			out = append(out, s)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	return out, nil
}
