package collect

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/ropslabs/provenum/internal/collect/rootfs"
	"github.com/ropslabs/provenum/internal/model"
)

// os-release(5): /etc/os-release takes precedence, /usr/lib/os-release is the
// fallback. Format: newline-separated KEY=VALUE assignments, values optionally
// in single or double quotes, shell special characters escaped with a backslash,
// lines starting with # are comments.
// Reference: https://manpages.debian.org/trixie/systemd/os-release.5.en.html
var osReleasePaths = []string{"/etc/os-release", "/usr/lib/os-release"}

const osReleaseMaxSize = 64 << 10

// ReadOSRelease reads and parses os-release from a filesystem root.
func ReadOSRelease(fsys fs.FS) (*model.OSRelease, error) {
	var firstErr error
	for _, p := range osReleasePaths {
		b, err := rootfs.ReadFile(fsys, p, osReleaseMaxSize)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		return ParseOSRelease(b)
	}
	return nil, fmt.Errorf("no os-release file: %w", firstErr)
}

// ParseOSRelease parses the contents of an os-release file.
func ParseOSRelease(b []byte) (*model.OSRelease, error) {
	vars := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok || key == "" {
			return nil, fmt.Errorf("os-release line %d: expected KEY=VALUE", lineNo)
		}
		v, err := unquoteShell(val)
		if err != nil {
			return nil, fmt.Errorf("os-release line %d: %w", lineNo, err)
		}
		vars[key] = v
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read os-release: %w", err)
	}
	// os-release(5): ID defaults to "linux" when unset.
	id := vars["ID"]
	if id == "" {
		id = "linux"
	}
	var idLike []string
	if f := strings.Fields(vars["ID_LIKE"]); len(f) > 0 {
		idLike = f
	}
	return &model.OSRelease{
		ID:              id,
		IDLike:          idLike,
		Name:            vars["NAME"],
		Version:         vars["VERSION"],
		VersionID:       vars["VERSION_ID"],
		VersionCodename: vars["VERSION_CODENAME"],
		PrettyName:      vars["PRETTY_NAME"],
	}, nil
}

var errUnterminated = errors.New("unterminated quote")

func unquoteShell(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	switch q := v[0]; q {
	case '"', '\'':
		if len(v) < 2 || v[len(v)-1] != q {
			return "", errUnterminated
		}
		inner := v[1 : len(v)-1]
		if q == '\'' {
			return inner, nil
		}
		return unescape(inner), nil
	default:
		return unescape(v), nil
	}
}

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// IsDebianLike reports whether the OS uses dpkg (Debian, Ubuntu and derivatives).
func IsDebianLike(o *model.OSRelease) bool {
	if o == nil {
		return false
	}
	if o.ID == "debian" || o.ID == "ubuntu" {
		return true
	}
	for _, l := range o.IDLike {
		if l == "debian" || l == "ubuntu" {
			return true
		}
	}
	return false
}

// OSReleaseCollector reads os-release of the host.
type OSReleaseCollector struct{ Root fs.FS }

// Name implements Collector.
func (OSReleaseCollector) Name() string { return "osrelease" }

// Deps implements Collector.
func (OSReleaseCollector) Deps() []string { return nil }

// Collect implements Collector.
func (c OSReleaseCollector) Collect(context.Context, *Run) (Result, error) {
	o, err := ReadOSRelease(c.Root)
	if err != nil {
		return nil, err
	}
	return osReleaseResult{o}, nil
}

type osReleaseResult struct{ os *model.OSRelease }

func (r osReleaseResult) Apply(s *model.Snapshot) { ensureHost(s).OS = r.os }

func ensureHost(s *model.Snapshot) *model.Host {
	if s.Host == nil {
		s.Host = &model.Host{}
	}
	return s.Host
}
