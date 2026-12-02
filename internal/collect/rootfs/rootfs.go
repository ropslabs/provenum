// Package rootfs reads files from a filesystem root with chroot-like path
// semantics: absolute symlinks are resolved relative to the root, and no path
// can escape it.
//
// Production code opens roots with os.OpenRoot, which guarantees at open time
// that no file outside the root is ever accessed (important for container
// roots reached via /proc/<pid>/root). os.Root refuses absolute symlinks
// (e.g. /var/run -> /run, /etc/alternatives/*), so this package resolves
// symlinks itself, component by component, before opening the result.
package rootfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

// maxSymlinks matches the Linux limit for symlink traversal (MAXSYMLINKS).
const maxSymlinks = 40

// ErrTooManyLinks is returned when resolution exceeds maxSymlinks.
var ErrTooManyLinks = errors.New("too many levels of symbolic links")

// Open returns an fs.FS confined to dir. The returned closer releases it.
func Open(dir string) (fs.FS, io.Closer, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("open root %s: %w", dir, err)
	}
	return r.FS(), r, nil
}

// Clean converts an absolute or relative path into an fs.FS name
// ("/etc/os-release" -> "etc/os-release", "/" -> ".").
func Clean(p string) string {
	p = path.Clean("/" + p)
	if p == "/" {
		return "."
	}
	return p[1:]
}

// Resolve returns the fs.FS name of p after resolving all symlinks with
// chroot semantics. If fsys does not support symlinks (no fs.ReadLinkFS),
// the cleaned path is returned unchanged.
func Resolve(fsys fs.FS, p string) (string, error) {
	rl, ok := fsys.(fs.ReadLinkFS)
	if !ok {
		return Clean(p), nil
	}
	pending := split(p)
	var resolved []string
	hops := 0
	for len(pending) > 0 {
		c := pending[0]
		pending = pending[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			if len(resolved) > 0 {
				resolved = resolved[:len(resolved)-1]
			}
			continue
		}
		cur := path.Join(append(append([]string{}, resolved...), c)...)
		fi, err := rl.Lstat(cur)
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", p, err)
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			resolved = append(resolved, c)
			continue
		}
		hops++
		if hops > maxSymlinks {
			return "", fmt.Errorf("resolve %s: %w", p, ErrTooManyLinks)
		}
		target, err := rl.ReadLink(cur)
		if err != nil {
			return "", fmt.Errorf("resolve %s: %w", p, err)
		}
		if strings.HasPrefix(target, "/") {
			resolved = nil
		}
		pending = append(split(target), pending...)
	}
	if len(resolved) == 0 {
		return ".", nil
	}
	return path.Join(resolved...), nil
}

func split(p string) []string {
	return strings.Split(strings.Trim(p, "/"), "/")
}

// OpenFile resolves p within fsys and opens it.
func OpenFile(fsys fs.FS, p string) (fs.File, error) {
	name, err := Resolve(fsys, p)
	if err != nil {
		return nil, err
	}
	f, err := fsys.Open(name)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", p, err)
	}
	return f, nil
}

// ReadFile resolves p within fsys and reads it, refusing files larger than
// limit bytes (limit <= 0 means no limit).
func ReadFile(fsys fs.FS, p string, limit int64) ([]byte, error) {
	f, err := OpenFile(fsys, p)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	var r io.Reader = f
	if limit > 0 {
		r = io.LimitReader(f, limit+1)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", p, err)
	}
	if limit > 0 && int64(len(b)) > limit {
		return nil, fmt.Errorf("read %s: file larger than %d bytes", p, limit)
	}
	return b, nil
}

// Stat resolves p within fsys and stats the result.
func Stat(fsys fs.FS, p string) (fs.FileInfo, error) {
	name, err := Resolve(fsys, p)
	if err != nil {
		return nil, err
	}
	fi, err := fs.Stat(fsys, name)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", p, err)
	}
	return fi, nil
}

// Exists reports whether p exists within fsys (following symlinks).
func Exists(fsys fs.FS, p string) bool {
	_, err := Stat(fsys, p)
	return err == nil
}
