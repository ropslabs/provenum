// Package bundle reads and writes offline feed bundles (ADR 0011).
//
// A bundle carries the last good download of every feed, exactly as it was
// transferred from the source, so that a server without internet access
// imports it through the same checks as a download.
//
// Format: an uncompressed tar file.
//   - manifest.json first: format, version, and per feed the file, SHA-256,
//     size, transfer encoding, source date and when the exporting server
//     last confirmed the data; feeds left out, with the reason.
//   - feeds/<name>.data for every feed in the manifest, nothing else.
//
// The SHA-256 sums protect against a damaged or altered file in transit,
// not against someone who can write the manifest too: a bundle must come
// from a server the operator trusts. Entry names are never used as paths.
package bundle

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"
)

// Format identifiers.
const (
	Format       = "provenum-feeds-bundle"
	Version      = 1
	ManifestName = "manifest.json"
	MaxManifest  = 1 << 20
	MaxFeeds     = 64
)

// Manifest describes a bundle.
type Manifest struct {
	Format   string    `json:"format"`
	Version  int       `json:"version"`
	Created  time.Time `json:"created"`
	Provenum string    `json:"provenum_version"`
	Feeds    []Feed    `json:"feeds"`
	Omitted  []Omitted `json:"omitted"`
}

// Feed is one feed's data in a bundle.
type Feed struct {
	Name           string    `json:"name"`
	File           string    `json:"file"`
	SHA256         string    `json:"sha256"`
	Size           int64     `json:"size"`
	Encoding       string    `json:"encoding"` // "" or "gzip", as transferred
	ETag           string    `json:"etag,omitempty"`
	SourceModified time.Time `json:"source_modified,omitzero"`
	// Checked is when the exporting server last confirmed the data current
	// at the source; the importing server's freshness starts there.
	Checked time.Time `json:"checked"`
	Records int64     `json:"records"`
}

// Omitted is a feed the bundle leaves out, and why.
type Omitted struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// File is one feed's verified data. Path is a temporary file, or "" when
// the bundle was only verified.
type File struct {
	Feed Feed
	Path string
}

// ErrInvalid marks a bundle that is malformed or does not match its
// manifest.
var ErrInvalid = errors.New("invalid bundle")

var (
	namePattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)
	sha256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// FileName is the entry name of a feed's data.
func FileName(feed string) string { return "feeds/" + feed + ".data" }

// Write writes the manifest and, for each of its feeds, Size bytes from
// open.
func Write(w io.Writer, m Manifest, open func(Feed) (io.ReadCloser, error)) error {
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	tw := tar.NewWriter(w)
	if err := writeEntry(tw, ManifestName, int64(len(raw)), m.Created, bytes.NewReader(raw)); err != nil {
		return err
	}
	for _, f := range m.Feeds {
		rc, err := open(f)
		if err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
		err = writeEntry(tw, f.File, f.Size, m.Created, rc)
		_ = rc.Close()
		if err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("write bundle: %w", err)
	}
	return nil
}

func writeEntry(tw *tar.Writer, name string, size int64, at time.Time, r io.Reader) error {
	hdr := &tar.Header{Typeflag: tar.TypeReg, Name: name, Size: size, Mode: 0o644, ModTime: at, Format: tar.FormatPAX}
	if err := tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("write bundle: %w", err)
	}
	if _, err := io.CopyN(tw, r, size); err != nil {
		return fmt.Errorf("write bundle %s: %w", name, err)
	}
	return nil
}

// Read reads a bundle and verifies it completely: structure, manifest,
// sizes and SHA-256 sums. With dir, each feed's data is written to a
// temporary file there; the caller removes them (Remove). check, if set,
// vets each feed of the manifest before any data is read. On error, no
// files are left.
func Read(r io.Reader, dir string, check func(Feed) error) (m Manifest, out []File, err error) {
	defer func() {
		if err != nil {
			Remove(out)
			out = nil
		}
	}()
	tr := tar.NewReader(r)
	hdr, err := tr.Next()
	if err != nil {
		return m, nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	if hdr.Name != ManifestName || hdr.Typeflag != tar.TypeReg || hdr.Size > MaxManifest {
		return m, nil, fmt.Errorf("%w: the first entry must be %s (at most %d bytes)", ErrInvalid, ManifestName, MaxManifest)
	}
	dec := json.NewDecoder(io.LimitReader(tr, MaxManifest))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return m, nil, fmt.Errorf("%w: manifest: %w", ErrInvalid, err)
	}
	if dec.More() {
		return m, nil, fmt.Errorf("%w: manifest: data after the JSON object", ErrInvalid)
	}
	byFile, err := checkManifest(m, check)
	if err != nil {
		return m, nil, err
	}
	seen := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return m, out, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		f, ok := byFile[hdr.Name]
		switch {
		case hdr.Typeflag != tar.TypeReg:
			return m, out, fmt.Errorf("%w: entry %q is not a regular file", ErrInvalid, clean(hdr.Name, 100))
		case !ok:
			return m, out, fmt.Errorf("%w: entry %q is not in the manifest", ErrInvalid, clean(hdr.Name, 100))
		case seen[hdr.Name]:
			return m, out, fmt.Errorf("%w: entry %q appears twice", ErrInvalid, hdr.Name)
		case hdr.Size != f.Size:
			return m, out, fmt.Errorf("%w: %s: %d bytes, the manifest says %d", ErrInvalid, hdr.Name, hdr.Size, f.Size)
		}
		seen[hdr.Name] = true
		path, err := copyVerified(tr, dir, f)
		if err != nil {
			return m, out, err
		}
		out = append(out, File{Feed: f, Path: path})
	}
	for _, f := range m.Feeds {
		if !seen[f.File] {
			return m, out, fmt.Errorf("%w: %s is in the manifest but not in the bundle", ErrInvalid, f.File)
		}
	}
	return m, out, nil
}

func checkManifest(m Manifest, check func(Feed) error) (map[string]Feed, error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: manifest: %s", ErrInvalid, fmt.Sprintf(format, a...))
	}
	if m.Format != Format || m.Version != Version {
		return nil, bad("format %q version %d: this server reads %s version %d", clean(m.Format, 60), m.Version, Format, Version)
	}
	if len(m.Feeds)+len(m.Omitted) > MaxFeeds {
		return nil, bad("more than %d feeds", MaxFeeds)
	}
	byFile := map[string]Feed{}
	for _, f := range m.Feeds {
		switch {
		case !namePattern.MatchString(f.Name):
			return nil, bad("feed name %q", clean(f.Name, 60))
		case f.File != FileName(f.Name):
			return nil, bad("%s: file %q, want %q", f.Name, clean(f.File, 100), FileName(f.Name))
		case !sha256Pattern.MatchString(f.SHA256):
			return nil, bad("%s: invalid SHA-256", f.Name)
		case f.Size <= 0:
			return nil, bad("%s: invalid size", f.Name)
		case f.Encoding != "" && f.Encoding != "gzip":
			return nil, bad("%s: unsupported encoding %q", f.Name, clean(f.Encoding, 40))
		case clean(f.ETag, 200) != f.ETag:
			return nil, bad("%s: invalid ETag", f.Name)
		case f.Checked.IsZero():
			return nil, bad("%s: no check time", f.Name)
		}
		if _, dup := byFile[f.File]; dup {
			return nil, bad("%s listed twice", f.Name)
		}
		if check != nil {
			if err := check(f); err != nil {
				return nil, fmt.Errorf("%w: manifest: %s: %w", ErrInvalid, f.Name, err)
			}
		}
		byFile[f.File] = f
	}
	for _, o := range m.Omitted {
		if !namePattern.MatchString(o.Name) || clean(o.Reason, 500) != o.Reason {
			return nil, bad("omitted feed %q", clean(o.Name, 60))
		}
	}
	return byFile, nil
}

// copyVerified copies one feed's data, into a temporary file in dir or
// nowhere, and checks its SHA-256.
func copyVerified(r io.Reader, dir string, f Feed) (string, error) {
	var (
		w    = io.Discard
		tmp  *os.File
		path string
		err  error
	)
	if dir != "" {
		tmp, err = os.CreateTemp(dir, f.Name+".*.bundle")
		if err != nil {
			return "", fmt.Errorf("bundle: %w", err)
		}
		path, w = tmp.Name(), tmp
	}
	h := sha256.New()
	_, err = io.CopyN(io.MultiWriter(w, h), r, f.Size)
	if tmp != nil {
		if cerr := tmp.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		err = fmt.Errorf("%w: %s: %w", ErrInvalid, f.File, err)
	} else if hex.EncodeToString(h.Sum(nil)) != f.SHA256 {
		err = fmt.Errorf("%w: %s: SHA-256 does not match the manifest", ErrInvalid, f.File)
	}
	if err != nil {
		if path != "" {
			_ = os.Remove(path)
		}
		return "", err
	}
	return path, nil
}

// Remove deletes the temporary files of files.
func Remove(files []File) {
	for _, f := range files {
		if f.Path != "" {
			_ = os.Remove(f.Path)
		}
	}
}

// clean shortens s to at most n bytes and replaces control characters and
// invalid UTF-8, for text from a bundle in messages.
func clean(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "") + "…"
	}
	return s
}
