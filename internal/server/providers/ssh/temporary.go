package ssh

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	gossh "golang.org/x/crypto/ssh"
)

// DefaultCollectorsDir is where the server package installs the collectors
// it copies to hosts in SSH temporary mode: provenum-collect-linux-<arch>
// and SHA256SUMS, built by `make collectors` with the server's version.
const DefaultCollectorsDir = "/usr/lib/provenum/collectors"

// Binary is one shipped collector.
type Binary struct {
	Arch   string
	Path   string
	SHA256 string // hex
	Size   int64
	info   os.FileInfo // of the verified file
}

// Binaries are the shipped collectors in a directory, verified against its
// SHA256SUMS. They are checked again before every use: when SHA256SUMS or a
// collector changed on disk (a package upgrade, `make collectors`), the
// directory is read and verified anew, so replacing the collectors needs
// no server restart. Unchanged files are not hashed again.
type Binaries struct {
	dir    string
	mu     sync.Mutex
	sums   os.FileInfo // of SHA256SUMS when last verified
	byArch map[string]Binary
}

// NewBinaries returns the collectors of dir, read on first use.
func NewBinaries(dir string) *Binaries { return &Binaries{dir: dir} }

// LoadBinaries reads SHA256SUMS in dir and verifies every listed collector.
func LoadBinaries(dir string) (*Binaries, error) {
	b := NewBinaries(dir)
	if _, err := b.current(); err != nil {
		return nil, err
	}
	return b, nil
}

// current returns the verified collectors by architecture, verifying the
// directory again if anything in it changed since the last check.
func (b *Binaries) current() (map[string]Binary, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	sums, err := os.Stat(filepath.Join(b.dir, "SHA256SUMS"))
	if err != nil {
		b.sums, b.byArch = nil, nil
		return nil, fmt.Errorf("collectors: %w", err)
	}
	if b.byArch != nil && unchanged(b.sums, sums) && b.binariesUnchanged() {
		return b.byArch, nil
	}
	byArch, err := verifyDir(b.dir)
	if err != nil {
		b.sums, b.byArch = nil, nil
		return nil, err
	}
	b.sums, b.byArch = sums, byArch
	return byArch, nil
}

func (b *Binaries) binariesUnchanged() bool {
	for _, bin := range b.byArch {
		fi, err := os.Stat(bin.Path)
		if err != nil || !unchanged(bin.info, fi) {
			return false
		}
	}
	return true
}

// unchanged reports whether a file is the same one, with the same size and
// modification time, as when it was verified.
func unchanged(was, now os.FileInfo) bool {
	return was != nil && now != nil && os.SameFile(was, now) && was.Size() == now.Size() && was.ModTime().Equal(now.ModTime())
}

// verifyDir reads SHA256SUMS in dir and verifies every listed collector.
func verifyDir(dir string) (map[string]Binary, error) {
	f, err := os.Open(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return nil, fmt.Errorf("collectors: %w", err)
	}
	defer func() { _ = f.Close() }()
	byArch := map[string]Binary{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		sum, name, ok := strings.Cut(strings.TrimSpace(sc.Text()), "  ")
		arch, isCollector := strings.CutPrefix(strings.TrimPrefix(name, "*"), "provenum-collect-linux-")
		if !ok || !isCollector || len(sum) != 64 || strings.ContainsAny(arch, "/.") {
			continue
		}
		p := filepath.Join(dir, "provenum-collect-linux-"+arch)
		got, info, err := fileSHA256(p)
		if err != nil {
			return nil, fmt.Errorf("collectors: %w", err)
		}
		if got != sum {
			return nil, fmt.Errorf("collectors: %s does not match SHA256SUMS", p)
		}
		byArch[arch] = Binary{Arch: arch, Path: p, SHA256: sum, Size: info.Size(), info: info}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("collectors: %w", err)
	}
	if len(byArch) == 0 {
		return nil, fmt.Errorf("collectors: %s/SHA256SUMS lists no provenum-collect-linux-<arch>", dir)
	}
	return byArch, nil
}

// Arches lists the shipped architectures, verifying the directory again
// if it changed.
func (b *Binaries) Arches() ([]string, error) {
	byArch, err := b.current()
	if err != nil {
		return nil, err
	}
	return arches(byArch), nil
}

func arches(byArch map[string]Binary) []string {
	out := make([]string, 0, len(byArch))
	for a := range byArch {
		out = append(out, a)
	}
	slices.Sort(out)
	return out
}

// fileSHA256 hashes a file and returns what it hashed: the FileInfo of the
// open file, so that a file replaced while hashing is never taken for it.
func fileSHA256(p string) (string, os.FileInfo, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", nil, err //nolint:wrapcheck // the caller adds context
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", nil, err //nolint:wrapcheck // the caller adds context
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", nil, err //nolint:wrapcheck // the caller adds context
	}
	after, err := f.Stat()
	if err != nil {
		return "", nil, err //nolint:wrapcheck // the caller adds context
	}
	if !unchanged(info, after) {
		return "", nil, fmt.Errorf("%s changed while it was read", p)
	}
	return hex.EncodeToString(h.Sum(nil)), info, nil
}

// open opens a verified collector for copying. It refuses a file that is
// no longer the one verified (replaced since): the next scan verifies the
// new one.
func (bin Binary) open() (*os.File, error) {
	f, err := os.Open(bin.Path)
	if err != nil {
		return nil, fmt.Errorf("collector: %w", err)
	}
	fi, err := f.Stat()
	if err != nil || !unchanged(bin.info, fi) {
		_ = f.Close()
		return nil, fmt.Errorf("collector %s was replaced during the scan; the next scan uses the new one", bin.Path)
	}
	return f, nil
}

// goArch maps `uname -m` to the collector's architecture.
func goArch(machine string) string {
	switch machine {
	case "x86_64", "amd64":
		return "amd64"
	case "aarch64", "arm64":
		return "arm64"
	}
	return ""
}

// Exit statuses of the temporary-mode script (above what sudo and
// provenum-collect use).
const (
	exitNoDir    = 70
	exitChecksum = 71
	exitCopy     = 72
)

// temporaryScript copies the collector from stdin into a private directory
// (umask 077, mktemp -d), checks its SHA-256 on the host, runs it with sudo
// and removes the directory on every exit, also on a hangup or signal.
// base is a shell-quoted directory; the default is the user's home, because
// /tmp is often mounted noexec.
func temporaryScript(base string, bin Binary) string {
	return `set -u
umask 077
base=` + base + `
mkdir -p "$base" 2>/dev/null
d=$(mktemp -d "$base/provenum-collect.XXXXXXXX") || exit ` + strconv.Itoa(exitNoDir) + `
trap 'rm -rf "$d"' EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
head -c ` + strconv.FormatInt(bin.Size, 10) + ` > "$d/provenum-collect" || exit ` + strconv.Itoa(exitCopy) + `
echo "` + bin.SHA256 + `  $d/provenum-collect" | sha256sum -c --status - || exit ` + strconv.Itoa(exitChecksum) + `
chmod 700 "$d/provenum-collect"
sudo -n "$d/provenum-collect"
`
}

// shellQuote quotes a directory for the script; "" means the home directory.
func shellQuote(dir string) (string, error) {
	if dir == "" {
		return `"$HOME"`, nil
	}
	if !filepath.IsAbs(dir) || strings.ContainsAny(dir, "'\n") {
		return "", fmt.Errorf("ssh temporary directory %q must be an absolute path without quotes", dir)
	}
	return "'" + dir + "'", nil
}

// ErrNoCollector means the server has no collector for the host's
// architecture.
var ErrNoCollector = errors.New("no collector for this architecture")

// Temporary collects from a host in SSH temporary mode: the collector of the
// host's architecture is copied for this one run and removed afterwards.
// It needs an SSH user that may run the copied binary with sudo without a
// password, so it is meant for evaluation.
func (c Collector) Temporary(ctx context.Context, t Target) (Result, error) {
	if c.Binaries == nil {
		return Result{}, fmt.Errorf("SSH temporary mode is not available: this server has no collector binaries (%s)", DefaultCollectorsDir)
	}
	base, err := shellQuote(c.TempDir)
	if err != nil {
		return Result{}, err
	}
	byArch, err := c.Binaries.current()
	if err != nil {
		return Result{}, fmt.Errorf("SSH temporary mode is not available: %w", err)
	}
	var arch string
	res, err := c.session(ctx, t, func(cl *gossh.Client) (Result, error) {
		sess, err := cl.NewSession()
		if err != nil {
			return Result{}, fmt.Errorf("open session: %w", err)
		}
		out, err := sess.Output("uname -m")
		_ = sess.Close()
		if err != nil {
			return Result{}, fmt.Errorf("uname -m: %w", err)
		}
		machine := strings.TrimSpace(string(out))
		if arch = goArch(machine); arch == "" {
			return Result{}, fmt.Errorf("%w: %q (shipped: %s)", ErrNoCollector, machine, strings.Join(arches(byArch), ", "))
		}
		bin, ok := byArch[arch]
		if !ok {
			return Result{}, fmt.Errorf("%w: %s (shipped: %s)", ErrNoCollector, arch, strings.Join(arches(byArch), ", "))
		}
		f, err := bin.open()
		if err != nil {
			return Result{}, err
		}
		defer func() { _ = f.Close() }()
		return c.exec(ctx, cl, t.User, false, temporaryScript(base, bin), f)
	})
	if err != nil {
		var exit *gossh.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitStatus() {
			case exitNoDir:
				return res, fmt.Errorf("cannot create a private directory under %s: set ssh_temp_dir in server.yaml to a directory the SSH user can write to", displayBase(c.TempDir))
			case exitChecksum:
				return res, errors.New("the copied collector failed its SHA-256 check on the host; nothing was run")
			case exitCopy:
				return res, errors.New("copying the collector failed (disk full?)")
			}
		}
		if line := notExecutable(res.Stderr); line != "" {
			return res, fmt.Errorf("the copied collector cannot be executed under %s (mounted noexec?): set ssh_temp_dir in server.yaml to a directory on the host where files may be executed (%s)", displayBase(c.TempDir), line)
		}
		return res, err
	}
	return res, nil
}

// notExecutable returns the stderr line in which sudo reports that it could
// not execute the copied collector, or "".
func notExecutable(stderr string) string {
	for line := range strings.Lines(stderr) {
		if strings.Contains(line, "unable to execute") || strings.Contains(line, "Permission denied") {
			line = strings.TrimSpace(line)
			if len(line) > 300 {
				line = line[:300] + "…"
			}
			return line
		}
	}
	return ""
}

func displayBase(dir string) string {
	if dir == "" {
		return "the home directory"
	}
	return dir
}
