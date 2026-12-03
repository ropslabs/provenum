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
	"strconv"
	"strings"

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
}

// Binaries are the shipped collectors, verified against SHA256SUMS.
type Binaries struct{ byArch map[string]Binary }

// LoadBinaries reads SHA256SUMS in dir and verifies every listed collector.
func LoadBinaries(dir string) (*Binaries, error) {
	f, err := os.Open(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return nil, fmt.Errorf("collectors: %w", err)
	}
	defer func() { _ = f.Close() }()
	b := &Binaries{byArch: map[string]Binary{}}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		sum, name, ok := strings.Cut(strings.TrimSpace(sc.Text()), "  ")
		arch, isCollector := strings.CutPrefix(strings.TrimPrefix(name, "*"), "provenum-collect-linux-")
		if !ok || !isCollector || len(sum) != 64 || strings.ContainsAny(arch, "/.") {
			continue
		}
		p := filepath.Join(dir, "provenum-collect-linux-"+arch)
		got, size, err := fileSHA256(p)
		if err != nil {
			return nil, fmt.Errorf("collectors: %w", err)
		}
		if got != sum {
			return nil, fmt.Errorf("collectors: %s does not match SHA256SUMS", p)
		}
		b.byArch[arch] = Binary{Arch: arch, Path: p, SHA256: sum, Size: size}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("collectors: %w", err)
	}
	if len(b.byArch) == 0 {
		return nil, fmt.Errorf("collectors: %s/SHA256SUMS lists no provenum-collect-linux-<arch>", dir)
	}
	return b, nil
}

// Arches lists the shipped architectures.
func (b *Binaries) Arches() []string {
	var out []string
	for a := range b.byArch {
		out = append(out, a)
	}
	return out
}

func fileSHA256(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err //nolint:wrapcheck // the caller adds context
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err //nolint:wrapcheck // the caller adds context
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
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
		return Result{}, fmt.Errorf("%s: SSH temporary mode is not available: this server has no collector binaries (%s)", t.Name, DefaultCollectorsDir)
	}
	base, err := shellQuote(c.TempDir)
	if err != nil {
		return Result{}, err
	}
	var arch string
	res, err := c.session(ctx, t, func(cl *gossh.Client) (Result, error) {
		sess, err := cl.NewSession()
		if err != nil {
			return Result{}, fmt.Errorf("%s: open session: %w", t.Name, err)
		}
		out, err := sess.Output("uname -m")
		_ = sess.Close()
		if err != nil {
			return Result{}, fmt.Errorf("%s: uname -m: %w", t.Name, err)
		}
		machine := strings.TrimSpace(string(out))
		if arch = goArch(machine); arch == "" {
			return Result{}, fmt.Errorf("%s: %w: %q (shipped: %s)", t.Name, ErrNoCollector, machine, strings.Join(c.Binaries.Arches(), ", "))
		}
		bin, ok := c.Binaries.byArch[arch]
		if !ok {
			return Result{}, fmt.Errorf("%s: %w: %s (shipped: %s)", t.Name, ErrNoCollector, arch, strings.Join(c.Binaries.Arches(), ", "))
		}
		f, err := os.Open(bin.Path)
		if err != nil {
			return Result{}, fmt.Errorf("%s: collector: %w", t.Name, err)
		}
		defer func() { _ = f.Close() }()
		return c.exec(ctx, cl, t, temporaryScript(base, bin), f)
	})
	if err != nil {
		var exit *gossh.ExitError
		if errors.As(err, &exit) {
			switch exit.ExitStatus() {
			case exitNoDir:
				return res, fmt.Errorf("%s: cannot create a private directory under %s; set ssh_temp_dir", t.Name, displayBase(c.TempDir))
			case exitChecksum:
				return res, fmt.Errorf("%s: the copied collector failed its SHA-256 check on the host; nothing was run", t.Name)
			case exitCopy:
				return res, fmt.Errorf("%s: copying the collector failed (disk full?)", t.Name)
			}
		}
		if strings.Contains(res.Stderr, "unable to execute") || strings.Contains(res.Stderr, "Permission denied") {
			return res, fmt.Errorf("%s: the copied collector cannot be executed under %s (mounted noexec?); set ssh_temp_dir: %w", t.Name, displayBase(c.TempDir), err)
		}
		return res, err
	}
	return res, nil
}

func displayBase(dir string) string {
	if dir == "" {
		return "the home directory"
	}
	return dir
}
