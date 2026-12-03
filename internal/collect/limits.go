package collect

import (
	"errors"
	"fmt"
	"io"
	"sync/atomic"
)

// dpkgLimits bound the dpkg data read from one filesystem root. Exceeding a
// limit is an error, never a silently truncated result: a truncated package
// list or file index would look complete.
//
// Measured real data (2026-12): container images (debian:11–13, ubuntu:22.04–
// 26.04, golang:1.27) have status files of 70–200 KB and .list files of
// 0.2–0.8 MB in total; a developer host with 582 packages has 0.6 MB and
// 2.3 MB; a full desktop about 5 MB and 20 MB. The largest single .list files
// (kernel images, big font or TeX packages) stay below 10 MB.
type dpkgLimits struct {
	status    int64 // the status file, or all files in status.d together
	listFile  int64 // one .list file
	listTotal int64 // all .list files together
}

var (
	// hostLimits apply to the inventoried host itself.
	hostLimits = dpkgLimits{status: 32 << 20, listFile: 16 << 20, listTotal: 128 << 20}
	// containerLimits apply to each container root, which is not trusted.
	containerLimits = dpkgLimits{status: 8 << 20, listFile: 16 << 20, listTotal: 32 << 20}
)

// DefaultContainerBudget is the default for ContainerPkgsCollector.Budget.
// The file index keeps about 1.8 bytes of heap per byte of .list data read
// (measured on a 2.3 MB host index), so the default bounds what all container
// roots together can add to the heap to roughly 230 MB, even when every
// container is crafted to hit its own limits. Real images need about 1 MB
// each, and containers of the same image with an unchanged dpkg database
// are read once.
const DefaultContainerBudget = 128 << 20

// ErrBudgetExhausted means the byte budget shared by all container roots of
// one run is used up.
var ErrBudgetExhausted = errors.New("shared memory budget for container inventories exhausted")

// Budget is a byte budget shared by concurrent readers of untrusted roots.
// It bounds the dpkg data that all container workers of one run read and
// keep together, so several crafted containers cannot push the host into
// the OOM killer, even though each stays within its own limits.
type Budget struct {
	total int64
	left  atomic.Int64
}

// NewBudget returns a budget of n bytes.
func NewBudget(n int64) *Budget {
	b := &Budget{total: n}
	b.left.Store(n)
	return b
}

// Used returns the bytes currently taken from the budget.
func (b *Budget) Used() int64 { return b.total - b.left.Load() }

// account records what one read took from a Budget, so that a failed read,
// whose data is discarded, can give it back. A nil account or one without a
// budget charges nothing (the host's own data).
type account struct {
	budget *Budget
	taken  int64
}

func (a *account) take(n int64) error {
	if a == nil || a.budget == nil || n == 0 {
		return nil
	}
	if a.budget.left.Add(-n) < 0 {
		a.budget.left.Add(n)
		return fmt.Errorf("%w (%d MiB for all containers of this run)", ErrBudgetExhausted, a.budget.total>>20)
	}
	a.taken += n
	return nil
}

// refund gives back everything this account took.
func (a *account) refund() {
	if a == nil || a.budget == nil {
		return
	}
	a.budget.left.Add(a.taken)
	a.taken = 0
}

// boundedReader fails with an error once more than limit bytes are read, or
// once its account cannot take more from the shared budget.
type boundedReader struct {
	r     io.Reader
	what  string
	limit int64
	left  int64
	acct  *account
}

func newBoundedReader(r io.Reader, what string, limit int64) *boundedReader {
	return &boundedReader{r: r, what: what, limit: limit, left: limit}
}

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.left <= 0 {
		var one [1]byte
		if n, err := b.r.Read(one[:]); n > 0 {
			return 0, fmt.Errorf("%s is larger than %d bytes", b.what, b.limit)
		} else if err != nil {
			return 0, err //nolint:wrapcheck // io.EOF must stay unwrapped
		}
		return 0, nil
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.r.Read(p)
	b.left -= int64(n)
	if terr := b.acct.take(int64(n)); terr != nil {
		return 0, terr
	}
	return n, err //nolint:wrapcheck // io.EOF must stay unwrapped
}

// clip shortens untrusted values (e.g. package names from a container) before
// they go into warnings.
func clip(s string) string {
	const maxLen = 80
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}
