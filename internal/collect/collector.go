package collect

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"sort"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

// Collector gathers one part of the inventory. Collectors never know which
// collection mode (SSH, upload, agent) runs them.
type Collector interface {
	// Name is the stable collector name reported in the snapshot.
	Name() string
	// Deps names collectors whose results this collector may use. The runner
	// starts a collector only after all of its deps have finished, whatever
	// their outcome; use DepResult to get a dep's result if it succeeded.
	Deps() []string
	// Collect gathers data. Return an error to mark the collector failed; wrap
	// ErrUnsupported or ErrSkipped (see Unsupported, Skipped) for those outcomes.
	Collect(ctx context.Context, run *Run) (Result, error)
}

// Result is the data a collector produced. Apply writes it into the snapshot;
// it is only called when the collector succeeded, so failed sections are
// omitted from the snapshot instead of being sent empty.
type Result interface {
	Apply(s *model.Snapshot)
}

// Outcome errors. Wrap them with context, e.g. Unsupported("no systemd").
var (
	ErrUnsupported = errors.New("unsupported")
	ErrSkipped     = errors.New("skipped")
)

type outcomeError struct {
	kind error
	msg  string
}

func (e *outcomeError) Error() string { return e.msg }
func (e *outcomeError) Unwrap() error { return e.kind }

// Unsupported returns an error that marks the collector `unsupported`.
func Unsupported(format string, args ...any) error {
	return &outcomeError{kind: ErrUnsupported, msg: fmt.Sprintf(format, args...)}
}

// Skipped returns an error that marks the collector `skipped`.
func Skipped(format string, args ...any) error {
	return &outcomeError{kind: ErrSkipped, msg: fmt.Sprintf(format, args...)}
}

// Run is passed to a collector while it runs. It gives access to the results
// of its dependencies and collects warnings.
type Run struct {
	name    string
	results map[string]Result // results of finished, successful deps
	mu      sync.Mutex
	warns   []string
}

// Warnf records a problem that does not fail the collector but may make its
// data incomplete. Never include file contents or secrets.
func (r *Run) Warnf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.warns = append(r.warns, fmt.Sprintf(format, args...))
}

func (r *Run) warnings() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.warns...)
}

// DepResult returns the result of dependency name if it succeeded.
func DepResult[T Result](r *Run, name string) (T, bool) {
	res, ok := r.results[name]
	if !ok {
		var zero T
		return zero, false
	}
	t, ok := res.(T)
	return t, ok
}

// Runner executes collectors concurrently, respecting dependencies and a
// hard timeout per collector.
type Runner struct {
	collectors []Collector
	timeout    time.Duration
	now        func() time.Time
}

// NewRunner validates the collector graph (unique names, known deps, no
// cycles) and returns a runner. timeout is the hard limit per collector.
func NewRunner(timeout time.Duration, collectors ...Collector) (*Runner, error) {
	byName := map[string]Collector{}
	for _, c := range collectors {
		if _, dup := byName[c.Name()]; dup {
			return nil, fmt.Errorf("duplicate collector %q", c.Name())
		}
		byName[c.Name()] = c
	}
	for _, c := range collectors {
		for _, d := range c.Deps() {
			if _, ok := byName[d]; !ok {
				return nil, fmt.Errorf("collector %q depends on unknown collector %q", c.Name(), d)
			}
		}
	}
	if err := checkCycles(collectors, byName); err != nil {
		return nil, err
	}
	return &Runner{collectors: collectors, timeout: timeout, now: time.Now}, nil
}

func checkCycles(cs []Collector, byName map[string]Collector) error {
	const (
		visiting = 1
		done     = 2
	)
	state := map[string]int{}
	var visit func(n string) error
	visit = func(n string) error {
		switch state[n] {
		case visiting:
			return fmt.Errorf("dependency cycle involving collector %q", n)
		case done:
			return nil
		}
		state[n] = visiting
		for _, d := range byName[n].Deps() {
			if err := visit(d); err != nil {
				return err
			}
		}
		state[n] = done
		return nil
	}
	for _, c := range cs {
		if err := visit(c.Name()); err != nil {
			return err
		}
	}
	return nil
}

type outcome struct {
	run    model.CollectorRun
	result Result
	done   chan struct{}
}

// Run executes all collectors and returns their runs (in registration order)
// and the results of the successful ones.
func (r *Runner) Run(ctx context.Context) ([]model.CollectorRun, map[string]Result) {
	outs := make(map[string]*outcome, len(r.collectors))
	for _, c := range r.collectors {
		outs[c.Name()] = &outcome{done: make(chan struct{})}
	}
	var wg sync.WaitGroup
	for _, c := range r.collectors {
		wg.Go(func() {
			o := outs[c.Name()]
			defer close(o.done)
			deps := map[string]Result{}
			for _, d := range c.Deps() {
				do := outs[d]
				select {
				case <-do.done:
				case <-ctx.Done():
					o.run = model.CollectorRun{Name: c.Name(), Status: model.StatusFailed, Error: "cancelled: " + ctx.Err().Error()}
					return
				}
				if do.run.Status == model.StatusOK {
					deps[d] = do.result
				}
			}
			o.run, o.result = r.runOne(ctx, c, deps)
		})
	}
	wg.Wait()

	runs := make([]model.CollectorRun, 0, len(r.collectors))
	results := map[string]Result{}
	for _, c := range r.collectors {
		o := outs[c.Name()]
		runs = append(runs, o.run)
		if o.run.Status == model.StatusOK && o.result != nil {
			results[c.Name()] = o.result
		}
	}
	return runs, results
}

type collectReturn struct {
	res Result
	err error
}

func (r *Runner) runOne(ctx context.Context, c Collector, deps map[string]Result) (model.CollectorRun, Result) {
	start := r.now()
	cctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	run := &Run{name: c.Name(), results: deps}

	ch := make(chan collectReturn, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				ch <- collectReturn{err: fmt.Errorf("collector panicked: %v\n%s", p, debug.Stack())}
			}
		}()
		res, err := c.Collect(cctx, run)
		ch <- collectReturn{res: res, err: err}
	}()

	var ret collectReturn
	select {
	case ret = <-ch:
	case <-cctx.Done():
		// The collector ignores its context; report it and move on. Its
		// goroutine is abandoned (collect is a one-shot process).
		ret = collectReturn{err: fmt.Errorf("timed out after %s", r.timeout)}
	}
	cr := model.CollectorRun{
		Name:       c.Name(),
		Status:     model.StatusOK,
		Warnings:   run.warnings(),
		DurationMS: r.now().Sub(start).Milliseconds(),
	}
	switch {
	case ret.err == nil && ret.res == nil:
		cr.Status, cr.Error = model.StatusFailed, "collector returned no result"
	case ret.err == nil:
		return cr, ret.res
	case errors.Is(ret.err, ErrUnsupported):
		cr.Status, cr.Error = model.StatusUnsupported, ret.err.Error()
	case errors.Is(ret.err, ErrSkipped):
		cr.Status, cr.Error = model.StatusSkipped, ret.err.Error()
	case errors.Is(ret.err, context.DeadlineExceeded) && cctx.Err() != nil:
		cr.Status, cr.Error = model.StatusFailed, fmt.Sprintf("timed out after %s: %v", r.timeout, ret.err)
	default:
		cr.Status, cr.Error = model.StatusFailed, ret.err.Error()
	}
	return cr, nil
}

// Snapshot runs all collectors and assembles the snapshot. Results are
// applied in registration order; only successful collectors contribute.
func (r *Runner) Snapshot(ctx context.Context, agent model.Agent) *model.Snapshot {
	s := &model.Snapshot{
		Schema:      model.SnapshotSchemaVersion,
		CollectedAt: r.now().UTC(),
		Agent:       agent,
	}
	runs, results := r.Run(ctx)
	s.Collectors = runs
	for _, c := range r.collectors {
		if res, ok := results[c.Name()]; ok {
			res.Apply(s)
		}
	}
	return s
}

// sortedKeys returns the keys of m in sorted order (deterministic output).
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
