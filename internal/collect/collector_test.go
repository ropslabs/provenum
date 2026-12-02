package collect

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/model"
)

// fakeCollector is a configurable collector for framework tests.
type fakeCollector struct {
	name  string
	deps  []string
	fn    func(ctx context.Context, run *Run) (Result, error)
	calls atomic.Int32
}

func (f *fakeCollector) Name() string   { return f.name }
func (f *fakeCollector) Deps() []string { return f.deps }
func (f *fakeCollector) Collect(ctx context.Context, run *Run) (Result, error) {
	f.calls.Add(1)
	return f.fn(ctx, run)
}

type unitsResult []model.Unit

func (u unitsResult) Apply(s *model.Snapshot) { s.Units = append(s.Units, u...) }

type packagesResult []model.Package

func (p packagesResult) Apply(s *model.Snapshot) { s.Packages = append(s.Packages, p...) }

// as asserts the concrete type of a collector result.
func as[T Result](t *testing.T, r Result) T {
	t.Helper()
	v, ok := r.(T)
	if !ok {
		t.Fatalf("result has type %T", r)
	}
	return v
}

func okUnits(name string) *fakeCollector {
	return &fakeCollector{name: name, fn: func(context.Context, *Run) (Result, error) {
		return unitsResult{{Name: name + ".service"}}, nil
	}}
}

func statusOf(t *testing.T, s *model.Snapshot, name string) model.CollectorRun {
	t.Helper()
	for _, r := range s.Collectors {
		if r.Name == name {
			return r
		}
	}
	t.Fatalf("collector %q missing from snapshot", name)
	return model.CollectorRun{}
}

// Roadmap M1: a deliberately failing collector yields status failed and an
// omitted section; other collectors are unaffected.
func TestFailingCollectorOmitsSectionOthersUnaffected(t *testing.T) {
	failing := &fakeCollector{name: "dpkg", fn: func(context.Context, *Run) (Result, error) {
		return packagesResult{{Name: "should-not-appear"}}, errors.New("open /var/lib/dpkg/status: permission denied")
	}}
	r, err := NewRunner(time.Second, failing, okUnits("systemd"))
	if err != nil {
		t.Fatal(err)
	}
	s := r.Snapshot(context.Background(), model.Agent{Name: "provenum"})

	if st := statusOf(t, s, "dpkg"); st.Status != model.StatusFailed || !strings.Contains(st.Error, "permission denied") {
		t.Errorf("dpkg run = %+v", st)
	}
	if st := statusOf(t, s, "systemd"); st.Status != model.StatusOK || st.Error != "" {
		t.Errorf("systemd run = %+v", st)
	}
	if len(s.Units) != 1 {
		t.Errorf("units = %+v", s.Units)
	}

	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["packages"]; ok {
		t.Errorf("failed section must be omitted, got packages=%s", m["packages"])
	}
	if _, ok := m["units"]; !ok {
		t.Error("units section missing")
	}
}

func TestOutcomes(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	cs := []Collector{
		&fakeCollector{name: "unsupported", fn: func(context.Context, *Run) (Result, error) {
			return nil, Unsupported("systemd is not running")
		}},
		&fakeCollector{name: "skipped", fn: func(context.Context, *Run) (Result, error) {
			return nil, Skipped("docker is not installed")
		}},
		&fakeCollector{name: "panics", fn: func(context.Context, *Run) (Result, error) {
			panic("boom")
		}},
		&fakeCollector{name: "nil-result", fn: func(context.Context, *Run) (Result, error) {
			return nil, nil
		}},
		&fakeCollector{name: "ignores-ctx", fn: func(context.Context, *Run) (Result, error) {
			<-block
			return unitsResult{}, nil
		}},
		&fakeCollector{name: "respects-ctx", fn: func(ctx context.Context, _ *Run) (Result, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}},
		&fakeCollector{name: "warns", fn: func(_ context.Context, run *Run) (Result, error) {
			run.Warnf("list %s unreadable", "x")
			return unitsResult{}, nil
		}},
	}
	r, err := NewRunner(50*time.Millisecond, cs...)
	if err != nil {
		t.Fatal(err)
	}
	s := r.Snapshot(context.Background(), model.Agent{})
	want := map[string]model.CollectorStatus{
		"unsupported":  model.StatusUnsupported,
		"skipped":      model.StatusSkipped,
		"panics":       model.StatusFailed,
		"nil-result":   model.StatusFailed,
		"ignores-ctx":  model.StatusFailed,
		"respects-ctx": model.StatusFailed,
		"warns":        model.StatusOK,
	}
	for name, st := range want {
		got := statusOf(t, s, name)
		if got.Status != st {
			t.Errorf("%s: status %s (%s), want %s", name, got.Status, got.Error, st)
		}
		if st != model.StatusOK && got.Error == "" {
			t.Errorf("%s: missing error", name)
		}
	}
	if e := statusOf(t, s, "unsupported").Error; e != "systemd is not running" {
		t.Errorf("unsupported error = %q", e)
	}
	if e := statusOf(t, s, "ignores-ctx").Error; !strings.Contains(e, "timed out") {
		t.Errorf("timeout error = %q", e)
	}
	if e := statusOf(t, s, "respects-ctx").Error; !strings.Contains(e, "timed out") {
		t.Errorf("deadline error = %q", e)
	}
	if w := statusOf(t, s, "warns").Warnings; len(w) != 1 || w[0] != "list x unreadable" {
		t.Errorf("warnings = %v", w)
	}
	// Registration order is preserved.
	for i, c := range cs {
		if s.Collectors[i].Name != c.Name() {
			t.Fatalf("order: got %s at %d", s.Collectors[i].Name, i)
		}
	}
}

func TestDependencies(t *testing.T) {
	var order []string
	var mu = make(chan struct{}, 1)
	record := func(n string) {
		mu <- struct{}{}
		order = append(order, n)
		<-mu
	}
	base := &fakeCollector{name: "dpkg", fn: func(context.Context, *Run) (Result, error) {
		time.Sleep(10 * time.Millisecond)
		record("dpkg")
		return packagesResult{{Name: "nginx"}}, nil
	}}
	broken := &fakeCollector{name: "containers", fn: func(context.Context, *Run) (Result, error) {
		return nil, errors.New("socket missing")
	}}
	var sawDpkg, sawContainers bool
	dependent := &fakeCollector{name: "procmaps", deps: []string{"dpkg", "containers"}, fn: func(_ context.Context, run *Run) (Result, error) {
		record("procmaps")
		p, ok := DepResult[packagesResult](run, "dpkg")
		sawDpkg = ok && len(p) == 1
		_, sawContainers = DepResult[unitsResult](run, "containers")
		if _, wrongType := DepResult[unitsResult](run, "dpkg"); wrongType {
			t.Error("DepResult must check the type")
		}
		return unitsResult{}, nil
	}}
	r, err := NewRunner(time.Second, dependent, base, broken)
	if err != nil {
		t.Fatal(err)
	}
	r.Snapshot(context.Background(), model.Agent{})
	if len(order) != 2 || order[0] != "dpkg" {
		t.Fatalf("dependent ran before its dependency: %v", order)
	}
	if !sawDpkg || sawContainers {
		t.Fatalf("sawDpkg=%v sawContainers=%v", sawDpkg, sawContainers)
	}
}

func TestNewRunnerValidation(t *testing.T) {
	a := &fakeCollector{name: "a", deps: []string{"b"}}
	b := &fakeCollector{name: "b", deps: []string{"a"}}
	if _, err := NewRunner(time.Second, a, b); err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Errorf("cycle: %v", err)
	}
	if _, err := NewRunner(time.Second, &fakeCollector{name: "x", deps: []string{"nope"}}); err == nil {
		t.Error("unknown dep accepted")
	}
	if _, err := NewRunner(time.Second, okUnits("x"), okUnits("x")); err == nil {
		t.Error("duplicate accepted")
	}
}

func TestCancelledContext(t *testing.T) {
	gate := &fakeCollector{name: "slow", fn: func(ctx context.Context, _ *Run) (Result, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	dep := &fakeCollector{name: "dep", deps: []string{"slow"}, fn: func(context.Context, *Run) (Result, error) {
		return unitsResult{}, nil
	}}
	r, err := NewRunner(time.Minute, gate, dep)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	s := r.Snapshot(ctx, model.Agent{})
	for _, run := range s.Collectors {
		if run.Name == "slow" && run.Status != model.StatusFailed {
			t.Errorf("slow: %+v", run)
		}
	}
}

func TestSortedKeys(t *testing.T) {
	got := sortedKeys(map[string]int{"b": 1, "a": 2})
	if strings.Join(got, ",") != "a,b" {
		t.Fatal(got)
	}
}
