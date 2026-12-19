// Command testreport turns the output of `go test -json` into a short report:
// one summary line when everything passed, and only the failed tests with
// their output when something failed. The Makefile's test targets pipe into
// it, so that `make check` stays readable.
//
//	go test -json ./... | go run ./tools/testreport -name "go test"
//
// It exits 1 when a test, a package or a build failed. Lines that are not
// test2json events (for example from a tool that wrote to stdout) are printed
// as they are, so that nothing is lost.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"
)

// event is one line of `go test -json` (cmd/test2json).
type event struct {
	Action      string
	Package     string
	Test        string
	Elapsed     float64
	Output      string
	ImportPath  string
	FailedBuild string
}

func main() {
	name := flag.String("name", "go test", "label of the summary line")
	flag.Parse()
	start := time.Now()
	r := newReport(os.Stdout)
	if err := r.read(os.Stdin); err != nil {
		fmt.Fprintf(os.Stderr, "testreport: %v\n", err)
		os.Exit(2)
	}
	if !r.summary(*name, time.Since(start)) {
		os.Exit(1)
	}
}

type report struct {
	w io.Writer
	// out holds the output of each running test, keyed by package and test
	// ("" for the package itself), until the test passes or fails.
	out map[string][]string
	// build holds the compiler output per import path.
	build map[string][]string
	// testFailed marks packages with at least one failed test.
	testFailed map[string]bool

	passed, skipped, failed int
	buildFailed             bool
	packages                map[string]bool
	failedPkgs              []string
}

func newReport(w io.Writer) *report {
	return &report{
		w:          w,
		out:        map[string][]string{},
		build:      map[string][]string{},
		testFailed: map[string]bool{},
		packages:   map[string]bool{},
	}
}

func key(pkg, test string) string { return pkg + "\x00" + test }

func (r *report) read(in io.Reader) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for sc.Scan() {
		line := sc.Bytes()
		var e event
		if len(line) == 0 || line[0] != '{' || json.Unmarshal(line, &e) != nil {
			fmt.Fprintln(r.w, string(line))
			continue
		}
		r.add(e)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("read test output: %w", err)
	}
	return nil
}

func (r *report) add(e event) {
	switch e.Action {
	case "build-output":
		r.build[e.ImportPath] = append(r.build[e.ImportPath], e.Output)
		return
	case "build-fail":
		r.printBlock("build failed: "+e.ImportPath, r.build[e.ImportPath])
		r.buildFailed = true
		delete(r.build, e.ImportPath)
		return
	}
	if e.Package == "" {
		return
	}
	k := key(e.Package, e.Test)
	switch e.Action {
	case "output":
		r.out[k] = append(r.out[k], e.Output)
	case "pass", "skip":
		switch {
		case e.Test == "":
			r.packages[e.Package] = true
		case e.Action == "pass":
			r.passed++
		default:
			r.skipped++
		}
		delete(r.out, k)
	case "fail":
		if e.Test != "" {
			r.failed++
			r.testFailed[e.Package] = true
			r.printBlock(fmt.Sprintf("FAIL %s %s (%.2fs)", e.Package, e.Test, e.Elapsed), r.out[k])
			delete(r.out, k)
			return
		}
		r.packages[e.Package] = true
		r.failedPkgs = append(r.failedPkgs, e.Package)
		if e.FailedBuild != "" {
			// Already printed by build-fail; print here only if it was not.
			if lines, ok := r.build[e.FailedBuild]; ok {
				r.printBlock("build failed: "+e.FailedBuild, lines)
				delete(r.build, e.FailedBuild)
			}
		}
		// Package-level output matters when it is not just the summary of
		// failed tests: a panic, a timeout, a failing TestMain.
		if lines := packageLines(r.out[k]); len(lines) > 0 && (!r.testFailed[e.Package] || hasPanic(lines)) {
			r.printBlock("FAIL "+e.Package, lines)
		}
		delete(r.out, k)
	}
}

var framing = regexp.MustCompile(`^(=== (RUN|PAUSE|CONT|NAME)\s|PASS$|FAIL$|ok\s|FAIL\s|exit status \d+$|coverage: )`)

// packageLines drops the lines go test prints around every package.
func packageLines(lines []string) []string {
	var keep []string
	for _, l := range lines {
		if !framing.MatchString(strings.TrimRight(l, "\n")) {
			keep = append(keep, l)
		}
	}
	return keep
}

func hasPanic(lines []string) bool {
	for _, l := range lines {
		if strings.HasPrefix(l, "panic:") || strings.Contains(l, "test timed out") {
			return true
		}
	}
	return false
}

func (r *report) printBlock(title string, lines []string) {
	fmt.Fprintf(r.w, "\n--- %s\n", title)
	for _, l := range lines {
		// The title already names the test; "--- FAIL:" would repeat it.
		if t := strings.TrimSpace(l); strings.HasPrefix(t, "=== ") || strings.HasPrefix(t, "--- FAIL: ") {
			continue
		}
		fmt.Fprint(r.w, l)
		if !strings.HasSuffix(l, "\n") {
			fmt.Fprintln(r.w)
		}
	}
}

// summary prints the closing line and reports whether everything passed.
func (r *report) summary(name string, d time.Duration) bool {
	line := fmt.Sprintf("%s: %d passed, %d skipped", name, r.passed, r.skipped)
	if r.failed > 0 {
		line += fmt.Sprintf(", %d failed", r.failed)
	}
	line += fmt.Sprintf(" in %d packages (%s)", len(r.packages), d.Round(time.Second))
	if len(r.failedPkgs) == 0 && r.failed == 0 && !r.buildFailed {
		fmt.Fprintln(r.w, line)
		return true
	}
	pkgs := append([]string(nil), r.failedPkgs...)
	sort.Strings(pkgs)
	fmt.Fprintf(r.w, "\n%s\n", line)
	if len(pkgs) > 0 {
		fmt.Fprintf(r.w, "failed packages: %s\n", strings.Join(dedupe(pkgs), " "))
	}
	return false
}

func dedupe(sorted []string) []string {
	var out []string
	for i, s := range sorted {
		if i == 0 || s != sorted[i-1] {
			out = append(out, s)
		}
	}
	return out
}
