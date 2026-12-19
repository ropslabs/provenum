package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestReport(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		ok      bool
		want    []string
		notWant []string
	}{{
		name: "all passed",
		in: `{"Action":"run","Package":"p","Test":"TestA"}
{"Action":"output","Package":"p","Test":"TestA","Output":"    a_test.go:3: noise\n"}
{"Action":"pass","Package":"p","Test":"TestA"}
{"Action":"skip","Package":"p","Test":"TestB"}
{"Action":"output","Package":"p","Output":"ok  \tp\t0.01s\n"}
{"Action":"pass","Package":"p"}
{"Action":"skip","Package":"q"}`,
		ok:      true,
		want:    []string{"go test: 1 passed, 1 skipped in 2 packages"},
		notWant: []string{"noise", "ok  \tp", "FAIL"},
	}, {
		name: "failed test shows only its own output",
		in: `{"Action":"output","Package":"p","Test":"TestA","Output":"    a_test.go:3: passing noise\n"}
{"Action":"pass","Package":"p","Test":"TestA"}
{"Action":"output","Package":"p","Test":"TestB","Output":"=== RUN   TestB\n"}
{"Action":"output","Package":"p","Test":"TestB","Output":"    b_test.go:9: want 1, got 2\n"}
{"Action":"output","Package":"p","Test":"TestB","Output":"--- FAIL: TestB (0.00s)\n"}
{"Action":"fail","Package":"p","Test":"TestB","Elapsed":0.5}
{"Action":"output","Package":"p","Output":"FAIL\n"}
{"Action":"output","Package":"p","Output":"FAIL\tp\t0.51s\n"}
{"Action":"fail","Package":"p"}`,
		want:    []string{"--- FAIL p TestB (0.50s)\n    b_test.go:9: want 1, got 2\n", "1 passed, 0 skipped, 1 failed in 1 packages", "failed packages: p\n"},
		notWant: []string{"passing noise", "=== RUN", "--- FAIL: TestB", "FAIL\tp"},
	}, {
		name: "build failure",
		in: `{"ImportPath":"p [p.test]","Action":"build-output","Output":"# p [p.test]\n"}
{"ImportPath":"p [p.test]","Action":"build-output","Output":"p_test.go:3:2: undefined: x\n"}
{"ImportPath":"p [p.test]","Action":"build-fail"}
{"Action":"start","Package":"p"}
{"Action":"output","Package":"p","Output":"FAIL\tp [build failed]\n"}
{"Action":"fail","Package":"p","FailedBuild":"p [p.test]"}`,
		want:    []string{"--- build failed: p [p.test]\n# p [p.test]\np_test.go:3:2: undefined: x\n", "failed packages: p\n"},
		notWant: []string{"[build failed]"},
	}, {
		name: "panic outside a test",
		in: `{"Action":"output","Package":"p","Output":"panic: boom in TestMain\n"}
{"Action":"output","Package":"p","Output":"FAIL\tp\t0.01s\n"}
{"Action":"fail","Package":"p"}`,
		want: []string{"--- FAIL p\npanic: boom in TestMain\n", "failed packages: p\n"},
	}, {
		name: "lines that are no events are kept",
		in:   "not json\n" + `{"Action":"pass","Package":"p"}`,
		ok:   true,
		want: []string{"not json\n", "0 passed, 0 skipped in 1 packages"},
	}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			r := newReport(&buf)
			if err := r.read(strings.NewReader(tt.in)); err != nil {
				t.Fatal(err)
			}
			if ok := r.summary("go test", 0); ok != tt.ok {
				t.Errorf("summary ok = %v, want %v", ok, tt.ok)
			}
			got := buf.String()
			for _, w := range tt.want {
				if !strings.Contains(got, w) {
					t.Errorf("output lacks %q:\n%s", w, got)
				}
			}
			for _, w := range tt.notWant {
				if strings.Contains(got, w) {
					t.Errorf("output contains %q:\n%s", w, got)
				}
			}
		})
	}
}
