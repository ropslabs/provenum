package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A 503 is counted and retried after Retry-After; after maxAttempts it is a
// failure. A connection closed without an answer is an error, not retried.
func TestSendRetriesBusyAndCountsDroppedConnections(t *testing.T) {
	for _, tc := range []struct {
		name        string
		busy        int64 // 503 answers before a 200
		drop        bool
		wantCode    int
		wantRetries int
		wantErrs    int
		wantCalls   int64
	}{
		{name: "accepted after two refusals", busy: 2, wantCode: http.StatusOK, wantRetries: 2, wantCalls: 3},
		{name: "always busy", busy: 1 << 30, wantCode: http.StatusServiceUnavailable, wantRetries: maxAttempts - 1, wantCalls: maxAttempts},
		{name: "connection dropped", drop: true, wantErrs: 1, wantCalls: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if b, _ := io.ReadAll(r.Body); len(b) == 0 {
					t.Errorf("attempt %d without a body", n)
				}
				if tc.drop {
					conn, _, err := http.NewResponseController(w).Hijack()
					if err == nil {
						_ = conn.Close()
					}
					return
				}
				if n <= tc.busy {
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.WriteHeader(http.StatusOK)
			}))
			defer srv.Close()
			up := &uploader{url: srv.URL, http: srv.Client(), stats: newStats()}
			up.send(t.Context(), "tok", []byte(`{"schema":1}`))

			if got := calls.Load(); got != tc.wantCalls {
				t.Errorf("attempts %d, want %d", got, tc.wantCalls)
			}
			st := up.stats
			if st.retries != tc.wantRetries || st.errs != tc.wantErrs {
				t.Errorf("retries %d errs %d, want %d %d", st.retries, st.errs, tc.wantRetries, tc.wantErrs)
			}
			if tc.wantCode != 0 && st.codes[tc.wantCode] != 1 {
				t.Errorf("codes %v, want one %d", st.codes, tc.wantCode)
			}
			wantFailed := 0
			if tc.wantCode != http.StatusOK {
				wantFailed = 1
			}
			if st.failed() != wantFailed {
				t.Errorf("failed %d, want %d", st.failed(), wantFailed)
			}
			if line := st.line(time.Second, nil, false); tc.wantRetries > 0 && !strings.Contains(line, "busy-retried=") {
				t.Errorf("report line %q does not show the retries", line)
			}
		})
	}
}

func TestRetryAfter(t *testing.T) {
	for in, want := range map[string]time.Duration{
		"10": 10 * time.Second, " 3 ": 3 * time.Second, "0": 0,
		"": defaultRetryAfter, "-1": defaultRetryAfter, "Wed, 21 Oct 2026 07:28:00 GMT": defaultRetryAfter,
	} {
		if got := retryAfter(in); got != want {
			t.Errorf("retryAfter(%q) = %s, want %s", in, got, want)
		}
	}
}
