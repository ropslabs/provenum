package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
)

// measureEndpoints are what an operator opens first: the summary (level 0)
// and the action queue (level 1). The M3a acceptance asks for < 200 ms at
// loadgen scale (ROADMAP).
var measureEndpoints = []string{"/api/v1/summary", "/api/v1/actions"}

// measureAPI waits until the server has settled (the summary sentence is
// unchanged for settle: matcher and actions are done), then requests each
// endpoint n times, one after another, and prints the latencies.
func measureAPI(ctx context.Context, hc *http.Client, server, token string, n int, settle time.Duration, out io.Writer) error {
	base := strings.TrimRight(server, "/")
	get := func(path string) (time.Duration, []byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return 0, nil, fmt.Errorf("GET %s: %w", path, err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		t0 := time.Now()
		resp, err := hc.Do(req)
		if err != nil {
			return 0, nil, fmt.Errorf("GET %s: %w", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		d := time.Since(t0)
		if err != nil {
			return 0, nil, fmt.Errorf("GET %s: %w", path, err)
		}
		if resp.StatusCode != http.StatusOK {
			return 0, nil, fmt.Errorf("GET %s: HTTP %d", path, resp.StatusCode)
		}
		return d, body, nil
	}

	start, last, since := time.Now(), "", time.Now()
	for {
		_, body, err := get("/api/v1/summary")
		if err != nil {
			return err
		}
		var s struct {
			Sentence string `json:"sentence"`
		}
		if err := json.Unmarshal(body, &s); err != nil {
			return fmt.Errorf("summary: %w", err)
		}
		if s.Sentence != last {
			last, since = s.Sentence, time.Now()
		} else if time.Since(since) >= settle {
			break
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for the server to settle: %w", ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
	fmt.Fprintf(out, "settled after %s: %s\n", time.Since(start).Round(time.Second), last)

	for _, path := range measureEndpoints {
		lat := make([]time.Duration, 0, n)
		size := 0
		for range n {
			d, body, err := get(path)
			if err != nil {
				return err
			}
			lat = append(lat, d)
			size = len(body)
		}
		slices.Sort(lat)
		q := func(p float64) time.Duration { return lat[int(p*float64(len(lat)-1))].Round(time.Millisecond) }
		fmt.Fprintf(out, "GET %s: p50=%s p95=%s max=%s (n=%d, %d KiB)\n", path, q(0.5), q(0.95),
			lat[len(lat)-1].Round(time.Millisecond), n, size>>10)
	}
	return nil
}
