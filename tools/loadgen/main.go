// Command loadgen simulates many hosts that upload snapshots to a Provenum
// server (upload provider), for scale tests. It creates the hosts and their
// ingest tokens, sends one snapshot per host and interval (spread evenly
// over the interval, with drifting packages, recreated containers and
// failing collectors), and reports upload latency and, with -server-pid, the
// server's memory.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ropslabs/provenum/internal/client"
	"github.com/ropslabs/provenum/internal/server/api"
)

type options struct {
	server      string
	token       string
	caFile      string
	hosts       int
	prefix      string
	interval    time.Duration
	duration    time.Duration
	once        bool
	spread      time.Duration
	concurrency int
	report      time.Duration
	serverPID   int
	cleanup     bool
	sim         simOptions
	// Real Debian package lists (scripts/loadgen-packages.sh).
	packagesOld, packagesNew string
	// measure: requests of summary and queue after the run; settle: how
	// long the summary must stay unchanged before.
	measure int
	settle  time.Duration
}

func main() {
	var o options
	flag.StringVar(&o.server, "server", "http://127.0.0.1:8080", "server URL")
	flag.StringVar(&o.caFile, "ca-file", "", "CA certificate for a server with a private certificate")
	flag.IntVar(&o.hosts, "hosts", 100, "simulated hosts")
	flag.StringVar(&o.prefix, "prefix", "loadgen-", "name prefix of the simulated hosts")
	flag.DurationVar(&o.interval, "interval", 15*time.Minute, "time between two snapshots of a host")
	flag.DurationVar(&o.duration, "duration", time.Hour, "how long to run")
	flag.BoolVar(&o.once, "once", false, "send one snapshot per host, then stop: all at once, or spread over -spread")
	flag.DurationVar(&o.spread, "spread", 0, "with -once: start the uploads evenly over this time, as hosts with a random "+
		"timer delay do (0: all at once, limited by -concurrency)")
	flag.IntVar(&o.concurrency, "concurrency", 64, "uploads in flight at most")
	flag.DurationVar(&o.report, "report", time.Minute, "print statistics this often")
	flag.IntVar(&o.serverPID, "server-pid", 0, "sample VmRSS and VmHWM of this local process (the server)")
	flag.BoolVar(&o.cleanup, "cleanup", false, "remove the simulated hosts at the end")
	flag.Uint64Var(&o.sim.Seed, "seed", 1, "random seed (the same seed gives the same fleet)")
	flag.Float64Var(&o.sim.Containers, "containers", 5, "average containers per host")
	flag.Float64Var(&o.sim.FailRate, "fail-rate", 0.02, "chance that a collector fails in a run")
	flag.Float64Var(&o.sim.Drift, "drift", 0.05, "chance per run that a host upgrades packages")
	flag.Float64Var(&o.sim.Recreate, "recreate", 0.01, "chance per run that a container is recreated")
	flag.StringVar(&o.packagesOld, "packages-old", "", "Debian Packages indices, comma-separated: the versions hosts have installed "+
		"(scripts/loadgen-packages.sh); without it package names and versions are made up")
	flag.StringVar(&o.packagesNew, "packages-new", "", "Debian Packages indices, comma-separated: the versions apt offers")
	flag.Float64Var(&o.sim.Patched, "patched", 0.3, "with -packages-old: share of packages already at the offered version")
	flag.IntVar(&o.measure, "measure", 0, "after the run, request the summary and the action queue this often each and print the latencies")
	flag.DurationVar(&o.settle, "settle", 20*time.Second, "with -measure: how long the summary must stay unchanged before measuring")
	flag.Parse()
	o.token = os.Getenv("PROVENUM_TOKEN")

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx, o, os.Stdout)
	stop()
	if err != nil {
		fmt.Fprintln(os.Stderr, "loadgen:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, o options, out io.Writer) error {
	if o.token == "" {
		return errors.New("set PROVENUM_TOKEN to a token with the admin scope (it creates the hosts and their ingest tokens)")
	}
	if o.hosts < 1 || o.concurrency < 1 || o.interval <= 0 || o.spread < 0 {
		return errors.New("-hosts, -concurrency and -interval must be positive, -spread not negative")
	}
	if o.spread > 0 && !o.once {
		return errors.New("-spread goes with -once; without it uploads are spread over -interval")
	}
	if (o.packagesOld == "") != (o.packagesNew == "") {
		return errors.New("-packages-old and -packages-new go together")
	}
	c, err := client.New(client.Config{Server: o.server, Token: o.token, CAFile: o.caFile})
	if err != nil {
		return err
	}
	if o.packagesOld != "" {
		loadStart := time.Now()
		if o.sim.Debian, err = loadDebianPool(strings.Split(o.packagesOld, ","), strings.Split(o.packagesNew, ",")); err != nil {
			return err
		}
		fmt.Fprintf(out, "Debian packages: %d core, %d to pick from (%s)\n", len(o.sim.Debian.core), len(o.sim.Debian.rest),
			time.Since(loadStart).Round(time.Millisecond))
	}
	f := newFleet(o.sim)
	hosts := make([]*simHost, o.hosts)
	reqs := make([]api.HostRequest, o.hosts)
	for i := range hosts {
		name := fmt.Sprintf("%s%05d", o.prefix, i)
		hosts[i] = f.host(i, name)
		reqs[i] = api.HostRequest{Name: name, Mode: "upload", Labels: []string{"loadgen"}}
	}
	setupStart := time.Now()
	if _, err := c.ImportHosts(ctx, reqs); err != nil {
		return fmt.Errorf("create hosts: %w", err)
	}
	tokens, err := ingestTokens(ctx, c, reqs, o.concurrency)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%d upload hosts and ingest tokens ready in %s; %s\n", o.hosts, time.Since(setupStart).Round(time.Millisecond), describe(hosts))

	up := &uploader{url: strings.TrimRight(o.server, "/") + "/api/v1/snapshots", http: httpClient(o.caFile), stats: newStats()}
	if up.http == nil {
		return fmt.Errorf("ca-file %s: unreadable or no certificates", o.caFile)
	}
	var sampler *rssSampler
	if o.serverPID > 0 {
		sampler = &rssSampler{pid: o.serverPID}
		sampler.sample()
	}
	start := time.Now()
	runCtx, cancel := context.WithCancel(ctx)
	if !o.once {
		runCtx, cancel = context.WithTimeout(ctx, o.duration)
	}
	defer cancel()

	sem := make(chan struct{}, o.concurrency)
	var wg sync.WaitGroup
	for i, h := range hosts {
		wg.Go(func() {
			// Each host has a fixed offset within the interval, as the
			// server's own schedule does, so load is spread evenly.
			spread := o.interval
			if o.once {
				spread = o.spread
			}
			next := start.Add(time.Duration(int64(spread) * int64(i) / int64(len(hosts))))
			for {
				select {
				case <-runCtx.Done():
					return
				case <-time.After(time.Until(next)):
				}
				// Collected "now", once a slot is free: a snapshot that waits
				// for one would arrive with an old collected_at.
				sem <- struct{}{}
				body, err := h.snapshot(time.Now().Truncate(time.Second))
				if err != nil {
					<-sem
					up.stats.record(0, 0, err)
					return
				}
				up.send(runCtx, tokens[i], body)
				<-sem
				if o.once {
					return
				}
				next = next.Add(o.interval)
			}
		})
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	tick := time.NewTicker(o.report)
	defer tick.Stop()
	for loop := true; loop; {
		select {
		case <-done:
			loop = false
		case <-tick.C:
			if sampler != nil {
				sampler.sample()
			}
			fmt.Fprintln(out, up.stats.line(time.Since(start), sampler, true))
		}
	}
	if sampler != nil {
		sampler.sample()
	}
	fmt.Fprintln(out, "total: "+up.stats.line(time.Since(start), sampler, false))
	var measureErr error
	if o.measure > 0 {
		measureErr = measureAPI(ctx, up.http, o.server, o.token, o.measure, o.settle, out)
	}
	if o.cleanup {
		for _, r := range reqs {
			if _, err := c.ArchiveHost(context.WithoutCancel(ctx), r.Name); err != nil {
				return fmt.Errorf("cleanup: %w", err)
			}
			if _, err := c.PurgeHost(context.WithoutCancel(ctx), r.Name); err != nil {
				return fmt.Errorf("cleanup: %w", err)
			}
		}
		fmt.Fprintf(out, "purged %d simulated hosts\n", len(reqs))
	}
	if up.stats.failed() > 0 && o.once {
		return fmt.Errorf("%d uploads failed", up.stats.failed())
	}
	return measureErr
}

func describe(hosts []*simHost) string {
	pkgs, ctrs := 0, 0
	for _, h := range hosts {
		pkgs += len(h.pkgs)
		ctrs += len(h.containers)
	}
	return fmt.Sprintf("%d containers, %d host packages on average", ctrs, pkgs/len(hosts))
}

func ingestTokens(ctx context.Context, c *client.Client, reqs []api.HostRequest, concurrency int) ([]string, error) {
	tokens := make([]string, len(reqs))
	errs := make([]error, len(reqs))
	sem := make(chan struct{}, min(concurrency, 16))
	var wg sync.WaitGroup
	for i, r := range reqs {
		wg.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			res, err := c.IngestToken(ctx, r.Name)
			tokens[i], errs[i] = res.Secret, err
		})
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("ingest tokens: %w", err)
	}
	return tokens, nil
}

type uploader struct {
	url   string
	http  *http.Client
	stats *stats
}

// maxAttempts bounds the attempts per snapshot: the first and the retries
// after a 503 (server busy).
const maxAttempts = 5

// defaultRetryAfter is waited after a 503 without a usable Retry-After.
const defaultRetryAfter = 10 * time.Second

// send uploads one snapshot. A 503 is the server refusing under load: it is
// counted and retried after Retry-After (plus up to a second of jitter, so
// refused hosts do not return all at once), at most maxAttempts times. A
// connection closed without an answer (EOF) is an error and not retried:
// the server must answer every upload.
func (u *uploader) send(ctx context.Context, token string, body []byte) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(body)
	_ = zw.Close()
	t0 := time.Now()
	for attempt := 1; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(buf.Bytes()))
		if err != nil {
			u.stats.record(0, 0, err)
			return
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		resp, err := u.http.Do(req)
		if err != nil {
			if ctx.Err() == nil {
				u.stats.record(0, 0, err)
			}
			return
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusServiceUnavailable || attempt == maxAttempts {
			u.stats.record(resp.StatusCode, time.Since(t0), nil)
			return
		}
		u.stats.busy()
		wait := retryAfter(resp.Header.Get("Retry-After")) + rand.N(time.Second) //nolint:gosec // jitter, not a secret
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
}

// retryAfter reads a Retry-After header in seconds (the server sends
// seconds; an HTTP date or a bad value falls back to defaultRetryAfter).
func retryAfter(v string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return defaultRetryAfter
	}
	return time.Duration(n) * time.Second
}

// stats keeps latencies and status codes, overall and since the last report.
type stats struct {
	mu       sync.Mutex
	all      []time.Duration
	window   []time.Duration
	codes    map[int]int
	errs     int
	lastErr  error
	failures int
	// retries counts 503 answers that were retried; a 503 on the last
	// attempt is a failure in codes instead.
	retries int
}

func newStats() *stats { return &stats{codes: map[int]int{}} }

func (s *stats) record(code int, d time.Duration, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		s.errs++
		s.lastErr = err
		return
	}
	s.codes[code]++
	if code != http.StatusOK {
		s.failures++
	}
	s.all = append(s.all, d)
	s.window = append(s.window, d)
}

func (s *stats) busy() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retries++
}

func (s *stats) failed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.failures + s.errs
}

func (s *stats) line(elapsed time.Duration, rss *rssSampler, window bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	lat := s.all
	if window {
		lat = s.window
		defer func() { s.window = nil }()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s uploads=%d", elapsed.Round(time.Second), len(s.all))
	codes := make([]int, 0, len(s.codes))
	for c := range s.codes {
		codes = append(codes, c)
	}
	slices.Sort(codes)
	for _, c := range codes {
		fmt.Fprintf(&b, " http%d=%d", c, s.codes[c])
	}
	if s.retries > 0 {
		fmt.Fprintf(&b, " busy-retried=%d", s.retries)
	}
	if s.errs > 0 {
		fmt.Fprintf(&b, " errors=%d (last: %v)", s.errs, s.lastErr)
	}
	if len(lat) > 0 {
		sorted := slices.Clone(lat)
		slices.Sort(sorted)
		q := func(p float64) time.Duration { return sorted[int(p*float64(len(sorted)-1))].Round(time.Millisecond) }
		fmt.Fprintf(&b, " latency p50=%s p95=%s p99=%s max=%s (n=%d)", q(0.5), q(0.95), q(0.99), sorted[len(sorted)-1].Round(time.Millisecond), len(sorted))
	}
	if rss != nil {
		fmt.Fprintf(&b, " server rss=%dMiB hwm=%dMiB", rss.rss>>10, rss.hwm>>10)
	}
	return b.String()
}

// rssSampler reads VmRSS and VmHWM (KiB) of a local process.
type rssSampler struct {
	pid      int
	rss, hwm int64
}

func (r *rssSampler) sample() {
	f, err := os.Open("/proc/" + strconv.Itoa(r.pid) + "/status")
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), ":")
		n, err := strconv.ParseInt(strings.TrimSuffix(strings.TrimSpace(v), " kB"), 10, 64)
		if err != nil {
			continue
		}
		switch k {
		case "VmRSS":
			r.rss = n
		case "VmHWM":
			r.hwm = max(r.hwm, n)
		}
	}
}

// httpClient returns the client for uploads; nil if caFile cannot be used.
func httpClient(caFile string) *http.Client {
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, MaxIdleConnsPerHost: 256,
		IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 10 * time.Second,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: tr, Timeout: 2 * time.Minute}
}
