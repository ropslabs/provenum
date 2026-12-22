// Package api contains the HTTP handlers for the UI, agent and MCP-facing APIs.
//
// Every API endpoint except GET /healthz and the login (POST
// /api/v1/session) requires authentication. The check runs before routing,
// so an unauthenticated caller cannot even tell which API paths exist. Paths
// outside /api/ serve the web UI's files, which hold no data.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/actions"
	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/ingest"
	"github.com/ropslabs/provenum/internal/server/store"
)

// touchInterval bounds how often a token's last use is written.
const touchInterval = time.Minute

// maxBody bounds JSON request bodies of the management API.
const maxBody = 1 << 20

// Options configure the handler.
type Options struct {
	Now   func() time.Time // default time.Now
	Keys  KeyScanner       // host key scans; nil: hosts can be listed but not scanned
	Scans Scanner          // collection; nil: no scans
	// StaleAfterRuns and AssetStaleAfter decide when coverage and hosts are
	// shown as stale; defaults 3 and 24h.
	StaleAfterRuns  int
	AssetStaleAfter time.Duration
	// ClockSkewTolerance: a host clock further off is shown in its coverage;
	// default ingest.DefaultClockSkewTolerance.
	ClockSkewTolerance time.Duration
	// Ingest takes uploaded snapshots; nil: uploads are refused.
	Ingest Ingester
	// ScanHistory is how long upload runs are kept, like scan_history.
	ScanHistory time.Duration
	// Feeds reports and syncs feeds; nil: no feed endpoints.
	Feeds FeedService
	// HostChanged is called with a host's ID after an upload was recorded
	// or the host was archived or restored (its findings are recomputed);
	// may be nil.
	HostChanged func(hostID string)
	// HostsChanged is called after a host was archived or restored, or the
	// watchlist changed: every action and the overview are recomputed; may
	// be nil.
	HostsChanged func()
	// WatchlistChanged is called after the watchlist changed, besides
	// HostsChanged: the findings are recomputed, since a watched kernel CVE
	// without data for an Ubuntu host's variant is to check; may be nil.
	WatchlistChanged func()
	// MaxIngests bounds the snapshot uploads ingested at once (default
	// DefaultMaxIngests); IngestWait is how long an upload waits for a
	// slot before it is refused with 503 and Retry-After (default
	// DefaultIngestWait).
	MaxIngests int
	IngestWait time.Duration
	// RequestTimeout answers other requests with 503 when they are not
	// done in time; default just below the server's write timeout.
	RequestTimeout time.Duration
	// Alerts: the alert threshold and feed staleness limits the priorities
	// in the evidence are computed with, as by the action service.
	Alerts actions.Policy
	// CLI starts the CLI where the server runs (cli_command), written in
	// front of the commands errors and GET /api/v1/host-setup name;
	// default "provenum".
	CLI string
	// UI holds the web UI's built files (index.html at its root); nil: the
	// server has no web UI and says so on its pages.
	UI fs.FS
}

// Server serves the HTTP API.
type Server struct {
	store store.Store
	log   *slog.Logger
	now   func() time.Time
	keys  KeyScanner
	scans Scanner
	mux   *http.ServeMux

	staleAfterRuns  int
	assetStaleAfter time.Duration
	clockSkew       time.Duration
	ingest          Ingester
	scanHistory     time.Duration
	feeds           FeedService
	hostChanged     func(hostID string)
	hostsChanged    func()
	watchChanged    func()
	gate            *ingestGate
	retries         retryQueue
	ingestWait      time.Duration
	requestTimeout  time.Duration
	logins          logins
	ui              http.Handler
	alerts          actions.Policy
	cli             string
}

// New returns the API server.
func New(st store.Store, log *slog.Logger, o Options) *Server {
	s := &Server{store: st, log: log, now: o.Now, keys: o.Keys, scans: o.Scans, mux: http.NewServeMux(),
		staleAfterRuns: o.StaleAfterRuns, assetStaleAfter: o.AssetStaleAfter, clockSkew: o.ClockSkewTolerance, ingest: o.Ingest, scanHistory: o.ScanHistory, feeds: o.Feeds,
		hostChanged: o.HostChanged, hostsChanged: o.HostsChanged, watchChanged: o.WatchlistChanged, alerts: o.Alerts, cli: o.CLI}
	if s.cli == "" {
		s.cli = "provenum"
	}
	if s.now == nil {
		s.now = time.Now
	}
	if s.staleAfterRuns <= 0 {
		s.staleAfterRuns = 3
	}
	if s.assetStaleAfter <= 0 {
		s.assetStaleAfter = 24 * time.Hour
	}
	if s.clockSkew <= 0 {
		s.clockSkew = ingest.DefaultClockSkewTolerance
	}
	if s.scanHistory <= 0 {
		s.scanHistory = 7 * 24 * time.Hour
	}
	if s.hostChanged == nil {
		s.hostChanged = func(string) {}
	}
	if s.hostsChanged == nil {
		s.hostsChanged = func() {}
	}
	if o.MaxIngests <= 0 {
		o.MaxIngests = DefaultMaxIngests
	}
	s.gate = newIngestGate(o.MaxIngests)
	if s.ingestWait = o.IngestWait; s.ingestWait <= 0 {
		s.ingestWait = DefaultIngestWait
	}
	if s.requestTimeout = o.RequestTimeout; s.requestTimeout <= 0 {
		s.requestTimeout = requestTimeout
	}
	s.mux.HandleFunc("GET /api/v1/whoami", s.whoami)
	s.mux.HandleFunc("DELETE /api/v1/session", s.logout)
	s.mux.Handle("GET /api/v1/tokens", s.require(auth.ScopeAdmin, s.listTokens))
	s.mux.Handle("POST /api/v1/tokens", s.require(auth.ScopeAdmin, s.createToken))
	s.mux.Handle("DELETE /api/v1/tokens/{id}", s.require(auth.ScopeAdmin, s.revokeToken))
	s.mux.Handle("GET /api/v1/hosts", s.require(auth.ScopeRead, s.listHosts))
	s.mux.Handle("POST /api/v1/hosts", s.requireAny(s.createHost, auth.ScopeAdmin, auth.ScopeHostSetup))
	s.mux.Handle("POST /api/v1/hosts/import", s.require(auth.ScopeAdmin, s.importHosts))
	s.mux.Handle("GET /api/v1/hosts/{name}", s.require(auth.ScopeRead, s.getHost))
	s.mux.Handle("GET /api/v1/host-setup", s.requireAny(s.hostSetup, auth.ScopeAdmin, auth.ScopeHostSetup))
	s.mux.Handle("POST /api/v1/hosts/{name}/archive", s.require(auth.ScopeAdmin, s.archiveHost))
	s.mux.Handle("POST /api/v1/hosts/{name}/discard", s.requireAny(s.discardHost, auth.ScopeAdmin, auth.ScopeHostSetup))
	s.mux.Handle("POST /api/v1/hosts/{name}/restore", s.require(auth.ScopeAdmin, s.restoreHost))
	s.mux.Handle("DELETE /api/v1/hosts/{name}", s.require(auth.ScopeAdmin, s.purgeHost))
	s.mux.Handle("POST /api/v1/hosts/{name}/keyscan", s.require(auth.ScopeAdmin, s.keyscan))
	s.mux.Handle("POST /api/v1/hosts/{name}/host-key", s.requireAny(s.confirmHostKey, auth.ScopeAdmin, auth.ScopeHostSetup))
	s.mux.Handle("GET /api/v1/hosts/{name}/snapshot", s.require(auth.ScopeRead, s.getSnapshot))
	s.mux.Handle("GET /api/v1/hosts/{name}/workloads", s.require(auth.ScopeRead, s.getWorkloads))
	s.mux.Handle("GET /api/v1/hosts/{name}/packages", s.require(auth.ScopeRead, s.getPackages))
	s.mux.Handle("GET /api/v1/hosts/{name}/updates", s.require(auth.ScopeRead, s.getUpdates))
	s.mux.Handle("GET /api/v1/hosts/{name}/containers/{container}", s.require(auth.ScopeRead, s.getContainer))
	s.mux.Handle("GET /api/v1/containers", s.require(auth.ScopeRead, s.getContainers))
	s.mux.Handle("GET /api/v1/journal", s.require(auth.ScopeRead, s.getJournal))
	s.mux.Handle("GET /api/v1/where", s.require(auth.ScopeRead, s.getWhere))
	s.mux.Handle("POST /api/v1/hosts/{name}/ingest-token", s.require(auth.ScopeAdmin, s.createIngestToken))
	s.mux.Handle("POST /api/v1/snapshots", s.require(auth.ScopeIngest, s.postSnapshot))
	s.mux.Handle("POST /api/v1/scans", s.requireAny(s.startScan, auth.ScopeAdmin, auth.ScopeHostSetup))
	s.mux.Handle("GET /api/v1/scans/{id}", s.require(auth.ScopeRead, s.getScan))
	s.mux.Handle("GET /api/v1/feeds", s.require(auth.ScopeRead, s.listFeeds))
	s.mux.Handle("GET /api/v1/actions", s.require(auth.ScopeRead, s.listActions))
	s.mux.Handle("GET /api/v1/actions/{id}", s.require(auth.ScopeRead, s.getAction))
	s.mux.Handle("GET /api/v1/summary", s.require(auth.ScopeRead, s.getSummary))
	s.mux.Handle("GET /api/v1/no-fix", s.require(auth.ScopeRead, s.getNoFix))
	s.mux.Handle("GET /api/v1/watchlist", s.require(auth.ScopeRead, s.getWatchlist)) // deprecated (ADR 0015)
	s.mux.Handle("GET /api/v1/watchlist/entries", s.require(auth.ScopeRead, s.listWatchlist))
	s.mux.Handle("POST /api/v1/watchlist/entries", s.require(auth.ScopePlan, s.addWatch))
	s.mux.Handle("DELETE /api/v1/watchlist/entries/{id}", s.require(auth.ScopePlan, s.removeWatch))
	s.mux.Handle("GET /api/v1/routine", s.require(auth.ScopeRead, s.getRoutine))
	s.mux.Handle("GET /api/v1/unconfirmed", s.require(auth.ScopeRead, s.getUnconfirmed))
	s.mux.Handle("POST /api/v1/feeds/sync", s.require(auth.ScopeAdmin, s.syncFeeds))
	s.mux.Handle("GET /api/v1/feeds/export", s.require(auth.ScopeAdmin, s.exportFeeds))
	s.mux.Handle("POST /api/v1/feeds/import", s.require(auth.ScopeAdmin, s.importFeeds))
	s.logins.slots = make(chan struct{}, maxLogins)
	s.ui = uiHandler(o.UI)
	s.mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	return s
}

// Handler returns the root handler: logging, security headers, /healthz,
// the login, authentication in front of every other API route, and the web
// UI's files (public: they hold no data) on every other path.
func (s *Server) Handler() http.Handler {
	api := s.authenticate(s.bounded(s.mux))
	login := s.bounded(http.HandlerFunc(s.login))
	return s.logRequests(securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/healthz":
			s.healthz(w, r)
		case r.URL.Path == "/api/v1/session" && r.Method == http.MethodPost:
			login.ServeHTTP(w, r)
		case r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/"):
			api.ServeHTTP(w, r)
		default:
			s.ui.ServeHTTP(w, r)
		}
	})))
}

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		s.log.Error("health check failed", "err", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "unavailable"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

type ctxKey struct{}

type caller struct {
	principal auth.Principal
	token     store.Token   // a bearer token's row
	session   store.Session // a web UI session's row
}

func callerFrom(ctx context.Context) caller {
	c, _ := ctx.Value(ctxKey{}).(caller)
	return c
}

// authenticate accepts "Authorization: Bearer pvn_…", or else a web UI
// session cookie (session.go), and rejects everything else with 401 before
// any route is matched.
func (s *Server) authenticate(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			if ck, err := r.Cookie(sessionCookie); err == nil && ck.Value != "" {
				c, ok := s.authenticateSession(w, r, ck.Value)
				if !ok {
					return
				}
				if lw, ok := w.(*statusWriter); ok {
					lw.session = c.session.ID
				}
				next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, c)))
				return
			}
		}
		secret, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		kind, valid := auth.ParseToken(secret)
		if !ok || !valid {
			unauthenticated(w)
			return
		}
		tok, err := s.store.TokenByHash(r.Context(), auth.HashToken(secret))
		if errors.Is(err, store.ErrNotFound) {
			unauthenticated(w)
			return
		}
		if err != nil {
			s.log.Error("token lookup failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		now := s.now()
		p, err := auth.Validate(tok, now)
		if err == nil && tok.Kind != kind {
			// The prefix names another kind than the stored token: never
			// honoured (it cannot happen without tampering).
			s.log.Warn("token prefix does not match its kind", "token", tok.ID)
			err = auth.ErrUnauthenticated
		}
		if err != nil {
			unauthenticated(w)
			return
		}
		if err := s.store.TouchToken(r.Context(), tok.ID, now, touchInterval); err != nil {
			s.log.Warn("could not record token use", "token", tok.ID, "err", err)
		}
		if lw, ok := w.(*statusWriter); ok {
			lw.token = tok.ID
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, caller{principal: p, token: tok})))
	})
}

// require wraps a handler that needs scope.
func (s *Server) require(scope auth.Scope, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !callerFrom(r.Context()).principal.Has(scope) {
			writeError(w, http.StatusForbidden, "this token lacks the "+string(scope)+" scope")
			return
		}
		h(w, r)
	})
}

// requireAny wraps a handler that needs one of scopes.
func (s *Server) requireAny(h http.HandlerFunc, scopes ...auth.Scope) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := callerFrom(r.Context()).principal
		for _, sc := range scopes {
			if p.Has(sc) {
				h(w, r)
				return
			}
		}
		names := make([]string, len(scopes))
		for i, sc := range scopes {
			names[i] = string(sc)
		}
		writeError(w, http.StatusForbidden, "this token lacks the "+strings.Join(names, " or ")+" scope")
	})
}

// hostSetupOnly reports whether the caller may add hosts only through the
// host-setup scope of a web UI session, not with admin (ADR 0019).
func hostSetupOnly(r *http.Request) bool {
	p := callerFrom(r.Context()).principal
	return !p.Has(auth.ScopeAdmin) && p.Has(auth.ScopeHostSetup)
}

// unauthenticated answers 401: no valid credentials.
func unauthenticated(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="provenum"`)
	writeError(w, http.StatusUnauthorized, "missing, invalid, expired or revoked token")
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status  int
	token   string
	session string
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		attrs := []any{"method", r.Method, "path", r.URL.Path, "status", sw.status, "duration_ms", time.Since(start).Milliseconds()}
		if sw.token != "" {
			attrs = append(attrs, "token", sw.token)
		}
		if sw.session != "" {
			attrs = append(attrs, "session", sw.session)
		}
		level := slog.LevelDebug
		switch {
		case sw.status == http.StatusServiceUnavailable:
			level = slog.LevelWarn // refused under load (overload.go): expected, not a fault
		case sw.status >= 500:
			level = slog.LevelError
		case sw.status == http.StatusUnauthorized || sw.status == http.StatusForbidden:
			level = slog.LevelInfo
		}
		s.log.Log(r.Context(), level, "request", attrs...)
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}
