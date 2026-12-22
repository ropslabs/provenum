package api

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/store"
)

// Web UI sessions (M4). A browser logs in with a user's name and password
// (POST /api/v1/session) and gets a session cookie; the API then accepts
// the cookie instead of a bearer token.
//
//   - The cookie is HttpOnly and SameSite=Strict, and Secure except on plain
//     HTTP to a loopback address (the server refuses plain HTTP elsewhere,
//     unless a TLS proxy is in front: docs/server.md).
//   - CSRF: a request with the cookie that is not GET or HEAD, and the login
//     itself, must carry the header csrfHeader. A page on another site
//     cannot send it without a CORS preflight, which the server never
//     allows; SameSite=Strict keeps the cookie off cross-site requests too.
//   - A session carries the scopes of sessionScopes, never admin or approve.
//   - Password checks (argon2id, 64 MiB each) run at most maxLogins at
//     once, so that a burst of logins cannot exhaust the server's memory.
const (
	sessionCookie = "provenum_session"
	sessionTTL    = 12 * time.Hour
	csrfHeader    = "X-Provenum-Request"
	maxLogins     = 2
	loginWait     = 5 * time.Second
)

// sessionScopes are the scopes of a web UI session of user u: read, and
// plan for the watchlist (M4 step 2.2); for an admin user also host-setup,
// to add hosts (ADR 0019). Never admin, and never approve: that needs the
// approval flow of M6, not only a session.
func sessionScopes(u store.User) []auth.Scope {
	if u.IsAdmin {
		return []auth.Scope{auth.ScopeRead, auth.ScopePlan, auth.ScopeHostSetup}
	}
	return []auth.Scope{auth.ScopeRead, auth.ScopePlan}
}

// logins bounds the password checks running at once; dummyHash is checked
// for an unknown user name, so that it takes as long as a wrong password.
type logins struct {
	slots     chan struct{}
	dummyOnce sync.Once
	dummyHash string
}

func (l *logins) dummy() string {
	l.dummyOnce.Do(func() {
		h, err := auth.HashPassword(rand.Text(), auth.DefaultArgon2)
		if err == nil {
			l.dummyHash = h
		}
	})
	return l.dummyHash
}

type loginRequest struct {
	Name     string `json:"name"`
	Password string `json:"password"`
}

// login checks a name and password and starts a session.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get(csrfHeader) == "" {
		writeError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
		return
	}
	var req loginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	t := time.NewTimer(loginWait)
	defer t.Stop()
	select {
	case s.logins.slots <- struct{}{}:
		defer func() { <-s.logins.slots }()
	case <-t.C:
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusServiceUnavailable, "too many logins at once; try again in a few seconds")
		return
	case <-r.Context().Done():
		return
	}

	u, err := s.store.UserByName(r.Context(), req.Name)
	switch {
	case errors.Is(err, store.ErrNotFound):
		_ = auth.VerifyPassword(req.Password, s.logins.dummy())
		s.log.Info("login failed")
		writeError(w, http.StatusUnauthorized, "wrong user name or password")
		return
	case err != nil:
		s.log.Error("user lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := auth.VerifyPassword(req.Password, u.PasswordHash); err != nil {
		if !errors.Is(err, auth.ErrMismatch) {
			s.log.Error("password check failed", "user", u.ID, "err", err)
		}
		s.log.Info("login failed")
		writeError(w, http.StatusUnauthorized, "wrong user name or password")
		return
	}

	secret := make([]byte, 32)
	_, _ = rand.Read(secret)
	value := base64.RawURLEncoding.EncodeToString(secret)
	now := s.now().UTC()
	se := store.Session{ID: auth.NewID(), SecretHash: auth.HashToken(value), UserID: u.ID, CreatedAt: now, ExpiresAt: now.Add(sessionTTL)}
	if err := s.store.CreateSession(r.Context(), se); err != nil {
		s.log.Error("create session failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	http.SetCookie(w, sessionCookieFor(r, value))
	s.log.Info("login", "user", u.Name, "session", se.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"user":    map[string]any{"id": u.ID, "name": u.Name, "admin": u.IsAdmin},
		"session": sessionInfo(se),
	})
}

// logout ends the caller's session.
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	c := callerFrom(r.Context())
	if c.session.ID == "" {
		writeError(w, http.StatusBadRequest, "not a web UI session")
		return
	}
	if err := s.store.DeleteSession(r.Context(), c.session.ID); err != nil {
		s.log.Error("delete session failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	http.SetCookie(w, sessionCookieFor(r, ""))
	s.log.Info("logout", "session", c.session.ID)
	w.WriteHeader(http.StatusNoContent)
}

// authenticateSession authenticates a request by its session cookie.
// ok is false when the response was written.
func (s *Server) authenticateSession(w http.ResponseWriter, r *http.Request, value string) (caller, bool) {
	se, err := s.store.SessionByHash(r.Context(), auth.HashToken(value))
	if errors.Is(err, store.ErrNotFound) || (err == nil && !s.now().Before(se.ExpiresAt)) {
		http.SetCookie(w, sessionCookieFor(r, ""))
		writeError(w, http.StatusUnauthorized, "not logged in, or the session expired")
		return caller{}, false
	}
	if err != nil {
		s.log.Error("session lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return caller{}, false
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Header.Get(csrfHeader) == "" {
		writeError(w, http.StatusForbidden, "missing "+csrfHeader+" header")
		return caller{}, false
	}
	// The user is read on every request, so that the scopes follow the
	// user's current rights, not those at login.
	u, err := s.store.UserByID(r.Context(), se.UserID)
	if errors.Is(err, store.ErrNotFound) {
		http.SetCookie(w, sessionCookieFor(r, ""))
		writeError(w, http.StatusUnauthorized, "not logged in, or the session expired")
		return caller{}, false
	}
	if err != nil {
		s.log.Error("session user lookup failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return caller{}, false
	}
	p := auth.Principal{SessionID: se.ID, Kind: store.TokenUser, Scopes: sessionScopes(u), UserID: se.UserID, Interactive: true}
	return caller{principal: p, session: se}, true
}

func sessionInfo(se store.Session) map[string]any {
	return map[string]any{"id": se.ID, "created_at": se.CreatedAt, "expires_at": se.ExpiresAt}
}

// sessionCookieFor returns the session cookie with value, or the removal of
// the cookie for an empty value. Max-Age, not Expires: it does not depend on
// the browser's clock agreeing with the server's.
func sessionCookieFor(r *http.Request, value string) *http.Cookie {
	//nolint:gosec // G124: Secure is off only on plain HTTP to a loopback address, where a browser would drop the cookie otherwise
	c := &http.Cookie{Name: sessionCookie, Value: value, Path: "/", MaxAge: int(sessionTTL / time.Second), HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil || !loopbackHost(r.Host)}
	if value == "" {
		c.MaxAge = -1
	}
	return c
}

// loopbackHost reports whether host (host[:port] of the request) names a
// loopback address or localhost.
func loopbackHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
