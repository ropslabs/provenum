package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/store"
)

// TokenInfo describes a token without its secret.
type TokenInfo struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Kind       string     `json:"kind"`
	Scopes     []string   `json:"scopes"`
	Hint       string     `json:"hint"`
	UserID     string     `json:"user_id,omitempty"`
	HostID     string     `json:"host_id,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

func tokenInfo(t store.Token) TokenInfo {
	opt := func(t time.Time) *time.Time {
		if t.IsZero() {
			return nil
		}
		return &t
	}
	return TokenInfo{
		ID: t.ID, Name: t.Name, Kind: string(t.Kind), Scopes: t.Scopes, Hint: t.Hint,
		UserID: t.UserID, HostID: t.HostID, CreatedAt: t.CreatedAt,
		ExpiresAt: opt(t.ExpiresAt), LastUsedAt: opt(t.LastUsedAt), RevokedAt: opt(t.RevokedAt),
	}
}

func (s *Server) whoami(w http.ResponseWriter, r *http.Request) {
	c := callerFrom(r.Context())
	resp := map[string]any{}
	if c.session.ID != "" {
		resp["session"] = sessionInfo(c.session)
	} else {
		resp["token"] = tokenInfo(c.token)
	}
	scopes := make([]string, 0, len(c.principal.Scopes))
	for _, sc := range c.principal.Scopes {
		scopes = append(scopes, string(sc))
	}
	resp["scopes"] = scopes
	if c.principal.UserID != "" {
		u, err := s.store.UserByID(r.Context(), c.principal.UserID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.log.Error("user lookup failed", "err", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		if err == nil {
			resp["user"] = map[string]any{"id": u.ID, "name": u.Name, "admin": u.IsAdmin}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) listTokens(w http.ResponseWriter, r *http.Request) {
	toks, err := s.store.ListTokens(r.Context())
	if err != nil {
		s.log.Error("list tokens failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	out := make([]TokenInfo, 0, len(toks))
	for _, t := range toks {
		out = append(out, tokenInfo(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": out})
}

// CreateTokenRequest is the body of POST /api/v1/tokens.
type CreateTokenRequest struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"` // user (default) or ai
	Scopes    []string `json:"scopes"`
	ExpiresIn string   `json:"expires_in,omitempty"` // Go duration, e.g. "720h"; empty: no expiry
}

// CreateTokenResponse carries the secret, which is shown only this once.
type CreateTokenResponse struct {
	Token  TokenInfo `json:"token"`
	Secret string    `json:"secret"`
}

func (s *Server) createToken(w http.ResponseWriter, r *http.Request) {
	var req CreateTokenRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	kind := store.TokenKind(req.Kind)
	if kind == "" {
		kind = store.TokenUser
	}
	if kind == store.TokenIngest {
		writeError(w, http.StatusBadRequest, "ingest tokens are bound to a host: create one with POST /api/v1/hosts/{name}/ingest-token")
		return
	}
	scopes, err := auth.ParseScopes(req.Scopes)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	var ttl time.Duration
	if req.ExpiresIn != "" {
		if ttl, err = time.ParseDuration(req.ExpiresIn); err != nil || ttl <= 0 {
			writeError(w, http.StatusBadRequest, "expires_in must be a positive duration such as \"720h\"")
			return
		}
	}
	if err := auth.CheckScopes(kind, scopes, ""); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	c := callerFrom(r.Context())
	// A token can only hand out scopes it carries itself.
	for _, sc := range scopes {
		if !c.principal.Has(sc) {
			writeError(w, http.StatusForbidden, "cannot grant the "+string(sc)+" scope, which this token lacks")
			return
		}
	}
	now := s.now()
	tok, secret, err := auth.NewToken(auth.NewTokenRequest{
		Name: req.Name, Kind: kind, Scopes: scopes, UserID: c.token.UserID, TTL: ttl,
	}, now)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	detail, _ := json.Marshal(map[string]any{"name": tok.Name, "kind": tok.Kind, "scopes": tok.Scopes})
	audit := store.AuditEntry{At: now, Actor: c.principal.Actor(), Action: "token.create", Target: "token:" + tok.ID, Detail: string(detail)}
	if err := s.store.CreateToken(r.Context(), tok, audit); err != nil {
		s.log.Error("create token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.log.Info("token created", "token", tok.ID, "kind", tok.Kind, "scopes", tok.Scopes, "by", c.principal.Actor())
	writeJSON(w, http.StatusCreated, CreateTokenResponse{Token: tokenInfo(tok), Secret: secret})
}

func (s *Server) revokeToken(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	c := callerFrom(r.Context())
	now := s.now()
	audit := store.AuditEntry{At: now, Actor: c.principal.Actor(), Action: "token.revoke", Target: "token:" + id}
	err := s.store.RevokeToken(r.Context(), id, now, audit)
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such token")
		return
	}
	if err != nil {
		s.log.Error("revoke token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.log.Info("token revoked", "token", id, "by", c.principal.Actor())
	w.WriteHeader(http.StatusNoContent)
}
