package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

// Scope is a permission a token carries.
type Scope string

// Scopes (ARCHITECTURE §7).
const (
	ScopeRead    Scope = "read"    // read inventory, findings, actions
	ScopePlan    Scope = "plan"    // create and submit plans
	ScopeApprove Scope = "approve" // approve operations; humans only, and only with an interactive session
	ScopeAdmin   Scope = "admin"   // manage hosts, tokens, users, settings
	ScopeIngest  Scope = "ingest"  // submit snapshots for exactly one host
)

var knownScopes = []Scope{ScopeRead, ScopePlan, ScopeApprove, ScopeAdmin, ScopeIngest}

// TokenPrefix starts every token, so that secret scanners and humans can
// recognise one.
const TokenPrefix = "prov_"

// hintLen is how much of the token is stored in clear to tell tokens apart.
const hintLen = len(TokenPrefix) + 6

// ParseScopes validates scope names.
func ParseScopes(names []string) ([]Scope, error) {
	var out []Scope
	for _, n := range names {
		s := Scope(strings.TrimSpace(n))
		if !slices.Contains(knownScopes, s) {
			return nil, fmt.Errorf("unknown scope %q (known: read, plan, approve, admin, ingest)", n)
		}
		if !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out, nil
}

// CheckScopes enforces which scopes a token kind may carry. The database
// enforces the same rules with CHECK constraints.
func CheckScopes(kind store.TokenKind, scopes []Scope, hostID string) error {
	if len(scopes) == 0 {
		return errors.New("a token needs at least one scope")
	}
	switch kind {
	case store.TokenUser:
		if slices.Contains(scopes, ScopeIngest) {
			return errors.New("the ingest scope is only for host-bound ingest tokens")
		}
	case store.TokenAI:
		// AI can propose, only humans approve (core principle 5).
		if slices.Contains(scopes, ScopeApprove) {
			return errors.New("AI tokens can never carry the approve scope")
		}
		if slices.Contains(scopes, ScopeAdmin) || slices.Contains(scopes, ScopeIngest) {
			return errors.New("AI tokens can only carry read and plan")
		}
	case store.TokenIngest:
		if len(scopes) != 1 || scopes[0] != ScopeIngest {
			return errors.New("ingest tokens carry only the ingest scope")
		}
		if hostID == "" {
			return errors.New("ingest tokens must be bound to a host")
		}
	default:
		return fmt.Errorf("unknown token kind %q", kind)
	}
	if kind != store.TokenIngest && hostID != "" {
		return errors.New("only ingest tokens are bound to a host")
	}
	return nil
}

// NewTokenRequest describes a token to create.
type NewTokenRequest struct {
	Name   string
	Kind   store.TokenKind
	Scopes []Scope
	UserID string
	HostID string
	TTL    time.Duration // 0: does not expire
}

// NewToken creates a token. It returns the record to store and the secret,
// which is shown once and never stored.
func NewToken(req NewTokenRequest, now time.Time) (store.Token, string, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 100 {
		return store.Token{}, "", errors.New("token name must be 1 to 100 characters")
	}
	if req.TTL < 0 {
		return store.Token{}, "", errors.New("token lifetime must not be negative")
	}
	if err := CheckScopes(req.Kind, req.Scopes, req.HostID); err != nil {
		return store.Token{}, "", err
	}
	raw := make([]byte, 32)
	_, _ = rand.Read(raw)
	secret := TokenPrefix + base64.RawURLEncoding.EncodeToString(raw)
	t := store.Token{
		ID:         NewID(),
		Name:       name,
		Kind:       req.Kind,
		SecretHash: HashToken(secret),
		Hint:       secret[:hintLen],
		UserID:     req.UserID,
		HostID:     req.HostID,
		CreatedAt:  now.UTC().Truncate(time.Second),
	}
	for _, s := range req.Scopes {
		t.Scopes = append(t.Scopes, string(s))
	}
	slices.Sort(t.Scopes)
	if req.TTL > 0 {
		t.ExpiresAt = t.CreatedAt.Add(req.TTL)
	}
	return t, secret, nil
}

// HashToken returns the SHA-256 of a token. Tokens carry 256 random bits, so
// a fast hash is enough; a slow password hash would only cost latency.
func HashToken(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// LooksLikeToken reports whether s has the shape of a Provenum token.
func LooksLikeToken(s string) bool {
	return strings.HasPrefix(s, TokenPrefix) && len(s) == len(TokenPrefix)+43
}

// NewID returns a random identifier (128 bits, URL-safe).
func NewID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Principal is the authenticated caller of a request.
type Principal struct {
	TokenID string
	Kind    store.TokenKind
	Scopes  []Scope
	UserID  string
	HostID  string
	// Interactive is true only for a human session (web UI login or
	// `provenum watch` login), never for a bearer token. Approvals need it.
	Interactive bool
}

// Has reports whether the principal carries scope s.
func (p Principal) Has(s Scope) bool { return slices.Contains(p.Scopes, s) }

// Actor names the principal in the audit log.
func (p Principal) Actor() string { return "token:" + p.TokenID }

// CanApprove reports whether the principal may approve an operation: a human
// with the approve scope in an interactive session. A token alone never can.
func (p Principal) CanApprove() bool {
	return p.Interactive && p.Kind == store.TokenUser && p.Has(ScopeApprove)
}

// ErrUnauthenticated means the token is missing, unknown, expired or revoked.
var ErrUnauthenticated = errors.New("invalid or missing token")

// Validate checks a stored token at time now and returns its principal.
func Validate(t store.Token, now time.Time) (Principal, error) {
	if !t.RevokedAt.IsZero() || (!t.ExpiresAt.IsZero() && !now.Before(t.ExpiresAt)) {
		return Principal{}, ErrUnauthenticated
	}
	scopes, err := ParseScopes(t.Scopes)
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	// Defence in depth: a row that violates the kind rules is never honoured.
	if err := CheckScopes(t.Kind, scopes, t.HostID); err != nil {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{TokenID: t.ID, Kind: t.Kind, Scopes: scopes, UserID: t.UserID, HostID: t.HostID}, nil
}
