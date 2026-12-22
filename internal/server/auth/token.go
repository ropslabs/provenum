package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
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

	// ScopeHostSetup is carried only by web UI sessions of admin users,
	// never by a token (ADR 0019): add a host in SSH installed mode, confirm
	// the first host key of a pending host, start a scan of named hosts and
	// read the setup command. Nothing else of admin: no users, tokens,
	// settings, archiving or purging, and no confirmation after a key change.
	ScopeHostSetup Scope = "host-setup"
)

var knownScopes = []Scope{ScopeRead, ScopePlan, ScopeApprove, ScopeAdmin, ScopeIngest}

// Token format, fixed so that secret scanners (and humans) recognise a
// leaked token and its kind:
//
//	pvn_<kind>_<52 × base32: 256 random bits><7 × base32: CRC-32>
//
// kind is usr, ai or ing; base32 is lower-case a–z, 2–7 without padding,
// so a token is one word to select and matches
// \bpvn_(usr|ai|ing)_[a-z2-7]{59}\b. The CRC-32 (IEEE) covers everything
// before it: scanners can tell a real token from a random match offline, and
// the server rejects mistyped tokens without a database lookup. It adds no
// security; the 256 random bits do.
const (
	tokenBodyLen = 52 // base32 of 32 bytes
	tokenSumLen  = 7  // base32 of 4 bytes
	hintBodyLen  = 6  // characters after the prefix kept in clear as a hint
)

var tokenPrefixes = map[store.TokenKind]string{
	store.TokenUser:   "pvn_usr_",
	store.TokenAI:     "pvn_ai_",
	store.TokenIngest: "pvn_ing_",
}

var tokenEncoding = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// TokenPrefix returns the prefix of tokens of kind k ("" for an unknown kind).
func TokenPrefix(k store.TokenKind) string { return tokenPrefixes[k] }

func tokenChecksum(s string) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], crc32.ChecksumIEEE([]byte(s)))
	return tokenEncoding.EncodeToString(b[:])
}

// ParseToken checks the shape and checksum of a token and returns its kind.
// It says nothing about whether the token exists or is valid.
func ParseToken(s string) (store.TokenKind, bool) {
	for k, prefix := range tokenPrefixes {
		rest, ok := strings.CutPrefix(s, prefix)
		if !ok {
			continue
		}
		if len(rest) != tokenBodyLen+tokenSumLen {
			return "", false
		}
		for _, c := range rest {
			if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
				return "", false
			}
		}
		body, sum := s[:len(s)-tokenSumLen], rest[tokenBodyLen:]
		if tokenChecksum(body) != sum {
			return "", false
		}
		return k, true
	}
	return "", false
}

// LooksLikeToken reports whether s has the shape and checksum of a token.
func LooksLikeToken(s string) bool {
	_, ok := ParseToken(s)
	return ok
}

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
	if slices.Contains(scopes, ScopeHostSetup) {
		return errors.New("the host-setup scope is only for web UI sessions")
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
	prefix := TokenPrefix(req.Kind)
	body := prefix + tokenEncoding.EncodeToString(raw)
	secret := body + tokenChecksum(body)
	t := store.Token{
		ID:         NewID(),
		Name:       name,
		Kind:       req.Kind,
		SecretHash: HashToken(secret),
		Hint:       secret[:len(prefix)+hintBodyLen],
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

// NewID returns a random identifier (128 bits, URL-safe).
func NewID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// Principal is the authenticated caller of a request.
type Principal struct {
	TokenID string
	// SessionID is set instead of TokenID for a web UI session.
	SessionID string
	Kind      store.TokenKind
	Scopes    []Scope
	UserID    string
	HostID    string
	// Interactive is true only for a human session (web UI login or
	// `provenum watch` login), never for a bearer token. Approvals need it.
	Interactive bool
}

// Has reports whether the principal carries scope s.
func (p Principal) Has(s Scope) bool { return slices.Contains(p.Scopes, s) }

// Actor names the principal in the audit log.
func (p Principal) Actor() string {
	if p.SessionID != "" {
		return "session:" + p.SessionID
	}
	return "token:" + p.TokenID
}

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
