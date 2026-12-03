// Package store contains the storage interface, its SQLite implementation and
// embedded migrations. The rest of the server depends only on Store, so that a
// Postgres implementation can be added later.
package store

import (
	"context"
	"errors"
	"time"
)

// ErrNotFound is returned when a requested record does not exist.
var ErrNotFound = errors.New("not found")

// ErrAlreadyInitialised is returned by Bootstrap when users already exist.
var ErrAlreadyInitialised = errors.New("already initialised")

// User is a human account.
type User struct {
	ID           string
	Name         string
	PasswordHash string // argon2id, PHC string format
	IsAdmin      bool
	CreatedAt    time.Time
}

// TokenKind says who a token is for. It limits the scopes it can carry.
type TokenKind string

// Token kinds.
const (
	TokenUser   TokenKind = "user"   // a person using the CLI
	TokenAI     TokenKind = "ai"     // an AI agent via MCP: never `approve`
	TokenIngest TokenKind = "ingest" // a host uploading its own snapshots
)

// Token is an API token. The secret itself is never stored, only its hash.
type Token struct {
	ID         string
	Name       string
	Kind       TokenKind
	Scopes     []string
	SecretHash []byte // SHA-256 of the full token
	Hint       string // first characters of the token
	UserID     string // owner, empty for tokens not tied to a user
	HostID     string // ingest tokens only
	CreatedAt  time.Time
	ExpiresAt  time.Time // zero: does not expire
	LastUsedAt time.Time // zero: never used
	RevokedAt  time.Time // zero: active
}

// SSHKey is a key pair the server uses to reach hosts. The private key is
// sealed with the master key.
type SSHKey struct {
	ID         string
	Name       string
	PublicKey  string // authorized_keys format
	PrivateEnc []byte
	CreatedAt  time.Time
}

// AuditEntry records who did what. Detail is a JSON object and never holds
// secrets.
type AuditEntry struct {
	At     time.Time
	Actor  string
	Action string
	Target string
	Detail string
}

// Bootstrap is everything `provenum init` creates, written in one transaction.
type Bootstrap struct {
	Admin  User
	Token  Token
	SSHKey SSHKey
	Audit  []AuditEntry
}

// Store is the server's persistence. Implementations serialise writes.
type Store interface {
	Ping(ctx context.Context) error
	Close() error

	// Bootstrap writes the initial admin user, token and SSH key. It fails
	// with ErrAlreadyInitialised if any user exists.
	Bootstrap(ctx context.Context, b Bootstrap) error
	Initialised(ctx context.Context) (bool, error)

	UserByID(ctx context.Context, id string) (User, error)
	UserByName(ctx context.Context, name string) (User, error)

	CreateToken(ctx context.Context, t Token, audit AuditEntry) error
	TokenByHash(ctx context.Context, hash []byte) (Token, error)
	ListTokens(ctx context.Context) ([]Token, error)
	RevokeToken(ctx context.Context, id string, at time.Time, audit AuditEntry) error
	// TouchToken records a use of the token, at most once per interval, so
	// that reads do not turn into a write per request.
	TouchToken(ctx context.Context, id string, at time.Time, interval time.Duration) error

	SSHKeyByName(ctx context.Context, name string) (SSHKey, error)

	ListAudit(ctx context.Context, limit int) ([]AuditEntry, error)
}
