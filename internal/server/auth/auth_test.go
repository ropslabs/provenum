package auth

import (
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/store"
)

var cheap = Argon2Params{Memory: 64, Time: 1, Threads: 1} // fast tests; production uses DefaultArgon2

func TestPasswordHashAndVerify(t *testing.T) {
	h, err := HashPassword("correct horse battery", cheap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=64,t=1,p=1$") {
		t.Fatalf("hash format: %s", h)
	}
	if err := VerifyPassword("correct horse battery", h); err != nil {
		t.Errorf("right password: %v", err)
	}
	if err := VerifyPassword("correct horse batterx", h); !errors.Is(err, ErrMismatch) {
		t.Errorf("wrong password: %v", err)
	}
	h2, _ := HashPassword("correct horse battery", cheap)
	if h == h2 {
		t.Error("same hash twice: salt not random")
	}
}

func TestDefaultArgon2Format(t *testing.T) {
	h, err := HashPassword("a long enough password", DefaultArgon2)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=2$") {
		t.Fatalf("hash format: %s", h)
	}
}

func TestPasswordRules(t *testing.T) {
	if _, err := HashPassword("short", cheap); err == nil {
		t.Error("short password accepted")
	}
	if _, err := HashPassword(strings.Repeat("x", 2000), cheap); err == nil {
		t.Error("overlong password accepted")
	}
	if p := GeneratePassword(); len(p) != 24 {
		t.Errorf("generated password %q", p)
	}
}

func TestVerifyRejectsMalformedHashes(t *testing.T) {
	good, _ := HashPassword("correct horse battery", cheap)
	parts := strings.Split(good, "$")
	for _, h := range []string{
		"",
		"$2b$10$bcrypt",
		strings.Replace(good, "argon2id", "argon2i", 1),
		strings.Replace(good, "v=19", "v=16", 1),
		strings.Replace(good, "m=64,", "m=99999999,", 1), // would allocate ~100 GB
		strings.Replace(good, "t=1,", "t=0,", 1),
		"$argon2id$v=19$m=64,t=1,p=1$!!!$" + parts[5],
		"$argon2id$v=19$m=64,t=1,p=1$" + parts[4] + "$",
	} {
		if err := VerifyPassword("correct horse battery", h); err == nil {
			t.Errorf("accepted %q", h)
		}
	}
}

func TestCheckScopes(t *testing.T) {
	for _, tt := range []struct {
		kind   store.TokenKind
		scopes []Scope
		host   string
		ok     bool
	}{
		{store.TokenUser, []Scope{ScopeRead}, "", true},
		{store.TokenUser, []Scope{ScopeRead, ScopePlan, ScopeApprove, ScopeAdmin}, "", true},
		{store.TokenUser, []Scope{ScopeIngest}, "", false},
		{store.TokenUser, []Scope{ScopeRead}, "h1", false},
		{store.TokenUser, nil, "", false},
		{store.TokenAI, []Scope{ScopeRead, ScopePlan}, "", true},
		{store.TokenAI, []Scope{ScopeRead, ScopeApprove}, "", false}, // core principle 5
		{store.TokenAI, []Scope{ScopeAdmin}, "", false},
		{store.TokenIngest, []Scope{ScopeIngest}, "h1", true},
		{store.TokenIngest, []Scope{ScopeIngest}, "", false},
		{store.TokenIngest, []Scope{ScopeIngest, ScopeRead}, "h1", false},
		{"robot", []Scope{ScopeRead}, "", false},
	} {
		err := CheckScopes(tt.kind, tt.scopes, tt.host)
		if (err == nil) != tt.ok {
			t.Errorf("%s %v host=%q: %v", tt.kind, tt.scopes, tt.host, err)
		}
	}
	if _, err := ParseScopes([]string{"read", "root"}); err == nil {
		t.Error("unknown scope accepted")
	}
	if s, _ := ParseScopes([]string{"read", " read", "plan"}); len(s) != 2 {
		t.Errorf("duplicates kept: %v", s)
	}
}

func TestNewTokenAndValidate(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	tok, secret, err := NewToken(NewTokenRequest{Name: "ci", Kind: store.TokenUser, Scopes: []Scope{ScopeRead, ScopeAdmin}, TTL: time.Hour}, now)
	if err != nil {
		t.Fatal(err)
	}
	if !LooksLikeToken(secret) || !strings.HasPrefix(secret, tok.Hint) || tok.Hint != secret[:len("pvn_usr_")+6] {
		t.Fatalf("secret %q hint %q", secret, tok.Hint)
	}
	if string(tok.SecretHash) != string(HashToken(secret)) || strings.Contains(string(tok.SecretHash), secret) {
		t.Fatal("hash mismatch")
	}
	if strings.Join(tok.Scopes, ",") != "admin,read" || !tok.ExpiresAt.Equal(now.Add(time.Hour)) {
		t.Fatalf("token %+v", tok)
	}
	p, err := Validate(tok, now.Add(59*time.Minute))
	if err != nil || !p.Has(ScopeAdmin) || p.Has(ScopeApprove) {
		t.Fatalf("valid token: %+v %v", p, err)
	}
	if _, err := Validate(tok, now.Add(time.Hour)); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("expired token accepted: %v", err)
	}
	tok.RevokedAt = now
	if _, err := Validate(tok, now); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("revoked token accepted: %v", err)
	}

	_, s2, _ := NewToken(NewTokenRequest{Name: "x", Kind: store.TokenUser, Scopes: []Scope{ScopeRead}}, now)
	if s2 == secret {
		t.Error("tokens not random")
	}
	if _, _, err := NewToken(NewTokenRequest{Name: " ", Kind: store.TokenUser, Scopes: []Scope{ScopeRead}}, now); err == nil {
		t.Error("empty name accepted")
	}
	if _, _, err := NewToken(NewTokenRequest{Name: "ai", Kind: store.TokenAI, Scopes: []Scope{ScopeApprove}}, now); err == nil {
		t.Error("AI token with approve created")
	}
}

// A stored row that breaks the kind rules (e.g. edited by hand) is never
// honoured, and no token alone can approve.
func TestValidateDefenceInDepth(t *testing.T) {
	now := time.Now()
	bad := store.Token{ID: "x", Kind: store.TokenAI, Scopes: []string{"read", "approve"}, CreatedAt: now}
	if _, err := Validate(bad, now); !errors.Is(err, ErrUnauthenticated) {
		t.Errorf("AI token with approve honoured: %v", err)
	}
	human := store.Token{ID: "y", Kind: store.TokenUser, Scopes: []string{"approve", "read"}, CreatedAt: now}
	p, err := Validate(human, now)
	if err != nil {
		t.Fatal(err)
	}
	if p.CanApprove() {
		t.Error("a bearer token alone can approve")
	}
	p.Interactive = true
	if !p.CanApprove() {
		t.Error("interactive human with approve cannot approve")
	}
}

// Tokens carry a fixed, kind-specific prefix and a checksum, so that secret
// scanners find them and can tell real ones from random matches.
func TestTokenFormat(t *testing.T) {
	now := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	scanner := regexp.MustCompile(`\bpvn_(usr|ai|ing)_[a-z2-7]{59}\b`)
	for kind, req := range map[store.TokenKind]NewTokenRequest{
		store.TokenUser:   {Name: "u", Kind: store.TokenUser, Scopes: []Scope{ScopeRead}},
		store.TokenAI:     {Name: "a", Kind: store.TokenAI, Scopes: []Scope{ScopeRead, ScopePlan}},
		store.TokenIngest: {Name: "i", Kind: store.TokenIngest, Scopes: []Scope{ScopeIngest}, HostID: "h1"},
	} {
		_, secret, err := NewToken(req, now)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(secret, TokenPrefix(kind)) || len(secret) != len(TokenPrefix(kind))+59 {
			t.Errorf("%s: %q", kind, secret)
		}
		if m := scanner.FindString("export PROVENUM_TOKEN=" + secret + "\n"); m != secret {
			t.Errorf("%s: scanner pattern found %q in %q", kind, m, secret)
		}
		if k, ok := ParseToken(secret); !ok || k != kind {
			t.Errorf("%s: parsed as %q %v", kind, k, ok)
		}
		// Any single changed character breaks the checksum.
		for i := len(TokenPrefix(kind)); i < len(secret); i++ {
			b := []byte(secret)
			b[i] = map[bool]byte{true: 'b', false: 'a'}[b[i] == 'a']
			if LooksLikeToken(string(b)) {
				t.Errorf("%s: changed character %d not detected", kind, i)
			}
		}
		for name, bad := range map[string]string{
			"upper case": strings.ToUpper(secret[:4]) + secret[4:],
			"body upper": secret[:10] + strings.ToUpper(secret[10:]),
			"short":      secret[:len(secret)-1],
			"long":       secret + "a",
			"no prefix":  secret[len(TokenPrefix(kind)):],
			"old format": "prov_" + secret[len(TokenPrefix(kind)):],
		} {
			if LooksLikeToken(bad) {
				t.Errorf("%s: %s accepted", kind, name)
			}
		}
	}
	if _, _, err := NewToken(NewTokenRequest{Name: "x", Kind: "robot", Scopes: []Scope{ScopeRead}}, now); err == nil {
		t.Error("unknown kind accepted")
	}
}
