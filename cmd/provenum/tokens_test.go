package main

import (
	"strings"
	"testing"
	"time"

	"github.com/ropslabs/provenum/internal/server/auth"
	"github.com/ropslabs/provenum/internal/server/store"
)

// tokens list shows no secret and marks the CLI's own token; revoke stops a
// token at once and says so when it was the CLI's own.
func TestTokensCmd(t *testing.T) {
	st := startAPI(t, tableKeys{})
	other, otherSecret, err := auth.NewToken(auth.NewTokenRequest{Name: "ci", Kind: store.TokenUser, UserID: "u1", Scopes: []auth.Scope{auth.ScopeRead}}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := st.CreateToken(t.Context(), other, store.AuditEntry{At: time.Now(), Actor: "test", Action: "token.create"}); err != nil {
		t.Fatal(err)
	}
	out, err := cli(t, "", "tokens", "list")
	if err != nil || !strings.Contains(out, other.ID) || !strings.Contains(out, "bootstrap") || !strings.Contains(out, "(*: the token this CLI uses)") {
		t.Fatalf("list: %v\n%s", err, out)
	}
	mine := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "*") && strings.Contains(l, "bootstrap") {
			mine = strings.Fields(l)[1]
		}
	}
	if mine == "" || strings.Contains(out, otherSecret) || strings.Contains(out, other.Hint) {
		t.Fatalf("own token not marked, or a secret shown:\n%s", out)
	}

	if out, err := cli(t, "", "tokens", "revoke", other.ID); err != nil || out != "Revoked token "+other.ID+".\n" {
		t.Fatalf("revoke: %v %q", err, out)
	}
	if out, _ := cli(t, "", "tokens", "list"); !strings.Contains(out, "revoked ") {
		t.Errorf("not shown as revoked:\n%s", out)
	}
	if _, err := cli(t, "", "tokens", "revoke", "no-such-token"); err == nil || !strings.Contains(err.Error(), "no such token") {
		t.Errorf("unknown: %v", err)
	}
	out, err = cli(t, "", "tokens", "revoke", mine)
	if err != nil || !strings.Contains(out, "It was the token this CLI uses") {
		t.Fatalf("revoke own: %v %q", err, out)
	}
	if _, err := cli(t, "", "whoami"); err == nil {
		t.Error("the revoked token still works")
	}
}
